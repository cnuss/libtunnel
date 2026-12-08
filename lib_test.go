package libtunnel_test

// Subprocess handoff tests for the façade: fabricated specs, no network, no
// real tunnels (those live in e2e). Each test re-execs this test binary with
// -test.run anchored to itself and a role variable set; the role branch at
// the top turns the process into the child.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudflare/cloudflared/connection"
	"github.com/cloudflare/cloudflared/tunnelrpc"
	"github.com/cloudflare/cloudflared/tunnelrpc/pogs"
	"github.com/google/uuid"
	"golang.org/x/net/http2"
	"golang.org/x/net/websocket"

	"github.com/cnuss/libtunnel"
	v1 "github.com/cnuss/libtunnel/v1"
	"github.com/cnuss/libtunnel/v1alpha1"
	"github.com/cnuss/libtunnel/v1alpha1/cloudflare"
)

// mintServer points the credential chain at a stub mint that answers with
// spec. A resolution the edge does not vouch for consults the provider — it
// is the provider that knows whether the hostname is still reserved — so a
// test that resolves a fabricated spec needs one, and a re-exec'd child
// inherits it through the environment; the real endpoint is e2e's business,
// not a unit test's.
func mintServer(t *testing.T, spec *cloudflare.Spec) {
	t.Helper()
	body, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"success":true,"result":%s}`, body)
	}))
	t.Cleanup(srv.Close)
	t.Setenv(v1.CloudflareProviderEnv, srv.URL)
	t.Setenv(v1.CloudflareMintWaitEnv, "0")
}

// TestFromSerializeRoundTrip pins the Serialize -> From loop: a serialized spec
// replays into a tunnel on the same hostname when the provider still has it.
func TestFromSerializeRoundTrip(t *testing.T) {
	want := &cloudflare.Spec{ID: "id-1", Hostname: "replay.tunneld.domain", AccountTag: "tag", Secret: []byte("s")}
	mintServer(t, want)
	tun := libtunnel.From(want.Serialize())
	if got := tun.Hostname(); got != want.Hostname {
		t.Errorf("Hostname() = %q, want %q", got, want.Hostname)
	}
	if err := tun.Err(); err != nil {
		t.Errorf("Err() = %v, want nil for a valid spec", err)
	}
}

// TestFromFile pins that From reads a spec file path (the cache-file form).
func TestFromFile(t *testing.T) {
	spec := &cloudflare.Spec{Hostname: "file.tunneld.domain"}
	mintServer(t, spec)
	path := filepath.Join(t.TempDir(), "file.tunneld.domain.spec.json")
	if err := os.WriteFile(path, []byte(spec.Serialize()), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := libtunnel.From(path).Hostname(); got != spec.Hostname {
		t.Errorf("Hostname() = %q, want %q", got, spec.Hostname)
	}
}

// TestFromBadInput pins the façade error contract: bad JSON or an unknown
// backend yields a tunnel already canceled with the cause.
// TestFromEmptyMints pins that an empty spec is no spec: From("") starts the
// way New(Cloudflare()) does, minting with nothing to hint.
func TestFromEmptyMints(t *testing.T) {
	want := &cloudflare.Spec{Hostname: "fresh.tunneld.domain"}
	mintServer(t, want)
	tun := libtunnel.From("")
	if err := tun.Err(); err != nil {
		t.Fatalf("Err() = %v, want nil for an empty spec", err)
	}
	if got := tun.Hostname(); got != want.Hostname {
		t.Errorf("Hostname() = %q, want the fresh mint %q", got, want.Hostname)
	}
}

// TestFromCarriesHeaders pins Tunnel.WithHeader through the façade: a tunnel
// built by From, whose backend the caller never holds, still sends the header
// on its mint, and a User-Agent replaces the product token ahead of
// libtunnel's comment.
func TestFromCarriesHeaders(t *testing.T) {
	var seen http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		fmt.Fprint(w, `{"success":true,"result":{"id":"3f1f9a3e-2f2a-4d59-a711-e57e2fc1c3a6","hostname":"fresh.tunneld.domain","account_tag":"tag","secret":"c2VjcmV0"}}`)
	}))
	t.Cleanup(srv.Close)
	t.Setenv(v1.CloudflareProviderEnv, srv.URL)
	t.Setenv(v1.CloudflareMintWaitEnv, "0")

	tun := libtunnel.From("").WithHeader("User-Agent", "tunneld/test").WithHeader("X-Opaque", "true")
	if got := tun.Hostname(); got != "fresh.tunneld.domain" {
		t.Fatalf("Hostname() = %q, want the mint's", got)
	}
	if got := seen.Get("User-Agent"); !strings.HasPrefix(got, "tunneld/test (") {
		t.Errorf("User-Agent = %q, want the caller's product token first", got)
	}
	if got := seen.Get("X-Opaque"); got != "true" {
		t.Errorf("X-Opaque = %q, want %q", got, "true")
	}
}

func TestFromBadInput(t *testing.T) {
	if err := libtunnel.From("{not json").Err(); err == nil {
		t.Error("From(malformed) Err() = nil, want a parse error")
	}
	err := libtunnel.From(`{"backend":"other","spec":{}}`).Err()
	if err == nil || !strings.Contains(err.Error(), "other") {
		t.Errorf("From(unknown backend) Err() = %v, want it to name the backend", err)
	}
}

// roleEnv selects a child role inside a re-exec'd test binary.
const roleEnv = "LIBTUNNEL_TEST_ROLE"

func role() string { return os.Getenv(roleEnv) }

// reexec builds a command that re-runs this test binary anchored to a single
// test, with extra environment entries appended to the current environment.
func reexec(test string, extraEnv ...string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], "-test.run=^"+test+"$", "-test.v")
	cmd.Env = append(os.Environ(), extraEnv...)
	return cmd
}

// reportSpec is the shared child role body: build a tunnel, adopt whatever
// the environment carries, and report the resolved identity.
func reportSpec() {
	tun := libtunnel.New(libtunnel.Cloudflare())
	fmt.Printf("%s hostname: %s\n", role(), tun.Hostname())
	fmt.Printf("%s host=%s domain=%s port=%d\n", role(), tun.Host(), tun.Domain(), tun.Port())
}

// TestSpecHandoffAcrossProcesses is the basic parent→child handoff: the
// parent (this test) mints a spec and passes it to a child (a re-exec of
// this test binary) through an explicit exec.Cmd.Env entry; the child sends
// it to the provider as its hint and reports what its tunnel resolves to.
func TestSpecHandoffAcrossProcesses(t *testing.T) {
	if role() == "handoff-child" {
		reportSpec()
		fmt.Printf("%s cacerts: %t\n", role(), len(libtunnel.New(libtunnel.Cloudflare()).CACerts()) > 0)
		return
	}

	spec := &cloudflare.Spec{
		ID:         "00000000-0000-0000-0000-000000000000",
		Name:       "lib-scenario",
		Hostname:   "scenario.tunneld.domain",
		AccountTag: "tag",
		Secret:     []byte("secret"),
	}
	mintServer(t, spec)
	entry, err := v1alpha1.SpecEnviron("cloudflare", spec)
	if err != nil {
		t.Fatal(err)
	}

	out, err := reexec("TestSpecHandoffAcrossProcesses", roleEnv+"=handoff-child", entry).CombinedOutput()
	t.Logf("child output:\n%s", out)
	if err != nil {
		t.Fatalf("child failed: %v", err)
	}
	for _, want := range []string{
		"handoff-child hostname: scenario.tunneld.domain",
		"handoff-child host=scenario domain=tunneld.domain port=443",
		"handoff-child cacerts: true",
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("child output does not contain %q", want)
		}
	}
}

// TestReExecInheritsSpec covers the re-exec (daemonize) handoff path: the
// spec sits in this process's own environment — no explicit exec.Cmd.Env
// entry — and a re-exec'd child inherits it as its hint. (In a live parent
// the Cloudflare chain puts it there automatically on mint.)
func TestReExecInheritsSpec(t *testing.T) {
	if role() == "reexec-child" {
		reportSpec()
		return
	}

	spec := &cloudflare.Spec{Hostname: "reexec.tunneld.domain"}
	mintServer(t, spec)
	entry, err := v1alpha1.SpecEnviron("cloudflare", spec)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(v1.SpecEnv, strings.TrimPrefix(entry, v1.SpecEnv+"="))

	out, err := reexec("TestReExecInheritsSpec", roleEnv+"=reexec-child").CombinedOutput()
	t.Logf("child output:\n%s", out)
	if err != nil {
		t.Fatalf("child failed: %v", err)
	}
	if want := "reexec-child hostname: reexec.tunneld.domain"; !strings.Contains(string(out), want) {
		t.Errorf("child output does not contain %q", want)
	}
}

// TestHandoffChain proves the handoff composes: parent → child → grandchild,
// each hop inheriting LIBTUNNEL_SPEC through the environment, all three
// resolving the same hostname.
func TestHandoffChain(t *testing.T) {
	switch role() {
	case "chain-child":
		reportSpec()
		// Spawn the grandchild with a plainly inherited environment — no
		// explicit entry; LIBTUNNEL_SPEC rides along.
		out, err := reexec("TestHandoffChain", roleEnv+"=chain-grandchild").CombinedOutput()
		if err != nil {
			fmt.Printf("grandchild failed: %v\n%s", err, out)
			os.Exit(3)
		}
		fmt.Print(string(out))
		return
	case "chain-grandchild":
		reportSpec()
		return
	}

	spec := &cloudflare.Spec{Hostname: "chain.tunneld.domain"}
	mintServer(t, spec)
	entry, err := v1alpha1.SpecEnviron("cloudflare", spec)
	if err != nil {
		t.Fatal(err)
	}

	out, err := reexec("TestHandoffChain", roleEnv+"=chain-child", entry).CombinedOutput()
	t.Logf("chain output:\n%s", out)
	if err != nil {
		t.Fatalf("chain failed: %v", err)
	}
	for _, want := range []string{
		"chain-child hostname: chain.tunneld.domain",
		"chain-grandchild hostname: chain.tunneld.domain",
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("chain output does not contain %q", want)
		}
	}
}

// TestMalformedSpecEnv pins the failure path: a child handed a corrupt
// LIBTUNNEL_SPEC must fail loudly — the tunnel resolves to nothing and the
// cancellation cause names the parse failure on the child's logger.
func TestMalformedSpecEnv(t *testing.T) {
	if role() == "malformed-child" {
		logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
		tun := libtunnel.New(libtunnel.Cloudflare()).WithLogger(logger)
		fmt.Printf("hostname=%q\n", tun.Hostname())
		if tun.Hostname() == "" {
			os.Exit(3)
		}
		os.Exit(0) // unexpected: parent will flag the zero exit
	}

	cmd := reexec("TestMalformedSpecEnv", roleEnv+"=malformed-child", v1.SpecEnv+"={this is not json")
	out, err := cmd.CombinedOutput()
	t.Logf("child output:\n%s", out)
	if err == nil {
		t.Fatal("child exited 0 with a corrupt LIBTUNNEL_SPEC; want a loud failure")
	}
	if want := "unable to parse LIBTUNNEL_SPEC"; !strings.Contains(string(out), want) {
		t.Errorf("child output does not contain %q (the cancellation cause)", want)
	}
	if want := `hostname=""`; !strings.Contains(string(out), want) {
		t.Errorf("child output does not contain %q — a corrupt spec must not resolve a hostname", want)
	}
}

// TestSpecHostnameWithPort runs a hostname that encodes a port through the
// full subprocess flow: the child's Port() must pick it up (and Host stays
// the first label).
func TestSpecHostnameWithPort(t *testing.T) {
	if role() == "port-child" {
		reportSpec()
		return
	}

	spec := &cloudflare.Spec{Hostname: "scenario.tunneld.domain:8443"}
	mintServer(t, spec)
	entry, err := v1alpha1.SpecEnviron("cloudflare", spec)
	if err != nil {
		t.Fatal(err)
	}

	out, err := reexec("TestSpecHostnameWithPort", roleEnv+"=port-child", entry).CombinedOutput()
	t.Logf("child output:\n%s", out)
	if err != nil {
		t.Fatalf("child failed: %v", err)
	}
	if want := "port-child host=scenario domain=tunneld.domain:8443 port=8443"; !strings.Contains(string(out), want) {
		t.Errorf("child output does not contain %q", want)
	}
}

// relayConn is one connection the relay edge holds: the HTTP/2 client end
// of a WebSocket, and the registration that arrived on it.
type relayConn struct {
	tunnel string
	index  byte
	id     uuid.UUID
	cc     *http2.ClientConn
}

// relayRegistrar answers registerConnection for one WebSocket, handing the
// connection on once it has registered.
type relayRegistrar struct {
	conn       relayConn
	registered chan<- relayConn
}

func (r *relayRegistrar) RegisterConnection(_ context.Context, _ pogs.TunnelAuth, id uuid.UUID, index byte, _ *pogs.ConnectionOptions) (*pogs.ConnectionDetails, error) {
	r.conn.index, r.conn.id = index, id
	r.registered <- r.conn
	return &pogs.ConnectionDetails{UUID: uuid.New(), Location: "relay"}, nil
}

func (r *relayRegistrar) UnregisterConnection(context.Context) {}

func (r *relayRegistrar) UpdateLocalConfiguration(context.Context, []byte) error { return nil }

// relayEdge is the provider the way tunneld.it runs it, and local/cloudflare's
// relay.ts plays it: a mint, and a relay on a host of its own. The mint
// answers spec for tunnel id, naming the relay in X-Tunnel-Relay when named
// is set, and counts its answers. The relay is served at /edge, not the
// mint's /relay, so a dial that derives the relay from the mint misses it.
// Each WebSocket is plain HTTP/2 with the edge the client: it registers on
// the control stream, and the connection is handed on once registered, with
// the tunnel its upgrade named. relayEdge returns the relay's URL.
func relayEdge(t *testing.T, id uuid.UUID, named bool, mints *atomic.Int32) (string, <-chan relayConn) {
	t.Helper()
	registered := make(chan relayConn, 16)
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/edge" {
			http.NotFound(w, r)
			return
		}
		tunnel := r.URL.Query().Get("tunnel")
		websocket.Server{
			Handshake: func(*websocket.Config, *http.Request) error { return nil },
			Handler: func(ws *websocket.Conn) {
				defer ws.Close()
				ws.PayloadType = websocket.BinaryFrame
				cc, err := (&http2.Transport{}).NewClientConn(ws)
				if err != nil {
					return
				}
				defer cc.Close()
				body, toConnector := io.Pipe()
				defer toConnector.Close()
				req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://edge/", body)
				if err != nil {
					return
				}
				req.Header.Set(connection.InternalUpgradeHeader, connection.ControlStreamUpgrade)
				resp, err := cc.RoundTrip(req)
				if err != nil {
					return
				}
				defer resp.Body.Close()
				stream := struct {
					io.Reader
					io.Writer
					io.Closer
				}{resp.Body, toConnector, toConnector}
				registrar := &relayRegistrar{conn: relayConn{tunnel: tunnel, cc: cc}, registered: registered}
				_ = tunnelrpc.NewRegistrationServer(registrar).Serve(r.Context(), stream)
			},
		}.ServeHTTP(w, r)
	}))
	t.Cleanup(relay.Close)
	relayURL := "ws://" + relay.Listener.Addr().String() + "/edge"

	spec := fmt.Sprintf(`{"success":true,"result":{"id":%q,"name":"relay","hostname":"relay.test","account_tag":"tag","secret":"c2VjcmV0"}}`, id)
	mint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mints.Add(1)
		if named {
			w.Header().Set("X-Tunnel-Relay", relayURL)
		}
		fmt.Fprint(w, spec)
	}))
	t.Cleanup(mint.Close)
	t.Setenv(v1.CloudflareProviderEnv, mint.URL)
	t.Setenv(v1.CloudflareMintWaitEnv, "0")
	return relayURL, registered
}

// serveRelay serves an origin on tun's listener, waits for the relay edge to
// hold connIndex 0 and 1 for tunnel id, and sends a request on each that
// must reach the origin.
func serveRelay(t *testing.T, ctx context.Context, tun libtunnel.TunnelV1, id uuid.UUID, registered <-chan relayConn) {
	t.Helper()
	lis := tun.Listener()
	if lis == nil {
		t.Fatalf("no listener: %v", tun.Err())
	}
	go func() {
		_ = http.Serve(lis, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "hello from the origin at %s", r.URL.Path)
		}))
	}()

	held := map[byte]relayConn{}
	for held[0].cc == nil || held[1].cc == nil {
		select {
		case c := <-registered:
			if c.tunnel != id.String() || c.id != id {
				t.Fatalf("registration on index %d named tunnel %q (query) and %s (rpc), want %s", c.index, c.tunnel, c.id, id)
			}
			held[c.index] = c
		case <-ctx.Done():
			t.Fatalf("connections registered: %d, want indexes 0 and 1: %v", len(held), context.Cause(ctx))
		}
	}

	for _, index := range []byte{0, 1} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://relay.test/hello", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := held[index].cc.RoundTrip(req)
		if err != nil {
			t.Fatalf("request on index %d: %v", index, err)
		}
		got, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(got) != "hello from the origin at /hello" {
			t.Errorf("index %d answered %d %q, want the origin", index, resp.StatusCode, got)
		}
	}
}

// TestRelayEdgeCarriesRequests pins relay mode end to end, taken either way:
// from the mint naming its relay in X-Tunnel-Relay, or from
// LIBTUNNEL__CLOUDFLARE_RELAY naming it over a mint that names none. Each
// WebSocket goes to that relay with the tunnel added to its query, registers
// on the control stream, and a request on each registered connection
// reaches the origin.
func TestRelayEdgeCarriesRequests(t *testing.T) {
	for name, tc := range map[string]struct{ named, env bool }{
		"the provider's header": {named: true},
		"the env":               {env: true},
	} {
		t.Run(name, func(t *testing.T) {
			id := uuid.New()
			var mints atomic.Int32
			relay, registered := relayEdge(t, id, tc.named, &mints)
			t.Setenv(v1.CloudflareRelayEnv, "")
			if tc.env {
				t.Setenv(v1.CloudflareRelayEnv, relay)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			serveRelay(t, ctx, libtunnel.New(libtunnel.Cloudflare()).WithContext(ctx), id, registered)
		})
	}
}

// TestRelayEdgeSurvivesReplay pins the relay riding the spec: a tunnel minted
// with X-Tunnel-Relay serializes with it, and the replay is served from that
// relay with no mint at all, the edge vouching for the spec through the relay
// as well.
func TestRelayEdgeSurvivesReplay(t *testing.T) {
	id := uuid.New()
	var mints atomic.Int32
	relay, registered := relayEdge(t, id, true, &mints)
	t.Setenv(v1.CloudflareRelayEnv, "")

	first, stop := context.WithTimeout(context.Background(), 30*time.Second)
	tun := libtunnel.New(libtunnel.Cloudflare()).WithContext(first)
	serveRelay(t, first, tun, id, registered)
	serialized := tun.Serialize()
	stop()
	<-tun.Done()
	if !strings.Contains(serialized, fmt.Sprintf(`"relay":%q`, relay)) {
		t.Fatalf("serialized spec does not carry the relay %s: %s", relay, serialized)
	}

	minted := mints.Load()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	serveRelay(t, ctx, libtunnel.From(serialized).WithContext(ctx), id, registered)
	if again := mints.Load() - minted; again != 0 {
		t.Errorf("replay minted %d times, want the spec served as given", again)
	}
}

// TestH2CPathCrossesTheTunnel pins LIBTUNNEL__CLOUDFLARE_H2C_PATH end to end,
// through cloudflared from the relay edge: a request under the path reaches
// an origin that speaks HTTP/1.1 and HTTP/2 without TLS as HTTP/2, both ways
// at once, each line echoed back before the next is sent; any other request
// reaches it as HTTP/1.1, as before.
func TestH2CPathCrossesTheTunnel(t *testing.T) {
	id := uuid.New()
	var mints atomic.Int32
	_, registered := relayEdge(t, id, true, &mints)
	t.Setenv(v1.CloudflareRelayEnv, "")
	t.Setenv(v1.CloudflareH2CPathEnv, "/rpc/")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tun := libtunnel.New(libtunnel.Cloudflare()).WithContext(ctx)
	lis := tun.Listener()
	if lis == nil {
		t.Fatalf("no listener: %v", tun.Err())
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	origin := &http.Server{Protocols: protocols, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/rpc/") {
			fmt.Fprint(w, r.Proto)
			return
		}
		if r.ProtoMajor != 2 {
			http.Error(w, r.Proto, http.StatusHTTPVersionNotSupported)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		buf := make([]byte, 64)
		for {
			n, err := r.Body.Read(buf)
			if n > 0 {
				_, _ = w.Write(buf[:n])
				w.(http.Flusher).Flush()
			}
			if err != nil {
				return
			}
		}
	})}
	go func() { _ = origin.Serve(lis) }()
	t.Cleanup(func() { _ = origin.Close() })

	var cc *http2.ClientConn
	for cc == nil {
		select {
		case c := <-registered:
			if c.index == 0 {
				cc = c.cc
			}
		case <-ctx.Done():
			t.Fatalf("no connection registered on index 0: %v", context.Cause(ctx))
		}
	}

	plain, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://relay.test/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := cc.RoundTrip(plain)
	if err != nil {
		t.Fatalf("plain request: %v", err)
	}
	proto, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(proto) != "HTTP/1.1" {
		t.Errorf("a request off the path reached the origin over %q, want HTTP/1.1", proto)
	}

	body, send := io.Pipe()
	defer send.Close()
	stream, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://relay.test/rpc/echo", body)
	if err != nil {
		t.Fatal(err)
	}
	resp, err = cc.RoundTrip(stream)
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		got, _ := io.ReadAll(resp.Body)
		t.Fatalf("the path answered %d %q, want 200 over HTTP/2", resp.StatusCode, got)
	}
	for _, line := range []string{"one\n", "two\n"} {
		if _, err := io.WriteString(send, line); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(line))
		if _, err := io.ReadFull(resp.Body, got); err != nil || string(got) != line {
			t.Fatalf("echo of %q through the tunnel = %q, %v", line, got, err)
		}
	}
}

// TestMintWaitZeroVouchesForTheHostname pins a mint wait of zero as the
// provider vouching for its hostname: URL answers at the first live
// connection, with no loop-through, though relay.test resolves nowhere. Any
// other wait keeps the loop-through, which cannot answer here, so URL comes
// back empty when the tunnel's context ends.
func TestMintWaitZeroVouchesForTheHostname(t *testing.T) {
	for wait, vouched := range map[string]bool{"0": true, "1ms": false} {
		t.Run("wait "+wait, func(t *testing.T) {
			id := uuid.New()
			var mints atomic.Int32
			_, registered := relayEdge(t, id, true, &mints)
			t.Setenv(v1.CloudflareRelayEnv, "")
			t.Setenv(v1.CloudflareMintWaitEnv, wait)

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			tun := libtunnel.New(libtunnel.Cloudflare()).WithContext(ctx)
			lis := tun.Listener()
			if lis == nil {
				t.Fatalf("no listener: %v", tun.Err())
			}
			go func() { _ = http.Serve(lis, http.NotFoundHandler()) }()
			select {
			case <-registered:
			case <-ctx.Done():
				t.Fatalf("never registered: %v", tun.Err())
			}
			if !vouched {
				// Long enough for the loop-through to be tried and fail.
				short, stop := context.WithTimeout(ctx, 2*time.Second)
				defer stop()
				go func() { <-short.Done(); cancel() }()
			}
			got := tun.URL()
			if (got != nil) != vouched {
				t.Errorf("URL() = %v with a mint wait of %s, want answered %v", got, wait, vouched)
			}
			if vouched && (got == nil || got.Host != "relay.test") {
				t.Errorf("URL() = %v, want the minted hostname", got)
			}
		})
	}
}
