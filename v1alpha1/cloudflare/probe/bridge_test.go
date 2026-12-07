package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cloudflare/cloudflared/connection"
	"github.com/cloudflare/cloudflared/tunnelrpc"
	"github.com/cloudflare/cloudflared/tunnelrpc/pogs"
	"github.com/google/uuid"
	"golang.org/x/net/http2"
	"golang.org/x/net/websocket"
)

// bridgeServer is the bridge the way tunnel.pizza runs it: a WebSocket on
// /relay whose frames are piped, unread, to upstream. Plain ws, so the test
// needs no certificate; the scheme is the only difference from the real one.
func bridgeServer(t *testing.T, upstream string) string {
	t.Helper()
	srv := httptest.NewServer(relayHandler(upstream))
	t.Cleanup(srv.Close)
	return "ws://" + srv.Listener.Addr().String() + BridgePath
}

// relayHandler is the bridge's /relay: a WebSocket whose frames are piped,
// unread, to upstream.
func relayHandler(upstream string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != BridgePath {
			http.NotFound(w, r)
			return
		}
		websocket.Server{
			Handshake: func(*websocket.Config, *http.Request) error { return nil },
			Handler: func(ws *websocket.Conn) {
				defer ws.Close()
				ws.PayloadType = websocket.BinaryFrame
				remote, err := net.Dial("tcp", upstream)
				if err != nil {
					return
				}
				defer remote.Close()
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(remote, ws); done <- struct{}{} }()
				go func() { _, _ = io.Copy(ws, remote); done <- struct{}{} }()
				<-done
			},
		}.ServeHTTP(w, r)
	})
}

// roundTrip proves bytes cross conn both ways, against an echo at the far end.
func roundTrip(t *testing.T, conn net.Conn) {
	t.Helper()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("through the bridge")); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len("through the bridge"))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != "through the bridge" {
		t.Errorf("echoed %q", got)
	}
}

// TestDialBridgeCarriesBytes pins the route itself: what is written to the
// stream dialBridge returns comes out of the bridge's upstream, and what the
// upstream answers comes back — a TLS session to the edge can ride it.
func TestDialBridgeCarriesBytes(t *testing.T) {
	bridge := bridgeServer(t, echoServer(t))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := New().WithBridge(bridge).dialBridge(ctx)
	if err != nil {
		t.Fatalf("dialBridge: %v", err)
	}
	defer conn.Close()
	roundTrip(t, conn)
}

// TestDialBridgeTrustsTheRootCAs pins that a wss bridge's host is verified
// against the prober's trust set, the one the mint and the edge use, so a
// host with no CA store of its own still reaches the bridge. The bridge's
// certificate is in that set and in no system store.
func TestDialBridgeTrustsTheRootCAs(t *testing.T) {
	srv := httptest.NewTLSServer(relayHandler(echoServer(t)))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	bridge, err := url.Parse("wss://" + srv.Listener.Addr().String() + BridgePath)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	p := New().WithRootCAs(pool)
	// This bridge alone: the default would reach tunnel.pizza.
	p.bridges = []*url.URL{bridge}
	conn, err := p.dialBridge(ctx)
	if err != nil {
		t.Fatalf("dialBridge: %v", err)
	}
	defer conn.Close()
	roundTrip(t, conn)
}

// TestDialBridgeThroughTheProxy pins that the bridge is reached the way a
// locked-down network requires: CONNECT to the bridge's host through the
// proxy the environment names, and the upgrade inside that.
func TestDialBridgeThroughTheProxy(t *testing.T) {
	bridge := bridgeServer(t, echoServer(t))
	proxy := &connectProxy{}
	proxy.start(t)
	// The bridge is on loopback, which no proxy setting ever covers, so the
	// proxy is handed over directly rather than through the environment.
	p := New().WithBridge(bridge)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	target := p.bridges[0].Host
	raw, err := dialViaProxy(ctx, &url.URL{Scheme: "http", Host: proxy.addr}, target)
	if err != nil {
		t.Fatalf("dialViaProxy: %v", err)
	}
	config, err := websocket.NewConfig(bridge, "http://"+p.bridges[0].Hostname()+"/")
	if err != nil {
		t.Fatal(err)
	}
	ws, err := websocket.NewClient(config, raw)
	if err != nil {
		t.Fatalf("upgrade through the proxy: %v", err)
	}
	defer ws.Close()
	ws.PayloadType = websocket.BinaryFrame
	roundTrip(t, ws)
}

// TestWithBridgeTakesOnlyAWebSocketURL pins the knob: a ws or wss URL with a
// host is the bridge, anything else leaves the default in place — a prober
// built on its own still has a way past a network that drops 7844.
func TestWithBridgeTakesOnlyAWebSocketURL(t *testing.T) {
	if got := New().Bridge(); got != DefaultBridge {
		t.Errorf("New().Bridge() = %q, want DefaultBridge", got)
	}
	for _, tc := range []struct{ in, want string }{
		{"wss://bridge.example/relay", "wss://bridge.example/relay"},
		{"ws://localhost:3000/relay", "ws://localhost:3000/relay"},
		{"https://tunnel.pizza/relay", DefaultBridge},
		{"", DefaultBridge},
		{"wss:///relay", DefaultBridge},
	} {
		if got := New().WithBridge(tc.in).Bridge(); got != tc.want {
			t.Errorf("WithBridge(%q).Bridge() = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestRoutesStartWhereTheLastAskEnded pins the memo: the route that answered
// goes first next time, every route is still tried, the bridge is only a
// route once named, and the edge's own addresses need no remembering.
func TestRoutesStartWhereTheLastAskEnded(t *testing.T) {
	p := New()
	if got := p.routes(); !slices.Equal(got, []route{routeDirect, routeBridge}) {
		t.Errorf("routes = %v, want direct, bridge", got)
	}
	p.remember(routeBridge)
	if got := p.routes(); !slices.Equal(got, []route{routeBridge, routeDirect}) {
		t.Errorf("routes after the bridge answered = %v, want it first", got)
	}
	p.remember(routeDirect)
	if got := p.routes(); !slices.Equal(got, []route{routeDirect, routeBridge}) {
		t.Errorf("routes after the edge answered = %v, want the default order", got)
	}
}

// TestForwardCarriesTheBridge pins how the supervisor gets the bridge: a
// loopback address it dials as if it were the edge, with each connection
// carried on through the WebSocket.
func TestForwardCarriesTheBridge(t *testing.T) {
	p := New().WithBridge(bridgeServer(t, echoServer(t)))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	local, err := p.forward(ctx, routeBridge, p.dialBridge)
	if err != nil {
		t.Fatalf("forward: %v", err)
	}
	conn, err := net.DialTimeout("tcp", local, 5*time.Second)
	if err != nil {
		t.Fatalf("dial the forwarder: %v", err)
	}
	defer conn.Close()
	roundTrip(t, conn)
}

// TestDialBridgeFallsBackToTheDefault pins the order: the bridge on the
// provider's host first, tunnel.pizza's when that one does not answer — a
// provider with no bridge of its own still gets the edge through the one
// that exists. The named bridge here refuses the upgrade; the fallback is
// stood in for by a second test bridge, so nothing real is dialed.
func TestDialBridgeFallsBackToTheDefault(t *testing.T) {
	refusing := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(refusing.Close)
	p := New().WithBridge("ws://" + refusing.Listener.Addr().String() + BridgePath)
	fallback, _ := url.Parse(bridgeServer(t, echoServer(t)))
	p.bridges[1] = fallback

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := p.dialBridge(ctx)
	if err != nil {
		t.Fatalf("dialBridge: %v", err)
	}
	defer conn.Close()
	roundTrip(t, conn)
}

// relayEdge is the edge the way relay mode reaches it, local/cloudflare's
// relay.ts in Go: a WebSocket on /relay carrying plain HTTP/2, the edge the
// HTTP/2 client. It opens the control stream and serves registerConnection on
// it, recording what each upgrade and registration named.
type relayEdge struct {
	mu        sync.Mutex
	tunnels   []string
	indexes   []byte
	tunnelIDs []uuid.UUID
}

func (e *relayEdge) RegisterConnection(_ context.Context, _ pogs.TunnelAuth, tunnelID uuid.UUID, connIndex byte, _ *pogs.ConnectionOptions) (*pogs.ConnectionDetails, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.indexes = append(e.indexes, connIndex)
	e.tunnelIDs = append(e.tunnelIDs, tunnelID)
	return &pogs.ConnectionDetails{UUID: uuid.New(), Location: "relay"}, nil
}

func (e *relayEdge) UnregisterConnection(context.Context) {}

func (e *relayEdge) UpdateLocalConfiguration(context.Context, []byte) error { return nil }

func (e *relayEdge) serve(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != BridgePath {
			http.NotFound(w, r)
			return
		}
		e.mu.Lock()
		e.tunnels = append(e.tunnels, r.URL.Query().Get("tunnel"))
		e.mu.Unlock()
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
				_ = tunnelrpc.NewRegistrationServer(e).Serve(r.Context(), stream)
			},
		}.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return "ws://" + srv.Listener.Addr().String() + BridgePath
}

// TestRelayRoutesOnlyTheBridge pins relay mode's one route: the relay, never
// the edge's own addresses, whatever answered last, and with no bridge named
// at all; and an empty relay leaving Cloudflare's routes.
func TestRelayRoutesOnlyTheBridge(t *testing.T) {
	p := New().WithRelay("wss://relay.example/relay")
	p.bridges = nil
	if got := p.routes(); !slices.Equal(got, []route{routeBridge}) {
		t.Errorf("routes = %v, want the relay alone", got)
	}
	p.remember(routeDirect)
	if got := p.routes(); !slices.Equal(got, []route{routeBridge}) {
		t.Errorf("routes after the edge answered = %v, want the relay alone", got)
	}
	if got := New().WithRelay("").routes(); !slices.Equal(got, []route{routeDirect, routeBridge}) {
		t.Errorf("routes with no relay = %v, want direct, bridge", got)
	}
}

// TestWithRelayTakesOnlyAWebSocketURL pins the knob: a ws or wss URL with a
// host is the relay, kept as given, path and query included; anything else is
// Cloudflare's edge.
func TestWithRelayTakesOnlyAWebSocketURL(t *testing.T) {
	for in, want := range map[string]string{
		"wss://tunneld.to/relay":           "wss://tunneld.to/relay",
		"wss://tunneld.to":                 "wss://tunneld.to",
		"ws://localhost:8787/relay?r=east": "ws://localhost:8787/relay?r=east",
		"https://tunneld.to/relay":         "",
		"wss:///relay":                     "",
		"":                                 "",
	} {
		if got := New().WithRelay(in).Relay(); got != want {
			t.Errorf("WithRelay(%q).Relay() = %q, want %q", in, got, want)
		}
	}
}

// TestRelayNeverFallsBackToTheDefault pins that relay mode dials only the
// relay it was named, never a bridge: those carry TLS to Cloudflare's edge,
// not plain HTTP/2 to the provider's.
func TestRelayNeverFallsBackToTheDefault(t *testing.T) {
	refusing := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(refusing.Close)
	working := bridgeServer(t, echoServer(t))
	p := New().WithBridge(working).WithRelay("ws://" + refusing.Listener.Addr().String() + BridgePath)
	fallback, _ := url.Parse(working)
	p.bridges[1] = fallback

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if conn, err := p.dialBridge(ctx); err == nil {
		conn.Close()
		t.Fatal("dialBridge in relay mode reached the fallback bridge")
	}
}

// TestRelayForwarderCarriesPlaintext pins the supervisor's path in relay
// mode: it dials the forwarder with TLSConfigs as if it were the edge, the
// forwarder terminates that TLS on loopback, and the bridge sees the bytes
// in the clear, on an upgrade to the relay's own path and query with the
// tunnel added. The forwarder's certificate is trusted by relay mode's
// configs alone.
func TestRelayForwarderCarriesPlaintext(t *testing.T) {
	const id = "5b7ef4ad-2d4f-4a8e-9a43-62d7d39c1f0b"
	tunnels := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tunnels <- r.URL.Path + "?" + r.URL.Query().Encode()
		websocket.Server{
			Handshake: func(*websocket.Config, *http.Request) error { return nil },
			Handler: func(ws *websocket.Conn) {
				defer ws.Close()
				ws.PayloadType = websocket.BinaryFrame
				got := make([]byte, len("through the bridge"))
				if _, err := io.ReadFull(ws, got); err != nil || string(got) != "through the bridge" {
					return
				}
				_, _ = ws.Write(got)
			},
		}.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	p := New().WithID(id).WithRelay("ws://" + srv.Listener.Addr().String() + "/edge?region=east")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	local, err := p.forward(ctx, routeBridge, p.dialBridge)
	if err != nil {
		t.Fatalf("forward: %v", err)
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if stranger, err := tls.DialWithDialer(dialer, "tcp", local, New().TLSConfigs()[connection.HTTP2]); err == nil {
		stranger.Close()
		t.Fatal("a prober outside relay mode trusted the forwarder")
	}
	<-tunnels
	conn, err := tls.DialWithDialer(dialer, "tcp", local, p.TLSConfigs()[connection.HTTP2])
	if err != nil {
		t.Fatalf("TLS to the forwarder with TLSConfigs: %v", err)
	}
	defer conn.Close()
	roundTrip(t, conn)
	if got, want := <-tunnels, "/edge?region=east&tunnel="+id; got != want {
		t.Errorf("upgrade to %q, want %q", got, want)
	}
}

// TestRelayProbe pins the probe against a plain-h2 edge: it reaches the edge
// through the bridge alone, with no TLS inside the WebSocket, names the
// tunnel on the upgrade, and registers on probeConnIndex.
func TestRelayProbe(t *testing.T) {
	id := uuid.New()
	edge := &relayEdge{}
	p := New().
		WithID(id.String()).
		WithAccountTag("account").
		WithSecret([]byte("secret")).
		WithRelay(edge.serve(t))

	ctx, cancel := context.WithCancelCause(context.Background())
	if err := p.Probe(ctx, cancel); err != nil {
		t.Fatalf("Probe = %v, want the edge's welcome", err)
	}
	edge.mu.Lock()
	defer edge.mu.Unlock()
	if !slices.Equal(edge.tunnels, []string{id.String()}) {
		t.Errorf("upgrades named %v, want the tunnel once", edge.tunnels)
	}
	if !slices.Equal(edge.indexes, []byte{probeConnIndex}) || !slices.Equal(edge.tunnelIDs, []uuid.UUID{id}) {
		t.Errorf("registrations = indexes %v, tunnels %v; want %d for %s", edge.indexes, edge.tunnelIDs, probeConnIndex, id)
	}
}
