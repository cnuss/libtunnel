package cloudflare

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudflare/cloudflared/connection"
	"github.com/cloudflare/cloudflared/ingress"
	v1 "github.com/cnuss/libtunnel/v1"

	"github.com/cnuss/libtunnel/v1alpha1"
	"github.com/cnuss/libtunnel/v1alpha1/cloudflare/probe"
)

// TestWithListenerRejectsMalformedSpecID pins the fail-fast contract: a spec
// whose ID is not a UUID (e.g. a corrupted LIBTUNNEL_SPEC handoff) must cancel
// the tunnel with a descriptive cause instead of registering the zero UUID
// with the edge. The provider echoes the corrupt hint back, so the ID check
// is what fails.
func TestWithListenerRejectsMalformedSpecID(t *testing.T) {
	clearSpecEnv(t)
	t.Setenv("LIBTUNNEL_SPEC", `{"backend":"cloudflare","spec":{"id":"not-a-uuid","hostname":"x.tunneld.domain","account_tag":"tag","secret":"c2VjcmV0"}}`)
	srv := echoServer(t)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	conn := v1alpha1.New(New().WithProvider(srv.URL)).WithListener(l)
	select {
	case <-conn.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("tunnel did not fail on a malformed spec id")
	}
	if err := conn.Err(); err == nil || !strings.Contains(err.Error(), "invalid tunnel id") {
		t.Errorf("Err() = %v, want an invalid tunnel id cause", err)
	}
}

// TestEnvFixesOriginSchemeKnobs pins the env-beats-code rule for the backend
// bools: LIBTUNNEL_TLS / LIBTUNNEL_HTTP2 fix the knobs at construction and
// the With* mutators become no-ops.
func TestEnvFixesOriginSchemeKnobs(t *testing.T) {
	t.Setenv(v1.TLSEnv, "true")
	t.Setenv(v1.HTTP2Env, "false")

	b := New()
	b.WithTLS(false).WithHTTP2(true) // both lose: env fixed the knobs

	if !b.tls {
		t.Error("TLS = false; want the LIBTUNNEL_TLS=true value to stick over WithTLS(false)")
	}
	if b.http2 {
		t.Error("HTTP2 = true; want the LIBTUNNEL_HTTP2=false value to stick over WithHTTP2(true)")
	}
	if err := b.envErr; err != nil {
		t.Errorf("EnvErr = %v, want nil", err)
	}
}

// TestEnvKnobsUnsetLeaveCodeInCharge pins the fallthrough: without the env
// vars the mutators work exactly as before.
func TestEnvKnobsUnsetLeaveCodeInCharge(t *testing.T) {
	t.Setenv(v1.TLSEnv, "")
	t.Setenv(v1.HTTP2Env, "")

	b := New()
	b.WithTLS(true).WithHTTP2(true)

	if !b.tls || !b.http2 {
		t.Errorf("TLS/HTTP2 = %v/%v after WithTLS(true).WithHTTP2(true) with no env, want true/true", b.tls, b.http2)
	}
}

// clearSpecEnv scrubs the credential-chain env vars so a test resolves
// exactly the channel it stages.
func clearSpecEnv(t *testing.T) {
	t.Helper()
	for _, v := range []string{v1.SpecEnv, v1.FromEnv, v1.CloudflareRecordIDEnv, v1.CloudflareIDEnv, v1.CloudflareNameEnv,
		v1.CloudflareHostnameEnv, v1.CloudflareAccountTagEnv, v1.CloudflareSecretEnv,
		v1.CloudflareProviderEnv, v1.CloudflareHeadersEnv} {
		t.Setenv(v, "")
	}
}

// TestReplayedSpecIsNotOverlaid pins the half that a replay depends on: the
// hints From sends ride the request but are never stamped back onto the
// answer, so a spec the provider substitutes arrives as the provider wrote it.
// Overlaying would hand the caller a stale id on a fresh tunnel.
func TestReplayedSpecIsNotOverlaid(t *testing.T) {
	clearSpecEnv(t)
	var seen http.Header
	srv := mintServer(t, &seen)

	// The hostname matches what the stub answers, so this exercises the
	// result rather than the substitution notice.
	replayed := &Spec{ID: "stale-id", Name: "mine", Hostname: "minted.tunneld.domain", Secret: []byte("s")}
	spec, err := From(replayed).WithProvider(srv.URL).Provider().Spec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if spec.ID == replayed.ID {
		t.Errorf("ID = %q, want the provider's own — a replayed id must not be overlaid", spec.ID)
	}
	if spec.Hostname != "minted.tunneld.domain" {
		t.Errorf("Hostname = %q, want the provider's own", spec.Hostname)
	}
	_ = seen
}

// TestSpecFieldEnvBeatsCode pins per-field precedence: the
// LIBTUNNEL__CLOUDFLARE_* variable wins over the WithX setter as the hint.
func TestSpecFieldEnvBeatsCode(t *testing.T) {
	clearSpecEnv(t)
	t.Setenv(v1.CloudflareNameEnv, "from-env")

	var seen http.Header
	srv := mintServer(t, &seen)
	b := New().WithProvider(srv.URL).WithName("from-code")
	if _, err := b.Provider().Spec(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := seen.Get("X-Name"); got != "from-env" {
		t.Errorf("X-Name = %q, want the env override", got)
	}
}

// TestSecretEnvUndecodableErrors pins loud failure for a bad secret override.
func TestSecretEnvUndecodableErrors(t *testing.T) {
	clearSpecEnv(t)
	t.Setenv(v1.CloudflareSecretEnv, "%%%not-base64%%%")

	_, err := From(&Spec{Hostname: "pinned.tunneld.domain"}).Provider().Spec(context.Background())
	if err == nil || !strings.Contains(err.Error(), v1.CloudflareSecretEnv) {
		t.Errorf("Spec err = %v, want a %s decode failure", err, v1.CloudflareSecretEnv)
	}
}

// TestProviderEnvBeatsCode pins WithProvider and its env mirror: the mint hits
// the env endpoint, not the code one (which would hang the test in retries). A
// full URL (with scheme) is honored verbatim — the escape hatch that lets the
// mint point at this mock server.
func TestProviderEnvBeatsCode(t *testing.T) {
	clearSpecEnv(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"success":true,"result":{"id":"3f1f9a3e-2f2a-4d59-a711-e57e2fc1c3a6","hostname":"minted.tunneld.domain","account_tag":"tag","secret":"c2VjcmV0"}}`)
	}))
	defer srv.Close()
	t.Setenv(v1.CloudflareProviderEnv, srv.URL)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	spec, err := New().WithProvider("http://127.0.0.1:1/nope").Provider().Spec(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Hostname != "minted.tunneld.domain" {
		t.Errorf("Hostname = %q, want the spec minted from the env endpoint", spec.Hostname)
	}
}

// mintServer returns a mock quick-tunnel endpoint that records the request
// headers it saw and mints a canned spec.
func mintServer(t *testing.T, seen *http.Header) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*seen = r.Header.Clone()
		fmt.Fprint(w, `{"success":true,"result":{"id":"3f1f9a3e-2f2a-4d59-a711-e57e2fc1c3a6","hostname":"minted.tunneld.domain","account_tag":"tag","secret":"c2VjcmV0"}}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestWithHeaderSentToMint pins WithHeader: the added header reaches the mint
// request, and the deliberate defaults (Content-Type, User-Agent) still stand.
func TestWithHeaderSentToMint(t *testing.T) {
	clearSpecEnv(t)
	var seen http.Header
	srv := mintServer(t, &seen)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := New().WithProvider(srv.URL).WithHeader("X-Opaque", "true").Provider().Spec(ctx); err != nil {
		t.Fatal(err)
	}
	if got := seen.Get("X-Opaque"); got != "true" {
		t.Errorf("X-Opaque = %q, want %q", got, "true")
	}
	if seen.Get("Content-Type") != "application/json" {
		t.Errorf("Content-Type = %q, want the default to stand", seen.Get("Content-Type"))
	}
	if got, want := seen.Get("User-Agent"), "cloudflared/"+cloudflaredVersion+" (libtunnel/"+libtunnelVersion()+"; "+agentPlatform()+")"; got != want {
		t.Errorf("User-Agent = %q, want the cloudflared default %q", got, want)
	}
}

// TestAddHeaderIsWithHeader pins the engine-contract spelling: AddHeader, which
// is how Tunnel.WithHeader reaches the backend, lands on the mint request
// exactly as WithHeader does.
func TestAddHeaderIsWithHeader(t *testing.T) {
	clearSpecEnv(t)
	var seen http.Header
	srv := mintServer(t, &seen)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	b := New().WithProvider(srv.URL)
	b.AddHeader("X-Opaque", "true")
	if _, err := b.Provider().Spec(ctx); err != nil {
		t.Fatal(err)
	}
	if got := seen.Get("X-Opaque"); got != "true" {
		t.Errorf("X-Opaque = %q, want %q", got, "true")
	}
}

// TestWithHeaderOverridesDefault pins that a caller User-Agent replaces the
// default product token, rather than adding a second value, and the libtunnel
// comment still follows it.
func TestWithHeaderOverridesDefault(t *testing.T) {
	clearSpecEnv(t)
	var seen http.Header
	srv := mintServer(t, &seen)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := New().WithProvider(srv.URL).WithHeader("User-Agent", "tush/1").Provider().Spec(ctx); err != nil {
		t.Fatal(err)
	}
	want := "tush/1 (libtunnel/" + libtunnelVersion() + "; " + agentPlatform() + ")"
	if got := seen.Values("User-Agent"); len(got) != 1 || got[0] != want {
		t.Errorf("User-Agent = %v, want exactly [%s] (caller replaces the product token)", got, want)
	}
}

// TestUserAgentNamesLibtunnelOnce pins that a product token already naming
// libtunnel (tunnel.pizza's default, or a caller's) leaves it out of the
// comment, so the header does not say it twice.
func TestUserAgentNamesLibtunnelOnce(t *testing.T) {
	clearSpecEnv(t)
	var seen http.Header
	srv := mintServer(t, &seen)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := New().WithProvider(srv.URL).WithHeader("User-Agent", "libtunnel/test").Provider().Spec(ctx); err != nil {
		t.Fatal(err)
	}
	if got, want := seen.Get("User-Agent"), "libtunnel/test ("+agentPlatform()+")"; got != want {
		t.Errorf("User-Agent = %q, want %q", got, want)
	}
}

// TestHeadersEnvBeatsCode pins the env mirror: LIBTUNNEL__CLOUDFLARE_HEADERS
// entries replace the code value per key and add new ones.
func TestHeadersEnvBeatsCode(t *testing.T) {
	clearSpecEnv(t)
	var seen http.Header
	srv := mintServer(t, &seen)
	t.Setenv(v1.CloudflareHeadersEnv, "X-Opaque=false, X-Extra=1")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := New().WithProvider(srv.URL).WithHeader("X-Opaque", "true").Provider().Spec(ctx); err != nil {
		t.Fatal(err)
	}
	if got := seen.Get("X-Opaque"); got != "false" {
		t.Errorf("X-Opaque = %q, want the env value to beat code", got)
	}
	if got := seen.Get("X-Extra"); got != "1" {
		t.Errorf("X-Extra = %q, want the env-only header added", got)
	}
}

// TestExplicitHintRejectionStaysTerminal pins that only cache-derived hints
// soften a rejection: with the hints coming from an explicit setter, a
// refusal is the API's definitive no, exactly as before #142.
func TestExplicitHintRejectionStaysTerminal(t *testing.T) {
	clearSpecEnv(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusConflict)
		fmt.Fprint(w, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := New().WithID("explicit").WithProvider(srv.URL).Provider().Spec(ctx)
	if !errors.Is(err, v1.ErrRejected) {
		t.Errorf("err = %v, want errors.Is(_, v1.ErrRejected)", err)
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("API called %d times, want 1 (explicit-hint rejection must not retry)", got)
	}
}

// TestProviderHostSynthesizesEndpoint pins the bare-host → https://host/tunnel
// synthesis and the verbatim passthrough for a scheme-carrying value.
func TestProviderHostSynthesizesEndpoint(t *testing.T) {
	if got := providerEndpoint("tunnel.pizza"); got != "https://tunnel.pizza/tunnel" {
		t.Errorf("providerEndpoint(host) = %q, want the synthesized https/…/tunnel URL", got)
	}
	if got := providerEndpoint("http://127.0.0.1:8080/tunnel"); got != "http://127.0.0.1:8080/tunnel" {
		t.Errorf("providerEndpoint(url) = %q, want it verbatim", got)
	}
}

// TestEnvKnobUnparsableFailsConnect pins loud failure: an operator override
// that can't be honored must fail the tunnel at connect, not be ignored.
func TestEnvKnobUnparsableFailsConnect(t *testing.T) {
	clearSpecEnv(t)
	t.Setenv(v1.TLSEnv, "banana")
	t.Setenv("LIBTUNNEL_SPEC", `{"backend":"cloudflare","spec":{"id":"3f1f9a3e-2f2a-4d59-a711-e57e2fc1c3a6","hostname":"x.tunneld.domain","account_tag":"tag","secret":"c2VjcmV0"}}`)
	srv := echoServer(t)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	conn := v1alpha1.New(New().WithProvider(srv.URL)).WithListener(l)
	select {
	case <-conn.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("tunnel did not fail on an unparsable LIBTUNNEL_TLS")
	}
	if err := conn.Err(); err == nil || !strings.Contains(err.Error(), v1.TLSEnv) {
		t.Errorf("Err() = %v, want a %s parse cause", err, v1.TLSEnv)
	}
}

const specJSON = `{"success":true,"result":{
	"id":"00000000-0000-0000-0000-000000000000",
	"name":"test",
	"hostname":"test.tunneld.domain",
	"account_tag":"tag",
	"secret":"c2VjcmV0"}}`

func TestQuickTunnelSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		w.Write([]byte(specJSON))
	}))
	defer srv.Close()

	spec, err := (&QuickTunnelProvider{URL: srv.URL}).Spec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if spec.Hostname != "test.tunneld.domain" {
		t.Errorf("Hostname = %q", spec.Hostname)
	}
	if string(spec.Secret) != "secret" {
		t.Errorf("Secret = %q, want base64-decoded %q", spec.Secret, "secret")
	}
}

// TestQuickTunnelReadsTheRelay pins X-Tunnel-Relay onto the spec's metadata
// as given, and its absence, a trycloudflare-style answer, leaving
// Cloudflare's edge.
func TestQuickTunnelReadsTheRelay(t *testing.T) {
	t.Setenv(v1.CloudflareRelayEnv, "")
	for name, header := range map[string]string{
		"a relay":             "wss://tunneld.to/relay",
		"a relay at its root": "wss://tunneld.to",
		"none":                "",
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if header != "" {
					w.Header().Set("X-Tunnel-Relay", header)
				}
				w.Write([]byte(specJSON))
			}))
			defer srv.Close()
			spec, err := (&QuickTunnelProvider{URL: srv.URL}).Spec(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			relay, err := relayFor(spec)
			if spec.Relay() != header || relay != header || err != nil {
				t.Errorf("spec relay %q, relayFor %q, %v; want %q", spec.Relay(), relay, err, header)
			}
		})
	}
}

// TestRelayEnvBeatsTheProvider pins precedence: LIBTUNNEL__CLOUDFLARE_RELAY
// set forces either way, a URL for that relay and "off" for Cloudflare's
// edge, whatever the provider said; unset, the provider decides; and a relay
// that is not a ws or wss URL, from either, is an error.
func TestRelayEnvBeatsTheProvider(t *testing.T) {
	for _, tc := range []struct {
		env, said, want string
		fails           bool
	}{
		{"", "wss://tunneld.to/relay", "wss://tunneld.to/relay", false},
		{"", "", "", false},
		{v1.CloudflareRelayOff, "wss://tunneld.to/relay", "", false},
		{"ws://localhost:8787/relay", "", "ws://localhost:8787/relay", false},
		{"ws://localhost:8787/relay", "wss://tunneld.to/relay", "ws://localhost:8787/relay", false},
		{"relay", "wss://tunneld.to/relay", "", true},
		{"", "https://tunneld.to/relay", "", true},
	} {
		t.Setenv(v1.CloudflareRelayEnv, tc.env)
		s := &Spec{}
		s.WithMeta(RelayKey, tc.said)
		got, err := relayFor(s)
		if got != tc.want || (err != nil) != tc.fails {
			t.Errorf("env %q, provider %q: relayFor = %q, %v; want %q, fails %v", tc.env, tc.said, got, err, tc.want, tc.fails)
		}
	}
}

// TestQuickTunnelHonorsProviderEnv pins the env mirror on the direct provider
// path: v1.CloudflareProviderEnv names the mint host for a QuickTunnelProvider
// constructed on its own, exactly as it does for one the Backend builds — the
// endpoint is synthesized from the host, and a value carrying a scheme is used
// verbatim. An explicitly set URL is the test seam and still wins.
func TestQuickTunnelHonorsProviderEnv(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/tunnel" {
			t.Errorf("path = %q, want /tunnel (synthesized from the host)", r.URL.Path)
		}
		w.Write([]byte(specJSON))
	}))
	defer srv.Close()

	// The env value carries a scheme, so it is used verbatim — minus the
	// path, which the provider appends.
	t.Setenv(v1.CloudflareProviderEnv, srv.URL+"/tunnel")
	if _, err := QuickTunnel().Spec(context.Background()); err != nil {
		t.Fatalf("Spec with %s set: %v", v1.CloudflareProviderEnv, err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("env endpoint called %d times, want 1", got)
	}

	// An explicit URL is the seam callers and tests set directly; it wins
	// over the environment.
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(specJSON))
	}))
	defer other.Close()
	if _, err := (&QuickTunnelProvider{URL: other.URL}).Spec(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := hits.Load(); got != 1 {
		t.Errorf("env endpoint called %d times after an explicit URL, want 1", got)
	}
}

func TestQuickTunnelRetriesAfter429(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Write([]byte(specJSON))
	}))
	defer srv.Close()

	spec, err := (&QuickTunnelProvider{URL: srv.URL}).Spec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("API called %d times, want 2 (one 429, one success)", got)
	}
	if spec.Hostname != "test.tunneld.domain" {
		t.Errorf("Hostname = %q", spec.Hostname)
	}
}

// TestQuickTunnelHonorsRetryAfterSeconds pins that a 429's Retry-After wins
// over the linear ramp: with Retry-After: 2, the retry waits ~2s where the
// ramp alone would have retried after 1s.
func TestQuickTunnelHonorsRetryAfterSeconds(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Write([]byte(specJSON))
	}))
	defer srv.Close()

	start := time.Now()
	if _, err := (&QuickTunnelProvider{URL: srv.URL}).Spec(context.Background()); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed < 1900*time.Millisecond {
		t.Errorf("retried after %s, want ~2s (Retry-After honored over the 1s ramp)", elapsed)
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("API called %d times, want 2", got)
	}
}

// TestQuickTunnelHonorsRetryAfterDate pins the RFC 7231 HTTP-date form of
// Retry-After: a date ~3s out delays the retry past the 1s ramp.
func TestQuickTunnelHonorsRetryAfterDate(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", time.Now().Add(3*time.Second).UTC().Format(http.TimeFormat))
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Write([]byte(specJSON))
	}))
	defer srv.Close()

	start := time.Now()
	if _, err := (&QuickTunnelProvider{URL: srv.URL}).Spec(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The date form truncates to whole seconds, so ~3s out is at least ~2s.
	if elapsed := time.Since(start); elapsed < 1500*time.Millisecond {
		t.Errorf("retried after %s, want the HTTP-date wait honored over the 1s ramp", elapsed)
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("API called %d times, want 2", got)
	}
}

func TestQuickTunnelRetriesAfterMalformedBody(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Write([]byte("<html>not json</html>"))
			return
		}
		w.Write([]byte(specJSON))
	}))
	defer srv.Close()

	if _, err := (&QuickTunnelProvider{URL: srv.URL}).Spec(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("API called %d times, want 2 (one malformed, one success)", got)
	}
}

func TestQuickTunnelRejectionIsPermanent(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Write([]byte(`{"success":false,"errors":[{"code":1003,"message":"quick tunnels disabled"}]}`))
	}))
	defer srv.Close()

	_, err := (&QuickTunnelProvider{URL: srv.URL}).Spec(context.Background())
	if !errors.Is(err, v1.ErrRejected) {
		t.Errorf("err = %v, want errors.Is(_, v1.ErrRejected)", err)
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("API called %d times, want 1 (definitive rejection must not retry)", got)
	}
}

func TestQuickTunnelHonorsContext(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`{"success":false,"errors":[{"code":1,"message":"boom"}]}`))
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	if _, err := (&QuickTunnelProvider{URL: srv.URL}).Spec(ctx); err == nil {
		t.Fatal("Spec returned nil error although the API never succeeds and ctx expired")
	}
}

func TestQuickTunnelSurfacesRateLimit(t *testing.T) {
	// A reset past the budget is reported at once; shortening the budget is
	// what keeps this a test of the message rather than of the wait.
	shortBudgets(t, 100*time.Millisecond)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	var buf strings.Builder
	log := slog.New(slog.NewTextHandler(&buf, nil))

	_, err := (&QuickTunnelProvider{URL: srv.URL, Log: log}).Spec(context.Background())
	if !errors.Is(err, v1.ErrRateLimited) {
		t.Errorf("err = %v, want errors.Is(_, v1.ErrRateLimited)", err)
	}
	if !strings.Contains(buf.String(), "quick tunnel rate limited") {
		t.Errorf("no rate-limit warning logged; log output:\n%s", buf.String())
	}
}

// TestEdgeWatcherCountsAttempts pins the count the ErrEdgeUnreachable
// bound reports: every
// Reconnecting the supervisor sends before the edge is up is one failed attempt
// to reach it, and Connected events are not attempts.
func TestEdgeWatcherCountsAttempts(t *testing.T) {
	w := newEdgeWatcher()

	if got := w.attemptCount(); got != 0 {
		t.Fatalf("initial attemptCount() = %d, want 0", got)
	}

	w.attempt(0)
	w.attempt(0)
	w.up(0)

	if got := w.attemptCount(); got != 2 {
		t.Errorf("attemptCount() = %d, want 2", got)
	}
}

// TestEdgeUnreachableWrapsSentinel pins the error a caller matches on: the
// timeout reports v1.ErrEdgeUnreachable, and carries cloudflared's own
// diagnosis of a blocked egress port — which cloudflared logs at a level the
// tunnel's default logger discards.
func TestEdgeUnreachableWrapsSentinel(t *testing.T) {
	err := fmt.Errorf("%w: no connection after %d attempts in %s: %s",
		v1.ErrEdgeUnreachable, 3, v1.Budget(v1.ErrEdgeUnreachable), edgeBlockedHint)

	if !errors.Is(err, v1.ErrEdgeUnreachable) {
		t.Errorf("errors.Is(err, ErrEdgeUnreachable) = false, want true")
	}
	if !strings.Contains(err.Error(), "egress") {
		t.Errorf("Err() = %q, want the hint carried", err)
	}
}

// shortBudgets swaps the retry budgets for millisecond ones so a test can
// drive a loop to expiry without sleeping through the real 45 seconds. The
// seam is the package var, following the URL seam these tests already use.
func shortBudgets(t *testing.T, d time.Duration) {
	t.Helper()
	prev := budget
	budget = func(err error) time.Duration {
		if prev(err) == 0 {
			return 0
		}
		return d
	}
	t.Cleanup(func() { budget = prev })
}

// TestQuickTunnelUnreachableExpiresBudget pins the fix for #162 on the
// retryable side: a provider that never recovers stops looking like a slow
// one, and says so through a class with the cause still in the chain.
func TestQuickTunnelUnreachableExpiresBudget(t *testing.T) {
	shortBudgets(t, 100*time.Millisecond)

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, `{"success":false,"errors":[{"code":1,"message":"boom"}]}`)
	}))
	defer srv.Close()

	// context.Background(): the budget is the only way out, which is the
	// case the issue reported as unfixable from outside the library.
	_, err := (&QuickTunnelProvider{URL: srv.URL}).Spec(context.Background())
	if !errors.Is(err, v1.ErrProviderUnreachable) {
		t.Fatalf("err = %v, want errors.Is(_, v1.ErrProviderUnreachable)", err)
	}
	if !errors.Is(err, v1.ErrFailed) {
		t.Errorf("err = %v, want errors.Is(_, v1.ErrFailed)", err)
	}
	if !strings.Contains(err.Error(), "boom") {
		t.Errorf("err = %v, want the last cause still in the message", err)
	}
	if got := calls.Load(); got < 2 {
		t.Errorf("API called %d times, want at least 2 (the budget must allow a retry)", got)
	}
}

// TestQuickTunnelCertificateFailsImmediately pins the non-retryable side: the
// x509 failure from the issue report returns on the first attempt rather than
// burning a budget on a condition no retry can change.
func TestQuickTunnelCertificateFailsImmediately(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		fmt.Fprint(w, specJSON)
	}))
	defer srv.Close()

	// The provider builds its own client, which has no reason to trust
	// httptest's throwaway CA — exactly a container with no CA bundle.
	_, err := (&QuickTunnelProvider{URL: srv.URL}).Spec(context.Background())
	if !errors.Is(err, v1.ErrCertificate) {
		t.Fatalf("err = %v, want errors.Is(_, v1.ErrCertificate)", err)
	}
	if got := calls.Load(); got != 0 {
		t.Errorf("handler reached %d times, want 0 (the handshake must fail first)", got)
	}
}

// TestQuickTunnelLongResetFailsImmediately pins that a throttle outlasting its
// own budget is reported rather than slept on: the caller can act on the reset
// now, where waiting it out would just relocate the hang.
func TestQuickTunnelLongResetFailsImmediately(t *testing.T) {
	shortBudgets(t, 100*time.Millisecond)

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	start := time.Now()
	_, err := (&QuickTunnelProvider{URL: srv.URL}).Spec(context.Background())
	if !errors.Is(err, v1.ErrRateLimited) {
		t.Fatalf("err = %v, want errors.Is(_, v1.ErrRateLimited)", err)
	}
	if !strings.Contains(err.Error(), "resets in") {
		t.Errorf("err = %v, want the advertised reset in the message", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("returned after %s, want immediately (the 120s reset must not be waited out)", elapsed)
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("API called %d times, want 1", got)
	}
}

// TestReplayFallsBackWhenProviderUnreachable pins the offline path: a complete
// credential set still starts a process that cannot reach the mint, the way it
// did before the reclaim check existed. A dead spec then fails at the edge,
// which is the backstop, rather than failing to start at all.
func TestReplayFallsBackWhenProviderUnreachable(t *testing.T) {
	clearSpecEnv(t)
	shortBudgets(t, 50*time.Millisecond)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close() // nothing is listening now, so the mint is refused

	replayed := &Spec{ID: "id", Name: "mine", Hostname: "offline.tunneld.domain", AccountTag: "tag", Secret: []byte("s")}
	spec, err := From(replayed).WithProvider("http://" + addr).Provider().Spec(context.Background())
	if err != nil {
		t.Fatalf("Spec() = %v, want the replayed spec when the provider cannot be reached", err)
	}
	if spec.Hostname != replayed.Hostname || spec.ID != replayed.ID {
		t.Errorf("spec = %+v, want the replayed one verbatim", spec)
	}
}

// TestReplayAdoptsASubstitutedHostname pins #175: the mint has already run by
// the time the hostname is compared, so a real tunnel exists. Refusing it
// strands that tunnel and forces the caller to mint a second one for the same
// new hostname it was being handed.
func TestReplayAdoptsASubstitutedHostname(t *testing.T) {
	clearSpecEnv(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		fmt.Fprint(w, `{"success":true,"result":{"id":"fresh","hostname":"substitute.tunneld.domain","account_tag":"tag","secret":"c2VjcmV0"}}`)
	}))
	defer srv.Close()

	var buf strings.Builder
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	replayed := &Spec{Name: "mine", Hostname: "gone.tunneld.domain", Secret: []byte("s")}
	b := From(replayed).WithProvider(srv.URL)
	prov := b.Provider()
	if pl, ok := prov.(v1alpha1.LoggerSetter); ok {
		pl.SetLogger(log)
	}
	spec, err := prov.Spec(context.Background())
	if err != nil {
		t.Fatalf("Spec() = %v, want the substitute adopted", err)
	}
	if spec.Hostname != "substitute.tunneld.domain" {
		t.Errorf("Hostname = %q, want the one the provider minted", spec.Hostname)
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("API called %d times, want 1 — a second mint is the bug", got)
	}
	if !strings.Contains(buf.String(), "gone.tunneld.domain") {
		t.Errorf("the hostname change was not reported; log:\n%s", buf.String())
	}
}

// TestReplayAcceptsAReplacedTunnel pins the row that must NOT be an error: the
// provider reclaims by name, so a reaped tunnel comes back as a fresh one
// behind the same hostname. The identity a caller serves on survived, and only
// the id moved.
func TestReplayAcceptsAReplacedTunnel(t *testing.T) {
	clearSpecEnv(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"success":true,"result":{"id":"replacement","hostname":"kept.tunneld.domain","account_tag":"tag","secret":"c2VjcmV0"}}`)
	}))
	defer srv.Close()

	replayed := &Spec{ID: "reaped", Name: "mine", Hostname: "kept.tunneld.domain", Secret: []byte("s")}
	spec, err := From(replayed).WithProvider(srv.URL).Provider().Spec(context.Background())
	if err != nil {
		t.Fatalf("Spec() = %v, want the replacement accepted", err)
	}
	if spec.ID != "replacement" {
		t.Errorf("ID = %q, want the provider's replacement", spec.ID)
	}
	if spec.Hostname != replayed.Hostname {
		t.Errorf("Hostname = %q, want it kept", spec.Hostname)
	}
}

// TestPartialIDDoesNotOverwriteResolvedSpec pins that a resolved spec keeps the
// id whatever resolved it assigned. Overwriting it produces a spec whose id is
// not its tunnel's, which is then what LIBTUNNEL_SPEC exports for a caller to
// store and replay.
func TestPartialIDDoesNotOverwriteResolvedSpec(t *testing.T) {
	clearSpecEnv(t)
	var seen http.Header
	srv := mintServer(t, &seen)

	spec, err := New().WithID("stale").WithProvider(srv.URL).Provider().Spec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if spec.ID == "stale" {
		t.Errorf("ID = %q, want the id the mint assigned", spec.ID)
	}
}

// TestRecordIDResumesAHostname pins the identity a replay sends. Without it
// the provider mints a fresh record and tunnel, so a retry that drops it costs
// a tunnel per attempt.
func TestRecordIDResumesAHostname(t *testing.T) {
	clearSpecEnv(t)
	var seen http.Header
	srv := mintServer(t, &seen)

	replayed := &Spec{Hostname: "minted.tunneld.domain"}
	replayed.WithMeta(RecordIDKey, "rec-1")
	if _, err := From(replayed).WithProvider(srv.URL).Provider().Spec(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := seen.Get("X-Record-Id"); got != "rec-1" {
		t.Errorf("X-Record-Id = %q, want the replayed record", got)
	}
}

// TestFreshMintSendsNoRecord pins the other half: with nothing to resume, the
// request carries no record and the provider mints.
func TestFreshMintSendsNoRecord(t *testing.T) {
	clearSpecEnv(t)
	var seen http.Header
	srv := mintServer(t, &seen)

	if _, err := New().WithProvider(srv.URL).Provider().Spec(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := seen.Values("X-Record-Id"); len(got) != 0 {
		t.Errorf("X-Record-Id = %v, want none", got)
	}
}

// TestRecordIDIsStoredOnTheSpec pins that the record round-trips: it comes off
// the response and onto the spec, which is what Serialize and LIBTUNNEL_SPEC
// carry, so the next process can resume with it.
func TestRecordIDIsStoredOnTheSpec(t *testing.T) {
	clearSpecEnv(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Record-Id", "rec-from-server")
		fmt.Fprint(w, `{"success":true,"result":{"id":"t1","hostname":"minted.tunneld.domain","account_tag":"tag","secret":"c2VjcmV0"}}`)
	}))
	defer srv.Close()

	spec, err := New().WithProvider(srv.URL).Provider().Spec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if spec.RecordID() != "rec-from-server" {
		t.Errorf("RecordID = %q, want the one the provider returned", spec.RecordID())
	}
	if !strings.Contains(spec.Serialize(), "rec-from-server") {
		t.Errorf("Serialize() dropped the record: %s", spec.Serialize())
	}
}

// TestThrottledSpecWaitsForResolution pins the new contract's common case: a
// 429 carrying success:true is a complete spec whose hostname does not resolve
// yet, not a rate limit. Resuming the record is idempotent, so the wait costs
// no extra tunnel — and the retry must carry the record or it would mint one.
func TestThrottledSpecWaitsForResolution(t *testing.T) {
	clearSpecEnv(t)
	var calls atomic.Int32
	var resumed atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if r.Header.Get("X-Record-Id") == "rec-1" {
			resumed.Add(1)
		}
		w.Header().Set("X-Record-Id", "rec-1")
		if n == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
		}
		fmt.Fprint(w, `{"success":true,"result":{"id":"t1","hostname":"settled.tunneld.domain","account_tag":"tag","secret":"c2VjcmV0"}}`)
	}))
	defer srv.Close()

	spec, err := New().WithProvider(srv.URL).Provider().Spec(context.Background())
	if err != nil {
		t.Fatalf("Spec() = %v, want the settled spec", err)
	}
	if spec.Hostname != "settled.tunneld.domain" {
		t.Errorf("Hostname = %q", spec.Hostname)
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("API called %d times, want 2 (one unresolved, one settled)", got)
	}
	if got := resumed.Load(); got != 1 {
		t.Errorf("the retry resumed the record %d times, want 1 — without it the provider mints again", got)
	}
}

// TestThrottledFailureIsRetryable pins that a 429 carrying success:false is the
// provider's own failure with the wait it wants, not a refusal: the old
// success:false path made it terminal, which would strand a transient one.
func TestThrottledFailureIsRetryable(t *testing.T) {
	clearSpecEnv(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(w, `{"success":false,"errors":[{"code":1002,"message":"tunnel create failed"}]}`)
			return
		}
		fmt.Fprint(w, specJSON)
	}))
	defer srv.Close()

	if _, err := New().WithProvider(srv.URL).Provider().Spec(context.Background()); err != nil {
		t.Fatalf("Spec() = %v, want the retry to succeed", err)
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("API called %d times, want 2", got)
	}
}

// TestSettleBudgetKeepsTheMintedSpec pins that a hostname which never confirms
// costs latency, not a tunnel. The provider answered with a complete spec on
// every attempt; discarding it at the budget would strand that tunnel and make
// the caller mint a second one for a hostname it already holds.
func TestSettleBudgetKeepsTheMintedSpec(t *testing.T) {
	clearSpecEnv(t)
	// Over the advertised Retry-After, so the budget expiring is what ends the
	// loop rather than the provider asking for longer than it.
	shortBudgets(t, 1500*time.Millisecond)

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("X-Record-Id", "rec-slow")
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprint(w, `{"success":true,"result":{"id":"t1","hostname":"slow.tunneld.domain","account_tag":"tag","secret":"c2VjcmV0"}}`)
	}))
	defer srv.Close()

	spec, err := New().WithProvider(srv.URL).Provider().Spec(context.Background())
	if err != nil {
		t.Fatalf("Spec() = %v, want the minted spec rather than a failure", err)
	}
	if spec.Hostname != "slow.tunneld.domain" {
		t.Errorf("Hostname = %q", spec.Hostname)
	}
	if spec.RecordID() != "rec-slow" {
		t.Errorf("RecordID = %q, want it carried so the caller can resume", spec.RecordID())
	}
	if got := calls.Load(); got < 2 {
		t.Errorf("API called %d times, want the budget to allow at least one retry", got)
	}
}

// TestNoSpecStillFails pins the other side: a provider that never produced a
// spec has nothing to hand back, so the budget expiring is a real failure.
func TestNoSpecStillFails(t *testing.T) {
	clearSpecEnv(t)
	shortBudgets(t, 100*time.Millisecond)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprint(w, `{"success":false,"errors":[{"code":1001,"message":"record create failed"}]}`)
	}))
	defer srv.Close()

	if _, err := New().WithProvider(srv.URL).Provider().Spec(context.Background()); !errors.Is(err, v1.ErrRateLimited) {
		t.Fatalf("err = %v, want errors.Is(_, ErrRateLimited)", err)
	}
}

// recorder is an emitter that keeps what it was told.
type recorder struct {
	mu     sync.Mutex
	events []v1.Event
}

func (r *recorder) Emit(e v1.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *recorder) kinds() []v1.EventKind {
	r.mu.Lock()
	defer r.mu.Unlock()
	return kinds(r.events)
}

// TestIngressAnswersOnlyItsLoop pins the whole reason the loop-through is
// acceptable: the tunnel's own path is answered 204 by cloudflared and never
// reaches the origin, while any other path — a neighbour of it included — is
// the origin's, and an https origin keeps its scheme.
func TestIngressAnswersOnlyItsLoop(t *testing.T) {
	const loop = loopPrefix + "0123abcd"
	ing, err := ingressFor("https://127.0.0.1:8443", loop, false, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, want string
	}{
		{loop, "http_status:204"},
		{loop + "x", "https://127.0.0.1:8443"},
		{loopPrefix + "other", "https://127.0.0.1:8443"},
		{"/", "https://127.0.0.1:8443"},
		{"/.well-known/libtunnelx0123abcd", "https://127.0.0.1:8443"},
	} {
		rule, _ := ing.FindMatchingRule("demo.tunneld.domain", tc.path)
		if got := rule.Service.String(); got != tc.want {
			t.Errorf("%s goes to %s, want %s", tc.path, got, tc.want)
		}
	}
}

// TestIngressSendsItsH2CPathOverH2C pins WithH2CPath's rule: a request under
// the prefix, and only under it, goes to the origin through libtunnel's
// HTTP/2 transport, the loop still first; an https origin, or no prefix,
// leaves every request to cloudflared's own service.
func TestIngressSendsItsH2CPathOverH2C(t *testing.T) {
	const loop = loopPrefix + "0123abcd"
	const prefix = "/_tunneld/tunneld.hooks.v1.HooksService/"
	ing, err := ingressFor("http://127.0.0.1:8080", loop, false, prefix)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path string
		h2c  bool
	}{
		{prefix + "Exec", true},
		{prefix + "Run", true},
		{"/_tunneld/mcp", false},
		{"/_tunneld/tunneld.hooks.v1.HooksServicex/Exec", false},
		{"/x" + prefix + "Exec", false},
		{"/", false},
	} {
		rule, _ := ing.FindMatchingRule("demo.tunneld.domain", tc.path)
		_, h2c := rule.Service.(ingress.MockOriginHTTPService)
		if h2c != tc.h2c {
			t.Errorf("%s over h2c: %v, want %v (%s)", tc.path, h2c, tc.h2c, rule.Service)
		}
	}
	if rule, _ := ing.FindMatchingRule("demo.tunneld.domain", loop); rule.Service.String() != "http_status:204" {
		t.Errorf("the loop goes to %s, want cloudflared's 204", rule.Service)
	}
	for _, service := range []string{"https://127.0.0.1:8443"} {
		ing, err := ingressFor(service, loop, false, prefix)
		if err != nil {
			t.Fatal(err)
		}
		if rule, _ := ing.FindMatchingRule("demo.tunneld.domain", prefix+"Exec"); rule.Service.String() != service {
			t.Errorf("an %s origin sends %sExec to %s, want its own service", service, prefix, rule.Service)
		}
	}
}

// TestH2COriginIsFullDuplexHTTP2 pins the transport the rule carries: the
// origin sees HTTP/2, the request's URL rewritten to it, and the request
// body still being written while the response is read, which a two-way
// stream needs.
func TestH2COriginIsFullDuplexHTTP2(t *testing.T) {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	}))
	origin.Config.Protocols = protocols
	origin.Start()
	t.Cleanup(origin.Close)
	u, _ := url.Parse(origin.URL)

	body, send := io.Pipe()
	defer send.Close()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://demo.tunneld.domain/stream", body)
	resp, err := newH2COrigin(u).RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 {
		t.Fatalf("origin answered %d over %s, want 200 over HTTP/2", resp.StatusCode, resp.Proto)
	}
	// Each line comes back before the next is sent: the stream runs both
	// ways at once.
	for _, line := range []string{"one\n", "two\n"} {
		if _, err := io.WriteString(send, line); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(line))
		if _, err := io.ReadFull(resp.Body, got); err != nil || string(got) != line {
			t.Fatalf("echo of %q = %q, %v", line, got, err)
		}
	}
}

// TestEstablishRidesOutTheEdge pins the loop against what the edge does
// before the route is live: it answers in cloudflared's place. Two of those,
// then the ingress's own 204, and the event fires once.
func TestEstablishRidesOutTheEdge(t *testing.T) {
	var hits atomic.Int32
	edge := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) <= 2 {
			// Cloudflare's own page for a tunnel it cannot route yet.
			w.WriteHeader(530)
			fmt.Fprint(w, "<html>error code: 1033</html>")
			return
		}
		// What the tunnel's own ingress answers for its loop path.
		w.WriteHeader(http.StatusNoContent)
	}))
	defer edge.Close()

	b := New()
	b.establishInterval = 10 * time.Millisecond
	rec := &recorder{}
	log := slog.New(slog.DiscardHandler)

	b.establish(context.Background(), rec, edge.Client(), edge.URL+loopPrefix+"n", log)

	if got := rec.kinds(); len(got) != 1 || got[0] != v1.EventEstablished {
		t.Fatalf("events %v, want exactly [established]", got)
	}
	if got := hits.Load(); got != 3 {
		t.Errorf("edge saw %d requests, want 3: two refused, one through", got)
	}
}

// TestEdgeWatcherTransitions pins what the events mean: the set of live
// connections going from none to some (alive — verify routing again), to
// all (full — Connected), and back to none (empty — Disconnected). Each is
// reported on the registration or drop that makes the transition and on
// nothing else: not a registration short of full, not a drop that leaves
// others up, not a serve attempt ending that never registered.
func TestEdgeWatcherTransitions(t *testing.T) {
	w := newEdgeWatcher()

	alive, full := w.up(0)
	if !alive || full {
		t.Fatalf("up(0) = alive %v full %v, want the first live connection and not full", alive, full)
	}
	alive, full = w.up(1)
	if alive || !full {
		t.Fatalf("up(1) = alive %v full %v, want full and not alive again", alive, full)
	}
	if got := w.liveCount(); got != haConnections {
		t.Errorf("liveCount = %d, want %d", got, haConnections)
	}
	if alive, full = w.up(1); alive || full {
		t.Error("up(1) on a full set reported a transition")
	}

	if w.disconnect(0) {
		t.Error("disconnect(0) with 1 still up reported empty")
	}
	// One back while the other held: routing never lapsed, nothing to verify.
	if alive, full = w.up(0); alive || !full {
		t.Errorf("up(0) refilling the set = alive %v full %v, want full only", alive, full)
	}

	if w.disconnect(0) {
		t.Error("disconnect(0) with 1 still up reported empty")
	}
	if !w.disconnect(1) {
		t.Error("disconnect(1) as the last one up did not report empty")
	}
	if w.disconnect(1) {
		t.Error("disconnect(1) on an already-empty set reported empty again")
	}
	if w.disconnect(7) {
		t.Error("disconnect of an index that never registered reported empty")
	}

	// After a full outage the first one back is alive again — routing has
	// to be verified over — and the set refilling is Connected again.
	if alive, full = w.up(0); !alive || full {
		t.Errorf("up(0) after an outage = alive %v full %v, want alive only", alive, full)
	}
	if alive, full = w.up(1); alive || !full {
		t.Errorf("up(1) after an outage = alive %v full %v, want full only", alive, full)
	}
}

// TestEdgeWatcherCountsDisconnects pins what the count means. The supervisor
// defers Disconnected around each serve attempt, so it fires whether or not
// that attempt connected — the number is serve attempts that ended, not live
// connections lost, which is why it cannot stand in for a refusal.
func TestEdgeWatcherCountsDisconnects(t *testing.T) {
	w := newEdgeWatcher()
	if got := w.disconnectCount(); got != 0 {
		t.Errorf("disconnects = %d, want 0", got)
	}
	w.disconnect(0)
	w.disconnect(0)
	if got := w.disconnectCount(); got != 2 {
		t.Errorf("disconnects = %d, want 2", got)
	}
	if got := w.attemptCount(); got != 0 {
		t.Errorf("attempts = %d, want disconnects not to be counted as attempts", got)
	}
}

func kinds(events []v1.Event) []v1.EventKind {
	out := make([]v1.EventKind, len(events))
	for i, e := range events {
		out[i] = e.Kind
	}
	return out
}

// TestEdgeEventNames pins the log rendering, including that an event this
// build does not know is reported as itself rather than guessed at.
func TestEdgeEventNames(t *testing.T) {
	for _, tc := range []struct {
		status connection.Status
		want   string
	}{
		{connection.Connected, "connected"},
		{connection.Disconnected, "disconnected"},
		{connection.Reconnecting, "reconnecting"},
		{connection.RegisteringTunnel, "registering"},
		{connection.Unregistering, "unregistering"},
		{connection.SetURL, "set-url"},
		{connection.Status(99), "status(99)"},
	} {
		if got := edgeEventName(tc.status); got != tc.want {
			t.Errorf("edgeEventName(%d) = %q, want %q", tc.status, got, tc.want)
		}
	}
}

// TestEdgeEventLogOmitsUnsetFields pins #184: only Connected carries a
// protocol, and connection.HTTP2 is the zero value, so logging it
// unconditionally reported http2 for every event on a QUIC tunnel.
func TestEdgeEventLogOmitsUnsetFields(t *testing.T) {
	var buf strings.Builder
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	// The zero Event is what Disconnected and Reconnecting look like: no
	// protocol, no location, no address.
	var zero connection.Event
	if zero.Protocol != connection.HTTP2 {
		t.Fatalf("unset Protocol = %v, want it to be HTTP2 — the bug depends on that", zero.Protocol)
	}

	log.Debug("edge event", "event", edgeEventName(connection.Disconnected), "connIndex", zero.Index)
	if strings.Contains(buf.String(), "protocol=") {
		t.Errorf("a disconnected event named a protocol it does not carry: %s", buf.String())
	}
}

// TestTokenStaysWithOwnProvider pins where a token may go: it is a credential
// for tunnel.pizza, so a mint aimed anywhere else — trycloudflare, a
// caller's own endpoint — sends none, from code or from the environment.
// An explicit Authorization header still goes (TestWithHeaderBeatsWithToken).
func TestTokenStaysWithOwnProvider(t *testing.T) {
	clearSpecEnv(t)
	var seen http.Header
	srv := mintServer(t, &seen)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := New().WithProvider(srv.URL).WithToken("s3cret").Provider().Spec(ctx); err != nil {
		t.Fatal(err)
	}
	if got := seen.Values("Authorization"); len(got) != 0 {
		t.Errorf("Authorization = %v to a third-party endpoint, want none", got)
	}

	t.Setenv(v1.TokenEnv, "from-env")
	if _, err := (&QuickTunnelProvider{URL: srv.URL}).Spec(ctx); err != nil {
		t.Fatal(err)
	}
	if got := seen.Values("Authorization"); len(got) != 0 {
		t.Errorf("Authorization = %v from the env to a third-party endpoint, want none", got)
	}
}

// TestMintWaitOffOwnProvider pins the head start a hostname minted anywhere
// but tunnel.pizza gets: the mint waits LIBTUNNEL__CLOUDFLARE_MINT_WAIT before
// handing it back, and a value that doesn't parse fails the mint.
func TestMintWaitOffOwnProvider(t *testing.T) {
	clearSpecEnv(t)
	var seen http.Header
	srv := mintServer(t, &seen)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	t.Setenv(v1.CloudflareMintWaitEnv, "300ms")
	start := time.Now()
	if _, err := (&QuickTunnelProvider{URL: srv.URL}).Spec(ctx); err != nil {
		t.Fatal(err)
	}
	if got := time.Since(start); got < 300*time.Millisecond {
		t.Errorf("mint returned after %v, want it to wait at least 300ms", got)
	}

	t.Setenv(v1.CloudflareMintWaitEnv, "soon")
	if _, err := (&QuickTunnelProvider{URL: srv.URL}).Spec(ctx); err == nil || !strings.Contains(err.Error(), v1.CloudflareMintWaitEnv) {
		t.Errorf("err = %v, want an unparsable %s to fail the mint", err, v1.CloudflareMintWaitEnv)
	}
}

// TestWithHeaderBeatsWithToken pins that an explicit Authorization header,
// from code or the env mirror, is sent as the only value wherever the mint is
// aimed — the token beside it is a default the header replaces, and off
// tunnel.pizza is not sent at all.
func TestWithHeaderBeatsWithToken(t *testing.T) {
	clearSpecEnv(t)
	var seen http.Header
	srv := mintServer(t, &seen)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	b := New().WithProvider(srv.URL).WithHeader("Authorization", "Bearer x")
	if _, err := b.WithToken("s3cret").Provider().Spec(ctx); err != nil {
		t.Fatal(err)
	}
	if got := seen.Values("Authorization"); len(got) != 1 || got[0] != "Bearer x" {
		t.Errorf("Authorization = %v, want exactly [Bearer x]", got)
	}

	t.Setenv(v1.CloudflareHeadersEnv, "Authorization=Bearer env")
	if _, err := New().WithProvider(srv.URL).WithToken("s3cret").Provider().Spec(ctx); err != nil {
		t.Fatal(err)
	}
	if got := seen.Values("Authorization"); len(got) != 1 || got[0] != "Bearer env" {
		t.Errorf("Authorization = %v, want exactly [Bearer env]", got)
	}
}

// TestEstablishKeepsTryingUntilCanceled pins that verification has no budget
// of its own: an edge that never routes is probed until the context ends,
// which is the caller's WithContext to bound.
func TestEstablishKeepsTryingUntilCanceled(t *testing.T) {
	var hits atomic.Int32
	edge := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(530)
	}))
	defer edge.Close()

	b := New()
	b.establishInterval = 10 * time.Millisecond
	rec := &recorder{}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	b.establish(ctx, rec, edge.Client(), edge.URL+loopPrefix+"n", slog.New(slog.DiscardHandler))
	if ctx.Err() == nil {
		t.Error("establish returned before its context ended")
	}
	if got := hits.Load(); got < 10 {
		t.Errorf("edge saw %d requests in 300ms at a 10ms interval; want it probed until the context ended", got)
	}
	if got := rec.kinds(); len(got) != 0 {
		t.Errorf("events %v, want none from an edge that never routed", got)
	}
}

// TestBridgeForFollowsTheMintEndpoint pins where the bridge lives: the same
// host and port as the mint, the scheme's WebSocket counterpart, the bridge
// path — and nothing for an endpoint that is not a URL.
func TestBridgeForFollowsTheMintEndpoint(t *testing.T) {
	for _, tc := range []struct{ endpoint, want string }{
		{"https://tunnel.pizza/tunnel", "wss://tunnel.pizza/relay"},
		{"http://localhost:3000/tunnel", "ws://localhost:3000/relay"},
		{"https://mint.example:8443/tunnel?x=1", "wss://mint.example:8443/relay"},
		{"tunnel.pizza", ""},
		{"", ""},
	} {
		if got := bridgeFor(tc.endpoint); got != tc.want {
			t.Errorf("bridgeFor(%q) = %q, want %q", tc.endpoint, got, tc.want)
		}
	}
}

// TestProviderNamesTheBridgeOnTheMintHost pins that the bridge follows the
// mint endpoint, default included: the default is applied lazily by the
// mint, and a bridge derived from the empty string is no bridge at all.
func TestProviderNamesTheBridgeOnTheMintHost(t *testing.T) {
	clearSpecEnv(t)
	b := New()
	b.Provider()
	if got := b.prober.Bridge(); got != "wss://tunnel.pizza/relay" {
		t.Errorf("default bridge = %q, want wss://tunnel.pizza/relay", got)
	}
	b = New().WithProvider("http://localhost:3000/tunnel")
	b.Provider()
	if got := b.prober.Bridge(); got != "ws://localhost:3000/relay" {
		t.Errorf("bridge for a local provider = %q, want ws://localhost:3000/relay", got)
	}
}

// TestMessagesRideTheMintWithoutACode pins #239's filter, and that it is the
// whole of it: a successful mint's errors entries without a code are the
// provider's messages of the day, kept on the spec as sent, unread; an
// entry with a code is a failure's, as ever, and a failure's entry without
// one is repeated without a made-up "0:".
func TestMessagesRideTheMintWithoutACode(t *testing.T) {
	clearSpecEnv(t)
	const motd = "data:text/markdown;base64,PiBbIXdhcm5pbmddIHB1YmxpYw=="
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"success":true,"result":{"id":"3f1f9a3e-2f2a-4d59-a711-e57e2fc1c3a6","hostname":"minted.tunneld.domain","account_tag":"tag","secret":"c2VjcmV0"},"errors":[{"message":%q},{"message":"second"}]}`, motd)
	}))
	t.Cleanup(srv.Close)

	spec, err := New().WithProvider(srv.URL).Provider().Spec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := spec.Messages(); len(got) != 2 || got[0] != motd || got[1] != "second" {
		t.Errorf("Messages = %q, want both, as sent, in order", got)
	}

	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"success":false,"errors":[{"code":1002,"message":"no"},{"message":"and this"}]}`)
	}))
	t.Cleanup(failing.Close)
	_, err = New().WithProvider(failing.URL).Provider().Spec(context.Background())
	if err == nil || !strings.Contains(err.Error(), "1002: no; and this") {
		t.Errorf("failure = %v, want the coded entry with its code and the other as is", err)
	}
}

// TestMintKeepsEveryResponseHeader pins that a successful mint's response
// headers ride the spec unfiltered: the provider's own (X-Record-Id, which
// still lands in metadata as before, and X-Www-Authenticate), the server's
// (Content-Type, Date), and every value of one sent twice, in order. They
// survive the envelope, which is how a replay reads them back.
func TestMintKeepsEveryResponseHeader(t *testing.T) {
	clearSpecEnv(t)
	const challenge = `Basic realm="minted.tunneld.domain", pw="$pbkdf2-sha256$i=600000$c2FsdA$aGFzaA"`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Record-Id", "rec-9")
		w.Header().Set("X-Www-Authenticate", challenge)
		w.Header().Add("Set-Cookie", "a=1")
		w.Header().Add("Set-Cookie", "b=2")
		fmt.Fprint(w, `{"success":true,"result":{"id":"3f1f9a3e-2f2a-4d59-a711-e57e2fc1c3a6","hostname":"minted.tunneld.domain","account_tag":"tag","secret":"c2VjcmV0"}}`)
	}))
	t.Cleanup(srv.Close)

	spec, err := New().WithProvider(srv.URL).Provider().Spec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	h := spec.Headers()
	if h.Get("X-Record-Id") != "rec-9" || h.Get("X-Www-Authenticate") != challenge {
		t.Errorf("provider headers = %v, want X-Record-Id and X-Www-Authenticate as sent", h)
	}
	if h.Get("Content-Type") == "" || h.Get("Date") == "" {
		t.Errorf("headers = %v, want the server's own too: nothing is filtered", h)
	}
	if got := h.Values("Set-Cookie"); !reflect.DeepEqual(got, []string{"a=1", "b=2"}) {
		t.Errorf("Set-Cookie = %q, want both, in order", got)
	}
	if spec.RecordID() != "rec-9" {
		t.Errorf("RecordID = %q, want rec-9: the record's own carrier is unchanged", spec.RecordID())
	}

	// Offline, the way TestReplayFallsBackWhenProviderUnreachable does it: a
	// listener closed before the mint, so the replay is handed back verbatim.
	shortBudgets(t, 50*time.Millisecond)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	replayed, err := From(spec).WithProvider("http://" + addr).Provider().Spec(context.Background())
	if err != nil {
		t.Fatalf("offline replay: %v", err)
	}
	if !reflect.DeepEqual(replayed.Headers(), h) {
		t.Errorf("headers after an offline replay = %v, want %v", replayed.Headers(), h)
	}
}

// TestMintHeadersAreTheAnsweringResponses pins that a mint which retries
// keeps the headers of the response that produced its spec, not those of a
// throttle before it, and not a merge of the two.
func TestMintHeadersAreTheAnsweringResponses(t *testing.T) {
	clearSpecEnv(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("X-Attempt", "throttled")
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Header().Set("X-Attempt", "answered")
		fmt.Fprint(w, `{"success":true,"result":{"id":"3f1f9a3e-2f2a-4d59-a711-e57e2fc1c3a6","hostname":"minted.tunneld.domain","account_tag":"tag","secret":"c2VjcmV0"}}`)
	}))
	t.Cleanup(srv.Close)

	spec, err := New().WithProvider(srv.URL).Provider().Spec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := spec.Headers().Values("X-Attempt"); !reflect.DeepEqual(got, []string{"answered"}) {
		t.Errorf("X-Attempt = %q, want only the answering response's", got)
	}
}

// connectProxy is an HTTP CONNECT proxy that carries every tunnel to to,
// whatever the client asked for, and counts the tunnels it opened.
func connectProxy(t *testing.T, to string) (string, *atomic.Int32) {
	t.Helper()
	var opened atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		upstream, err := net.Dial("tcp", to)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		client, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			upstream.Close()
			return
		}
		opened.Add(1)
		fmt.Fprint(client, "HTTP/1.1 200 Connection established\r\n\r\n")
		go func() { _, _ = io.Copy(upstream, client); upstream.Close() }()
		_, _ = io.Copy(client, upstream)
		client.Close()
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &opened
}

// TestQuickTunnelMintsThroughTheProxy pins that the mint goes out through
// the proxy the environment names, as the bridge does: on a network where
// HTTPS only leaves through one, a mint dialed directly never arrives. The
// mint host does not resolve here, so only the proxy can answer it.
func TestQuickTunnelMintsThroughTheProxy(t *testing.T) {
	var asked atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Host != "mint.invalid" {
			t.Errorf("proxy got %s %s, want POST to mint.invalid", r.Method, r.URL)
		}
		asked.Add(1)
		w.Write([]byte(specJSON))
	}))
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "")

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	spec, err := (&QuickTunnelProvider{URL: "http://mint.invalid/tunnel"}).Spec(ctx)
	if err != nil {
		t.Fatalf("Spec: %v", err)
	}
	if spec.Hostname != "test.tunneld.domain" || asked.Load() == 0 {
		t.Errorf("hostname %q after %d requests through the proxy", spec.Hostname, asked.Load())
	}
}

// edgeLoop stands in for the edge answering a tunnel's loop path, and
// loopClient is loopThroughClient trusting its certificate.
func edgeLoop(t *testing.T) *httptest.Server {
	t.Helper()
	edge := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(edge.Close)
	return edge
}

func loopClient(edge *httptest.Server, lookup func(context.Context, string) ([]string, error), hostname string) *http.Client {
	client := loopThroughClient(lookup, hostname)
	pool := x509.NewCertPool()
	pool.AddCert(edge.Certificate())
	client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: pool, ServerName: "example.com"}
	return client
}

// TestLoopThroughFallsBackWhenDoHIsUnreachable pins the fallback: with the
// DoH resolvers out of reach, the tunnel's hostname is resolved by the
// system instead, rather than the verification retrying DoH forever and the
// address never being handed out. A name DoH says does not exist yet is not
// a reason to ask the system, which would cache the NXDOMAIN.
func TestLoopThroughFallsBackWhenDoHIsUnreachable(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "")
	edge := edgeLoop(t)
	_, port, _ := net.SplitHostPort(edge.Listener.Addr().String())
	url := "https://localhost:" + port + loopPrefix + "n"

	blocked := func(context.Context, string) ([]string, error) {
		return nil, fmt.Errorf("%w: dial cloudflare-dns.com: i/o timeout", probe.ErrRetry)
	}
	if err := verify(context.Background(), loopClient(edge, blocked, "localhost"), url); err != nil {
		t.Errorf("with DoH unreachable: %v, want the system resolver to find localhost", err)
	}

	notYet := func(context.Context, string) ([]string, error) {
		return nil, &net.DNSError{Err: "no such host", Name: "localhost", IsNotFound: true}
	}
	if err := verify(context.Background(), loopClient(edge, notYet, "localhost"), url); err == nil {
		t.Error("with DoH saying the name does not exist yet, the system resolver was asked")
	}
}

// TestLoopThroughTriesEveryAddress pins that the verification moves past an
// address that does not answer to the next one DoH gave, rather than retrying
// the first forever: here an IPv6 loopback nothing listens on, standing in
// for an IPv6 address a machine without IPv6 cannot reach, ahead of the
// edge's IPv4 one.
func TestLoopThroughTriesEveryAddress(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "")
	edge := edgeLoop(t)
	_, port, _ := net.SplitHostPort(edge.Listener.Addr().String())
	both := func(context.Context, string) ([]string, error) {
		return []string{"::1", "127.0.0.1"}, nil
	}
	url := "https://tunnel.test:" + port + loopPrefix + "n"
	if err := verify(context.Background(), loopClient(edge, both, "tunnel.test"), url); err != nil {
		t.Errorf("with the first address dead: %v, want the second to answer", err)
	}
}

// TestLoopThroughGoesThroughTheProxy pins that the verification takes the
// proxy the environment names, as the mint and the bridge do, and leaves
// the name to the proxy: neither DoH nor the system resolver could find it.
func TestLoopThroughGoesThroughTheProxy(t *testing.T) {
	edge := edgeLoop(t)
	proxy, opened := connectProxy(t, edge.Listener.Addr().String())
	t.Setenv("HTTPS_PROXY", proxy)
	t.Setenv("NO_PROXY", "")

	unresolvable := func(context.Context, string) ([]string, error) {
		return nil, &net.DNSError{Err: "no such host", Name: "tunnel.invalid", IsNotFound: true}
	}
	err := verify(context.Background(), loopClient(edge, unresolvable, "tunnel.invalid"), "https://tunnel.invalid"+loopPrefix+"n")
	if err != nil {
		t.Fatalf("through the proxy: %v", err)
	}
	if opened.Load() == 0 {
		t.Error("the proxy opened no tunnel")
	}
}
