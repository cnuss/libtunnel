package cloudflare

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	v1 "github.com/cnuss/libtunnel/v1"
	"github.com/cnuss/libtunnel/v1alpha1"
	"github.com/cnuss/libtunnel/v1alpha1/cloudflare/trust"
	"github.com/cnuss/libtunnel/v1alpha1/nel"
)

// quickTunnelURL is the public endpoint that mints anonymous quick tunnels.
const quickTunnelURL = "https://tunnel.pizza/tunnel"

// The hint headers: what the caller already knows about the tunnel, for the
// provider to honor or ignore. recordHeader is the one tunnel.pizza reads —
// its handle on the DNS record reserving a hostname, both ways: returned by
// a mint, sent back to resume it.
const (
	recordHeader     = "X-Record-Id"
	idHeader         = "X-Id"
	nameHeader       = "X-Name"
	hostnameHeader   = "X-Hostname"
	accountTagHeader = "X-Account-Tag"
	secretHeader     = "X-Secret"
)

// edgeHeader is how a provider says which edge its tunnel is served from:
// "relay" for its own bridge, read into the spec's metadata (EdgeKey).
const edgeHeader = "X-Tunnel-Edge"

// throttleReason renders a throttle's cause with the wait the provider asked
// for, so an error a caller reads carries the number it would otherwise have
// to find in a log line.
func throttleReason(after time.Duration, cause string) string {
	switch {
	case after > 0 && cause != "":
		return fmt.Sprintf("%s, resets in %s", cause, after)
	case after > 0:
		return fmt.Sprintf("resets in %s", after)
	case cause != "":
		return cause
	default:
		return "no rate-limit headers returned"
	}
}

// mintResult is one mint request's answer. record and after are set even when
// the request failed — the record so the next attempt resumes instead of
// minting again, after so it waits the interval the provider asked for.
type mintResult struct {
	spec   *Spec
	record string
	after  time.Duration
}

// budget is v1.Budget behind a package var so a test can shorten the retry
// budgets instead of sleeping through them. Production never reassigns it —
// this is the same seam shape QuickTunnelProvider.URL already is for the
// endpoint.
var budget = v1.Budget

// QuickTunnelProvider mints an anonymous quick tunnel from the quick-tunnel
// API, on whichever tunnel domain the provider (tunnel.pizza by default)
// chooses, retrying with linear backoff until the context is done.
// The hint — whatever the caller already knows about the tunnel — rides the
// request as the X-* headers, so a provider that reaps idle tunnels can hand
// the named tunnel back instead of minting fresh — see Spec.
type QuickTunnelProvider struct {
	// URL overrides the quick-tunnel API endpoint (synthesized from WithProvider
	// / its LIBTUNNEL__CLOUDFLARE_PROVIDER mirror, or set directly in tests).
	// Empty falls back to that environment mirror, then to the default —
	// unlike every other knob, a URL set here beats the environment, because
	// it is the seam a caller uses to point this provider at a specific
	// endpoint (a mock, an alternate API) rather than a configuration knob.
	URL string
	// Headers are added to the mint request (WithHeader / its
	// LIBTUNNEL__CLOUDFLARE_HEADERS mirror — see mintHeaders). They are
	// applied over the headers set here
	// (Content-Type, User-Agent), so a caller-supplied key replaces the
	// default for that key — except User-Agent, where the caller's value
	// replaces the product token and the comment still follows.
	// Nil adds nothing.
	Headers http.Header
	// Token rides the mint request as "Authorization: token <value>"
	// (WithToken / its LIBTUNNEL_TOKEN mirror, env beats code). Set with
	// the mint's own defaults, so a Headers entry for Authorization replaces
	// it. Empty sends none, and neither does an endpoint other than
	// tunnel.pizza.
	Token string
	// Log receives retry warnings. Nil is silent.
	Log *slog.Logger
	// hint is what the caller already knows about the tunnel. Its record id
	// resumes a hostname minted earlier; the rest names what it is asking
	// for. Nil, or empty, mints fresh.
	hint *Spec
}

// QuickTunnel returns a provider that mints anonymous quick tunnels.
func QuickTunnel() *QuickTunnelProvider {
	return &QuickTunnelProvider{}
}

var (
	_ v1.Provider[*Spec]    = (*QuickTunnelProvider)(nil)
	_ v1alpha1.LoggerSetter = (*QuickTunnelProvider)(nil)
)

// SetLogger adopts the tunnel's logger so retry warnings (rate limits
// especially) surface through it. An explicitly set Log wins.
func (p *QuickTunnelProvider) SetLogger(log *slog.Logger) {
	if p.Log == nil {
		p.Log = log
	}
}

// Spec implements v1.Provider. It blocks until credentials are minted or ctx
// is done, backing off linearly between attempts (the API rate-limits) — and
// when a 429 carries Retry-After (seconds or HTTP-date), the longer of the
// two waits is honored.
//
// A replayed spec's record id rides the request, naming the hostname to
// resume; without it the provider mints a fresh record and tunnel, so a retry
// that drops it costs a tunnel per attempt. A refused mint is terminal — the
// backend has judged the request it was given.
//
// A 429 is the provider's cadence, not a verdict. Carrying a spec it means the
// hostname does not resolve yet, and the record is replayed until it does;
// carrying an error it is the provider's own failure with the wait it wants.
// Either way Retry-After governs, bounded by the rate-limit budget.
func (p *QuickTunnelProvider) Spec(ctx context.Context) (*Spec, error) {
	log := p.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}

	// A provider built directly (not through Backend.Provider, which applies
	// the same variable) still honors the environment mirror — the knob is
	// documented on v1.CloudflareProviderEnv without qualification, so a
	// direct QuickTunnel that ignored it would be a silent exception to
	// "every code knob has an env mirror".
	endpoint := p.URL
	if endpoint == "" {
		if host := os.Getenv(v1.CloudflareProviderEnv); host != "" {
			endpoint = providerEndpoint(host)
		}
	}
	if endpoint == "" {
		endpoint = quickTunnelURL
	}
	own := endpoint == quickTunnelURL
	// tunnel.pizza answers once the hostname's record has spread; another
	// endpoint may answer before, so its hostname gets a head start.
	mintWait := 5 * time.Second
	if v := os.Getenv(v1.CloudflareMintWaitEnv); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", v1.CloudflareMintWaitEnv, err)
		}
		mintWait = d
	}

	// Same reasoning as the endpoint: a provider built directly still honors
	// the env mirror, so LIBTUNNEL_TOKEN is not a silent exception — nor is
	// the Actions token it falls back to. Either is a credential for
	// tunnel.pizza, and any other endpoint is a third party that could replay
	// it, so only quickTunnelURL is sent one. An explicit Authorization header
	// (Headers) is the caller's choice and goes wherever it is aimed.
	token := p.Token
	if v := v1.Token(); v != "" {
		token = v
	}
	if !own {
		token = ""
	}

	// tunnel.pizza is libtunnel's own provider, so it is told libtunnel; any
	// other endpoint speaks the trycloudflare protocol and is told
	// cloudflared, the client that protocol was built for. A caller's User-Agent takes the
	// product token's place. The comment names libtunnel unless the product
	// token already does.
	product := "cloudflared/" + cloudflaredVersion
	if own {
		product = "libtunnel/" + libtunnelVersion()
	}
	product = cmp.Or(p.Headers.Get("User-Agent"), product)
	comment := "libtunnel/" + libtunnelVersion() + "; " + agentPlatform()
	if strings.HasPrefix(product, "libtunnel/") {
		comment = agentPlatform()
	}
	agent := product + " (" + comment + ")"

	client := http.Client{
		// Reported to the provider the way a browser would: a 429, a
		// timeout, a name that did not resolve, a certificate it would not
		// trust — each posted to whatever collector the provider's NEL and
		// Report-To headers name, so the operator sees client-side failures
		// without anyone filing them.
		Transport: nel.Transport(&http.Transport{
			// Through the proxy the environment names, as the bridge goes:
			// on a network that only lets HTTPS out through one, a mint
			// dialed directly never arrives.
			Proxy: envProxy,
			// The trust set libtunnel ships, not the host's alone: an image
			// with no ca-certificates package still verifies the mint
			// endpoint. Without this the edge connection would have verified
			// fine against the bundle compiled into the same binary while the
			// mint three files away could not (#164).
			TLSClientConfig: &tls.Config{RootCAs: trust.Pool()},
			// Per-attempt bounds. The TLS handshake terminates at the
			// provider's edge and is quick regardless of load, so it stays
			// tight — a hung handshake is a dead endpoint, and failing fast
			// leaves budget for a retry. The response headers are the mint
			// itself: the endpoint holds the request while it mints and waits
			// out DNS propagation for the hostname, so the header wait must
			// cover a full server-side mint and the overall Timeout is the
			// real per-attempt bound.
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
		}, agent, log),
		Timeout: 15 * time.Second,
	}

	// fetch's middle result is the server-requested retry delay: a 429's
	// Retry-After when it carries one, zero otherwise.
	// fetch makes one mint request. record resumes a hostname when non-empty;
	// without it the provider mints a fresh record and tunnel, so a retry that
	// drops it costs a tunnel per attempt.
	fetch := func(record string) (mintResult, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
		if err != nil {
			return mintResult{}, fmt.Errorf("failed to create request: %w", err)
		}
		req.Header.Add("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "token "+token)
		}
		if record != "" {
			req.Header.Set(recordHeader, record)
		}
		if p.hint != nil {
			for header, value := range map[string]string{
				idHeader:         p.hint.ID,
				nameHeader:       p.hint.Name,
				hostnameHeader:   p.hint.Hostname,
				accountTagHeader: p.hint.AccountTag,
			} {
				if value != "" {
					req.Header.Set(header, value)
				}
			}
			if len(p.hint.Secret) > 0 {
				req.Header.Set(secretHeader, base64.StdEncoding.EncodeToString(p.hint.Secret))
			}
		}
		// Caller headers (WithHeader) apply over the defaults above — a supplied
		// key replaces the default for that key.
		for k, vs := range p.Headers {
			req.Header.Del(k)
			for _, v := range vs {
				req.Header.Add(k, v)
			}
		}
		// After the caller's headers: their User-Agent is already folded
		// into agent, as the product token ahead of the libtunnel comment.
		req.Header.Set("User-Agent", agent)

		resp, err := client.Do(req)
		if err != nil {
			return mintResult{}, fmt.Errorf("failed to request tunnel credentials: %w", err)
		}
		defer resp.Body.Close()

		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return mintResult{}, fmt.Errorf("failed to read tunnel credentials response: %w", err)
		}

		// Read off the headers before the body: a throttle can arrive with no
		// body at all — a proxy, a CDN, the endpoint's own per-IP cap — and it
		// is still a throttle, with a wait worth honoring.
		//
		// The record is carried whether or not this attempt succeeded. It
		// exists from the provider's first step, and the next attempt needs it
		// to resume rather than mint a second tunnel.
		out := mintResult{record: resp.Header.Get(recordHeader)}
		throttled := resp.StatusCode == http.StatusTooManyRequests
		if throttled {
			// The full header set, not just Retry-After: a fronted mint names
			// its throttle reason in provider-specific headers, and a silent
			// CI failure is diagnosed from exactly this line.
			log.Debug("quick tunnel mint throttled", "status", resp.StatusCode, "headers", resp.Header)
			raw := strings.TrimSpace(resp.Header.Get("Retry-After"))
			if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
				out.after = time.Duration(secs) * time.Second
			} else if when, err := http.ParseTime(raw); err == nil {
				// RFC 7231 also allows an HTTP-date form.
				if d := time.Until(when); d > 0 {
					out.after = d.Round(time.Second)
				}
			}
		}

		// Code is a pointer because its absence means something: an entry
		// with none is not a failure but a message of the day, riding the
		// same list.
		type response struct {
			Success bool `json:"success"`
			Errors  []struct {
				Code    *int   `json:"code"`
				Message string `json:"message"`
			} `json:"errors"`
			Result Spec `json:"result"`
		}
		var data response
		if err := json.Unmarshal(body, &data); err != nil {
			if throttled {
				return out, fmt.Errorf("%w: %s", v1.ErrRateLimited, throttleReason(out.after, strings.TrimSpace(string(body))))
			}
			return out, fmt.Errorf("tunnel credentials request failed (status=%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}

		if data.Success {
			out.spec = &data.Result
			// What the provider said to whoever runs this, carried as sent:
			// the entries without a code. The filter is the whole of what
			// libtunnel does with them.
			for _, e := range data.Errors {
				if e.Code == nil && e.Message != "" {
					out.spec.WithMessage(e.Message)
				}
			}
			// Every header the provider answered with, carried as sent: no
			// name is chosen here, so what a provider adds tomorrow reaches
			// whoever runs this without a libtunnel release. The record is
			// still read off its own header into metadata, as before.
			for key, values := range resp.Header {
				for _, value := range values {
					out.spec.WithResponseHeader(key, value)
				}
			}
			if edge := resp.Header.Get(edgeHeader); edge != "" {
				out.spec.WithMeta(EdgeKey, edge)
			}
			if !throttled {
				if !own && mintWait > 0 {
					log.Info("waiting for the hostname's DNS record to spread", "endpoint", endpoint, "hostname", out.spec.Hostname, "delay", mintWait)
					select {
					case <-time.After(mintWait):
					case <-ctx.Done():
						return out, ctx.Err()
					}
				}
				return out, nil
			}
			// The spec is complete and the tunnel exists; the hostname just
			// does not reach it yet — a fresh name still propagating, or a
			// resumed one whose record was repointed at a recreated tunnel
			// and whose route the edge has not picked up. Replaying the
			// record is idempotent, so this waits it out rather than handing
			// back a name that answers nothing.
			return out, fmt.Errorf("%w: %s", v1.ErrRateLimited, throttleReason(out.after, "hostname does not route to the tunnel yet"))
		}

		var errorMessages []string
		for _, e := range data.Errors {
			if e.Code == nil {
				errorMessages = append(errorMessages, e.Message)
				continue
			}
			errorMessages = append(errorMessages, fmt.Sprintf("%d: %s", *e.Code, e.Message))
		}
		joined := strings.Join(errorMessages, "; ")
		switch {
		case throttled:
			// Every failure the provider owns arrives this way, with the wait
			// it wants. Retryable by construction.
			return out, fmt.Errorf("%w: %s", v1.ErrRateLimited, throttleReason(out.after, joined))
		case resp.StatusCode < http.StatusInternalServerError:
			// A parsed success=false without a throttle is the API saying no,
			// not the API having a bad moment — retrying can't fix it.
			return out, fmt.Errorf("%w: %s", v1.ErrRejected, joined)
		default:
			return out, fmt.Errorf("tunnel credentials request failed: %s", joined)
		}
	}

	sleep := 0 * time.Second
	attempts := 0
	var record string
	if p.hint != nil {
		record = p.hint.RecordID()
	}
	// Each class keeps its own clock, started at its first failure, so a mint
	// that hits a rate limit and then a flaky resolver is not charged twice
	// for one slow start. The clock is wall time rather than a sum of the
	// backoff waits: three 15s timeouts cost 45s of real time but only 6s of
	// ramp, and a hang is exactly what the budget exists to catch.
	since := map[error]time.Time{}
	// minted holds the last complete spec a response carried. A throttled
	// answer carries one whenever the tunnel exists and only the hostname is
	// still settling, so giving up after that would strand a real tunnel and
	// cost the caller a second mint for a hostname it already has.
	var minted *Spec
	// abandon ends the loop. With a spec in hand the tunnel exists, so hand it
	// back — the hostname may need a few more seconds, which is what the
	// warning is for. Without one there is nothing to return but the failure.
	abandon := func(err, named error) (*Spec, error) {
		if minted == nil {
			return nil, named
		}
		log.Warn("mint never confirmed the hostname resolves; using the tunnel it minted",
			"error", err, "hostname", minted.GetHostname())
		return minted, nil
	}
	for {
		attempts++
		res, err := fetch(record)
		if res.record != "" {
			record = res.record
		}
		if res.spec != nil {
			res.spec.WithMeta(RecordIDKey, record)
			minted = res.spec
		}
		if err == nil {
			return res.spec, nil
		}
		retryAfter := res.after

		class := v1alpha1.Classify(err)
		// named is err with its class attached — unless fetch already named
		// it, in which case attaching it again would only say the same thing
		// twice in the message.
		named := err
		if !errors.Is(err, class) {
			named = fmt.Errorf("%w: %w", class, err)
		}

		limit := budget(class)
		if limit == 0 {
			return abandon(err, named)
		}
		// A throttle that outlasts its own budget is reported now rather than
		// slept on: a caller can act on "resets in 5m", where waiting it out
		// just moves the hang somewhere the caller cannot see it.
		if retryAfter > limit {
			log.Warn("quick tunnel rate limited", "error", err, "resetsIn", retryAfter)
			return abandon(err, named)
		}
		if _, seen := since[class]; !seen {
			since[class] = time.Now()
		}
		// Checked before the wait, so the worst case is the budget plus one
		// attempt — a hung endpoint is reported at roughly budget + Timeout,
		// not at the budget exactly.
		if spent := time.Since(since[class]); spent > limit {
			return abandon(err, fmt.Errorf("no spec after %d attempts in %s: %w",
				attempts, spent.Round(time.Second), named))
		}

		// The server's Retry-After wins over the linear ramp when it asks for
		// longer; either way the wait is bounded by ctx and by the budget.
		sleep += 1 * time.Second
		wait := max(sleep, retryAfter)
		if errors.Is(err, v1.ErrRateLimited) {
			// One class, two causes — a hostname still settling and a real
			// throttle both arrive as 429 with a wait. The error says which.
			log.Warn("mint asked us to wait, retrying...", "error", err, "nextAttemptIn", wait)
		} else {
			log.Warn("failed to fetch tunnel spec, retrying...", "error", err)
		}

		select {
		case <-ctx.Done():
			// Keep the last fetch failure in the chain so callers can see
			// (and errors.Is) why minting never succeeded.
			return nil, errors.Join(ctx.Err(), err)
		case <-time.After(wait):
		}
	}
}
