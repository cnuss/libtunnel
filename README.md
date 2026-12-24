# libtunnel

[![Go Reference](https://pkg.go.dev/badge/github.com/cnuss/libtunnel.svg)](https://pkg.go.dev/github.com/cnuss/libtunnel)
[![Go Report Card](https://goreportcard.com/badge/github.com/cnuss/libtunnel)](https://goreportcard.com/report/github.com/cnuss/libtunnel)
[![CI](https://github.com/cnuss/libtunnel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/cnuss/libtunnel/actions/workflows/ci.yml)
[![CodeQL](https://github.com/cnuss/libtunnel/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/cnuss/libtunnel/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/cnuss/libtunnel/badge)](https://scorecard.dev/viewer/?uri=github.com/cnuss/libtunnel)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

`libtunnel` exposes a local origin to the public internet through a tunnel
backend — Cloudflare quick tunnels first, driven entirely in-process (no
`cloudflared` binary required).

The API is pure-lazy: every getter resolves on first use, and the edge
connection starts on first demand — `WithListener` provides the origin
listener explicitly, `WithLocalURL` points at an already-running local
origin instead (the `cloudflared tunnel --url` shape), and `Listener`, `URL`,
and `Ready` mint a loopback listener if no origin was provided. Either way the
hostname reaches exactly one origin.
Configuration is write-once: each `With*` mutator takes effect at most once
and is a no-op after its value is fixed, whether by an earlier call or by the
tunnel's first use of the default.

## Quick Start

```sh
go get github.com/cnuss/libtunnel
```

```go
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"

	"github.com/cnuss/libtunnel"
)

func main() {
	l, _ := net.Listen("tcp", "127.0.0.1:0") // you own the bind

	conn := libtunnel.New(libtunnel.Cloudflare()).
		WithContext(context.Background()). // URL waits for end-to-end readiness
		WithListener(l)                    // lazily starts the edge connection

	go http.Serve(conn.Listener(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "hello from libtunnel")
	}))

	url := conn.URL() // blocks until the public URL is verified from here
	if url == nil {
		log.Fatal(conn.Err())
	}
	fmt.Println(url) // https://<hostname>/
}
```

(The ingress scheme follows the listener: hand over a plain listener and the
origin is dialed over http; wrap it with `tls.NewListener` — or implement
`TLS() bool` on a custom listener — and the ingress switches to https,
self-signed certificates welcome.)

## Layout

Three packages, stable/alpha versioning:

```
github.com/cnuss/libtunnel                      — root façade: New, backends,
                                                  providers, handoff helpers.
github.com/cnuss/libtunnel/v1                   — stable Tunnel +
                                                  Provider[T]/Backend[T] contract.
github.com/cnuss/libtunnel/v1alpha1             — lazy tunnel core + generic
                                                  providers. May change between
                                                  alpha revisions.
github.com/cnuss/libtunnel/v1alpha1/cloudflare  — the cloudflared quick-tunnel
                                                  engine + its Spec type.
```

Application code imports the root (`libtunnel.New(...)`). Code that needs to
declare types against the interfaces imports `v1`. Direct access to the
implementation lives in `v1alpha1`.

For the file-by-file map, see
[CONTRIBUTING.md → Where to find things](./CONTRIBUTING.md#where-to-find-things).

## API at a glance

```go
// the lazy tunnel handle — every getter resolves on first use; the tunnel
// starts on first demand. Non-generic: the spec type is a construction-time
// detail, so a tunnel reference stores without threading T through caller code.
type Tunnel interface {
    LocalPort() int  // local side, inferred from the origin (listener or URL)
    LocalIP() net.IP
    LocalHost() string
    LocalURL() *url.URL

    Host() string // public side, derived from the spec
    Hostname() string
    Domain() string
    Port() int
    Secret() []byte // the spec's secret; nil when the backend has none
    Headers() http.Header // every response header the mint answered with,
                          // unfiltered; rides the spec, so a replay has them
    CACerts() []*x509.Certificate

    Listener() net.Listener // start trigger: mints a loopback listener if none provided
    URL() *url.URL // blocks until the public URL is verified from here; nil if
                   // canceled first; start trigger, like Listener
    Serialize() string // the spec as LIBTUNNEL_SPEC carries it; From replays it

    // Lifecycle[Tunnel] — embedded; the verbs a supervisor needs.
    // Each channel call is a fresh channel that delivers the tunnel once, then closes.
    Ready() <-chan Tunnel           // public URL verified from here; start trigger, like
                                    // Listener; closes empty if the tunnel ends first
    Done() <-chan Tunnel            // tunnel failed or shut down, edge connections unregistered
    Err() error                     // why (nil while alive); see Failure classes
    Cancel(cause ...error)          // no cause: deliberate shutdown, Err is ErrClosed;
                                    // a cause: ends as that failure

    // write-once mutators: first call wins, no-ops once the value is fixed
    WithLogger(log *slog.Logger) Tunnel      // default: silent
    WithContext(ctx context.Context) Tunnel  // URL waits end-to-end, honors ctx
    WithToken(token string) Tunnel           // mint credential: Authorization: token <t>
    WithListener(l net.Listener) Tunnel      // bring your own listener
    WithLocalURL(u *url.URL) Tunnel          // attach to a running local origin
                                             // (http://localhost:1234); mutually
                                             // exclusive with WithListener

    // repeatable, until the spec fetch fixes the mint request
    WithHeader(key, value string) Tunnel     // mint request header; reaches a
                                             // backend From built, too
}

type Provider[T Spec] interface { Spec(ctx context.Context) (T, error) }
type Backend[T Spec] interface { // opaque; the engine contract is alpha-internal
    Name() string
    Provider() Provider[T] // the backend's credential chain
}
type Spec interface {
    GetHostname() string
    GetSecret() []byte // nil when the backend has none
    Serialize() string // tagged-envelope JSON; == a LIBTUNNEL_SPEC value
}

// façade
func New[T v1.Spec](backend v1.Backend[T]) v1.Tunnel // T wires the backend, not the result
func Cloudflare() v1.Backend[*cloudflare.Spec]   // in-process cloudflared engine;
                                                 // mints an anonymous quick tunnel,
                                                 // hinting with whatever it knows
func From(spec string) v1.Tunnel                 // replay a serialized spec (JSON
                                                 // or file path) as the mint's hint
func Version() string                            // the libtunnel release this build
                                                 // links against (matches the git tag
                                                 // and the container image tag)

// parent→child handoff: minting exports the LIBTUNNEL_SPEC env var, and the
// child's own mint sends it as its hint, so the provider hands the same
// tunnel back
```

## Failure classes

A tunnel that will not come up ends with a class off `Err()`, so a caller
branches on the failure rather than on the text of a message it did not write:

```go
switch {
case errors.Is(conn.Err(), libtunnel.ErrCertificate):
    // no CA bundle, a wrong clock, or an intercepting proxy
case errors.Is(conn.Err(), libtunnel.ErrCredentialRejected):
    // the spec you replayed names a tunnel that no longer exists —
    // discard it and mint fresh
case errors.Is(conn.Err(), libtunnel.ErrEdgeUnreachable):
    // the edge never accepted a connection
case errors.Is(conn.Err(), libtunnel.ErrGone):
    // the edge reaped the tunnel — a restart with a fresh mint is the recovery
case errors.Is(conn.Err(), libtunnel.ErrFailed):
    // it will not come up, and the message says why
}
```

| class | meaning | retried for |
| --- | --- | --- |
| `ErrCertificate` | the provider's certificate could not be verified | never |
| `ErrRejected` | the provider said no, or the request could not be built | never |
| `ErrCredentialRejected` | the edge refused these credentials — the tunnel is gone | never |
| `ErrInUse` | another connector is serving the replayed tunnel — one connector per tunnel | never |
| `ErrProviderUnreachable` | the mint endpoint refuses, times out or 5xxs | 45s |
| `ErrEdgeUnreachable` | the edge never accepted a connection | 30s |
| `ErrRateLimited` | throttled past its budget, or past its advertised reset | 180s |
| `ErrClosed` | shut down deliberately — terminal, but not a failure | n/a |

A tunnel can also stop existing while it is running — reaped by the provider,
deleted out from under a live connection. `WithEventListener` reports that as
`EventGone`: once the edge has been down for a few seconds, libtunnel asks it
whether the tunnel is still one it knows, and the edge answers. The edge
watcher then ends the tunnel with `ErrGone` as the cause, so a caller reading
`Err()` after `Done` can tell a reap from any other failure. `ErrGone` is not
a failure class and does not answer `ErrFailed` — it is the probe's sentinel,
re-exported from the façade so callers need not import an alpha package to
match it.

Every class except `ErrClosed` answers `errors.Is(err, libtunnel.ErrFailed)`.
Retries are bounded by class rather than by the caller's context, so a mint
that can never succeed fails with a reason instead of hanging.

## One origin per hostname

The tunnel stays out of the HTTP path: cloudflared dials the one origin
directly, so every request arrives as the edge sent it — path, query, the
visitor's `Host`, and the `X-Forwarded-For` / `X-Forwarded-Proto` headers
intact — and every response goes back as the origin wrote it. An `https`
origin is dialed over TLS without verification. The one request the origin
never sees is the tunnel's own verification, which cloudflared answers on a
random path under `/.well-known/libtunnel/`.

Several services behind one hostname, or a handler in front of the origin
(headers, auth, rewrites), are the caller's to build: serve an
`http.Handler` that routes or wraps as it likes, and hand the tunnel its
address with `WithLocalURL` or its listener with `WithListener`. The tunnel
knows nothing of what sits behind that address, so the rules stay the
caller's own.

## Parent→child handoff

`LIBTUNNEL_SPEC` is a first-class handoff channel with no plumbing: when the
Cloudflare credential chain resolves a spec it exports it into the process's
environment, and a child (or a re-exec) finds it there and asks the edge
about it. Live and unserved, the child takes the tunnel over as-is — no
mint. Gone, the child mints with the spec as its hint and the provider hands
back a replacement behind the same hostname. Still served by the parent, the
child fails with `ErrInUse`: one connector per tunnel, so a parent hands off
by stopping first. The export also sets `LIBTUNNEL_HOSTNAME` to the plain
hostname, so tooling can read it without parsing the envelope (libtunnel
itself reads `LIBTUNNEL_SPEC`, not this).

Two guardrails keep the channel safe: a process never hints with a spec it
exported itself (a second tunnel in the same process mints its own identity
instead of asking for the first one's), and the exported value is tagged
with the backend that minted it, so a child running a different backend
fails loudly instead of silently unmarshaling a foreign spec.

```go
// parent: forcing the mint exports LIBTUNNEL_SPEC as a side effect (never
// connects itself); Hostname triggers the mint and returns the public name
libtunnel.New(libtunnel.Cloudflare()).Hostname()
cmd := exec.Command(os.Args[0], "child") // inherits the environment

// child: the Cloudflare credential chain finds LIBTUNNEL_SPEC and, the edge
// vouching for it, takes the tunnel over — the parent never connected
conn := libtunnel.New(libtunnel.Cloudflare()).WithListener(l)
```

(Live coverage: `TestLiveSpecHandoff` in [`e2e/live_test.go`](./e2e/live_test.go).)

## Replaying a spec

`Serialize()` renders a live tunnel's spec as a tagged-envelope JSON string —
the same form `LIBTUNNEL_SPEC` carries. `libtunnel.From(spec)` replays one:
`spec` is a path to a file holding that JSON, or the JSON itself. Empty is no
spec: `From("")` is `New(Cloudflare())`, so a caller can pass through whatever
it has stored without checking first; an empty file reads the same. A bad or unknown spec yields a tunnel
already canceled with the cause (off `Err()`).

A replay asks the provider for that tunnel rather than assuming it survives —
providers reap idle tunnels, and the provider is the only thing that knows.
What comes back decides the outcome:

| what came back | result |
| --- | --- |
| the same hostname, same tunnel | it connects, unchanged |
| the same hostname, a different tunnel id | it connects — the name is still yours, the tunnel behind it is new |
| a different hostname | it connects on that one, and says so at warn level |
| nothing (the provider cannot be reached) | the spec is replayed as given |

A replay hands the provider the whole spec as hint headers (`X-Record-Id`,
`X-Id`, `X-Name`, `X-Hostname`, `X-Account-Tag`, `X-Secret`) and the provider
decides what to honor. tunnel.pizza reads the **record id** — the handle on the
DNS record reserving that hostname — and answers on the same hostname while the
reservation holds, whatever became of the tunnel behind it. If the reservation
is gone it mints a fresh one, and libtunnel uses that: the tunnel exists by
then either way, and refusing it would only cost a second mint for the same new
name.

The record id is a bearer credential and is part of the serialized spec, so
storing a spec means storing it.

**So a replay can come back on a different hostname.** Re-read the spec after
the tunnel is up rather than trusting the one you stored — `LIBTUNNEL_SPEC`
carries the resolved one.

That last row is what keeps an offline replay working: with a complete
credential set and no network, `From` starts exactly as it did before the check
existed. A spec that turns out to be dead then fails at the edge instead, with
the same `ErrCredentialRejected`.

libtunnel writes nothing to disk. Keeping a spec between runs is the caller's
to do — and a spec is credentials, so store it as such.

```go
// replay the most recently cached tunnel by hostname
conn := libtunnel.From("foo.tunneld.domain").WithListener(l)
```

## Environment variables

Every code knob with an env-expressible value has an environment mirror, and
**env beats code**: an operator can redirect a deployed binary without a
rebuild. (The one exception is noted below.)

| Variable | Mirrors | Behavior |
| -------- | ------- | -------- |
| `LIBTUNNEL_SPEC` | — | Parent→child handoff: a serialized spec this process asks the edge about — adopted if live and unserved, `ErrInUse` if served, else the hint of its own mint (see above). Beats every other hint, including a code-pinned `From` spec. |
| `LIBTUNNEL_FROM` | `From()` | Replay a spec by file path or literal JSON — `From`'s resolution, as the mint's hint. Applies after `LIBTUNNEL_SPEC`, before the code-pinned spec. |
| `LIBTUNNEL_LOCAL_URL` | `WithLocalURL()` | Origin override, applied at origin-provide time: supersedes a `WithListener` listener, a `WithLocalURL` argument, and the start-trigger mint. Invalid value cancels the tunnel. |
| `LIBTUNNEL_TLS` | `WithTLS()` | Bool (`strconv.ParseBool`). Fixed at backend construction; later `WithTLS` calls are no-ops. Unparsable value fails at connect. |
| `LIBTUNNEL_HTTP2` | `WithHTTP2()` | Same rules as `LIBTUNNEL_TLS`. |
| `LIBTUNNEL_TOKEN` | `WithToken()` | Credential on the mint request, sent as `Authorization: token <value>` — to `tunnel.pizza` only; any other mint endpoint is sent none. Rides every mint; a spec the edge vouches for is adopted without one. Never part of the spec or its handoff. An explicit `WithHeader("Authorization", …)` / `LIBTUNNEL__CLOUDFLARE_HEADERS` entry replaces it. Unset, it falls back to `ACTIONS_RUNTIME_TOKEN`, so a mint from a GitHub Actions job is judged by that credential rather than by the runner's address — GitHub hands the variable to a JS action and not to a `run:` step, so a workflow has to export it. |
| `LIBTUNNEL_LOG` | `WithLogger()` | `debug`\|`info`\|`warn`\|`error`: the default logger becomes a stderr text logger at that level instead of silent. *The exception:* an explicit `WithLogger` keeps its handler — env carries a level, not a sink. |
| `LIBTUNNEL_NO_REPORT` | — | Set to anything to stop the mint client reporting network errors to the provider. On by default: like a browser, it honors the provider's `NEL` + `Report-To` headers and posts a 4xx, timeout, DNS or TLS failure to the collector they name (for tunnel.pizza, Cloudflare's, into the zone's NEL analytics). Never carries credentials. |
| `LIBTUNNEL_HOSTNAME` | — | Export-only mirror of the minted spec's hostname, for tooling; never read. |

Backend-scoped variables follow `LIBTUNNEL__<BACKEND>_<FIELD>` (double
underscore namespaces the backend) and live with their backend package. For
Cloudflare, each mirrors a spec-field setter on the backend — env beats code,
field by field. They are hints: every one rides the mint request as a header
(`X-Record-Id`, `X-Id`, `X-Name`, `X-Hostname`, `X-Account-Tag`, `X-Secret`),
over the same field of whatever spec is being replayed, and the provider
decides what to honor — tunnel.pizza reads the record id, so a provider that
reaps idle tunnels can hand the matching tunnel back instead of minting fresh.
None is stamped onto the result; the provider's answer is the spec. With no
network at all, a complete credential set (id, hostname, account tag, secret)
starts as given.

| Variable | Mirrors |
| -------- | ------- |
| `LIBTUNNEL__CLOUDFLARE_RECORD_ID` | `WithRecordID()` |
| `LIBTUNNEL__CLOUDFLARE_ID` | `WithID()` |
| `LIBTUNNEL__CLOUDFLARE_NAME` | `WithName()` |
| `LIBTUNNEL__CLOUDFLARE_HOSTNAME` | `WithHostname()` |
| `LIBTUNNEL__CLOUDFLARE_ACCOUNT_TAG` | `WithAccountTag()` |
| `LIBTUNNEL__CLOUDFLARE_SECRET` | `WithSecret()` (base64) |
| `LIBTUNNEL__CLOUDFLARE_PROVIDER` | `WithProvider()` — quick-tunnel provider host, default `tunnel.pizza` (endpoint `https://<host>/tunnel` synthesized; a value with a scheme is used verbatim) |
| `LIBTUNNEL__CLOUDFLARE_HEADERS` | `WithHeader()`, on the backend or the tunnel — request headers on the mint call, comma-separated `K=V` (e.g. `X-Opaque=true`, or `X-Ephemeral=true` to mark the mint unreclaimable once reaped); entries beat code per key. No escaping — values can't contain `,` or `=`. |
| `LIBTUNNEL__CLOUDFLARE_MINT_WAIT` | How long a hostname minted anywhere but `tunnel.pizza` waits before it is handed back (Go duration, default `5s`): `tunnel.pizza` answers once the DNS record has spread, another endpoint may answer before. `0` skips it, and vouches for the hostname: the tunnel is established at its first live connection, with no loop-through from this machine. An unparsable value fails spec resolution. |
| `LIBTUNNEL__CLOUDFLARE_RELAY` | A `ws://` or `wss://` URL, taken as given, makes that relay the edge itself: the only route, never 7844 or a bridge, plain HTTP/2 inside the WebSocket with the outer `wss` the only TLS, each upgrade adding `tunnel=<id>` to the URL's query. `off` forces Cloudflare's edge. Unset, the provider decides: a mint or replay answered with `X-Tunnel-Relay: <url>` is served from that relay, and the spec keeps it (metadata `relay`) through every replay. Anything else fails the connection. |
| `LIBTUNNEL__CLOUDFLARE_H2C_PATH` | `WithH2CPath()`: requests under this path prefix reach an `http://` origin over HTTP/2 without TLS (prior knowledge) instead of HTTP/1.1, so a two-way stream (a gRPC or Connect bidi call) crosses the tunnel. The origin must speak h2c there (`http.Protocols`' `UnencryptedHTTP2`). Every other request, and an `https://` origin, is unchanged. |

The Cloudflare backend also has a bare activation switch, `LIBTUNNEL__CLOUDFLARE=1`,
used by the binary below to select it without a spec handoff.

## Binary

[`cmd/libtunnel`](./cmd/libtunnel) is a standalone launcher configured
**only** by the environment — no flags, no config files — the operator-side
face of the variables above. Shaped for `docker run -e ...`:

```sh
go run ./cmd/libtunnel
# or: go build -o libtunnel ./cmd/libtunnel
```

It needs two things:

- a **backend**, activated by `LIBTUNNEL_SPEC` (a spec handoff) or
  `LIBTUNNEL__CLOUDFLARE=1` (the explicit switch); and
- an **origin**, `LIBTUNNEL_LOCAL_URL` — a standalone binary has no listener
  to inherit, so it points at an already-running local service.

```sh
LIBTUNNEL__CLOUDFLARE=1 \
LIBTUNNEL_LOCAL_URL=http://localhost:8080 \
LIBTUNNEL_LOG=info \
  libtunnel
```

It prints the public URL to stdout (one line; logs go to stderr via
`LIBTUNNEL_LOG`) and runs until `SIGINT`/`SIGTERM`. Every other knob —
`LIBTUNNEL_TLS`, `LIBTUNNEL_FROM`, the `LIBTUNNEL__CLOUDFLARE_*` fields —
flows straight through the library. Minting also exports
`LIBTUNNEL_SPEC`/`LIBTUNNEL_HOSTNAME`, so a child it later spawns inherits the
same tunnel identity. `libtunnel version` prints the build id and exits — the
only argument it accepts, since configuration is environment-only.

Each release attaches static, stripped binaries for linux/darwin/windows ×
amd64/arm64, a `SHA256SUMS` manifest, and a cosign `.sigstore` bundle per
file. To build locally instead: `make dist` (cross-compiles the matrix into
`dist/`) or `make binary` (host only). CGO is off, so the binary is
dependency-free and runs on a scratch/distroless base — [`Dockerfile`](./Dockerfile)
targets `distroless/static:nonroot`. Each release publishes a multi-arch
(amd64/arm64), cosign-signed image to the GitHub Container Registry:

```sh
docker run --rm \
  -e LIBTUNNEL__CLOUDFLARE=1 \
  -e LIBTUNNEL_LOCAL_URL=http://host.docker.internal:8080 \
  ghcr.io/cnuss/libtunnel:latest
```

Or build it yourself: `docker build -t libtunnel .`

The image is tagged with the release version (`v0.0.29`), the bare semver
(`0.0.29`, `0.0`), and `latest`. `libtunnel.Version()` returns the v-prefixed
tag, so a consumer can pin the image to the exact library version it links
against without any string munging:

```go
image := "ghcr.io/cnuss/libtunnel:" + libtunnel.Version()
```

## Examples

Self-contained programs in [`./examples`](./examples):

| Example   | Demonstrates                                                       |
| --------- | ------------------------------------------------------------------ |
| `serve`   | Real quick tunnel: serve locally, request the public URL.           |
| `serve-tls` | Same as `serve`, but a TLS listener (`tls.Listen`) — ingress flips to https. |
| `reclaim` | Cancel a tunnel, `From(Serialize())` it back: the edge vouches for it and the same URL returns without a mint. |

Run one locally:

```sh
make run serve
make run serve-tls
make run reclaim
```

## Testing

```sh
make test   # library unit + fuzz tests (fast, in-package; -short skips live)
LIBTUNNEL_TOKEN=<token> make e2e  # live tier: real tunnels through the real edge
```

`make e2e` runs `go test -count=1 -v ./e2e`. The `-count=1` defeats the test
cache, since the harness builds the example binaries at runtime and the cache
key wouldn't otherwise pick up example source changes. The e2e tier is live
tunnels only — everything mints from `tunnel.pizza` (rate-limited), so the
live cases are opt-in: they skip unless `LIBTUNNEL_TOKEN` is set, and under
`-short` (which `make test` passes; offline spec-handoff coverage lives in the
unit tier and always runs) regardless. On CI each
platform runs at most one live tier (see `e2e/util_test.go`).

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md) for the local dev loop, release
process, and what makes a good example.

## License

[MIT](./LICENSE)
