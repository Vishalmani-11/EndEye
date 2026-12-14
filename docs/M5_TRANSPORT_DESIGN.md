# M5 Transport Design — Capturing a Redirect Without Following It

Status: design only. No Go source, test, build, or configuration file was changed.

Inputs: `docs/M5_AUDIT.md` §6.2 and §7, `internal/crawler/transport.go`,
`internal/modules/redirect/redirect.go`, `internal/redact/redact.go`,
`internal/scope/scope.go`, and the Go 1.27.3 `net/http` source tree.

This document designs one transport capability: an explicit, per-request way for
a future active redirect module to capture the first followable `3xx` status and
destination of a request it controls, **without following that redirect and
without contacting the destination**, whether the destination is in scope or out
of scope. It does not design the redirect module, the XSS marker module, the
CSRF decision, the `ActiveAllowed()` gate, or any `internal/validation` change.

## 0. Decision summary

| Question | Answer |
| --- | --- |
| Does `checkRedirect` change signature? | **No.** It stays `func(*http.Request, []*http.Request) error`. Go's `http.Client.CheckRedirect` contract does not allow a struct return. |
| Is a new method added? | **Yes.** A new `(*crawler.Client).DoRedirectProbe(req)` method returns the typed result. `Do` is unchanged. |
| Where is the typed result produced? | In `DoRedirectProbe`, after `http.Client` returns the captured `3xx` response via `http.ErrUseLastResponse`. `checkRedirect` only marks the per-request state and returns that sentinel. |
| Per-request opt-in? | **Yes.** An unexported context marker is attached only by `DoRedirectProbe`. There is no `ClientOptions` field, no flag, and no client-wide mode. |
| Does the probe follow in-scope redirects? | **No.** It stops at the first followable redirect, in-scope or out-of-scope. The default `Do` still follows in-scope redirects for every existing caller. |
| Can interception happen before the destination is dialed? | **Yes.** `CheckRedirect` runs at `net/http/client.go:711`; the next hop's `send` is at `client.go:745`. |
| Does interception require the destination response to exist? | **No.** It requires the current in-scope server's `3xx` response to exist. The destination response never exists. |
| Is zero network contact with the redirect destination guaranteed? | **Yes** for any followable redirect the probe captures: no DNS, TCP, TLS, or HTTP to the destination, in-scope or out-of-scope. No custom `RoundTripper` is needed. |
| Is `InScope` an SSRF clearance? | **No.** It is the existing URL-scope check only. The probe never resolves the destination, so an in-scope hostname could still resolve to a blocked address; the probe never dials it. |
| Do the evidence fields require fetching the destination? | **No.** Status and `Location` are already in the `3xx`; origin and scope are local computations. |
| Is the default path unchanged? | **Yes.** Existing callers never attach the marker, so `Do` follows in-scope redirects and blocks out-of-scope redirects exactly as today. |
| Is this a small additive change? | **Yes**, with a focused security review. It is not a new architecture or a new trust boundary. |

## 1. Problem being solved

Today a blocked redirect is an error, and the response that caused it is
discarded:

- `crawler.Client.Do` (`internal/crawler/transport.go:186-221`) sends the
  request through the one hardened client.
- `crawler.Client.checkRedirect` (`transport.go:230-249`) checks the method,
  body, normalized URL, scope, proxy address policy, and rate limit on every
  hop. For an out-of-scope target it returns
  `fmt.Errorf("%w: %w", ErrBlockedRedirect, err)` (`transport.go:240-242`).
- When `CheckRedirect` returns an error other than
  `http.ErrUseLastResponse`, `net/http` closes the previous response body and
  returns both that response and the error (`net/http/client.go:720-739`).
- `Client.Do` discards the response and returns only
  `sanitizeRequestError(err)` (`transport.go:216-219`), so the `3xx` status and
  `Location` are lost.
- `Crawler.fetch` returns on that error and never captures an observation
  (`internal/crawler/crawler.go:280-283`).
- For an in-scope redirect, Go follows it and the crawler captures the final
  response, not the intermediate `3xx` (`crawler.go:286-307`).

The passive redirect analyzer can classify a `3xx` with an external `Location`,
but the real crawler cannot deliver one
(`internal/modules/redirect/redirect.go:124-176`). `docs/M5_AUDIT.md` §6.2
records this as a reachability gap, not a missing analyzer.

A redirect-validation check needs a different shape from either existing path:

- send one request to an in-scope URL;
- if that response is a followable redirect, capture its status and destination;
- do **not** follow the redirect, even when the destination is in scope;
- do **not** contact the destination, even when the destination is in scope;
- report status, destination origin, and whether the destination is in scope;
- leave every existing caller exactly as it is.

Stopping only at out-of-scope hops is not sufficient. Following an in-scope hop
would contact that destination and could then follow a second hop to an external
destination. The requirement is stronger: the probe captures the first redirect
as data and never follows it. The default `Do` path keeps its existing
follow-in-scope behavior.

## 2. What Go `net/http` actually exposes

### 2.1 The callback contract

`http.Client.CheckRedirect` is declared as:

```go
CheckRedirect func(req *Request, via []*Request) error
```

(`/usr/lib/go/src/net/http/client.go:79`). It is an `error`-returning callback.
A typed struct cannot be returned from it without replacing `http.Client`'s
redirect loop, which this design rejects. The typed result therefore has to be
surfaced by a method on `crawler.Client`, not by `checkRedirect`.

The callback's documented behavior is exactly the two branches this design
needs (`client.go:65-79`):

- returning an ordinary error returns the previous response with its body
  closed, plus the error, instead of issuing the next request;
- returning `http.ErrUseLastResponse` returns the most recent response with its
  body unclosed, and a `nil` error.

`ErrUseLastResponse` must be returned **bare**, not wrapped: `net/http` tests
`err == ErrUseLastResponse` (`client.go:716`), not `errors.Is`.

### 2.2 Ordering: current response first, destination never

The redirect loop in `http.Client.do` runs in this order
(`client.go:609-768`):

1. Each hop is sent with `c.send` (`client.go:745`).
2. A `3xx` response comes back from the current server.
3. `redirectBehavior` decides whether it is followable
   (`client.go:754-758`).
4. The next request object is built. Critically, it is built with
   `Response: resp`, the response that caused the redirect
   (`client.go:677-685`).
5. `c.checkRedirect(req, reqs)` is called (`client.go:711`).
6. If the callback returns `ErrUseLastResponse`, the loop returns the current
   response and never reaches `c.send` again (`client.go:716-718`).
7. If the callback returns `nil`, the loop proceeds to `c.send` for the next
   hop (`client.go:745`).

`Request.Response` is documented as "the redirect response which caused this
request to be created. This field is only populated during client redirects."
(`/usr/lib/go/src/net/http/request.go:325-328`). At callback time the callback
can therefore read:

- `req.Response.StatusCode` — the current `3xx`;
- `req.Response.Header.Get("Location")` — the raw header;
- `req.URL` — the resolved redirect target; the callback's `validateRequest`
  canonicalizes it;
- `req.Response.Request.URL` — the in-scope URL that returned the `3xx`;
- `via` — the earlier requests.

None of this is the destination response. The destination request has been
constructed but not sent.

### 2.3 What `RoundTripper` does and does not see

`RoundTripper` is below `http.Client`'s redirect logic
(`client.go:113-144`). It executes one hop at a time and must not interpret
redirects (`RoundTrip` "should not attempt to handle higher-level protocol
details such as redirects"). By the time a `RoundTripper` sees the request for
the destination, the client has already decided to follow the redirect. A
custom `RoundTripper` could refuse to dial, but it cannot turn the current
server's `3xx` into the result of the redirect decision; that response already
came from the previous `RoundTrip`.

`CheckRedirect` is the correct layer. It runs after the current `3xx` exists
and before the destination `RoundTrip`/dial, for every followable redirect.

### 2.4 Direct answers

- **Can interception happen before the destination is dialed?** Yes. The
  callback is invoked before `c.send` for the next hop. In non-proxy mode no
  DNS lookup for that target has happened yet; the resolver is called by
  `dialContext` only when `Transport` sends the next request.
- **Does `RoundTripper`/`CheckRedirect` require the response to already
  exist?** Only the current in-scope server's `3xx` must exist. The
  destination response must not exist and is never requested.
- **Can the callback stop the first redirect even when it is in scope?** Yes.
  `CheckRedirect` is called for every followable `301`/`302`/`303`/`307`/`308`
  with a `Location`, before the client checks or contacts the target. Returning
  `ErrUseLastResponse` stops it regardless of the target's scope.
- **Is a custom `RoundTripper` required?** No. `CheckRedirect` already gives
  the client control over the follow decision at the right point.

## 3. Rejected alternatives

### 3.1 Change `checkRedirect` to return a struct

Rejected: `http.Client.CheckRedirect` is an `error`-returning field. Changing
the method to return a struct would require replacing `http.Client`'s redirect
loop or wrapping it in a new type, duplicating method rewriting, header
copying, referer handling, cookie-jar handling, and redirect-count logic. That
is a much larger change than this capability needs.

### 3.2 Return a typed error that carries the status and Location

Rejected: an error is still the discard path. `net/http` closes the response
body and returns the error instead of issuing the next request; the callback
would have to copy the status and `Location` into an error value. That error
could then be wrapped, sanitized, logged, or formatted with the raw `Location`
in it. It preserves the leak risk and does not use the response that `net/http`
already has. `ErrUseLastResponse` is the supported way to stop following while
keeping the real response.

### 3.3 Create a second `http.Client` with a different `CheckRedirect`

Rejected: this violates the "one shared hardened transport" invariant in
spirit even if it shares the `http.Transport`. It duplicates client
configuration, creates a second place where timeout, jar, redirect limit, and
callback behavior can drift, and makes it easy for a caller to construct an
unhardened client. The existing `CheckRedirect` field is already the correct
hook; it only needs per-request state.

### 3.4 Add a client-wide "capture redirects" option

Rejected: the requirement is per-request opt-in. A client-wide setting would
change the behavior of the crawler, analysis, and IDOR callers that share the
client. It would also make it too easy to leave capture enabled for a passive
path.

### 3.5 Manually implement redirect following in `Client.Do`

Rejected: it would duplicate `net/http`'s method rewriting (`301`/`302`/`303`
versus `307`/`308`), header copying, referer rules, cookie-jar updates, and
redirect counting. The existing callback is a smaller and more reliable seam.

### 3.6 Add the method to `core.HTTPClient`

Rejected: `core.HTTPClient` is the small `Do` interface used by crawler tests,
the capturing wrapper, and the analysis boundary. Adding a method would force
every implementation and test stub to grow it and would widen a shared
interface for one active-module capability. The new method stays on the
concrete `*crawler.Client`; wiring a narrow interface for the future module is
a separate module decision.

### 3.7 Follow in-scope hops, capture only the out-of-scope hop

Rejected: that would contact every in-scope redirect destination and could walk
a chain to an external destination. The requirement is to never fetch the
redirect destination, regardless of scope. The probe must stop at the first
followable redirect.

### 3.8 Use a custom `RoundTripper` that synthesizes a `3xx`

Rejected: a synthetic response would fabricate evidence. The transport must
report the real status and `Location` that the in-scope server returned.
`CheckRedirect` observes the real response without contacting the destination;
a custom `RoundTripper` is unnecessary and would be the wrong layer.

## 4. Proposed design

### 4.1 New result type

The transport returns only metadata that is safe to hand upward. The full
destination is kept behind an accessor because it is only needed for in-memory
parameter correlation, never for evidence.

```go
// RedirectProbe is the metadata-only result of an opted-in redirect check.
// It is returned only by Client.DoRedirectProbe. The default Do path never
// creates one.
type RedirectProbe struct {
    // Observed reports that the initial request returned a followable 301,
    // 302, 303, 307, or 308 with a Location, and that the redirect was not
    // followed. When false, the other fields are zero.
    Observed bool

    // StatusCode is the 3xx status returned by the in-scope server.
    StatusCode int

    // SourceURL is the in-scope URL that returned the 3xx, reduced with
    // redact.URLPath so query and fragment values are gone.
    SourceURL string

    // DestinationOrigin is redact.URLOrigin(destination): scheme://host[:port]
    // only. This is the only destination form allowed in evidence, logs, or
    // reports.
    DestinationOrigin string

    // InScope reports whether the destination passed scope.CheckURL. It is the
    // existing URL-scope policy only, not an SSRF address clearance; the probe
    // never resolves or dials the destination.
    InScope bool

    // destination is the canonical absolute redirect target. It may contain
    // query secrets; it is intentionally unexported so it cannot be copied
    // into a report by accident.
    destination string
}

// LocationForMatching returns the full canonical destination for in-memory
// parameter correlation only. It may contain query secrets. Never log, persist,
// or copy the returned value into evidence; use DestinationOrigin for evidence.
func (p RedirectProbe) LocationForMatching() string { return p.destination }

// String implements fmt.Stringer without the transient destination or the
// source path, so ordinary %v/%+v logging cannot leak either.
func (p RedirectProbe) String() string {
    return fmt.Sprintf("redirect probe observed=%t status=%d origin=%s in_scope=%t",
        p.Observed, p.StatusCode, p.DestinationOrigin, p.InScope)
}
```

The requirement's three fields map as follows: status is `StatusCode`,
`Location` is available as the full canonical target through
`LocationForMatching()` and as the evidence-safe `DestinationOrigin` for
persistence, and the scope label is `InScope`.

The type is additive. It does not change `observation.Response`,
`findings.Finding`, any report schema, or any CLI output.

### 4.2 New method

```go
// DoRedirectProbe performs req under the same method, body, scope, SSRF,
// rate-limit, and timeout policy as Do. If the initial in-scope request
// returns a followable redirect, it captures the 3xx status and destination in
// a RedirectProbe and does not follow it, whether the destination is in scope
// or out of scope. The destination is never contacted. If no followable
// redirect is returned, Observed is false.
func (c *Client) DoRedirectProbe(req *http.Request) (RedirectProbe, error)
```

Semantics:

1. The initial request must be valid and in scope, exactly as for `Do`. An
   out-of-scope initial URL still returns the existing scope error; the probe
   does not create evidence for the URL the caller was not authorized to
   request.
2. `DoRedirectProbe` attaches an unexported per-request state to the request
   context and calls the shared `do` path.
3. The initial request is sent normally, with the same method/body/header/
   cookie/rate-limit/timeout behavior as `Do`.
4. At the first followable redirect, `checkRedirect` records the `3xx` status,
   the in-scope source URL, the resolved destination, and the local
   `scope.CheckURL` result, then returns `http.ErrUseLastResponse`.
5. `net/http` returns the `3xx` response with its body unclosed and a `nil`
   error. It does not send the destination request.
6. `DoRedirectProbe` closes the body unread, converts the recorded destination
   to an origin with `redact.URLOrigin`, and returns a `RedirectProbe` with
   `Observed: true`.
7. If the initial response is not a followable redirect, the final response
   body is closed unread and `RedirectProbe{Observed: false}` is returned.
8. A malformed, non-HTTP(S), or otherwise invalid redirect target is rejected
   by `validateRequest` before the probe can observe it; the method returns the
   existing sanitized transport error. This keeps the probe on HTTP(S) targets
   only.

The probe therefore costs exactly one request: the initial in-scope request.
It never sends a redirect hop.

The method does not return an `*http.Response`, so `Set-Cookie` and the other
response headers cannot escape through it. The only destination value it
exposes beyond the redacted origin is the resolved target behind the explicitly
documented `LocationForMatching()` accessor.

### 4.3 Per-request opt-in

Internal state:

```go
type redirectProbeState struct {
    observed    bool
    statusCode  int
    sourceURL   string
    destination string
    inScope     bool
}

type redirectProbeKey struct{}

func redirectProbeStateFrom(ctx context.Context) *redirectProbeState {
    if ctx == nil {
        return nil
    }
    state, _ := ctx.Value(redirectProbeKey{}).(*redirectProbeState)
    return state
}
```

`checkRedirect` reads the state from `req.Context()`. Redirect requests inherit
the initial request's context (`client.go:684` sets `ctx: ireq.ctx`), so the
marker is visible at the first redirect. The key type is unexported and the
only production code that attaches it is `DoRedirectProbe`. There is no
exported `WithRedirectProbe(ctx)` helper, so a caller cannot accidentally turn
the mode on for a request it does not own.

`Do` keeps its exact signature and calls the shared path with a `nil` state:

```go
func (c *Client) Do(req *http.Request) (*http.Response, error) {
    return c.do(req, nil)
}
```

The existing preflight in `Do` (nil checks, method/body validation, URL
normalization, initial scope check, proxy preflight, rate limit, User-Agent)
moves mechanically into `do`. The order of those operations must not change.

### 4.4 `checkRedirect` branch

The probe branch is added **before** the existing scope/proxy/rate-limit
check. It stops at the first followable redirect, whether the destination is in
scope or out of scope:

```go
if state := redirectProbeStateFrom(req.Context()); state != nil {
    if req.Response == nil || req.Response.Request == nil ||
        req.Response.Request.URL == nil {
        return ErrInvalidRequest
    }
    state.observed = true
    state.statusCode = req.Response.StatusCode
    state.sourceURL = req.Response.Request.URL.String()
    state.destination = req.URL.String()
    state.inScope = c.scope.CheckURL(req.URL.String()) == nil
    return http.ErrUseLastResponse
}
if err := c.scope.CheckURL(req.URL.String()); err != nil {
    return fmt.Errorf("%w: %w", ErrBlockedRedirect, err)
}
if c.proxy != nil {
    if err := c.validateTargetResolution(req.Context(), req.URL); err != nil {
        return fmt.Errorf("%w: %w", ErrBlockedRedirect, err)
    }
}
return c.wait(req.Context())
```

Everything else in the callback stays as it is:

- `len(via) > c.maxRedirects` still returns `ErrTooManyRedirects`;
- `validateRequest` still enforces the method/body/URL rules before either
  branch;
- the default branch still checks scope, then proxy address policy, then the
  rate limiter, exactly as today;
- the default branch still returns `ErrBlockedRedirect` for an out-of-scope
  target and `nil` for an in-scope target.

If the state is absent, the callback is the current code path. The default path
is therefore behaviorally unchanged on the wire and in its returned error.

The probe branch computes `InScope` with `scope.CheckURL` but deliberately does
not use an error to decide whether to stop. It stops unconditionally. The scope
result is only a label. This is what makes the no-destination-contact guarantee
independent of whether the destination is authorized.

### 4.5 Building the result

```go
func (c *Client) DoRedirectProbe(req *http.Request) (RedirectProbe, error) {
    state := &redirectProbeState{}
    resp, err := c.do(req, state)
    if err != nil {
        return RedirectProbe{}, err
    }
    if resp == nil {
        return RedirectProbe{}, ErrRequestFailed
    }
    defer resp.Body.Close()

    if !state.observed {
        return RedirectProbe{Observed: false}, nil
    }
    if state.statusCode < 300 || state.statusCode > 399 {
        return RedirectProbe{}, ErrRequestFailed
    }
    origin := redact.URLOrigin(state.destination)
    if origin == "[invalid-url]" {
        return RedirectProbe{}, ErrRequestFailed
    }
    return RedirectProbe{
        Observed:          true,
        StatusCode:        state.statusCode,
        SourceURL:         redact.URLPath(state.sourceURL),
        DestinationOrigin: origin,
        InScope:           state.inScope,
        destination:       state.destination,
    }, nil
}
```

Notes:

- `resp.Body.Close()` without reading is deliberate. The `3xx` body is not
  evidence, may contain target-controlled bytes, and must not be retained.
  This may lose connection reuse for that response; the probe is a low-volume
  active check, not a crawl.
- If the recorded status is not `3xx`, or the origin cannot be represented,
  the method returns the existing sanitized `ErrRequestFailed` rather than an
  observation with an invalid field. `ErrRequestFailed` deliberately carries no
  URL, header, or body detail (`transport.go:38-41`, `:392-426`).
- `InScope` is computed in the callback from the same canonical destination
  that is recorded. The result does not recompute it; the callback and the
  result must agree by construction, and a future test should assert that
  agreement.
- `Observed: false` means the initial response was not a followable redirect.
  The probe does not report the final status code in that case; this capability
  is only for capturing a redirect.

### 4.6 Why the result is not an `*http.Response`

Returning the `3xx` response would expose the raw `Location`, `Set-Cookie`, and
other headers to the caller and make it easy to put them in a log or report.
The existing `observation.Response.Location` already carries a raw `Location`
on the passive path, but that is not a reason to add a new one on the transport
path. The probe returns a value type with a redacted origin and a single
documented transient accessor. This keeps the default transport contract
(`Do` returns a response) separate from the observation contract
(`DoRedirectProbe` returns metadata).

## 5. Zero-contact analysis

### 5.1 Any followable redirect, no proxy

The sequence is:

1. The initial in-scope request is sent through the hardened transport.
2. The in-scope server returns a `3xx` with a `Location`.
3. `CheckRedirect` receives the upcoming request and the `3xx` response.
4. `validateRequest` normalizes the target locally.
5. The probe branch records the status, source, destination, and local
   `scope.CheckURL` result, and returns `http.ErrUseLastResponse`.
6. `net/http` returns the `3xx` response and never calls `c.send` for the
   target.

Result: no DNS query for the target, no TCP connection, no TLS handshake, no
HTTP request, no proxy request. The destination is not contacted at all,
whether it is in scope or out of scope.

### 5.2 Any followable redirect, proxy mode

The probe branch runs before the proxy preflight. For any followable redirect
target it returns before `validateTargetResolution`, so the resolver is not
called and the proxy is not contacted for that hop. The guarantee is the same
as §5.1.

For the initial in-scope request, the existing proxy preflight still resolves
and validates the target before the request is sent; that behavior is
unchanged.

### 5.3 `InScope` is URL scope, not SSRF clearance

`scope.CheckURL` does not resolve hostnames. An in-scope hostname can resolve
to a loopback, private, link-local, metadata, or reserved address. The probe
never resolves or dials the destination, so it cannot distinguish that case.
`InScope: true` means only "the existing `CheckURL` policy would allow this URL
to be requested"; it is not an address-policy clearance.

This is safe for the probe because the probe never dials the destination. The
default `Do` path still enforces the existing dial-time address checks for any
request it actually sends (`transport.go:293-326`). A future module must not
describe `InScope: true` as "SSRF-safe" or as proof that the destination address
is public. If an address-policy observation is wanted later, it needs its own
design and its own label.

### 5.4 What is not guaranteed

- A malformed `Location` that `net/http` cannot parse fails before
  `checkRedirect` (`client.go:662-666`). The probe returns the sanitized
  transport error and no observation. The malformed value is not followed and
  not contacted.
- A non-HTTP(S) `Location` is rejected by `validateRequest`
  (`endpoint.NormalizeURL` accepts only HTTP and HTTPS). The probe returns the
  sanitized error and no observation. The passive analyzer's non-HTTP-scheme
  indicator remains a separate path.
- A `3xx` with no `Location` is returned by `net/http` as the final response
  (`client.go:655-660`); `Observed` is false. This is not a followable redirect
  and the probe does not report its status.
- The probe captures only the first followable redirect. It does not traverse a
  chain. A redirect chain that would become external at a later hop is not
  followed, so the later hop is not observed by this probe. This is deliberate:
  following the first hop would contact a destination. A module that needs a
  chain must issue separate probes or use the default path under its own
  review.
- The guarantee is about the blocked or captured target URL, not about a host
  that was already contacted for the authorized initial URL. If the redirect
  target is on the same host as the initial request, an idle connection may
  already exist, but no request is sent to the redirect target.
- `InScope` is not an address-policy guarantee (see §5.3).

No custom `RoundTripper` is required for any of the required cases. The only
technical constraint is the one `net/http` already imposes: the current
server's `3xx` must exist before the callback can inspect it.

## 6. Evidence and redaction

The future module may retain exactly these fields:

| Field | Source | Fetch required? |
| --- | --- | --- |
| Status code | `req.Response.StatusCode` on the captured redirect | No; already received from the in-scope server |
| Destination origin | `redact.URLOrigin(state.destination)` | No; local URL parse |
| In/out-of-scope label | `scope.CheckURL` result, represented as `InScope` | No; local policy check |
| Source URL | `redact.URLPath(state.sourceURL)` | No; already known from the request |

`InScope` means "the existing `scope.CheckURL` policy would allow following",
not merely "the host matches an authorized target". A literal blocked address
or an ambiguous path is also `false`, because `CheckURL` rejects it. That is the
same broad meaning the redirect analyzer's existing `scopeLabel` uses. It does
not mean the hostname resolves to a public address; see §5.3.

`redact.URLOrigin` returns only `scheme://host[:port]`; it discards path, query,
fragment, and userinfo (`internal/redact/redact.go:19-40`). That is the only
destination form allowed in findings, logs, terminal output, and reports.

`redact.URLPath` drops query and fragment values but keeps the escaped path
(`redact.go:45-70`). It is the same shape used by `findings.SafeURL`
(`internal/findings/finding.go:169-188`). A path can still contain sensitive
text; the module must pass `SourceURL` through the existing output sanitizer
like any other finding URL.

The full destination is available only through
`LocationForMatching()`. Its contract is:

- use it only to compare the `Location` with a candidate parameter value in
  memory;
- never log it, put it in an error, store it, or copy it into `Evidence`;
- use `DestinationOrigin` for every persisted or displayed destination.

`RedirectProbe.String()` deliberately omits both the full destination and the
source path, so ordinary `%v`/`%+v` logging is safe. `%#v` and direct accessor
use remain a code-review responsibility; no transport API can prevent a caller
from misusing a value it was explicitly given.

No raw response body, `Set-Cookie` value, authorization header, or other
header is retained. The `3xx` body is closed unread. The cookie jar may have
been updated with cookies from the in-scope `3xx` response by `net/http`'s
`send` path before the callback; that is existing in-scope behavior, not
destination contact, and it is not copied into the probe.

## 7. Compatibility and tests

### 7.1 Why the default path is unchanged

`Do` calls `c.do(req, nil)`. `checkRedirect` reads the probe state from the
request context; with no state it takes the current branch: follow in-scope
redirects, block out-of-scope redirects with the same sanitized error. No
request, header, redirect decision, rate-limit call, error value, or output
field changes for crawl, analysis, IDOR, or the capturing wrapper. The only
default-path code change is the mechanical extraction of the existing preflight
into `do` and one nil context lookup. The design requires that the extraction
preserve the current order of operations exactly.

### 7.2 Existing tests that constrain the default path

The complete set of tests that assert the blocked response is not exposed is:
`TestClientRedirectPolicy` (blocked and secret cases),
`TestClientDoesNotFetchOutOfScopeRedirect`, `TestCrawlerInitialErrors`
(`blocked redirect` case), `TestEndToEndBlockedRedirect`, and
`TestEndToEndExternalRedirectParameter` (which guards the passive path against
an accidental observed redirect). The other redirect tests below cover
in-scope following, not response discard.

These are the tests that would fail if the default path started returning a
`3xx` or retaining redirect metadata:

| Test | Location | What it asserts today | Default-path effect |
| --- | --- | --- | --- |
| `TestClientRedirectPolicy` | `internal/crawler/transport_test.go:300-363` | In-scope redirect is followed; blocked (`169.254.169.254`) and secret (`https://evil.example/?token=REDIRECT_SECRET`) redirects return `ErrBlockedRedirect`; loop returns `ErrTooManyRedirects`; limiter waits are counted; no secret or URL leaks. | Unchanged: no probe state, same errors, same follow behavior. |
| `TestClientDoesNotFetchOutOfScopeRedirect` | `internal/crawler/transport_test.go:365-389` | Outside server hit count is `0`; `ErrBlockedRedirect` is returned; neither the destination URL nor `REDIRECT_SECRET` appears in the error. | Unchanged; this is the primary no-contact regression test. |
| `TestCrawlerInitialErrors` (`blocked redirect` case) | `internal/crawler/crawler_test.go:347-385` | `ErrBlockedRedirect` is classified as itself, not collapsed into `ErrInitialFetch`; the stub client is called once. | Unchanged; crawler error mapping is untouched. |
| `TestEndToEndBlockedRedirect` | `tests/integration/cli_test.go:596-617` | Exit code is `ExitRuntime`; stderr contains `outside the authorized scope`; `REDIRECT_SECRET` does not leak. | Unchanged; the real crawl still aborts on a blocked redirect. |
| `TestEndToEndExternalRedirectParameter` | `tests/integration/cli_test.go:557-594` | A URL-like parameter with no observed `3xx` is only a parameter-only informational lead; it is not reported as an observed external redirect; exit is clean; no secret leaks. | Unchanged; this guards against capture accidentally leaking into the passive path. |
| `TestCapturingClientEnrichesFinalRedirectURL` | `internal/cli/capture_test.go:85-110` | An in-scope redirect is followed and the final URL is enriched in the observation. | Unchanged; the wrapper still sees only `Do`. |

Adjacent tests that must also stay unchanged because the probe must not weaken
the transport:

| Test | Location | What it proves |
| --- | --- | --- |
| `TestClientDialTimeSSRF` | `internal/crawler/transport_test.go:391-447` | Literal and resolved blocked addresses fail closed. |
| `TestClientProxyPreflightValidation` | `transport_test.go:449-461` | Proxy-mode target resolution is validated before use. |
| `TestClientProxyStillBlocksPrivateTarget` | `transport_test.go:496-518` | A private target never reaches the proxy. |
| `TestScopeOutOfScope` | `tests/integration/cli_test.go:386-395` | An out-of-scope initial URL is rejected with the existing scope error. |
| `TestIDORRejectsOutOfScopeResource` / `TestIDORRejectsOutOfScopeProfile` | `tests/integration/idor_test.go:277-325` | Initial/profile/resource scope rejections are unchanged. These are not redirect-hop tests, but they share the scope and error-sanitization expectations. |

The redirect analyzer unit tests (`internal/modules/redirect/redirect_test.go`)
and scoring tests feed synthetic observations and do not exercise the
transport; they are unaffected. The redirect parameter parity tests
(`leads_parity_test.go`) are also unaffected.

The design-only step that produced this document ran `gofmt -l .` (clean),
`go vet ./...` (clean), `go test -count=1 ./...` (pass), and
`go test -race -count=1 ./...` (pass), including `tests/integration`. No Go
file was changed, so these results confirm the current baseline, not the
future probe implementation.

### 7.3 Tests required when this is implemented

These are the minimum new tests; none is added by this design-only change:

1. `TestClientRedirectProbeObservesOutOfScope` — an in-scope `httptest` server
   redirects to an outside `httptest` server; the probe returns
   `Observed=true`, the `302` status, the outside origin, `InScope=false`, and
   the inside source; the outside hit count is `0`.
2. `TestClientRedirectProbeDoesNotFollowInScope` — an in-scope `/start`
   redirects to an in-scope `/final`; the probe returns `Observed=true`, the
   `302` status, the same-origin destination, `InScope=true`; the `/final` hit
   count is `0`. This proves the probe stops even when the destination is
   authorized.
3. `TestClientRedirectProbeDoesNotResolveDestination` — the redirect target is
   an out-of-scope hostname; a fake resolver records zero lookups for it. This
   proves the no-DNS half of the guarantee, not just the no-TCP half.
4. `TestClientRedirectProbeDefaultDoUnchanged` — on the same fixture, `Do`
   still follows the in-scope redirect and still returns `ErrBlockedRedirect`
   for the out-of-scope redirect; the default path is unchanged.
5. `TestClientRedirectProbeRedaction` — a destination with a secret query
   value produces an origin without the secret; `String()` does not contain
   the destination path, query, or secret; `LocationForMatching()` is the only
   way to see the full target.
6. `TestClientRedirectProbeMalformedLocation` — a malformed `Location` returns
   the sanitized transport error and does not leak the raw value.
7. `TestClientRedirectProbeInitialOutOfScope` — an out-of-scope initial URL
   returns the existing scope error and makes no request.
8. `TestClientRedirectProbeConcurrentIsolation` — concurrent probes on one
   client keep separate results; run under `-race`.
9. `TestClientRedirectProbeProxyNoResolution` — proxy mode, an in-scope or
   out-of-scope redirect hop, zero resolver calls and zero proxy requests for
   the hop.
10. `TestClientRedirectProbeStopsAtFirstHop` — a redirect chain whose second
    hop would be external is not traversed; the probe reports only the first
    hop.

The existing integration tests must pass without modification. A module-level
end-to-end test belongs to the future module, not this transport change.

## 8. Risk assessment

This is a **small additive transport change**, not a new architecture.

What makes it small:

- one new exported type and one new method on the concrete client;
- one unexported context key and state struct;
- one branch inside `checkRedirect` that stops at the first followable redirect;
- one mechanical extraction of the existing `Do` preflight into a shared
  helper;
- one new import (`internal/redact`) in `crawler`;
- no new dependency, flag, config field, report field, exit code, interface
  change, `http.Client`, `http.Transport`, or `RoundTripper`;
- no change to `internal/validation`, `ActiveAllowed`, the crawler, the
  analysis engine, IDOR, or the redirect module.

What makes it security-sensitive enough for focused review:

- it touches the single hardened transport that every production request uses;
- it returns a `3xx` response that the default path deliberately discards;
- it must preserve the exact `ErrUseLastResponse` return value, because
  `net/http` compares it by identity;
- the probe branch must run before the default scope/proxy/rate-limit branch,
  so no captured redirect target reaches the proxy preflight, the limiter, or
  a dial;
- it must not leak the raw `Location` through the result, `String()`, errors,
  logs, or evidence;
- it must not present `InScope` as an SSRF clearance;
- it must close the `3xx` body unread;
- it must not change any default-path test.

The review checklist is therefore: callback ordering, exact sentinel,
stop-before-preflight, no-contact counters, redaction, body closure, and the
existing test inventory in §7.2. That is a focused security review of a small
diff, not a separate architectural review. If the project's process requires
an architecture review for any shared-transport change, follow that process,
but the design introduces no new trust boundary or network layer.

## 9. Implementation plan when approved

1. Extract the existing `Do` preflight into an unexported `do(req, state)`
   without changing its order or any default-path error.
2. Add `RedirectProbe`, `redirectProbeState`, `redirectProbeKey`,
   `DoRedirectProbe`, and the callback branch.
3. Add the tests in §7.3 and keep every test in §7.2 unchanged.
4. Run `gofmt -l .`, `go vet ./...`, `go test -count=1 ./...`, and
   `go test -race -count=1 ./...`.
5. Confirm with fixtures that the outside server hit count is `0`, the
   in-scope landing page hit count is `0`, and the resolver lookup count for
   the redirect host is `0`.
6. Do not wire the future module, the active gate, or a request budget in the
   same change. Those are separate, reviewable steps.

Acceptance criteria:

- existing default-path tests pass without edits;
- the new probe tests pass under `-race`;
- no raw `Location` appears in `RedirectProbe.String()`, errors, or test
  output;
- the redirect destination is neither resolved nor requested, even when it is
  in scope;
- no new `http.Client`, `http.Transport`, `RoundTripper`, flag, or schema
  field is introduced.

## 10. Explicitly out of scope

- The XSS marker module.
- The CSRF decision.
- The `ActiveAllowed()` gate and any `internal/validation` bug.
- The redirect module's finding classification, status, severity, confidence,
  parameter matching, or request budget.
- Wiring `approved_redirect_target`; that scope field remains unused by this
  design and needs its own decision.
- Any change to the passive crawler's behavior or observations.
- Any claim that an observed redirect is `validated`. This design only
  captures a redirect; the module must decide what conclusion, if any, the
  evidence supports.

## Appendix: exact Go and project references

| Reference | What it establishes |
| --- | --- |
| `/usr/lib/go/src/net/http/client.go:65-79` | `CheckRedirect` contract; ordinary error versus `ErrUseLastResponse`; callback signature. |
| `/usr/lib/go/src/net/http/client.go:609-768` | The redirect loop and the ordering of callback versus next send. |
| `/usr/lib/go/src/net/http/client.go:677-685` | The redirect request is built with `Response: resp`. |
| `/usr/lib/go/src/net/http/client.go:711` | `checkRedirect` is called before the next hop is sent. |
| `/usr/lib/go/src/net/http/client.go:716-718` | `ErrUseLastResponse` returns the current response with `nil` error. |
| `/usr/lib/go/src/net/http/client.go:720-739` | Ordinary errors close the response body and return response plus error. |
| `/usr/lib/go/src/net/http/client.go:745` | The next hop is sent only after the callback returns `nil`. |
| `/usr/lib/go/src/net/http/request.go:325-328` | `Request.Response` is the redirect response that caused the request. |
| `internal/crawler/transport.go:186-221` | `Do` preflight and the current response discard on error. |
| `internal/crawler/transport.go:230-249` | Current `checkRedirect` scope, proxy, and limiter behavior. |
| `internal/crawler/transport.go:253-281` | Method/body/URL/Host validation. |
| `internal/crawler/transport.go:293-326` | Dial-time DNS and address validation. |
| `internal/crawler/transport.go:392-426` | Sanitized transport errors. |
| `internal/redact/redact.go:19-40` | `URLOrigin` drops path, query, fragment, and userinfo. |
| `internal/redact/redact.go:45-70` | `URLPath` drops query and fragment values. |
| `internal/scope/scope.go:187-235` | `CheckURL` is local for hostnames and literal-IP policy. |
| `internal/scope/scope.go:239-269` | `ValidateAddr` address policy. |
| `internal/modules/redirect/redirect.go:124-176` | The analyzer expects a `3xx` observation with a `Location`. |
| `internal/modules/redirect/redirect.go:305-324` | Evidence retains the status, origin, and scope label, not the full destination. |
| `internal/crawler/crawler.go:280-307` | The crawler returns on a transport error and captures only the final response. |
| `docs/M5_AUDIT.md` §6.2, §7 | The audit's reachability finding and transport constraints. |
