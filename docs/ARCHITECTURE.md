# EndEye Architecture

Status: **Milestone 5 partial (redirect validation only)**. This document
describes the contracts and boundaries already implemented, plus the
constraints later milestones must satisfy. Milestones 1-2 provide configuration,
scope/SSRF enforcement, a bounded crawler, and HTML/form discovery. Milestone 3
adds a bounded observation handoff, static-only JavaScript analysis, six
registered passive analyzers, and deterministic finding deduplication.
Milestone 4 adds strict auth profiles, fully isolated identity sessions,
authentication-state classification, an explicit resource manifest, and a
fail-closed IDOR comparison phase. Milestone 5 adds a no-follow redirect probe
and one directly wired redirect-validation check with a two-marker control.
XSS marker, CSRF active validation, and a shared validation framework are not
implemented.

## Design goals

1. Make authorization and scope a single, testable boundary.
2. Make unsafe behavior impossible by construction where practical, not by
   convention.
3. Keep analyzers deterministic and injectable: HTTP, clock, logger, and scope
   are interfaces.
4. Never leak secrets or full PII into any output sink.
5. Produce only evidence-backed findings; "validated" is a deliberate state.
6. Avoid global mutable state so tests and concurrent scans are isolated.
7. Keep passive analysis offline: analyzers receive already-fetched data only.

## Package graph

```text
cmd/endeye
  -> internal/cli
       -> internal/config
            -> internal/core, internal/endpoint
       -> internal/scope
            -> internal/endpoint
       -> internal/redact
       -> internal/crawler
            -> internal/core, internal/discovery, internal/endpoint,
               internal/observation, internal/scope
       -> internal/analysis
            -> internal/core, internal/endpoint, internal/findings,
               internal/javascript, internal/observation
       -> internal/modules
            -> internal/modules/{xss,csrf,gdpr,pii,redirect,misconfig,iac}
       -> internal/discovery
            -> internal/endpoint, internal/observation
       -> internal/auth
            -> internal/core, internal/endpoint
       -> internal/idor
            -> internal/auth, internal/core, internal/crawler,
               internal/endpoint, internal/findings
       -> internal/redirectcheck
            -> internal/core, internal/crawler, internal/endpoint,
               internal/findings, internal/redact

internal/core
  -> internal/endpoint
  -> internal/findings
  -> internal/observation

internal/findings
  -> internal/endpoint
  -> internal/redact

internal/javascript
  -> internal/findings
  -> internal/observation

internal/modules/pii
  -> internal/findings
  -> internal/redact

internal/endpoint    (stdlib only)
internal/redact      (stdlib only)
internal/observation (data model only)
```

`internal/redact` is an intentional addition to the requested layout: hard
rules 6 and 7 require one redaction boundary, and splitting it between
reporting and logging would duplicate policy. Future packages must import it
rather than inventing masking.

`internal/observation` is a data-only handoff package. It exists so analyzers
can consume bounded responses and scripts without importing the crawler or
holding a live HTTP response.

The `reporting` package is a real JSON/HTML writer with atomic, private file
output. `storage` remains a package-documentation placeholder. `internal/auth`,
`internal/idor`, and `internal/redirectcheck` are real active packages. The
unused `internal/validation` scaffold was deleted; there is no generic active
module registry or shared validation framework.

## Core contracts

Defined in `internal/core/contracts.go`:

```go
type Module interface {
    Name() string
    Description() string
    Analyze(ctx context.Context, in ScanInput) ([]findings.Finding, error)
}

type ActiveModule interface {
    Module
    Validate(ctx context.Context, in ScanInput, candidates []findings.Finding) ([]findings.Finding, error)
}
```

`ScanInput` contains a defensive endpoint snapshot, bounded observations and
scripts, the scope interface, an HTTP client interface, auth sessions, mode,
logger, and clock. The endpoint snapshot deep-copies every slice and form so
modules cannot mutate the registry. `Now()` uses the injected clock, falling
back to UTC system time, so analyzers never call `time.Now` directly.

The passive analysis engine clears `ScanInput.HTTP` and `ScanInput.Sessions`
before invoking modules. This makes the offline boundary structural: a passive
module has no client to fetch with and no session to reuse. The scope is kept
because redirect analysis labels destinations as in/out of scope without
performing a request.

`internal/core/registry.go` is a per-instance registry. Registration order is
stable, duplicate and nil modules are rejected, and names are lowercase
identifiers. There is no package-global registry. Registration is expected at
startup, not concurrently.

Typed enums:

- `findings.Status`: `discovered`, `suspected`, `potential`, `validated`,
  `inconclusive`, `not_applicable`.
- `findings.Severity`: `informational`, `low`, `medium`, `high`, `critical`.
- `findings.Confidence`: `low`, `medium`, `high`.
- `core.Mode`: `passive`, `active`.
- Endpoint method/source/location/type/class/auth-context enums.

## Endpoint model

`internal/endpoint` contains URL normalization, the endpoint model, and an
immutable snapshot. Key behavior:

- Only absolute `http`/`https` URLs are accepted.
- URL credentials, fragments, ambiguous numeric host forms, non-ASCII hosts,
  empty/invalid ports, whitespace, control characters, and backslashes are
  rejected.
- Scheme/host are lowercased, default ports are stripped, IPv6 is canonicalized,
  and an empty path becomes `/`.
- Query strings are preserved. Paths are not cleaned during normalization
  because that could change request semantics; scope matching cleans paths
  separately for prefix checks.
- State-changing form methods are representable but `Method.Requestable()`
  allows only GET, HEAD, and OPTIONS. The transport calls this policy point
  before every request and redirect.

## Observation handoff

`internal/observation` defines the only data path from the crawler to passive
analysis:

- `Response` carries URL, method, status, content type, a bounded body,
  truncation state, `Location`, selected security headers, cookie **metadata**,
  auth context, and discovery time.
- `Cookie` deliberately has no value field. Analyzers can reason about
  `SameSite`, `Secure`, and `HttpOnly`, but session values never enter the
  analysis layer.
- `Script` carries either fetched external source or inline source, the page
  that referenced it, truncation state, and discovery time.
- `CloneResponse`, `CloneResponses`, and `CloneScripts` deep-copy mutable
  fields. The engine clones again before invoking modules, so one analyzer
  cannot mutate another's view or the crawl capture.

Crawler defaults:

- Response body read limit: 2 MiB.
- Analysis body window: 512 KiB; exceeding it sets `Truncated`.
- External script cap: 100; each script source is capped at 512 KiB.
- External scripts must pass scope and exclusion checks, return a 2xx status,
  and have a JavaScript-like content type. Non-2xx, non-JavaScript, and
  out-of-scope scripts are counted as script errors and are not analyzed.
- Script fetch errors and cap state are summarized; they do not abort the
  crawl. Context cancellation is propagated.

The crawler still performs only GET requests. Observations are captured for
pages it already fetched; analyzers never cause additional page requests.

## Auth profiles and identity isolation

`internal/auth` is a strict, offline profile parser plus a session/state model.
It performs no login flow and submits no credentials.

### Profile parsing

- Strict JSON with unknown fields and trailing values rejected; maximum 1 MiB.
- Required: `name`, `base_url`, `authenticated_indicator`, and
  `unauthenticated_indicator`.
- Indicators require an absolute HTTP(S) `url` and a `status` in 100-599. An
  optional `body_contains` marker is limited to 4 KiB and matched
  case-sensitively against a bounded probe body.
- `base_url` may not contain a query or fragment; indicator URLs may contain a
  query.
- Cookies and headers are `{name, secret_env}` references only. There is no
  JSON field for a plaintext secret. Duplicate names, invalid names, forbidden
  hop-by-hop/framing headers, and invalid environment-variable names are
  rejected.
- On Unix-like systems the profile must be a regular file with no group/other
  permission bits. Windows has no equivalent mode check.
- `Resolve` reads referenced environment variables. Missing or empty values
  fail closed; errors identify only the field position and environment-variable
  name. `Credentials` and `Session` implement `String`/`GoString` redaction.

### Session isolation

Each role (`identity-a` or `identity-b`) owns:

- a private `http.CookieJar`;
- a private header set applied by `Session.Apply`;
- a separate scope-enforcing `crawler.Client` configured with that jar;
- separate request state and response metadata.

No cookie jar, authorization header, credential value, or client is shared.
The profile `name` is display metadata only; findings and summaries use the
fixed role names so user metadata does not leak into output.

### Authentication state

`Evaluate` probes both operator-supplied indicators with the identity's client
and session, then classifies pure signals:

- `authenticated`: only the authenticated indicator matched.
- `unauthenticated`: only the unauthenticated indicator matched.
- `expired`: the authenticated probe was rejected with 401/403 or redirected to
  the unauthenticated indicator; an unauthenticated match is consistent with
  this state.
- `indeterminate`: indicators conflict or neither matches, or any probe fails.

Probe transport failures are sanitized to `ErrProbeFailed`; they never include
the URL, headers, cookies, or response body. Probe bodies are bounded and are
not retained in findings.

## IDOR comparison

`internal/idor` runs only after passive analysis and only when the CLI gate is
satisfied. The passive `iac` analyzer remains inert; IDOR is a separate active
phase, not a mode switch inside a passive analyzer.

### Manifest

- Strict JSON `resources` array, non-empty, maximum 10,000 entries, 1 MiB file.
- `id`: unique, non-empty, at most 128 bytes, no whitespace/control characters.
  It is used only as a hashed output fingerprint, never to build a URL.
- `url`: absolute HTTP(S), no fragment, normalized by `endpoint.NormalizeURL`,
  and checked by `scope.Manager.CheckURL`.
- `owner`: exactly `identity-a` or `identity-b`.
- `method`: exactly `GET`, `HEAD`, or `OPTIONS`.
- Unknown fields, trailing values, duplicates, bad URLs, unsupported methods,
  out-of-scope entries, and empty manifests fail closed.
- There is no enumeration, guessing, incrementing, or discovery of resource IDs.

### Comparison and classification

`Checker` builds two independent clients with the same scope but distinct jars.
Before probing, it revalidates the manifest against the scope as a defense in
depth. It then probes both identities. If either is not `authenticated`, no
resource request is sent; every resource receives
`authentication_indeterminate`.
Otherwise, each resource is requested once as its owner and once as the other
identity, owner first, through the existing transport.

| Classification | Decision policy |
| --- | --- |
| `authentication_indeterminate` | Either identity is not authenticated |
| `insufficient_evidence` | A request failed, or the owner status is not 2xx |
| `access_denied` | Owner or comparison status is 401/403 |
| `owner_access_observed` | Owner is 2xx and comparison is not 2xx |
| `public_resource_or_shared_access` | Both GET bodies are byte-identical |
| `cross_identity_access_suspected` | Both GETs are 2xx with distinct, non-empty, untruncated bodies |
| `inconclusive` | HEAD/OPTIONS, empty bodies, or truncated distinct bodies |

HTTP 200 is never sufficient by itself. Identical generic pages are treated as
public/shared, not as a bypass. Distinct bodies remain only **suspected**;
EndEye does not claim protected-resource access without distinguishing
evidence. Findings use module `iac`, deterministic IDs, `findings.SafeURL`, a
hashed resource fingerprint, statuses, and body-relation labels. They never
contain credentials, cookies, tokens, PII, or response bodies and are never
marked `validated`.

### Fail-closed gate

IDOR runs only when **all** of these hold:

1. Explicit `--active` (the resolver's double gate).
2. Scope profile `authorized: true` and `allow_active: true`.
3. Both `--auth-a` and `--auth-b` profiles load, pass permissions, resolve
   secrets, and pass scope checks.
4. `--resources` loads, validates, and passes scope checks.
5. Module selection contains `iac`.

Any missing or invalid condition returns a usage error before the crawl starts.
`--resources` without `--active` or without `iac` is rejected, and active `iac`
without a manifest is rejected.

## Static JavaScript analysis

`internal/javascript` is a static-only analyzer. It tokenizes source text and
never executes, evaluates, or loads JavaScript.

- Limits: `MaxSourceBytes` 2 MiB per source, `MaxTokens` 200,000. Malformed
  input returns partial results rather than panicking; truncated input is
  recorded.
- Routes: string literals that look like absolute paths or absolute HTTP(S)
  URLs, reduced to a path. Asset extensions, whitespace, template
  interpolation, `..`, and ambiguous `//` paths are rejected.
- Methods: `fetch(url, {method: ...})` and `XMLHttpRequest.open(method, url)`.
  `GET` is assumed when `fetch` has no method option. Only known HTTP verbs are
  reported.
- Sources: `location.search`, `location.hash`, `location.href`,
  `document.URL`, `document.referrer`, and `URLSearchParams`.
- Sinks: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `eval`, `Function`,
  `document.write`, and `document.writeln`.
- Relationships: a source appearing directly in a sink expression has high
  confidence; a source assigned to a simple variable and then used in a sink
  has medium confidence. Relationships are conservative and are not proof of
  exploitability.
- Redirects: `location.href` assignments, `location = ...` assignments,
  `location.assign`/`replace` calls, and `window`/`document`/`top`/`self`
  location variants. A redirect is marked tainted when a browser URL source
  flows into the destination expression.
- Routes, methods, sources, sinks, and relationships are sorted and
  deduplicated per file, so repeated scans produce identical reports.

The analyzer does not attempt full JavaScript parsing, scope analysis, minified
identifier recovery, or runtime evaluation. It is intentionally a signal
generator, not a browser.

## Passive analyzers

`internal/modules` registers all built-in analyzers per scan. Registration is
per-instance; there is no global registry. The default selection is
`xss,csrf,gdpr,pii,redirect`; `iac` and `misconfig` are opt-in. Passive `iac`
remains inert. Active IDOR comparison is a separate phase.

All analyzers:

- accept only `core.ScanInput` and make no network requests;
- honor context cancellation between observations/endpoints;
- produce findings through `findings.New`, with URL, method, parameter,
  status, severity, confidence, evidence summary, evidence location,
  remediation, and timestamp;
- never set `validated`;
- use `findings.SafeURL` for URLs stored in findings and evidence.

### `xss`

- Considers GET endpoints with query parameters.
- Looks up the retained response by normalized URL. If no body is available,
  emits an inconclusive informational finding explaining the limitation.
- If the response is not HTML, skips reflection analysis.
- For each query parameter with a non-empty value, searches the body for the
  value and classifies the surrounding context (text, attribute, script, etc.).
- Unencoded reflection: `potential`, medium severity, medium confidence.
- Observed contextual encoding: `discovered`, informational, high confidence.
  Encoding is still not treated as proof of safety.
- Static DOM relationships become `potential`, medium severity, confidence from
  the JavaScript analyzer. A sink without a relationship is `discovered`, low
  severity, low confidence.
- Never retains the reflected value in evidence.

### `csrf`

- Inspects discovered forms with POST, PUT, PATCH, or DELETE methods. It never
  submits them.
- Recognizes common token field names (`csrf`, `csrf_token`, `_csrf`,
  `authenticity_token`, `xsrf_token`, `__RequestVerificationToken`, and
  variants).
- Token field observed: `discovered`, informational, high confidence.
- No token field observed: `suspected`, medium severity, **low** confidence.
  This deliberately does not trigger exit code 1 because absence in one passive
  observation is weak evidence.
- Records hidden field names and cookie attributes (`SameSite`, `Secure`,
  `HttpOnly`). Cookie values are never available to the analyzer.

### `gdpr`

- Reports technical privacy indicators, never legal conclusions.
- Uses the PII detector for masked pattern matches.
- Walks JSON field names up to depth 8 to identify sensitive fields (for
  example email, phone, government ID, financial, health, or credentials).
- PII matches: `potential`, medium severity, medium confidence.
- A high-risk field name without a value match: `suspected`, medium severity,
  medium confidence.
- Three or more sensitive fields in one response: excessive-data indicator,
  `potential`, low severity, medium confidence.
- Field names and masked samples are evidence; raw values are not retained.

### `pii`

- Conservative patterns: email, US SSN, UK National Insurance number, payment
  card (Luhn-checked), IBAN (mod-97 checked), and phone numbers with context.
- Overlaps are removed with a category priority so a card number is not also
  reported as a phone number.
- Results are aggregated per category with count, first line, confidence, and a
  masked sample. Raw matched values exist only inside `Detect` and are never
  returned.
- Severity: phone low; email medium; government ID and financial high.
- Findings are `potential` and never `validated`.

### `redirect`

- Redirect-like query parameter names: `redirect`, `redirect_uri`, `return`,
  `returnurl`, `next`, `continue`, `destination`, `callback`, `url`, `target`,
  `goto`.
- Resolves the observed value against the page URL. A different host is
  `potential`, medium severity, medium confidence. An internal destination is
  `discovered`, informational. A name with no value is `inconclusive`.
- For observed 3xx responses, inspects `Location` without following it.
  External destinations are `potential` medium; internal destinations are
  informational; missing/invalid `Location` values are inconclusive or low
  severity.
- Static client-side redirects with a tainted URL source are `suspected`,
  medium severity, low confidence.
- External destinations are displayed as origins only; query/fragment values
  are not retained.

### `iac`

The passive analyzer remains intentionally inert. It preserves the module
interface and registration contract but performs no identity comparison,
resource enumeration, or unauthorized access. The controlled M4 comparison runs
in `internal/idor` after the passive phase and only behind the full active gate.

## Analysis engine

`internal/analysis` is the passive orchestration layer:

- `New` rejects nil modules, empty names, and duplicate names.
- `Analyze` clones observations and scripts, strips HTTP/sessions, computes
  JavaScript summary counts, runs modules in selection order, rejects any
  validated or structurally invalid finding, and deduplicates the combined
  output.
- `Result` reports endpoint/form counts, JavaScript file/route/method counts,
  and findings.
- `HasReportableFinding` implements the exit-code policy: medium severity or
  higher **and** confidence medium or higher. Low-confidence medium findings
  (notably CSRF token absence) do not fail a scan.

After the passive result is complete, the CLI may run the gated IDOR phase and
merge its findings through the same deterministic `Deduplicate` function. The
analysis engine itself never receives auth sessions or an HTTP client, so the
offline passive boundary is unchanged.

### Deduplication

Finding IDs are deterministic:
`fnd_` + SHA-256(module, normalized URL, method, parameter, title). Timestamp,
severity, confidence, and evidence do not affect identity, so repeated
observations collapse to one finding.

`Deduplicate` sorts by module order, URL, parameter, title, and ID. For
duplicate IDs it:

- chooses the strongest status, then severity, then confidence;
- keeps the earliest non-zero timestamp;
- merges non-conflicting evidence details, summary, location, remediation, and
  references deterministically.

The result is stable regardless of module completion order or repeated crawl
observations.

## Finding model

`internal/findings` enforces:

- `ID = "fnd_" + SHA-256(module, normalizedURL, method, parameter, title)`.
  Timestamp, severity, and evidence do not affect identity.
- `Validated` must be false for every status except `validated`.
- A `validated` finding must have non-empty structured evidence.
- Timestamps are supplied by the caller/clock; the model never calls
  `time.Now` itself.
- Evidence is structured metadata, not raw bodies. Modules must use
  `internal/redact` before storing evidence.
- `Evidence.Location` identifies where the observation came from (response
  body line, script line, header, or form).

Reflection or a pattern match can be recorded as `potential`/`suspected`; it is
not sufficient for `validated`. Only an active module with a controlled-check
result may produce `validated`, and the passive engine rejects such a result.

`SafeURL`/`SafeURLValue` normalize a URL and drop its query and fragment
values, because query values can contain tokens or PII. Parameter names are
recorded separately in `Finding.Parameter` and evidence details.

## Redaction and secrets

`internal/redact` is the single sink policy:

- `URLOrigin` returns only scheme/host/port; it discards path, query, fragment,
  and userinfo. CLI summaries use this.
- `URLPath` keeps the escaped path but drops query/fragment values. Findings use
  this through `findings.SafeURL`.
- `Email`, `Phone`, `Identifier`, `Financial`, and `Card` provide masked
  samples.
- `Secret` always returns `[REDACTED]`.
- `URLQueryKeys` returns only sorted parameter names.

CLI usage errors are sanitized. pflag/Cobra raw value errors are replaced with a
generic "invalid command-line arguments" message so a mistyped secret is not
echoed. Configuration validation errors never include URL, proxy, or env values.
URL credentials and proxy credentials are rejected outright. Auth cookies and
tokens are only accepted as private profile files plus environment-variable
references; plaintext secret fields are not representable. Profile parse,
permission, and missing-secret errors identify field positions and environment
variable names only. IDOR findings retain safe URLs, statuses, body-relation
labels, and a hashed resource fingerprint; they never retain response bodies or
credential material.

PII is masked inside the detector before a `Match` leaves the package. Findings
retain category, count, line, confidence, and a masked sample only. Raw values
are never placed in evidence, logs, terminal output, or errors.

## Configuration

`internal/config` resolves, in order: defaults, JSON file, `ENDEYE_*`
environment, explicit flags. Only flags present on the command line override
lower layers. Slice values replace rather than merge.

Validation happens before scope loading or any network I/O:

- Target is a normalized HTTP(S) URL.
- Depth 0-10, threads 1-50, timeout 100ms-5m, finite rate 0.1-1000,
  max pages 1-100000.
- Log level is known.
- Output extension is `.json`, `.html`, or `.txt`; reports are written
  atomically with private permissions and contain only redacted scan data.
- Exclude patterns are valid globs or `re:` regular expressions.
- Proxy URLs are HTTP(S), have no credentials, query, fragment, or path.
- IAC requires both auth profile paths.
- `--resources` requires `--active` and `iac`; active `iac` requires an explicit
  manifest.
- Active requires a scope path at this layer; the CLI additionally checks the
  scope's `allow_active`.
- Auth profile paths are regular files and, on Unix-like systems, must be
  private before the crawl starts. Profile/manifest parsing and scope checks
  happen before any comparison request.

### Active-mode double gate

Active mode requires **all** of:

1. Explicit `--active` on the command line. A config file or `ENDEYE_MODE` may
   set `active`, but it is rejected unless the flag is also present.
2. `--scope` (or a config/env scope path) that loads successfully.
3. Scope profile `authorized: true` and `allow_active: true`.

This is stricter than ordinary precedence on purpose. A persisted config file
must not be able to turn a passive invocation into an active one. `--passive`
overrides an active env/config mode and forces passive.

The IDOR phase adds a second, independent gate on top of this: both auth
profiles, an explicit manifest, and `iac` are required. Active mode without IDOR
continues to run only the passive crawler and analyzers. No payloads, form
submissions, logins, or state-changing requests are enabled.

### Default modules

The default set is `xss,csrf,gdpr,pii,redirect`. `iac` is excluded because it
requires two auth profiles; `misconfig` is an opt-in server-configuration
review. The selector `all` expands to all seven modules and therefore also
requires both auth profiles. Passive `iac` remains inert even when selected;
active IDOR runs as a separate gated phase.

### Configuration file path

The requested flag list did not name a config-file flag. Because config
precedence is required, `--config` and `ENDEYE_CONFIG` are added as a small,
documented extension. There is no implicit discovery of a file, avoiding
surprise loading from the current directory or home directory.

## Scope and SSRF boundary

`internal/scope` is the only authorization/address-policy implementation.

### Profile

Strict JSON; unknown fields are rejected. Required: `name`, `authorized: true`,
`authorization_reference`, and at least one target. Optional: `allow_active`,
`lab_mode`, `allow_metadata`, `approved_redirect_target`.

- `allow_metadata` requires `lab_mode`.
- Profiles and config files are limited to 1 MiB.
- Errors do not echo target URLs or credentials.

### Target forms

- `example.com`: any HTTP(S) scheme/port.
- `https://example.com`: HTTPS, default port 443.
- `https://example.com:8443/app`: scheme, port, and path-prefix constraint.
- `*.example.com`: strict subdomains, not the apex.
- CIDR: matches IP-literal URLs only.
- `--include-subdomains` broadens exact hostname targets; it never broadens an
  IP target or makes a wildcard match its apex.

Scope matching cleans decoded paths for prefix checks and rejects ambiguous
paths containing NUL/backslash. This blocks `/app/../admin` and encoded dot
segment escapes. URL query/fragment do not affect scope.

### Implicit scope

Without `--scope`, passive mode gets an implicit scope of the exact initial
scheme, host, and port. It is passive-only, has no lab mode, and optionally
includes subdomains with the flag. This keeps scope checks centralized while
allowing ordinary passive use.

### SSRF policy

`CheckURL` handles literal IPs immediately and special-use hostnames before
target matching. `ValidateAddr` is the reusable resolved-address check:

- Blocked unless lab mode: loopback, RFC1918, IPv6 ULA, link-local, CGNAT, and
  deprecated IPv6 site-local.
- Blocked unless `allow_metadata` (and therefore lab mode): known cloud metadata
  addresses and hostnames.
- Always blocked: unspecified, multicast, documentation, benchmarking,
  NAT64/6to4/Teredo-style special ranges, and other non-global/reserved ranges.
- IPv4-mapped IPv6 addresses are unmapped before checks.

The transport resolves hostnames at dial time and validates **every** resolved
address before connecting. Mixed public/internal answers fail closed. The
dialer then connects to one of those validated IPs rather than re-resolving,
which prevents a rebinding window between check and connect. Literal IPs are
validated by `CheckURL` before any dial. In proxy mode, `DialContext` sees only
the proxy address, so the transport additionally resolves and validates the
target as a preflight; the proxy still resolves independently, which is a
documented trade-off rather than a guarantee.

Path-prefixed scope targets also reject paths containing a second layer of
percent-encoded dot segments, slashes, backslashes, or NUL. Host-wide targets
already cover every path and remain permissive.

## Transport and crawler

`internal/crawler` contains the only production HTTP client and the crawler.

### Transport

- `Do` rejects any method except GET, HEAD, and OPTIONS and rejects request
  bodies or declared body lengths.
- The request URL is normalized before it is sent, so the URL that passed the
  scope check is the URL on the wire. A `Host` override that differs from the
  URL host is rejected.
- `CheckURL` runs before every initial request and every redirect hop.
  Out-of-scope redirects return `ErrBlockedRedirect`; chains beyond the limit
  return `ErrTooManyRedirects`.
- `CheckRedirect` re-applies method, body, and scope policy, and waits on the
  rate limiter again.
- `DialContext` resolves the target, validates every address with
  `ValidateAddr`, then dials a validated IP. A resolver failure or an empty
  answer is `ErrResolutionFailed`; no connection is attempted.
- TLS verification is mandatory and minimum TLS 1.2 is enforced.
  `InsecureSkipVerify` is rejected.
- Proxy credentials are rejected. Proxy URLs must be HTTP(S) with a valid host
  and port. The configured proxy listener is treated as trusted operator
  infrastructure and is exempt from target address policy; target URLs and
  redirects are still scope-checked and preflight-resolved.
- Request pacing is global to the client (`golang.org/x/time/rate` by default),
  and the client timeout covers the whole request.
- `ClientOptions.Jar` optionally attaches one identity's private cookie jar.
  Each IDOR identity gets a distinct client and jar; the anonymous crawler
  leaves it nil. Cookies never cross identities.
- All `*url.Error` values are sanitized. Go's error text includes the full
  request URL, so the transport returns `ErrRequestFailed` (with sentinels
  preserved for `errors.Is`) instead of forwarding URL/query content.

### Crawler

- Breadth-first by depth level, with a visited set keyed by normalized URL.
  Fragments are stripped before deduplication.
- Limits: depth, total pages, workers, per-response body size (2 MiB default),
  and redirect count. Page truncation is reported, not silently ignored.
- Exclusions use the validated config patterns: path globs (including a base
  name match) or `re:<regex>`.
- Only HTML/XHTML responses are parsed; other content types are recorded as
  page endpoints without link or form extraction. A malformed `Content-Type`
  falls back to content sniffing.
- Forms are recorded but never submitted. Form actions must pass the same
  scope/exclude predicate as links.
- Results and endpoint insertion order are deterministic even with concurrent
  workers: workers write into indexed result slots and the caller merges in URL
  order.
- After the page crawl, in-scope external scripts are fetched once each with
  GET, checked for a 2xx status and JavaScript-like content type, and bounded by
  count and size. Inline scripts are retained when their type is JavaScript.
  Script errors and the script cap are counted separately from page errors.
- Response observations retain only a bounded analysis body, selected headers,
  and cookie metadata. Cookie values are discarded.

### Discovery

- Extracts `<a>`, `<area>`, `<iframe>`, `<frame>`, and meta-refresh navigation
  targets, with `<base href>` resolution.
- Parses GET/POST forms, input names and coarse types, select/textarea names,
  hidden-field metadata, and query parameters. Values are never stored.
- Extracts external `<script src>` references and inline JavaScript for
  recognized JavaScript types; non-JavaScript script blocks are ignored.
  External script URLs are filtered through the same scope/exclude predicate.
- The registry deduplicates by method, normalized URL, and auth context, and
  merges parameters, forms, classes, and observations from repeated sightings.

## Hard-rule enforcement map (Milestone 4)

| Rule | M4 enforcement | Tests |
| --- | --- | --- |
| 1. Passive default; active needs flag + scope | Resolver double gate; CLI scope `allow_active` check; IDOR additionally requires both profiles, manifest, and `iac` | `TestResolveActiveRequiresExplicitFlag`, `TestActiveRequiresScope`, `TestActiveScopeMustAllow`, `TestActiveEnvRequiresExplicitFlag`, `TestIDORRequiresCompleteGate`, `TestPassiveDefaultsAndNoSecretOutput` |
| 2. GET/HEAD/OPTIONS only | `Client.validateRequest` and `CheckRedirect` call `Method.Requestable`; bodies rejected; forms never submitted; manifest methods restricted | `TestClientRejectsUnsafeRequests`, `TestMethodRequestable`, `TestIDORRejectsUnsupportedMethod`, `TestEndToEndPassiveFindingsAndNoPII` |
| 3. Central scope for every hop | `Client.Do` and `CheckRedirect` call `scope.CheckURL`; script fetches and every profile/manifest URL are checked before requests | `TestClientRedirectPolicy`, `TestClientScopeAndUserAgent`, `TestManifestValidateScope`, `TestIDORRejectsOutOfScopeResource`, `TestCrawlerCapturesObservationsAndScripts` |
| 4. SSRF/rebinding defense | Dial-time resolution + `ValidateAddr` for every address; fail-closed mixed answers; proxy preflight | `TestClientDialTimeSSRF`, `TestClientProxyPreflightValidation`, `TestHardRuleSSRFBlocksInternalAddresses`, `TestLabModeAndMetadataPolicy` |
| 5. No JS execution | No JS engine/dependency exists; static lexer only; crawler fetches scripts but never runs them | `TestAnalyzeStaticJavaScript`, `TestAnalyzeMalformedInputIsBounded`, `FuzzAnalyzeSource` |
| 6. No secret output | Profile secrets are `secret_env` references only; sanitized probe/transport errors; origin-only summary; cookie values discarded; findings strip query values and bodies | `TestResolveMissingSecretDoesNotLeakValue`, `TestProbeSanitizesFailure`, `TestIDORRejectsMalformedProfileWithoutLeak`, `TestIDORCrossIdentityAccess`, `TestSecretValuesNeverEchoed`, `TestEndToEndPassiveFindingsAndNoPII` |
| 7. PII redacted at detection | Detector returns masked samples only; findings retain category/count/line/masked sample; raw values never stored | `TestDetectRedactsAndClassifies`, `TestAnalyzerBuildsRedactedFindings`, `FuzzDetect` |
| 8. No validation without evidence | Finding constructor/validator; passive engine rejects validated or invalid module output; IDOR never emits validated | `TestHardRuleValidatedRequiresEvidence`, `TestFindingValidation`, `TestAnalyzeRejectsValidatedFinding`, `TestCompareClassificationsAndIsolation` |
| 9. Never invent results | Analyzers consume only crawl observations/static source; IDOR compares only manifest entries; no report output | `TestAnalyzeStripsNetworkAndSessions`, `TestCrawlerBoundedDiscovery`, `TestCompareClassificationsAndIsolation`, `TestEndToEndCrawlWithScope` |
| 10. IAC only listed resources | Manifest parser rejects duplicates/malformed/out-of-scope entries; checker sends exactly owner+other requests per entry; no enumeration | `TestParseManifestRejectsUnsafeInput`, `TestManifestValidateScope`, `TestCompareClassificationsAndIsolation`, `FuzzParseManifest` |
| 11. Identity isolation | Separate cookie jars, header sets, clients, and request state per role; no sharing | `TestSessionIsolation`, `TestSessionApplyCopiesHeaders`, `TestClientCookieJarsAreIsolated`, `TestCompareClassificationsAndIsolation` |
| 12. Auth classification | Conflicting indicators yield indeterminate; rejected probe + unauth indicator yields expired; probe failures fail closed | `TestClassify`, `TestEvaluate`, `TestEvaluateUnauthenticatedAndConflicting`, `FuzzClassifyAuthentication` |

## Active validation (Milestone 5, partial)

M5 is closed for now. The only active validation feature is the redirect check.
There is no `internal/validation` package, no production implementation of
`core.ActiveModule`, and no shared validation framework. The feature is directly
wired in `internal/cli/redirect.go`, following the existing IDOR pattern.

### Redirect probe transport

`(*crawler.Client).DoRedirectProbe` opts one request into redirect capture. It
uses the same `do` path and hardened transport as `Do`, but `checkRedirect`
returns `http.ErrUseLastResponse` on the first followable `3xx`. The probe
therefore records the status and destination without following the redirect.
It never resolves or dials the destination, whether the destination is in scope
or out of scope. The default `Do` path does not set the probe state and keeps
its existing follow-in-scope/block-out-of-scope behavior.

The typed result exposes `Observed`, `StatusCode`, `SourceURL`,
`DestinationOrigin`, `InScope`, and an in-memory `LocationForMatching()`. The
full destination is intentionally unexported and must never be logged or copied
into evidence.

### Redirect check

`internal/redirectcheck` reconstructs candidates only from passive redirect
findings whose URL and parameter are present in the observed endpoint snapshot.
It never invents an endpoint or parameter and never mutates the passive
finding.

A candidate is validated only after two probes:

1. A first probe sets the parameter to a fresh synthetic marker and must observe
   a redirect to a changed origin whose destination contains that marker.
2. A control probe sets the same parameter to a distinct second marker and must
   observe a redirect to a changed origin that contains the second marker and
   does not contain the first.

A fixed destination that coincidentally contains marker A, or an accumulating
destination that contains both markers, is `Inconclusive`, not `validated`.
Control-stage refusals are counted in `Result.CouldNotConfirm`, a subset of
`Result.Inconclusive`; `Result.Failed` remains reserved for first-probe build or
transport errors. `Result.Probes` counts both probes, and `Result.ControlProbes`
is the control subset.

### Gate, budget, and evidence

- The check runs only when the run is active, the scope returns
  `ActiveAllowed()`, and `redirect` is selected. Otherwise `prepareRedirectCheck`
  returns `nil, nil` and the passive path is unchanged.
- `MaxRequests` caps actual `DoRedirectProbe` calls, including control probes.
  Budget exhaustion before a control probe leaves the candidate `Inconclusive`
  and sets `BudgetExhausted`; candidates that receive no probe are counted in
  `SkippedBudget`.
- Findings contain destination origins only. Full destination paths, queries,
  raw `Location` headers, cookies, and secrets are not written to findings,
  terminal output, logs, or reports.
- The terminal summary prints performed, validated, inconclusive, failed,
  skipped-budget, and budget-exhausted counts. `ControlProbes` and
  `CouldNotConfirm` are exposed on `Result` but are not separately printed.

### Explicitly not built

- XSS marker module: no marker/payload module, wordlist, context parser, or
  `--xss-*` option exists.
- CSRF active validation: no state-changing request path exists; the transport
  still permits only GET/HEAD/OPTIONS with no body.
- Shared validation framework: the deleted scaffold was not replaced. A second
  active feature should follow the direct-wiring pattern before any extraction
  is considered.

| Requirement | Reality | Tests |
| --- | --- | --- |
| Active gate | `--active` + `allow_active: true` + `redirect` selected; no-op otherwise | `TestRedirectCheckGate`, `TestRedirectCheckPassiveRunNeverProbes`, `TestRedirectCheckPassiveSummaryUnchanged` |
| Shared transport and safe methods | Probes use the one crawler client; GET/HEAD/OPTIONS only; no bodies | `TestClientRedirectProbeDefaultDoUnchanged`, `TestClientRejectsUnsafeRequests` |
| Scope and DNS safety | Initial URL scope-checked; destination never resolved | `TestClientRedirectProbeInitialOutOfScope`, `TestClientRedirectProbeDoesNotResolveDestination`, `TestClientRedirectProbeProxyNoResolution` |
| No destination contact | Neither in-scope nor out-of-scope destination is fetched | `TestClientRedirectProbeDoesNotFollowInScope`, `TestClientRedirectProbeObservesOutOfScope`, `TestClientRedirectProbeStopsAtFirstHop` |
| Two-marker confirmation | Distinct first/control markers; changed origin; second present, first absent | `TestCheckValidatedMarkerReflection`, `TestCheckRejectsCoincidentalFixedDestinationMarker`, `TestCheckRejectsControlDestinationContainingBothMarkers` |
| Request budget | Actual probes including controls; skip and control-failure accounting | `TestCheckBudgetCapsActualProbeCalls`, `TestCheckControlProbeBudgetExhaustionIsInconclusive`, `TestCheckControlProbeFailureIsCouldNotConfirm` |
| Passive immutability | Passive findings deep-compared before/after | `TestCheckValidatedMarkerReflection`, `TestCheckRejectsCoincidentalFixedDestinationMarker`, `TestCheckInconclusiveWithoutMarkerReflection` |
| Evidence redaction | Origin only; no path/query/raw `Location`/secret | `TestCheckRedactionKeepsOnlyDestinationOrigin`, `TestClientRedirectProbeRedaction`, `TestClientRedirectProbeMalformedLocation`, `TestRedirectCheckErrorTextDoesNotLeakDestination` |
| CLI wiring | Validated finding and summary on a local fixture | `TestRedirectCheckWiringProducesValidatedFinding`, `TestRedirectSummaryReportsBudgetExhaustion` |

## CLI and exit behavior

`cmd/endeye/main.go` only handles signals and calls `cli.Run`. SIGINT/SIGTERM
cancel the root context. Exit codes: 0 clean or no reportable finding, 1
findings at medium+ with medium/high confidence, 2 usage/config, 3 runtime, 130
interrupted. A context deadline maps to 3; SIGINT cancellation maps to 130.

The CLI summary reports pages, endpoints, forms, JavaScript files/routes/
methods, crawl errors, script errors, script-cap state, findings, and the
passive-analysis disclosure. When the IDOR phase runs it adds comparison count
and the observed authentication state of each fixed identity. Finding output is
terminal-safe: it prints title, module, safe URL, method, parameter, status,
severity, confidence, evidence summary, evidence location, and remediation. It
does not print raw evidence details, query values, cookie values, resource IDs,
or PII. Status, severity, and confidence labels use the existing color utility
only when the TTY/`NO_COLOR`/`--no-color` gate permits it; reports never contain
ANSI sequences.

`-vul` is rewritten to `--vulnerability` before pflag parsing, stopping at `--`.
It never rewrites a token that is the value of another flag. `-V` is a normal
pflag shorthand. `--version` deliberately has no `-v` shorthand to avoid
confusion with `-vul`.

## Decisions and trade-offs

1. **JSON for config and scope.** Avoids adding a YAML dependency outside the
   allowlist. Strict decoding catches typos. Trade-off: less comment-friendly.
2. **Explicit config path only.** No cwd/home auto-load. Trade-off: users must
   pass `--config` or set `ENDEYE_CONFIG`.
3. **Explicit active flag plus scope gate.** Persisted config cannot silently
   enable active validation. Trade-off: `--active` is required even when the
   config says active.
4. **Default excludes IAC.** Avoids auth-profile requirements for ordinary
   passive runs. `all` remains literal and includes IAC.
5. **Scope URL targets constrain scheme/port; bare hosts do not.** Safe default
   for explicit URL scopes while keeping host-only scopes practical.
6. **Wildcard does not match apex.** Prevents accidental apex coverage.
7. **CIDR matches IP-literal URLs only.** Hostnames are not resolved during
   scope matching; every resolved dial address is checked separately. This
   keeps scope deterministic and still blocks private DNS answers.
8. **Lab and metadata are separate switches.** `lab_mode` opens internal
   networks; metadata additionally requires `allow_metadata`.
9. **Implicit scope is passive-only and exact origin.** No lab mode and no
   implicit active permission.
10. **Scope path matching cleans paths.** Prevents traversal-based scope
    bypasses; normalization itself preserves the request path. Path-prefixed
    targets also reject double-encoded separators and matrix-parameter
    traversal such as `..;`.
11. **Origin-only CLI display.** Safest display of untrusted URLs; findings use
    path-only safe URLs and record parameter names separately.
12. **Module registry is not concurrency-safe.** Registration is startup-only.
    Scan-time state is passed through `ScanInput`.
13. **Go module minimum is 1.22.** Built/tested with Go 1.27.3 locally; no
    1.23+ language features are required.
14. **`--config` is a documented extension.** It was necessary to satisfy the
    config-file precedence rule without hidden discovery.
15. **One transport, no direct `net/http` in analyzers.** The client enforces
    method, scope, redirect, SSRF, pacing, and timeout policy in one place.
    Passive analyzers receive no client at all.
16. **Fail closed on mixed DNS answers.** If any resolved address is blocked,
    the whole request is refused. This avoids probabilistic rebinding wins.
17. **Sanitize transport errors at the boundary.** `*url.Error` includes the
    full URL, so the client returns generic errors with sentinel wrapping.
    Trade-off: callers lose low-level dial/TLS detail.
18. **Proxy mode is best-effort against target rebinding.** A proxy resolves
    the target itself; EndEye performs a preflight validation but cannot pin
    the proxy's DNS. The proxy listener is trusted operator configuration and
    is exempt from target address policy; the target is not. Documented rather
    than silently assumed safe.
19. **Crawler order is deterministic despite concurrency.** Workers write to
    indexed slots; merging follows URL order. Trade-off: result merging is
    sequential, but page fetches remain parallel.
20. **Forms are discovery-only.** POST form endpoints are recorded but the
    transport rejects POST and all bodies, so no form is ever submitted.
21. **Observation handoff is data-only and bounded.** The crawler does not hand
    live responses to analyzers, and cookie values never leave the transport.
    Trade-off: analyzers cannot inspect full bodies larger than the analysis
    window and must report truncation.
22. **Static JavaScript uses a stdlib lexer, not an AST dependency.** Keeps the
    dependency allowlist intact and keeps analysis conservative. Trade-off:
    minified, dynamic, or heavily aliased code produces fewer signals.
23. **Analyzers emit weak signals with explicit confidence.** CSRF token
    absence is medium severity but low confidence so it does not fail a scan;
    DOM sinks alone are low/low. This avoids turning passive heuristics into
    false-positive exit codes.
24. **Findings are deduplicated by deterministic ID.** Repeated scans merge
    evidence instead of duplicating output. Trade-off: two genuinely distinct
    issues with the same module/URL/method/parameter/title collapse.
25. **The passive IAC analyzer stays inert.** M4 comparison lives in
    `internal/idor` and runs after passive analysis, so passive modules still
    receive no HTTP client or auth sessions.
26. **Auth profiles are strict JSON with secret references only.** Plaintext
    values are not representable, which prevents accidental CLI/config logging.
    Trade-off: operators must manage environment variables and file
    permissions.
27. **Each identity gets its own client and jar.** Sharing a client would risk
    cookie or header crossover. The scope and rate limiter may be shared, but
    credentials and request state are not.
28. **IDOR is fail-closed and manifest-only.** No resource discovery or ID
    enumeration. A missing gate condition aborts before the crawl. Trade-off:
    operators must enumerate authorized resources themselves.
29. **IDOR remains suspected, never validated.** HTTP status and body
    differences are insufficient to prove broken object-level authorization.
    Findings require manual review.
30. **No automatic login or token refresh.** EndEye classifies the supplied
    session state and stops rather than submitting credentials or replaying a
    login flow.

## Future pipeline constraints

The M5 redirect check is the current active-validation precedent: it is a
separate, explicitly gated phase directly wired into the CLI, it uses the
shared transport's `DoRedirectProbe`, it charges its own actual-request budget,
and it records only a destination origin. It does not use
`approved_redirect_target` and does not contact the reported destination.
Future active validation must keep the same shape: separate from passive
analysis, charged per actual request, redacted at construction, and never
treating a passive finding as proof.

The crawler's endpoint registry and bounded observations remain the hand-off
point for passive analysis. Analyzers receive an immutable endpoint snapshot
plus bounded response and script data; they must not add findings without
evidence, and they must not request state-changing methods or submit forms.
Future active validation must remain a separate, explicitly gated pipeline
rather than a mode switch inside a passive analyzer. Auth material must continue
to stay inside `internal/auth` and the identity-specific clients.
