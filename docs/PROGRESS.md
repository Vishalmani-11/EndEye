# Progress

## M3.8 - endpoint intelligence (complete)

Date: 2026-12-07. Code milestone HEAD: `34d8a9e`; the documentation update is
committed as `docs: M3.8 final status`. All acceptance criteria A1-A12 passed;
the full evidence is in `docs/M38_AUDIT.md` under "Final status".

Completed:

- Extended static JavaScript analysis to retain calls, routes, methods,
  source file/line, and method provenance (`observed`, `default`, `unknown`)
  instead of counts only. It covers fetch, XHR, axios, jQuery, Angular-style
  HTTP calls, templates, hash/client routes, WebSockets, EventSource, vendor
  skipping, and bounded input.
- Added additive endpoint fields (`Kind`, `Pattern`, `MethodProvenance`,
  `Inferred`, `Partial`, `Sources`) and a deterministic inferred-endpoint
  registry. Sources are unioned and sorted; observed endpoints promote matching
  inferred entries; patterns stay raw; unknown methods stay unknown. Inferred
  entries never enter the crawl frontier and are never requested.
- Added the attack-surface lead classifier for XSS, input-handling, redirect,
  SSRF, access-control, CSRF, upload, and authentication leads. Leads are not
  findings, carry no status/severity/confidence, and do not affect the findings
  count or exit code.
- Added the endpoint view and `ENDPOINT INTELLIGENCE` terminal section with
  stable ordering, row caps, scope/redaction-safe display, and finding
  correlation only for observed rows with the same method and normalized URL.
  Script files are not endpoints; DOM findings on scripts stay unattached.
- Added the endpoint inventory to JSON (`endpoint_inventory`, format 1;
  `schema_version` remains `1.0`), HTML (`Endpoint inventory`), and TXT
  (`ENDPOINT INVENTORY`). All writers reuse the existing atomic `0600` path and
  emit no ANSI.
- Resolved D1 CSRF state indicators (field verbs for GET forms, action path
  segments only for state-changing methods), D2 minified/vendor DOM cap, D3
  inline script locations, and D4 RCDATA title/textarea wording.
- Completed Step 7c reflection attribution: a reflected value is attributed
  only when an already-crawled comparison response supports it. No request is
  added; unattributed reflections use separate lower-confidence scoring rows.
- Added unit, integration, golden, redaction, and request-log regression tests
  for the above. All network tests use local `httptest` fixtures.

Acceptance:

| ID | Result | Evidence |
| --- | --- | --- |
| A1 | PASS | Root cause documented in `docs/M38_AUDIT.md` F1-F3 and fixed by retained inferred endpoints, source union, the endpoint view, and all three report writers. `TestEndpointIntelligenceSection`, `TestEndpointInventoryReportsEndToEnd`. |
| A2 | PASS | Values, source file/line, and provenance are shown (`js:fetch:...:4`, `GET (default)`, `?`). `TestExtractCallsByKindAndProvenance`, `TestMethodProvenanceObjectCallers`, `TestBuildEndpointViewAdditiveReportFields`. |
| A3 | PASS | `TestExtractLinksFormsAndParameters`, `TestExtractCallsByKindAndProvenance`, `TestExtractCallsTemplateAndBaseResolution`, `TestExtractCallsTemplateHashAndRouter`, `TestExtractCallsVendorSkipsRoutesButKeepsDOM`. |
| A4 | PASS | `TestRegistryInferredDedupAndSources`, `TestRegistryObservedAndInferredPromotion`, `TestBuildEndpointViewAdditiveReportFields`. |
| A5 | PASS | `TestLeadHasNoFindingFields`; `TestEndpointIntelligenceSection` proves the same findings count and exit code with and without inferred leads. |
| A6 | PASS | `TestBuildEndpointViewCountsAndCorrelation`; fixture `Unattached findings: 1` (DOM finding on `app.js`). No sink-to-route co-occurrence join. |
| A7 | PASS | `TestWriteEndpointSectionGolden`, `TestWriteEndpointSectionRowCap`, `TestWriteEndpointSectionNoESC`, `TestWriteEndpointSectionSanitizesHostileText`, `TestBuildEndpointViewSummaryMatchesLists`; fixture counters agree across terminal/JSON/HTML/TXT. |
| A8 | PASS | `TestJSONReportEndpointInventory`, `TestJSONReportEndpointInventoryOldConsumer`, `TestHTMLReportEndpointInventoryEscapesHostileValues`, `TestTXTReportEndpointInventoryGolden`, `TestEndpointInventoryReportsEndToEnd`; fixture JSON parses and all outputs have zero ANSI/`SECRET`. |
| A9 | PASS | `TestEndpointIntelligenceSection`, `TestEndpointInventoryReportsEndToEnd`; Step 8 with/without-JS logs contain only four GET requests each and no inferred/API/WebSocket/external path. |
| A10 | PASS | SSRF/scope/budget/limiter/auth-isolation/redaction/atomic tests listed in `docs/M38_AUDIT.md` A10; all passed. |
| A11 | PASS | D1-D4 regression tests named in `docs/M38_AUDIT.md` A11; Step 7c done and `TestAnalyzeReflectionAttribution` passes. |
| A12 | PASS | `gofmt`, `go vet`, normal tests, race tests, build, help, and version passed at `34d8a9e`; baseline had the same passes. |

Known limitations:

- Static extraction cannot see URLs built at runtime, aliases/wrappers, or
  dynamically loaded chunks. Route extraction is intentionally conservative;
  unresolved values appear as `?` or partial routes rather than invented paths.
- Host-only external URLs are counted as external references, not endpoints;
  their paths and query values are not retained.
- `JSDerived` counts observed endpoints that also have a JS source plus inferred
  API calls and API strings. Client routes and WebSockets have separate
  counters and are not included in `JSDerived`.
- Upload and authentication leads are marker-based (`upload`/`auth` classes and
  field names). They do not establish upload handling, authentication behavior,
  or exploitability.
- A GET form is not state-changing because of its host, path, or query string.
  Only qualifying field verbs are used for GET forms; path-only GET indicators
  are no longer flagged (D1).
- Inference remains passive. No JavaScript is executed, no inferred endpoint is
  requested, no form is submitted, and no payload is sent.

Defects found:

- No new Step 8 defect. D1 (CSRF indicators), D2 (minified/vendor DOM), D3
  (inline locations), and D4 (RCDATA title) are resolved. Step 7c reflection
  attribution is complete.

## Milestone 4 - complete

Completed:

- Added `internal/auth` with strict JSON identity profiles, unknown-field and
  trailing-value rejection, URL/status/marker validation, a 1 MiB file cap, and
  Unix private-file permission checks. Profiles contain only `secret_env`
  references; plaintext password/token/cookie fields are not representable.
- Added environment secret resolution with fail-closed missing/empty handling,
  value validation, redacted `Credentials`/`Session` formatting, and errors that
  never include secret values.
- Added fully isolated identity sessions: one private cookie jar, header set,
  HTTP client, and request state per role. The scope-enforcing transport gained
  an optional per-identity jar; anonymous crawling remains jar-free.
- Added authentication-state classification (`authenticated`,
  `unauthenticated`, `expired`, `indeterminate`) from bounded indicator probes.
  Conflicting indicators are indeterminate; rejected/redirected authenticated
  probes paired with the unauthenticated indicator are expired; probe failures
  are sanitized and fail closed.
- Added `internal/idor` with a strict resource manifest parser/validator:
  non-empty resources, unique IDs, absolute normalized URLs, owner
  `identity-a`/`identity-b`, method GET/HEAD/OPTIONS, 1 MiB/10,000-entry caps,
  and existing scope-manager `CheckURL` validation for every resource.
- Added the controlled comparison checker. It builds two independent clients,
  probes both identities, skips resource requests when either is not
  authenticated, sends exactly one owner and one comparison request per listed
  resource, and classifies outcomes as `access_denied`,
  `owner_access_observed`, `cross_identity_access_suspected`,
  `public_resource_or_shared_access`, `authentication_indeterminate`,
  `inconclusive`, or `insufficient_evidence`.
- Added IDOR findings through the existing finding model: deterministic IDs,
  safe URLs, hashed resource fingerprints, statuses, and body-relation labels.
  Findings never include credentials, cookies, tokens, PII, resource IDs, or
  response bodies, and are never marked `validated`.
- Wired `--resources`, `ENDEYE_RESOURCES`, config-file resolution, validation,
  and the fail-closed gate: IDOR requires explicit `--active`, scope
  `allow_active: true`, both auth profiles, an explicit manifest, and `iac`.
  Active `iac` without a manifest and `--resources` without `--active`/`iac`
  are rejected before the crawl.
- Merged IDOR findings into the passive result through the existing
  deterministic deduplication and added comparison/authentication summary
  lines. Passive `iac` remains inert for M1-M3 compatibility.
- Added unit, integration, isolation, redaction, and gate tests using
  `httptest` only, plus fuzz targets for profile parsing, authentication
  classification, manifest parsing, and IDOR classification. No test uses the
  real internet or sleeps.
- Added safe synthetic auth-profile and resource-manifest examples and updated
  README, architecture, progress, and limitations documentation.

Not implemented in this milestone (by design): automatic login, credential
submission, account creation, password guessing, token refresh, form
submission, state-changing requests, resource-ID enumeration, active XSS/SQLi/
SSRF/CSRF/command-injection payloads, brute forcing, and M6 report writing.

## M5 - active validation (partial, closed for now)

Status: closed for now. M5 delivered the redirect probe transport and one
directly wired redirect-validation check. XSS marker and CSRF active checks
were explicitly descoped. There is no generic validation framework:
`internal/validation` was deleted in `1f45c80`.

Built:

- `internal/crawler.Client.DoRedirectProbe` sends one request through the
  shared hardened transport, captures the first followable `3xx` status and
  `Location`, and never follows or contacts the destination, in scope or out
  of scope. It is a per-request opt-in; default `Do` behavior is unchanged.
- `internal/redirectcheck` reconstructs candidates only from passive redirect
  findings plus already-observed endpoints. It sends a synthetic marker to the
  candidate parameter, then a second distinct-marker control probe before it
  can emit a `validated` finding. The control must redirect to a changed
  origin, contain the second marker, and not contain the first.
- The check is directly wired in `internal/cli/redirect.go` with the same
  explicit gate pattern as IDOR: `--active`, `allow_active: true`, and the
  `redirect` module selected. Passive or unselected runs return `nil` and are
  unchanged.
- The budget counts actual probe calls, including control probes. `Result`
  reports `Probes`, `ControlProbes`, `Validated`, `Inconclusive`,
  `CouldNotConfirm`, `Failed`, `SkippedBudget`, and `BudgetExhausted`.
  `CouldNotConfirm` is a subset of `Inconclusive` for control-stage failures.
- Evidence records destination origins only; marker values are synthetic, and
  full destination paths, queries, raw `Location` values, cookies, and secrets
  are not written to findings, terminal output, or reports.
- Tests use local `httptest` fixtures only and cover the fresh, coincidental,
  accumulating-echo, budget, control-error, redaction, and passive-mutation
  cases. A final local loopback smoke fixture produced a validated finding and
  recorded zero requests to the redirect destination.

Explicitly descoped:

- **XSS marker module: not built.** No marker/payload module, wordlist,
  context parser, `--xss-wordlist`, `--xss-context`, or `--xss-max-tests` flag
  exists. Passive XSS remains the M3 reflection and static DOM analyzer.
- **CSRF active check: not built.** Proving CSRF requires a state-changing
  request, which the transport forbids and this milestone did not add.
- **Shared validation framework: not built, by decision.** If a second active
  feature is ever added, follow the direct-wiring pattern used by IDOR and the
  redirect check rather than reviving the deleted generic scaffold. Revisit a
  shared abstraction only after two real consumers make the duplication
  concrete.

Acceptance:

| ID | Result | Evidence |
| --- | --- | --- |
| A1 | PASS | `internal/validation` is absent; zero Go imports or references. Deleted by `1f45c80` (`docs/M5_VALIDATOR_REPLACEMENT_NOTE.md`). Historical audit/design documents still mention the deleted package by name. |
| A2 | PASS | `TestClientRedirectProbeObservesOutOfScope`, `TestClientRedirectProbeDoesNotFollowInScope`, `TestClientRedirectProbeDoesNotResolveDestination`, `TestClientRedirectProbeProxyNoResolution`, `TestClientRedirectProbeStopsAtFirstHop`. Destination hit counters are zero; recording resolvers observe zero destination DNS lookups. |
| A3 | PASS | `TestClientRedirectProbeDefaultDoUnchanged` plus `TestClientRejectsUnsafeRequests`, `TestClientScopeAndUserAgent`, `TestClientRedirectPolicy`, `TestClientDoesNotFetchOutOfScopeRedirect`, `TestClientDialTimeSSRF`, `TestClientProxyPreflightValidation`, `TestClientTLSVerification`, `TestClientTimeout`, `TestClientContextCanceled`, and IDOR `TestCompareClassificationsAndIsolation`. Diff against `eae941e`: `crawler.go`, `internal/idor`, `internal/analysis`, `internal/endpoint`, and `internal/findings` are unchanged; `transport.go` has a 16-line additive probe-state hook, and default `Do` behavior is unchanged. |
| A4 | PASS | `TestRedirectCheckGate` covers passive no-op, unselected no-op, disallowed-scope rejection, and the allowed run. `TestRedirectCheckPassiveRunNeverProbes` and `TestRedirectCheckPassiveSummaryUnchanged` cover the passive path. |
| A5 | PASS | `TestCheckValidatedMarkerReflection`, `TestCheckRejectsCoincidentalFixedDestinationMarker`, and `TestCheckInconclusiveWithoutMarkerReflection` deep-compare the passive finding before and after; the check only appends new findings. |
| A6 | PASS | `TestCheckValidatedMarkerReflection` proves the positive two-marker path. `TestCheckRejectsCoincidentalFixedDestinationMarker` rejects a fixed destination containing marker A only. `TestCheckRejectsControlDestinationContainingBothMarkers` rejects an accumulating echo. |
| A7 | PASS | `TestCheckBudgetCapsActualProbeCalls` proves 2 validated candidates consume 4 probes (2 controls) and 3 are skipped. `TestCheckControlProbeBudgetExhaustionIsInconclusive` proves a first probe can be admitted while the control is refused, yielding `Inconclusive` + `CouldNotConfirm` and `BudgetExhausted`. `TestCheckControlProbeFailureIsCouldNotConfirm` covers control errors. |
| A8 | PASS | `TestCheckRedactionKeepsOnlyDestinationOrigin`, `TestClientRedirectProbeRedaction`, `TestClientRedirectProbeMalformedLocation`, `TestRedirectCheckErrorTextDoesNotLeakDestination`, and `TestRedirectCheckWiringProducesValidatedFinding` prove destination paths/queries, raw `Location`, and fixture secrets stay out of findings, errors, and terminal output. |
| A9 | PASS (descoped) | XSS marker module and CSRF active check are explicitly not built, not broken. No XSS marker flags or code exist; passive XSS/CSRF analyzers are unchanged. |
| A10 | PASS | `gofmt -l .`, `go vet ./...`, `go test -count=1 ./...`, `go test -race -count=1 ./...`, and `go build -trimpath -o endeye ./cmd/endeye` all pass. No new failures versus the `docs/M5_AUDIT.md` baseline; the package-list differences are the intentional removal of `internal/validation` and the new `internal/redirectcheck`. |

## Milestone 3 - complete

Completed:

- Added `internal/observation`, a data-only handoff for bounded response bodies,
  selected headers, script sources, and cookie **metadata**. Cookie values are
  never retained.
- Extended the existing crawler instead of adding a second one: responses now
  retain a bounded analysis body, security headers, `Location`, and cookie
  attributes; in-scope external scripts are fetched once each, checked for a
  2xx status and JavaScript-like content type, and bounded by count and size.
  Inline JavaScript is retained by type. Script errors and the script cap are
  reported separately, and cancellation is propagated.
- Extended HTML discovery with external/inline `<script>` extraction and hidden
  form-field metadata. Non-JavaScript script blocks are ignored, and external
  script URLs pass the same scope/exclude predicate as links.
- Added a stdlib-only static JavaScript lexer/analyzer covering routes, HTTP
  methods, DOM sources, dangerous sinks, conservative source-to-sink
  relationships, and client-side redirect patterns. Source and token limits
  bound hostile/malformed input; partial results are returned instead of
  panicking. No JavaScript is executed and no AST dependency was added.
- Implemented passive analyzers:
  - `xss`: query reflection context/encoding and static DOM relationships.
  - `csrf`: state-changing forms, token field names, hidden fields, and cookie
    attributes; token absence is medium severity but low confidence.
  - `gdpr`: masked personal-data indicators, sensitive JSON field names, and
    excessive-field heuristics. No legal conclusions.
  - `pii`: conservative email, phone, government-ID, and financial detection
    with validation, overlap removal, and immediate masking.
  - `redirect`: redirect-like parameters, observed 3xx `Location` values, and
    tainted client-side navigation. Redirects are never followed.
  - `iac`: registered but intentionally inert in M3.
- Added `internal/analysis`: passive orchestration, defensive cloning, offline
  enforcement (HTTP client and sessions stripped), validated/invalid finding
  rejection, deterministic deduplication, and the exit-code policy.
- Wired analysis into the CLI summary and finding output. Exit code 1 now
  requires medium+ severity and medium/high confidence; passive findings remain
  unvalidated.
- Added table-driven tests and fuzz coverage for JavaScript analysis, PII
  detection, deduplication, script extraction, crawler observations, all six
  analyzers, the analysis engine, and module registration.
- Added M3 integration coverage for findings, deduplication, PII redaction,
  static JavaScript, redirect indicators, and the exit-code policy. All network
  tests use `httptest`; no test uses the real internet or sleeps.
- Updated README, architecture, progress, and package documentation.

Not implemented in this milestone (by design): JavaScript execution, active
validation/payloads, form submission, auth-profile parsing or cookie jars, IAC
identity comparison/resource enumeration, and JSON/HTML report writing.

## Milestone 2 - complete

Completed:

- Scope-enforcing HTTP transport: only GET/HEAD/OPTIONS, no request bodies,
  URL normalization before send, `Host` override rejection, scope check before
  every request and redirect hop, redirect cap, rate limiting, timeouts, TLS
  verification (minimum TLS 1.2), and proxy credential rejection.
- Dial-time DNS validation: every resolved address is checked with
  `Scope.ValidateAddr`; mixed public/internal answers fail closed; connections
  are made to validated IPs rather than re-resolving. Proxy mode performs an
  additional target-resolution preflight.
- Sanitized transport errors: Go `*url.Error` values are not forwarded, so URLs
  and query secrets cannot appear in runtime errors.
- Bounded breadth-first crawler with depth/page/worker/body limits, visited-URL
  deduplication, exclusion globs and `re:` regexes, deterministic merge order,
  context cancellation, and generic initial-fetch errors.
- HTML/form discovery: anchor/area/iframe/frame and meta-refresh links,
  `<base href>` resolution, GET/POST forms, input/select/textarea parameter
  names and coarse types, query parameter extraction, and no value storage.
- Concurrency-safe endpoint registry with method+URL+auth-context keys and
  merging of parameters, forms, classes, and observations.
- CLI wired to the real crawler with a counts-only summary. Reports are still
  not written.
- Unit, integration, redirect, SSRF, timeout, cancellation, and end-to-end
  `httptest` coverage. No test uses the real internet.
- Architecture, README, and progress documentation updated.

Not implemented in that milestone (by design): vulnerability analyzers, static
JS parsing, auth/cookie handling, active validation, IAC, PII detection,
findings, and JSON/HTML reports.

## Milestone 1 - complete

Completed:

- Go module (`endeye`), thin `cmd/endeye/main.go`, and signal-aware CLI entry.
- Cobra CLI with all requested flags, the `-vul` argv shim, `-V` alias, and
  `--version` without the ambiguous `-v` shorthand.
- Strict config resolution: flags > `ENDEYE_*` > JSON config file > defaults.
  `--config` / `ENDEYE_CONFIG` is documented as a small CLI extension.
- Full pre-network validation: ranges, enums, module dependencies, file paths,
  output extension, proxy credentials, exclusions, and scope.
- Explicit active-mode double gate: `--active` plus scope `allow_active: true`;
  config/env mode alone cannot enable active validation.
- Strict JSON scope profile with authorization fields, target matching
  (hostname, wildcard, URL scheme/port/path prefix, CIDR), `--include-subdomains`,
  and passive-only implicit scope.
- SSRF policy for literal IPs and special-use hostnames; lab and metadata
  switches; always-blocked special ranges. Dial-time hook is in place for M2.
- Typed endpoint, form, parameter, finding, status, severity, and confidence
  models. Deterministic finding IDs. Validated findings require evidence.
- Module registry with no global state, duplicate/nil checks, stable order, and
  an `ActiveModule` contract.
- Central redaction package with origin-only URL display, PII masking
  primitives, and secret placeholder.
- Table-driven unit and integration tests; fuzz seeds for URL normalization and
  scope parsing.
- Example configs/scope profiles and documentation.
- Documentation-only placeholder packages for the requested future layout
  (`crawler`, `discovery`, `auth`, `reporting`, `storage`, `modules/*`); they
  contain no Milestone 1 behavior.

Not implemented in that milestone (by design): HTTP client, crawler, discovery,
JS parsing, module analyzers, auth profile parsing, validation, reports, storage.

## Verification

Commands run from the project root. Final results are recorded after the last
code change.

```text
$ go version
go version go1.27.3-X:nodwarf5 linux/amd64

$ gofmt -l .
(no output)

$ go vet ./...
(pass, no output)

$ go build ./...
(pass, no output)

$ go test -race -count=1 ./...
?   	endeye/cmd/endeye	[no test files]
ok  	endeye/internal/analysis	1.019s
ok  	endeye/internal/auth	1.022s
ok  	endeye/internal/cli	1.051s
ok  	endeye/internal/config	1.055s
ok  	endeye/internal/core	1.043s
ok  	endeye/internal/crawler	1.400s
ok  	endeye/internal/discovery	1.050s
ok  	endeye/internal/endpoint	1.054s
ok  	endeye/internal/findings	1.034s
ok  	endeye/internal/idor	1.067s
ok  	endeye/internal/javascript	1.163s
ok  	endeye/internal/modules	1.034s
ok  	endeye/internal/modules/csrf	1.036s
ok  	endeye/internal/modules/gdpr	1.042s
ok  	endeye/internal/modules/iac	1.039s
ok  	endeye/internal/modules/pii	1.214s
ok  	endeye/internal/modules/redirect	1.016s
ok  	endeye/internal/modules/xss	1.015s
ok  	endeye/internal/observation	1.015s
ok  	endeye/internal/redact	1.014s
?   	endeye/internal/reporting	[no test files]
ok  	endeye/internal/scope	1.023s
?   	endeye/internal/storage	[no test files]
ok  	endeye/tests/integration	1.909s
```

`staticcheck` and `golangci-lint` are not installed in this environment, so
neither was run.

Note: the test block above predates the report writers. `internal/reporting`
now has tests and is no longer a `[no test files]` package. The current M3.8
verification supersedes this block; see the M3.8 section above and the Final
status section in `docs/M38_AUDIT.md`.

Fuzz runs (all new and existing targets):

```text
$ go test -run=^$ -fuzz=FuzzParseProfile -fuzztime=5s ./internal/auth
fuzz: elapsed: 6s, execs: 445416 (81005/sec), new interesting: 97 (total: 229)
PASS

$ go test -run=^$ -fuzz=FuzzClassifyAuthentication -fuzztime=5s ./internal/auth
fuzz: elapsed: 5s, execs: 558179 (109476/sec), new interesting: 1 (total: 8)
PASS

$ go test -run=^$ -fuzz=FuzzParseManifest -fuzztime=5s ./internal/idor
fuzz: elapsed: 6s, execs: 217829 (23775/sec), new interesting: 33 (total: 287)
PASS

$ go test -run=^$ -fuzz=FuzzClassifyIDOR -fuzztime=5s ./internal/idor
fuzz: elapsed: 5s, execs: 488366 (92242/sec), new interesting: 1 (total: 10)
PASS

$ go test -run=^$ -fuzz=FuzzAnalyzeSource -fuzztime=5s ./internal/javascript
fuzz: elapsed: 6s, execs: 1434269 (206088/sec), new interesting: 78 (total: 606)
PASS

$ go test -run=^$ -fuzz=FuzzDetect -fuzztime=5s ./internal/modules/pii
fuzz: elapsed: 6s, execs: 257554 (20804/sec), new interesting: 39 (total: 301)
PASS

$ go test -run=^$ -fuzz=FuzzDeduplicate -fuzztime=5s ./internal/analysis
fuzz: elapsed: 5s, execs: 671383 (136845/sec), new interesting: 1 (total: 93)
PASS

$ go test -run=^$ -fuzz=FuzzScopeParse -fuzztime=5s ./internal/scope
fuzz: elapsed: 6s, execs: 202578 (67493/sec), new interesting: 11 (total: 340)
PASS

$ go test -run=^$ -fuzz=FuzzNormalizeURL -fuzztime=5s ./internal/endpoint
fuzz: elapsed: 5s, execs: 1777756 (348057/sec), new interesting: 28 (total: 314)
PASS
```

Cross-compilation checks passed for `linux/amd64`, `linux/arm64`,
`windows/amd64`, and `darwin/arm64` with `CGO_ENABLED=0`.

CLI smoke tests with a local Python `http.server` fixture confirmed:

- `--version` and `--help` work and the binary builds.
- A passive run over the fixture crawled 2 pages, reported no findings, and
  exited 0 with the unchanged `Analysis: passive M3 analyzers only` disclosure.
- A gated IDOR run compared 2 manifest resources, classified one as
  `cross_identity_access_suspected` and one as
  `public_resource_or_shared_access`, printed
  `identity-a=authenticated | identity-b=authenticated`, and exited 1 for the
  medium-confidence high-severity suspected finding.
- Neither smoke run printed cookie values, response bodies, or resource IDs.
- `--resources` without `--active` failed closed with exit 2 before crawling.
- The fixture used loopback with an explicit `lab_mode: true` scope; no real
  internet target was contacted.

## Known limitations

- **Findings are indicators unless a controlled check validated them.** M4
  findings and the passive redirect lead are not proof. The M5 redirect check
  can emit `validated` only after two distinct-marker probes, but it still
  observes only the `Location` header and origin. Reflection, token absence,
  DOM sinks, PII patterns, redirect indicators, and IDOR comparisons otherwise
  require human review.
- **Active validation is redirect-only.** `--active` enables the controlled
  redirect check and the M4 IDOR comparison when their gates and selections are
  satisfied. It does not submit forms, send exploit payloads, or perform
  state-changing requests.
- **Redirect validation does not follow or contact the destination.** It proves
  that the parameter controls a redirect `Location`, not what the destination
  serves or how a browser behaves. Full destination paths and queries are
  withheld from evidence.
- **The terminal redirect summary omits control-only counters.** It prints
  performed, validated, inconclusive, failed, skipped-budget, and
  budget-exhausted. `Result.ControlProbes` and `Result.CouldNotConfirm` are
  available to callers and tests but are not separately printed.
- **Reports are JSON, HTML, or TXT.** `-O`/`--output` selects the format from
  the extension after a real crawl. All three include the endpoint inventory
  when one is supplied, and are written atomically with `0600` permissions.
- **IDOR is manifest-only.** EndEye never discovers, guesses, increments, or
  enumerates resource IDs. The operator must list every authorized resource.
- **IDOR remains suspected.** HTTP 200, identical pages, and distinct bodies
  are evidence inputs, not proof of broken object-level authorization.
- **HEAD/OPTIONS comparisons are inconclusive.** Only GET bodies are compared.
  Truncated or empty bodies do not produce a suspected result.
- **Authentication is indicator-based.** EndEye does not log in, refresh
  tokens, or submit credentials. Expired sessions are reported, not repaired.
- **Unix profile permissions only.** Windows has no mode-bit check; use
  filesystem ACLs to protect profile files.
- **Secrets come from the process environment.** There is no vault or keychain
  integration.
- **Passive IAC remains inert.** No resources or accounts are compared by the
  passive analyzer; comparison is a separate active phase.
- **PII detection is conservative and category-limited.** It covers common
  email, phone, government-ID, card, and IBAN shapes; it can miss other
  personal data and can flag synthetic test values. Raw values are never
  retained.
- **GDPR output is technical, not legal.** It reports privacy indicators and
  excessive-field heuristics only.
- **CSRF token absence is low confidence.** A token may be added by JavaScript
  or enforced outside the observed HTML; this is why it does not fail a scan.
- **Static JavaScript analysis is intentionally shallow.** It does not execute
  code, recover minified aliases, follow complex data flow, or handle every
  framework pattern. Malformed input returns partial results.
- **No JavaScript-rendered crawling.** The crawler follows HTML links and
  static script references only.
- **No robots.txt or sitemap handling.** Crawling follows in-scope HTML links
  and scripts only.
- **Crawler errors are counted, not retried.** Transient failures are reported
  in the summary and do not abort deeper pages; initial-fetch failures abort
  with a sanitized error.
- **Request deduplication is per crawl, keyed by normalized URL.** There is no
  global response cache, and a redirect target that was also linked directly
  can be fetched twice.
- **Rate limiting is global to the client, not per host.** The default is
  5 requests/second with a burst of 1.
- **Response bodies are capped at 2 MiB after decompression**, with a 512 KiB
  analysis window. External scripts are capped at 100 files and 512 KiB each.
  Non-HTML responses are recorded as endpoints but not parsed for links/forms.
- **Proxy mode cannot pin the proxy's DNS resolution.** EndEye preflights the
  target resolution, but the proxy resolves independently. The proxy listener
  itself is trusted operator configuration; a local listener is allowed
  without lab mode.
- **CIDR scope targets only match IP-literal URLs**, not hostnames that resolve
  into the CIDR. Dial-time address validation still applies.
- **The summary is colorized only when enabled.** Finding status, severity, and
  confidence labels use ANSI color on a TTY unless `--no-color` or `NO_COLOR`
  disables it; redirected output stays plain. There is no progress UI.
- **No global config auto-discovery.** Use `--config` or `ENDEYE_CONFIG`.
- **Config paths are relative to the process working directory**, not the
  config file's directory.

## Next milestones

- **M4:** identity and IDOR hardening.
- **M5:** active validation - partial; redirect check only, closed for now.
- **M6:** correlation.
- **M7:** reporting polish.
- **M8:** release.
