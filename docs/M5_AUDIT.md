# M5 Controlled Active Validation Starting-State Audit

Date: 2026-12-08
Branch: `master`
HEAD at audit time: `eae941e` (`feat: IDOR horizontal/vertical privilege distinction (owner_privilege field)`)
Audit type: read-only. No Go source, test, build, or configuration file was
changed. The only file written is this audit. No race test was run.

## 1. Bottom line

M5 is not implemented. `internal/validation` is a dormant 445-line package added
in one commit (`dbd4792`, "after M3.8 step 2") and never imported outside
itself. It defines a policy type and a validator facade, but it has no
production caller, no `ActiveModule` implementation, no test of its execution
path, and no request-level budget. Its exported policy fields are stored but
not applied, and its budget counters count module invocations, not HTTP
requests.

The only real active request path in the product is M4 IDOR, implemented in
`internal/idor` and invoked by `internal/cli/idor.go`. It is gated by
`--active` plus `allow_active: true` plus auth profiles, an explicit manifest,
and the `iac` module. IDOR currently emits `suspected`, `inconclusive`, and
`not_applicable`, never `validated`; the M4 control-pair/noise-floor work that
could support stronger conclusions is deliberately deferred.

The shared scope, SSRF, hardened transport, rate-limit, and timeout
infrastructure is real and reusable. It has no absolute request budget, and it
discards a blocked redirect response, which matters for redirect validation.

The passive candidate findings requested for this audit are not safely
promotable to `validated` with the current code and criteria:

- XSS DOM/stored findings require executing JavaScript or submitting a form,
  both of which are forbidden. A reflected-XSS marker check is conceivable in
  active mode, but the current scoring criterion requires a browser and a
  controlled check, the project never executes JavaScript, and no such module
  exists.
- CSRF suspected findings cannot be validated without a state-changing request,
  which is forbidden by the method/body allowlist and is not a harmless check.
- Redirect external findings are not produced by the real crawler at all,
  because the transport follows in-scope redirects and turns out-of-scope
  redirects into an error without exposing the 3xx response.

## 2. Inputs and commands

Files read for this audit:

- `internal/validation/validation.go`, `validation_test.go`
- `internal/core/contracts.go`, `registry_test.go`
- `internal/scope/scope.go`, `scope_test.go`
- `internal/config/config.go`, `resolve.go`, `config_test.go`
- `internal/cli/run.go`, `idor.go`, `command.go`, `capture.go`, `output.go`
- `internal/crawler/crawler.go`, `transport.go`, `transport_test.go`
- `internal/findings/finding.go`, `scoring.go`, `finding_test.go`
- `internal/analysis/engine.go`, `engine_test.go`
- `internal/idor/checker.go`, `classify.go`, `checker_test.go`
- `internal/modules/modules.go`, `internal/modules/iac/iac.go`
- `internal/modules/xss/xss.go`, `context.go`
- `internal/modules/redirect/redirect.go`, `redirect_test.go`
- `internal/modules/csrf/csrf.go`
- `internal/endpoint/endpoint.go`
- `tests/integration/cli_test.go`, `tests/integration/idor_test.go`
- Relevant sections of `docs/ARCHITECTURE.md`, `docs/PROGRESS.md`,
  `docs/SCORING.md`, and `docs/M4_STEP2_DESIGN.md`

Commands run:

```text
$ gofmt -l .
(no output)

$ go vet ./...
(no output)

$ go test -count=1 ./...
?   	endeye/cmd/endeye	[no test files]
ok  	endeye/internal/analysis	0.016s
ok  	endeye/internal/auth	0.010s
ok  	endeye/internal/cli	0.054s
ok  	endeye/internal/config	0.012s
ok  	endeye/internal/core	0.006s
ok  	endeye/internal/crawler	0.268s
ok  	endeye/internal/discovery	0.010s
ok  	endeye/internal/endpoint	0.010s
ok  	endeye/internal/findings	0.009s
ok  	endeye/internal/idor	0.029s
ok  	endeye/internal/javascript	0.025s
ok  	endeye/internal/modules	0.010s
ok  	endeye/internal/modules/csrf	0.009s
ok  	endeye/internal/modules/gdpr	0.007s
ok  	endeye/internal/modules/iac	0.004s
ok  	endeye/internal/modules/misconfig	0.014s
ok  	endeye/internal/modules/pii	0.191s
ok  	endeye/internal/modules/redirect	0.009s
ok  	endeye/internal/modules/xss	0.011s
ok  	endeye/internal/observation	0.007s
ok  	endeye/internal/redact	0.004s
ok  	endeye/internal/reporting	0.012s
ok  	endeye/internal/scope	0.009s
?   	endeye/internal/storage	[no test files]
ok  	endeye/internal/terminal	0.007s
ok  	endeye/internal/validation	0.008s
ok  	endeye/tests/integration	9.736s
```

`git status --short` was empty before this audit document was written.

## 3. What `internal/validation` actually contains

The package has two files and no `doc.go`:

| File | Lines | Contents |
| --- | ---: | --- |
| `internal/validation/validation.go` | 282 | Policy, validator facade, dead finding helpers |
| `internal/validation/validation_test.go` | 163 | Constructor, registration, and policy tests only |

### 3.1 Types

`Policy` (`validation.go:19-40`) is a configuration struct with:

- `MaxRequestsPerModule int`
- `MaxTotalRequests int`
- `Timeout time.Duration`
- `MaxBodyBytes int64`
- `RatePerSecond float64`
- `MaxRedirects int`
- `AllowedMethods []endpoint.Method`
- `CancelOnContext bool`

`DefaultPolicy` (`validation.go:43-54`) returns 50 requests per module, 200
total, 30s timeout, 64 KiB body, 1 request/second, 10 redirects, and
GET/HEAD/OPTIONS. None of these values are applied by the package itself.

`Validator` (`validation.go:79-83`) holds:

- a `core.Scope`
- a `Policy`
- `modules map[string]core.ActiveModule`

The map is keyed by name. The scope is stored but never used after
construction.

### 3.2 Functions and methods

`NewValidator(scope core.Scope, policy Policy) (*Validator, error)`
(`validation.go:86-101`) rejects a nil scope, calls `policy.Valid()`, repeats
one rate check, and returns an empty validator.

`Policy.Valid() bool` (`validation.go:57-71`) checks a positive timeout,
positive body cap, finite rate in `(0, 1000]`, and non-negative redirects. It
does not check the two request-budget fields, the method list, or
`CancelOnContext`.

`ErrPolicyInvalid` (`validation.go:74`) is the only exported error.

`SetClock(core.Clock)` (`validation.go:105`) is a no-op. Its comment says it is
included for API compatibility with future extensions.

`Register(name string, module core.ActiveModule) error`
(`validation.go:109-118`) rejects nil modules and duplicate names. It does not
reject an empty name, an uppercase name, or a name differing only by case.

`Modules() []core.ActiveModule` (`validation.go:121-127`) ranges over a Go map.
The doc comment says registration order is preserved; it is not.

`ValidateActiveModule(ctx, in, candidates)` (`validation.go:132-208`) is the
would-be orchestration entry point:

- it defaults a nil context;
- it requires `in.Mode == core.ModeActive`;
- it requires `in.Scope != nil`;
- it loops over `Modules()`;
- it calls `module.Validate(ctx, in, candidates)`;
- on a module error it continues unless the context is done;
- it appends every returned finding after a `StatusValidated`/`Validated`
  consistency check and `Finding.Validate()`.

It does not call `ActiveAllowed()` on either the validator's scope or
`in.Scope`. It does not verify that the module name matches the registered
name, that the finding's `Module` matches the module, or that `in.HTTP` is the
hardened client. It does not deduplicate returned findings, despite the
function comment saying it does. Module errors are silently swallowed unless
the context is canceled.

`safeURL(url string) string` (`validation.go:213-219`) is a thin wrapper over
`findings.SafeURLValue`, returning `"[invalid-url]"` on failure.

`findingFromParams(...)` (`validation.go:225-261`) is never called. It builds a
finding directly and computes its ID from an 8-byte SHA-256 prefix:

```go
id := "fnd_" + hex.EncodeToString(idBytes[:8])
```

`findings.ComputeID` uses the full 32-byte digest over module, normalized URL,
method, parameter, evidence location, and finding type
(`internal/findings/finding.go:198-202`). The helper also uses `time.Now()`
instead of the injected clock, omits `finding_type` from the evidence, and
passes the human title as the identity type. Any finding it builds would fail
`Finding.Validate()` because its ID does not match content.

`redactURLParameter(value string) string` (`validation.go:266-282`) is also
never called. It is a path-only fallback redactor that duplicates existing
redaction behavior.

### 3.3 Budget behavior is not real

The budget code in `ValidateActiveModule` does not measure HTTP requests:

```go
for _, module := range v.Modules() {
    if v.policy.MaxRequestsPerModule > 0 {
        perModule[module.Name()] = 0
    }
    if v.policy.MaxTotalRequests > 0 {
        totalRequests = 0
    }
    validated, err := module.Validate(ctx, in, candidates)
    ...
    if v.policy.MaxRequestsPerModule > 0 {
        perModule[module.Name()]++
        ...
    }
    if v.policy.MaxTotalRequests > 0 {
        totalRequests++
        ...
    }
}
```

Both counters are reset at the start of every module iteration. Each counter is
then incremented by exactly one, regardless of how many requests the module
made. With the default limits (50 and 200), neither comparison can ever fire.
The validator does not wrap `in.HTTP`, does not inspect the transport, and does
not receive a request count from the module.

### 3.4 The policy is otherwise inert

`Timeout`, `MaxBodyBytes`, `RatePerSecond`, `MaxRedirects`, `AllowedMethods`,
and `CancelOnContext` are validated or stored but never used by this package.
`ValidateActiveModule` does not construct a client, set a timeout, cap a body,
pace a request, restrict a method, or change cancellation behavior. The package
performs no network I/O; its doc comment says so explicitly.

### 3.5 Tests in the package

`validation_test.go` contains:

| Test | What it proves |
| --- | --- |
| `TestNewValidator` | nil scope and invalid timeout/rate are rejected |
| `TestValidatorRegister` | nil module registration is rejected |
| `TestValidatorModules` | a fresh validator has zero modules |
| `TestPolicyValid` | timeout, body cap, redirects, NaN, and Inf policy checks |
| `TestDefaultPolicy` | default field values |

There is no test for a successful module registration, a duplicate name, module
ordering, `ValidateActiveModule`, the active-mode gate, the scope gate, request
budgets, deduplication, finding validation, or `setClock`.

## 4. Reference search: the package is unreachable

`grep -rn '"endeye/internal/validation"'` across the repository returns no
matches. No production file and no external test file imports the package.

`grep -rn 'ActiveModule'` returns only:

- `internal/core/contracts.go:127-132`, the interface definition;
- `internal/validation/validation.go:82,99,107,109,121,122,129,132,149`;
- `internal/core/registry_test.go:22-25,90-93`, a fake used only to prove the
  interface is satisfiable.

No real module implements `ActiveModule`. `internal/modules/modules.go:17-34`
registers seven passive `core.Module` values (`xss`, `csrf`, `iac`, `gdpr`,
`pii`, `redirect`, `misconfig`). `internal/modules/iac/iac.go` is an inert
passive placeholder and has no `Validate` method. `grep` for a production
`Validate(ctx, in, candidates)` implementation finds only the fake test type.

The analysis pipeline also cannot carry an active module as written:
`analysis.Engine.Analyze` unconditionally sets `in.HTTP = nil` and
`in.Sessions = nil` before running modules
(`internal/analysis/engine.go:83-88`), and `TestAnalyzeStripsNetworkAndSessions`
asserts it. The active validator has no equivalent engine or invocation path.

## 5. The existing active-mode gate

The active gate is implemented in the CLI/config/scope layers, not in
`internal/validation`.

### 5.1 Double gate at configuration time

- `--active` is a bool flag (`internal/cli/command.go:121-122`).
- `config.Resolve` requires the explicit `--active` flag to select active mode;
  a config file or `ENDEYE_MODE=active` alone is rejected
  (`internal/config/resolve.go:73-89`).
- `Config.Validate` requires `--scope` when the mode is active
  (`internal/config/config.go:130-131`).

### 5.2 Scope gate at run time

`scope.Profile` has `AllowActive bool` with JSON field `allow_active`
(`internal/scope/scope.go:34-43`). `NewManager` copies it into the immutable
manager (`scope.go:135-141`). `ActiveAllowed()` returns it
(`scope.go:273-275`).

`cli.Runner.execute` rejects active mode unless
`manager.ActiveAllowed()` (`internal/cli/run.go:166-168`). An implicit scope
built by `NewImplicitManager` never sets `allowActive`, so it is passive-only
(`scope.go:148-183`).

The sentinel `scope.ErrActiveNotAllowed` is defined (`scope.go:26-27`) but is
not referenced anywhere else in the repository.

### 5.3 IDOR reuses this gate

`prepareIDOR` only runs when the mode is active and `iac` is selected, then
requires `ActiveAllowed()`, both auth profiles, and an explicit resource
manifest (`internal/cli/idor.go:26-35`). It builds two `crawler.Client`
instances, one per identity, with separate cookie jars and a shared rate
limiter (`internal/cli/idor.go:84-102`). The checker itself does not call
`ActiveAllowed()`; the CLI check is the gate.

IDOR emits `suspected`/`high`/`medium` for cross-identity access,
`not_applicable` for owner-denied or shared access, and `inconclusive` for
ambiguous cases (`internal/idor/checker.go:270-335`). Its tests assert that it
never emits `validated` (`internal/idor/checker_test.go:164-166`). The M4
design explicitly defers noise-floor sampling, the control pair, and the active
request budget, and says the design "does not promote anything to `validated`"
(`docs/M4_STEP2_DESIGN.md:1-36`, `:539`).

`internal/validation.NewValidator` would not add a second gate: it checks only
`in.Mode` and a non-nil `in.Scope`, never `ActiveAllowed()`. If it were called
with an active `ScanInput` whose scope denied active mode, it would still run.

### 5.4 What the active mode currently reports

When active mode is selected but IDOR did not run, the CLI itself states that
no active checks ran:

```text
Active mode was requested but no active checks ran; passive analysis only,
with no payloads, form submission, active validation, or JavaScript execution.
```

That text is in `internal/cli/output.go:371-378`. There is no active-validation
phase between the crawl and the IDOR comparison.

## 6. Passive candidates and the evidence they retain

The scoring table is the source of truth for status, severity, and confidence
(`internal/findings/scoring.go:101-171`). Passive analyzers cannot emit
`validated`; `internal/analysis/engine.go:123-125` rejects it.

### 6.1 XSS

Relevant scoring rows (`internal/findings/scoring.go:103-114`):

| Indicator | Status / severity / confidence |
| --- | --- |
| `xss.reflection.unencoded` | potential / medium / medium |
| `xss.reflection.rcdata_unencoded` | potential / medium / medium |
| unattributed reflection variants | potential / medium / low |
| `xss.dom.source_sink_flow` | suspected / medium / medium |
| `xss.dom.source_sink_same_file` | suspected / low / low |
| `xss.dom.source_eval` | suspected / medium / medium |
| `xss.stored.lead` | suspected / medium / low |

For reflected XSS, `reflectionFinding` retains:

- safe URL (query and fragment values stripped);
- parameter name;
- context (`HTML text`, attribute, RCDATA, etc.);
- observed encoding;
- attribution state;
- content type and body-truncation flag;
- evidence location with a line number.

The reflected value itself is not retained in the finding, and no response body
is stored in the finding or report (`internal/modules/xss/xss.go:256-299`).
The in-memory `ScanInput.Observations` may still hold the crawled body during
the same process, but that is not part of the finding.

DOM findings retain a pattern/flow description and source/sink locations, not a
runtime value (`xss.go:582-688`). Stored-input leads retain the form action,
matched field names, and output-location names, explicitly noting that no form
was submitted and no stored value was observed (`xss.go:348-388`).

Why this cannot become `validated` under the current criteria:

- A marker-reflection check can prove that a value is reflected in a context;
  it cannot prove script execution, and the scoring table's
  `cannot_conclude` text says a browser and a controlled active check are
  required (`internal/findings/scoring.go:103-106`).
- DOM flow/eval findings require executing JavaScript; the project has no JS
  engine and never executes JavaScript.
- Stored-input leads require submitting a form and observing stored output;
  passive mode never submits forms, and the transport forbids bodies and
  non-GET/HEAD/OPTIONS methods.

### 6.2 Redirect

Relevant scoring rows (`internal/findings/scoring.go:131-137`):

| Indicator | Status / severity / confidence |
| --- | --- |
| `redirect.observed.external` | potential / low / medium |
| `redirect.observed.external_auth_flow` | potential / medium / medium |
| `redirect.non_http_scheme` | suspected / low / low |
| `redirect.client_side.tainted` | suspected / medium / low |
| `redirect.parameter_only` | discovered / informational / low |

`externalFinding` retains the parameter name, status code, destination origin
only (`redact.URLOrigin`), destination class, scope label, and matching
parameter (`internal/modules/redirect/redirect.go:305-324`). The full
destination path, query, and original parameter value are not retained. The
finding URL is a safe URL (`redirect.go:125`).

The important reachability problem is in the shared transport:

- `crawler.Client.checkRedirect` scope-checks each redirect hop and returns
  `ErrBlockedRedirect` for an out-of-scope target
  (`internal/crawler/transport.go:230-249`).
- `Client.Do` converts any error into a nil response:
  `if err != nil { return nil, sanitizeRequestError(err) }`
  (`transport.go:216-220`).
- `Crawler.fetch` returns on that error and never captures an observation
  (`internal/crawler/crawler.go:272-283`).
- For an in-scope redirect, Go follows it and the crawler captures the final
  response, not the intermediate 3xx (`crawler.go:286-307`).

Consequently, a real crawl cannot produce the `3xx` observation with an
external `Location` that `analyzeObservation` requires. The redirect unit test
feeds a synthetic `observation.Response` directly
(`internal/modules/redirect/redirect_test.go:136-171`). The integration test
`TestEndToEndBlockedRedirect` expects a runtime failure with
`outside the authorized scope`, not a redirect finding
(`tests/integration/cli_test.go:596-617`). The integration test for an
external redirect parameter only proves a parameter-only informational lead
(`cli_test.go:557-594`).

The `approved_redirect_target` scope field exists and is normalized, but it is
not consumed by any validator (`internal/scope/scope.go:42,103-106`). The
transport also has no "do not follow but return the 3xx response" mode. These
are gaps, not an implementation.

A controlled redirect check would also have to avoid fetching the destination;
observing a `Location` header without following it is the only harmless shape
currently conceivable. The present transport discards exactly that response.

### 6.3 CSRF

Relevant scoring rows (`internal/findings/scoring.go:117-126`):

| Indicator | Status / severity / confidence |
| --- | --- |
| `csrf.state_changing.no_token.authenticated` | suspected / medium / low |
| `csrf.state_changing.no_token.unauthenticated` | suspected / low / low |
| `csrf.login_form.no_token` | suspected / low / low |
| `csrf.get_form.state_changing` | suspected / medium / low |
| token/cookie indicators | discovered, informational or low |

`analyzeForm` retains form method, enctype, kind, state-changing indicators,
page URL, recognized token field names, token recognition, hidden field names,
auth context, and the explicit note that Origin/Referer checks were not observed
(`internal/modules/csrf/csrf.go:103-123`).

It does not retain hidden-field values, a form body, cookies, or an
authenticated session. `endpoint.Parameter` stores only name, location, type,
hidden metadata, value length, and a random-looking flag; values are never
stored (`internal/endpoint/endpoint.go:217-232`).

Why this cannot become `validated` with a harmless check:

- Proving CSRF requires a forged state-changing request in an authenticated
  context; that is the definition of the issue, not a harmless observation.
- The hardened transport allows only GET/HEAD/OPTIONS and rejects bodies
  (`internal/crawler/transport.go:253-260`), so POST/PUT/PATCH/DELETE forms
  cannot be submitted through it.
- A GET state-changing form could be requested, but that would mutate state,
  which is not harmless.
- Login/search forms have reduced or different impact and do not establish
  exploitability.
- The passive scan does not retain the values needed to replay a form even if a
  state change were allowed.

### 6.4 IDOR is the only real active comparison

IDOR is not part of `internal/validation`, but it is the only implemented
active request phase. Its findings are `suspected`, its evidence is structured
and redacted, and its tests explicitly forbid `validated`
(`internal/idor/checker_test.go:164-166`). The M4 design's control pair and
noise floor, which could support a stronger conclusion, are not implemented.

## 7. Shared transport, scope, rate limit, and budget

### 7.1 Construction and callers

`crawler.NewClient` is the only production HTTP client constructor
(`internal/crawler/transport.go:87-182`). Its production callers are:

- `internal/cli/run.go:255-263`, the crawl/analysis client;
- `internal/cli/idor.go:84-102`, the two IDOR identity clients.

No analyzer module creates an `http.Client` or `http.Transport`. Tests create
clients directly, and `internal/auth` accepts an injected client rather than
creating one.

### 7.2 What the transport enforces

`Client.Do` (`transport.go:186-221`) performs:

- a method allowlist through `endpoint.Method.Requestable`, which permits only
  GET, HEAD, and OPTIONS (`internal/endpoint/endpoint.go:38-42`);
- rejection of any request body;
- URL normalization;
- a `Host` override check;
- `scope.CheckURL` before sending;
- a proxy-target preflight resolution when a proxy is configured;
- the injected rate limiter;
- the configured User-Agent;
- sanitized errors that do not include the URL or query values.

`checkRedirect` (`transport.go:230-249`) repeats the method, body, URL, scope,
proxy, and rate-limit checks on every redirect hop and enforces the redirect
cap.

`dialContext` (`transport.go:293-326`) resolves the target, validates every
resolved address through `scope.ValidateAddr`, and fails closed if any address
is blocked. The proxy listener itself is treated as trusted operator
configuration, but target resolution is still preflighted in proxy mode
(`transport.go:328-362`).

The transport sets `http.Client.Timeout` and a TLS minimum version, and rejects
`InsecureSkipVerify` (`transport.go:117-125`, `:175-180`).

### 7.3 What the transport does not enforce

There is no request budget in `crawler.Client`. It has a rate limiter and a
timeout, but no counter that stops after N requests.

Budget-like bounds live one layer up in the crawler:

- `MaxPages` limits scheduled page fetches (`internal/crawler/crawler.go:170-180`);
- `MaxScripts` limits external script fetches (`crawler.go:362-405`);
- `MaxDepth`, body caps, and analysis-body caps bound the crawl.

Redirect hops are extra requests and are bounded per request by
`MaxRedirects`. The total request count is therefore bounded indirectly, but
there is no absolute request budget and no per-module budget. The comment on
`capturingClient` saying every request goes through "scope, SSRF, rate-limit,
timeout, and budget checks" (`internal/cli/capture.go:24-27`) overstates the
budget part.

The validation package's `MaxRequestsPerModule` and `MaxTotalRequests` are not
connected to this transport and, as shown in §3.3, cannot count requests.

Response-body caps are also caller-level, not transport-level: the crawler caps
at 2 MiB and analysis at 512 KiB (`crawler.go:26-31`), while IDOR caps at
256 KiB (`internal/idor/checker.go:23`). `validation.Policy.MaxBodyBytes` is
unused.

### 7.4 Consequence for active validation

An active module that used `in.HTTP` would get the hardened transport only if
the caller supplied it. In the production `realScan`, `ScanInput.HTTP` is not
set (`internal/cli/run.go:304-312`), and the analysis engine nils it before
module execution (`internal/analysis/engine.go:83-88`). There is no active
scan path that constructs a `ScanInput` with the hardened client and invokes
`Validator.ValidateActiveModule`.

## 8. How `validated` is defined and whether anything reaches it

The status enum and its validation live in `internal/findings`:

- `StatusValidated` is `"validated"` (`internal/findings/finding.go:23`).
- `Status.Valid` accepts it (`finding.go:31`).
- `Finding.Validated` is a separate bool (`finding.go:118`).
- `findings.New` sets `Validated` from `p.Status == StatusValidated`
  (`finding.go:160`).
- `Finding.Validate` requires a validated finding to have `Validated=true` and
  non-empty evidence, and forbids `Validated=true` on a non-validated finding
  (`finding.go:219-263`).

The passive engine rejects any module output with
`finding.Validated || finding.Status == StatusValidated`
(`internal/analysis/engine.go:123-125`). Passive scoring rows never use
`validated`; `docs/SCORING.md:17-21` states that `validated` is reserved for
controlled active checks.

The only non-test code that explicitly constructs a `StatusValidated` finding
is `internal/validation.findingFromParams`, which is never called and whose ID
scheme would fail `Finding.Validate` anyway. IDOR explicitly does not emit
validated. Therefore no current production code path can reach
`StatusValidated`.

There is no `validated_in_lab` status in the code. The M5 table in
`docs/ARCHITECTURE.md:730` mentions `StatusValidatedInLab` and
`validated_in_lab`, but neither exists in `internal/findings`.

## 9. Active-validation test inventory

| Location | Test | What it actually proves |
| --- | --- | --- |
| `internal/validation/validation_test.go` | `TestNewValidator`, `TestValidatorRegister`, `TestValidatorModules`, `TestPolicyValid`, `TestDefaultPolicy` | Constructor and policy checks; fresh registry is empty; nil module rejected. Nothing about running validation. |
| `internal/core/registry_test.go` | `TestActiveModuleContract` | A fake type can satisfy `ActiveModule`. No real implementation. |
| `internal/findings/finding_test.go` | `TestHardRuleValidatedRequiresEvidence`, `TestFindingValidation` | Validated requires evidence and a consistent flag; non-validated cannot set the flag. |
| `internal/analysis/engine_test.go` | `TestAnalyzeStripsNetworkAndSessions`, `TestAnalyzeRejectsValidatedFinding`, `TestAnalyzeRejectsValidatedFlagAndInvalidFinding` | Passive modules get no HTTP/sessions; the passive engine rejects validated output. |
| `internal/crawler/transport_test.go` | `TestClientRejectsUnsafeRequests`, `TestClientScopeAndUserAgent`, `TestClientRedirectPolicy`, `TestClientDoesNotFetchOutOfScopeRedirect`, `TestClientDialTimeSSRF`, `TestClientProxyPreflightValidation`, `TestClientTLSVerification`, `TestClientTimeout`, `TestClientContextCanceled` | Method/body rejection, scope and redirect enforcement, SSRF/dial-time checks, proxy preflight, TLS, timeout, cancellation. No request-budget test. |
| `internal/idor/checker_test.go` | `TestCompareClassificationsAndIsolation` and the IDOR comparison tests | Real active IDOR comparisons, identity isolation, and the explicit absence of `validated`. |
| `tests/integration/cli_test.go` | `TestMutuallyExclusiveModes`, `TestActiveRequiresScope`, `TestActiveScopeMustAllow`, `TestActiveAllowed`, `TestActiveEnvRequiresExplicitFlag`, `TestConfigModeActiveWithExplicitFlag` | The CLI active gate and scope flag. `TestActiveScopeMustAllow` is the only real test with an `Active...` name from the M5 table's list; it is an M4 gate test, not a validation test. |
| `tests/integration/cli_test.go` | `TestEndToEndExternalRedirectParameter`, `TestEndToEndBlockedRedirect` | An external redirect parameter is only an informational lead; a real out-of-scope redirect aborts the crawl with a runtime error. |
| `tests/integration/idor_test.go` | IDOR gate and comparison tests | The full M4 IDOR gate, cross-identity behavior, and redaction. Not M5. |

The M5 test names listed in `docs/ARCHITECTURE.md:722-735`
(`TestActiveGateRequiresExplicitFlag`, `TestActiveGateRequiresScope`,
`TestActiveGateRequiresModule`, `TestActiveGatePolicyBudgets`,
`TestActiveMethodsGetHeadOptions`, `TestActiveRejectsPostPutPatchDelete`,
`TestActiveScopeEnforcement`, `TestActiveRedirectScope`,
`TestActiveRateLimit`, `TestActiveBudgetExceeded`, `TestActiveBodySize`,
`TestActiveTruncation`, `TestActiveNoStateChanging`, `TestActiveRedaction`,
`TestActiveValidatedRequiresEvidence`, `TestActiveClassifications`) do not
exist anywhere in the repository.

## 10. Git history for `internal/validation`

```text
$ git log --oneline --follow -- internal/validation
dbd4792 after M3.8 step 2

$ git show --stat --oneline dbd4792 -- internal/validation
dbd4792 after M3.8 step 2
 internal/validation/validation.go      | 282 +++++++++++++++++++++++++++++++++
 internal/validation/validation_test.go | 163 +++++++++++++++++++++++
 2 files changed, 445 insertions(+)
```

The full commit metadata is:

```text
commit dbd479288c2a5fb736430fe0077f3a7662ad7bb6
Date:   2026-12-06 00:40:38 +0530
Author: Vishalmani-11
Subject: after M3.8 step 2
```

There are no later commits touching `internal/validation`, including during
M4. The package was added once and left untouched.

## 11. Documentation drift

`docs/ARCHITECTURE.md:718-736` contains an "M5 enforcement map" that describes
gates, methods, scope, rate limits, body caps, state-changing request rules,
redaction, validated evidence, classifications, XSS/redirect/CSRF
classifications, and SSRF behavior. Most of the referenced tests do not exist,
several referenced behaviors do not exist (`validated_in_lab`, per-module
request budgets, active module transport use), and the table has two rows
numbered 14.

`docs/PROGRESS.md:460-464` lists M5 as the next milestone, which is consistent
with the code: M4 is the current active phase and M5 has not started.

The CLI's own output is accurate: unless IDOR ran, active mode explicitly says
that no active checks ran (`internal/cli/output.go:371-378`).

## 12. Assessment

M5 is naming and scaffold, not implementation. `internal/validation` has a
plausible API shape and a passing constructor/policy test, but it has no
caller, no real active module, no request accounting, no policy enforcement,
and a dead finding constructor that would fail its own invariants. The only
active requests the product can make are the M4 IDOR comparisons, which are
separate from this package and deliberately never emit `validated` while the
control-pair and noise-floor work is deferred. The reusable pieces that M5
would need already exist and are tested—the scope manager, the hardened
transport, per-hop scope/SSRF checks, rate limiting, timeouts, and redacted
evidence construction—but they have not been connected to any active
validation pipeline. The passive XSS, CSRF, and redirect candidates requested
for this audit have no current path to `validated`: XSS DOM/stored need
JavaScript or form submission, CSRF needs a state change, and redirect needs a
`3xx` observation that the real crawler cannot produce. Reflected XSS is the
one variant where a marker-sending active check is conceivable, but that module
does not exist and the current scoring criterion requires a browser plus a
controlled check. Redirect is the closest technical case for a header-only
check, but the transport discards blocked redirect responses and follows
in-scope ones, so the required external `3xx` observation is never captured.

## 13. Limitations of this audit

- Read-only: no Go file, test, or configuration was changed.
- No race test was run, per instructions.
- No active request was sent to any target; all test runs used local
  `httptest` fixtures.
- The audit did not inspect every passive analyzer; it focused on the three
  modules named in the request and on the shared validation surface.
- Test coverage claims are based on the test files and the full
  `go test -count=1 ./...` run above, not on mutation testing or fuzzing
  beyond the existing fuzz seeds.
