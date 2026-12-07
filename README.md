# EndEye

**ENDEYE / WEB SECURITY RECONNAISSANCE**

EndEye is a CLI web-security reconnaissance and vulnerability-assessment tool
for **authorized** penetration tests, AppSec reviews, CTF labs, and research.
It is being built in milestones. The current tree contains Milestones 1-4,
M3.8 endpoint intelligence, and M6 reporting: configuration,
authorization/scope validation, core data contracts, a scope-enforcing HTTP
transport, a bounded crawler with HTML/form discovery, strictly passive
vulnerability analysis with static JavaScript inspection and endpoint
inventory, a controlled two-identity IDOR comparison over an explicit resource
manifest, and atomic JSON/HTML/TXT reports.

> **Milestone 4 is controlled comparison, not exploitation.** It does not
> execute JavaScript, submit forms, send exploit payloads, guess credentials,
> enumerate resource IDs, or perform state-changing requests. JSON/HTML/TXT
> reports are opt-in via `-O`. The IDOR phase runs only after the complete active
> gate is satisfied and only against resources explicitly listed by the operator. The
> output below is real, not a simulated scan.

## Build and test

Requirements: Go >= 1.22 (this tree was built and tested with Go 1.27.3 on
Linux).

```sh
go build -trimpath -o bin/endeye ./cmd/endeye
go test -race -count=1 ./...
```

## Usage

```sh
./bin/endeye --help
./bin/endeye --version
./bin/endeye -u https://app.example.test
```

Passive analysis output from a local fixture (abridged; the fixture
intentionally contains a reflected parameter, a POST form without a token, an
email address, and a static DOM source-to-sink pattern):

```text
EndEye 0.1.0-dev
Crawl complete. Passive analysis completed.
Target: http://127.0.0.1:19001
Mode: passive
Modules: xss, csrf, gdpr, pii, redirect
Scope: explicit
Depth: 1 | Threads: 10 | Timeout: 10s | Rate: 5/s | Max pages: 500
Log level: info
Pages crawled: 3
Endpoints discovered: 4
Endpoints analyzed: 4
Forms analyzed: 1
JavaScript files analyzed: 1
JavaScript routes observed: 1
JavaScript methods observed: 1
Crawl errors: 0
Script errors: 0
Findings: 5
[!] Potential DOM source-to-sink relationship
    Module: xss
    URL: http://127.0.0.1:19001/app.js
    Method: GET
    Status: potential
    Severity: medium
    Confidence: medium
    Evidence: Static JavaScript analysis associated a browser-controlled input source with a potentially dangerous DOM sink. JavaScript was not executed.
    Location: script http://127.0.0.1:19001/app.js:1
    Remediation: Avoid passing URL-controlled data to HTML or script sinks. Prefer textContent and safe DOM APIs, validate and encode by context, and add a restrictive Content Security Policy. Confirm manually before treating this as exploitable.
[!] Reflected input in HTML text context
    Module: xss
    URL: http://127.0.0.1:19001/search
    Method: GET
    Parameter: q
    Status: potential
    Severity: medium
    Confidence: medium
    Evidence: A query parameter value was observed in an HTML response context. No executable payload was sent.
    Location: response body at http://127.0.0.1:19001/search:1
    Remediation: Apply context-appropriate output encoding, validate input, and use a restrictive Content Security Policy. Passive reflection is an indicator only and is not a validated XSS finding.
Analysis: passive M3 analyzers only
```

The run also reported passive CSRF, GDPR, and PII indicators; they are omitted
here for brevity. The process exited with code 1 because it found medium
severity indicators at medium or higher confidence. Every finding remains
unvalidated.

The bundled config, scope, auth-profile, and resource-manifest files are
**illustrative placeholders** using the reserved `.test` domain and
environment-variable secret references. Replace the target, authorization
reference, resource URLs, and environment variables with a real, authorized
engagement before crawling. Never commit real credentials.

```sh
# Passive crawl using the example config. The placeholder target will not
# resolve; replace it first.
./bin/endeye --config configs/config.example.json

# Illustrative active-mode configuration. --active alone still performs passive
# analysis only; the controlled IDOR phase additionally requires both auth
# profiles, an explicit resource manifest, and the iac module.
./bin/endeye -u https://app.example.test \
  --active --scope configs/scope-active.example.json
```

### Controlled IDOR comparison

IDOR comparison is opt-in and fail-closed. Every one of these conditions is
required:

- explicit `--active`
- a scope profile with `allow_active: true`
- `--auth-a` and `--auth-b` strict JSON profiles
- `--resources` with an explicit JSON manifest
- module selection containing `iac`

The profiles are parsed, permission-checked, resolved from environment
variables, and scope-checked before the crawl starts. No login, credential
submission, account creation, password guessing, resource-ID enumeration, or
state-changing request is performed.

```sh
# Secrets are read from the environment; never pass a token as a CLI argument.
export ENDEYE_A_SESSION='replace-with-authorized-test-session'
export ENDEYE_B_SESSION='replace-with-authorized-test-session'
export ENDEYE_A_AUTHORIZATION='Bearer replace-with-authorized-test-token'
export ENDEYE_B_AUTHORIZATION='Bearer replace-with-authorized-test-token'
chmod 600 configs/auth-a.example.json configs/auth-b.example.json

./bin/endeye -u https://app.example.test \
  --active \
  --scope configs/scope-active.example.json \
  -V iac \
  --auth-a configs/auth-a.example.json \
  --auth-b configs/auth-b.example.json \
  --resources configs/resources.example.json
```

A run that satisfies the gate adds a summary similar to:

```text
IDOR comparisons: 2
Authentication: identity-a=authenticated | identity-b=authenticated
Analysis: passive analyzers plus controlled IDOR comparison; no payloads or state changes.
```

`--resources` without `--active` or without `iac` is rejected. Active `iac`
without a manifest is rejected. If either identity is not authenticated, no
resource request is sent and each listed resource receives an
`authentication_indeterminate` finding.

## What is analyzed

All analyzers consume only bounded responses, response metadata, and scripts
already fetched by the crawler. They never make their own network requests,
execute JavaScript, submit forms, or reuse auth sessions.

| Module | Passive signal |
| --- | --- |
| `xss` | Query-parameter reflection context and encoding, plus static JavaScript DOM source-to-sink associations |
| `csrf` | State-changing forms, recognized anti-CSRF token field names, hidden fields, and cookie attributes |
| `gdpr` | Masked personal-data indicators, sensitive response field names, and excessive-field heuristics |
| `pii` | Conservative email, phone, government-ID, and financial patterns with immediate masking |
| `redirect` | Redirect-like query parameters, observed 3xx `Location` values, and static client-side navigation sinks |
| `misconfig` | Passive security-header, CORS, server-banner, verbose-error, directory-index, and TLS indicators |
| `iac` | Passive analyzer stays inert; active IDOR comparison runs as a separate gated phase |

Static JavaScript analysis reports routes, HTTP methods, browser-controlled
sources, dangerous DOM sinks, conservative source-to-sink relationships, and
client-side redirect patterns. It uses a small stdlib-only lexer and returns
partial results for malformed input. Per-script source is capped at 2 MiB and
tokenization at 200,000 tokens. No JavaScript engine or AST dependency is used.

## Flags

| Flag | Meaning |
| --- | --- |
| `-u, --url` | Target HTTP(S) URL |
| `-vul, --vulnerability` | Comma-separated `xss,csrf,iac,gdpr,pii,redirect,misconfig,all`; `-V` is the short alias |
| `-O, --output` | Report path; must end in `.json`, `.html`, or `.txt` |
| `-d, --depth` | Crawl depth, 0-10 (default 2) |
| `-t, --threads` | Crawl workers, 1-50 (default 10) |
| `--timeout` | Per-request timeout, 100ms-5m (default 10s) |
| `--rate` | Requests/second, 0.1-1000 (default 5) |
| `--scope` | Path to a JSON authorization/scope profile |
| `--cookie-file` | Accepted for compatibility; not read. Use auth profiles for cookies |
| `--auth-a`, `--auth-b` | Paths to strict identity JSON profiles; both required with `iac`; parsed when the IDOR gate is active |
| `--resources` | Path to an explicit JSON IDOR resource manifest; requires `--active` and `iac` |
| `--passive` | Passive crawl and analysis mode (default) |
| `--active` | Active mode; requires this flag and scope `allow_active: true`; enables controlled IDOR only when every gate condition is met |
| `--include-subdomains` | Broaden exact scoped hostnames to their subdomains |
| `--exclude` | Repeatable glob, or `re:<regex>`, applied by the crawler |
| `--proxy` | HTTP(S) proxy URL; credentials are rejected |
| `--no-color` | Disable ANSI color output |
| `--quiet` | Suppress the startup banner |
| `--show-pii` | Print the full matched PII value in terminal output only; reports and logs remain masked |
| `--max-pages` | Crawl limit, 1-100000 (default 500) |
| `--log-level` | `debug`, `info`, `warn`, or `error` |
| `--config` | JSON config file (also `ENDEYE_CONFIG`) |
| `--version` | Print version and exit |

`-vul` is a documented pre-parse shim because pflag does not support
multi-letter single-dash flags. `-V` is the supported short alias for
`--vulnerability`. `--version` intentionally has no `-v` shorthand.

The startup banner is written to stderr so stdout stays clean for results. It
uses the full or compact colored form only when stderr is a TTY; `--no-color`,
`NO_COLOR`, `TERM=dumb`, or a non-TTY stderr falls back to `EndEye v<version>`.
`--quiet` suppresses it entirely. `--help` and `--version` never print it.

Finding status, severity, and confidence labels use the same color policy
against stdout: they are ANSI-colored only when stdout is a TTY and color is
enabled. Redirected or piped results, `--no-color`, and `NO_COLOR` stay plain.
JSON, HTML, and TXT reports never contain terminal color sequences.

`--show-pii` is off by default. When enabled, the run prints a one-time
warning banner before the scan starts and adds a terminal-only
`Detail[unmasked_value]` line to PII findings, alongside the existing masked
`Detail[sample]` field.
The value is re-detected from the already-fetched response body at print time;
it is never logged, stored in a finding, or written to a report. JSON, HTML,
and TXT reports remain masked under every combination of flags.

Reports from a real scan also include the endpoint inventory: the same counters
as the terminal section, full endpoint and source values (query values removed),
parameter names, investigation leads, and correlated finding IDs. Leads are
labeled as leads, not findings. In JSON the optional top-level
`endpoint_inventory` key carries `"format": 1`; `schema_version` remains `1.0`.
The HTML report shows an `Endpoint inventory` section before the findings. A
report without an inventory is byte-identical to the previous format. See
[`docs/SCHEMA_CHANGES.md`](docs/SCHEMA_CHANGES.md). The TXT report carries the
same inventory section; `-O` selects JSON, HTML, or TXT from the file
extension.

Default modules are `xss,csrf,gdpr,pii,redirect`. `iac` is excluded from the
default set because it requires two auth profiles. `misconfig` is also opt-in
and can be selected with `-V misconfig`. Selecting `all` includes both `iac`
and `misconfig`, so `all` also requires `--auth-a` and `--auth-b`. Passive
`iac` remains inert for Milestone 1-3 compatibility. Active `iac`
additionally requires `--resources` and runs the controlled IDOR comparison
after passive analysis.

The `misconfig` module checks security headers once per origin, permissive CORS
combinations, verbose error and stack-trace signatures, end-of-life server
banners, directory-index pages, and the TLS version/certificate expiry already
negotiated by the crawler. It uses only responses the crawler fetched, sends no
additional requests, and reports indicators for human review rather than
exploitability. See [`docs/SCORING.md`](docs/SCORING.md).

## Configuration precedence

Highest to lowest:

1. Explicit command-line flags
2. `ENDEYE_*` environment variables
3. `--config` / `ENDEYE_CONFIG` JSON file
4. Built-in defaults

There is no implicit config-file discovery. Relative paths are resolved
against the process working directory. Slice flags replace lower-precedence
values rather than appending.

Supported environment variables: `ENDEYE_CONFIG`, `ENDEYE_URL`,
`ENDEYE_VULNERABILITY`, `ENDEYE_OUTPUT`, `ENDEYE_DEPTH`, `ENDEYE_THREADS`,
`ENDEYE_TIMEOUT`, `ENDEYE_RATE`, `ENDEYE_SCOPE`, `ENDEYE_COOKIE_FILE`,
`ENDEYE_AUTH_A`, `ENDEYE_AUTH_B`, `ENDEYE_RESOURCES`, `ENDEYE_MODE`,
`ENDEYE_INCLUDE_SUBDOMAINS`, `ENDEYE_EXCLUDE`, `ENDEYE_PROXY`,
`ENDEYE_NO_COLOR`, `ENDEYE_MAX_PAGES`, and `ENDEYE_LOG_LEVEL`.

Active mode has an additional safety rule: even if `mode: active` comes from a
file or `ENDEYE_MODE=active`, the invocation must include the explicit
`--active` flag. The scope file must also set `allow_active: true`.

The config file also accepts `auth_a`, `auth_b`, and `resources` path fields;
they follow the same precedence and the same fail-closed IDOR gate as the
corresponding flags. See
[`configs/config.example.json`](configs/config.example.json).

## Scope and authorization

The scope profile is strict JSON and is required for active mode. It must state
that the engagement is authorized.

```json
{
  "name": "example-engagement",
  "authorized": true,
  "authorization_reference": "REPLACE-WITH-ENGAGEMENT-ID",
  "allow_active": false,
  "lab_mode": false,
  "allow_metadata": false,
  "targets": ["https://app.example.test"],
  "approved_redirect_target": ""
}
```

Target forms:

- `example.com` - any HTTP(S) scheme and port.
- `https://example.com` - HTTPS on the default port.
- `https://example.com:8443/app` - scheme, port, and path prefix.
- `*.example.com` - subdomains only; the apex is not included.
- `10.0.0.0/8` - CIDR matching for IP-literal URLs.
- `--include-subdomains` broadens exact hostname targets to children.

Security defaults:

- Loopback, RFC1918, IPv6 ULA, link-local, CGNAT, and deprecated site-local
  addresses are blocked unless the scope sets `lab_mode: true`.
- Cloud metadata addresses and hostnames remain blocked unless the scope sets
  both `lab_mode: true` and `allow_metadata: true`.
- Documentation, benchmarking, multicast, unspecified, and reserved ranges are
  always blocked.
- URL credentials are rejected; proxy credentials are rejected.
- Fragments are removed, default ports are stripped, and ambiguous numeric
  hosts such as `2130706433` are rejected.

DNS is resolved at dial time by the crawler transport. Every resolved address
must pass `ValidateAddr`; mixed public/private answers fail closed, and the
connection is made to a validated IP rather than re-resolving. Every redirect
hop is checked by the same scope manager, and out-of-scope redirects are
refused. When a proxy is configured, EndEye performs an additional
target-resolution preflight, but the proxy resolves independently; use this
mode only when that trade-off is acceptable. The configured proxy listener
itself is treated as trusted operator infrastructure, so a local
Burp/mitmproxy listener is usable without lab mode; the target is still
validated.

## Auth profiles

Auth profiles are strict JSON. Unknown fields and trailing JSON values are
rejected. The maximum file size is 1 MiB. On Unix-like systems the file must not
be readable by group or others; use `chmod 600`. Windows has no equivalent mode
bits, so that check is skipped there.

```json
{
  "name": "identity-a",
  "base_url": "https://app.example.test",
  "authenticated_indicator": {
    "url": "https://app.example.test/account",
    "status": 200,
    "body_contains": "Sign out"
  },
  "unauthenticated_indicator": {
    "url": "https://app.example.test/login",
    "status": 200,
    "body_contains": "Sign in"
  },
  "cookies": [
    {"name": "session", "secret_env": "ENDEYE_A_SESSION"}
  ],
  "headers": [
    {"name": "Authorization", "secret_env": "ENDEYE_A_AUTHORIZATION"}
  ]
}
```

- `name` is a display label only; the fixed output identities are
  `identity-a` and `identity-b`.
- `base_url` and both indicator URLs must be absolute HTTP(S) URLs. `base_url`
  may not contain a query or fragment; indicator URLs may contain a query.
- Each indicator requires an HTTP status from 100-599 and may include a
  case-sensitive `body_contains` marker of at most 4 KiB.
- Cookies and headers contain **references only**. Values are read from the
  named environment variable at run time. Plaintext password, token, cookie, or
  header-value fields do not exist and are rejected as unknown JSON fields.
- Missing or empty secrets fail closed. Errors identify the field position and
  environment variable name, never the value.
- Hop-by-hop and framing headers are rejected. Use `cookies` for cookies rather
  than a `Cookie` header.
- Each identity owns a separate header set, cookie jar, HTTP client, and request
  state. Cookies, authorization headers, and credentials are never shared
  between identities.
- Authentication states are `authenticated`, `unauthenticated`, `expired`, and
  `indeterminate`. Conflicting indicators produce `indeterminate`; a rejected
  authenticated probe (401/403) or a redirect to the unauthenticated indicator
  produces `expired`.

Examples: [`configs/auth-a.example.json`](configs/auth-a.example.json) and
[`configs/auth-b.example.json`](configs/auth-b.example.json). EndEye never logs
in, submits credentials, creates accounts, guesses passwords, or follows a
login flow.

## Resource manifest

`--resources` points to a strict JSON manifest of resources the operator has
explicitly authorized EndEye to compare:

```json
{
  "resources": [
    {
      "id": "invoice-1001",
      "url": "https://app.example.test/invoices/1001",
      "owner": "identity-a",
      "method": "GET"
    }
  ]
}
```

- The manifest must be a non-empty regular file of at most 1 MiB.
- `id` must be unique, non-empty, at most 128 bytes, and free of whitespace and
  control characters. It is never used to construct or guess a URL.
- `url` must be an absolute HTTP(S) URL without a fragment. Every URL must pass
  the existing scope manager's `CheckURL` before any request is sent.
- `owner` must be exactly `identity-a` or `identity-b`.
- `method` must be exactly `GET`, `HEAD`, or `OPTIONS`.
- Unknown fields, trailing JSON values, duplicate IDs, malformed URLs,
  unsupported methods, out-of-scope resources, and empty manifests are
  rejected.
- EndEye never generates, guesses, increments, enumerates, or discovers
  resource IDs beyond the manifest.

Example: [`configs/resources.example.json`](configs/resources.example.json).

## Controlled IDOR comparison

After passive analysis, EndEye requests each listed resource once as its owner
and once as the other identity. Only GET, HEAD, and OPTIONS are sent. The
comparison uses the same scope-enforcing transport, redirect checks, SSRF
policy, timeout, rate limit, and body-size cap as the crawler.

| Classification | Meaning |
| --- | --- |
| `access_denied` | The owner or comparison identity received HTTP 401/403; no cross-identity access was observed |
| `owner_access_observed` | The owner received a successful response but the comparison identity did not return a comparable success |
| `cross_identity_access_suspected` | Both identities received distinct successful GET bodies; this remains **suspected**, never validated |
| `public_resource_or_shared_access` | Both identities received identical bodies; identical generic content is not proof of a bypass |
| `authentication_indeterminate` | One or both identities were not authenticated, so no resource requests were sent |
| `inconclusive` | The method or response shape did not produce distinguishable evidence |
| `insufficient_evidence` | A request failed or the owner response was not usable |

HTTP 200 alone is never proof. Identical generic pages are not proof. A
cross-identity result remains suspected unless evidence distinguishes protected
resource access, and EndEye does not claim that distinction automatically.
Findings use deterministic IDs, sanitized evidence, hashed resource
fingerprints, statuses, and safe URLs. They contain no credentials, tokens,
cookies, PII, or full response bodies. No IDOR result is marked `validated`.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Clean crawl and analysis, or no finding at medium+ severity with medium/high confidence |
| 1 | At least one finding at medium severity or higher with medium/high confidence |
| 2 | Usage or configuration error |
| 3 | Runtime error |
| 130 | Interrupted by SIGINT/SIGTERM |

## Security invariants in this milestone

- Passive mode is the default; active mode requires explicit `--active` and an
  allowing scope. IDOR additionally requires both auth profiles, an explicit
  resource manifest, and `iac`, and fails closed otherwise.
- The transport permits only GET, HEAD, and OPTIONS and rejects request bodies.
  State-changing form methods are represented in the endpoint model but are
  never requested.
- Auth profiles are strict JSON, must be private files on Unix-like systems,
  and contain only `secret_env` references. Missing secrets fail closed without
  printing values.
- Each identity has a separate cookie jar, header set, HTTP client, and request
  state. No cookie, authorization header, or credential is shared between
  identities.
- Only resources listed in the manifest are compared. Resource IDs are never
  generated, guessed, incremented, enumerated, or used to build URLs.
- IDOR findings never mark access as `validated`. HTTP 200, identical pages, and
  distinct bodies are evidence inputs, not proof of an authorization bypass.
- No login, credential submission, account creation, password guessing, form
  submission, exploit payload, or state-changing request is implemented.
- Scope and SSRF checks are centralized in `internal/scope`; every URL goes
  through `CheckURL`, and every resolved address goes through `ValidateAddr`.
  Mixed public/internal DNS answers fail closed.
- Every redirect hop is checked; out-of-scope redirects, excessive redirects,
  and scope errors stop the request.
- Requests are rate-limited, timed out, and deduplicated by the bounded crawler.
- Transport errors are sanitized so Go's `*url.Error` cannot echo full URLs or
  query secrets. URL and proxy credentials are rejected.
- JavaScript is never executed; no JS engine is present. Static analysis uses a
  bounded stdlib lexer and returns partial results for malformed input.
- Passive analyzers receive only already-fetched, bounded observations. The
  analysis engine strips the HTTP client and auth sessions before invoking a
  module, so analyzers cannot fetch more data or reuse credentials.
- Raw PII is masked at detection and is never retained in findings, evidence,
  logs, or errors. The explicit `--show-pii` opt-in re-detects the matched
  value from the already-fetched body and prints it once to the terminal;
  reports and logs remain masked. Finding URLs drop query and fragment values;
  parameter names are recorded separately.
- Findings are deduplicated by deterministic ID. The engine merges repeated
  evidence and chooses the strongest status/severity/confidence.
- A finding cannot be `validated` without recorded evidence, and the passive
  engine rejects any validated result from a module.
- There is no global mutable module registry.
- Milestone 4 writes no report files and compares only manifest-listed
  resources. It does not enumerate accounts, objects, or identifiers.

## Repository layout

```text
cmd/endeye/          thin main; signal handling and wiring
internal/cli/        Cobra CLI, exit codes, argv shim, analysis wiring
internal/config/     defaults, env/file/flag resolution, config validation
internal/core/       Module, ScanInput, mode, clock, logger, registry
internal/endpoint/   endpoint model, URL normalization, immutable snapshot
internal/findings/   finding model, enums, deterministic IDs, evidence rules
internal/redact/     centralized URL/PII/secret redaction
internal/scope/      authorization profile, target matching, SSRF policy
internal/crawler/    scope-enforcing HTTP transport and bounded crawler
internal/discovery/  HTML/form/script extraction and endpoint registry
internal/observation/ bounded response/script handoff model
internal/javascript/ static-only JavaScript lexer and analyzer
internal/analysis/   passive engine, deterministic deduplication, exit policy
internal/modules/    xss, csrf, gdpr, pii, redirect, misconfig, and passive iac analyzers
internal/auth/       strict profiles, secret resolution, isolated sessions, auth state
internal/idor/       resource manifest, comparison checker, classifications
internal/reporting/  JSON/HTML/TXT writers with atomic, private output
internal/storage/    reserved package (later)
configs/             illustrative configs, auth profiles, and resource manifest
docs/                architecture and progress notes
tests/integration/   CLI integration tests (httptest only, no real internet)
```

`storage` remains reserved and contains package documentation only.

## Milestone 4 limitations

- IDOR comparison is limited to the exact manifest. There is no discovery,
  crawling for resources, ID prediction, or ID enumeration.
- The comparison is a signal, not proof. `cross_identity_access_suspected`
  requires manual review; distinct bodies can be caused by personalization,
  caching, or shared data rather than broken authorization.
- HEAD and OPTIONS responses are not body-compared and are classified
  `inconclusive` when both succeed.
- Truncated or empty bodies are not treated as distinguishing evidence.
- Authentication is inferred from operator-supplied indicators, not from a
  login flow. Expired sessions are reported as `expired` or `indeterminate`;
  EndEye never refreshes or re-authenticates.
- Cookies are seeded from profile references. Response `Set-Cookie` values stay
  inside that identity's private jar and are never printed or stored in
  findings.
- Windows does not expose Unix permission bits, so the private-file check is
  skipped there. Protect profile files with filesystem ACLs.
- There is no automatic secret store integration; secrets come from the process
  environment only.
- Reports are opt-in via `-O/--output`; stdout remains the default. Report
  files are written atomically with private permissions.
- Active XSS payloads, SQL injection, SSRF exploitation, CSRF token bypass,
  command injection, brute forcing, and automated login forms remain out of
  scope.

## Roadmap

- M1: configuration, scope/authorization model, core contracts, finding model.
  **Complete.**
- M2: scope-enforcing HTTP transport, rate limiting, redirect policy, bounded
  crawler, HTML/form extraction, endpoint deduplication. **Complete.**
- M3: static JavaScript analysis, passive module analyzers, PII masking,
  deterministic findings, exit-code policy. **Complete.**
- M3.8: endpoint intelligence: retained JS calls/routes, inferred endpoint
  registry, investigation leads, terminal inventory, JSON/HTML/TXT inventory.
  **Complete.**
- M4: strict auth profiles, isolated identity sessions, authentication-state
  classification, explicit resource manifests, controlled IDOR comparison.
  **Complete.**
- M5: controlled active validation and lab fixtures.
- M6: JSON/HTML/TXT reports, terminal polish, README examples from full runs,
  Linux builds, full test run. **Complete.**

Only use EndEye against systems you are explicitly authorized to test.
