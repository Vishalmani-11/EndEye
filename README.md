# EndEye

EndEye is a command-line web attack-surface reconnaissance tool for authorized security testing. It crawls a target, records endpoints, forms, parameters, and JavaScript references, and runs passive analyzers for common bug classes. It also includes one controlled active validator: an open-redirect check that sends a candidate probe and a distinct control probe, and marks a finding `validated` only when the control confirms that the parameter actually controls the redirect. EndEye is intended for security researchers, AppSec reviewers, and bug-bounty hunters working within a defined scope. It is **not** an automatic vulnerability scanner that proves exploits: most results are leads for manual verification, not proof of a vulnerability.

<img width="881" height="210" alt="EndEye Banner" src="images/Endeye.png" />

## Authorized use only

EndEye sends real HTTP requests. Run it only against systems you own or have explicit written permission to test.

Passive mode is the default, but "passive" does not mean "safe to point anywhere": it still crawls the target and fetches pages. Active mode requires both `--active` and a scope profile with `allow_active: true`. That gate is a safety control, not authorization. You are responsible for the rules of engagement, scope, request rate, and handling of any data the scan observes. If you do not have written authorization, do not run EndEye against the target.

## Quick start

Requirements: Go 1.22 or newer. Linux is the primary platform.

From the repository root:

```sh
go build -trimpath -o endeye ./cmd/endeye
./endeye --help
```

<img width="800" height="550" alt="EndEye Help Output" src="images/Endeye_help.png" />


A passive scan needs only a URL:

```sh
./endeye -u https://example.com
```

That crawls in-scope pages and prints passive findings plus the endpoint inventory. Replace `example.com` with a target you are authorized to test.

For the controlled redirect check, save a scope file as `scope.json`:

```json
{
  "name": "example-authorized-assessment",
  "authorized": true,
  "authorization_reference": "ENGAGEMENT-EXAMPLE-001",
  "allow_active": true,
  "lab_mode": false,
  "allow_metadata": false,
  "targets": ["https://example.com"],
  "approved_redirect_target": ""
}
```

Then select the redirect module and enable active mode:

```sh
./endeye -u https://example.com --active --scope scope.json -V redirect
```

The redirect validator works only on redirect-like parameters already found during the passive crawl. It sends synthetic markers, checks the `Location` header, uses a second marker as a control, and never follows or contacts the redirect destination. `--active` alone does not submit forms, send exploit payloads, or make state-changing requests.

## What it actually finds

`xss`, `csrf`, `gdpr`, `pii`, and `redirect` run by default. `misconfig` is opt-in with `-V misconfig`.

| Module | What it reports | Evidence level |
| --- | --- | --- |
| `xss` | Cross-site scripting (XSS): query values reflected into HTML text, attribute, or script contexts, plus static JavaScript source-to-sink patterns. | Lead only |
| `csrf` | Cross-site request forgery (CSRF): state-changing forms without recognized anti-CSRF token fields, hidden fields, and cookie attributes. | Lead only; token absence is usually low confidence |
| `redirect` | Redirect-like parameters, observed 3xx `Location` values, and client-side redirect sinks. | Lead by default; the only module with a controlled validator |
| `gdpr` | Masked PII, sensitive JSON field names, and excessive-field heuristics. | Technical indicator, not a legal conclusion |
| `pii` | Personally identifiable information (PII): conservative email, phone, government-ID, payment-card, and IBAN patterns, masked at detection. | Lead only |
| `misconfig` | Security headers, cross-origin resource sharing (CORS), verbose errors, server banners, directory indexes, and TLS details. | Lead only |

Only the active redirect check emits `validated`. It proves that a parameter influences a `Location` header, not what the destination serves or how a browser behaves. Everything else remains a lead and needs manual confirmation. Status, severity, and confidence are independent.

The optional `iac` module adds a two-identity insecure direct object reference (IDOR) comparison when active mode is enabled with two auth profiles and an explicit resource manifest. It classifies access-control candidates such as `cross_identity_access_suspected`, but it is lead-only and never marks a result `validated`.

## Endpoint intelligence

A basic crawler only sees links and forms in HTML. It misses routes that exist only in JavaScript, which is often where the useful API surface is. EndEye scans already-fetched JavaScript statically and retains route strings, HTTP methods, query parameter names, source file and line, and method provenance (`observed`, `default`, or `unknown`).

The results appear in the `ENDPOINT INTELLIGENCE` terminal section and in JSON, HTML, and TXT reports: endpoints, client routes, WebSockets, partial routes, query parameter names, leads, external references, and correlated findings. Inferred routes are **leads**, not findings. They are never requested, and a script file is not treated as an endpoint. The extractor is deliberately conservative: unresolved values appear as `?` or partial routes rather than invented paths.

## Output formats

Terminal output is always written to stdout. Add `-O`/`--output` to write a report; the file extension selects the format.

| Format | Command | Notes |
| --- | --- | --- |
| Terminal | `./endeye -u https://example.com` | Human-readable summary, findings, and endpoint inventory. Sanitized; plain text when piped. |
| JSON | `./endeye -u https://example.com -O report.json` | Machine-readable report with `schema_version` 1.0 and an optional `endpoint_inventory` object. |
| HTML | `./endeye -u https://example.com -O report.html` | Standalone HTML with escaped content. |
| TXT | `./endeye -u https://example.com -O report.txt` | Plain-text report. |

Reports are written atomically with `0600` permissions. They contain no ANSI escapes, secrets, or unmasked PII.

## Current limitations

- **Active validation is redirect-only.** There is no active XSS validation and no active CSRF check. Proving CSRF would require a state-changing request, which EndEye does not send.
- **IDOR is lead-only.** The two-identity comparison reports access-control candidates, never a validated bypass. HTTP 200, identical pages, and different bodies are evidence inputs, not proof.
- **No browser and no JavaScript execution.** JavaScript analysis is static and bounded. The crawler follows HTML links and static script references; it does not render pages or run client-side code.
- **JavaScript route extraction is conservative.** It cannot resolve runtime-built URLs, aliases or wrappers, or dynamically loaded chunks. Inferred routes are not requested.
- **Passive findings need manual verification.** Reflection, missing-token, DOM sink, PII, privacy, misconfiguration, and redirect indicators are leads unless the controlled redirect check validates them.
- **The redirect check is narrow.** It observes the `Location` header and destination origin, not the destination page or browser behavior. Full destination paths and queries are withheld from evidence.
- **No exploitation features.** Beyond the redirect marker probes, EndEye does not submit forms, send SQL injection, server-side request forgery (SSRF), or command-injection payloads, brute force credentials, or perform login flows.

Deeper design notes are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## License

See [LICENSE](LICENSE) for the license terms. The license file is being added separately.
