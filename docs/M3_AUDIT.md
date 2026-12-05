# M3 Passive Security Intelligence — Audit

Date: 2026-12-04
Scope: existing M1–M5 codebase; M3 analyzers and their shared engine.
This audit is read-only. No source file was modified before it was written.

## Baseline verification (before any edit)

| Command | Result |
| --- | --- |
| `gofmt -l .` | clean (no output) |
| `go vet ./...` | PASS |
| `go test -count=1 ./...` | PASS |
| `go test -race -count=1 ./...` | PASS |
| `go build -trimpath -o endeye ./cmd/endeye` | PASS |
| `./endeye --help` | exit 0 |
| `./endeye --version` | `0.1.0-dev` |
| `staticcheck`, `golangci-lint`, `govulncheck` | not installed |

No pre-existing test failures were observed.

## Implementation matrix

| Component | Implemented | Integrated | Tested | Missing |
| --- | --- | --- | --- | --- |
| xss | Yes: query reflection, context label, encoding check, static DOM sink/relationship | Yes, selected by default | Yes: reflection, encoded, DOM, invalid script URL | Short/common-value suppression; neutralized-encoding must not be a finding; scoring table (suspected/medium/medium for flow); same-file sink-only level; eval/Function/setTimeout(string); stored-XSS lead; stronger context classification; module-specific "cannot conclude" evidence |
| csrf | Yes: state-changing forms, token names, hidden fields, cookie metadata | Yes, selected by default | Yes: token present/absent, cookies | Structural token recognition; custom header/meta evidence; state-changing indicator classification; login/search/logout reduction; SameSite-absent and SameSite=None findings; token-present currently emits a finding instead of an Observation |
| redirect | Yes: parameter names, Location, tainted JS navigation | Yes, selected by default | Yes: external parameter, Location, JS | Case/variant names; four-level model; same-origin 3xx currently emits a finding; parameter-only status is `inconclusive` instead of `discovered`; no Location/parameter matching; no scheme classification; auth/OAuth severity uplift |
| gdpr | Yes: PII matches, sensitive JSON fields, excessive-field heuristic | Yes, selected by default | Yes: PII, high-risk field, excessive fields | Privacy/cookie policy links; consent/CMP indicators; analytics cookies before consent; ambiguous text; meaningful-crawl no-indicator finding; currently duplicates PII module concerns and is not a policy/consent analyzer |
| pii | Yes: email/phone/SSN/NINO/card/IBAN, Luhn, mod-97, overlap removal, masking | Yes, selected by default | Yes: detection, masking, overlaps | Public contact suppression; API/JSON multi-record rule; card context rule; phone context rule; script/style and UUID/hash/timestamp suppression; per-category scoring table |
| finding engine | Yes: validation, passive `validated` rejection, deterministic ID, dedupe | Yes | Yes: validation, cancellation, cloning, dedupe, reportable policy | Does not verify `Finding.Module` matches the producing module; dedupe key does not include evidence location; merge count not recorded |
| dedupe | Yes: deterministic sort and merge | Yes | Yes: merge, ordering, fuzz | Location is not part of identity; no observation count |
| scoring | No central table; status/severity/confidence are hardcoded per analyzer | Partially | Individual analyzer tests only | One table-driven scoring location, table test, `docs/SCORING.md` |
| color mapping | Yes: status/severity/confidence maps and color gating | Yes: terminal summary | Yes: mappings, unknown values, disabled | Orange uses basic ANSI 33; no 256-color 208/truecolor #FF8C00; two capability detectors (`terminal.capability` and `cli.ColorMode`) |
| terminal sanitization | Yes: `findings.SanitizeDisplay` on displayed fields | Yes: finding output | Yes: ANSI/newline/CR/bidi | Sanitizer replaces ESC rather than stripping CSI/OSC 8 sequences; `StripANSI` is a partial replacement; CLI error strings are not sanitized |
| JSON/HTML integrity | Yes: atomic 0600 writes, HTML escaping, JSON schema | Yes: `.json`/`.html` | Yes: escaping, JSON parsing, permissions | JSON strings are not sanitized (ANSI can appear as `\u001b`); TXT writer is not wired to the CLI and does not sanitize; no report-level redaction tests with canaries |
| module dispatch | Yes: registry, selector, CLI wiring | Yes | Partially: registry, defaults, `-V iac` | No table-driven per-selector end-to-end proof; no proof unselected analyzers never run; no `-V all` auth-preservation test |

## Working functionality

- Scope-enforcing transport with URL checks, dial-time IP validation, redirect-hop
  checks, safe-method allowlist, request-body rejection, rate limiting, timeouts,
  and sanitized transport errors.
- Bounded crawler with depth/page/worker/body/script limits, exclusions, and
  deterministic merge order.
- HTML/form/link/script discovery; observations retain bounded bodies, headers,
  cookie metadata (never values), and script sources.
- Six registered passive modules; passive IAC is intentionally inert.
- Analysis engine strips HTTP/sessions, clones observations, runs modules, rejects
  `validated` findings, and deduplicates.
- CLI exit-code policy: 0 clean, 1 reportable finding, 2 usage/config, 3 runtime,
  130 interrupted.
- Atomic report writes with `0600` permissions; JSON schema version `1.0`.
- Existing tests use local `httptest` fixtures only and no sleeps.

## Incomplete implementations

- XSS reflection classification is coarse (`text`, `attribute`, `tag`, `script`,
  `style`, `HTML comment`); quoted/unquoted attributes are not separated and
  neutralized encoding is still emitted as a finding.
- CSRF token detection is name-only; hidden-field values are not inspected for
  structural token evidence; meta tags and JS custom headers are ignored.
- Redirect matching does not connect a 3xx `Location` value to the redirect
  parameter in the crawled URL.
- GDPR has no privacy-policy, cookie-policy, consent-banner, CMP, or analytics
  cookie logic.
- PII does not suppress public contact emails, script/style content, UUIDs,
  hashes, or context-free cards; card context is not evaluated.
- There is no single scoring table; the same concept can receive different
  status/severity/confidence in different modules.

## Disconnected or misclassified analyzers

- `gdpr` currently reports PII matches and excessive JSON fields, which duplicates
  the `pii` module and is not the privacy-policy/consent indicator set required by
  M3.
- `csrf` emits an informational finding when a token is present. This is a
  positive observation, not a security issue.
- `redirect` emits informational findings for same-origin/internal destinations.
  These are observations, not findings.
- `xss` emits a finding for encoded reflection. The observed encoding neutralizes
  the reflection and should be an observation only.
- `xss` treats any sink as a low/low finding, even when it is only a dangerous
  API name with no source relationship (the scoring table permits this as
  `discovered`/informational/low, but the current title/status must be aligned).

## Duplicate code

- Color capability detection exists twice: `internal/terminal` (`capability`) and
  `internal/cli` (`ColorMode`).
- ANSI stripping exists in `terminal.StripANSI` and sanitization exists separately
  in `findings.SanitizeDisplay`.
- Each analyzer independently assembles evidence maps without a shared
  detection-method/location/observed/cannot-conclude convention.
- Redirect and GDPR each have a local `methodOrGet` helper.

## Missing regression tests

- Short/common reflected value produces no finding.
- Encoded reflection produces no finding.
- Source-to-sink same statement and one-hop variable flow score
  `suspected`/medium/medium.
- Same-file source and sink without traceable flow score suspected/low/low.
- `eval`/`Function`/`setTimeout(string)` fed by a source.
- Stored-XSS lead and edit/profile endpoint alone.
- Structural custom-named CSRF token.
- CSRF login/search/logout reduction; token-present observation; SameSite absent
  and SameSite=None+Secure.
- Redirect case variants, parameter/Location matching, non-HTTP schemes, and
  auth/OAuth uplift.
- GDPR privacy policy, cookie policy, consent interface, ambiguous text, no
  indicators across a meaningful crawl, analytics cookies before consent.
- PII public contact email, card with/without context, phone context, UUID/hash/
  timestamp suppression, script/style suppression.
- Per-selector CLI dispatch, `-V all` auth behavior, duplicate selectors, mixed
  case/whitespace, invalid selector exit 2.
- Module attribution and selected-exactly-once/unselected-never.
- Canary strings across terminal, JSON, HTML, TXT, logs, and errors.
- Color mode 256/truecolor orange, `TERM=dumb`, and zero ESC bytes in all sinks.

## Exact enum values (copied from code)

Status (`internal/findings/finding.go`):

`discovered`, `suspected`, `potential`, `validated`, `inconclusive`,
`not_applicable`

Severity:

`informational`, `low`, `medium`, `high`, `critical`

Confidence:

`low`, `medium`, `high`

No new enum values are introduced by M3. Passive analyzers may emit only
`discovered`, `suspected`, `potential`, `inconclusive`, `not_applicable`.

## Actual `-V all` behavior

`-V all` expands to all six modules in canonical order:
`xss, csrf, iac, gdpr, pii, redirect`.

`Config.Validate` requires both `--auth-a` and `--auth-b` whenever `iac` is
selected, including passive mode. Therefore:

- `endeye -u https://example.com -V all` without auth profiles exits **2** with
  `Error: iac requires both --auth-a and --auth-b`.
- `endeye -u https://example.com -V all --auth-a A --auth-b B` resolves all six
  modules; in passive mode the IAC analyzer is inert and the run succeeds.
- In active mode, the IDOR gate additionally requires an active-allowing scope,
  both valid auth profiles, an explicit `--resources` manifest, and the IAC
  module.

This behavior is preserved; M3 does not bypass or weaken authentication gates.

## Known limitations

- Passive analysis is offline and cannot validate exploitability.
- No form submission, state-changing request, payload injection, JavaScript
  execution, or browser rendering.
- Static JavaScript analysis is intentionally shallow (same statement/one-hop
  variable only).
- Cookie values are never retained; only names and attributes are available.
- Reports are JSON and HTML through the CLI; the TXT writer exists as a package
  API and is hardened but not added to the public CLI contract.
- PII detection is conservative and category-limited.
- GDPR output is a technical indicator assessment, never a legal verdict.

## Decisions recorded before implementation

- Keep the existing `Finding` and `Evidence` structs; add no report-schema fields.
- Put scoring in `internal/findings/scoring.go`; analyzers consume the table.
- Include the evidence location in the deterministic finding ID so different
  locations on one endpoint stay separate while repeated observations merge.
- Reuse `cli.ColorMode` detection by moving the type to `terminal` and aliasing it
  in `cli`; extend `terminal.ColorMap` to basic/256/truecolor.
- Keep `-V all` requiring auth profiles; add a regression test rather than
  changing the gate.
- Keep the public report schema; sanitize dynamic report strings without adding
  or removing JSON fields.
