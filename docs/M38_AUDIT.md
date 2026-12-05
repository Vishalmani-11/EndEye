# M3.8 Endpoint Intelligence — Audit

Date: 2026-12-05 (Step 1 completed 2026-12-06)
Scope: existing M1–M4 codebase, M3 passive analyzers, JavaScript analysis,
endpoint registry, CLI output, and report writers.
This audit is read-only. No source file was modified before it was written.

## Repository state and decision

`/home/vishalgodseye/Project/EndEye` is still not a Git repository:

```text
$ git status --porcelain
fatal: not a git repository (or any parent up to mount point /)
Stopping at filesystem boundary (GIT_DISCOVERY_ACROSS_FILESYSTEM not set).
git_exit=128
```

The user previously chose **“Proceed without Git”** for this workspace. There is
therefore no milestone branch and no per-step commit. This audit and later step
reports must state that constraint instead of claiming commits. No history is
created, rewritten, or pushed.

## Baseline verification (before any edit)

Run from the project root on 2026-12-05.

| Command | Result |
| --- | --- |
| `go version` | `go version go1.27.3-X:nodwarf5 linux/amd64` |
| `gofmt -l .` | PASS, no output |
| `go vet ./...` | PASS, exit 0 |
| `go test -count=1 ./...` | PASS, exit 0 |
| `go test -race -count=1 ./...` | PASS, exit 0 |
| `go build -trimpath -o endeye ./cmd/endeye` | PASS, exit 0 |
| `./endeye --help` | PASS, exit 0 |
| `./endeye --version` | PASS, `0.1.0-dev` |
| `staticcheck`, `golangci-lint`, `govulncheck` | not installed |

Real package results for `go test -count=1 ./...` and
`go test -race -count=1 ./...` are reproduced in the Step 1 report. All
packages passed; `internal/reporting` has tests and is not a `[no test files]`
package.

## Verified facts F1–F9

| Fact | Verification | Result |
| --- | --- | --- |
| F1 | `internal/analysis/engine.go:85-93`: `js := javascript.Analyze(...)`; `Result.Routes` / `Result.Methods` are `len(js.Routes)` / `len(js.Methods)`. Only the counts are retained. | Confirmed |
| F2 | `internal/discovery/registry.go:29-51` is only called by the crawler for HTML pages and form endpoints (`internal/crawler/crawler.go:199,208`). `internal/endpoint/endpoint.go:204-217` has one `Source Source` field and no JavaScript file/line fields. | Confirmed |
| F3 | `internal/cli/output.go:43-58` prints counters; `internal/cli/output.go:201-220` puts counts in report stats. `internal/reporting/json_report.go:12-33`, `html_report.go:16-37`, and `txt_report.go:14-31` have no endpoint inventory. | Confirmed |
| F4 | `internal/javascript/javascript.go:168-213` accepts only `/...` or `http(s)://...`, rejects `${`, strips query/fragment, and rejects `#/...`. `extractMethods` (`javascript.go:252-307`) handles only `fetch` and `XMLHttpRequest.open`; `add` defaults a missing verb to `GET` (`javascript.go:255-261`). | Confirmed |
| F5 | `internal/modules/csrf/csrf.go:315-327` builds a haystack from the full `form.Action` plus parameter names. `containsWord` (`csrf.go:329-345`) therefore matches hosts, paths, and object-id-adjacent words (for example `pay.example.com`, `/post/1`, `/1/edit`). | Confirmed |
| F6 | `internal/javascript/javascript.go:368-414` extracts DOM relationships without minified/vendor metadata. `internal/modules/xss/xss.go:411-495` groups by URL and emits flow/sink findings without a minified/vendor cap. | Confirmed |
| F7 | `internal/cli/output.go:107-116` prints every `Evidence.Details` key and value, including empty values and keys that duplicate `Evidence`, `Location`, or `URL`. | Confirmed |
| F8 | `internal/analysis/engine.go:90` sets `JavaScriptFiles = len(js.Files)`; `Analyze` (`javascript.go:95-123`) appends one `File` per non-empty script, including inline scripts. `countForms` (`engine.go:161-174`) already deduplicates forms and must not change. | Confirmed |
| F9 | At audit time, `docs/PROGRESS.md:57-102` claimed a complete Milestone 5 that does not exist. `internal/validation/validation.go` contains only `Policy`/`Validator` scaffolding; `internal/modules/modules.go:16-31` registers only the six passive modules; no concrete `core.ActiveModule` exists; `internal/validation` is imported by nothing outside its own package/tests; `internal/cli/command.go:106-127` has no wordlist/context/max-tests flags. At audit time `docs/PROGRESS.md:334-335` falsely said no reports are written, while `internal/cli/run.go:198-201` writes them through `internal/reporting`. All of these claims were corrected in `docs/PROGRESS.md` in this step. | Confirmed and corrected |

### F4 wording note

`routeFromString` does accept absolute HTTP(S) URLs, but it replaces them with
`u.EscapedPath()`, so the host is discarded. This means external absolute route
strings are indistinguishable from first-party paths today and cannot support an
external-reference count. That is an additional gap recorded for Step 2/Step 3,
not a contradiction of F4.

### Additional stale documentation found (not edited in Step 1)

`docs/ARCHITECTURE.md:84-85` calls `internal/validation` “the real Milestone 5
package”, and its hard-rule map at lines 717-733 lists wordlist tests such as
`TestWordlistParser` that do not exist. Step 1 was scoped to
`docs/PROGRESS.md`; these claims remain for a later documentation pass and are
recorded here so they are not mistaken for verified behavior.

## Answers required by Step 1

### (a) Which registry consumers would be affected by JS-derived endpoints?

Today the registry is written only by the crawler and read only through
`Snapshot`. No consumer uses registry entries as a crawl frontier or as a
request list.

| Consumer | Registry use | Effect of adding JS-derived endpoints | Request risk |
| --- | --- | --- | --- |
| Crawler frontier | `Registry.Add` / `Registry.Len` only (`crawler.go:199,208`); the frontier is built from `page.links` (`crawler.go:212-228`). | No effect: JS entries are not added to `next`. | None from the registry. |
| `analysis.Engine` | Snapshot passed to modules; HTTP client and sessions are stripped before modules run (`engine.go:68-73`). | Modules see extra entries; they must distinguish inferred from observed data. | No network I/O is possible in the engine. |
| `csrf` | Iterates `in.Endpoints.All()` and reads `page.Forms` (`csrf.go:76-85`). | A JS-derived API entry with no forms is inert. | None; it only reads. |
| `xss` | Iterates GET endpoints with parameters (`xss.go:59-69`); stored-input output correlation reads all GET/HEAD parameters (`xss.go:229-290`). | A JS-derived GET entry with parameters and no observation would at most produce a “no retained response body” observation; stored-input correlation could treat it as an output location. | None, but inferred entries must be marked and guarded to avoid misleading “observed” analysis. |
| `redirect` | Reads 3xx observations (`redirect.go:58-68`) and endpoint URL query names (`redirect.go:70-100`). | JS-derived parameterized URLs could produce parameter-only leads. Non-HTTP parameter values could currently produce a finding. | None; it only reads. |
| `gdpr`, `pii` | Iterate observations, not endpoints (`gdpr.go:125`, `pii.go:57`). | No effect. | None. |
| `iac` | Passive analyzer is intentionally inert; IDOR uses a manifest, not the registry. | No effect. | None. |
| `idor` | Manifest resources only; validates `Method.Requestable()` (`manifest.go:125`). | No effect. | Its own active gate, not the registry. |
| `validation` | Not imported or wired. | No effect. | None. |
| CLI/reporting | Read the snapshot for stats; no requests. | Inventory rendering changes only. | None. |

`endpoint.Method.Requestable()` is the single transport policy point
(`internal/endpoint/endpoint.go:34-44`, enforced at
`internal/crawler/transport.go:254`). During Step 3, inferred entries must carry
`StatusCode == 0` and an explicit kind/source so no analyzer presents them as
observed responses. The Step 3 regression must prove a request log is unchanged
and that no consumer fetches a JS-derived URL.

### (b) How does `registry.mergeEndpoint` behave for the same key?

The registry key is `Method + NUL + URL + NUL + AuthContext`
(`discovery/registry.go:82-84`). `Add` validates, looks up that key, and calls
`mergeEndpoint` (`registry.go:29-51`).

`mergeEndpoint` (`registry.go:86-99`):

- starts from a deep copy of the existing endpoint;
- unions parameters by `(location, name)` and keeps the existing parameter
  metadata when a duplicate arrives (`mergeParameters`, lines 101-120);
- unions forms by `(action, method, enctype)` and merges their parameters
  (`mergeForms`, lines 122-142);
- unions classes and observations (`mergeClasses`, `mergeStrings`);
- fills `ContentType` and `StatusCode` only when the existing value is empty or
  zero;
- keeps the existing `Source`, `URL`, `Method`, `AuthContext`, and
  `DiscoveredAt`. **The incoming `Source` is discarded**, and there is no source
  list to union. This is the F2 gap that Step 3 must fix additively.

### (c) How does the JavaScript tokenizer handle templates and regex literals?

`internal/javascript/scan.go`:

- Comments are skipped (`//` and `/* ... */`, lines 49-55).
- Single/double-quoted strings decode common escapes and stop at a newline
  (lines 118-145).
- Template literals are scanned as **one `tokenString`** (lines 147-169).
  `${...}` is not tokenized as JavaScript; it remains literal text inside the
  string. The current `routeFromString` rejects any text containing `${`
  (`javascript.go:173-175`), so template routes are lost rather than becoming
  patterns.
- Regex literals are **not recognized as a distinct token kind**. A `/` is
  emitted as `tokenPunct` unless it starts a comment (lines 57-69). Regex bodies
  are therefore lexed as identifiers, numbers, strings, and punctuation, which
  can create false route-like strings and makes `/` ambiguous with division.
  Step 2 must not rely on raw `/.../ ` regex boundaries; it may add conservative
  regex-literal skipping without breaking division.
- Input is bounded by `MaxSourceBytes` and `MaxTokens` (`javascript.go:16-23`,
  `scan.go:36-39`). Malformed input returns partial tokens.

Minified input is handled in the sense that the lexer is whitespace-insensitive,
but there is no minified-file classification.

### (d) Which golden files and JSON schema tests exist?

- The only golden file is `internal/cli/testdata/plain_full_banner.golden`,
  asserted by `internal/cli/banner_test.go:267-274`. It covers the banner and is
  unaffected by endpoint inventory.
- There are no report golden files.
- JSON/schema coverage is behavioral:
  - `internal/reporting/report_test.go` parses JSON, checks metadata, zero
    depth, ANSI stripping, atomic `0600` writes, and no leftover temp files.
  - `tests/integration/report_test.go` parses real-crawl JSON/HTML, checks
    schema fields, redaction, colors, and permissions.
- `JSONReport.SchemaVersion` is `"1.0"` (`json_report.go:38`). Step 6 may add
  optional fields/sections with `omitempty`; it must not rename, remove, retype,
  or reorder existing fields. Additions must be documented in
  `docs/SCHEMA_CHANGES.md`.

## Current counter semantics

| Displayed counter | Current source | Problem / target |
| --- | --- | --- |
| Pages crawled | `crawler.Result.Pages` | One per successful page result; keep. |
| Endpoints discovered | `registry.Len()` (`crawler.go:149`) | Crawl-observed pages + form endpoints only; does not include JS-derived entries. Target: derive from the combined registry/list and expose observed vs inferred counts separately. |
| Endpoints analyzed | `in.Endpoints.Len()` (`engine.go:88`) | Same snapshot length; must equal the list it summarizes. |
| Forms analyzed | `countForms(snapshot)` (`engine.go:161-174`) | Already deduplicates by action/method/enctype/parameters. **Do not change.** Add auth context only if Step 3 proves a counter/list mismatch. |
| JavaScript files analyzed | `len(js.Files)` (`engine.go:90`) | Counts inline scripts as files (F8). Target: split external scripts and inline scripts; both derived from the file list. |
| JavaScript routes observed | `len(js.Routes)` (`engine.go:91`) | Counts per-file route entries; values are discarded (F1). Target: retain the route/call list and count unique displayed entries. |
| JavaScript methods observed | `len(js.Methods)` (`engine.go:92`) | Counts per-file methods with an invented `GET` fallback (F4). Target: retain methods/provenance and count unique entries. |
| Findings | length of deduplicated findings | Keep; leads must never enter this list. |

## Reusable structures and boundaries

- `endpoint.Endpoint`, `endpoint.Form`, `endpoint.Parameter`, and
  `endpoint.Snapshot` are the shared data model. Extend them additively.
- `discovery.Registry` and `mergeEndpoint` are the dedupe/merge point. Extend
  source union there, not in a second registry.
- `endpoint.NormalizeURL` is the only URL normalizer. Inventory identity must be
  built from it: method (or unknown) + scheme/host/path + sorted query parameter
  names. Query values are never stored for display.
- `internal/javascript` is the only static extractor. Extend its tokenizer-based
  analysis; do not add regex-over-source extraction.
- `internal/analysis` is the offline boundary. It strips HTTP and sessions; it
  may build/retain derived views but must not create findings or request data.
- `internal/findings` owns scoring, IDs, evidence, and display sanitization.
  Leads are a different type and must not use `Finding`.
- `internal/redact` is the output redaction boundary. Inventory display uses
  `redact.URLPath`/`NormalizeURL` and parameter names only.
- `internal/reporting` owns atomic `0600` writes and HTML/JSON/TXT escaping.
- `internal/terminal` and `findings.SanitizeDisplay` own color gating and
  terminal sanitization.
- Redirect parameter names must be reused from
  `internal/modules/redirect` (`redirectParameter`) rather than duplicated for
  SSRF/redirect leads. The function is package-private today; Step 4 should move
  or export it without changing behavior.

## Implementation matrix

| Step | Files / structures | Required tests | Status |
| --- | --- | --- | --- |
| 1 | `docs/M38_AUDIT.md`, `docs/PROGRESS.md` | Baseline commands, fact verification, docs diff | This step |
| 2 | `internal/javascript/*` | Table-driven call type/provenance cases, template/const base, hash/client route, WebSocket/EventSource, vendor skip, fuzz | Pending |
| 3 | `internal/endpoint/endpoint.go`, `internal/discovery/registry.go`, `internal/analysis/engine.go` | Source union/dedupe, JS endpoints in registry, status 0, request-log unchanged, counters equal list lengths | Pending |
| 4 | New table-driven leads file (likely `internal/endpoint/leads.go`) | One test per rule; parameter name alone creates no Finding; dedupe per endpoint/category/name | Pending |
| 5 | `internal/cli/output.go` plus a derived view | No-color golden, ESC=0, hostile route sanitized, 50-row cap, order, findings correlation | Pending |
| 6 | `internal/reporting/*`, `docs/SCHEMA_CHANGES.md` | JSON valid/additive, old tests pass, HTML escape, TXT inventory, ANSI-free, atomic `0600` | Pending |
| 7 | `internal/modules/csrf`, `internal/javascript`, `internal/modules/xss`, `internal/findings/scoring.go`, docs | D1–D4 failing-first fixtures, changed CSRF tests listed, scoring docs/tests updated | Pending |
| 8 | Full suite + local fixture binary run | Acceptance table with PASS/FAIL/NOT TESTED, request log, ESC counts | Pending |

## Risks and guards

- **No new requests.** Inferred endpoints must never enter `page.links` or a
  fetch loop. Step 3 must assert a fixture request log before/after.
- **Auth isolation.** JS-derived entries inherit the auth context of the page
  that referenced the script; they must not merge across identities because the
  registry key includes auth context.
- **Redaction.** Inventory stores parameter names, never values. Absolute
  external references are counted by host only and never registered/requested.
- **Counters.** Every displayed count must be `len` of the same list rendered by
  the inventory. Do not keep parallel counters.
- **Leads vs findings.** Leads have no status, severity, confidence, or exit
  effect. Correlation is a render-time join and must not mutate findings.
- **Vendor/minified trade-off.** Route extraction is skipped for
  vendor-flagged files, and minified/vendor DOM matches are capped at same-file
  level. This intentionally misses routes/flows in libraries and must be
  documented and counted, not hidden.
- **Report schema.** Additive optional fields only. Existing JSON/HTML/TXT
  behavior and tests must keep passing.
- **Ambiguity.** The inline-script identity needed for D3 and Step 2 has no
  existing ordinal in `observation.Script`; Step 2/3 must add an additive field
  or compute a stable source identity in `javascript.Analyze`. The stable choice
  must also make two identical inline scripts deterministic.
