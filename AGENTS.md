# EndEye: permanent engineering rules

EndEye is a Go CLI for authorized web security assessment: attack-surface discovery, passive analysis, controlled active validation, identity-based access-control checks, evidence-backed reports. Module: `endeye`. Binary: `endeye`. Linux first.
Goal: correctness, evidence and safety over finding count. A false positive is a failure.

## How you work (every session)
1. Read the real files before editing. Never guess a function, type or field name: open the file and use what exists.
2. Do not rewrite working code, rename public types, change CLI flags, change exit codes or break report schemas. Additive, optional fields only.
3. Work in small steps. After each step run: `gofmt -l .`, `go vet ./...`, `go test -count=1 ./...`, then `go test -race -count=1 ./...` before finishing a milestone, and `go build -trimpath -o endeye ./cmd/endeye`.
4. Paste real command output. Never write "tests pass" unless you ran them in this session and saw them pass. If a command fails or cannot run, say so.
5. Reproduce a bug with a failing test, state the root cause in 1-2 sentences, make the smallest fix, show the test passing.
6. Commit after each step on a milestone branch. Never push. Never rewrite history. Stop if `git status` is dirty at the start.
7. If something is ambiguous and risky, ask ONE focused question. Otherwise choose the safest default and record it in docs/DECISIONS.md.
8. Do not start a later milestone. Do not add dependencies without asking.
9. Tests use deterministic local httptest fixtures only. No live internet, no sleeps for sync, never scan real sites.

## Invariants (each needs a regression test)
- Every HTTP request, redirect hop and secondary request goes through the one shared hardened transport (scope check, SSRF guard with DNS and dial-time IP validation, rate limit, timeout, budget). No module creates its own http.Client or Transport.
- Passive mode sends only GET/HEAD/OPTIONS, never submits forms, never sends payloads or markers, never mutates parameters.
- Active mode requires `--active` AND a scope file that allows it. Every active test has a request budget and is logged.
- Never fetch out-of-scope or external URLs. Never fetch JS-derived or inferred endpoints in passive mode.
- Secrets (cookies, tokens, auth headers, passwords, session ids) never appear in terminal, logs, errors, reports, process args. Secrets come from files or env refs, never raw CLI values.
- PII is masked at detection. Never store full values or raw response bodies. Persist only metadata, hashes, masked samples.
- Terminal output sanitizes all target-controlled strings (ESC and control chars). HTML reports escape everything. Reports contain no ANSI. Reports are written atomically with 0600 permissions.
- Never execute JavaScript. Never invent endpoints, methods, parameters, findings, evidence or source-to-sink links.

## Vocabulary
- Status = verification progress: discovered, suspected, potential, validated, inconclusive, not_applicable. Use the existing enum only.
- Severity = potential impact: informational, low, medium, high, critical. Confidence = evidence strength: low, medium, high. The three are independent.
- Observation = a fact seen. Lead = a place worth investigating (not a finding, no status or severity, not counted in Findings, no exit-code effect). Finding = an evidence-backed security conclusion.
- `validated` is emitted only by a controlled check that actually established it (active modules, or iac under the M4 control criteria). Passive code must never emit it; keep a test that fails if it does.
- A JavaScript file is not an endpoint. A route string inside it may be. A parameter name alone is never a finding. Source and sink in the same file is not a data flow. A GDPR indicator is not a compliance verdict.

## Report format at the end of every step
Status | Files created/modified | Commands run with real output | Invariants touched and the tests that prove them | Limitations | Next step.
