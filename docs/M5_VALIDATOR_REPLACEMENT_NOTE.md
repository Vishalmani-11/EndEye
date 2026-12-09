# M5 Validator Replacement Note

Status: decision note only. `internal/validation` was deleted in this change. No
replacement orchestrator and no redirect-validation module is implemented here.

Inputs: `docs/M5_AUDIT.md` §3, §7.4, and §8; `internal/cli/idor.go`;
`internal/cli/run.go`; `internal/idor/checker.go`; `internal/crawler/redirect_probe.go`;
and `internal/modules/redirect/redirect.go`.

## 0. Decision

Build the redirect-validation module as a directly wired active feature in the
CLI layer, following the IDOR pattern. Do **not** create a shared validation
package or a generic active-module registry now. Extract shared code later only
if a second real active feature makes the duplication painful.

The deleted scaffold failed because it was an abstraction designed before its
first real consumer existed. The redirect check is the first consumer. Build it
against the real call site first.

## 1. What the redirect-validation module actually needs

Reasoning from what exists today, the next module needs six things and no more:

1. **A selection and authorization gate.** It must run only when
   `cfg.Mode == core.ModeActive`, the scope returns `ActiveAllowed()`, and the
   redirect feature is selected. `run.go:166-168` already enforces the global
   active gate, and `prepareIDOR` (`internal/cli/idor.go:26-35`) re-checks
   `ActiveAllowed()` at the feature boundary. The redirect feature should do the
   same; a check hidden inside a generic orchestrator is harder to see and test.
2. **A client that exposes `DoRedirectProbe`.** `core.HTTPClient` has only
   `Do`, and `analysis.Engine` deliberately sets `in.HTTP = nil`
   (`internal/analysis/engine.go:83-88`). The active checker therefore cannot
   receive its client through the passive `ScanInput`. It needs the concrete
   `*crawler.Client` or a tiny local interface with
   `DoRedirectProbe(*http.Request) (crawler.RedirectProbe, error)`. IDOR already
   shows the pattern: its checker builds and owns its scope-enforcing
   `crawler.Client` values (`internal/idor/checker.go:47,84-118`).
3. **Candidates from passive analysis.** The passive redirect analyzer already
   produces redirect-parameter findings and observations
   (`internal/modules/redirect/redirect.go`). The active step needs the URL,
   method, parameter, and safe evidence already attached to those candidates. It
   should not re-crawl or invent endpoints.
4. **A request budget tied to actual HTTP calls.** `DoRedirectProbe` performs
   exactly one request, so the budget must be charged immediately before each
   probe. Counting `Validate`/`Check` invocations, as the scaffold did, is not a
   request budget.
5. **Finding construction and output plumbing.** `findings.BuildEvidence`,
   `findings.New`, and `in.Now()` are the existing construction path
   (`internal/modules/redirect/redirect.go:384-401`). The result is appended to
   `outcome.findings` and deduplicated like IDOR findings
   (`internal/cli/run.go:217-225`). Terminal and report output already render
   findings generically.
6. **A place to stop and report errors.** The feature boundary must return
   errors instead of silently swallowing module failures. IDOR's `Compare`
   returns `([]findings.Finding, error)` and `run.go` turns that into a runtime
   failure.

It does **not** need `core.ActiveModule`. That interface requires a passive
`Analyze` as well as `Validate` (`internal/core/contracts.go:127-133`), while a
redirect check consumes passive results and performs controlled requests. The
passive engine also rejects validated output and strips HTTP, so an active check
cannot run through the passive registry anyway. No production type implements
`ActiveModule`; only a contract test does.

## 2. The two shapes

### (a) Generic `ActiveModule` registry/orchestrator

This is what the deleted package attempted: a `Validator` with a
`map[string]core.ActiveModule`, a policy struct, `Register`, `Modules`, and
`ValidateActiveModule`.

| Aspect | Consequence |
| --- | --- |
| One generic loop for future modules | Attractive, but there is no second active module yet |
| Policy fields | The scaffold stored budgets, methods, body caps, and redirects but applied none of them |
| Request budget | Counted module invocations, not HTTP calls, so it could never bound requests |
| Gate | Never called `ActiveAllowed()`; relied on `in.Mode` and a non-nil scope |
| Registration order | Stored modules in a Go map although the comment promised registration order |
| Execution input | `in.HTTP` is nil in production and stripped by the passive engine |
| Finding path | Included a dead helper whose ID scheme would fail `Finding.Validate()` |
| Error handling | Swallowed module errors unless the context was canceled |
| Dead code | No-op `SetClock`, unused redactor, unused policy fields |

The pattern is not wrong in principle. It was built at the wrong time: zero
production callers, zero real modules, and therefore no pressure to make the
budget, gate, ordering, or error behavior real.

### (b) Direct per-feature CLI wiring, the IDOR pattern

`prepareIDOR` returns `nil` unless the feature is selected and authorized;
`run.go` calls `Compare` after the crawl and merges the findings. The summary
fields are explicit and the checker owns its clients and body cap.

| Aspect | Consequence |
| --- | --- |
| Diff size | One prepare function, one checker package, one call site, one summary/report field |
| Gate | Visible in `run.go` and again in the prepare function; each is directly testable |
| Budget | Local to the feature, charged per probe call |
| Ordering | Exactly one feature, so no ordering abstraction is needed |
| Interfaces | No `core.ActiveModule`, no `core.HTTPClient` change, no registry |
| Failure behavior | Explicit `error` return at the call site |
| Duplication cost | A second active feature would repeat the prepare/call/merge shape |

For one real consumer, (b) is smaller, easier to review, and safer. The
duplication is a few lines of gating and wiring, not a protocol. A generic
abstraction would add indirection between the CLI and the one behavior that
matters: whether an authorized probe actually ran, how many requests it made,
and what evidence it produced.

IDOR is the only active path that works today, and it does not use
`core.ActiveModule`. That is the strongest available precedent.

## 3. Minimal shared abstraction, only if a second active module justifies it

If a redirect check and an XSS marker check both exist and their prepare/call/
merge code is genuinely duplicated, a shared helper is reasonable. The minimal
shape that would not repeat the scaffold's specific bugs is:

1. **Ordered execution, not a map.** Store checks in a slice in explicit append
   order, or let the CLI list them in source order. Return a copy. A test should
   assert execution order across two fake checks.
2. **Budget charged per real HTTP call.** Put the budget at the transport-call
   boundary: a small `Budget` with `Acquire(ctx) error`, or a decorator around
   the concrete client's `Do`/`DoRedirectProbe`. The checker calls it
   immediately before each probe; the orchestrator must not count `Validate`
   invocations. Tests must prove that the N+1th call is refused before any
   network call and that a check which makes zero requests consumes zero
   budget.
3. **`ActiveAllowed()` inside the shared gate and at the CLI boundary.** Check
   `manager.ActiveAllowed()` in both places, and test both. Never rely on
   `in.Mode == core.ModeActive` alone. An implicit or passive-only scope must
   fail before the first request.
4. **No dead paths.** Do not add policy fields that are not applied. Do not add
   a no-op clock setter. Use `findings.BuildEvidence` and `findings.New`; do not
   hand-roll finding IDs or timestamps. Return module errors instead of
   swallowing them. Validate that each finding's `Module` matches the check and
   that the finding passes `Finding.Validate()`.
5. **A separate active execution path.** Do not route active checks through
   `analysis.Engine` or the passive module registry: the engine intentionally
   removes HTTP and sessions and rejects `validated` output. Pass the concrete
   client, or a minimal probe interface, to the active path. Do not widen
   `core.HTTPClient`.
6. **Typed probe results only.** The shared layer should accept
   `crawler.RedirectProbe` or an equally small result type. It must not accept
   or retain a raw `*http.Response`, a raw `Location`, or a response body.

None of this is needed for the redirect check itself. It is the checklist for a
later extraction, not a design to build now.

## 4. Recommendation

Build the redirect-validation module next, directly wired into
`internal/cli/run.go`, with no new shared validation package:

1. Add a `prepareRedirect` function next to `prepareIDOR`, gated by
   `cfg.Mode == core.ModeActive`, `manager.ActiveAllowed()`, and the redirect
   feature selection. Return `nil` in passive mode so every existing caller is
   unchanged.
2. Add one focused checker package (name to be chosen in that task) whose
   constructor builds or receives one `*crawler.Client` and whose `Check`
   consumes passive redirect candidates plus a request budget. It does not
   implement `core.ActiveModule`.
3. Call it from `run.go` after the passive result is available, merge its
   findings with `analysis.Deduplicate`, and add explicit summary fields only if
   the output needs them.
4. Test the gate, zero passive-path effect, budget exhaustion, zero-contact
   behavior, and redaction at the CLI/integration level. The transport-level
   `DoRedirectProbe` tests already cover the probe mechanics.
5. Revisit a shared abstraction only when a second active feature exists and the
   concrete duplication is visible. At that point, use the checklist in §3.

This is the recommendation unless a second active feature appears before the
redirect check is built. If that happens, the same reasoning applies with two
real consumers: build both directly first, then extract the shape they actually
share rather than the shape imagined today.

## 5. Out of scope

- The redirect-validation module's detection logic, payload, indicator, status,
  severity, or evidence wording.
- The XSS marker module and the CSRF decision.
- Any change to `core.ActiveModule`, `analysis.Engine`, or `core.HTTPClient`.
- Any use of `approved_redirect_target`; that scope field remains unused.
- Any claim that a probe result is automatically `validated`; the module must
  establish that under the existing status rules.
