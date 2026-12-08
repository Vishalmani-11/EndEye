# M4 Identity and IDOR Starting-State Audit

Date: 2026-12-08
Branch: `master`
HEAD at audit time: `028418f` (`fix: harden PII detection against cross-token matches and incorrect masking`)

This is a read-only audit. No source file, test, configuration, or build file was
modified. The only file written is this audit.

Files read for this audit:

- `internal/idor/checker.go`, `classify.go`, `manifest.go`
- `internal/idor/checker_test.go`, `classify_test.go`, `manifest_test.go`, `fuzz_test.go`
- `internal/auth/doc.go`, `profile.go`, `session.go`, `state.go`
- `internal/auth/profile_test.go`, `fuzz_test.go`
- `internal/scope/scope.go`, `target.go`, `network.go`
- `internal/cli/idor.go`, `internal/cli/run.go`, `internal/cli/command.go`
- `internal/config/config.go`, `internal/crawler/transport.go`
- `internal/modules/iac/iac.go`
- `tests/integration/idor_test.go`
- Relevant sections of `docs/ARCHITECTURE.md`, `docs/PROGRESS.md`, and `docs/SCORING.md`

## 1. Current behavior

### 1.1 Where IDOR sits

The registered `iac` analyzer is an inert placeholder. It makes no requests and
emits no findings. Active IDOR testing is a separate CLI phase implemented by
`internal/idor`; it runs only after the passive crawl, and only when the
complete `--active` + `--scope allow_active: true` + `--auth-a` + `--auth-b` +
`--resources` + `iac` gate is satisfied. This separation is documented in
`internal/modules/iac/iac.go` and enforced by `internal/cli/idor.go`.

### 1.2 Identities and sessions

The identity model is fixed to exactly two slots:

| Role | Meaning | Implementation |
| --- | --- | --- |
| `identity-a` | First authenticated identity | `auth.RoleA` |
| `identity-b` | Second authenticated identity | `auth.RoleB` |

`auth.Profile` is a strict JSON document containing a display `name`, a
`base_url`, authenticated and unauthenticated probe indicators, and only
`secret_env` references for cookies and headers. Plaintext secret values are not
representable in the profile. `Profile.Resolve` reads environment variables and
returns opaque `Credentials`; `auth.NewSession` builds:

- one private `http.CookieJar` per role;
- one private header set per role;
- one `auth.Session` per role.

`internal/idor.NewChecker` builds one `crawler.Client` per role, each with the
same immutable scope and timeout but the role's own session jar and header set.
The clients share the scope boundary and the caller-supplied rate limiter;
identity state is not shared. `auth.Session.Apply` copies the role's configured
headers onto a request; cookies are added by that role's private jar through its
client.

Authentication state is evaluated once per identity before any resource request.
`auth.Evaluate` probes the authenticated and unauthenticated indicators, then
classifies the result as `authenticated`, `unauthenticated`, `expired`, or
`indeterminate`. If either identity is not `authenticated`, the checker sends no
resource requests.

### 1.3 Resource manifest

`internal/idor.Manifest` is an explicit operator-supplied JSON list:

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

Validation rules:

- non-empty `resources`, maximum 10,000 entries, manifest file maximum 1 MiB;
- unique resource `id`, non-empty, at most 128 bytes, no whitespace or control
  characters;
- absolute HTTP(S) `url`, no fragment, normalized by `endpoint.NormalizeURL`;
- `owner` exactly `identity-a` or `identity-b`;
- `method` exactly `GET`, `HEAD`, or `OPTIONS`;
- unknown fields, trailing JSON, duplicate IDs, unsupported methods, and bad
  URLs are rejected;
- every normalized URL must pass `scope.Manager.CheckURL`.

The manifest maps each resource to its owning identity. It is the only place
where resource ownership is represented. There is no enumeration, ID guessing,
incrementing, discovery, form submission, or state-changing request.

### 1.4 Comparison logic

The actual comparison loop in `internal/idor/checker.go` (lines 164-201) is:

```go
results := make([]findings.Finding, 0, len(normalized.Resources))
for _, resource := range normalized.Resources {
    if err := ctx.Err(); err != nil {
        return nil, Summary{}, err
    }
    owner := resource.Owner.Role()
    other := owner.Other()
    observation := Observation{
        Method:                  resource.Method,
        OwnerAuthenticated:      summary.States[owner] == auth.StateAuthenticated,
        ComparisonAuthenticated: summary.States[other] == auth.StateAuthenticated,
    }
    if observation.OwnerAuthenticated && observation.ComparisonAuthenticated {
        ownerResponse := c.fetch(ctx, owner, resource)
        if err := ctx.Err(); err != nil {
            return nil, Summary{}, err
        }
        comparisonResponse := c.fetch(ctx, other, resource)
        if err := ctx.Err(); err != nil {
            return nil, Summary{}, err
        }
        observation.OwnerStatus = ownerResponse.status
        observation.OwnerBody = ownerResponse.body
        observation.OwnerTruncated = ownerResponse.truncated
        observation.OwnerError = ownerResponse.failed
        observation.ComparisonStatus = comparisonResponse.status
        observation.ComparisonBody = comparisonResponse.body
        observation.ComparisonTruncated = comparisonResponse.truncated
        observation.ComparisonError = comparisonResponse.failed
    }
    classification := Classify(observation)
    finding, err := c.finding(resource, owner, other, classification, observation, summary.States)
    if err != nil {
        return nil, Summary{}, err
    }
    results = append(results, finding)
    summary.Comparisons++
}
```

Each resource therefore receives exactly one request as its declared owner and
one request as the other identity. The owner is requested first. There is no
retry, no second sample, no control resource, no reverse-owner pair for the same
URL, and no normalization between the two bodies.

The classification policy in `internal/idor/classify.go` (lines 60-89) is:

```go
func Classify(observation Observation) Classification {
    if !observation.OwnerAuthenticated || !observation.ComparisonAuthenticated {
        return ClassificationAuthenticationIndeterminate
    }
    if observation.OwnerError || observation.ComparisonError {
        return ClassificationInsufficientEvidence
    }
    if denied(observation.OwnerStatus) || denied(observation.ComparisonStatus) {
        return ClassificationAccessDenied
    }
    if !success(observation.OwnerStatus) {
        return ClassificationInsufficientEvidence
    }
    if !success(observation.ComparisonStatus) {
        return ClassificationOwnerAccessObserved
    }
    if observation.Method != endpoint.MethodGET {
        return ClassificationInconclusive
    }
    if len(observation.OwnerBody) == 0 || len(observation.ComparisonBody) == 0 {
        return ClassificationInconclusive
    }
    if observation.OwnerTruncated || observation.ComparisonTruncated {
        return ClassificationInconclusive
    }
    if bytes.Equal(observation.OwnerBody, observation.ComparisonBody) {
        return ClassificationPublicResourceOrSharedAccess
    }
    return ClassificationCrossIdentityAccessSuspected
}
```

`success` means HTTP 200-299; `denied` means 401 or 403. Bodies are compared as
exact byte sequences. Only GET bodies are compared; HEAD and OPTIONS are
classified as inconclusive even though both requests are still sent. Empty or
truncated bodies are inconclusive.

### 1.5 Request and body accounting

For a fully authenticated run:

- 2 authentication probes per identity = up to 4 probe requests;
- 2 resource requests per manifest entry (owner first, comparison second);
- maximum 10,000 entries therefore means at most 20,000 resource requests,
  plus the 4 probes;
- no retries and no repeated samples;
- only GET, HEAD, and OPTIONS are permitted;
- every request is scope-checked by the shared hardened transport; redirects
  are checked on every hop;
- response bodies are read up to 256 KiB per request (`defaultMaxBodyBytes`),
  held in memory for the classification of that resource, and not persisted.

### 1.6 Finding types produced

Every evaluated resource produces exactly one finding, even when the result is
informational or inconclusive. Findings use module `iac` and a deterministic ID.
The title contains a 16-hex-character SHA-256 fingerprint of the manifest
resource ID. The raw manifest ID is not placed in the title or details, the
finding URL is passed through `findings.SafeURL`, and no response body is placed
in evidence. Findings are never marked `validated`.

| Classification | Status | Severity | Confidence | Decision |
| --- | --- | --- | --- | --- |
| `cross_identity_access_suspected` | `suspected` | `high` | `medium` | Both GET responses are 2xx with distinct, non-empty, untruncated bodies |
| `access_denied` | `not_applicable` | `informational` | `high` | Owner or comparison returned 401/403 |
| `owner_access_observed` | `inconclusive` | `informational` | `low` | Owner is 2xx; comparison is not 2xx and is not 401/403 |
| `public_resource_or_shared_access` | `not_applicable` | `informational` | `medium` | Both GET bodies are byte-identical |
| `authentication_indeterminate` | `inconclusive` | `informational` | `low` | One or both identities were not authenticated; no resource requests sent |
| `insufficient_evidence` | `inconclusive` | `informational` | `low` | A request failed or the owner response was not 2xx |
| `inconclusive` | `inconclusive` | `informational` | `low` | HEAD/OPTIONS, empty body, or truncated body |

Only `cross_identity_access_suspected` has medium-or-higher severity with
non-low confidence, so it is the only classification in this set that can drive
the CLI's reportable-finding exit code. The metadata is hardcoded in
`metaFor`; there is no IDOR row in the central `findings` scoring table.

## 2. Answers to the specific audit questions

### 2.1 Does the implementation do more than "one owner request, one comparison request, no noise floor, no pair control, no resource manifest"?

It does more in three ways:

1. it has an explicit, strict, scope-validated resource manifest;
2. it has isolated A/B sessions, header sets, cookie jars, and HTTP clients;
3. it gates resource requests on a one-time authentication-state evaluation.

It does not do more in the comparison itself. The loop above performs exactly
one owner request and one comparison request per manifest entry. There is no
noise floor, no repeated sampling, no before/after or control pair, and no
statistical threshold. The decision is exact byte equality plus status and
method checks. The quoted "no resource manifest" part of the baseline is
outdated: the manifest exists and is mandatory for active `iac`.

### 2.2 Authentication profiles: is there already an A/B identity concept?

Yes. `internal/auth` already defines fixed `RoleA` and `RoleB` identities, each
with its own profile, resolved credentials, header set, cookie jar, and session.
`Role.Other()` and `Role.AuthContext()` already encode the opposite-identity and
endpoint-context mapping. IDOR does not invent a separate identity model; it
reuses this model and constructs its own checker-level clients around the two
sessions. There is no third identity, anonymous identity slot, role hierarchy,
or privilege attribute in the auth model.

### 2.3 Are `--auth-a` and `--auth-b` wired to IDOR or merely accepted?

They are wired, but only for active `iac`:

- `internal/cli/command.go` defines both flags;
- `internal/config/config.go` requires both when `iac` is selected, requires
  them as a pair, and rejects `--resources` without active `iac`;
- `internal/cli/idor.go:prepareIDOR` loads both profiles with `auth.LoadFile`,
  validates both against scope, resolves both secret sets, creates both
  sessions, and passes both to `idor.NewChecker`;
- the checker rejects missing profiles or sessions in `NewChecker`.

Outside active `iac`, `prepareIDOR` returns nil and the paths are only checked
for existence by `validateLocalFiles`; they are not parsed or used. They are
therefore not "accepted and unused" for the active IDOR path, but they have no
effect on passive or non-IAC runs.

### 2.4 Where is the resource manifest, and what does scope know?

`internal/scope` contains an authorization boundary, not a resource ownership
model. A scope profile has `authorized`, `authorization_reference`,
`allow_active`, `lab_mode`, `allow_metadata`, and `Targets`. Targets can be
hostnames, wildcard hostnames, URL path prefixes, IP literals, or CIDRs.
`scope.Manager.CheckURL` answers "is this URL inside the authorized boundary?"
It does not know identities, resource owners, expected status codes, or which
object belongs to which account.

The resource-to-owner mapping exists only in `internal/idor.Manifest`, and it is
operator-supplied. There is no link from a scope target to an identity. The
manifest is the explicit authorized-target list for IDOR; scope is the outer
boundary that constrains both the manifest and every request.

## 3. Test coverage

### 3.1 Every test in `internal/idor`

| Test | What it actually proves |
| --- | --- |
| `TestCompareClassificationsAndIsolation` (`checker_test.go`) | A five-resource fixture produces the expected five classifications; each resource gets exactly two requests; each request carries the matching identity's cookie and header; serialized findings contain neither test secrets nor response bodies; no finding is `validated`. |
| `TestCompareAuthenticationIndeterminateSkipsResources` (`checker_test.go`) | Conflicting indicators make both states indeterminate, produce one authentication-indeterminate finding, and send zero resource requests. |
| `TestCompareRejectsOutOfScopeManifest` (`checker_test.go`) | A manifest URL outside the scope manager is rejected before resource requests. |
| `TestNewCheckerValidation` (`checker_test.go`) | A nil scope, a missing profile, and a missing session are rejected. |
| `TestClassify` (`classify_test.go`) | The pure classifier covers authentication, request failure, owner/comparison denial, owner server error, owner-only access, HEAD, identical bodies, distinct bodies, truncation, and empty bodies. |
| `TestClassificationValid` (`classify_test.go`) | The known classification enum is accepted and an unknown value is rejected. |
| `TestParseManifest` (`manifest_test.go`) | A valid two-resource manifest parses and its URL is normalized. |
| `TestParseManifestRejectsUnsafeInput` (`manifest_test.go`) | Empty manifests, unknown fields, trailing JSON, duplicate IDs, bad owners, POST, bad URLs, fragments, and empty IDs are rejected. |
| `TestManifestValidateScope` (`manifest_test.go`) | In-scope resources pass; an out-of-scope resource fails with `ErrInvalidManifest`; the error does not leak the URL. |
| `TestManifestValidateScopeRejectsNil` (`manifest_test.go`) | A nil scope manager fails closed. |
| `FuzzParseManifest` (`fuzz_test.go`) | Arbitrary manifest bytes either fail parsing or produce a manifest that passes `Validate`; the seed corpus runs as ordinary tests. |
| `FuzzClassifyIDOR` (`fuzz_test.go`) | Arbitrary synthetic observations always return a valid classification enum; it does not assert semantic correctness. |

### 3.2 Supplemental CLI integration tests

| Test | What it actually proves |
| --- | --- |
| `TestIDORRequiresCompleteGate` (`tests/integration/idor_test.go`) | Missing `--resources`, missing `--active`, missing auth profiles, and `--resources` without `iac` fail with usage errors before scanning. |
| `TestIDORCrossIdentityAccess` | The CLI reports one suspected cross-identity finding and one shared/public finding, exits 1, and does not print cookie secrets or response bodies. |
| `TestIDORAccessDeniedAndSharedExitClean` | Denied and identical-body resources are displayed and exit 0. |
| `TestIDORAuthenticationIndeterminateSkipsResources` | The CLI reports indeterminate authentication and sends zero resource requests. |
| `TestIDORRejectsOutOfScopeResource` | An out-of-scope manifest fails with a usage error and does not leak the hostile URL. |
| `TestIDORRejectsOutOfScopeProfile` | An auth profile outside scope is rejected and its host is not leaked. |
| `TestIDORRejectsUnsupportedMethod` | A POST manifest is rejected with the method guidance message. |
| `TestIDORRejectsMalformedProfileWithoutLeak` | A plaintext extra field in a profile is rejected and its value is not leaked. |
| `TestIDORProfilePermissionCheck` | A group/world-readable profile is rejected on Unix. |

Supporting auth tests include `TestSessionIsolation` (separate cookie jars for
A and B), `TestSessionApplyCopiesHeaders` (per-request header copies do not
mutate session state), `TestEvaluate` (authentication states), `TestProbeSanitizesFailure`
(no URL/secret in probe errors), `TestResolveMissingSecretDoesNotLeakValue`, and
`TestCredentialsAndSessionRedact`.

### 3.3 What coverage proves versus what the project claims

The suite proves:

- the direct-request A/B session pairing in one httptest fixture;
- the classifier's table of status/body combinations;
- manifest parsing, normalization, duplicate/unsafe input rejection, and
  manifest scope validation;
- the CLI gate, two-endpoint classifications, exit codes, out-of-scope
  rejection, and several secret/body non-leak properties;
- isolated cookie jars and header sets in the auth package.

It does not prove, and no test exercises:

- a resource owned by `identity-b`; every `Compare` test declares
  `identity-a` as owner;
- more than two identities, an anonymous identity, or any privilege hierarchy;
- repeated samples, a noise floor, normalization, soft-404 detection, or control
  pairs;
- vertical privilege separation or per-role endpoint authorization;
- authentication expiry between the initial probe and a later resource request;
- redirect behavior inside the checker, including cross-host redirects within
  scope and custom-header forwarding;
- checker-level body truncation behavior, request-budget enforcement, or
  per-request audit logging;
- that response bodies are not retained beyond the comparison; the tests only
  prove bodies are absent from serialized findings;
- that `Summary.Comparisons` is accurate when resources are skipped; no test
  asserts the count in the indeterminate case, and the implementation increments
  it for every resource whether or not requests were sent;
- that the fuzz targets find semantic bugs; they only assert parse/validate or
  enum validity, and a fuzz campaign is not part of the normal test run.

The documentation's claims about the M4 phase are therefore accurate for the
gate, manifest, isolation, and conservative classification, but they do not
establish the statistical, pair-control, or vertical-privilege properties that
the proposed M4 direction implies.

## 4. Gaps against the proposed M4 dimensions

| Proposed dimension | Present today | Gap |
| --- | --- | --- |
| Multi-identity isolation | Two fixed authenticated identities with separate profiles, sessions, headers, jars, clients, and request state | Exactly two identities; no anonymous slot, third identity, role hierarchy, privilege level, or mid-run session isolation revalidation |
| Pair-wise resource comparison | Each manifest resource is compared as declared owner versus the other identity, once | No control pair, no symmetric pair for the same URL, no cross-resource pairing, no expected-difference model; the owner is operator-asserted, not verified |
| Noise-floor / statistical comparison across samples | None | One sample per identity per resource; exact byte equality; no repeated requests, normalization, signatures, entropy, similarity threshold, or dynamic-content handling |
| Explicit resource manifest mapping resource to owning identity | Yes: strict `id`/`url`/`owner`/`method` manifest, scope-validated, mandatory for active `iac` | No expected authorization matrix, per-resource privilege expectation, negative/control resource, ownership verification, manifest file permission check, or URL-query policy |
| Horizontal versus vertical privilege distinction | Horizontal only: owner and comparison are symmetric fixed roles | No vertical identity/role model, no admin-versus-user resource classes, no privilege-escalation classification, no per-endpoint minimum privilege |

Additional observations that affect the same area:

- `Summary.Comparisons` counts evaluated resources, not requests or actual
  comparison pairs. An authentication-indeterminate run with 100 resources
  reports `IDOR comparisons: 100` while sending zero resource requests.
- Findings use module `iac` but bypass the central scoring table; IDOR statuses,
  severities, and confidences live only in `metaFor`.
- The same resource URL can appear under multiple manifest IDs; the parser
  rejects duplicate IDs but not duplicate URLs, so the same resource can be
  requested more than twice.
- The manifest accepts URL query strings. The request sends them; the finding
  URL strips them. The manifest file is not permission-checked like an auth
  profile.
- The finding URL retains the URL path. If an object identifier is in the path,
  the report contains it; only the manifest `id` is hashed in the finding
  title. This is intentional: the path is the operator's locator for the
  resource, and it matches how every other module uses `findings.SafeURL`.

## 5. Security concerns found

### 5.1 Out-of-scope requests

No code path reviewed makes a resource request outside the explicit scope:

- `Checker.Compare` normalizes and calls `ValidateScope` before any resource
  request;
- every `fetch` goes through `crawler.Client.Do`, which calls
  `scope.CheckURL` before sending;
- every redirect hop calls `scope.CheckURL` again in `checkRedirect`;
- dial-time address validation is performed against the scope's SSRF policy
  (with the documented best-effort preflight caveat when an operator proxy
  resolves target names itself);
- profile base URLs and both indicator URLs are scope-checked by
  `prepareIDOR`, and the same client enforcement applies when they are fetched;
- no enumeration or discovery of resource identifiers occurs.

The boundary is still only the scope. A host-wide or broad path-prefix scope
allows any matching path in a manifest, including an administrative path that
the operator did not intend to test at the resource level. The manifest is the
narrower explicit list, but its entries are trusted after the scope check.

### 5.2 Response body retention

Bodies are bounded at 256 KiB per request by default. The checker retains both
the owner and comparison bodies in memory until classification completes, then
does not persist them. Findings contain metadata such as status values,
authentication states, a body-relation label, and a resource fingerprint; there
is no response body in findings, terminal output, or reports in the reviewed
code. The implementation does not explicitly zero the byte slices after
classification; they remain eligible for normal garbage collection.
`readLimited` reads `max+1` bytes and slices back to `max`, so the retained
slice can have a slightly larger backing array than the reported limit.

### 5.3 Cross-identity session leakage

No direct cross-identity session leak was found:

- `Checker` stores separate sessions and clients in maps keyed by role;
- `fetch` selects `c.sessions[role]` and `c.clients[role]` for the role being
  requested;
- `Session.Apply` copies only that role's headers;
- cookies are supplied by that role's private jar;
- the only shared runtime coordination object is the configured rate limiter,
  as documented; both clients also reference the same immutable scope boundary.

`TestCompareClassificationsAndIsolation` verifies the cookie/header pairing for
direct resource requests, and `TestSessionIsolation` verifies separate jars in
the auth package. The reviewed tests do not cover redirects. The standard
`net/http` redirect behavior may copy custom, non-sensitive headers (for
example an operator-supplied `X-Identity` header) to another in-scope host;
sensitive headers such as `Authorization` and cookies are handled separately by
the standard client and jar. This is a residual credential-exposure concern,
not evidence that one identity's session is used for the other identity's
request.

### 5.4 Authentication-state drift

Authentication is evaluated once, before the resource loop. If a session
expires after that evaluation, a resource request can return a login page with
HTTP 200. Because classification has no mid-run authentication recheck and no
soft-403/login-page detection, such a response can enter the distinct-body
`suspected` path or the identical-body `public/shared` path. A 401/403 on a
comparison is reported as `access_denied`, even if it is actually an expired
session. This is a correctness risk in the security conclusion, not a session
leak.

### 5.5 Single-sample comparison and dynamic content

The comparison has no noise floor or control pair. A page with per-user
navigation, CSRF tokens, timestamps, ads, or other dynamic content will produce
different bytes for two correctly authorized identities and can be reported as
`cross_identity_access_suspected`. Conversely, two identical soft-403/login
pages, or two identical generic error pages, are classified as public/shared
access and can hide a real authorization problem. Status codes are the only
response metadata considered; content type, response headers, and body
structure are not compared.

### 5.6 Active request accounting and logging

The manifest cap of 10,000 entries and two requests per entry is an implicit
request ceiling of 20,000 resource requests plus four probes. There is no
separate per-run active budget or per-request audit log in `internal/idor`; the
only summary is the comparison count and authentication states. HEAD and
OPTIONS resources still generate two requests each even though their
classification cannot use bodies. Duplicate URLs under distinct IDs can
multiply requests for the same resource, and skipped resources still increment
the comparison counter.

### 5.7 Report and manifest handling

The manifest parser accepts query strings, and those query values are sent in
the request. Finding URLs are rendered through `findings.SafeURL`, which removes
query values, so the review is not a query-secret leak into reports. The
manifest file itself has no `0600`-style permission check comparable to the auth
profile check. The finding URL retains the path, so path-encoded object IDs are
reported even though the manifest ID is hashed. No response bodies, cookies, or
secret headers are placed in findings; all IDOR findings remain non-validated
and only `cross_identity_access_suspected` is reportable by severity/confidence.

## 6. Git history for `internal/idor/` and `internal/auth/`

Commands and exact output:

```text
$ git log --oneline -- internal/idor/
dbd4792 after M3.8 step 2

$ git log --oneline -- internal/auth/
dbd4792 after M3.8 step 2
```

`dbd4792` is the root snapshot commit on the current `master` branch:

```text
$ git log -1 --format='%H%n%ad%n%s' --date=iso-strict dbd4792
dbd479288c2a5fb736430fe0077f3a7662ad7bb6
2026-12-06T00:40:38+05:30
after M3.8 step 2
```

No later commit touches either directory:

```text
$ git log --oneline dbd4792..HEAD -- internal/idor/ internal/auth/
(no output)
```

The later commits from the M3.8 range (for example `7d27839` through
`53b42b4`) touch analysis, discovery, JavaScript, crawl output, reporting, and
documentation, not `internal/idor/` or `internal/auth/`. The snapshot is the
starting state for this audit; neither package was modified by the later M3.8
or M4-preparation commits.

## 7. Audit conclusion

The existing code is a working two-identity, manifest-driven comparator with
sound request-level identity isolation and conservative non-validated findings.
It is closer to the proposed M4 direction than the baseline description suggests
on the manifest and A/B isolation, but it is further away on comparison
rigor: it has no repeated samples, noise floor, control pair, response
normalization, or horizontal/vertical privilege model. The proposed M4
direction is a reasonable next step, but it is a comparison-hardening milestone
built on an existing baseline, not a greenfield implementation.

## 8. Step 1 resolved

The four issues confirmed in sections 4 and 5.7 were resolved after this
starting-state audit. The classification policy, manifest public fields, and the
module/status/severity/confidence meanings of findings were not changed.

1. **Comparison accounting.** `Summary.Comparisons` now counts only resources
   for which both the owner and comparison requests were attempted.
   `Summary.Evaluated` counts every classified manifest resource, including
   resources skipped because authentication was indeterminate. Regression:
   `TestCompareIndeterminateCountsOnlySentPairs`. The terminal and report call
   sites are `internal/cli/idor.go:136`, `internal/cli/output.go:63`, and
   `internal/cli/output.go:367`; the existing "IDOR comparisons" label remains
   accurate under the new meaning.
2. **Duplicate normalized URLs.** `Manifest.Normalize` now rejects two
   resources that share a normalized URL, regardless of ID, owner, or method,
   and names both IDs without printing the URL. Regression:
   `TestParseManifestRejectsDuplicateNormalizedURLs` and
   `TestCompareRejectsDuplicateURLManifest`.
3. **Manifest permissions.** `LoadFile` now rejects group/other-readable
   manifests on platforms with Unix permission bits, matching the auth-profile
   rule, with the same Windows skip. Regression:
   `TestLoadFilePermissionCheck`.
4. **Finding URL path.** The path is intentionally retained in `Finding.URL`;
   only the manifest `id` is hashed in the title and details. Query values are
   still removed by `findings.SafeURL`. The path is required for an operator to
   locate the reported resource, and path retention matches every other module.
   Regression: `TestFindingURLRetainsPathAndHashesManifestID`.
