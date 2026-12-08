# M4 Step 2 — Hardened IDOR Comparison Design

Status: design only. No Go source, test, build, or configuration file was changed.

Inputs: `docs/M4_AUDIT.md` §4 (gaps), §5.5 (single-sample comparison and
dynamic content), and §5.6 (request accounting). This design addresses the
three gaps named in §4:

1. no noise floor or repeated sampling;
2. no independent control of the manifest's claimed `owner`;
3. no horizontal-versus-vertical privilege distinction.

It does not attempt to turn IDOR into a statistically calibrated oracle. The
governing rule remains: a false positive is a failure, and an unsupported
conclusion must be `inconclusive`, not `suspected`. The design reduces the two
specific failure modes in audit §5.5; it does not claim to eliminate all
ambiguity, and the dynamic-content fixture below is intentionally left
`inconclusive`.

## 1. Baseline being replaced

Today `internal/idor.Checker.Compare` sends exactly one request as the declared
owner and one as the other identity, then compares the two bodies with
`bytes.Equal`. There is no baseline for normal same-identity variation. This
produces the two failure modes in §5.5:

- a page with per-request timestamps, CSRF tokens, ads, or navigation becomes
  `cross_identity_access_suspected` even when the identities see the same
  protected resource;
- two identical soft-403, login, or generic error pages become
  `public_resource_or_shared_access` even when a real access-control difference
  is hidden underneath.

The design keeps the existing status, severity, and confidence meanings. It
adds evidence and conservative outcomes; it does not promote anything to
`validated`.

## 2. Noise floor by repeated same-identity sampling

### 2.1 Sample count

For each GET resource whose first owner and comparison responses are both 2xx,
fetch **N = 3 samples per identity**. That is six resource requests in total:
three as the owner and three as the comparison. The existing first pair can be
reused, so the increase is **four extra requests per sampled GET resource**
(two extra owner samples and two extra comparison samples). Both identities
are sampled, not only the owner: the comparison identity's own variability is
part of the null hypothesis, and per-identity ad targeting or session noise
can make the other identity less stable than the owner.

| Method | Samples per identity | Resource requests | Change from today |
| --- | --- | --- | --- |
| `GET`, both 2xx, non-empty, untruncated | 3 | 6 | +4 |
| `GET`, auth/status/body failure before sampling | 1 | 2 or 0 | none |
| `HEAD` / `OPTIONS` | 1 | 2 | none; still `inconclusive` |

**Why N = 3 and not 2 or 5+.** Two samples per identity yield only one
same-identity pair per identity, so a single coincidence (for example, a
timestamp that happens not to tick between the two requests) looks like a
stable page. Three samples yield three same-identity pairs per identity and
nine owner-vs-comparison pairs. That is the smallest count that can show
whether a value is genuinely unstable rather than accidentally repeated. Five
or more samples would produce a better baseline but would add two requests per
identity per resource; at the existing 10,000-resource cap that is 100,000
resource requests instead of 60,000. N = 3 is a deliberate lower bound, not a
confidence interval. If the three samples disagree structurally, the design
returns `inconclusive` rather than widening a threshold until a conclusion
appears.

Sampling is skipped for `HEAD` and `OPTIONS` because the current policy already
classifies them as `inconclusive`; repeating them would spend requests without
producing a body comparison. No manifest field is required for sampling:
eligibility is derived from the method and the first response pair. The only
configuration addition is the request budget in §5.3.

Existing manifests parse and run unchanged, but eligible GET resources now
cost six requests and may be classified more conservatively. That is the
intended hardening, not a schema break. A compatibility switch for the old
single-pair behavior is deliberately out of scope; adding one would let the
false-positive modes remain enabled by default.

### 2.2 What "difference" means

Raw byte equality is replaced by a **canonical, structure-aware token
difference**. The canonical form is derived from the response body only; the
256 KiB read cap is unchanged.

1. **Content-type dispatch.** Parse only what can be parsed conservatively:
   - HTML/XHTML: tokenize with the already-vendored `golang.org/x/net/html`
     tokenizer. Keep tag names, attribute names, attribute values, and text
     nodes.
   - JSON (`application/json` or `+json`): decode into a canonical value tree;
     object keys are sorted, array order is preserved.
   - Other text: split into lines and then tokens. Binary or unparseable
     content is `inconclusive`; the design does not guess.
2. **Region extraction.** For HTML, separate page chrome (navigation, header,
   footer, aside) from the main resource region (`main`, `[role=main]`,
   `article`, or the largest stable content block). Compare the resource region;
   use the chrome and access markers for the control view signature. For JSON,
   compare the data payload and ignore envelope metadata such as request ids
   and timestamps. This prevents per-user navigation or envelope noise from
   dominating the result.
3. **Volatile-mask derivation.** For each identity, compare its three samples
   against each other. Align the canonical token sequences with a deterministic
   diff; a token position involved in an insertion, deletion, or value change
   in any same-identity pair is marked volatile and excluded from the stable
   comparison. Recompute the mask after exclusions so a shifted position is
   not mistaken for a stable one. The union of both identities' volatile
   positions is excluded. This catches per-request timestamps, ads, nonces, and
   rotating CSRF values without a global regex over the whole body.
4. **Narrow semantic exclusions.** Repeated sampling does not catch a CSRF
   token or session nonce that is stable for the whole session. The canonical
   form additionally excludes values at structural locations whose role is
   anti-CSRF or nonce metadata: HTML hidden inputs and meta tags whose names
   match `csrf`, `xsrf`, `nonce`, `request-id`, or `correlation-id`; JSON keys
   with those names. These are role-based exclusions, not a percentage or a
   general "ignore all numbers" rule. If the excluded location is the only
   difference, the result is `inconclusive`, never `suspected`.
5. **Two distances.** Each pair of canonical samples yields:
   - `d_shape`: token edit distance over the structural skeleton (tag tree,
     JSON key/type tree, text line structure), ignoring text and scalar values;
   - `d_content`: token edit distance over stable text/scalar tokens after the
     volatile mask and semantic exclusions.
   Both are normalized by the longer canonical token sequence so they can be
   reported as a ratio, but the ratio is **not** compared with a global
   percentage threshold.

Whitespace and formatting are not tokens, so they never contribute to either
distance. Numeric values are **not** globally ignored: a stable invoice number,
account number, or object id is a real content difference. Only values that
vary within an identity's own samples, or values at a declared
anti-CSRF/nonce structural location, are masked.

The shape distance is checked first. A shape difference is stronger evidence
than a text-value difference. If the shapes are stable, the content distance is
used. A change in an invoice number, account name, or object id appears in
`d_content`; a different page type appears in `d_shape`.

### 2.3 Decision rule derived from the self baseline

For each identity, compute all same-identity pair distances:
`S_owner = {d(s_i, s_j)}` and `S_other = {d(s_i, s_j)}`. `d` is
lexicographic: compare `d_shape` first, and compare `d_content` only when the
shapes are equal. This prevents a large text difference from hiding a
different page type, and prevents a different page type from being outvoted by
shared boilerplate. Let `self_max = max(S_owner ∪ S_other)`. Compute all
owner-vs-comparison pairs; let `cross_min` and `cross_max` be their minimum and
maximum.

The rule is non-parametric and uses only observed same-identity variation:

| Condition | Result |
| --- | --- |
| Any same-identity sample pair has a different status class, content type, or incompatible structural shape | `inconclusive` (`sampling_unstable`) |
| `cross_min > self_max` | stable difference: candidate `suspected`, subject to control validation |
| `cross_max <= self_max` | difference is within the observed self-noise: no stable difference |
| `cross_min <= self_max < cross_max` | distributions overlap: `inconclusive` (`noise_floor_overlap`) |
| Token or body cap exceeded, or any sample truncated/empty | `inconclusive` |

There is no invented global percentage. The threshold is the observed
same-identity maximum for that resource. Strict separation is intentionally
conservative: one noisy cross pair moves the result to `inconclusive` rather
than a finding.

A no-stable-difference result is not automatically `public/shared`.
`public_resource_or_shared_access` requires the control check in §3 to show
that the application does not discriminate between the identities on the
control resources and that both identities receive the same successful view.
If the control is unavailable or discriminating, identical bodies are
`inconclusive`, because two identical login pages are the false-negative mode
documented in §5.5.

### 2.4 Worked examples

| Fixture | Typical self distances | Cross distances | Outcome |
| --- | --- | --- | --- |
| Stable owner-only JSON with different account values | 0 | > 0 | `suspected` if controls agree |
| Timestamp/nonce-only page, values masked | > 0 | within the same range | no stable difference; control decides public/shared or inconclusive |
| Two identical login pages | 0 | 0 | `inconclusive` without a control; not public/shared |
| Unstable ad blocks (varying count and length) plus a real account-name difference | large | large, overlapping | `inconclusive`; the design does **not** claim to recover the hidden difference |
| Owner page changes layout between samples | structural self-difference | any | `inconclusive` (`sampling_unstable`) |

### 2.5 New evidence fields

The finding may record, as strings, `noise_floor_relation` (`signal`,
`within_noise`, `overlap`, `unstable`, `not_sampled`), `noise_floor_self_max`,
`noise_floor_cross_min`, `noise_floor_cross_max`, `samples_owner`, and
`samples_comparison`. No response body, URL query value, cookie, header value,
or manifest id is stored.

No new `Classification` enum value is added for the noise floor. The outcome
is an existing classification (`inconclusive`, `suspected`, `public/shared`,
and so on) plus the evidence labels above. The only new `inconclusive` reasons
are evidence labels, not new statuses: `sampling_unstable`,
`noise_floor_overlap`, `token_cap_exceeded`, `body_cap_exceeded`, `empty_body`,
and `budget_exhausted`.

## 3. Control pair validation

### 3.1 What the manifest provides today

The audit gap is exact: `Resource` has only `id`, `url`, `owner`, and `method`
(`internal/idor/manifest.go`), and `Compare` treats `owner` as ground truth.
The manifest contains **no known-good page per identity and no declared shared
resource**. Every entry is both a test target and an ownership assertion, so
two wrongly declared entries can corroborate each other.

The control mechanism therefore has two levels:

1. **Implicit witness controls (no new field).** Reuse declared resources as
   witnesses. Because every resource pair is already fetched, a witness costs
   **zero extra requests**; it only changes fetch order (fetch the witness
   before the first resource that needs it, cache its two canonical responses
   and signatures, and reuse them when the witness itself is classified).
2. **Explicit control marking (one optional boolean).** An operator may mark a
   resource `"control": true`. This only chooses which existing resource is the
   witness; it does not add a request. It is additive and optional.

The current manifest does **not** provide a control page, so neither level can
exist without reusing a resource or adding one. This design deliberately does
not invent a separate "baseline page" fetch: the cheapest valid control is an
already-authorized manifest resource that the operator asserts has the opposite
ownership direction.

Witness selection is deterministic: prefer an explicitly marked control for
the owner; otherwise take the first GET resource with that owner in manifest
order that is not the resource currently being classified. Fetch that pair
once, cache it by resource ID, and reuse it when the witness's own turn
arrives. A HEAD/OPTIONS resource is not a usable control because it has no
body signature; marking one `"control": true` is rejected as
`ErrInvalidManifest` rather than silently ignored. If the only candidate is
the resource itself, the control is `unavailable`; a resource cannot be its own
control.

This is a behavioral consistency check, not independent proof of ownership. If
two resources are misdeclared in a mutually consistent way, the control can
agree with the wrong claim. What it can catch is the important asymmetric
case: the claimed owner is denied while the other identity succeeds, or the
application shows no ownership discrimination at all. It also cannot detect
two auth profiles that are actually the same account; that remains a profile
correctness assumption, not something body comparison can prove.

### 3.2 The 2x2 access matrix

A full 2x2 control requires at least one resource that the manifest claims is
owned by identity-a and one that it claims is owned by identity-b, and they
must be different resources. A partial control needs only one resource owned
by the claimed owner that is not the resource under test. For witness `C_A`
(claimed owner A) fetch the normal pair `A→C_A`, `B→C_A`; for `C_B` (claimed
owner B) fetch `B→C_B`, `A→C_B`.

Each response is reduced to an **access-class signature** before any
cross-resource comparison. The signature is deliberately coarse and contains
only properties that describe *how the server answered*, not the resource's
content:

| Feature | Values | Why |
| --- | --- | --- |
| Access class | `success`, `soft_denial`, `denied`, `redirect`, `error` | The primary access outcome; `soft_denial` overrides a misleading 2xx |
| Status class | `2xx`, `401`, `403`, `3xx-final`, `4xx-other`, `5xx`, `error` | Evidence only; access class is the classifier |
| Final content type | `html`, `json`, `text`, `binary`, `none` | Distinguishes an API payload from a login page |
| Login form present | `yes`, `no` | A 200 login page is a soft denial; the audit's §5.5 false-public mode |
| Denial marker present | `yes`, `no` | A 200 "access denied" page is also a soft denial |
| Redirected | `yes`, `no` | A redirect to a login or error page is an access outcome |
| Top-level shape | sorted tag/key skeleton | Distinguishes a shell page from a data page without comparing values |

The access class is derived before any similarity comparison: if a 2xx
response contains a login form or a denial marker, it is `soft_denial`, not
`success`; 401/403 is `denied`; a final 3xx is `redirect`; other statuses are
`error`. This prevents a 200 login page from being treated as an owner view
merely because its status is 2xx.

The login-form and denial-marker checks are limited to structural markers
(`input[type=password]`, a form with a password field, and a small fixed set of
access-denied phrases in the main region). They are not a general semantic
classifier and are not allowed to create a finding on their own. A marker false
positive can only make the result more conservative (non-owner or ambiguous),
never create a `suspected` finding; a marker false negative leaves the
signature at `success`, which is why the design never treats a marker alone as
proof. If neither marker is present, the signature simply has `no` for both.
A legitimate owner page that contains a password field (for example, an account
settings page) may be misread as a soft denial; that is a false-negative risk,
accepted in exchange for not calling a 200 login page an owner view.

For the control to be **discriminating**, the owner must have a `success`
signature and the non-owner must have a non-owner signature (`soft_denial`,
`denied`, `redirect`, or `error`). A control that shows the reverse direction
(owner denied, non-owner success) is itself `owner_claim=contradicted`; it is
not used as a control, and the run falls back to another witness or marks the
control `unavailable`. Two `success` signatures with different content are not
a direction control; they are evidence that both identities can reach a page,
which may itself be the condition under test. If
`sig(A, C_A)` and `sig(B, C_A)` are both success, and the same is true for
`C_B`, the application does not expose an ownership difference on the
controls; the state is `not_enforced`, not `supported`.

`control_status` for a resource is derived from the matrix:

| Control observation | `control_status` |
| --- | --- |
| `C_A`: A owner-like, B non-owner-like; `C_B`: B owner-like, A non-owner-like | `supported` |
| Only one direction available and it is owner/non-owner | `partial` |
| Neither control shows owner-success plus non-owner-non-success (including both identities receiving success with different content) | `not_enforced` |
| Both identities get non-owner-like signatures on both controls (login/denial) | `unavailable` |
| Controls missing, ambiguous, or the only candidate is the resource itself | `unavailable` |

A reversed direction on the tested resource is not a control status; it is
recorded as `owner_claim=contradicted` while the controls themselves may still
be `supported`. The two are deliberately separate so a bad resource claim does
not poison the control evidence for other resources. A partial control that
lacks the claimed owner's owner reference is `unavailable` for that particular
resource; it is not used to guess the missing direction.

### 3.3 Direction test for a resource

For resource `R` claimed owned by A, reuse the A-owned control's references:

- `ownerRef = sig(A, C_A)`
- `nonOwnerRef = sig(B, C_A)`
- `ownerClass = nearest(sig(A, R), ownerRef, nonOwnerRef)`
- `comparisonClass = nearest(sig(B, R), ownerRef, nonOwnerRef)`

For a B-owned resource the owner is B and the comparison is A; the same
formulas use `C_B` and swap the two signatures. `nearest` receives the sample's
role (claimed owner or comparison) as an input; it does not infer that role
from the signature.

`nearest` is a conservative class match, not a numeric score and not a
percentage:

1. If the sample's access class is a genuine non-owner response (`soft_denial`,
   `denied`, `redirect`, or `error`) and `nonOwnerRef` is also any non-owner
   class, it matches `nonOwnerRef`. The exact non-owner subtype may differ: a
   200 login page and a 403 are both non-owner outcomes. A 200 login page can
   never be an owner view. A marker-only `soft_denial` on the claimed owner's
   own page is not a genuine non-owner response; it falls to step 3 instead.
2. If the sample's access class is `success`, it matches `ownerRef` when
   `ownerRef` is also `success`, regardless of content type or shape. Content
   type and top-level shape are recorded as `control_comparability` evidence,
   not used to turn a successful non-owner page into an owner page or vice
   versa. The noise floor already compares structure and content.
3. Anything else, including an owner reference that is itself non-success, is
   `ambiguous`.

This avoids inventing a distance weight for features that are not
commensurable. It also avoids a false negative when the control is HTML and the
resource is JSON: the control still answers the access question, and the
noise-floor comparison answers the content question. For a B-owned resource
the roles are swapped and `C_B` is used.

One check needs no controls and always applies: if the claimed owner receives
401/403 on `R` while the other identity receives a successful non-soft-denial
response, the manifest's owner claim is `contradicted` and the result is
`inconclusive`. That is a direct direction check, not a body comparison. A 2xx
soft-denial marker on the owner's own page is not treated as a contradiction;
it is the ambiguous case traced below.

**Fail-safe trace for owner-side password markers.** Suppose a legitimate
owner page contains a password field, so `sig(A, R)` is `soft_denial` instead
of `success`. Because this is the claimed owner's own response, the marker is
not a genuine non-owner response: step 1 of `nearest` does not match it to
`nonOwnerRef`; step 2 requires `success`; step 3 therefore returns `ambiguous`.
The decision table maps `ambiguous` to `inconclusive` (`control_ambiguous`),
never `suspected`. The same marker on the comparison's response remains a
non-owner outcome, because the comparison is the identity expected not to have
access; that asymmetry is intentional. This is load-bearing conservatism: a
future change that makes marker detection "smarter" or more confident must
preserve the rule that an owner-side marker-only `soft_denial` is ambiguous,
not a non-owner match, rather than merely improving detection accuracy.

The decision table is:

| `ownerClass` | `comparisonClass` | Stable body difference? | Result |
| --- | --- | --- | --- |
| owner-like | non-owner-like | no | no cross access; `access_denied` for 401/403, `owner_access_observed` for other non-success, `inconclusive` (`soft_denial`) for a 2xx login/denial page |
| owner-like | owner-like | yes, `control_status=supported` | `cross_identity_access_suspected`; the comparison sees an owner-like view it should not see |
| owner-like | owner-like | yes, `control_status=not_enforced` | `inconclusive` (`no_ownership_control`); a stable difference without an ownership-direction control is not enough |
| owner-like | owner-like | no | `inconclusive` (`shared_unverified`) unless `control_status=not_enforced`, in which case `public/shared` is allowed |
| non-owner-like | owner-like | any | `inconclusive` (`owner_claim_contradicted`); the manifest's direction is reversed |
| non-owner-like | non-owner-like | any | `inconclusive` (`no_access_observed`); do not call identical soft-denial pages public |
| ambiguous | any | any | `inconclusive` (`control_ambiguous`) |
| any | any | control `unavailable` because no usable control exists (`missing`, `ambiguous`, `self_only`) | noise-floor result stands, but `control_status` is recorded; stable difference remains `suspected` with `confidence=low`, never `validated` |
| any | any | control `unavailable` because both identities got login/denial views on the controls (`non_owner_both`) | `inconclusive` (`control_authentication_suspect`); a mid-run session drift can look like a stable difference |
| any | any | control `partial` | stable difference remains `suspected` with `confidence=low`; only one ownership direction was observed |

Two points are important:

- The direction test is not "are the bodies different." It asks whether the
  claimed owner looks like an owner and whether the other identity looks like
  an owner when the control says it should not. A reversed matrix is a
  manifest/ownership error, not an IDOR.
- `public/shared` becomes conditional. It is emitted only when the bodies are
  identical **and** the controls show the application does not discriminate
  between identities on ownership. Identical login/soft-403 pages under a
  discriminating control become `inconclusive`, which removes the §5.5
  false-negative mode without claiming the page is safe.

### 3.4 Request cost

| Case | Extra requests |
| --- | --- |
| Implicit witness already in the manifest | **0**; its normal owner/comparison pair is fetched early and cached |
| Explicit `"control": true` on an existing resource | **0**; same reason |
| No witness owned by the claimed owner | **0**; control is `unavailable` |
| Witness for only one ownership direction | **0**; control is `partial` |
| Added control resource (operator adds one to the manifest) | **2** per added control, plus its normal classification; at most 2 controls are needed |

Control responses are reduced to signatures and canonical token forms
immediately; raw bodies are discarded after canonicalization. The cache holds
at most two canonical entries per control, not extra 256 KiB bodies. When the
control resource's own turn arrives, its cached canonical forms are reused for
classification; sampling still fetches its additional bounded samples.

### 3.5 New evidence fields

`control_status` (`supported`, `partial`, `not_enforced`, `unavailable`),
`control_reason` (`missing`, `self_only`, `ambiguous`, `owner_contradicted`,
`non_owner_both`, `not_enforced`), `control_source` (`implicit`, `explicit`,
`none`), `control_comparability` (`same-family`, `different-family`,
`unknown`),
`owner_claim` (`consistent`, `contradicted`, `unverified`), and
`control_relations` (the five access classes, as short labels). No control
URL, body, or identity secret is stored. These are `Evidence.Details` strings;
the report schema does not change.

No new `Classification` enum value is added for control validation. It changes
which existing outcome is allowed: `contradicted` forces `inconclusive`,
`unavailable`/`partial` keeps the noise-floor result but lowers confidence,
and `not_enforced` is the only control state that permits `public/shared` from
identical bodies. The new `inconclusive` reasons are `control_ambiguous`,
`owner_claim_contradicted`, `no_access_observed`, `shared_unverified`,
`no_ownership_control`, and `control_authentication_suspect`.

**Backward compatibility.** Existing manifests require no edits and no new
required field. They may, however, produce different classifications: identical
bodies that used to become `public/shared` become `inconclusive` when a
discriminating control is available, and stable differences carry a
`control_status` label. That is the intended conservative behavior, not a
schema break. The existing `TestCompareClassificationsAndIsolation` must be
updated for the new outcomes and request counts.

**Remaining ambiguity.** A generic 200 error page with no recognized login or
denial marker can still look like a successful shared page, and a legitimate
owner page with a password field can look like a soft denial. The control
reduces the documented §5.5 modes; it does not make every 200 response
self-describing.

## 4. Horizontal versus vertical privilege distinction

### 4.1 Smallest additive schema change

Add one optional field to the existing `Resource` object:

```json
{
  "id": "invoice-42",
  "url": "https://app.example/objects/42",
  "owner": "identity-a",
  "method": "GET",
  "owner_privilege": "elevated"
}
```

- Type: string enum, `"peer"` or `"elevated"`.
- Absent or empty: `"peer"`, which is exactly today's symmetric behavior.
- `"elevated"` means: for **this resource**, the declared owner is the
  higher-privileged identity and the other identity is the lower-privileged
  one. It is a per-resource statement, not a global role hierarchy.
- The field is optional and has no default mutation in the parsed value; a
  helper treats empty as peer. Existing manifests parse and run unchanged
  because unknown-field rejection accepts the new field and no existing field
  changes.
- Invalid values are rejected by `Normalize` as `ErrInvalidManifest`, like an
  invalid `method` or `owner`.

This is smaller than a top-level `roles` map and avoids claiming a global rank
for identity-a and identity-b. It also matches how authorization is actually
tested: privilege is resource-specific (tenant admin, project owner, support
agent), and the same two sessions can have different relationships on
different resources.

### 4.2 Classification outcome

Add one `Classification` value:

```text
vertical_privilege_escalation_suspected
```

It is emitted only when all of the following hold:

1. `owner_privilege == "elevated"` on the resource;
2. the noise-floor result is a stable difference (or the control/noise policy
   otherwise permits `cross_identity_access_suspected`);
3. the access direction is not contradicted: the comparison sees an owner-like
   view it should not see, and the owner is not the one being denied; if a
   control is available, it must not show the reverse direction;
4. the existing preconditions for a cross-identity suspected result hold
   (both authenticated, both 2xx, GET, non-empty, untruncated).

It has the same `status=suspected` and `severity=high` as
`cross_identity_access_suspected`. Confidence follows the same evidence rule
as horizontal: `medium` when the control is supported, `low` when the control
is unavailable or partial, and the value is never emitted when the control
contradicts the direction. The design does not invent a higher severity: the
impact of vertical escalation can be greater, but that is a scoring-policy
decision for the existing central table, not a reason to silently change the
meaning of severity. The finding title becomes
`IDOR: vertical privilege escalation suspected`, and details include:

| Detail | Value |
| --- | --- |
| `classification` | `vertical_privilege_escalation_suspected` |
| `access_direction` | `vertical` |
| `owner_privilege` | `elevated` |
| `comparison_privilege` | `standard` (by construction, not a new identity attribute) |
| `control_status` | as in §3 |

When the field is absent or `"peer"`, the existing
`cross_identity_access_suspected` is emitted with
`access_direction=horizontal`. The vertical change itself does not alter
module, status, severity, confidence, or report schema shape; control
validation can still lower confidence or make a result inconclusive as
described in §3. Implementation must add the new value to
`Classification.Valid`, add its `metaFor` case, and keep the existing
non-validated status. No report schema field is added.

### 4.3 Limits

- The model still has exactly two identities. It distinguishes the direction
  of a privilege gap, not a multi-role hierarchy. Three or more roles are out
  of scope and would require a separate design.
- Only the owner can be marked elevated. If the operator's higher-privileged
  identity is the comparison, the resource should be declared with that
  identity as owner if that reflects reality; otherwise the result remains
  horizontal. This is documented rather than guessed.
- Vertical classification uses exactly the same evidence as horizontal. It is
  a label on the observed cross-access, not independent proof of escalation.
  `validated` remains reserved for a controlled check that establishes it.

## 5. Budget, body cap, scope checks, and invariants

### 5.1 256 KiB body cap

Every sample, including control witnesses, goes through the existing
`fetch`/`readLimited` path, so the 256 KiB cap applies per request. The design
adds no unbounded read. The current resource holds at most six bounded bodies
(1.5 MiB) until classification; controls are reduced to signatures and their
bodies are dropped, so cached controls do not accumulate 256 KiB buffers. A
truncated or empty sample is `inconclusive` (`body_cap_exceeded` or
`empty_body`) and is never used to claim a stable difference.

Canonicalization must also bound parser work. HTML uses the already-vendored
`golang.org/x/net/html` tokenizer; JSON uses `encoding/json` into a canonical
tree. Both operate on at most 256 KiB. A fixed nesting-depth guard (for
example, a small constant such as 128) is a parser-safety limit, not a
similarity threshold; exceeding it yields `inconclusive`. No new dependency is
required.

Canonical token sequences also need a fixed cap because edit distance is
roughly O(n·m); a 256 KiB body can contain hundreds of thousands of tokens,
and unbounded comparison would be a CPU denial-of-service vector. The cap is a
constant implementation limit (for example, 8,192 stable tokens per sample),
chosen by benchmarking the diff cost, not from a desired detection percentage.
The exact constant is an implementation decision. Exceeding it yields
`inconclusive` (`token_cap_exceeded`); the design refuses rather than degrading
to a percentage heuristic. This cap is unrelated to the noise-floor decision
rule.

### 5.2 Scope check per request

All sampling and control fetches use `Checker.fetch`, which uses the existing
per-role `crawler.Client`. That client performs `scope.CheckURL` before every
request and on every redirect hop. The design must not add a direct
`http.Client`, a second transport, or a cached response keyed only by URL
without role and method. Reusing a control pair is allowed only for the exact
same role, method, and URL within one run. The existing SSRF, DNS, and
dial-time IP validation therefore apply unchanged to every new request.

### 5.3 Request budget: this design should add one

Audit §5.6 is correct that today's only ceiling is implicit: 10,000 resources
× 2 requests = 20,000 resource requests, plus four auth probes. Three samples
per identity raise the worst case to 60,000 resource requests. That is large
enough that leaving it implicit is no longer acceptable.

Proposed additive option:

- `Checker.Options.MaxResourceRequests` (new optional field, zero means
  "default").
- CLI flag `--idor-max-requests` (optional; existing invocations unchanged).
- The budget counts **resource requests only**: manifest requests, samples,
  and control fetches. The four authentication probes are reported separately
  and are not charged to it.
- The default is `min(planned, 20000)`, where the planned upper bound is
  `2 × R + 4 × G` (`R` = resources, `G` = GET resources eligible for
  sampling). The 20,000 figure is not invented for this design: it is the
  implicit ceiling documented in audit §5.6 (10,000 resources × 2 requests).
  Using it as the default means sampling cannot silently triple the existing
  worst-case request count. A small manifest is never truncated because its
  planned cost is below 20,000. A large manifest spends the same 20,000
  requests it could spend today, but some later resources receive only a
  conservative `inconclusive` instead of full sampling; the summary makes this
  visible, and an operator who accepts 60,000 requests can raise the cap
  explicitly. This is a safety/coverage tradeoff, stated rather than hidden.
- Before each resource, compute its planned cost. If the remaining budget is
  less than the full planned cost but at least two, fetch the baseline pair,
  set `noise_floor_relation=not_sampled`, and force any body-difference
  outcome to `inconclusive` (`budget_exhausted`) while still allowing
  status-only outcomes (`access_denied`, `owner_access_observed`). If fewer
  than two requests remain, emit `inconclusive` with zero requests.
- If a control must be fetched early for the current resource, reserve the
  current resource's baseline cost first. If control plus baseline does not
  fit, use an already cached control or skip the current resource; do not
  spend the remaining budget on a control and then leave the requested
  resource unrequested.
- On budget exhaustion, remaining resources are marked
  `inconclusive` (`budget_exhausted`) and summary fields
  `RequestsPlanned`, `RequestsSent`, and `ResourcesSkippedByBudget` make the
  truncation visible. The run does not fail open into `suspected`.

Redirect hops are not counted by this logical-request budget because
`crawler.Client` hides them. They remain bounded by the existing
`MaxRedirects` and scope check. Counting every hop would require a transport
level counter, which is a separate architectural change; this design records
that limitation rather than pretending the budget is a packet count. A
per-request audit log is also out of scope; the summary counters make the
budget visible without adding a new logging surface that could capture URLs or
headers.

### 5.4 Request cost summary

| Configuration | Resource requests |
| --- | --- |
| One GET resource, 3 samples per identity, no separate control | 6 |
| One HEAD/OPTIONS resource | 2 (unchanged; no sampling) |
| One GET resource with explicit control marked in the manifest | 6 (control pair is one of the resource's own pairs) |
| One GET resource plus one added control resource | 6 + 2 = 8 |
| 10,000 GET resources | 60,000 worst case; default budget 20,000, so later resources become `inconclusive` unless the operator raises it |
| Any resource when auth is indeterminate | 0 |

The `Summary.Comparisons` meaning stays correct: it counts resources whose
baseline owner and comparison fetches were attempted. Sampled requests do not
increase `Comparisons`. `Summary.Evaluated` continues to count every
classified resource.

## 6. Test plan

All fixtures are deterministic `httptest` servers. No live internet, no
sleeps, no real sites. Counters on the fixture assert exact request counts.

### 6.1 Noise floor

| Test | Fixture | Assertion |
| --- | --- | --- |
| `TestNoiseFloorMasksPerRequestNonce` | Owner-only JSON/HTML page with a random nonce and timestamp on every request; both identities receive the same page otherwise | Nonce is volatile within each identity, stable cross-identity difference is zero; result is not `suspected`; `noise_floor_relation=within_noise` |
| `TestNoiseFloorStableOwnerDifference` | Owner gets stable `{"account":"alice"}`; comparison gets stable `{"account":"bob"}`; a discriminating control pair exists | Self distance 0, cross difference stable; `suspected` with `control_status=supported` |
| `TestNoiseFloorDynamicContentMasksRealSignal` | Owner gets account content plus a varying number, order, and length of ad blocks; comparison gets a login/soft-denial page plus the same unstable ad blocks, so structural self-distance is larger than the real signal | Self distances are large and overlap cross distances; **must** be `inconclusive` (`noise_floor_overlap`), never `suspected`; this is the explicit "design does not eliminate ambiguity" fixture |
| `TestNoiseFloorLayoutInstability` | Owner page alternates two layouts between samples | `inconclusive` (`sampling_unstable`), no classification from a partial sample set |
| `TestNoiseFloorTruncatedSample` | Body larger than 256 KiB | `inconclusive` (`body_cap_exceeded`); all sample reads stay capped |
| `TestNoiseFloorExactRequestCount` | One GET resource | Exactly six resource requests; `Comparisons=1`, `Evaluated=1`, `RequestsSent=6` |

### 6.2 Control pair

| Test | Fixture | Assertion |
| --- | --- | --- |
| `TestControlContradictsOwnerClaim` | Manifest says A owns R; A gets 403 on R, B gets 200; A-owned and B-owned controls behave normally | `inconclusive` (`owner_claim_contradicted`), never `suspected`; this is the reverse-direction check |
| `TestDirectReversalWithoutControls` | No usable controls; A gets 403 on R, B gets 200 | `inconclusive` (`owner_claim_contradicted`); the direct check needs no control page |
| `TestControlSupportsCrossAccess` | A-owned control: A owner-like, B non-owner-like; B-owned control: B owner-like, A non-owner-like; R stable and different, B sees owner-like view | `suspected` with `control_status=supported` |
| `TestControlSoftDenialIsNotPublic` | Both identities receive an identical 200 login page on R; controls are discriminating | `inconclusive` (`no_access_observed`), not `public/shared`; covers audit §5.5 false-negative mode |
| `TestControlNotEnforcedAllowsPublic` | Both identities access both controls and R identically | `public/shared` with `control_status=not_enforced`; preserves the legitimate public case |
| `TestControlNotEnforcedDoesNotSuspectDifference` | Both identities access both controls; R bodies differ stably | `inconclusive` (`no_ownership_control`), not `suspected`; no ownership direction is observable |
| `TestControlUnavailableStillReportsStableDifference` | No opposite-owner resource; R stable and different | `suspected` with `control_status=unavailable`, `control_reason=missing`, and `confidence=low`; does not silently upgrade to medium |
| `TestControlBothLoginIsNotSuspected` | Both identities receive login/denial pages on the controls, and R differs stably | `inconclusive` (`control_authentication_suspect`), not `suspected`; covers session drift |
| `TestControlExplicitMarking` | One GET resource marked `"control": true` | Control source is `explicit`; old manifest without the field parses and uses implicit/no control |
| `TestControlHeadRejected` | A HEAD resource marked `"control": true` | `ErrInvalidManifest`; zero requests |
| `TestControlRequestReuse` | Control resource also appears in the manifest | Total requests are unchanged by control use (cached pair reused exactly once) |
| `TestControlScopeEnforced` | Control URL redirects out of scope | No out-of-scope request; control becomes `unavailable`, not a crash or a finding |

### 6.3 Horizontal versus vertical

| Test | Fixture | Assertion |
| --- | --- | --- |
| `TestVerticalClassification` | Resource with `"owner_privilege":"elevated"` and the stable cross-access fixture | `vertical_privilege_escalation_suspected`; `access_direction=vertical`; same status/severity/confidence as horizontal |
| `TestHorizontalDefault` | Same fixture without the field | `cross_identity_access_suspected`; `access_direction=horizontal`; existing output preserved |
| `TestOwnerPrivilegePeer` | Explicit `"peer"` | Same as absent |
| `TestOwnerPrivilegeInvalid` | `"owner_privilege":"admin"` or a number | `ErrInvalidManifest`; no requests |
| `TestOldManifestStillParses` | Exact pre-change manifest JSON | Parses and runs; no required field added |
| `TestVerticalContradictedControl` | Elevated owner but reversed control direction | `inconclusive`; vertical label is never emitted without direction support |

### 6.4 Budget and invariants

| Test | Fixture | Assertion |
| --- | --- | --- |
| `TestBudgetExhaustedSkipsRemaining` | Two resources, budget 2 | First resource baseline only, second zero requests; second is `inconclusive` (`budget_exhausted`); summary counts are exact |
| `TestBudgetAllowsStatusOnlyOutcome` | Budget covers only the baseline pair; owner 200, comparison 403 | `access_denied` is still reported; no body-difference finding |
| `TestBudgetDefaultSmallManifestIsPlannedCost` | Two GET resources | `RequestsPlanned=12`; zero skipped; no silent truncation |
| `TestBudgetDefaultLargeManifestCapsAtLegacyCeiling` | Budget planner for 10,000 GET resources, no network | Planned is 60,000, default cap is 20,000, and the difference is reported; no request is sent by the unit test |
| `TestAuthProbesNotCharged` | Indeterminate auth | Zero resources requests; budget remains untouched; states reported |
| `TestSamplingUsesSharedTransport` | Fixture counts requests per identity and rejects a sample without its cookie/header | Every sample carries the correct identity; no cross-role reuse |
| `TestFindingHasNoBodyOrSecrets` | Findings from all fixtures | Details contain no body, query value, cookie, auth header, or raw manifest id |

Existing tests will need expectation updates, not semantic rewrites:
`TestCompareClassificationsAndIsolation` currently asserts five comparisons
and exact request counts; sampling and the conditional public/shared rule will
change those counts and may turn the identical-body case into `inconclusive`.
The test should be updated to assert the new request count and the new
conservative outcome. No existing test should be deleted to make the design
pass.

## 7. Confidence and partial versions

### 7.1 Most confident: vertical/horizontal schema

The optional `owner_privilege` field is the lowest-risk mechanism. It is one
enum, one optional field, one new classification value, no new request, no
statistical assumption, and it leaves every existing manifest byte-for-byte
valid. Its only weakness is semantic: a per-resource owner privilege cannot
express a general role hierarchy, and it only distinguishes the direction of
the gap for the declared owner. That is an acceptable smallest step.

### 7.2 Medium confidence: control pair

The **reverse-direction check** ("owner denied, comparison succeeds") is exact,
cheap, and needs no heuristics; I am confident in that part. The broader
"owner-like vs non-owner-like" signature is less certain because it depends on
login/denial markers and cross-resource shape comparison, and a soft error page
with none of those markers can still look like an owner page. The design
therefore uses controls mainly to **falsify** a claim, not to prove one:
`contradicted` suppresses findings, `supported` raises evidence, and
`unavailable` leaves the conservative noise-floor result in place with lower
confidence.

### 7.3 Least confident: noise floor

This is the hardest mechanism and the one most likely to need a real
architectural decision. Three samples per identity is a lower bound, not a
guarantee. If an ad rotates every five requests, or a nonce changes only on
some page loads, three samples can produce an artificially low self-distance
and a false `suspected`. Canonicalization also cannot distinguish a legitimate
account-name difference from a dynamic per-user greeting without parsing
semantics the tool does not have.

The smallest safe partial version, if full sampling is judged too expensive:

- Sample only `GET` responses that are `2xx`, non-empty, untruncated, and whose
  content type is JSON or simple HTML.
- Use **N = 2** per identity (one extra request per identity, two extra per
  resource) with a strict rule: if the two same-identity samples are not
  byte-identical after the volatile mask, return `inconclusive
  (sampling_limited)`. This cannot produce a false `suspected` from a page that
  varies within an identity, but it will miss real differences on noisy pages.
- Keep the control check independent; it costs zero extra requests when
  reusing manifest resources.
- Never claim that the mechanism eliminates ambiguity. The audit's dynamic
  content fixture must remain `inconclusive` under both N = 2 and N = 3.

At the default 20,000 request cap, a 10,000-resource GET manifest cannot give
every resource the full N = 3 treatment; later resources either get a baseline
pair with a conservative `inconclusive` body result (if budget remains) or zero
requests once the cap is exhausted. That is the smallest safe partial behavior,
not a claim that every resource receives a noise floor. If the operator raises
the cap to 60,000, full sampling is possible but the run is correspondingly
larger.

If the product requires stronger statistical confidence than this, that is a
separate decision about active-mode request budgets and sampling design, not
something this document should smuggle in as a threshold.

### 7.4 Separate confidence tier: HTML region extraction

The HTML region-extraction heuristic in §2.2 is a separate confidence tier
from the three above because it feeds both the noise-floor comparison and the
control signature. I rate it **medium** when a semantic landmark is present,
and **low** when the whole-body fallback is used. The rating is conditional on
page structure rather than a fixed position in the ranking, so it does not
change the §7.3 assessment. It adds no requests and no new classification; it
only changes what part of an already-fetched body is compared.

The known failure mode is a page with no semantic HTML5 landmarks and no
single clearly-largest content block. On such a page the "main region" is
ambiguous: choosing a block by position can select navigation, an ad column,
or a different partial view, and two same-identity samples can then look
different for reasons unrelated to identity. A wrong region can also hide the
real resource content, producing a false `inconclusive` or a misleading
control signature.

The safe fallback is explicit: when no landmark is found and no block is
clearly dominant, treat the **entire body** as the content region rather than
guessing. The heuristic then degrades to "compare everything" instead of
silently picking a wrong region. That fallback is noisier and is rated low
confidence; it may increase self-distance and push results toward
`inconclusive`, but it does not invent a region, a threshold, or a finding.
This is the same failure posture as the noise floor: when the design cannot
identify the comparable region reliably, it must widen the comparison and
accept a more conservative outcome, not narrow it on a guess.

## 8. Summary of additive changes

| Change | Required? | Backward compatible? | New requests |
| --- | --- | --- | --- |
| Sample count N = 3 for eligible GET resources | Yes for the noise floor | Old manifests still parse; request count increases | +4 per eligible GET resource |
| `control` boolean per resource | Optional | Yes; absent means implicit witness/no control | 0 (reuses resource pair) |
| `owner_privilege` enum per resource | Optional | Yes; absent means peer/horizontal | 0 |
| New `vertical_privilege_escalation_suspected` classification | Only for opted-in manifests | Additive enum; old output unchanged | 0 |
| `MaxResourceRequests` / `--idor-max-requests` | Yes, because of sampling | Optional; zero means `min(planned, 20000)` | 0 (cap, not a request) |
| New `Evidence.Details` strings | Yes | Additive; report schema unchanged | 0 |

No response body, URL query value, cookie, auth header, password, session id,
or raw manifest id is added to terminal output, logs, findings, or reports.
All new requests continue through the one hardened transport and scope check.
