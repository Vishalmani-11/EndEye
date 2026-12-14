# EndEye Scoring Model (M3 Passive Intelligence)

This document is the human-readable companion to the single table in
`internal/findings/scoring.go`. Analyzers classify an observation with an
`Indicator` and call `findings.RuleFor`/`findings.ApplyRule`; they must not
hardcode status, severity, or confidence. A table-driven test
(`internal/findings/scoring_test.go`) validates every row.

## The three independent axes

| Axis | Meaning | Values |
| --- | --- | --- |
| Status | Verification progress | `discovered`, `suspected`, `potential`, `validated`, `inconclusive`, `not_applicable` |
| Severity | Potential impact if the issue were real | `informational`, `low`, `medium`, `high`, `critical` |
| Confidence | Strength of the supporting evidence | `low`, `medium`, `high` |

They are independent. A high-confidence observation does not raise severity,
and a low-confidence observation does not lower it. Passive analyzers may emit
only `discovered`, `suspected`, `potential`, `inconclusive`, and
`not_applicable`; `validated` is reserved for controlled active checks and is
rejected by the analysis engine during passive runs.

## Observation versus finding

Facts that are not security issues are recorded as endpoint observations, not
findings. The table marks these with **Observation**. They still carry the
evidence that produced them, but they do not affect the finding count or the
CLI exit code.

## Scoring table

| Indicator | Status | Severity | Confidence | Result |
| --- | --- | --- | --- | --- |
| `xss.reflection.unencoded` | potential | medium | medium | Finding |
| `xss.reflection.rcdata_unencoded` | potential | medium | medium | Finding |
| `xss.reflection.unencoded_unattributed` | potential | medium | low | Finding |
| `xss.reflection.rcdata_unattributed` | potential | medium | low | Finding |
| `xss.reflection.encoded_neutralized` | discovered | informational | low | Observation |
| `xss.reflection.short_or_common` | discovered | informational | low | Observation |
| `xss.dom.sink_only` | discovered | informational | low | Finding |
| `xss.dom.source_sink_flow` | suspected | medium | medium | Finding |
| `xss.dom.source_sink_same_file` | suspected | low | low | Finding |
| `xss.dom.source_eval` | suspected | medium | medium | Finding |
| `xss.stored.lead` | suspected | medium | low | Finding |
| `xss.stored.edit_endpoint_only` | discovered | informational | low | Observation |
| `csrf.state_changing.no_token.authenticated` | suspected | medium | low | Finding |
| `csrf.state_changing.no_token.unauthenticated` | suspected | low | low | Finding |
| `csrf.login_form.no_token` | suspected | low | low | Finding |
| `csrf.token.present` | discovered | informational | medium | Observation |
| `csrf.cookie.session.no_samesite` | discovered | informational | medium | Finding |
| `csrf.cookie.samesite_none_secure` | discovered | low | medium | Finding |
| `csrf.cookie.samesite_none_insecure` | discovered | low | medium | Finding |
| `csrf.get_form` | discovered | informational | low | Observation |
| `csrf.get_form.state_changing` | suspected | medium | low | Finding |
| `csrf.non_state_changing` | discovered | informational | low | Observation |
| `redirect.parameter_only` | discovered | informational | low | Finding |
| `redirect.observed.same_origin` | discovered | informational | medium | Observation |
| `redirect.observed.external` | potential | low | medium | Finding |
| `redirect.observed.external_auth_flow` | potential | medium | medium | Finding |
| `redirect.non_http_scheme` | suspected | low | low | Finding |
| `redirect.client_side.tainted` | suspected | medium | low | Finding |
| `redirect.unrelated_url_parameter` | discovered | informational | low | Observation |
| `redirect.missing_location` | inconclusive | informational | low | Observation |
| `redirect.unusual_destination` | suspected | low | low | Finding |
| `gdpr.privacy_policy` | discovered | informational | medium | Finding |
| `gdpr.cookie_policy` | discovered | informational | medium | Finding |
| `gdpr.consent_interface` | discovered | informational | medium | Finding |
| `gdpr.no_indicators` | potential | low | low | Finding |
| `gdpr.ad_cookie.before_consent` | potential | low | low | Finding |
| `gdpr.ambiguous_text` | inconclusive | informational | low | Finding |
| `pii.email.public_contact` | discovered | informational | low | Observation |
| `pii.records.api_many` | potential | medium | medium | Finding |
| `pii.email.observed` | discovered | informational | low | Finding |
| `pii.card.with_context` | potential | high | medium | Finding |
| `pii.card.without_context` | discovered | low | low | Finding |
| `pii.phone.with_context` | discovered | low | medium | Finding |
| `pii.government_id` | potential | high | medium | Finding |
| `pii.financial_identifier` | potential | high | medium | Finding |
| `pii.suppressed` | discovered | informational | low | Observation |
| `misconfig.csp.missing` | discovered | informational | high | Finding |
| `misconfig.x_frame_options.missing` | discovered | low | high | Finding |
| `misconfig.x_content_type_options.missing` | discovered | low | high | Finding |
| `misconfig.hsts.missing` | discovered | low | high | Finding |
| `misconfig.hsts.weak_max_age` | discovered | low | high | Finding |
| `misconfig.cors.wildcard_credentials` | potential | medium | high | Finding |
| `misconfig.cors.wildcard` | discovered | informational | high | Finding |
| `misconfig.verbose_error` | potential | medium | medium | Finding |
| `misconfig.outdated_banner` | discovered | low | high | Finding |
| `misconfig.directory_listing` | potential | medium | high | Finding |
| `misconfig.tls.certificate_expiring` | discovered | medium | high | Finding |
| `misconfig.tls.version_old` | discovered | low | high | Finding |

The government-identifier and financial-identifier rows are additional
conservative indicators permitted by the module rules ("other identifiers:
only with checksum or strong context"). The remaining rows implement the M3
table exactly.

## IDOR privilege-direction classifications

The IDOR classifier in `internal/idor` owns its own classification values.
They use the same status, severity, and confidence axes but are not
`findings.Indicator` rows in the passive scoring table.

| Classification | Status | Severity | Confidence | Result |
| --- | --- | --- | --- | --- |
| `cross_identity_access_suspected` | suspected | high | medium | Finding (horizontal) |
| `vertical_privilege_escalation_suspected` | suspected | high | medium (provisional) | Finding (vertical) |

`cross_identity_access_suspected` is the existing horizontal result. It is
emitted with `access_direction=horizontal`. The vertical row is added only
when the manifest marks the resource's declared owner as
`owner_privilege: "elevated"` and the same cross-identity preconditions hold:
both identities authenticated, both responses successful, GET, non-empty and
untruncated bodies, a stable body difference, and no owner-denied /
comparison-success direction contradiction. Neither classification is
`validated`; both remain indicators requiring human review.

Confidence calibration is **provisional** pending the control-pair mechanism
described in `docs/M4_STEP2_DESIGN.md` §3. This implementation uses a single
`medium` confidence for the vertical row. When control-pair validation lands,
the value must become `medium` when a supporting control is available and
`low` when the control is unavailable or partial; a contradicted direction
must force `inconclusive` rather than a vertical finding.

## PII context, boundaries, and masking

The passive PII analyzer reports only one literal candidate per finding. The
masked `sample` and the value shown by the explicit `--show-pii` terminal flag
must come from the same substring; a mask never confirms a value it did not
detect.

- **Email.** The value is one contiguous RFC-reasonable token. The detector
  never joins a local part to a domain across whitespace, HTML tags, or
  unrelated text. Numeric-only local parts (for example a copyright year) and
  URL userinfo (`https://2026@example.com/`) are not emails. Public contact
  addresses remain suppressed as before.
- **Phone.** The value keeps its original formatting. A leading international
  `+` prefix, a parenthesized country/area code, or grouped digits separated by
  space, hyphen, or dot is structural phone evidence. Four-part dotted values
  without a `+` prefix or parentheses require a phone label; unlabeled values
  such as `16.0.5517.1000` are treated as software build numbers and rejected.
  A bare digit run is reported only when a phone label (`phone`,
  `telephone`, `tel`, `mobile`, `cell`, `call`, `whatsapp`, `fax`, `hotline`,
  `dial`) is on the same line immediately before it; unlabeled bare runs,
  year-led concatenations, and identifiers are rejected. The phone mask
  preserves the value's length and punctuation, keeps the country prefix
  visible, and reveals only the final two digits (for example
  `+(91) ***** ***43` for `+(91) 91508 70543`). The existing
  `pii.phone.with_context` row covers both explicit labels and structural
  formatting.
- **Card.** A Luhn-valid digit run is not by itself a payment card. The analyzer
  requires a whole-word payment keyword (`card`, `credit`, `debit`, `payment`,
  `visa`, `mastercard`, `amex`, `american express`, `cvv`, `cvc`, `expiry`,
  `expiration`, `checkout`, `billing`, `cardholder`, and common labels such as
  `card number`) on the same line before the number and after the previous card
  on that line. Price, SKU, order, and product identifiers without that context
  are not reported, and substrings such as `company` (`pan`) or `cardboard`
  (`card`) do not count. The `pii.card.without_context` scoring row remains for
  schema compatibility, but the passive PII analyzer does not emit it by
  default. The card mask preserves separators and length and reveals only the
  final four digits.

## Misconfiguration indicators

The `misconfig` module reads only response metadata and bodies already fetched
by the crawler. It sends no requests, follows no new links, and opens no second
TLS connection.

- Header checks run once per distinct origin. CSP absence is informational;
  missing framing protection, missing `X-Content-Type-Options: nosniff`,
  missing HSTS on HTTPS, and HSTS `max-age` missing or below 15768000 seconds
  are low. A present HSTS header without a parseable `max-age` is treated as
  zero and reported with the observed raw value.
- `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials:
  true` is potential/medium; the wildcard alone is informational. The invalid
  credentialed combination is an observed configuration signal, not proof of
  cross-origin access.
- Verbose error findings use `potential/medium/medium` for HTTP 500 responses
  or recognized framework/debug signatures. Evidence stores only the matched
  signature line, never the full body.
- End-of-life banner patterns cover Apache 2.2.x and 2.4.0-2.4.6, nginx
  1.0-1.9, and PHP 5.x and 7.0-7.2. The evidence states that specific CVE
  applicability was not checked.
- Directory-index findings require an `Index of /` title or autoindex heading
  plus a parent-directory link.
- TLS checks use the version and leaf-certificate expiry from the existing
  connection. Expiry within 30 days (or already expired) is
  `discovered/medium/high`; a negotiated version below TLS 1.2 is
  `discovered/low/high`.

Findings are deduplicated per origin and check type. Every row is an indicator
for human review; none claims exploitability, and header absence alone does
not establish a vulnerability.

## XSS RCDATA reflection

A reflection inside `<title>` or `<textarea>` uses the
`xss.reflection.rcdata_unencoded` row. Its observed text states that breaking
out of RCDATA requires the matching closing tag (`</title>` or `</textarea>`).
Status, severity, and confidence match the general unencoded-reflection row.
When the same text also appears in the same RCDATA context in a comparison
response, the `xss.reflection.rcdata_unattributed` row is used instead.

## XSS reflection attribution

A reflected value is attributed to its query parameter only when comparison
responses support that. The analyzer uses response bodies already retained by
the crawler in `core.ScanInput.Observations`; it never sends an extra request
and never follows a redirect or inferred endpoint.

For page `P`, parameter `X`, and value `V`, the analyzer looks for other
retained GET responses on the same normalized scheme, host, and path whose `X`
is absent or different. Paths are compared after cleaning trailing slashes and
dot segments. The comparison set includes the bare path and other query
variants.

| Comparison result | Indicator | Confidence | Evidence note |
| --- | --- | --- | --- |
| `V` appears in the same HTML context in a comparison response | `xss.reflection.unencoded_unattributed` or `xss.reflection.rcdata_unattributed` | one level lower (`medium` to `low`, never below `low`) | `attribution not established: the same text appears when the parameter is absent or different` |
| A comparison response exists and `V` does not appear in that context | existing row (`xss.reflection.unencoded` or `xss.reflection.rcdata_unencoded`) | unchanged | `attribution supported by a crawled response without this value` |
| No comparison response was retained | existing row | unchanged | `attribution not compared: no response without this value was crawled` |

For `not_established`, the note is also recorded in `cannot_conclude`. The
finding is still emitted: the comparison weakens attribution, it does not prove
the reflection is safe. An encoded reflection and a short or common value stay
observation-only regardless of comparison results.

The two lowered-confidence indicators are separate scoring rows so the
adjustment is visible in the table and covered by table-driven tests. Status,
severity, title, and remediation are otherwise identical to the base row.

## XSS DOM minified and vendor cap

Minified and known-library scripts are inventoried but not traced as data
flows. `javascript.File.Minified` is true when the URL path contains `.min.`,
any source line is longer than 1000 bytes, or the source is at least 4096 bytes
with at most 3 lines. Vendor detection is unchanged.

For a file with `Vendor` or `Minified` true, the XSS analyzer never emits
`xss.dom.source_eval` or `xss.dom.source_sink_flow`. When the file contains both
a browser-controlled source and a DOM sink, it emits at most one
`xss.dom.source_sink_same_file` finding at the existing suspected / low / low
level. The evidence states that flow could not be established because the code
is minified or a known library; the same-file scoring row records the same
reason. This prevents a medium finding from a "same statement" match on
minified or library code.

## CSRF state-changing indicators

The CSRF analyzer derives state-changing evidence only from the form itself,
never from the host, port, query string, or unrelated page content.

- **GET forms** use only field names, and only action verbs: `delete`,
  `remove`, `update`, `modify`, `edit`, `save`, `create`, `add`, `transfer`,
  `cancel`, `refund`, `reset`, `approve`, `reject`, `revoke`, `grant`,
  `assign`, `purge`, `destroy`, `restore`, `archive`, `publish`, `subscribe`,
  `unsubscribe`, `activate`, `deactivate`, `enable`, `disable`, `confirm`,
  `invite`, `checkout`, `pay`. Nouns such as `email`, `username`, `account`,
  `profile`, `password`, `order`, or `settings` never make a GET form
  state-changing by themselves, and a GET action path is never evidence. A GET
  form with no qualifying indicator is recorded as an observation, not a
  finding.
- **POST, PUT, PATCH, and DELETE forms** use the existing keyword list in field
  names and whole-word matches in action path segments. Path segments are split
  on `/`, `-`, `_`, `.`, and `,`; numeric segments, UUIDs, and
  `{placeholder}` segments are ignored, as are the host, port, and query.
- Evidence detail `state_indicators` records each indicator with its source,
  for example `edit(path), email(field)`, sorted by keyword and then source.
  The `observed` text states whether the indicators came from field names, the
  action path, or both.
- Login, search, and logout classification and token recognition are unchanged.

The GDPR `no_indicators` finding is deliberately conservative: it requires at
least three distinct successfully fetched HTML pages and no privacy-policy,
cookie-policy, consent-interface, ambiguous-text, or tracking-cookie signal.
Smaller crawls produce no no-indicator finding because the absence of evidence
would not be meaningful.

## Evidence contract

Every finding carries the existing `findings.Evidence` structure with these
consistently labeled sections:

- `detection_method`: how the observation was made.
- `source_url`: the already-redacted page or script URL.
- `location`: parameter, form, header, or `file:line`.
- `observed`: the fact that was actually seen.
- `cannot_conclude`: what passive evidence cannot establish.
- `finding_type`: the stable indicator string used in the deterministic ID.

Module-specific details may be added alongside these keys. Raw response
bodies, cookie values, tokens, and unmasked PII are never stored.

## Deterministic identity and dedupe

A finding ID is SHA-256 over:

```
module + normalized URL + method + parameter + evidence location + finding type
```

Repeated observations of the same type at the same location merge into one
finding. Different vulnerability types on the same endpoint remain separate.
The human-readable title is not part of the identity.

## Remediation

Each scoring row supplies a specific title; analyzers supply remediation text
that names the affected control (output encoding, token validation, redirect
allowlisting, consent gating, or data minimization). Generic remediation is a
defect.

## Color mapping

Color is presentation only and never replaces the printed label.

| Dimension | Value | Basic ANSI | 256-color | Truecolor |
| --- | --- | --- | --- | --- |
| Status | potential | bright yellow (93) | bright yellow | bright yellow |
| Status | suspected | yellow fallback (33) | orange 208 | `#FF8C00` |
| Status | discovered | blue (34) | blue | blue |
| Status | validated | green (32) | green | green |
| Status | inconclusive / not_applicable | gray (90) | gray | gray |
| Severity | critical | bright red (91) | bright red | bright red |
| Severity | high | yellow fallback (33) | orange 208 | `#FF8C00` |
| Severity | medium | bright yellow (93) | bright yellow | bright yellow |
| Severity | low | blue (34) | blue | blue |
| Severity | informational | gray (90) | gray | gray |
| Confidence | low | gray (90) | gray | gray |
| Confidence | medium | bright yellow (93) | bright yellow | bright yellow |
| Confidence | high | green (32) | green | green |

Unknown values are printed without color and sanitized. `--no-color`,
`NO_COLOR` (any value), `TERM=dumb`, and non-TTY output emit zero ESC bytes.
