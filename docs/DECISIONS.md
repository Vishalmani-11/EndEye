# Decisions

## Misconfig response-metadata capture (2026-12-07)

The passive `misconfig` module needs response metadata that
`observation.Response` did not previously retain: HSTS,
`X-Content-Type-Options`, `Access-Control-Allow-Credentials`, `Server`,
`X-Powered-By`, and the TLS version plus leaf-certificate expiry. Editing the
crawler package and the reporting schemas was out of scope.

Decision: retain those values additively on `observation.Response` and attach
them at the CLI composition root through a `capturingClient` wrapper around the
single hardened crawler client. The wrapper stores only allowlisted metadata,
never bodies, cookies, certificates, keys, or session material, and performs
no I/O of its own.

Consequences:

- No additional requests or TLS handshakes are made; request logs stay
  unchanged.
- The crawler package and reporting formats are untouched.
- Direct crawler users outside the CLI do not get enriched metadata; the
  `misconfig` module then reports only what is available from the retained
  observation.
- `misconfig` is opt-in because it adds server-configuration findings; the
  `all` selector includes it.

## Phone detection for four-part dotted values (2026-12-14)

Four-part dotted numeric strings such as `16.0.5517.1000` are common software
build numbers. The phone detector previously treated them as structural phone
evidence, producing false positives on version/build text.

Decision: an unlabeled four-part dotted value without a leading `+` or
parentheses now requires an explicit phone label; otherwise it is rejected.
Three-part dotted numbers and labeled or `+`/parenthesized values remain
supported. This is intentionally conservative and may miss unlabeled
four-part international numbers such as `1.800.555.0199`.

## Redirect control probe accounting (2026-12-14)

A single marker reflection can be coincidental, so the active redirect check
now sends one control probe with a distinct second marker before it emits a
`validated` finding. A control-stage candidate consumes two of `MaxRequests`.
Budget exhaustion before the control probe, a control-probe error, a
non-observed control redirect, or a control destination that does not contain
the second marker (or still contains the first) leaves the passive finding
untouched and records the candidate as `Inconclusive`.

Decision: add `Result.CouldNotConfirm` as a subset of `Inconclusive` rather
than counting control failures in `Failed`. `Failed` remains reserved for a
first request that could not be built or a first probe that errored, so
operators can distinguish "could not test" from "tested but the single-marker
signal did not hold up". `Probes` reports every actual probe attempt,
including control probes; `ControlProbes` is the control subset.

