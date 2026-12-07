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
