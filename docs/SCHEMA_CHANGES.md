# Report schema changes

## M3.8 Step 6: endpoint inventory

`schema_version` remains **`1.0`**. No existing JSON key, HTML section, TXT
section, or report test/golden changes when an endpoint inventory is not
supplied. The addition is additive and optional, so an old consumer that
decodes the previous report struct with `encoding/json` simply ignores it.

### JSON

A new optional top-level key `endpoint_inventory` is emitted only when the
inventory is supplied. It carries `"format": 1` inside the section so consumers
can version the section independently of `schema_version`.

```json
{
  "endpoint_inventory": {
    "format": 1,
    "summary": {
      "endpoints": 10,
      "pages": 3,
      "forms": 0,
      "js_derived": 7,
      "client_routes": 1,
      "websockets": 0,
      "partial_routes": 1,
      "query_param_names": 2,
      "leads": 6,
      "external_references": 2,
      "vendor_skipped": 1,
      "static_assets_not_listed": 0,
      "unattached_findings": 0
    },
    "rows": [
      {
        "method": "GET (default)",
        "method_provenance": "default",
        "kind": "api-call",
        "inferred": true,
        "endpoint": "https://app.example.test/api/search",
        "sources": [
          {"type": "js:fetch", "file": "https://app.example.test/app.js", "line": 6, "inline": false}
        ],
        "parameters": ["lang", "q"],
        "leads": [
          {"category": "xss-candidate", "basis": "param", "name": "lang", "reason": "..."}
        ],
        "findings": [
          {"id": "fnd_...", "module": "xss"}
        ]
      }
    ],
    "external_hosts": ["cdn.example.net"],
    "truncated": false,
    "total_rows": 10
  }
}
```

Rules:

- `method` is the display form (`GET (default)`, `?`, `route`, `WS`).
  `method_provenance` is `observed`, `default`, or `unknown`.
- `kind` is the endpoint classification. Observed pages and form actions whose
  stored kind is empty are reported as `page` and `form-action`, matching the
  summary counters.
- `endpoint` keeps its origin and path, removes query **values**, uses the raw
  pattern for placeholder routes, and uses `#/...` for client routes.
- `sources` contains every full source, including file and line. Source file
  URLs keep origin and path but lose query and fragment values.
- `parameters` contains names only.
- `leads` are investigation leads, not findings. They never appear inside the
  top-level `findings` array.
- `findings` contains finding IDs and modules; join an ID to the top-level
  finding object for full details.
- `external_hosts` contains host names only. No path or query is emitted.
- Rows are capped at `maxReportEndpointRows` (10000). Above the cap, `rows`
  keeps the first 10000, `truncated` is `true`, and `total_rows` records the
  uncapped count.

### HTML

The HTML report adds one `Endpoint inventory` section before the findings
section. It contains a summary table, an endpoint table (METHOD, ENDPOINT,
SOURCES, PARAMETERS, INVESTIGATION LEADS, FINDINGS), a legend, and a
horizontally scrollable table container. All dynamic values use the existing
escaping helper; the section emits no scripts, links, or external resources.

### TXT

The TXT report adds the same `ENDPOINT INVENTORY` section before the individual
findings. The CLI writes it when `-O` ends in `.txt` (case-insensitive), using
the same atomic 0600 writer as the JSON and HTML reports.
