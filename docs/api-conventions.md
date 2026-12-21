# Archon API conventions

These rules describe how operator (`/api/...`) endpoints shape their bodies.
They are enforced where it matters by `Archon/api_contract_test.go`, which fails
if an operator GET returns an empty or `null` body.

## Collections

A collection endpoint returns a **JSON array**, never `null`:

```
GET /api/stager/sessions  ->  []
```

Paged collections additionally expose the canonical envelope keys, and keep any
legacy key they already shipped:

```
GET /api/beacons  ->  { "success": true, "data": [...], "beacons": [...],
                        "pagination": { ... } }
```

`data` is the canonical field. `beacons` remains for existing clients and the
web UI; new clients (including the MCP server) should read `data` and `meta` /
`pagination` only.

## Single resources

A single resource returns the object itself:

```
GET /api/operators/{id}  ->  { "id": "...", "username": "..." }
```

## Mutations

Mutations return `{"success": true, ...}` plus any resource identifiers the
caller needs (for example `{"success": true, "token": "..."}`). The one-time
API token value is returned exactly once and never stored in plaintext.

## Errors

Errors use the HTTP status plus a JSON object:

```
{ "success": false, "error": "human readable reason" }
```

Authentication failures are `401`, authorization `403`, validation `400`,
unknown routes `404`. A handler must never answer `200` with `null`.

## Why this exists

The report page crashed on `data.success` because `/api/stager/sessions`
returned `null` for an empty collection. The contract test now walks the
operator surface and fails on any `null` or non-JSON body, so that class of
regression is caught in CI rather than by an operator.
