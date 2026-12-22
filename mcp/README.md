# unkn0wnc2-mcp

A stdio [Model Context Protocol](https://modelcontextprotocol.io) server for Archon, the Unkn0wnC2 controller. It exposes Archon operations as MCP tools so an agent can list beacons and tasks, send commands and BOFs, and read results through a scoped API token.

Full setup guide, tool reference and client examples: https://github.com/abb3rrant/Unkn0wnC2/wiki/MCP

## Build and run

Built and installed to `/usr/bin/unkn0wnc2-mcp` by `build.sh`, or by hand:

```bash
go build -o unkn0wnc2-mcp ./mcp
```

The server speaks JSON-RPC over stdin/stdout and is launched by the MCP client. Configuration is environment only:

| Variable | Required | Meaning |
|---|---|---|
| `ARCHON_URL` | yes | Archon base URL, e.g. `https://archon.internal:8443` |
| `ARCHON_TOKEN` | yes | API token minted in Archon under Settings -> MCP |
| `ARCHON_CA_CERT` | no | PEM CA/certificate to trust |
| `ARCHON_INSECURE_SKIP_VERIFY` | no | `1` skips TLS verification (stock self-signed cert on a trusted network only) |
| `ARCHON_TIMEOUT_SECS` | no | Per-request timeout, default 30 |

At startup the server calls `GET /api/auth/me` with the token. Archon answers with the token's capabilities, egress level and bound engagement, and the server hides the tools the token cannot use.

## Tools

`whoami`, `list_beacons`, `get_beacon`, `list_tasks`, `get_task`, `get_task_result`, `send_command`, `send_bof`, `set_beacon_domain`, `apply_transport`, `list_listeners`, `get_listener`, `list_http_profiles`, `get_http_profile`, `list_exfil_transfers`, `get_stats`, `get_timeline`.

Each tool needs one token capability (`beacons:read`, `beacons:write`, `tasks:read`, `tasks:write`, `results:read`, `listeners:read`, `listeners:write`, `exfil:read`); `admin` covers all of them.

## Notes

- Stateless REST client: every call carries `Authorization: Bearer <token>`; Archon enforces capabilities, the engagement binding and token revocation on every request.
- `egress=truncated` (the default) caps each tool's text output at 8000 characters and omits `structuredContent` when the output was cut; `full` and `local-only` allow up to 1 MiB per call.
- `send_command` and `send_bof` only queue tasks. Poll `get_task` or `get_task_result` for output.
