# Archon MCP package

This package holds the Unkn0wnC2 MCP (Model Context Protocol) tool registry and JSON-RPC handling. It is used in two places so the transports cannot drift:

- **Hosted endpoint**: Archon mounts it on `POST /mcp` (Streamable HTTP, stateless) when the endpoint is enabled under Settings -> MCP. See `../mcp_hosted.go` in the main package.
- **Stdio binary**: `../cmd/unkn0wnc2-mcp` serves the same tools over stdin/stdout for agents that cannot reach Archon over the network.

Full setup guide, security model, client configs and tool reference: https://github.com/abb3rrant/Unkn0wnC2/wiki/MCP

## Layout

| File | Purpose |
|---|---|
| `caller.go` | `Caller` interface (how tools reach Archon), `HTTPCaller` for the stdio binary, `APIError` |
| `server.go` | JSON-RPC dispatch (`initialize`, `ping`, `tools/list`, `tools/call`), capability filtering, egress truncation, stdio serving |
| `tools.go` | The 17 tools: names, argument schemas, required capability, handlers |
| `server_test.go` | Unit tests against a fake Archon (handshake, filtering, errors, truncation, framing) |

## stdio binary

```bash
(cd Archon && go build -o ../unkn0wnc2-mcp ./cmd/unkn0wnc2-mcp)
```

Environment: `ARCHON_URL`, `ARCHON_TOKEN`, optional `ARCHON_CA_CERT`, `ARCHON_INSECURE_SKIP_VERIFY`, `ARCHON_TIMEOUT_SECS`. At startup it calls `GET /api/auth/me` with the token; Archon answers with the token's capabilities, egress level and bound engagement, and the server hides tools the token cannot use.

## Notes

- Both transports authenticate with a scoped API token on every call; Archon enforces capabilities, the engagement binding and token revocation per request.
- `egress=truncated` (the default) caps each tool's text output at 8000 characters and omits `structuredContent` when the output was cut; `full` and `local-only` allow up to 1 MiB per call.
- `send_command` and `send_bof` only queue tasks. Poll `get_task` or `get_task_result` for output.
