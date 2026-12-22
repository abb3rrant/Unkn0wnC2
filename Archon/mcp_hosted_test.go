package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// mcpCall posts one JSON-RPC message to the hosted MCP endpoint from remoteAddr.
func mcpCall(router http.Handler, token, remoteAddr, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.RemoteAddr = remoteAddr
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func decodeJSONRPC(t *testing.T, w *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()
	var out map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("invalid JSON-RPC (%d): %s", w.Code, w.Body.String())
	}
	return out
}

// toolErrorText extracts whether a tools/call response is an MCP tool error,
// and its text.
func toolErrorText(t *testing.T, resp map[string]interface{}) (string, bool) {
	t.Helper()
	res, ok := resp["result"].(map[string]interface{})
	if !ok {
		t.Fatalf("no result in %v", resp)
	}
	content, _ := res["content"].([]interface{})
	if len(content) == 0 {
		t.Fatalf("no content in %v", res)
	}
	first, _ := content[0].(map[string]interface{})
	isErr, _ := res["isError"].(bool)
	text, _ := first["text"].(string)
	return text, isErr
}

func TestMCPHTTPEndpointGatingHandshakeAndScoping(t *testing.T) {
	f, cleanup := setupEngagementScope(t)
	defer cleanup()
	exp := time.Now().Add(time.Hour).Unix()
	if err := f.db.CreateAPISession("mcp-http-sess", "eng-alice", "mcp-http-jti", "hash", "mcp-http",
		[]string{"beacons:read", "tasks:read", "results:read"}, "truncated", "red-team", exp); err != nil {
		t.Fatal(err)
	}
	readTok := signEngagementTestToken(t, "eng-alice", "alice", "operator", "mcp-http-jti")

	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`
	loopback := "127.0.0.1:43210"
	remote := "203.0.113.9:43210"

	// Disabled by default: 404 before anything else is considered.
	if w := mcpCall(f.router, readTok, loopback, init); w.Code != http.StatusNotFound {
		t.Fatalf("disabled endpoint status=%d want 404 body=%s", w.Code, w.Body.String())
	}
	// Only the admin can flip the switches.
	if w := engagementRequest(f.router, http.MethodPut, "/api/mcp/config", f.memberTok, nil, `{"enabled":true}`); w.Code != http.StatusForbidden {
		t.Fatalf("operator mcp config status=%d want 403", w.Code)
	}
	w := engagementRequest(f.router, http.MethodPut, "/api/mcp/config", f.adminTok, nil, `{"enabled":true}`)
	if w.Code != http.StatusOK {
		t.Fatalf("enable endpoint status=%d body=%s", w.Code, w.Body.String())
	}
	cfg, _ := decodeBody(t, w)["data"].(map[string]interface{})
	if cfg["enabled"] != true || cfg["allow_remote"] != false {
		t.Fatalf("enable result = %v", cfg)
	}

	// Cookie-session credentials cannot open the MCP endpoint.
	if w := mcpCall(f.router, f.adminTok, loopback, init); w.Code != http.StatusUnauthorized {
		t.Fatalf("cookie-session mcp status=%d want 401 body=%s", w.Code, w.Body.String())
	}
	// GET (no SSE offered) and other methods answer 405.
	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	req.RemoteAddr = loopback
	req.Header.Set("Authorization", "Bearer "+readTok)
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /mcp status=%d want 405", rec.Code)
	}

	// Loopback client gets a normal initialize handshake.
	w = mcpCall(f.router, readTok, loopback, init)
	if w.Code != http.StatusOK {
		t.Fatalf("initialize status=%d body=%s", w.Code, w.Body.String())
	}
	resp := decodeJSONRPC(t, w)
	res, _ := resp["result"].(map[string]interface{})
	if res["protocolVersion"] != "2025-06-18" {
		t.Fatalf("protocolVersion = %v", res["protocolVersion"])
	}
	if info, _ := res["serverInfo"].(map[string]interface{}); info["name"] != "unkn0wnc2-mcp" {
		t.Fatalf("serverInfo = %v", res["serverInfo"])
	}

	// Notifications are accepted with 202 and no body.
	w = mcpCall(f.router, readTok, loopback, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if w.Code != http.StatusAccepted || w.Body.Len() != 0 {
		t.Fatalf("notification status=%d body=%q", w.Code, w.Body.String())
	}

	// tools/list is filtered to the token's capabilities.
	w = mcpCall(f.router, readTok, loopback, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	resp = decodeJSONRPC(t, w)
	res, _ = resp["result"].(map[string]interface{})
	tools, _ := res["tools"].([]interface{})
	names := map[string]bool{}
	for _, tv := range tools {
		names[tv.(map[string]interface{})["name"].(string)] = true
	}
	for _, want := range []string{"whoami", "list_beacons", "get_beacon", "get_stats", "get_timeline", "list_tasks", "get_task", "get_task_result"} {
		if !names[want] {
			t.Fatalf("tools/list missing %q for read token: %v", want, names)
		}
	}
	for _, unwanted := range []string{"send_command", "send_bof", "set_beacon_domain", "apply_transport"} {
		if names[unwanted] {
			t.Fatalf("tools/list exposed %q to a read token", unwanted)
		}
	}

	// A tool call runs through the Archon router with the same token: the
	// response only contains the token's engagement.
	w = mcpCall(f.router, readTok, loopback, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_beacons","arguments":{"limit":50}}}`)
	text, isErr := toolErrorText(t, decodeJSONRPC(t, w))
	if isErr {
		t.Fatalf("list_beacons tool error: %s", text)
	}
	if !strings.Contains(text, "beacon-red") || strings.Contains(text, "beacon-blue") {
		t.Fatalf("hosted MCP tool call escaped engagement scope: %s", text)
	}

	// Out-of-scope objects are 404 and read tokens cannot task.
	w = mcpCall(f.router, readTok, loopback, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_beacon","arguments":{"beacon_id":"beacon-blue"}}}`)
	text, isErr = toolErrorText(t, decodeJSONRPC(t, w))
	if !isErr || !strings.Contains(text, "Archon API 404") {
		t.Fatalf("cross-engagement tool call: isError=%v text=%s", isErr, text)
	}
	w = mcpCall(f.router, readTok, loopback, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"send_command","arguments":{"beacon_ids":["beacon-red"],"command":"whoami"}}}`)
	text, isErr = toolErrorText(t, decodeJSONRPC(t, w))
	if !isErr || !strings.Contains(text, "tasks:write") {
		t.Fatalf("capability denial: isError=%v text=%s", isErr, text)
	}

	// Loopback-only blocks a remote client until allow_remote is turned on.
	if w := mcpCall(f.router, readTok, remote, init); w.Code != http.StatusForbidden {
		t.Fatalf("remote loopback-only status=%d want 403 body=%s", w.Code, w.Body.String())
	}
	if w := engagementRequest(f.router, http.MethodPut, "/api/mcp/config", f.adminTok, nil, `{"allow_remote":true}`); w.Code != http.StatusOK {
		t.Fatalf("allow remote status=%d body=%s", w.Code, w.Body.String())
	}
	if w := mcpCall(f.router, readTok, remote, init); w.Code != http.StatusOK {
		t.Fatalf("remote allowed status=%d want 200 body=%s", w.Code, w.Body.String())
	}

	// Disabling clears allow_remote so a later enable is loopback-only again.
	w = engagementRequest(f.router, http.MethodPut, "/api/mcp/config", f.adminTok, nil, `{"enabled":false}`)
	if w.Code != http.StatusOK {
		t.Fatalf("disable status=%d body=%s", w.Code, w.Body.String())
	}
	cfg, _ = decodeBody(t, w)["data"].(map[string]interface{})
	if cfg["enabled"] != false || cfg["allow_remote"] != false {
		t.Fatalf("disable result = %v", cfg)
	}
	if w := mcpCall(f.router, readTok, loopback, init); w.Code != http.StatusNotFound {
		t.Fatalf("disabled again status=%d want 404", w.Code)
	}

	// Status is admin-only for tokens as well.
	w = engagementRequest(f.router, http.MethodGet, "/api/mcp/status", readTok, nil, "")
	if w.Code != http.StatusForbidden {
		t.Fatalf("read token mcp status=%d want 403 body=%s", w.Code, w.Body.String())
	}
	w = engagementRequest(f.router, http.MethodGet, "/api/mcp/status", f.adminTok, nil, "")
	if w.Code != http.StatusOK {
		t.Fatalf("admin mcp status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestMCPHTTPRejectsMalformedInput(t *testing.T) {
	f, cleanup := setupEngagementScope(t)
	defer cleanup()
	exp := time.Now().Add(time.Hour).Unix()
	if err := f.db.CreateAPISession("mcp-bad-sess", "eng-alice", "mcp-bad-jti", "hash", "mcp-bad",
		[]string{"beacons:read"}, "truncated", "red-team", exp); err != nil {
		t.Fatal(err)
	}
	tok := signEngagementTestToken(t, "eng-alice", "alice", "operator", "mcp-bad-jti")
	if err := f.db.SetSetting(settingMCPEndpointEnabled, "1"); err != nil {
		t.Fatal(err)
	}

	w := mcpCall(f.router, tok, "127.0.0.1:9999", `{not json`)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "-32700") {
		t.Fatalf("malformed JSON status=%d body=%s", w.Code, w.Body.String())
	}
	w = mcpCall(f.router, tok, "127.0.0.1:9999", `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "-32600") {
		t.Fatalf("batch status=%d body=%s", w.Code, w.Body.String())
	}
	// An unknown tool is a JSON-RPC error, not a tool error.
	w = mcpCall(f.router, tok, "127.0.0.1:9999", `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"nope","arguments":{}}}`)
	resp := decodeJSONRPC(t, w)
	if e, _ := resp["error"].(map[string]interface{}); e == nil || e["code"].(float64) != -32602 {
		t.Fatalf("unknown tool response = %v", resp)
	}
	// A revoked token is refused on the next request.
	if err := f.db.RevokeSessionByJTI("mcp-bad-jti"); err != nil {
		t.Fatal(err)
	}
	w = mcpCall(f.router, tok, "127.0.0.1:9999", `{"jsonrpc":"2.0","id":8,"method":"ping"}`)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token status=%d want 401 body=%s", w.Code, w.Body.String())
	}
}

func TestAPITokenRenewRotatesSecretAndKeepsScope(t *testing.T) {
	f, cleanup := setupEngagementScope(t)
	defer cleanup()

	w := engagementRequest(f.router, http.MethodPost, "/api/tokens", f.adminTok, nil,
		`{"name":"renew-me","caps":["beacons:read","tasks:read"],"egress":"truncated","engagement_id":"red-team","ttl_hours":12}`)
	if w.Code != http.StatusOK {
		t.Fatalf("create token status=%d body=%s", w.Code, w.Body.String())
	}
	created := decodeBody(t, w)
	oldToken, _ := created["token"].(string)
	oldJTI, _ := created["jti"].(string)

	// Only admins can renew.
	if w := engagementRequest(f.router, http.MethodPost, "/api/tokens/"+oldJTI+"/renew", f.memberTok, nil, ""); w.Code != http.StatusForbidden {
		t.Fatalf("operator renew status=%d want 403", w.Code)
	}

	w = engagementRequest(f.router, http.MethodPost, "/api/tokens/"+oldJTI+"/renew", f.adminTok, nil, `{}`)
	if w.Code != http.StatusOK {
		t.Fatalf("renew status=%d body=%s", w.Code, w.Body.String())
	}
	renewed := decodeBody(t, w)
	newToken, _ := renewed["token"].(string)
	newJTI, _ := renewed["jti"].(string)
	if newToken == "" || newToken == oldToken || newJTI == oldJTI || renewed["renewed_from"] != oldJTI {
		t.Fatalf("renew response = %v", renewed)
	}
	if renewed["engagement_id"] != "red-team" || renewed["egress"] != "truncated" {
		t.Fatalf("renew did not keep scope: %v", renewed)
	}

	// Old token stops working immediately; the new one carries the same scope.
	if w := engagementRequest(f.router, http.MethodGet, "/api/auth/me", oldToken, nil, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("old token after renew status=%d want 401 body=%s", w.Code, w.Body.String())
	}
	w = engagementRequest(f.router, http.MethodGet, "/api/beacons", newToken, nil, "")
	if w.Code != http.StatusOK {
		t.Fatalf("new token status=%d body=%s", w.Code, w.Body.String())
	}
	ids := beaconIDsFromList(t, w)
	if !ids["beacon-red"] || ids["beacon-blue"] {
		t.Fatalf("renewed token scope = %v", ids)
	}

	// A revoked token cannot be renewed.
	if w := engagementRequest(f.router, http.MethodDelete, "/api/tokens/"+newJTI, f.adminTok, nil, ""); w.Code != http.StatusOK {
		t.Fatalf("revoke status=%d body=%s", w.Code, w.Body.String())
	}
	if w := engagementRequest(f.router, http.MethodPost, "/api/tokens/"+newJTI+"/renew", f.adminTok, nil, ""); w.Code != http.StatusBadRequest {
		t.Fatalf("renew revoked token status=%d want 400 body=%s", w.Code, w.Body.String())
	}
	// Unknown or non-token JTIs are 404.
	if w := engagementRequest(f.router, http.MethodPost, "/api/tokens/does-not-exist/renew", f.adminTok, nil, ""); w.Code != http.StatusNotFound {
		t.Fatalf("renew unknown token status=%d want 404 body=%s", w.Code, w.Body.String())
	}
}
