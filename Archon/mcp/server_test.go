package mcp

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeArchon is a minimal Archon stand-in for the MCP server tests.
type fakeArchon struct {
	lastAuth  string
	lastPath  string
	caps      []string
	egress    string
	beacons   []interface{}
	bigResult string
	server    *httptest.Server
}

func newFakeArchon(t *testing.T) *fakeArchon {
	t.Helper()
	f := &fakeArchon{
		caps:   []string{"beacons:read", "tasks:read", "tasks:write"},
		egress: "truncated",
		beacons: []interface{}{
			map[string]interface{}{"id": "b-on", "hostname": "HOST-ONLINE", "os": "windows", "status": "active",
				"last_seen": time.Now().UTC().Format(time.RFC3339), "username": "CORP\\alice"},
			map[string]interface{}{"id": "b-off", "hostname": "HOST-OFFLINE", "os": "linux", "status": "active",
				"last_seen": time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339), "username": "bob"},
		},
		bigResult: strings.Repeat("A", 20000),
	}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.lastAuth = r.Header.Get("Authorization")
		f.lastPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/auth/me":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "data": map[string]interface{}{
				"id": "op-1", "username": "alice", "role": "operator",
				"token": map[string]interface{}{"name": "mcp-test", "caps": f.caps, "egress": f.egress,
					"engagement_id": "eng-1", "expires_at": time.Now().Add(time.Hour).Unix()},
			}})
		case r.URL.Path == "/api/beacons":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "data": f.beacons, "beacons": f.beacons,
				"pagination": map[string]interface{}{"total": len(f.beacons), "limit": 500, "offset": 0}})
		case r.URL.Path == "/api/beacons/bulk/task" && r.Method == http.MethodPost:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "task_ids": []string{"T0042"}, "success_count": 1, "fail_count": 0})
		case r.URL.Path == "/api/tasks/T0001":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": "T0001", "status": "completed", "command": "whoami", "result": f.bigResult})
		case r.URL.Path == "/api/beacons/missing":
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"error": "Not Found", "message": "beacon not found"})
		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"error": "Not Found", "message": "no route " + r.URL.Path})
		}
	}))
	t.Cleanup(f.server.Close)
	return f
}

func newTestServer(t *testing.T, f *fakeArchon) *Server {
	t.Helper()
	caller, err := NewHTTPCaller(f.server.URL, "tok-test", "", false, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := LoadIdentity(caller)
	if err != nil {
		t.Fatal(err)
	}
	return NewServer(caller, "test", identity, log.New(io.Discard, "", 0))
}

func callLine(t *testing.T, s *Server, msg map[string]interface{}) *rpcResponse {
	t.Helper()
	b, err := json.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	return s.handleMessage(b)
}

func toolText(t *testing.T, resp *rpcResponse) (string, bool) {
	t.Helper()
	if resp == nil || resp.Result == nil {
		t.Fatalf("no result: %+v", resp)
	}
	res, ok := resp.Result.(map[string]interface{})
	if !ok {
		t.Fatalf("result type %T", resp.Result)
	}
	content, _ := res["content"].([]toolContent)
	if len(content) == 0 {
		t.Fatalf("no content: %v", res)
	}
	isErr, _ := res["isError"].(bool)
	return content[0].Text, isErr
}

func TestInitializeNegotiatesVersion(t *testing.T) {
	s := newTestServer(t, newFakeArchon(t))
	resp := callLine(t, s, map[string]interface{}{"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]interface{}{"protocolVersion": "2025-03-26"}})
	res, ok := resp.Result.(map[string]interface{})
	if !ok {
		t.Fatalf("unexpected result: %+v", resp.Result)
	}
	if res["protocolVersion"] != "2025-03-26" {
		t.Fatalf("protocolVersion = %v, want echoed 2025-03-26", res["protocolVersion"])
	}
	info, _ := res["serverInfo"].(map[string]interface{})
	if info["name"] != ServerName {
		t.Fatalf("serverInfo = %v", info)
	}
	if _, ok := res["capabilities"].(map[string]interface{})["tools"]; !ok {
		t.Fatalf("tools capability missing: %v", res["capabilities"])
	}
	// Unknown version falls back to the newest supported.
	resp = callLine(t, s, map[string]interface{}{"jsonrpc": "2.0", "id": 2, "method": "initialize",
		"params": map[string]interface{}{"protocolVersion": "1999-01-01"}})
	if got := resp.Result.(map[string]interface{})["protocolVersion"]; got != supportedProtocolVersions[0] {
		t.Fatalf("fallback version = %v, want %s", got, supportedProtocolVersions[0])
	}
}

func TestToolsListFiltersByCapability(t *testing.T) {
	f := newFakeArchon(t)
	f.caps = []string{"beacons:read"}
	s := newTestServer(t, f)
	resp := callLine(t, s, map[string]interface{}{"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
	res, _ := resp.Result.(map[string]interface{})
	tools, _ := res["tools"].([]interface{})
	names := make([]string, 0, len(tools))
	for _, tv := range tools {
		names = append(names, tv.(map[string]interface{})["name"].(string))
	}
	want := map[string]bool{"whoami": true, "list_beacons": true, "get_beacon": true, "get_stats": true, "get_timeline": true}
	if len(names) != len(want) {
		t.Fatalf("beacons:read tools = %v, want exactly %v", names, want)
	}
	for _, n := range names {
		if !want[n] {
			t.Fatalf("unexpected tool %q for beacons:read", n)
		}
	}

	f.caps = []string{"admin"}
	s = newTestServer(t, f)
	resp = callLine(t, s, map[string]interface{}{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	res, _ = resp.Result.(map[string]interface{})
	if got := len(res["tools"].([]interface{})); got != len(allTools()) {
		t.Fatalf("admin tools = %d, want %d", got, len(allTools()))
	}
}

func TestToolsCallSendsBearerAndStructuredContent(t *testing.T) {
	f := newFakeArchon(t)
	s := newTestServer(t, f)
	resp := callLine(t, s, map[string]interface{}{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]interface{}{"name": "list_beacons", "arguments": map[string]interface{}{"limit": 5}}})
	if f.lastAuth != "Bearer tok-test" {
		t.Fatalf("Authorization = %q", f.lastAuth)
	}
	if f.lastPath != "/api/beacons" {
		t.Fatalf("path = %q", f.lastPath)
	}
	text, isErr := toolText(t, resp)
	if isErr {
		t.Fatalf("unexpected tool error: %s", text)
	}
	var out map[string]interface{}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("text is not JSON: %v", err)
	}
	if int(num(out["total"])) != 2 {
		t.Fatalf("total = %v want 2", out["total"])
	}
	res := resp.Result.(map[string]interface{})
	if _, ok := res["structuredContent"].(map[string]interface{}); !ok {
		t.Fatalf("structuredContent missing for object result")
	}
}

func TestListBeaconsFilters(t *testing.T) {
	f := newFakeArchon(t)
	s := newTestServer(t, f)

	resp := callLine(t, s, map[string]interface{}{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]interface{}{"name": "list_beacons", "arguments": map[string]interface{}{"status": "online"}}})
	text, _ := toolText(t, resp)
	var out map[string]interface{}
	_ = json.Unmarshal([]byte(text), &out)
	items, _ := out["beacons"].([]interface{})
	if len(items) != 1 || items[0].(map[string]interface{})["id"] != "b-on" {
		t.Fatalf("online filter = %v", out)
	}

	resp = callLine(t, s, map[string]interface{}{"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]interface{}{"name": "list_beacons", "arguments": map[string]interface{}{"search": "offline"}}})
	text, _ = toolText(t, resp)
	out = map[string]interface{}{}
	_ = json.Unmarshal([]byte(text), &out)
	items, _ = out["beacons"].([]interface{})
	if len(items) != 1 || items[0].(map[string]interface{})["id"] != "b-off" {
		t.Fatalf("search filter = %v", out)
	}
}

func TestToolsCallDeniesMissingCapability(t *testing.T) {
	f := newFakeArchon(t)
	f.caps = []string{"beacons:read"}
	s := newTestServer(t, f)
	f.lastPath = "" // ignore the startup /api/auth/me call
	resp := callLine(t, s, map[string]interface{}{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]interface{}{"name": "send_command", "arguments": map[string]interface{}{
			"beacon_ids": []string{"b-on"}, "command": "whoami"}}})
	text, isErr := toolText(t, resp)
	if !isErr || !strings.Contains(text, "tasks:write") {
		t.Fatalf("expected capability error, got isError=%v text=%q", isErr, text)
	}
	if f.lastPath != "" {
		t.Fatalf("a denied tool must not call Archon; lastPath=%q", f.lastPath)
	}
}

func TestToolsCallUnknownToolAndBadArgs(t *testing.T) {
	s := newTestServer(t, newFakeArchon(t))
	resp := callLine(t, s, map[string]interface{}{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]interface{}{"name": "nope", "arguments": map[string]interface{}{}}})
	if resp.Error == nil || resp.Error.Code != codeInvalidParams {
		t.Fatalf("unknown tool error = %+v", resp.Error)
	}
	resp = callLine(t, s, map[string]interface{}{"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]interface{}{"name": "get_beacon", "arguments": map[string]interface{}{}}})
	text, isErr := toolText(t, resp)
	if !isErr || !strings.Contains(text, "beacon_id") {
		t.Fatalf("missing arg result isError=%v text=%q", isErr, text)
	}
	resp = callLine(t, s, map[string]interface{}{"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]interface{}{"name": "list_beacons", "arguments": map[string]interface{}{"limit": 5000}}})
	text, isErr = toolText(t, resp)
	if !isErr || !strings.Contains(text, "between") {
		t.Fatalf("out of range result isError=%v text=%q", isErr, text)
	}
}

func TestToolsCallSurfacesArchonError(t *testing.T) {
	s := newTestServer(t, newFakeArchon(t))
	resp := callLine(t, s, map[string]interface{}{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]interface{}{"name": "get_beacon", "arguments": map[string]interface{}{"beacon_id": "missing"}}})
	text, isErr := toolText(t, resp)
	if !isErr || !strings.Contains(text, "Archon API 404") || !strings.Contains(text, "beacon not found") {
		t.Fatalf("Archon error not surfaced: isError=%v text=%q", isErr, text)
	}
}

func TestEgressTruncatesTextAndDropsStructuredContent(t *testing.T) {
	f := newFakeArchon(t)
	s := newTestServer(t, f)
	// egress=truncated: 20000-char result is cut to 8000 and structuredContent omitted.
	resp := callLine(t, s, map[string]interface{}{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]interface{}{"name": "get_task", "arguments": map[string]interface{}{"task_id": "T0001"}}})
	text, isErr := toolText(t, resp)
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if !strings.Contains(text, "[truncated:") {
		t.Fatalf("expected truncation marker, got %d chars", len(text))
	}
	if len(text) > 8100 {
		t.Fatalf("truncated text is %d chars, want about 8000", len(text))
	}
	if _, ok := resp.Result.(map[string]interface{})["structuredContent"]; ok {
		t.Fatalf("structuredContent must be omitted when the text was truncated")
	}

	// egress=full: full text and structuredContent present.
	f.egress = "full"
	s = newTestServer(t, f)
	resp = callLine(t, s, map[string]interface{}{"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]interface{}{"name": "get_task", "arguments": map[string]interface{}{"task_id": "T0001"}}})
	text, _ = toolText(t, resp)
	if strings.Contains(text, "[truncated:") || !strings.Contains(text, f.bigResult[:1000]) {
		t.Fatalf("full egress text wrong (len %d)", len(text))
	}
	if _, ok := resp.Result.(map[string]interface{})["structuredContent"]; !ok {
		t.Fatalf("structuredContent missing for full egress")
	}
}

func TestServeFramingAndNotifications(t *testing.T) {
	s := newTestServer(t, newFakeArchon(t))
	in := bytes.NewBufferString(strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`not json`,
		`{"jsonrpc":"2.0","id":3,"method":"does/not/exist"}`,
	}, "\n") + "\n")
	var out bytes.Buffer
	if err := s.Serve(in, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	// initialize, ping, parse error, method not found: 4 responses; the notification produces none.
	if len(lines) != 4 {
		t.Fatalf("got %d response lines, want 4:\n%s", len(lines), out.String())
	}
	if !strings.Contains(lines[1], `"result":{}`) && !strings.Contains(lines[1], `{}`) {
		t.Fatalf("ping response = %s", lines[1])
	}
	if !strings.Contains(lines[2], "-32700") {
		t.Fatalf("parse error response = %s", lines[2])
	}
	if !strings.Contains(lines[3], "-32601") {
		t.Fatalf("method not found response = %s", lines[3])
	}
}

func TestClientRejectsBadConfiguration(t *testing.T) {
	if _, err := NewHTTPCaller("", "tok", "", false, time.Second); err == nil {
		t.Fatal("empty URL must fail")
	}
	if _, err := NewHTTPCaller("ftp://host", "tok", "", false, time.Second); err == nil {
		t.Fatal("non-http URL must fail")
	}
	if _, err := NewHTTPCaller("https://host:8443", "", "", false, time.Second); err == nil {
		t.Fatal("empty token must fail")
	}
	if _, err := NewHTTPCaller("https://host:8443", "tok", "/nonexistent/ca.pem", false, time.Second); err == nil {
		t.Fatal("missing CA file must fail")
	}
}
