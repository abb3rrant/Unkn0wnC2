package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/mux"
)

const engagementScopeTestSecret = "0123456789abcdef0123456789abcdef" //gitleaks:allow -- deterministic test fixture

func signEngagementTestToken(t *testing.T, operatorID, username, role, jti string) string {
	t.Helper()
	tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, &Claims{
		OperatorID: operatorID, Username: username, Role: role, JTI: jti,
		RegisteredClaims: jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour))},
	}).SignedString([]byte(engagementScopeTestSecret))
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return tok
}

func engagementRequest(router http.Handler, method, path, token string, headers map[string]string, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

type engagementFixture struct {
	api       *APIServer
	db        *MasterDatabase
	router    *mux.Router
	adminTok  string
	memberTok string
	redTask   string
	blueTask  string
}

func setupEngagementScope(t *testing.T) (*engagementFixture, func()) {
	t.Helper()
	db, cleanup := newTestDB(t)

	// Operators: an admin (member of everything) and an operator granted only red-team.
	if err := db.CreateOperator("eng-admin", "engadmin", "AdminPassw0rd!fixture", "admin", ""); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateOperator("eng-alice", "alice", "AlicePassw0rd!fixture", "operator", ""); err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(time.Hour).Unix()
	if err := db.CreateSession("eng-admin-sess", "eng-admin", "eng-admin-jti", "hash", "", "", exp); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateSession("eng-alice-sess", "eng-alice", "eng-alice-jti", "hash", "", "", exp); err != nil {
		t.Fatal(err)
	}

	// Two engagements; alice is only a member of red-team.
	if err := db.CreateEngagement("Red Team", "red-team", "Acme", "active", "eng-admin"); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateEngagement("Blue Team", "blue-team", "Globex", "active", "eng-admin"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetEngagementMembers("red-team", []string{"eng-alice"}); err != nil {
		t.Fatal(err)
	}

	// One DNS server per engagement, each with a beacon and a task.
	now := time.Now()
	for _, s := range []struct{ id, domain, eng string }{
		{"dns-red", "red.test", "red-team"},
		{"dns-blue", "blue.test", "blue-team"},
	} {
		if err := db.RegisterDNSServer(s.id, s.domain, "10.9.0.1", "key-"+s.id); err != nil {
			t.Fatalf("register dns %s: %v", s.id, err)
		}
		if _, err := db.db.Exec(`UPDATE dns_servers SET engagement_id=? WHERE id=?`, s.eng, s.id); err != nil {
			t.Fatal(err)
		}
	}
	stage := 3 // non-nil registration stage forces the write past the persist throttle
	if err := db.UpsertBeacon("beacon-red", "red-host", "user", "linux", "amd64", "10.9.0.11", "dns-red", now, now, "red-beacon", "", "", "", &stage); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertBeacon("beacon-blue", "blue-host", "user", "linux", "amd64", "10.9.0.12", "dns-blue", now, now, "blue-beacon", "", "", "", &stage); err != nil {
		t.Fatal(err)
	}
	redTask, err := db.CreateTask("beacon-red", "whoami", "eng-admin")
	if err != nil {
		t.Fatal(err)
	}
	blueTask, err := db.CreateTask("beacon-blue", "hostname", "eng-admin")
	if err != nil {
		t.Fatal(err)
	}

	api := NewAPIServer(db, Config{JWTSecret: engagementScopeTestSecret})
	router := mux.NewRouter()
	api.SetupRoutes(router)

	f := &engagementFixture{
		api:       api,
		db:        db,
		router:    router,
		adminTok:  signEngagementTestToken(t, "eng-admin", "engadmin", "admin", "eng-admin-jti"),
		memberTok: signEngagementTestToken(t, "eng-alice", "alice", "operator", "eng-alice-jti"),
		redTask:   redTask,
		blueTask:  blueTask,
	}
	return f, cleanup
}

func decodeBody(t *testing.T, w *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()
	var out map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("invalid JSON (%d): %s", w.Code, w.Body.String())
	}
	return out
}

func beaconIDsFromList(t *testing.T, w *httptest.ResponseRecorder) map[string]bool {
	t.Helper()
	body := decodeBody(t, w)
	raw, _ := body["beacons"].([]interface{})
	ids := map[string]bool{}
	for _, item := range raw {
		if m, ok := item.(map[string]interface{}); ok {
			if id, ok := m["id"].(string); ok {
				ids[id] = true
			}
		}
	}
	return ids
}

func TestEngagementScopeFiltersBeaconAndTaskLists(t *testing.T) {
	f, cleanup := setupEngagementScope(t)
	defer cleanup()

	w := engagementRequest(f.router, http.MethodGet, "/api/beacons", f.adminTok, map[string]string{"X-Engagement-ID": "red-team"}, "")
	if w.Code != http.StatusOK {
		t.Fatalf("beacons status=%d body=%s", w.Code, w.Body.String())
	}
	ids := beaconIDsFromList(t, w)
	if !ids["beacon-red"] || ids["beacon-blue"] {
		t.Fatalf("red-team beacon scope leaked or dropped data: %v", ids)
	}

	w = engagementRequest(f.router, http.MethodGet, "/api/tasks", f.adminTok, map[string]string{"X-Engagement-ID": "red-team"}, "")
	if w.Code != http.StatusOK {
		t.Fatalf("tasks status=%d", w.Code)
	}
	tasks, _ := decodeBody(t, w)["tasks"].([]interface{})
	if len(tasks) != 1 {
		t.Fatalf("red-team task scope expected 1 task, got %d", len(tasks))
	}
	if id, _ := tasks[0].(map[string]interface{})["id"].(string); id != f.redTask {
		t.Fatalf("red-team task scope returned %q, want %q", id, f.redTask)
	}
}

func TestEngagementScopeObjectEndpointsReturn404(t *testing.T) {
	f, cleanup := setupEngagementScope(t)
	defer cleanup()
	red := map[string]string{"X-Engagement-ID": "red-team"}

	cases := []struct{ method, path, body string }{
		{http.MethodGet, "/api/beacons/beacon-blue", ""},
		{http.MethodGet, "/api/beacons/beacon-blue/domains", ""},
		{http.MethodGet, "/api/tasks/" + f.blueTask, ""},
		{http.MethodGet, "/api/tasks/" + f.blueTask + "/result", ""},
	}
	for _, c := range cases {
		w := engagementRequest(f.router, c.method, c.path, f.adminTok, red, c.body)
		if w.Code != http.StatusNotFound {
			t.Errorf("%s %s: status=%d want 404 (body=%s)", c.method, c.path, w.Code, w.Body.String())
		}
	}

	// Creating a task on an out-of-scope beacon is refused and creates nothing.
	before := countTasksFor(t, f.db, "beacon-blue")
	w := engagementRequest(f.router, http.MethodPost, "/api/beacons/beacon-blue/task", f.adminTok, red,
		`{"beacon_id":"beacon-blue","command":"whoami"}`)
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-scope task create: status=%d body=%s", w.Code, w.Body.String())
	}
	if after := countTasksFor(t, f.db, "beacon-blue"); after != before {
		t.Fatalf("cross-scope task create persisted a task: before=%d after=%d", before, after)
	}
}

func countTasksFor(t *testing.T, db *MasterDatabase, beaconID string) int {
	t.Helper()
	var n int
	if err := db.db.QueryRow(`SELECT COUNT(*) FROM tasks WHERE beacon_id=?`, beaconID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestEngagementBulkTaskIsAtomicAcrossScopes(t *testing.T) {
	f, cleanup := setupEngagementScope(t)
	defer cleanup()
	red := map[string]string{"X-Engagement-ID": "red-team"}

	beforeRed := countTasksFor(t, f.db, "beacon-red")
	w := engagementRequest(f.router, http.MethodPost, "/api/beacons/bulk/task", f.adminTok, red,
		`{"beacon_ids":["beacon-red","beacon-blue"],"command":"whoami"}`)
	if w.Code != http.StatusNotFound {
		t.Fatalf("mixed-scope bulk task: status=%d body=%s", w.Code, w.Body.String())
	}
	if after := countTasksFor(t, f.db, "beacon-red"); after != beforeRed {
		t.Fatalf("mixed-scope bulk created %d task(s) on the in-scope beacon", after-beforeRed)
	}

	// The same rule holds for bulk task actions.
	w = engagementRequest(f.router, http.MethodPost, "/api/tasks/bulk", f.adminTok, red,
		`{"task_ids":["`+f.redTask+`","`+f.blueTask+`"],"action":"fail"}`)
	if w.Code != http.StatusNotFound {
		t.Fatalf("mixed-scope bulk task action: status=%d body=%s", w.Code, w.Body.String())
	}
	var status string
	if err := f.db.db.QueryRow(`SELECT status FROM tasks WHERE id=?`, f.redTask).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status == "failed" {
		t.Fatalf("mixed-scope bulk action modified the in-scope task")
	}
}

func TestBulkBeaconTaskInScopeCreatesTask(t *testing.T) {
	f, cleanup := setupEngagementScope(t)
	defer cleanup()

	// The literal /beacons/bulk/task route must win over /beacons/{id}/task.
	before := countTasksFor(t, f.db, "beacon-red")
	w := engagementRequest(f.router, http.MethodPost, "/api/beacons/bulk/task", f.adminTok, map[string]string{"X-Engagement-ID": "red-team"},
		`{"beacon_ids":["beacon-red"],"command":"whoami"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("scoped bulk task: status=%d body=%s", w.Code, w.Body.String())
	}
	if after := countTasksFor(t, f.db, "beacon-red"); after != before+1 {
		t.Fatalf("scoped bulk task did not create a task: before=%d after=%d", before, after)
	}

	// Admin without a scope header can still use the bulk endpoint.
	w = engagementRequest(f.router, http.MethodPost, "/api/beacons/bulk/task", f.adminTok, nil,
		`{"beacon_ids":["beacon-blue"],"command":"hostname"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("unscoped bulk task: status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestEngagementScopedStatsAndDNSServers(t *testing.T) {
	f, cleanup := setupEngagementScope(t)
	defer cleanup()
	red := map[string]string{"X-Engagement-ID": "red-team"}

	w := engagementRequest(f.router, http.MethodGet, "/api/stats", f.adminTok, red, "")
	if w.Code != http.StatusOK {
		t.Fatalf("stats status=%d body=%s", w.Code, w.Body.String())
	}
	stats := decodeBody(t, w)
	if stats["beacons"].(float64) != 1 || stats["tasks"].(float64) != 1 || stats["dns_servers"].(float64) != 1 {
		t.Fatalf("scoped stats leaked other engagements: %v", stats)
	}

	w = engagementRequest(f.router, http.MethodGet, "/api/dns-servers", f.adminTok, red, "")
	if w.Code != http.StatusOK {
		t.Fatalf("dns-servers status=%d body=%s", w.Code, w.Body.String())
	}
	body := decodeBody(t, w)
	servers, _ := body["servers"].([]interface{})
	if len(servers) != 1 {
		t.Fatalf("scoped dns-servers expected 1, got %d (%s)", len(servers), w.Body.String())
	}

	w = engagementRequest(f.router, http.MethodDelete, "/api/dns-servers/dns-blue", f.adminTok, red, "")
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-scope dns delete status=%d want 404", w.Code)
	}
}

func TestEngagementMembershipAndTokenScoping(t *testing.T) {
	f, cleanup := setupEngagementScope(t)
	defer cleanup()

	// Alice (member of red-team) is refused blue-team data.
	w := engagementRequest(f.router, http.MethodGet, "/api/beacons", f.memberTok, map[string]string{"X-Engagement-ID": "blue-team"}, "")
	if w.Code != http.StatusForbidden {
		t.Fatalf("non-member scope status=%d want 403 (body=%s)", w.Code, w.Body.String())
	}
	// Alice without a scope header is refused: operators must work inside an engagement.
	w = engagementRequest(f.router, http.MethodGet, "/api/beacons", f.memberTok, nil, "")
	if w.Code != http.StatusForbidden {
		t.Fatalf("member unscoped status=%d want 403 (body=%s)", w.Code, w.Body.String())
	}

	// Listener routes are engagement-owned too.
	w = engagementRequest(f.router, http.MethodGet, "/api/listeners/dns-blue", f.adminTok, map[string]string{"X-Engagement-ID": "red-team"}, "")
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-scope listener status=%d want 404 (body=%s)", w.Code, w.Body.String())
	}
	w = engagementRequest(f.router, http.MethodGet, "/api/listeners/dns-red", f.adminTok, map[string]string{"X-Engagement-ID": "red-team"}, "")
	if w.Code == http.StatusNotFound {
		t.Fatalf("in-scope listener unexpectedly 404: %s", w.Body.String())
	}

	// Global data endpoints stay admin-only.
	w = engagementRequest(f.router, http.MethodGet, "/api/logs?type=archon", f.memberTok, map[string]string{"X-Engagement-ID": "red-team"}, "")
	if w.Code != http.StatusForbidden {
		t.Fatalf("operator logs status=%d want 403", w.Code)
	}
	w = engagementRequest(f.router, http.MethodGet, "/api/infrastructure", f.memberTok, map[string]string{"X-Engagement-ID": "red-team"}, "")
	if w.Code != http.StatusForbidden {
		t.Fatalf("operator infrastructure status=%d want 403", w.Code)
	}

	// Listing engagements only returns engagements alice belongs to.
	w = engagementRequest(f.router, http.MethodGet, "/api/engagements", f.memberTok, nil, "")
	if w.Code != http.StatusOK {
		t.Fatalf("member engagements status=%d body=%s", w.Code, w.Body.String())
	}
	var listed []interface{}
	if data, ok := decodeBody(t, w)["data"].(map[string]interface{}); ok {
		listed, _ = data["engagements"].([]interface{})
	}
	foundRed, foundBlue := false, false
	for _, e := range listed {
		if m, ok := e.(map[string]interface{}); ok {
			if m["id"] == "red-team" {
				foundRed = true
			}
			if m["id"] == "blue-team" {
				foundBlue = true
			}
		}
	}
	if !foundRed || foundBlue {
		t.Fatalf("engagement list for alice: red=%v blue=%v", foundRed, foundBlue)
	}

	// An MCP token bound to red-team cannot escape by sending another engagement.
	exp := time.Now().Add(time.Hour).Unix()
	if err := f.db.CreateAPISession("eng-mcp-sess", "eng-alice", "eng-mcp-jti", "hash", "mcp-reader",
		[]string{"beacons:read"}, "truncated", "red-team", exp); err != nil {
		t.Fatal(err)
	}
	mcpTok := signEngagementTestToken(t, "eng-alice", "alice", "operator", "eng-mcp-jti")
	w = engagementRequest(f.router, http.MethodGet, "/api/beacons", mcpTok, map[string]string{"X-Engagement-ID": "blue-team"}, "")
	if w.Code != http.StatusOK {
		t.Fatalf("scoped token status=%d body=%s", w.Code, w.Body.String())
	}
	ids := beaconIDsFromList(t, w)
	if !ids["beacon-red"] || ids["beacon-blue"] {
		t.Fatalf("token escaped its engagement: %v", ids)
	}
}

func TestEngagementAdminOperationsAndDefaultProtection(t *testing.T) {
	f, cleanup := setupEngagementScope(t)
	defer cleanup()

	w := engagementRequest(f.router, http.MethodDelete, "/api/engagements/default", f.adminTok, nil, "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("delete default status=%d want 400 (body=%s)", w.Code, w.Body.String())
	}

	w = engagementRequest(f.router, http.MethodPut, "/api/engagements/red-team/members", f.adminTok, nil,
		`{"members":["alice","engadmin"]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("set members status=%d body=%s", w.Code, w.Body.String())
	}
	if !f.db.IsEngagementMember("red-team", "eng-admin") || !f.db.IsEngagementMember("red-team", "eng-alice") {
		t.Fatal("members were not persisted")
	}

	// Unknown usernames are rejected without changing membership.
	w = engagementRequest(f.router, http.MethodPut, "/api/engagements/red-team/members", f.adminTok, nil,
		`{"members":["nobody-here"]}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("unknown member status=%d want 400", w.Code)
	}
	if !f.db.IsEngagementMember("red-team", "eng-alice") {
		t.Fatal("rejected member update still cleared membership")
	}

	// Non-admins cannot create engagements.
	w = engagementRequest(f.router, http.MethodPost, "/api/engagements", f.memberTok, nil,
		`{"name":"Nope","code":"nope","client":"","status":"active"}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("operator create engagement status=%d want 403", w.Code)
	}

	// Deleting an engagement that still owns resources is refused.
	w = engagementRequest(f.router, http.MethodDelete, "/api/engagements/red-team", f.adminTok, nil, "")
	if w.Code != http.StatusConflict {
		t.Fatalf("delete engagement with beacons status=%d want 409 (body=%s)", w.Code, w.Body.String())
	}
}

func TestEngagementWebSocketScopeResolution(t *testing.T) {
	f, cleanup := setupEngagementScope(t)
	defer cleanup()

	scope, ok := f.api.resolveWSMessageScope("task_update", map[string]interface{}{"beacon_id": "beacon-blue"})
	if !ok || scope != "blue-team" {
		t.Fatalf("task_update scope = %q,%v want blue-team,true", scope, ok)
	}
	scope, ok = f.api.resolveWSMessageScope("beacon_update", map[string]interface{}{"id": "beacon-red"})
	if !ok || scope != "red-team" {
		t.Fatalf("beacon_update scope = %q,%v want red-team,true", scope, ok)
	}
	if _, ok := f.api.resolveWSMessageScope("log_entry", map[string]interface{}{"message": "global"}); ok {
		t.Fatalf("global log events must not resolve to an engagement")
	}
}

func TestEngagementScopedTimelineAndExfil(t *testing.T) {
	f, cleanup := setupEngagementScope(t)
	defer cleanup()
	red := map[string]string{"X-Engagement-ID": "red-team"}

	// Seed one exfil transfer attributed to each engagement's DNS server.
	for _, s := range []struct{ session, dns string }{
		{"exfil-red", "dns-red"},
		{"exfil-blue", "dns-blue"},
	} {
		if _, err := f.db.db.Exec(`INSERT INTO exfil_transfers (session_id, job_id, source_dns, file_name, file_size, total_chunks, received_chunks, status, created_at, updated_at) VALUES (?, ?, ?, ?, 10, 1, 1, 'complete', ?, ?)`,
			s.session, "job-"+s.session, s.dns, s.session+".bin", time.Now().Unix(), time.Now().Unix()); err != nil {
			t.Fatal(err)
		}
	}

	w := engagementRequest(f.router, http.MethodGet, "/api/exfil/transfers", f.adminTok, red, "")
	if w.Code != http.StatusOK {
		t.Fatalf("exfil list status=%d body=%s", w.Code, w.Body.String())
	}
	data, _ := decodeBody(t, w)["data"].(map[string]interface{})
	transfers, _ := data["transfers"].([]interface{})
	if len(transfers) != 1 {
		t.Fatalf("scoped exfil list expected 1 transfer, got %d", len(transfers))
	}
	if sid, _ := transfers[0].(map[string]interface{})["session_id"].(string); sid != "exfil-red" {
		t.Fatalf("scoped exfil list returned %q", sid)
	}
	w = engagementRequest(f.router, http.MethodGet, "/api/exfil/transfers/exfil-blue", f.adminTok, red, "")
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-scope exfil get status=%d want 404", w.Code)
	}

	w = engagementRequest(f.router, http.MethodGet, "/api/timeline", f.adminTok, red, "")
	if w.Code != http.StatusOK {
		t.Fatalf("timeline status=%d body=%s", w.Code, w.Body.String())
	}
	data, _ = decodeBody(t, w)["data"].(map[string]interface{})
	events, _ := data["events"].([]interface{})
	for _, e := range events {
		m, _ := e.(map[string]interface{})
		if m["category"] == "beacon" && m["target_id"] != "beacon-red" {
			t.Fatalf("timeline leaked beacon event: %v", m)
		}
		if m["category"] == "task" && m["target_id"] != f.redTask {
			t.Fatalf("timeline leaked task event: %v", m)
		}
		if m["category"] == "exfil" && m["target_id"] != "exfil-red" {
			t.Fatalf("timeline leaked exfil event: %v", m)
		}
	}
}

func TestMCPTokenMetadataAndCapabilities(t *testing.T) {
	f, cleanup := setupEngagementScope(t)
	defer cleanup()
	exp := time.Now().Add(time.Hour).Unix()

	// A read-only token bound to red-team.
	if err := f.db.CreateAPISession("mcp-read-sess", "eng-alice", "mcp-read-jti", "hash", "mcp-reader",
		[]string{"beacons:read", "tasks:read"}, "truncated", "red-team", exp); err != nil {
		t.Fatal(err)
	}
	readTok := signEngagementTestToken(t, "eng-alice", "alice", "operator", "mcp-read-jti")

	// /api/auth/me works for any valid token and returns its metadata.
	w := engagementRequest(f.router, http.MethodGet, "/api/auth/me", readTok, nil, "")
	if w.Code != http.StatusOK {
		t.Fatalf("me status=%d body=%s", w.Code, w.Body.String())
	}
	me, _ := decodeBody(t, w)["data"].(map[string]interface{})
	tok, _ := me["token"].(map[string]interface{})
	if tok["engagement_id"] != "red-team" || tok["egress"] != "truncated" || tok["name"] != "mcp-reader" {
		t.Fatalf("token metadata = %v", tok)
	}

	// Read caps cannot mutate a beacon or send a BOF.
	w = engagementRequest(f.router, http.MethodPut, "/api/beacons/beacon-red/domains", readTok, nil, `{"domain":"red.test","active":true}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("read token domain toggle status=%d want 403 body=%s", w.Code, w.Body.String())
	}
	w = engagementRequest(f.router, http.MethodPost, "/api/beacons/beacon-red/bof", readTok, nil, `{"name":"x","args":"","data":""}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("read token bof status=%d want 403 body=%s", w.Code, w.Body.String())
	}

	// DNS servers are listener data: listeners:read reaches them, scoped.
	if err := f.db.CreateAPISession("mcp-list-sess", "eng-alice", "mcp-list-jti", "hash", "mcp-listener",
		[]string{"listeners:read"}, "truncated", "red-team", exp); err != nil {
		t.Fatal(err)
	}
	listTok := signEngagementTestToken(t, "eng-alice", "alice", "operator", "mcp-list-jti")
	w = engagementRequest(f.router, http.MethodGet, "/api/dns-servers", listTok, nil, "")
	if w.Code != http.StatusOK {
		t.Fatalf("listeners:read dns-servers status=%d body=%s", w.Code, w.Body.String())
	}
	if servers, _ := decodeBody(t, w)["servers"].([]interface{}); len(servers) != 1 {
		t.Fatalf("token dns-servers = %d want 1", len(servers))
	}

	// beacons:write allows a domain toggle.
	if err := f.db.CreateAPISession("mcp-bw-sess", "eng-alice", "mcp-bw-jti", "hash", "mcp-writer",
		[]string{"beacons:read", "beacons:write"}, "truncated", "red-team", exp); err != nil {
		t.Fatal(err)
	}
	bwTok := signEngagementTestToken(t, "eng-alice", "alice", "operator", "mcp-bw-jti")
	w = engagementRequest(f.router, http.MethodPut, "/api/beacons/beacon-red/domains", bwTok, nil, `{"domain":"red.test","active":true}`)
	if w.Code == http.StatusForbidden || w.Code == http.StatusUnauthorized {
		t.Fatalf("beacons:write domain toggle status=%d body=%s", w.Code, w.Body.String())
	}

	// An admin operator's token bound to red-team still sees only red-team.
	if err := f.db.CreateAPISession("mcp-admin-sess", "eng-admin", "mcp-admin-jti", "hash", "mcp-admin",
		[]string{"admin"}, "full", "red-team", exp); err != nil {
		t.Fatal(err)
	}
	adminTok := signEngagementTestToken(t, "eng-admin", "engadmin", "admin", "mcp-admin-jti")
	w = engagementRequest(f.router, http.MethodGet, "/api/engagements", adminTok, nil, "")
	if w.Code != http.StatusOK {
		t.Fatalf("engagements status=%d body=%s", w.Code, w.Body.String())
	}
	data, _ := decodeBody(t, w)["data"].(map[string]interface{})
	list, _ := data["engagements"].([]interface{})
	if len(list) != 1 {
		t.Fatalf("bound token saw %d engagements want 1: %v", len(list), list)
	}

	// A transport push cannot reach a beacon outside the token's engagement.
	w = engagementRequest(f.router, http.MethodPost, "/api/http/transport", adminTok, nil, `{"beacon_id":"beacon-blue","mode":"dns"}`)
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-scope transport push status=%d want 404 body=%s", w.Code, w.Body.String())
	}
}
