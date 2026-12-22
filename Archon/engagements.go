package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/gorilla/mux"
)

type Engagement struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Code      string   `json:"code"`
	Client    string   `json:"client"`
	Status    string   `json:"status"`
	Members   []string `json:"members"`
	Beacons   int      `json:"beacons"`
	CreatedAt int64    `json:"created_at"`
	CreatedBy string   `json:"created_by,omitempty"`
}

var engagementCodeRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

func (d *MasterDatabase) engagementByID(id string) (Engagement, error) {
	var e Engagement
	err := d.db.QueryRow(`SELECT id,name,COALESCE(client,''),status,created_at,COALESCE(created_by,'') FROM engagements WHERE id=?`, id).Scan(&e.ID, &e.Name, &e.Client, &e.Status, &e.CreatedAt, &e.CreatedBy)
	e.Code = e.ID
	if err != nil {
		return e, err
	}
	e.Members, err = d.EngagementMemberUsernames(id)
	if err != nil {
		return e, err
	}
	err = d.db.QueryRow(`SELECT COUNT(*) FROM beacons WHERE engagement_id=?`, id).Scan(&e.Beacons)
	return e, err
}
func (d *MasterDatabase) GetEngagement(id string) (Engagement, error) { return d.engagementByID(id) }
func (d *MasterDatabase) EngagementMemberUsernames(id string) ([]string, error) {
	rows, err := d.db.Query(`SELECT o.username FROM engagement_members m JOIN operators o ON o.id=m.operator_id WHERE m.engagement_id=? ORDER BY o.username`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var u string
		if err = rows.Scan(&u); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}
func (d *MasterDatabase) OperatorIDByUsername(username string) (string, error) {
	var id string
	err := d.db.QueryRow(`SELECT id FROM operators WHERE username=?`, username).Scan(&id)
	return id, err
}
func (d *MasterDatabase) IsEngagementMember(id, operatorID string) bool {
	var n int
	return d.db.QueryRow(`SELECT COUNT(*) FROM engagement_members WHERE engagement_id=? AND operator_id=?`, id, operatorID).Scan(&n) == nil && n > 0
}
func (d *MasterDatabase) ListEngagementsForOperator(operatorID string, isAdmin bool) ([]Engagement, error) {
	q := `SELECT id,name,COALESCE(client,''),status,created_at,COALESCE(created_by,'') FROM engagements`
	args := []interface{}{}
	if !isAdmin {
		q += ` WHERE id IN (SELECT engagement_id FROM engagement_members WHERE operator_id=?)`
		args = append(args, operatorID)
	}
	q += ` ORDER BY created_at,id`
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Engagement{}
	for rows.Next() {
		var e Engagement
		if err = rows.Scan(&e.ID, &e.Name, &e.Client, &e.Status, &e.CreatedAt, &e.CreatedBy); err != nil {
			return nil, err
		}
		e.Code = e.ID
		e.Members, err = d.EngagementMemberUsernames(e.ID)
		if err != nil {
			return nil, err
		}
		if err = d.db.QueryRow(`SELECT COUNT(*) FROM beacons WHERE engagement_id=?`, e.ID).Scan(&e.Beacons); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
func (d *MasterDatabase) CreateEngagement(name, code string, args ...string) error {
	client, status, createdBy := "", "active", ""
	if len(args) == 1 {
		// Backwards-compatible form: (id, name, createdBy).
		createdBy = args[0]
		name, code = code, name
	} else if len(args) == 3 {
		client, status, createdBy = args[0], args[1], args[2]
	} else {
		return errors.New("expected (name, code, client, status, createdBy)")
	}
	if !engagementCodeRE.MatchString(code) {
		return errors.New("code must be 1-64 letters, numbers, underscores, or hyphens")
	}
	if strings.TrimSpace(name) == "" {
		return errors.New("name is required")
	}
	if status == "" {
		status = "active"
	}
	_, err := d.db.Exec(`INSERT INTO engagements(id,name,client,status,created_at,created_by) VALUES(?,?,?,?,?,?)`, code, strings.TrimSpace(name), client, status, time.Now().Unix(), createdBy)
	if err != nil {
		return fmt.Errorf("engagement code already exists or is invalid: %w", err)
	}
	return nil
}
func (d *MasterDatabase) UpdateEngagement(id, name, client, status string) error {
	_, err := d.db.Exec(`UPDATE engagements SET name=?,client=?,status=? WHERE id=?`, name, client, status, id)
	return err
}
func (d *MasterDatabase) DeleteEngagement(id string) error {
	var beacons, servers int
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM beacons WHERE engagement_id=?`, id).Scan(&beacons); err != nil {
		return err
	}
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM dns_servers WHERE engagement_id=?`, id).Scan(&servers); err != nil {
		return err
	}
	if beacons > 0 || servers > 0 {
		return fmt.Errorf("engagement still owns %d beacon(s) and %d DNS server(s)", beacons, servers)
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM engagement_members WHERE engagement_id=?`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM engagements WHERE id=?`, id); err != nil {
		return err
	}
	return tx.Commit()
}
func (d *MasterDatabase) SetEngagementMembers(id string, operatorIDs []string) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`DELETE FROM engagement_members WHERE engagement_id=?`, id); err != nil {
		return err
	}
	for _, oid := range operatorIDs {
		if _, err = tx.Exec(`INSERT INTO engagement_members(engagement_id,operator_id,created_at) VALUES(?,?,?)`, id, oid, time.Now().Unix()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (api *APIServer) engagementScope(r *http.Request) (string, error) {
	// MCP tokens are bound by middleware metadata. Never let a caller override
	// that binding (and ignore a caller-supplied engagement for unbound tokens).
	if r.Header.Get("X-Session-Kind") == "mcp" {
		scope := strings.TrimSpace(r.Header.Get("X-Engagement-ID"))
		if scope == "" && r.Header.Get("X-Token-Admin") != "1" {
			return "", fmt.Errorf("token has no engagement scope")
		}
		return scope, nil
	}
	scope := strings.TrimSpace(r.Header.Get("X-Engagement-ID"))
	role := r.Header.Get("X-Operator-Role")
	if scope == "" {
		// Admins may work globally without a selected engagement. Everyone else
		// must be inside an engagement they are a member of.
		if role == "admin" {
			return "", nil
		}
		return "", fmt.Errorf("engagement scope required")
	}
	operatorID := r.Header.Get("X-Operator-ID")
	if operatorID == "" {
		return "", fmt.Errorf("engagement scope required")
	}
	if role == "admin" {
		return scope, nil
	}
	if !api.db.IsEngagementMember(scope, operatorID) {
		return "", fmt.Errorf("operator is not a member of this engagement")
	}
	return scope, nil
}

// isScopedDataPath reports whether a request targets engagement-owned operator
// data. Endpoints outside this set (engagement list, operator self-service)
// must remain reachable for operators who have not picked an engagement yet.
func isScopedDataPath(path string) bool {
	for _, prefix := range []string{
		"/api/beacons", "/api/tasks", "/api/dns-servers", "/api/listeners",
		"/api/stats", "/api/timeline", "/api/exfil",
	} {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func (api *APIServer) engagementObjectScopeMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if !isScopedDataPath(path) {
			next.ServeHTTP(w, r)
			return
		}
		scope, err := api.engagementScope(r)
		if err != nil {
			api.sendError(w, http.StatusForbidden, err.Error())
			return
		}
		id := mux.Vars(r)["id"]
		if scope != "" && id != "" {
			switch {
			case strings.Contains(path, "/beacons/"):
				if !api.scopedBeaconExists(id, scope) {
					api.sendError(w, http.StatusNotFound, "beacon not found")
					return
				}
			case strings.Contains(path, "/tasks/") && !strings.HasSuffix(path, "/tasks/bulk"):
				if !api.scopedTaskExists(id, scope) {
					api.sendError(w, http.StatusNotFound, "task not found")
					return
				}
			case strings.Contains(path, "/dns-servers/"), strings.Contains(path, "/listeners/"):
				var n int
				if api.db.db.QueryRow(`SELECT COUNT(*) FROM dns_servers WHERE id=? AND engagement_id=?`, id, scope).Scan(&n) != nil || n == 0 {
					api.sendError(w, http.StatusNotFound, "listener not found")
					return
				}
			case strings.Contains(path, "/exfil/transfers/"):
				if !api.scopedExfilExists(id, scope) {
					api.sendError(w, http.StatusNotFound, "exfil transfer not found")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (api *APIServer) engagementScopeError(w http.ResponseWriter, r *http.Request) (string, bool) {
	scope, err := api.engagementScope(r)
	if err != nil {
		api.sendError(w, http.StatusForbidden, err.Error())
		return "", false
	}
	return scope, true
}

func (api *APIServer) scopedBeaconExists(beaconID, scope string) bool {
	if scope == "" {
		return true
	}
	var n int
	return api.db.db.QueryRow(`SELECT COUNT(*) FROM beacons WHERE id=? AND engagement_id=?`, beaconID, scope).Scan(&n) == nil && n > 0
}

func (api *APIServer) scopedTaskExists(taskID, scope string) bool {
	if scope == "" {
		return true
	}
	var n int
	return api.db.db.QueryRow(`SELECT COUNT(*) FROM tasks t JOIN beacons b ON b.id=t.beacon_id WHERE t.id=? AND b.engagement_id=?`, taskID, scope).Scan(&n) == nil && n > 0
}

func (api *APIServer) engagementAdmin(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("X-Operator-Role") != "admin" {
		api.sendError(w, http.StatusForbidden, "admin role required")
		return false
	}
	return true
}
func (api *APIServer) handleListEngagements(w http.ResponseWriter, r *http.Request) {
	// A token is bound to one engagement, so it only ever sees that engagement
	// (the operator account's admin role does not widen a scoped token).
	if r.Header.Get("X-Session-Kind") == "mcp" {
		if scope := r.Header.Get("X-Engagement-ID"); scope != "" {
			es := []Engagement{}
			if e, err := api.db.GetEngagement(scope); err == nil && e.ID != "" {
				es = append(es, e)
			}
			api.sendJSON(w, map[string]interface{}{"success": true, "data": map[string]interface{}{"engagements": es}})
			return
		}
	}
	es, err := api.db.ListEngagementsForOperator(r.Header.Get("X-Operator-ID"), r.Header.Get("X-Operator-Role") == "admin")
	if err != nil {
		api.sendError(w, 500, "failed to list engagements")
		return
	}
	api.sendJSON(w, map[string]interface{}{"success": true, "data": map[string]interface{}{"engagements": es}})
}
func (api *APIServer) handleCreateEngagement(w http.ResponseWriter, r *http.Request) {
	if !api.engagementAdmin(w, r) {
		return
	}
	var q struct{ Name, Code, Client, Status string }
	if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
		api.sendError(w, 400, "invalid request body")
		return
	}
	if err := api.db.CreateEngagement(q.Name, q.Code, q.Client, q.Status, r.Header.Get("X-Operator-ID")); err != nil {
		api.sendError(w, 400, err.Error())
		return
	}
	id, _ := api.db.OperatorIDByUsername(r.Header.Get("X-Operator-Username"))
	if id != "" {
		_ = api.db.SetEngagementMembers(q.Code, []string{id})
	}
	e, err := api.db.GetEngagement(q.Code)
	if err != nil {
		api.sendError(w, 500, "failed to retrieve engagement")
		return
	}
	api.sendJSON(w, map[string]interface{}{"success": true, "data": map[string]interface{}{"engagement": e}})
}
func (api *APIServer) handleUpdateEngagement(w http.ResponseWriter, r *http.Request) {
	if !api.engagementAdmin(w, r) {
		return
	}
	var q struct{ Name, Client, Status string }
	if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
		api.sendError(w, 400, "invalid request body")
		return
	}
	id := mux.Vars(r)["id"]
	if _, err := api.db.GetEngagement(id); err != nil {
		api.sendError(w, 404, "engagement not found")
		return
	}
	if err := api.db.UpdateEngagement(id, q.Name, q.Client, q.Status); err != nil {
		api.sendError(w, 400, err.Error())
		return
	}
	e, _ := api.db.GetEngagement(id)
	api.sendJSON(w, map[string]interface{}{"success": true, "data": map[string]interface{}{"engagement": e}})
}
func (api *APIServer) handleDeleteEngagement(w http.ResponseWriter, r *http.Request) {
	if !api.engagementAdmin(w, r) {
		return
	}
	id := mux.Vars(r)["id"]
	if id == "default" {
		api.sendError(w, 400, "default engagement cannot be deleted")
		return
	}
	if _, err := api.db.GetEngagement(id); err != nil {
		api.sendError(w, 404, "engagement not found")
		return
	}
	if err := api.db.DeleteEngagement(id); err != nil {
		api.sendError(w, http.StatusConflict, err.Error())
		return
	}
	api.sendSuccess(w, "engagement deleted", nil)
}
func (api *APIServer) handleSetEngagementMembers(w http.ResponseWriter, r *http.Request) {
	if !api.engagementAdmin(w, r) {
		return
	}
	var q struct {
		Members []string `json:"members"`
	}
	if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
		api.sendError(w, 400, "invalid request body")
		return
	}
	id := mux.Vars(r)["id"]
	if _, err := api.db.GetEngagement(id); err != nil {
		api.sendError(w, 404, "engagement not found")
		return
	}
	oids := []string{}
	for _, u := range q.Members {
		oid, err := api.db.OperatorIDByUsername(u)
		if err == sql.ErrNoRows {
			api.sendError(w, 400, "unknown username: "+u)
			return
		}
		if err != nil {
			api.sendError(w, 500, "failed to resolve members")
			return
		}
		oids = append(oids, oid)
	}
	if err := api.db.SetEngagementMembers(id, oids); err != nil {
		api.sendError(w, 500, "failed to replace members")
		return
	}
	members, _ := api.db.EngagementMemberUsernames(id)
	api.sendJSON(w, map[string]interface{}{"success": true, "data": map[string]interface{}{"members": members}})
}

// scopedExfilExists reports whether an exfil transfer belongs to a DNS server
// inside the engagement scope. Transfers are attributed through source_dns,
// which records the DNS server id that delivered the chunks.
func (api *APIServer) scopedExfilExists(sessionID, scope string) bool {
	if scope == "" {
		return true
	}
	var n int
	err := api.db.db.QueryRow(`SELECT COUNT(*) FROM exfil_transfers t JOIN dns_servers d ON d.id = t.source_dns WHERE t.session_id = ? AND d.engagement_id = ?`, sessionID, scope).Scan(&n)
	return err == nil && n > 0
}

// filterExfilTransfers keeps only transfers whose source DNS server is in scope.
func (api *APIServer) filterExfilTransfers(transfers []ExfilTransfer, scope string) []ExfilTransfer {
	if scope == "" {
		return transfers
	}
	allowed := api.scopedDNSServerIDs(scope)
	out := []ExfilTransfer{}
	for _, t := range transfers {
		if allowed[t.SourceDNS] {
			out = append(out, t)
		}
	}
	return out
}

func (api *APIServer) scopedDNSServerIDs(scope string) map[string]bool {
	allowed := map[string]bool{}
	rows, err := api.db.db.Query(`SELECT id FROM dns_servers WHERE engagement_id = ?`, scope)
	if err != nil {
		return allowed
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			allowed[id] = true
		}
	}
	return allowed
}

func (api *APIServer) scopedStringSet(query, scope string) map[string]bool {
	set := map[string]bool{}
	rows, err := api.db.db.Query(query, scope)
	if err != nil {
		return set
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			set[id] = true
		}
	}
	return set
}

// filterTimelineByScope keeps only events that reference an object in scope.
// Stager events are not attributable to an engagement and are hidden when a
// scope is active.
func (api *APIServer) filterTimelineByScope(events []TimelineEvent, scope string) []TimelineEvent {
	if scope == "" {
		return events
	}
	beacons := api.scopedStringSet(`SELECT id FROM beacons WHERE engagement_id = ?`, scope)
	tasks := api.scopedStringSet(`SELECT t.id FROM tasks t JOIN beacons b ON b.id = t.beacon_id WHERE b.engagement_id = ?`, scope)
	exfil := api.scopedStringSet(`SELECT t.session_id FROM exfil_transfers t JOIN dns_servers d ON d.id = t.source_dns WHERE d.engagement_id = ?`, scope)
	out := []TimelineEvent{}
	for _, ev := range events {
		switch ev.Category {
		case "beacon":
			if beacons[ev.TargetID] {
				out = append(out, ev)
			}
		case "task":
			if tasks[ev.TargetID] {
				out = append(out, ev)
			}
		case "exfil":
			if exfil[ev.TargetID] {
				out = append(out, ev)
			}
		}
	}
	return out
}

// getDatabaseStatsForEngagement returns stats limited to one engagement.
func (api *APIServer) getDatabaseStatsForEngagement(scope string) (DatabaseStats, error) {
	var stats DatabaseStats
	db := api.db.db
	_ = db.QueryRow(`SELECT COUNT(*) FROM dns_servers WHERE engagement_id = ?`, scope).Scan(&stats.DNSServers)
	_ = db.QueryRow(`SELECT COUNT(*) FROM dns_servers WHERE engagement_id = ? AND status = 'active'`, scope).Scan(&stats.ActiveDNSServers)
	_ = db.QueryRow(`SELECT COUNT(*) FROM beacons WHERE engagement_id = ?`, scope).Scan(&stats.Beacons)
	cutoff := time.Now().Add(-24 * time.Hour).Unix()
	_ = db.QueryRow(`SELECT COUNT(*) FROM beacons WHERE engagement_id = ? AND last_seen > ? AND status = 'active'`, scope, cutoff).Scan(&stats.ActiveBeacons)
	_ = db.QueryRow(`SELECT COUNT(*) FROM tasks t JOIN beacons b ON b.id = t.beacon_id WHERE b.engagement_id = ?`, scope).Scan(&stats.Tasks)
	stats.TasksByStatus = map[string]int{}
	rows, err := db.Query(`SELECT t.status, COUNT(*) FROM tasks t JOIN beacons b ON b.id = t.beacon_id WHERE b.engagement_id = ? GROUP BY t.status`, scope)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var status string
			var count int
			if rows.Scan(&status, &count) == nil {
				stats.TasksByStatus[status] = count
			}
		}
	}
	// Operators and audit events are global; do not expose them in a scoped view.
	stats.Operators = 0
	stats.RecentAuditEvents = 0
	_ = db.QueryRow(`SELECT COUNT(*) FROM exfil_transfers t JOIN dns_servers d ON d.id = t.source_dns WHERE d.engagement_id = ?`, scope).Scan(&stats.ExfilTransfers)
	_ = db.QueryRow(`SELECT COUNT(*) FROM exfil_transfers t JOIN dns_servers d ON d.id = t.source_dns WHERE d.engagement_id = ? AND t.status = 'complete'`, scope).Scan(&stats.CompletedExfilTransfers)
	return stats, nil
}

// requireAdminScope guards operator endpoints that expose global data which is
// not attributable to a single engagement (controller logs, build artifacts,
// Wraith configs, the global infrastructure map). Only admins, or API tokens
// carrying the admin capability, may read them.
func (api *APIServer) requireAdminScope(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("X-Operator-Role") == "admin" || r.Header.Get("X-Token-Admin") == "1" {
		return true
	}
	api.sendError(w, http.StatusForbidden, "admin role required for global data")
	return false
}
