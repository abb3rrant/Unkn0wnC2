package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Tool is one MCP tool. Capability is the Archon token capability its API
// calls need; tools the token cannot use are hidden from tools/list.
type Tool struct {
	Name        string
	Description string
	Capability  string
	InputSchema map[string]interface{}
	Handler     func(s *Server, args map[string]interface{}) (interface{}, error)
}

func (t *Tool) describe() map[string]interface{} {
	return map[string]interface{}{
		"name":        t.Name,
		"description": t.Description,
		"inputSchema": t.InputSchema,
	}
}

func propString(desc string) map[string]interface{} {
	return map[string]interface{}{"type": "string", "description": desc}
}
func propBool(desc string) map[string]interface{} {
	return map[string]interface{}{"type": "boolean", "description": desc}
}
func propInt(desc string, min, max int) map[string]interface{} {
	return map[string]interface{}{"type": "integer", "description": desc, "minimum": min, "maximum": max}
}
func propEnum(desc string, values ...string) map[string]interface{} {
	return map[string]interface{}{"type": "string", "description": desc, "enum": values}
}
func propStringArray(desc string) map[string]interface{} {
	return map[string]interface{}{
		"type":        "array",
		"description": desc,
		"items":       map[string]interface{}{"type": "string"},
	}
}
func objSchema(props map[string]interface{}, required ...string) map[string]interface{} {
	s := map[string]interface{}{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

// allTools is the full registry. Visibility is filtered per token later.
func allTools() []*Tool {
	return []*Tool{
		{
			Name:        "whoami",
			Description: "Show the operator and API token behind this MCP session: token name, capabilities, egress level and bound engagement.",
			Capability:  "",
			InputSchema: objSchema(map[string]interface{}{}),
			Handler:     toolWhoami,
		},
		{
			Name:        "list_beacons",
			Description: "List beacons in the token's engagement, newest first. Optional status (online / offline), os and search filters are applied to the results. Returns beacons with pagination totals.",
			Capability:  "beacons:read",
			InputSchema: objSchema(map[string]interface{}{
				"status": propEnum("Filter by liveness or beacon status", "online", "offline", "active", "exfiltrating"),
				"os":     propString("Filter by operating system, for example windows or linux"),
				"search": propString("Case-insensitive substring match on hostname, username, beacon ID, IP or beacon name"),
				"limit":  propInt("Maximum beacons to return (default 25, max 200)", 1, 200),
				"offset": propInt("Pagination offset (default 0)", 0, 1000000),
			}),
			Handler: toolListBeacons,
		},
		{
			Name:        "get_beacon",
			Description: "Get one beacon by ID: host details, OS, IP, DNS server, last seen, transport-relevant fields and timestamps.",
			Capability:  "beacons:read",
			InputSchema: objSchema(map[string]interface{}{
				"beacon_id": propString("Beacon ID"),
			}, "beacon_id"),
			Handler: toolGetBeacon,
		},
		{
			Name:        "list_tasks",
			Description: "List tasks in the token's engagement, newest first, optionally filtered by status or beacon.",
			Capability:  "tasks:read",
			InputSchema: objSchema(map[string]interface{}{
				"status":    propEnum("Filter by task status", "pending", "sent", "completed", "failed"),
				"beacon_id": propString("Only tasks for this beacon ID"),
				"limit":     propInt("Maximum tasks to return (default 25, max 200)", 1, 200),
				"offset":    propInt("Pagination offset (default 0)", 0, 1000000),
			}),
			Handler: toolListTasks,
		},
		{
			Name:        "get_task",
			Description: "Get one task by ID, including its result when the task is completed or failed.",
			Capability:  "tasks:read",
			InputSchema: objSchema(map[string]interface{}{
				"task_id": propString("Task ID (for example T0001)"),
			}, "task_id"),
			Handler: toolGetTask,
		},
		{
			Name:        "get_task_result",
			Description: "Get just the output of a task (results:read). Output is truncated to the token's egress level.",
			Capability:  "results:read",
			InputSchema: objSchema(map[string]interface{}{
				"task_id": propString("Task ID"),
			}, "task_id"),
			Handler: toolGetTaskResult,
		},
		{
			Name:        "send_command",
			Description: "Queue a shell command on one or more beacons. Returns the created task IDs; the output arrives asynchronously (poll get_task). Sending executes on the target, so only use it with authorization.",
			Capability:  "tasks:write",
			InputSchema: objSchema(map[string]interface{}{
				"beacon_ids": propStringArray("Beacon IDs to task (at least one)"),
				"command":    propString("Shell command, a built-in command (exfil, setvar, ...), or bof:<name>"),
			}, "beacon_ids", "command"),
			Handler: toolSendCommand,
		},
		{
			Name:        "send_bof",
			Description: "Run a Beacon Object File in-process on a beacon (HTTP or dual transport, Windows/amd64, up to 512 KiB). Pass the COFF object as base64 in data_base64. Returns the task ID; poll get_task for output.",
			Capability:  "tasks:write",
			InputSchema: objSchema(map[string]interface{}{
				"beacon_id":   propString("Target beacon ID"),
				"data_base64": propString("Base64-encoded COFF object (.bof / .o)"),
				"name":        propString("Module name (optional)"),
				"args":        propString("Arguments passed to the BOF (optional)"),
			}, "beacon_id", "data_base64"),
			Handler: toolSendBOF,
		},
		{
			Name:        "set_beacon_domain",
			Description: "Enable or disable a Shadow Mesh domain for a beacon. Archon queues an update_domains task so the change is applied on the next check-in.",
			Capability:  "beacons:write",
			InputSchema: objSchema(map[string]interface{}{
				"beacon_id": propString("Beacon ID"),
				"domain":    propString("Domain to toggle"),
				"active":    propBool("true to enable the domain, false to disable it"),
			}, "beacon_id", "domain", "active"),
			Handler: toolSetBeaconDomain,
		},
		{
			Name:        "apply_transport",
			Description: "Push a transport configuration to a live beacon (or all beacons in the engagement): dns, http or dual. For http/dual pass listeners: the profile-shaped listener objects (same shape as the HTTPListenerSpec used by POST /api/http/transport). Returns the beacons queued.",
			Capability:  "listeners:write",
			InputSchema: objSchema(map[string]interface{}{
				"beacon_id":               propString("Target beacon ID (omit when all=true)"),
				"all":                     propBool("Apply to every beacon in the engagement"),
				"mode":                    propEnum("Transport mode", "dns", "http", "dual"),
				"listeners":               map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "object"}, "description": "HTTP listener specs for http/dual mode (same objects as the HTTPListenerSpec used by POST /api/http/transport)"},
				"fallback_after_failures": propInt("Dual mode: HTTP failures before falling back to DNS", 0, 100),
				"retry_backoff_secs":      propInt("Dual mode: seconds before retrying HTTP", 0, 86400),
				"dns_weight":              propInt("Dual mode: relative DNS check-in weight", 0, 1000),
				"http_weight":             propInt("Dual mode: relative HTTP check-in weight", 0, 1000),
			}, "mode"),
			Handler: toolApplyTransport,
		},
		{
			Name:        "list_listeners",
			Description: "List DNS servers (listeners) in the token's engagement with their status, beacon/task counts and assigned HTTP profiles.",
			Capability:  "listeners:read",
			InputSchema: objSchema(map[string]interface{}{}),
			Handler:     toolListListeners,
		},
		{
			Name:        "get_listener",
			Description: "Get one listener: its record, assigned HTTP profiles, available profiles and what the listener reports it is serving.",
			Capability:  "listeners:read",
			InputSchema: objSchema(map[string]interface{}{
				"listener_id": propString("Listener (DNS server) ID"),
			}, "listener_id"),
			Handler: toolGetListener,
		},
		{
			Name:        "list_http_profiles",
			Description: "List malleable HTTP profiles stored in Archon (name, document, updated_at).",
			Capability:  "listeners:read",
			InputSchema: objSchema(map[string]interface{}{}),
			Handler:     toolListHTTPProfiles,
		},
		{
			Name:        "get_http_profile",
			Description: "Get one HTTP profile document by name.",
			Capability:  "listeners:read",
			InputSchema: objSchema(map[string]interface{}{
				"name": propString("Profile name"),
			}, "name"),
			Handler: toolGetHTTPProfile,
		},
		{
			Name:        "list_exfil_transfers",
			Description: "List exfil transfers in the token's engagement with file name, size, chunk progress and status.",
			Capability:  "exfil:read",
			InputSchema: objSchema(map[string]interface{}{
				"limit":  propInt("Maximum transfers to return (default 25, max 200)", 1, 200),
				"offset": propInt("Pagination offset (default 0)", 0, 1000000),
			}),
			Handler: toolListExfilTransfers,
		},
		{
			Name:        "get_stats",
			Description: "Engagement summary counts: beacons, DNS servers, tasks by status, exfil transfers.",
			Capability:  "beacons:read",
			InputSchema: objSchema(map[string]interface{}{}),
			Handler:     toolGetStats,
		},
		{
			Name:        "get_timeline",
			Description: "Recent activity for the engagement: beacon check-ins, task events and exfil events, newest first.",
			Capability:  "beacons:read",
			InputSchema: objSchema(map[string]interface{}{
				"limit": propInt("Maximum events to return (default 50, max 500)", 1, 500),
			}),
			Handler: toolGetTimeline,
		},
	}
}

// ---- argument helpers ----

func str(v interface{}) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		if t == float64(int64(t)) {
			return fmt.Sprintf("%d", int64(t))
		}
		return fmt.Sprintf("%v", t)
	default:
		return ""
	}
}

func num(v interface{}) float64 {
	if f, ok := v.(float64); ok {
		return f
	}
	return 0
}

func argString(args map[string]interface{}, key string, required bool) (string, error) {
	v, ok := args[key]
	if !ok || v == nil {
		if required {
			return "", fmt.Errorf("missing required argument: %s", key)
		}
		return "", nil
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("argument %s must be a string", key)
	}
	s = strings.TrimSpace(s)
	if required && s == "" {
		return "", fmt.Errorf("argument %s must not be empty", key)
	}
	return s, nil
}

func argInt(args map[string]interface{}, key string, def, min, max int) (int, error) {
	v, ok := args[key]
	if !ok || v == nil {
		return def, nil
	}
	f, ok := v.(float64)
	if !ok || f != float64(int64(f)) {
		return 0, fmt.Errorf("argument %s must be an integer", key)
	}
	n := int(f)
	if n < min || n > max {
		return 0, fmt.Errorf("argument %s must be between %d and %d", key, min, max)
	}
	return n, nil
}

func argBool(args map[string]interface{}, key string, required bool) (bool, bool, error) {
	v, ok := args[key]
	if !ok || v == nil {
		if required {
			return false, false, fmt.Errorf("missing required argument: %s", key)
		}
		return false, false, nil
	}
	b, ok := v.(bool)
	if !ok {
		return false, false, fmt.Errorf("argument %s must be a boolean", key)
	}
	return b, true, nil
}

func argStrings(args map[string]interface{}, key string, required bool) ([]string, error) {
	v, ok := args[key]
	if !ok || v == nil {
		if required {
			return nil, fmt.Errorf("missing required argument: %s", key)
		}
		return nil, nil
	}
	raw, ok := v.([]interface{})
	if !ok {
		return nil, fmt.Errorf("argument %s must be an array of strings", key)
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		s, ok := item.(string)
		if !ok || strings.TrimSpace(s) == "" {
			return nil, fmt.Errorf("argument %s must contain only non-empty strings", key)
		}
		out = append(out, strings.TrimSpace(s))
	}
	if required && len(out) == 0 {
		return nil, fmt.Errorf("argument %s must contain at least one entry", key)
	}
	return out, nil
}

// ---- result helpers ----

func toSlice(v interface{}) []interface{} {
	s, _ := v.([]interface{})
	return s
}

func onlineTime(v interface{}) bool {
	s := str(v)
	if s == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		// timestamps can carry fractional seconds
		t, err = time.Parse(time.RFC3339Nano, s)
		if err != nil {
			return false
		}
	}
	return time.Since(t) < 10*time.Minute
}

func matchesSearch(search string, fields ...interface{}) bool {
	for _, f := range fields {
		if strings.Contains(strings.ToLower(str(f)), search) {
			return true
		}
	}
	return false
}

func pageOf(items []interface{}, offset, limit int) []interface{} {
	if offset >= len(items) {
		return []interface{}{}
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	return items[offset:end]
}

// ---- handlers ----

func toolWhoami(s *Server, _ map[string]interface{}) (interface{}, error) {
	raw, err := s.client.getJSON("/api/auth/me")
	if err != nil {
		return nil, err
	}
	data, _ := raw["data"].(map[string]interface{})
	return data, nil
}

func toolListBeacons(s *Server, args map[string]interface{}) (interface{}, error) {
	limit, err := argInt(args, "limit", 25, 1, 200)
	if err != nil {
		return nil, err
	}
	offset, err := argInt(args, "offset", 0, 0, 1000000)
	if err != nil {
		return nil, err
	}
	status, err := argString(args, "status", false)
	if err != nil {
		return nil, err
	}
	osFilter, err := argString(args, "os", false)
	if err != nil {
		return nil, err
	}
	search, err := argString(args, "search", false)
	if err != nil {
		return nil, err
	}
	status = strings.ToLower(status)
	osFilter = strings.ToLower(osFilter)
	search = strings.ToLower(search)

	path := fmt.Sprintf("/api/beacons?limit=%d&offset=%d", limit, offset)
	filtered := status != "" || osFilter != "" || search != ""
	if filtered {
		// The API pages before any filter, so pull one large page and filter here.
		path = "/api/beacons?limit=500&offset=0"
	}
	raw, err := s.client.getJSON(path)
	if err != nil {
		return nil, err
	}
	items := toSlice(raw["data"])
	if items == nil {
		items = toSlice(raw["beacons"])
	}
	total := 0
	if p, ok := raw["pagination"].(map[string]interface{}); ok {
		total = int(num(p["total"]))
	}
	if filtered {
		kept := make([]interface{}, 0, len(items))
		for _, it := range items {
			m, _ := it.(map[string]interface{})
			if m == nil {
				continue
			}
			online := onlineTime(m["last_seen"])
			switch status {
			case "":
			case "online":
				if !online {
					continue
				}
			case "offline":
				if online {
					continue
				}
			default:
				if strings.ToLower(str(m["status"])) != status {
					continue
				}
			}
			if osFilter != "" && strings.ToLower(str(m["os"])) != osFilter {
				continue
			}
			if search != "" && !matchesSearch(search, m["hostname"], m["username"], m["id"], m["ip_address"], m["beacon_name"]) {
				continue
			}
			kept = append(kept, it)
		}
		total = len(kept)
		items = pageOf(kept, offset, limit)
	}
	return map[string]interface{}{
		"beacons": items,
		"total":   total,
		"limit":   limit,
		"offset":  offset,
	}, nil
}

func toolGetBeacon(s *Server, args map[string]interface{}) (interface{}, error) {
	id, err := argString(args, "beacon_id", true)
	if err != nil {
		return nil, err
	}
	return s.client.getJSON("/api/beacons/" + url.PathEscape(id))
}

func toolListTasks(s *Server, args map[string]interface{}) (interface{}, error) {
	limit, err := argInt(args, "limit", 25, 1, 200)
	if err != nil {
		return nil, err
	}
	offset, err := argInt(args, "offset", 0, 0, 1000000)
	if err != nil {
		return nil, err
	}
	status, err := argString(args, "status", false)
	if err != nil {
		return nil, err
	}
	beaconID, err := argString(args, "beacon_id", false)
	if err != nil {
		return nil, err
	}
	status = strings.ToLower(status)

	path := fmt.Sprintf("/api/tasks?limit=%d&offset=%d", limit, offset)
	filtered := status != "" || beaconID != ""
	if filtered {
		path = "/api/tasks?limit=1000&offset=0"
	}
	raw, err := s.client.getJSON(path)
	if err != nil {
		return nil, err
	}
	items := toSlice(raw["tasks"])
	total := 0
	if p, ok := raw["pagination"].(map[string]interface{}); ok {
		total = int(num(p["total"]))
	}
	if filtered {
		kept := make([]interface{}, 0, len(items))
		for _, it := range items {
			m, _ := it.(map[string]interface{})
			if m == nil {
				continue
			}
			if status != "" && strings.ToLower(str(m["status"])) != status {
				continue
			}
			if beaconID != "" && str(m["beacon_id"]) != beaconID {
				continue
			}
			kept = append(kept, it)
		}
		total = len(kept)
		items = pageOf(kept, offset, limit)
	}
	return map[string]interface{}{
		"tasks":  items,
		"total":  total,
		"limit":  limit,
		"offset": offset,
	}, nil
}

func toolGetTask(s *Server, args map[string]interface{}) (interface{}, error) {
	id, err := argString(args, "task_id", true)
	if err != nil {
		return nil, err
	}
	return s.client.getJSON("/api/tasks/" + url.PathEscape(id))
}

func toolGetTaskResult(s *Server, args map[string]interface{}) (interface{}, error) {
	id, err := argString(args, "task_id", true)
	if err != nil {
		return nil, err
	}
	return s.client.getJSON("/api/tasks/" + url.PathEscape(id) + "/result")
}

func toolSendCommand(s *Server, args map[string]interface{}) (interface{}, error) {
	ids, err := argStrings(args, "beacon_ids", true)
	if err != nil {
		return nil, err
	}
	command, err := argString(args, "command", true)
	if err != nil {
		return nil, err
	}
	return s.client.do(http.MethodPost, "/api/beacons/bulk/task", map[string]interface{}{
		"beacon_ids": ids,
		"command":    command,
	})
}

func toolSendBOF(s *Server, args map[string]interface{}) (interface{}, error) {
	id, err := argString(args, "beacon_id", true)
	if err != nil {
		return nil, err
	}
	data, err := argString(args, "data_base64", true)
	if err != nil {
		return nil, err
	}
	name, err := argString(args, "name", false)
	if err != nil {
		return nil, err
	}
	bofArgs, err := argString(args, "args", false)
	if err != nil {
		return nil, err
	}
	return s.client.do(http.MethodPost, "/api/beacons/"+url.PathEscape(id)+"/bof", map[string]interface{}{
		"name": name,
		"args": bofArgs,
		"data": data,
	})
}

func toolSetBeaconDomain(s *Server, args map[string]interface{}) (interface{}, error) {
	id, err := argString(args, "beacon_id", true)
	if err != nil {
		return nil, err
	}
	domain, err := argString(args, "domain", true)
	if err != nil {
		return nil, err
	}
	active, _, err := argBool(args, "active", true)
	if err != nil {
		return nil, err
	}
	return s.client.do(http.MethodPut, "/api/beacons/"+url.PathEscape(id)+"/domains", map[string]interface{}{
		"domain": domain,
		"active": active,
	})
}

func toolApplyTransport(s *Server, args map[string]interface{}) (interface{}, error) {
	mode, err := argString(args, "mode", true)
	if err != nil {
		return nil, err
	}
	switch mode {
	case "dns", "http", "dual":
	default:
		return nil, fmt.Errorf("argument mode must be dns, http or dual")
	}
	body := map[string]interface{}{"mode": mode}
	beaconID, err := argString(args, "beacon_id", false)
	if err != nil {
		return nil, err
	}
	all, _, err := argBool(args, "all", false)
	if err != nil {
		return nil, err
	}
	if all {
		body["all"] = true
	} else if beaconID != "" {
		body["beacon_id"] = beaconID
	} else {
		return nil, fmt.Errorf("one of beacon_id or all=true is required")
	}
	if fb, err := argInt(args, "fallback_after_failures", 0, 0, 100); err != nil {
		return nil, err
	} else if fb > 0 {
		body["fallback_after_failures"] = fb
	}
	if rb, err := argInt(args, "retry_backoff_secs", 0, 0, 86400); err != nil {
		return nil, err
	} else if rb > 0 {
		body["retry_backoff_secs"] = rb
	}
	if dw, err := argInt(args, "dns_weight", -1, 0, 1000); err != nil {
		return nil, err
	} else if dw >= 0 {
		body["dns_weight"] = dw
	}
	if hw, err := argInt(args, "http_weight", -1, 0, 1000); err != nil {
		return nil, err
	} else if hw >= 0 {
		body["http_weight"] = hw
	}
	if v, ok := args["listeners"]; ok && v != nil {
		arr, ok := v.([]interface{})
		if !ok {
			return nil, fmt.Errorf("argument listeners must be an array of listener objects")
		}
		body["listeners"] = arr
	}
	return s.client.do(http.MethodPost, "/api/http/transport", body)
}

func toolListListeners(s *Server, _ map[string]interface{}) (interface{}, error) {
	raw, err := s.client.getJSON("/api/dns-servers")
	if err != nil {
		return nil, err
	}
	return map[string]interface{}{
		"servers":   raw["servers"],
		"listeners": raw["listeners"],
	}, nil
}

func toolGetListener(s *Server, args map[string]interface{}) (interface{}, error) {
	id, err := argString(args, "listener_id", true)
	if err != nil {
		return nil, err
	}
	raw, err := s.client.getJSON("/api/listeners/" + url.PathEscape(id))
	if err != nil {
		return nil, err
	}
	if data, ok := raw["data"].(map[string]interface{}); ok {
		return data, nil
	}
	return raw, nil
}

func toolListHTTPProfiles(s *Server, _ map[string]interface{}) (interface{}, error) {
	raw, err := s.client.getJSON("/api/http/profiles")
	if err != nil {
		return nil, err
	}
	data, _ := raw["data"].(map[string]interface{})
	return map[string]interface{}{
		"profiles": data["profiles"],
		"count":    data["count"],
	}, nil
}

func toolGetHTTPProfile(s *Server, args map[string]interface{}) (interface{}, error) {
	name, err := argString(args, "name", true)
	if err != nil {
		return nil, err
	}
	raw, err := s.client.getJSON("/api/http/profiles/" + url.PathEscape(name))
	if err != nil {
		return nil, err
	}
	if data, ok := raw["data"].(map[string]interface{}); ok {
		return data, nil
	}
	return raw, nil
}

func toolListExfilTransfers(s *Server, args map[string]interface{}) (interface{}, error) {
	limit, err := argInt(args, "limit", 25, 1, 200)
	if err != nil {
		return nil, err
	}
	offset, err := argInt(args, "offset", 0, 0, 1000000)
	if err != nil {
		return nil, err
	}
	raw, err := s.client.getJSON(fmt.Sprintf("/api/exfil/transfers?limit=%d&offset=%d", limit, offset))
	if err != nil {
		return nil, err
	}
	data, _ := raw["data"].(map[string]interface{})
	if data == nil {
		return raw, nil
	}
	return data, nil
}

func toolGetStats(s *Server, _ map[string]interface{}) (interface{}, error) {
	return s.client.getJSON("/api/stats")
}

func toolGetTimeline(s *Server, args map[string]interface{}) (interface{}, error) {
	limit, err := argInt(args, "limit", 50, 1, 500)
	if err != nil {
		return nil, err
	}
	raw, err := s.client.getJSON(fmt.Sprintf("/api/timeline?limit=%d", limit))
	if err != nil {
		return nil, err
	}
	data, _ := raw["data"].(map[string]interface{})
	if data == nil {
		return raw, nil
	}
	return data, nil
}
