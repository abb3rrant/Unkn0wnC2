// Package main implements WebSocket functionality for real-time updates
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/websocket"
)

// WebSocketHub manages WebSocket connections and broadcasting
type WebSocketHub struct {
	clients    map[*WebSocketClient]bool
	broadcast  chan WSMessage
	register   chan *WebSocketClient
	unregister chan *WebSocketClient
	mutex      sync.RWMutex
}

// WebSocketClient represents a connected WebSocket client
type WebSocketClient struct {
	hub       *WebSocketHub
	conn      *websocket.Conn
	send      chan []byte
	userID    string
	username  string
	scope     string // engagement id the client is viewing; "" = global (admin)
	authorize func() bool
	expiresAt time.Time
}

// WSMessage represents a WebSocket message
type WSMessage struct {
	Type    string      `json:"type"`
	Payload interface{} `json:"payload"`
}

var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
	CheckOrigin:     websocketOriginAllowed,
}

func websocketOriginAllowed(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" || r.Host == "" {
		return false
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" || parsed.User != nil {
		return false
	}
	return strings.EqualFold(parsed.Host, r.Host)
}

// Global WebSocket hub
var wsHub *WebSocketHub

// NewWebSocketHub creates a new WebSocket hub
func NewWebSocketHub() *WebSocketHub {
	return &WebSocketHub{
		clients:    make(map[*WebSocketClient]bool),
		broadcast:  make(chan WSMessage, 256),
		register:   make(chan *WebSocketClient),
		unregister: make(chan *WebSocketClient),
	}
}

// Run starts the WebSocket hub
func (h *WebSocketHub) Run() {
	for {
		select {
		case client := <-h.register:
			h.mutex.Lock()
			h.clients[client] = true
			h.mutex.Unlock()
			LogDebug("WebSocket client connected: %s", client.username)

		case client := <-h.unregister:
			h.mutex.Lock()
			if _, ok := h.clients[client]; ok {
				delete(h.clients, client)
				close(client.send)
			}
			h.mutex.Unlock()
			LogDebug("WebSocket client disconnected: %s", client.username)

		case message := <-h.broadcast:
			data, err := json.Marshal(message)
			if err != nil {
				LogError("Failed to marshal WebSocket message: %v", err)
				continue
			}

			// Engagement-scoped clients only receive events for objects that
			// belong to their engagement. Global events (logs, notifications)
			// are reserved for unscoped admin sessions.
			eventScope, scoped := wsMessageEngagement(message.Type, message.Payload)

			h.mutex.RLock()
			for client := range h.clients {
				if client.scope != "" && (!scoped || eventScope != client.scope) {
					continue
				}
				select {
				case client.send <- data:
				default:
					// Cannot delete from map under RLock — send to unregister channel instead
					go func(c *WebSocketClient) {
						h.unregister <- c
					}(client)
				}
			}
			h.mutex.RUnlock()
		}
	}
}

// Broadcast sends a message to all connected clients
func (h *WebSocketHub) Broadcast(msgType string, payload interface{}) {
	h.broadcast <- WSMessage{Type: msgType, Payload: payload}
}

// ClientCount returns the number of connected clients
func (h *WebSocketHub) ClientCount() int {
	h.mutex.RLock()
	defer h.mutex.RUnlock()
	return len(h.clients)
}

// readPump reads messages from the WebSocket connection
func (c *WebSocketClient) readPump() {
	defer func() {
		c.hub.unregister <- c
		c.conn.Close()
	}()

	c.conn.SetReadLimit(4096)
	c.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	c.conn.SetPongHandler(func(string) error {
		c.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		return nil
	})

	for {
		_, message, err := c.conn.ReadMessage()
		if err != nil {
			if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseAbnormalClosure) {
				LogDebug("WebSocket error: %v", err)
			}
			break
		}

		// Handle incoming messages from client
		var msg WSMessage
		if err := json.Unmarshal(message, &msg); err != nil {
			continue
		}

		// Process client messages if needed (e.g., subscribe to specific events)
		LogDebug("WebSocket message from %s: %s", c.username, msg.Type)
	}
}

// sessionAuthorized fails closed and sends a policy close before terminating.
// It is called only by the write pump, including before each queued event.
func (c *WebSocketClient) sessionAuthorized() bool {
	if c.authorize != nil && c.authorize() {
		return true
	}
	_ = c.conn.WriteControl(websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "session is no longer authorized"),
		time.Now().Add(10*time.Second))
	return false
}

// writePump rechecks authorization before every event and while idle. Expiry has
// its own timer so heartbeat pongs cannot extend a JWT's authorization lifetime.
func (c *WebSocketClient) writePump() {
	ticker := time.NewTicker(30 * time.Second)
	authorizationTicker := time.NewTicker(5 * time.Second)
	defer func() {
		ticker.Stop()
		authorizationTicker.Stop()
		c.conn.Close()
	}()
	var expires <-chan time.Time
	if !c.expiresAt.IsZero() {
		timer := time.NewTimer(time.Until(c.expiresAt))
		defer timer.Stop()
		expires = timer.C
	}
	if !c.sessionAuthorized() {
		return
	}
	for {
		select {
		case message, ok := <-c.send:
			if !c.sessionAuthorized() {
				return
			}
			c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if !ok {
				c.conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}
			if err := c.conn.WriteMessage(websocket.TextMessage, message); err != nil {
				return
			}
		case <-authorizationTicker.C:
			if !c.sessionAuthorized() {
				return
			}
		case <-expires:
			c.sessionAuthorized()
			return
		case <-ticker.C:
			if !c.sessionAuthorized() {
				return
			}
			c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

// websocketSessionAuthorized deliberately bypasses the revocation cache. A
// persistent session must exist, belong to this operator, and remain active.
func (api *APIServer) websocketSessionAuthorized(claims *Claims) bool {
	if claims.JTI == "" || claims.ExpiresAt == nil || !time.Now().Before(claims.ExpiresAt.Time) {
		return false
	}
	var allowed bool
	err := api.db.db.QueryRow(`
		SELECT EXISTS (
			SELECT 1 FROM sessions s JOIN operators o ON o.id = s.operator_id
			WHERE s.jti = ? AND s.operator_id = ? AND s.is_revoked = 0
			AND s.expires_at > ? AND o.is_active = 1
		)
	`, claims.JTI, claims.OperatorID, time.Now().Unix()).Scan(&allowed)
	return err == nil && allowed
}

// wsScopeResolver resolves the engagement that owns the object an event refers
// to. It is installed by the API server (it needs the database). ok=false means
// the event is global (logs, notifications) and is only sent to unscoped admins.
var wsScopeResolver func(msgType string, payload interface{}) (string, bool)

func wsMessageEngagement(msgType string, payload interface{}) (string, bool) {
	if wsScopeResolver == nil {
		return "", false
	}
	return wsScopeResolver(msgType, payload)
}

func (api *APIServer) resolveWSMessageScope(msgType string, payload interface{}) (string, bool) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", false
	}
	var m map[string]interface{}
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", false
	}
	str := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := m[k].(string); ok && v != "" {
				return v
			}
		}
		return ""
	}
	var scope string
	switch msgType {
	case "beacon_update":
		id := str("id", "beacon_id")
		if id == "" {
			return "", false
		}
		_ = api.db.db.QueryRow(`SELECT COALESCE(engagement_id,'') FROM beacons WHERE id=?`, id).Scan(&scope)
	case "task_update":
		if id := str("beacon_id"); id != "" {
			_ = api.db.db.QueryRow(`SELECT COALESCE(engagement_id,'') FROM beacons WHERE id=?`, id).Scan(&scope)
		} else if tid := str("task_id", "id"); tid != "" {
			_ = api.db.db.QueryRow(`SELECT COALESCE(b.engagement_id,'') FROM tasks t JOIN beacons b ON b.id=t.beacon_id WHERE t.id=?`, tid).Scan(&scope)
		}
	case "exfil_update":
		sid := str("session_id", "id")
		if sid == "" {
			return "", false
		}
		_ = api.db.db.QueryRow(`SELECT COALESCE(d.engagement_id,'') FROM exfil_transfers t JOIN dns_servers d ON d.id=t.source_dns WHERE t.session_id=?`, sid).Scan(&scope)
	case "dns_server_update":
		id := str("id", "server_id")
		if id == "" {
			return "", false
		}
		_ = api.db.db.QueryRow(`SELECT COALESCE(engagement_id,'') FROM dns_servers WHERE id=?`, id).Scan(&scope)
	default:
		return "", false
	}
	return scope, scope != ""
}

// handleWebSocket handles WebSocket upgrade requests
func (api *APIServer) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	// Verify authentication from cookie
	cookie, err := r.Cookie("session_token")
	if err != nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	// Parse and validate token
	claims := &Claims{}
	token, err := jwt.ParseWithClaims(cookie.Value, claims, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return api.jwtSecret, nil
	})

	if err != nil || !token.Valid {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	if !api.websocketSessionAuthorized(claims) {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	operator, err := api.db.GetOperator(claims.OperatorID)
	if err != nil || operator.ID == "" || !operator.IsActive {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	// The client tells us which engagement view it is showing. Non-admin
	// operators must be members of that engagement; admins may stay unscoped.
	scope := strings.TrimSpace(r.URL.Query().Get("engagement"))
	if operator.Role != "admin" {
		if scope == "" || !api.db.IsEngagementMember(scope, operator.ID) {
			http.Error(w, "engagement scope required", http.StatusForbidden)
			return
		}
	}

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		LogError("WebSocket upgrade failed: %v", err)
		return
	}

	client := &WebSocketClient{
		hub:       wsHub,
		conn:      conn,
		send:      make(chan []byte, 256),
		userID:    operator.ID,
		username:  operator.Username,
		scope:     scope,
		authorize: func() bool { return api.websocketSessionAuthorized(claims) },
	}
	if claims.ExpiresAt != nil {
		client.expiresAt = claims.ExpiresAt.Time
	}

	wsHub.register <- client

	go client.writePump()
	go client.readPump()
}

// BroadcastBeaconUpdate broadcasts a beacon update to all clients
func BroadcastBeaconUpdate(beacon interface{}) {
	if wsHub != nil {
		wsHub.Broadcast("beacon_update", beacon)
	}
}

// BroadcastTaskUpdate broadcasts a task update to all clients
func BroadcastTaskUpdate(task interface{}) {
	if wsHub != nil {
		wsHub.Broadcast("task_update", task)
	}
}

// BroadcastExfilUpdate broadcasts an exfil update to all clients
func BroadcastExfilUpdate(exfil interface{}) {
	if wsHub != nil {
		wsHub.Broadcast("exfil_update", exfil)
	}
}

// BroadcastStagerUpdate broadcasts a stager session update to all clients
func BroadcastStagerUpdate(stager interface{}) {
	if wsHub != nil {
		wsHub.Broadcast("stager_update", stager)
	}
}

// BroadcastDNSServerUpdate broadcasts a DNS server update to all clients
func BroadcastDNSServerUpdate(server interface{}) {
	if wsHub != nil {
		wsHub.Broadcast("dns_server_update", server)
	}
}

// BroadcastLog broadcasts a log entry to all connected clients for live log viewing.
// WebSocket-related messages are excluded to avoid feedback loops and noise.
func BroadcastLog(level, message string) {
	if wsHub == nil {
		return
	}
	if strings.Contains(message, "WebSocket") {
		return
	}
	wsHub.Broadcast("log_entry", map[string]string{
		"timestamp": time.Now().Format("2006-01-02 15:04:05"),
		"level":     strings.ToLower(level),
		"message":   message,
	})
}

// BroadcastNotification broadcasts a general notification to all clients
func BroadcastNotification(message string, notifType string) {
	if wsHub != nil {
		wsHub.Broadcast("notification", map[string]string{
			"message": message,
			"type":    notifType,
		})
	}
}

// InitWebSocketHub initializes the global WebSocket hub
func InitWebSocketHub() {
	wsHub = NewWebSocketHub()
	go wsHub.Run()
	LogInfo("WebSocket hub initialized")
}

// ==========================================
// Log Viewing API
// ==========================================

// LogEntry represents a parsed log line
type LogEntry struct {
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"`
	Message   string `json:"message"`
	Raw       string `json:"raw"`
}

// handleGetLogs returns log file contents
func (api *APIServer) handleGetLogs(w http.ResponseWriter, r *http.Request) {
	if !api.requireAdminScope(w, r) {
		return
	}
	logType := r.URL.Query().Get("type") // "archon" or "dns-server"
	lines := r.URL.Query().Get("lines")
	if lines == "" {
		lines = "100"
	}

	numLines := 100
	fmt.Sscanf(lines, "%d", &numLines)
	if numLines > 1000 {
		numLines = 1000
	}
	if numLines < 10 {
		numLines = 10
	}

	logDir := "/opt/unkn0wnc2/logs"
	if appLogger != nil && appLogger.logDir != "" {
		logDir = appLogger.logDir
	}
	today := time.Now().Format("2006-01-02")
	var names []string
	switch {
	case logType == "archon" || logType == "":
		names = []string{fmt.Sprintf("archon-%s.log", today), "archon.log"}
	case strings.HasPrefix(logType, "dns-") && filepath.Base(logType) == logType && !strings.ContainsAny(logType, "/\\"):
		names = []string{logType + ".log"}
	default:
		api.sendError(w, http.StatusBadRequest, "invalid log source")
		return
	}

	// Legacy local paths may be checked, but only for the requested source.
	// Never substitute controller logs for a missing server log or report a
	// filename different from the file that was actually read.
	var entries []LogEntry
	var logFile string
	found := false
	for _, dir := range []string{logDir, "./logs"} {
		for _, name := range names {
			candidate := filepath.Join(dir, name)
			var err error
			entries, err = readLogFile(candidate, numLines)
			if err == nil {
				logFile = candidate
				found = true
				break
			}
			if !os.IsNotExist(err) {
				api.sendError(w, http.StatusInternalServerError, "failed to read requested log")
				return
			}
		}
		if found {
			break
		}
	}
	if !found {
		api.sendError(w, http.StatusNotFound, "requested log source is unavailable")
		return
	}

	api.sendJSON(w, map[string]interface{}{
		"success": true,
		"entries": entries,
		"file":    filepath.Base(logFile),
		"count":   len(entries),
	})
}

// readLogFile reads the last N lines from a log file
func readLogFile(filename string, numLines int) ([]LogEntry, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	// Get file size
	stat, err := file.Stat()
	if err != nil {
		return nil, err
	}

	// For small files, read everything
	if stat.Size() < 1024*1024 { // Less than 1MB
		return readAllLines(file, numLines)
	}

	// For large files, seek to approximate position
	return readTailLines(file, stat.Size(), numLines)
}

// readAllLines reads all lines from a file and returns the last N
func readAllLines(file *os.File, numLines int) ([]LogEntry, error) {
	var lines []string
	scanner := bufio.NewScanner(file)

	// Use larger buffer for long lines
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 1024*1024)

	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}

	// Filter out WebSocket noise and get last N meaningful lines
	var filtered []string
	for _, line := range lines {
		if strings.Contains(line, "WebSocket") {
			continue
		}
		filtered = append(filtered, line)
	}

	start := len(filtered) - numLines
	if start < 0 {
		start = 0
	}

	entries := make([]LogEntry, 0, numLines)
	for _, line := range filtered[start:] {
		entries = append(entries, parseLogLine(line))
	}

	return entries, nil
}

// readTailLines reads approximately the last N lines from a large file
func readTailLines(file *os.File, fileSize int64, numLines int) ([]LogEntry, error) {
	// Estimate bytes per line (assume ~200 bytes average)
	estimatedBytes := int64(numLines * 250)
	if estimatedBytes > fileSize {
		estimatedBytes = fileSize
	}

	// Seek to estimated position
	startPos := fileSize - estimatedBytes
	if startPos < 0 {
		startPos = 0
	}

	_, err := file.Seek(startPos, io.SeekStart)
	if err != nil {
		return nil, err
	}

	// Skip partial first line if we didn't start at beginning
	if startPos > 0 {
		reader := bufio.NewReader(file)
		_, _, _ = reader.ReadLine()
		// bufio read-ahead consumed more than the partial line;
		// seek to the actual position after the discarded line
		buffered := reader.Buffered()
		currentPos, _ := file.Seek(0, io.SeekCurrent)
		file.Seek(currentPos-int64(buffered), io.SeekStart)
	}

	return readAllLines(file, numLines)
}

// parseLogLine parses a log line into structured format
func parseLogLine(line string) LogEntry {
	entry := LogEntry{Raw: line}

	// Try to parse common log format: [2024-01-15 10:30:45] [INFO] message
	if len(line) > 25 && line[0] == '[' {
		// Extract timestamp
		if idx := strings.Index(line[1:], "]"); idx > 0 {
			entry.Timestamp = line[1 : idx+1]
			line = strings.TrimSpace(line[idx+2:])
		}

		// Extract level
		if len(line) > 2 && line[0] == '[' {
			if idx := strings.Index(line[1:], "]"); idx > 0 {
				entry.Level = strings.ToLower(line[1 : idx+1])
				entry.Message = strings.TrimSpace(line[idx+2:])
				return entry
			}
		}
	}

	// Fallback: just use the raw line as message
	entry.Message = line
	return entry
}

// handleListLogFiles returns available log files
func logFileMetadata(entry os.DirEntry) (map[string]interface{}, error) {
	info, err := entry.Info()
	if err != nil {
		return nil, err
	}
	return map[string]interface{}{
		"name":     entry.Name(),
		"size":     info.Size(),
		"modified": info.ModTime(),
	}, nil
}

func (api *APIServer) handleListLogFiles(w http.ResponseWriter, r *http.Request) {
	if !api.requireAdminScope(w, r) {
		return
	}
	logDirs := []string{"/opt/unkn0wnc2/logs", "./logs"}

	var files []map[string]interface{}
	seen := make(map[string]bool)

	for _, logDir := range logDirs {
		entries, err := os.ReadDir(logDir)
		if err != nil {
			continue
		}

		for _, entry := range entries {
			if entry.IsDir() || seen[entry.Name()] {
				continue
			}
			if !strings.HasSuffix(entry.Name(), ".log") {
				continue
			}

			metadata, err := logFileMetadata(entry)
			if err != nil {
				continue
			}

			seen[entry.Name()] = true
			files = append(files, metadata)
		}
	}

	api.sendJSON(w, map[string]interface{}{
		"success": true,
		"files":   files,
	})
}

// handleGetInfrastructure returns infrastructure map data
func (api *APIServer) handleGetInfrastructure(w http.ResponseWriter, r *http.Request) {
	if !api.requireAdminScope(w, r) {
		return
	}
	// Get Archon info
	archon := map[string]interface{}{
		"id":      "archon",
		"type":    "archon",
		"name":    "Archon Master",
		"address": fmt.Sprintf("%s:%d", api.config.BindAddr, api.config.BindPort),
		"status":  "online",
	}

	// Get DNS servers
	dnsServers, err := api.db.GetAllDNSServers()
	if err != nil {
		dnsServers = []DNSServer{}
	}

	// Transform DNS servers for map
	var dnsNodes []map[string]interface{}
	for _, server := range dnsServers {
		node := map[string]interface{}{
			"id":           server.ID,
			"type":         "dns-server",
			"name":         server.Domain,
			"address":      server.Address,
			"status":       server.Status,
			"last_checkin": server.LastCheckin,
		}
		dnsNodes = append(dnsNodes, node)
	}

	// Get all beacons for complete infrastructure view
	// Use large threshold (525600 min = 1 year) to include all beacons, not just recent
	beacons, err := api.db.GetActiveBeaconsPaginated(525600, 500, 0)
	if err != nil {
		beacons = []Beacon{}
	}

	// Transform beacons for map
	var beaconNodes []map[string]interface{}
	for _, beacon := range beacons {
		// Determine online status based on last_seen timestamp
		// LastSeen is now RFC3339 string, parse it back to check recency
		status := "offline"
		if t, err := time.Parse(time.RFC3339, beacon.LastSeen); err == nil {
			if time.Since(t).Seconds() < 600 {
				status = "online"
			}
		}

		node := map[string]interface{}{
			"id":             beacon.ID,
			"type":           "beacon",
			"name":           beacon.Hostname,
			"hostname":       beacon.Hostname,
			"address":        beacon.IPAddress,
			"ip_address":     beacon.IPAddress,
			"status":         status,
			"os":             beacon.OS,
			"arch":           beacon.Arch,
			"user":           beacon.Username,
			"username":       beacon.Username,
			"last_seen":      beacon.LastSeen,
			"first_seen":     beacon.FirstSeen,
			"beacon_name":    beacon.BeaconName,
			"build_id":       beacon.BuildID,
			"payload_format": beacon.PayloadFormat,
			"encoding":       beacon.Encoding,
		}
		beaconNodes = append(beaconNodes, node)
	}

	// Build connections
	var connections []map[string]interface{}

	// Connect DNS servers to Archon
	for _, dns := range dnsNodes {
		connections = append(connections, map[string]interface{}{
			"from": "archon",
			"to":   dns["id"],
			"type": "dns-server",
		})
	}

	// Connect beacons to DNS servers using actual contact history
	beaconDNSLinks, err := api.db.GetAllBeaconDNSConnections()
	if err != nil {
		// Fallback: connect each beacon to all DNS servers
		for _, beacon := range beaconNodes {
			for _, dns := range dnsNodes {
				connections = append(connections, map[string]interface{}{
					"from": dns["id"],
					"to":   beacon["id"],
					"type": "beacon",
				})
			}
		}
	} else {
		beaconIDSet := make(map[string]bool)
		for _, b := range beacons {
			beaconIDSet[b.ID] = true
		}
		dnsIDSet := make(map[string]bool)
		for _, d := range dnsServers {
			dnsIDSet[d.ID] = true
		}

		for _, link := range beaconDNSLinks {
			if beaconIDSet[link.BeaconID] && dnsIDSet[link.DNSServerID] {
				connections = append(connections, map[string]interface{}{
					"from": link.DNSServerID,
					"to":   link.BeaconID,
					"type": "beacon",
				})
			}
		}
	}

	api.sendJSON(w, map[string]interface{}{
		"success": true,
		"data": map[string]interface{}{
			"archon":      archon,
			"dns_servers": dnsNodes,
			"beacons":     beaconNodes,
			"connections": connections,
		},
	})
}

// handleBulkTaskAction handles bulk operations on tasks
func (api *APIServer) handleBulkTaskAction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TaskIDs []string `json:"task_ids"`
		Action  string   `json:"action"` // "delete", "fail", "cancel"
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		api.sendError(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	if len(req.TaskIDs) == 0 {
		api.sendError(w, http.StatusBadRequest, "No task IDs provided")
		return
	}

	scope, scopeErr := api.engagementScope(r)
	if scopeErr != nil {
		api.sendError(w, http.StatusForbidden, scopeErr.Error())
		return
	}
	if scope != "" {
		for _, taskID := range req.TaskIDs {
			if !api.scopedTaskExists(taskID, scope) {
				api.sendError(w, http.StatusNotFound, "task not found")
				return
			}
		}
	}

	var successCount, failCount int

	for _, taskID := range req.TaskIDs {
		var err error
		switch req.Action {
		case "delete":
			err = api.db.DeleteTask(taskID)
		case "fail":
			err = api.db.UpdateTaskStatus(taskID, "failed")
		case "cancel":
			err = api.db.UpdateTaskStatus(taskID, "cancelled")
		default:
			err = fmt.Errorf("unknown action: %s", req.Action)
		}

		if err != nil {
			failCount++
		} else {
			successCount++
		}
	}

	api.sendJSON(w, map[string]interface{}{
		"success":       true,
		"success_count": successCount,
		"fail_count":    failCount,
		"message":       fmt.Sprintf("%s completed: %d succeeded, %d failed", req.Action, successCount, failCount),
	})
}

// handleBulkBeaconTask sends a task to multiple beacons
func (api *APIServer) handleBulkBeaconTask(w http.ResponseWriter, r *http.Request) {
	var req struct {
		BeaconIDs []string `json:"beacon_ids"`
		Command   string   `json:"command"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		api.sendError(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	if len(req.BeaconIDs) == 0 {
		api.sendError(w, http.StatusBadRequest, "No beacon IDs provided")
		return
	}

	if req.Command == "" {
		api.sendError(w, http.StatusBadRequest, "Command is required")
		return
	}

	// Validate command length - DNS TXT responses have size limits
	if len(req.Command) > MaxTaskCommandLength {
		api.sendError(w, http.StatusBadRequest,
			fmt.Sprintf("command too long: %d characters (max %d). DNS TXT records have size limits.",
				len(req.Command), MaxTaskCommandLength))
		return
	}

	// Verify database is initialized
	if api.db == nil {
		api.sendError(w, http.StatusInternalServerError, "Database not initialized")
		return
	}

	scope, scopeErr := api.engagementScope(r)
	if scopeErr != nil {
		api.sendError(w, http.StatusForbidden, scopeErr.Error())
		return
	}
	if scope != "" {
		for _, beaconID := range req.BeaconIDs {
			if !api.scopedBeaconExists(beaconID, scope) {
				api.sendError(w, http.StatusNotFound, "beacon not found")
				return
			}
		}
	}

	// Get operator info from request headers (set by auth middleware)
	createdBy := r.Header.Get("X-Operator-ID")
	if createdBy == "" {
		createdBy = r.Header.Get("X-Operator-Username")
	}

	var successCount, failCount int
	var taskIDs []string
	var lastError error

	for _, beaconID := range req.BeaconIDs {
		taskID, err := api.db.CreateTask(beaconID, req.Command, createdBy)
		if err != nil {
			lastError = err
			failCount++
			// Always log bulk task failures for debugging
			fmt.Printf("[API] Bulk task creation failed for beacon %s: %v\n", beaconID, err)
			continue
		}
		taskIDs = append(taskIDs, taskID)
		successCount++

		// Broadcast task creation
		BroadcastTaskUpdate(map[string]interface{}{
			"task_id":   taskID,
			"beacon_id": beaconID,
			"command":   req.Command,
			"status":    "pending",
		})
	}

	// If all failed, return an error with details
	if successCount == 0 && failCount > 0 {
		errMsg := "All tasks failed to create"
		if lastError != nil {
			errMsg = fmt.Sprintf("All tasks failed: %v", lastError)
		}
		api.sendError(w, http.StatusInternalServerError, errMsg)
		return
	}

	api.sendJSON(w, map[string]interface{}{
		"success":       true,
		"task_ids":      taskIDs,
		"success_count": successCount,
		"fail_count":    failCount,
		"message":       fmt.Sprintf("Tasks created: %d succeeded, %d failed", successCount, failCount),
	})
}
