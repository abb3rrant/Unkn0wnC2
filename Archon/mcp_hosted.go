package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"

	"unkn0wnc2/master/mcp"
)

// Settings keys for the hosted MCP endpoint (POST /mcp). Defaults: disabled,
// loopback-only.
const (
	settingMCPEndpointEnabled = "mcp_endpoint_enabled"
	settingMCPAllowRemote     = "mcp_endpoint_allow_remote"
)

func (api *APIServer) mcpEndpointEnabled() bool {
	return api.db.GetSetting(settingMCPEndpointEnabled, "0") == "1"
}

func (api *APIServer) mcpAllowRemote() bool {
	return api.db.GetSetting(settingMCPAllowRemote, "0") == "1"
}

// mcpClientLoopback reports whether the request came from the Archon host
// itself. Trusted reverse proxies resolve to the forwarded client so a proxy on
// loopback cannot quietly open the endpoint to the world.
func (api *APIServer) mcpClientLoopback(r *http.Request) bool {
	ip := net.ParseIP(api.clientIP(r))
	return ip != nil && ip.IsLoopback()
}

// callRecorder captures an in-process response from the Archon router.
type callRecorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func newCallRecorder() *callRecorder {
	return &callRecorder{header: make(http.Header), status: http.StatusOK}
}

func (r *callRecorder) Header() http.Header         { return r.header }
func (r *callRecorder) WriteHeader(status int)      { r.status = status }
func (r *callRecorder) Write(p []byte) (int, error) { return r.body.Write(p) }

// localCaller forwards a tool's API call through the Archon router using the
// caller's own bearer token, so the same auth middleware, capability checks
// and engagement binding apply to hosted MCP calls as to any other token call.
type localCaller struct {
	router     http.Handler
	authHeader string
	remoteAddr string
}

func (c *localCaller) Do(method, path string, body interface{}) (interface{}, error) {
	if !strings.HasPrefix(path, "/api/") {
		return nil, fmt.Errorf("refusing to call non-API path %q", path)
	}
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://archon.internal"+path, reader)
	if err != nil {
		return nil, err
	}
	req.RemoteAddr = c.remoteAddr
	req.Header.Set("Authorization", c.authHeader)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := newCallRecorder()
	c.router.ServeHTTP(rec, req)
	if rec.status >= 400 {
		return nil, mcp.NewAPIError(rec.status, rec.body.Bytes())
	}
	if len(bytes.TrimSpace(rec.body.Bytes())) == 0 {
		return nil, nil
	}
	var out interface{}
	if err := json.Unmarshal(rec.body.Bytes(), &out); err != nil {
		return strings.TrimSpace(rec.body.String()), nil
	}
	return out, nil
}

func (c *localCaller) Get(path string) (map[string]interface{}, error) {
	v, err := c.Do(http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	m, _ := v.(map[string]interface{})
	if m == nil {
		m = map[string]interface{}{}
	}
	return m, nil
}

// handleMCP serves the hosted MCP endpoint (Streamable HTTP, stateless): one
// JSON-RPC message per POST, JSON response, 202 for notifications. GET (the
// optional server-to-client SSE stream) and DELETE (session termination) are
// not offered, so those methods answer 405.
func (api *APIServer) handleMCP(w http.ResponseWriter, r *http.Request, router http.Handler) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		api.sendError(w, http.StatusMethodNotAllowed, "the MCP endpoint accepts POST only")
		return
	}
	if r.Header.Get("Authorization") == "" || r.Header.Get("X-Session-Kind") != "mcp" {
		api.sendError(w, http.StatusUnauthorized, "the MCP endpoint requires an API token (Authorization: Bearer ...)")
		return
	}
	if !api.mcpEndpointEnabled() {
		api.sendError(w, http.StatusNotFound, "the MCP endpoint is disabled; enable it in Settings -> MCP")
		return
	}
	if !api.mcpAllowRemote() && !api.mcpClientLoopback(r) {
		api.sendError(w, http.StatusForbidden, "the MCP endpoint only accepts loopback clients; enable remote agents in Settings -> MCP")
		return
	}
	meta, err := api.db.GetSessionMeta(r.Header.Get("X-JWT-ID"))
	if err != nil || meta.Kind != "mcp" {
		api.sendError(w, http.StatusUnauthorized, "token session is unavailable")
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxAPIRequestBodyBytes+1))
	if err != nil {
		api.sendError(w, http.StatusBadRequest, "failed to read request body")
		return
	}
	if len(body) > maxAPIRequestBodyBytes {
		api.sendError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}`))
		return
	}
	if trimmed[0] == '[' {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"invalid request: batches are not supported"}}`))
		return
	}

	identity := mcp.Identity{
		Operator:     r.Header.Get("X-Operator-Username"),
		Role:         r.Header.Get("X-Operator-Role"),
		TokenName:    meta.Name,
		Caps:         meta.Caps,
		Egress:       meta.Egress,
		EngagementID: meta.EngagementID,
		ExpiresAt:    meta.ExpiresAt,
	}
	caller := &localCaller{router: router, authHeader: r.Header.Get("Authorization"), remoteAddr: r.RemoteAddr}
	srv := mcp.NewServer(caller, version, identity, log.New(io.Discard, "", 0))
	out, hasResponse := srv.ProcessMessage(trimmed)
	if !hasResponse {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

// handleMCPStatus returns the endpoint switches for the Settings -> MCP page.
func (api *APIServer) handleMCPStatus(w http.ResponseWriter, r *http.Request) {
	if !api.requireAdminScope(w, r) {
		return
	}
	api.sendSuccess(w, "mcp endpoint status", map[string]interface{}{
		"enabled":      api.mcpEndpointEnabled(),
		"allow_remote": api.mcpAllowRemote(),
		"path":         "/mcp",
	})
}

// handleUpdateMCPConfig turns the hosted endpoint on or off and chooses whether
// non-loopback clients may reach it. Disabling also clears allow_remote so a
// later re-enable starts from the safe default again.
func (api *APIServer) handleUpdateMCPConfig(w http.ResponseWriter, r *http.Request) {
	if !api.requireAdminScope(w, r) {
		return
	}
	var req struct {
		Enabled     *bool `json:"enabled"`
		AllowRemote *bool `json:"allow_remote"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		api.sendError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	enabled := api.mcpEndpointEnabled()
	allowRemote := api.mcpAllowRemote()
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	if req.AllowRemote != nil {
		allowRemote = *req.AllowRemote
	}
	if !enabled {
		allowRemote = false
	}
	flag := func(v bool) string {
		if v {
			return "1"
		}
		return "0"
	}
	if err := api.db.SetSetting(settingMCPEndpointEnabled, flag(enabled)); err != nil {
		api.sendError(w, http.StatusInternalServerError, "failed to save mcp setting")
		return
	}
	if err := api.db.SetSetting(settingMCPAllowRemote, flag(allowRemote)); err != nil {
		api.sendError(w, http.StatusInternalServerError, "failed to save mcp setting")
		return
	}
	_ = api.db.LogAuditEvent(r.Header.Get("X-Operator-ID"), "mcp.config", "mcp_endpoint", "config",
		fmt.Sprintf("enabled=%v allow_remote=%v", enabled, allowRemote), r.RemoteAddr)
	api.sendSuccess(w, "mcp endpoint updated", map[string]interface{}{
		"enabled":      enabled,
		"allow_remote": allowRemote,
		"path":         "/mcp",
	})
}
