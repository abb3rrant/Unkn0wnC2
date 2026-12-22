// Package mcp implements the Model Context Protocol surface for Unkn0wnC2.
//
// It has no transport of its own beyond JSON-RPC message handling: the
// unkn0wnc2-mcp binary serves stdio (Serve), and Archon mounts the same
// server on POST /mcp (Streamable HTTP). Both use the same tool registry and
// the same scoped API token checks, so the two transports cannot drift.
package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"strings"
)

const (
	// ServerName identifies this server in the MCP initialize handshake.
	ServerName = "unkn0wnc2-mcp"

	// JSON-RPC error codes
	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternalError  = -32603
)

// supportedProtocolVersions, newest first. The server echoes the client's
// version when it is on the list, otherwise it answers with the newest one.
var supportedProtocolVersions = []string{"2025-06-18", "2025-03-26", "2024-11-05"}

const serverInstructions = "Unkn0wnC2 Archon controller. Tools are scoped by the API token's capabilities and to one engagement. " +
	"Start with whoami to see the bound engagement and capabilities, then list_beacons / list_tasks. " +
	"send_command and send_bof queue tasks on beacons; results come back asynchronously on get_task / get_task_result."

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  interface{}     `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// Identity is what the token can do, read from /api/auth/me (stdio) or from
// the authenticated session row (hosted endpoint).
type Identity struct {
	Operator     string
	Role         string
	TokenName    string
	Caps         []string
	Egress       string
	EngagementID string
	ExpiresAt    int64
}

// Server is an MCP server with a tools capability.
type Server struct {
	caller   Caller
	version  string
	identity Identity
	tools    []*Tool
	egress   string
	logger   *log.Logger
}

// NewServer builds a server for one identity. The caller is how tool handlers
// reach Archon; the identity decides which tools exist and how much output is
// returned.
func NewServer(caller Caller, version string, identity Identity, logger *log.Logger) *Server {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	egress := identity.Egress
	if egress == "" {
		egress = "truncated"
	}
	return &Server{
		caller:   caller,
		version:  version,
		identity: identity,
		tools:    allTools(),
		egress:   egress,
		logger:   logger,
	}
}

// LoadIdentity reads the token's operator, capabilities, egress level and
// bound engagement from GET /api/auth/me.
func LoadIdentity(caller Caller) (Identity, error) {
	raw, err := caller.Get("/api/auth/me")
	if err != nil {
		return Identity{}, fmt.Errorf("could not authenticate with Archon (check ARCHON_URL and ARCHON_TOKEN): %w", err)
	}
	data, _ := raw["data"].(map[string]interface{})
	id := Identity{
		Operator: str(data["username"]),
		Role:     str(data["role"]),
	}
	if tok, ok := data["token"].(map[string]interface{}); ok {
		id.TokenName = str(tok["name"])
		id.Egress = str(tok["egress"])
		id.EngagementID = str(tok["engagement_id"])
		id.ExpiresAt = int64(num(tok["expires_at"]))
		if caps, ok := tok["caps"].([]interface{}); ok {
			for _, c := range caps {
				id.Caps = append(id.Caps, str(c))
			}
		}
	}
	return id, nil
}

// Identity returns the identity the server was built for.
func (s *Server) Identity() Identity { return s.identity }

// allowed reports whether the token's capabilities satisfy need.
func (s *Server) allowed(need string) bool {
	if need == "" {
		return true
	}
	for _, c := range s.identity.Caps {
		if c == "admin" || c == need {
			return true
		}
	}
	return false
}

// maxOutput is the text budget for one tool result. Tokens default to
// egress=truncated, which keeps model context small.
func (s *Server) maxOutput() int {
	if s.egress == "truncated" {
		return 8000
	}
	return 1 << 20
}

// visibleTools returns the tools this token's capabilities allow.
func (s *Server) visibleTools() []*Tool {
	out := make([]*Tool, 0, len(s.tools))
	for _, t := range s.tools {
		if s.allowed(t.Capability) {
			out = append(out, t)
		}
	}
	return out
}

func (s *Server) findTool(name string) *Tool {
	for _, t := range s.tools {
		if t.Name == name {
			return t
		}
	}
	return nil
}

// ProcessMessage handles one JSON-RPC message. It returns the marshaled
// response and true when the message expects one; notifications return
// (nil, false).
func (s *Server) ProcessMessage(raw []byte) ([]byte, bool) {
	resp := s.handleMessage(raw)
	if resp == nil {
		return nil, false
	}
	b, err := json.Marshal(resp)
	if err != nil {
		s.logger.Printf("marshal response: %v", err)
		return nil, false
	}
	return b, true
}

// Serve reads newline-delimited JSON-RPC from r and writes responses to w.
// This is the stdio transport used by the unkn0wnc2-mcp binary.
func (s *Server) Serve(r io.Reader, w io.Writer) error {
	reader := bufio.NewReaderSize(r, 1<<20)
	writer := bufio.NewWriter(w)
	for {
		line, err := reader.ReadBytes('\n')
		if trimmed := bytes.TrimSpace(line); len(trimmed) > 0 {
			if out, ok := s.ProcessMessage(trimmed); ok {
				if _, wErr := writer.Write(out); wErr != nil {
					return wErr
				}
				if wErr := writer.WriteByte('\n'); wErr != nil {
					return wErr
				}
				if wErr := writer.Flush(); wErr != nil {
					return wErr
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

// handleMessage processes one JSON-RPC message and returns the response for
// requests, or nil for notifications.
func (s *Server) handleMessage(raw []byte) *rpcResponse {
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return &rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: codeParseError, Message: "parse error"}}
	}
	isNotification := len(req.ID) == 0 || string(bytes.TrimSpace(req.ID)) == "null"
	id := req.ID
	if isNotification {
		id = json.RawMessage("null")
	}
	fail := func(code int, msg string) *rpcResponse {
		if isNotification {
			return nil
		}
		return &rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: msg}}
	}
	ok := func(result interface{}) *rpcResponse {
		if isNotification {
			return nil
		}
		return &rpcResponse{JSONRPC: "2.0", ID: id, Result: result}
	}

	switch req.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &params)
		return ok(map[string]interface{}{
			"protocolVersion": negotiateVersion(params.ProtocolVersion),
			"capabilities": map[string]interface{}{
				"tools": map[string]interface{}{"listChanged": false},
			},
			"serverInfo":   map[string]interface{}{"name": ServerName, "version": s.version},
			"instructions": serverInstructions,
		})
	case "ping":
		return ok(map[string]interface{}{})
	case "tools/list":
		tools := make([]interface{}, 0, len(s.tools))
		for _, t := range s.visibleTools() {
			tools = append(tools, t.describe())
		}
		return ok(map[string]interface{}{"tools": tools})
	case "tools/call":
		return s.callTool(id, isNotification, req.Params)
	case "notifications/initialized", "notifications/cancelled", "notifications/roots/list_changed":
		return nil
	default:
		if strings.HasPrefix(req.Method, "notifications/") {
			return nil
		}
		return fail(codeMethodNotFound, "method not found: "+req.Method)
	}
}

func negotiateVersion(requested string) string {
	for _, v := range supportedProtocolVersions {
		if v == requested {
			return v
		}
	}
	return supportedProtocolVersions[0]
}

type toolParams struct {
	Name      string                 `json:"name"`
	Arguments map[string]interface{} `json:"arguments"`
}

func (s *Server) callTool(id json.RawMessage, isNotification bool, rawParams json.RawMessage) *rpcResponse {
	var params toolParams
	if err := json.Unmarshal(rawParams, &params); err != nil {
		return &rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: codeInvalidParams, Message: "invalid params"}}
	}
	if isNotification {
		return nil
	}
	tool := s.findTool(params.Name)
	if tool == nil {
		return &rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: codeInvalidParams, Message: "unknown tool: " + params.Name}}
	}
	if !s.allowed(tool.Capability) {
		return &rpcResponse{JSONRPC: "2.0", ID: id, Result: errorResult(
			fmt.Sprintf("this token does not have the %q capability required by %s", tool.Capability, tool.Name))}
	}
	if params.Arguments == nil {
		params.Arguments = map[string]interface{}{}
	}
	result, err := tool.Handler(s, params.Arguments)
	if err != nil {
		return &rpcResponse{JSONRPC: "2.0", ID: id, Result: errorResult(err.Error())}
	}
	return &rpcResponse{JSONRPC: "2.0", ID: id, Result: s.renderResult(result)}
}

type toolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

func errorResult(message string) map[string]interface{} {
	return map[string]interface{}{
		"content": []toolContent{{Type: "text", Text: message}},
		"isError": true,
	}
}

// renderResult turns a tool payload into MCP content. With egress=truncated
// the text is cut to maxOutput() characters and structuredContent is omitted,
// because a structured payload over the same limit would send the full data
// past the truncation anyway.
func (s *Server) renderResult(v interface{}) map[string]interface{} {
	pretty, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return errorResult("failed to encode result: " + err.Error())
	}
	text := string(pretty)
	limit := s.maxOutput()
	if len(text) > limit {
		cut := limit
		for cut > 0 && !isRuneStart(text[cut]) {
			cut--
		}
		text = text[:cut] + fmt.Sprintf("\n... [truncated: %d of %d characters shown; token egress=%s]", cut, len(pretty), s.egress)
		return map[string]interface{}{
			"content": []toolContent{{Type: "text", Text: text}},
		}
	}
	// structuredContent must be a JSON object for clients that read it.
	res := map[string]interface{}{
		"content": []toolContent{{Type: "text", Text: text}},
	}
	if _, isObj := v.(map[string]interface{}); isObj {
		res["structuredContent"] = v
	}
	return res
}

func isRuneStart(b byte) bool { return b&0xC0 != 0x80 }
