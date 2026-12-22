package main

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
	serverName = "unkn0wnc2-mcp"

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

// Identity is what the token can do, read from /api/auth/me at startup.
type Identity struct {
	Operator     string
	Role         string
	TokenName    string
	Caps         []string
	Egress       string
	EngagementID string
	ExpiresAt    int64
}

// Server is a stdio MCP server with a tools capability.
type Server struct {
	client   *Client
	version  string
	identity Identity
	tools    []*Tool
	egress   string
	logger   *log.Logger
	out      io.Writer
}

// NewServer loads the token identity so tools can be filtered by capability.
func NewServer(client *Client, version string, logger *log.Logger) (*Server, error) {
	s := &Server{client: client, version: version, logger: logger}
	if err := s.loadIdentity(); err != nil {
		return nil, err
	}
	s.tools = allTools()
	return s, nil
}

func (s *Server) loadIdentity() error {
	raw, err := s.client.getJSON("/api/auth/me")
	if err != nil {
		return fmt.Errorf("could not authenticate with Archon (check ARCHON_URL and ARCHON_TOKEN): %w", err)
	}
	data, _ := raw["data"].(map[string]interface{})
	s.identity = Identity{
		Operator: str(data["username"]),
		Role:     str(data["role"]),
	}
	if tok, ok := data["token"].(map[string]interface{}); ok {
		s.identity.TokenName = str(tok["name"])
		s.identity.Egress = str(tok["egress"])
		s.identity.EngagementID = str(tok["engagement_id"])
		s.identity.ExpiresAt = int64(num(tok["expires_at"]))
		if caps, ok := tok["caps"].([]interface{}); ok {
			for _, c := range caps {
				s.identity.Caps = append(s.identity.Caps, str(c))
			}
		}
	}
	s.egress = s.identity.Egress
	if s.egress == "" {
		s.egress = "truncated"
	}
	return nil
}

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

// Serve reads newline-delimited JSON-RPC from r and writes responses to w.
func (s *Server) Serve(r io.Reader, w io.Writer) error {
	s.out = w
	reader := bufio.NewReaderSize(r, 1<<20)
	writer := bufio.NewWriter(w)
	for {
		line, err := reader.ReadBytes('\n')
		if trimmed := bytes.TrimSpace(line); len(trimmed) > 0 {
			if resp := s.handleMessage(trimmed); resp != nil {
				b, mErr := json.Marshal(resp)
				if mErr != nil {
					s.logger.Printf("marshal response: %v", mErr)
				} else {
					if _, wErr := writer.Write(b); wErr != nil {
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
			"serverInfo":   map[string]interface{}{"name": serverName, "version": s.version},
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
