package mcpserver

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"myu/server/internal/agentclient"
	"myu/server/internal/myucore"
)

const ProtocolVersion = "2024-11-05"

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
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type toolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// Server exposes the myu protocol as an MCP (Model Context Protocol) JSON-RPC 2.0 stdio server.
type Server struct {
	Client *agentclient.Client
}

// New creates an MCP server backed by a headless myu agentclient.
func New(client *agentclient.Client) *Server {
	return &Server{Client: client}
}

// ServeStdio reads newline-delimited JSON-RPC 2.0 messages from in and writes responses to out.
func (s *Server) ServeStdio(ctx context.Context, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(out)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
			})
			continue
		}

		// JSON-RPC notifications (no id) require no response.
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}

		resp := s.handleRequest(ctx, req)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func (s *Server) handleRequest(ctx context.Context, req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": ProtocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    "myu-mcp",
					"version": "0.1.0",
				},
			},
		}

	case "ping":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}

	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": s.tools()},
		}

	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid params: " + err.Error()},
			}
		}
		res, err := s.callTool(ctx, params.Name, params.Arguments)
		if err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"isError": true,
					"content": []map[string]any{
						{"type": "text", "text": err.Error()},
					},
				},
			}
		}
		pretty, _ := json.MarshalIndent(res, "", "  ")
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": string(pretty)},
				},
			},
		}

	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}
	}
}

func (s *Server) tools() []toolDefinition {
	return []toolDefinition{
		{
			Name:        "myu_manifest",
			Description: "Fetch and cryptographically verify a myu node's manifest (kind, endpoint, advertised capabilities).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"handle": map[string]any{"type": "string", "description": "Node handle (e.g. jack.dev, alice@myu.social, localhost:8090)"},
				},
				"required": []string{"handle"},
			},
		},
		{
			Name:        "myu_list_docs",
			Description: "List permitted documents on a myu node. Anonymous by default unless identify=true.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"handle":      map[string]any{"type": "string"},
					"prefix":      map[string]any{"type": "string", "description": "Optional path prefix filter (e.g. /posts)"},
					"cursor":      map[string]any{"type": "string", "description": "Optional opaque cursor from the same visitor and prefix"},
					"includeBody": map[string]any{"type": "boolean"},
					"identify":    map[string]any{"type": "boolean", "description": "Sign request with this agent's scoped device key (requires peer:visit)"},
				},
				"required": []string{"handle"},
			},
		},
		{
			Name:        "myu_read_doc",
			Description: "Read a single permitted document from a myu node.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"handle":   map[string]any{"type": "string"},
					"path":     map[string]any{"type": "string", "description": "Semantic document path (e.g. /posts/hello.md)"},
					"identify": map[string]any{"type": "boolean"},
				},
				"required": []string{"handle", "path"},
			},
		},
		{
			Name:        "myu_view",
			Description: "Fetch a myu node's deterministically filtered visitor view (GET /myu/view).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"handle":   map[string]any{"type": "string"},
					"path":     map[string]any{"type": "string"},
					"identify": map[string]any{"type": "boolean"},
				},
				"required": []string{"handle"},
			},
		},
		{
			Name:        "myu_interact",
			Description: "Send a typed POST /myu/interact request (knock, claim_invite, message, action, subscribe, unsubscribe, ping) with optional SSE streaming.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"handle":    map[string]any{"type": "string"},
					"type":      map[string]any{"type": "string", "enum": []string{"knock", "claim_invite", "message", "action", "subscribe", "unsubscribe", "ping"}},
					"note":      map[string]any{"type": "string"},
					"token":     map[string]any{"type": "string"},
					"threadId":  map[string]any{"type": "string"},
					"text":      map[string]any{"type": "string"},
					"name":      map[string]any{"type": "string", "description": "Capability action name (for type=action)"},
					"input":     map[string]any{"type": "object", "description": "Structured action input (for type=action)"},
					"prefixes":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"reason":    map[string]any{"type": "string"},
					"identify":  map[string]any{"type": "boolean"},
					"streamSse": map[string]any{"type": "boolean"},
				},
				"required": []string{"handle", "type"},
			},
		},
		{
			Name:        "myu_home_status",
			Description: "Read your own Home Node's status and counts (requires owner:read device scope).",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			Name:        "myu_steward_draft",
			Description: "Auto-draft a versioned, reversible document under /private/* on your Home Node (requires steward:draft device scope).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{"type": "string", "description": "Must start with /private/"},
					"body": map[string]any{"type": "string"},
				},
				"required": []string{"path", "body"},
			},
		},
		{
			Name:        "myu_steward_propose",
			Description: "Create a deterministic 1-click owner approval card on your Home Node (propose_publish or propose_grant; requires steward:draft scope — cannot self-approve).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"intent": map[string]any{"type": "string", "enum": []string{"propose_publish", "propose_grant"}},
					"args":   map[string]any{"type": "object"},
				},
				"required": []string{"intent", "args"},
			},
		},
	}
}

func (s *Server) callTool(ctx context.Context, name string, rawArgs json.RawMessage) (any, error) {
	switch name {
	case "myu_manifest":
		var a struct {
			Handle string `json:"handle"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		return s.Client.FetchManifest(ctx, a.Handle)

	case "myu_list_docs":
		var a struct {
			Handle      string `json:"handle"`
			Prefix      string `json:"prefix"`
			Cursor      string `json:"cursor"`
			IncludeBody bool   `json:"includeBody"`
			Identify    bool   `json:"identify"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		return s.Client.ListDocs(ctx, a.Handle, a.Prefix, a.Cursor, a.IncludeBody, a.Identify)

	case "myu_read_doc":
		var a struct {
			Handle   string `json:"handle"`
			Path     string `json:"path"`
			Identify bool   `json:"identify"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		return s.Client.GetDoc(ctx, a.Handle, a.Path, a.Identify)

	case "myu_view":
		var a struct {
			Handle   string `json:"handle"`
			Path     string `json:"path"`
			Identify bool   `json:"identify"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		return s.Client.GetView(ctx, a.Handle, a.Path, a.Identify)

	case "myu_interact":
		var a struct {
			Handle    string          `json:"handle"`
			Type      string          `json:"type"`
			Note      string          `json:"note"`
			Token     string          `json:"token"`
			ThreadID  string          `json:"threadId"`
			Text      string          `json:"text"`
			Name      string          `json:"name"`
			Input     json.RawMessage `json:"input"`
			Prefixes  []string        `json:"prefixes"`
			Reason    string          `json:"reason"`
			Identify  bool            `json:"identify"`
			StreamSSE bool            `json:"streamSse"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		return s.Client.Interact(ctx, a.Handle, myucore.InteractRequest{
			Type:     a.Type,
			Note:     a.Note,
			Token:    a.Token,
			ThreadID: a.ThreadID,
			Text:     a.Text,
			Name:     a.Name,
			Input:    a.Input,
			Prefixes: a.Prefixes,
			Reason:   a.Reason,
		}, a.Identify, a.StreamSSE)

	case "myu_home_status":
		return s.Client.OwnerCall(ctx, "GET", "/owner/status", nil)

	case "myu_steward_draft":
		var a struct {
			Path string `json:"path"`
			Body string `json:"body"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		return s.Client.OwnerCall(ctx, "POST", "/owner/steward/chat", map[string]any{
			"intent": "draft_private",
			"args":   map[string]any{"path": a.Path, "body": a.Body},
		})

	case "myu_steward_propose":
		var a struct {
			Intent string          `json:"intent"`
			Args   json.RawMessage `json:"args"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return nil, err
		}
		if a.Intent != "propose_publish" && a.Intent != "propose_grant" {
			return nil, fmt.Errorf("intent must be propose_publish or propose_grant")
		}
		return s.Client.OwnerCall(ctx, "POST", "/owner/steward/chat", map[string]any{
			"intent": a.Intent,
			"args":   a.Args,
		})

	default:
		return nil, fmt.Errorf("unknown tool %q", name)
	}
}
