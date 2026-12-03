package mcpserver_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"myu/server/examples/bookcurator"
	"myu/server/internal/agentclient"
	"myu/server/internal/httpapi"
	"myu/server/internal/mcpserver"
	"myu/server/internal/myucore"
	"myu/server/internal/steward"
	"myu/server/internal/store"
)

type memRouter struct {
	mu     sync.RWMutex
	routes map[string]http.Handler
}

func (m *memRouter) RoundTrip(req *http.Request) (*http.Response, error) {
	m.mu.RLock()
	h, ok := m.routes[strings.ToLower(req.URL.Host)]
	m.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unknown host %q", req.URL.Host)
	}
	rec := httptest.NewRecorder()
	cloned := req.Clone(req.Context())
	if cloned.Body == nil {
		cloned.Body = http.NoBody
	}
	h.ServeHTTP(rec, cloned)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

func newMemNode(t *testing.T, router *memRouter, handle, name string) *store.Store {
	t.Helper()
	st, err := store.Open(t.TempDir(), store.InitOptions{
		Handle:      handle,
		DisplayName: name,
		Endpoint:    "https://" + handle + "/myu",
	})
	if err != nil {
		t.Fatalf("open %s: %v", handle, err)
	}
	t.Cleanup(func() { _ = st.Close() })
	client := &http.Client{Transport: router, Timeout: 5 * time.Second}
	resolver := myucore.NewManifestResolverWithClient(client, false, 5*time.Minute)
	srv := httpapi.NewServer(st, resolver)
	srv.Steward = steward.NewAgent(st, steward.LocalFallbackAdapter{}, srv.NotifySubscribers)
	router.mu.Lock()
	router.routes[handle] = srv
	router.mu.Unlock()
	return st
}

type rpcReply struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func runMCPBatch(t *testing.T, srv *mcpserver.Server, requests []map[string]any) []rpcReply {
	t.Helper()
	var inBuf bytes.Buffer
	for _, r := range requests {
		b, _ := json.Marshal(r)
		inBuf.Write(b)
		inBuf.WriteByte('\n')
	}
	var outBuf bytes.Buffer
	if err := srv.ServeStdio(context.Background(), &inBuf, &outBuf); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}
	var replies []rpcReply
	for _, line := range strings.Split(strings.TrimSpace(outBuf.String()), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rep rpcReply
		if err := json.Unmarshal([]byte(line), &rep); err != nil {
			t.Fatalf("decode rpc reply %q: %v", line, err)
		}
		replies = append(replies, rep)
	}
	return replies
}

func TestMCPStdioServerWithScopedAgentKey(t *testing.T) {
	ctx := context.Background()
	router := &memRouter{routes: map[string]http.Handler{}}
	httpClient := &http.Client{Transport: router, Timeout: 5 * time.Second}

	aliceStore := newMemNode(t, router, "alice.dev", "Alice")
	bobStore := newMemNode(t, router, "bob.dev", "Bob")

	aiResolver := myucore.NewManifestResolverWithClient(httpClient, false, 5*time.Minute)
	bookAI, err := bookcurator.NewService("books.cool-ai.net", "https://books.cool-ai.net/myu", aiResolver)
	if err != nil {
		t.Fatalf("new book curator: %v", err)
	}
	router.routes["books.cool-ai.net"] = bookAI.Handler()

	// Alice trusts Bob as Friend and hosts public + friend docs.
	_ = aliceStore.UpsertPeer(ctx, store.PeerRecord{
		RootKey:  bobStore.Config().RootKey,
		Handle:   "bob.dev",
		Endpoint: bobStore.Config().Endpoint,
		Tier:     myucore.TierFriend,
	})
	_, _ = aliceStore.PutDoc(ctx, "/posts/public.md", "text/markdown", nil, "Public hello", &myucore.ACLRule{MinTier: myucore.TierPublic})
	_, _ = aliceStore.PutDoc(ctx, "/posts/friends.md", "text/markdown", nil, "Secret friends coffee", &myucore.ACLRule{MinTier: myucore.TierFriend})

	// Bob's headless agent generates & enrolls a scoped device key (peer:visit + owner:read + steward:draft; NO owner:admin!).
	idPath := filepath.Join(t.TempDir(), "agent-identity.json")
	id, err := agentclient.InitIdentity(
		idPath,
		"bob.dev",
		"https://bob.dev",
		"mcp-agent-1",
		[]string{myucore.ScopePeerVisit, myucore.ScopeOwnerRead, myucore.ScopeStewardDraft},
		false,
	)
	if err != nil {
		t.Fatalf("InitIdentity: %v", err)
	}
	agentResolver := myucore.NewManifestResolverWithClient(httpClient, false, 5*time.Minute)
	ac, err := agentclient.NewClient(&id, agentResolver)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := ac.EnrollWithOwnerToken(ctx, bobStore.Config().OwnerToken); err != nil {
		t.Fatalf("EnrollWithOwnerToken: %v", err)
	}

	mcp := mcpserver.New(ac)
	replies := runMCPBatch(t, mcp, []map[string]any{
		{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{}},
		{"jsonrpc": "2.0", "method": "notifications/initialized"}, // notification -> no response
		{"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
		{
			"jsonrpc": "2.0", "id": 3, "method": "tools/call",
			"params": map[string]any{
				"name":      "myu_list_docs",
				"arguments": map[string]any{"handle": "alice.dev", "identify": false},
			},
		},
		{
			"jsonrpc": "2.0", "id": 4, "method": "tools/call",
			"params": map[string]any{
				"name":      "myu_read_doc",
				"arguments": map[string]any{"handle": "alice.dev", "path": "/posts/friends.md", "identify": true},
			},
		},
		{
			"jsonrpc": "2.0", "id": 5, "method": "tools/call",
			"params": map[string]any{
				"name": "myu_interact",
				"arguments": map[string]any{
					"handle":    "books.cool-ai.net",
					"type":      "action",
					"name":      "recommend_books",
					"input":     map[string]any{"mood": "sci-fi"},
					"identify":  true,
					"streamSse": true,
				},
			},
		},
		{
			"jsonrpc": "2.0", "id": 6, "method": "tools/call",
			"params": map[string]any{"name": "myu_home_status", "arguments": map[string]any{}},
		},
		{
			"jsonrpc": "2.0", "id": 7, "method": "tools/call",
			"params": map[string]any{
				"name":      "myu_steward_draft",
				"arguments": map[string]any{"path": "/private/mcp-note.md", "body": "Drafted via MCP!"},
			},
		},
		{
			"jsonrpc": "2.0", "id": 8, "method": "tools/call",
			"params": map[string]any{
				"name": "myu_steward_propose",
				"arguments": map[string]any{
					"intent": "propose_publish",
					"args":   map[string]any{"path": "/posts/mcp-pub.md", "body": "Needs owner click!", "minTier": "public"},
				},
			},
		},
	})

	if len(replies) != 8 {
		t.Fatalf("expected 8 JSON-RPC replies (notification skipped), got %d", len(replies))
	}

	// #2: tools/list includes all 8 myu MCP tools.
	if !strings.Contains(string(replies[1].Result), "myu_steward_propose") {
		t.Fatalf("tools/list missing expected tools: %s", string(replies[1].Result))
	}
	// #3: anonymous list_docs sees public.md, NOT friends.md.
	if strings.Contains(string(replies[2].Result), "/posts/friends.md") {
		t.Fatalf("anonymous myu_list_docs leaked friends.md: %s", string(replies[2].Result))
	}
	// #4: identified read_doc with peer:visit scope reads Alice's Friend post!
	if !strings.Contains(string(replies[3].Result), "Secret friends coffee") {
		t.Fatalf("expected identified myu_read_doc to succeed: %s", string(replies[3].Result))
	}
	// #5: SSE Book Curator action succeeds over MCP!
	if !strings.Contains(string(replies[4].Result), "Piranesi") {
		t.Fatalf("expected Book Curator SSE chunk in reply: %s", string(replies[4].Result))
	}
	// #6: myu_home_status succeeds via owner:read scope!
	if !strings.Contains(string(replies[5].Result), "bob.dev") {
		t.Fatalf("expected myu_home_status to return bob.dev: %s", string(replies[5].Result))
	}
	// #7: myu_steward_draft auto-saved /private/mcp-note.md!
	if !strings.Contains(string(replies[6].Result), "autoApplied") {
		t.Fatalf("expected myu_steward_draft autoApplied: %s", string(replies[6].Result))
	}
	// #8: myu_steward_propose created a pending 1-click proposal (not auto-published!).
	if !strings.Contains(string(replies[7].Result), "requiresApproval") {
		t.Fatalf("expected myu_steward_propose requiresApproval: %s", string(replies[7].Result))
	}
	if _, ok, _ := bobStore.GetDocForVisitor(ctx, myucore.Visitor{Tier: myucore.TierPublic}, "/posts/mcp-pub.md", 0, time.Now()); ok {
		t.Fatalf("proposed doc must remain unpublished before owner approval")
	}

	// Verify a steward:draft-only MCP agent is blocked from external peer visits (isError=true).
	draftOnlyID, err := agentclient.InitIdentity(
		filepath.Join(t.TempDir(), "draft-only.json"),
		"bob.dev",
		"https://bob.dev",
		"mcp-drafter-only",
		[]string{myucore.ScopeStewardDraft},
		false,
	)
	if err != nil {
		t.Fatalf("InitIdentity draft-only: %v", err)
	}
	draftClient, _ := agentclient.NewClient(&draftOnlyID, agentResolver)
	if _, err := draftClient.EnrollWithOwnerToken(ctx, bobStore.Config().OwnerToken); err != nil {
		t.Fatalf("enroll draft-only: %v", err)
	}
	errReplies := runMCPBatch(t, mcpserver.New(draftClient), []map[string]any{
		{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{
				"name":      "myu_read_doc",
				"arguments": map[string]any{"handle": "alice.dev", "path": "/posts/friends.md", "identify": true},
			},
		},
	})
	if len(errReplies) != 1 || !strings.Contains(string(errReplies[0].Result), `"isError":true`) {
		t.Fatalf("expected steward:draft-only agent external read to return MCP isError=true, got %+v", errReplies)
	}
}
