package steward

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"myu/server/internal/myucore"
	"myu/server/internal/store"
)

type fixture struct {
	*Agent
	t       *testing.T
	answer  answer
	mu      sync.Mutex
	prompts []string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	st, err := store.Open(t.TempDir(), store.InitOptions{Handle: "home.test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	f := &fixture{t: t, answer: answer{Action: "chat", Reply: "I remember."}}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Contents         []struct{ Parts []struct{ Text string } }
			GenerationConfig struct{ ResponseJsonSchema json.RawMessage }
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.prompts = append(f.prompts, payload.Contents[0].Parts[0].Text)
		raw, _ := json.Marshal(f.answer)
		response := map[string]any{"usageMetadata": map[string]int{"promptTokenCount": 150, "candidatesTokenCount": 20, "thoughtsTokenCount": 40, "totalTokenCount": 210},
			"candidates": []any{map[string]any{"finishReason": "STOP", "content": map[string]any{"parts": []any{map[string]any{"text": string(raw)}}}}}}
		json.NewEncoder(w).Encode(response)
	}))
	t.Cleanup(srv.Close)
	f.Agent = NewAgent(st, &GeminiAdapter{Model: "gemini-4-hydrogen", BaseURL: srv.URL, transport: srv.Client().Transport}, nil)
	return f
}
func (f *fixture) ask(req ChatRequest, status int) string {
	f.t.Helper()
	body, _ := json.Marshal(req)
	w := httptest.NewRecorder()
	f.HandleChat(w, httptest.NewRequest("POST", "/owner/steward/chat", bytes.NewReader(body)))
	if w.Code != status {
		f.t.Fatalf("expected %d, got %d %s", status, w.Code, w.Body.String())
	}
	return w.Body.String()
}
func (f *fixture) decide(id, decision string) int {
	r := httptest.NewRequest("POST", "/", strings.NewReader(`{"decision":"`+decision+`"}`))
	r.SetPathValue("id", id)
	w := httptest.NewRecorder()
	f.HandleDecideProposal(w, r)
	return w.Code
}
func (f *fixture) last() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.prompts[len(f.prompts)-1]
}
func (f *fixture) set(v answer) { f.mu.Lock(); defer f.mu.Unlock(); f.answer = v }
func (f *fixture) propose(v answer) store.StewardProposal {
	f.t.Helper()
	f.set(v)
	var resp struct{ Proposal store.StewardProposal }
	if err := json.Unmarshal([]byte(f.ask(ChatRequest{Prompt: "prepare this"}, 202)), &resp); err != nil || resp.Proposal.ID == "" {
		f.t.Fatal("missing proposal", err)
	}
	return resp.Proposal
}

func TestPersonalContextMemoryAndPrivacy(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	if _, err := f.Store.PutPrivateDraft(ctx, "/private/tree.md", "sensitive passage"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Store.PutDoc(ctx, "/threads/secret.json", "text/plain", nil, "thread content", nil); err != nil {
		t.Fatal(err)
	}
	if err := f.Store.UpsertPeer(ctx, store.PeerRecord{Handle: "oak.test", RootKey: "hidden-root", Tier: "known"}); err != nil {
		t.Fatal(err)
	}
	if err := f.Store.RecordUpdate(ctx, store.UpdateEvent{PeerHandle: "oak.test", Reason: "message", Summary: "hidden-summary"}); err != nil {
		t.Fatal(err)
	}
	f.ask(ChatRequest{Prompt: "Remember spring rain"}, 200)
	raw := f.last()
	for _, private := range []string{"hidden-root", "sensitive passage", "hidden-summary", "thread content", "secret.json", f.Store.Config().OwnerToken} {
		if strings.Contains(raw, private) {
			t.Fatal("unexpected private context")
		}
	}
	for _, v := range []string{"oak.test", "known", "/private/tree.md", "message"} {
		if !strings.Contains(raw, v) {
			t.Fatal("missing", v)
		}
	}
	f.Agent = NewAgent(f.Store, f.Adapter, nil)
	f.ask(ChatRequest{Prompt: "what phrase?", NoContext: true}, 200)
	if raw = f.last(); !strings.Contains(raw, "spring rain") || strings.Contains(raw, "oak.test") {
		t.Fatal("context switch or memory failed")
	}
	f.ask(ChatRequest{Prompt: "summarize", Document: "/threads/secret.json"}, 400)
	f.ask(ChatRequest{Prompt: "summarize", Document: "/private/tree.md"}, 200)
	if !strings.Contains(f.last(), "sensitive passage") {
		t.Fatal("missing attached document")
	}
	f.ask(ChatRequest{Intent: "clear_history"}, 200)
	s, err := f.Store.StewardState(ctx)
	if err != nil || len(s.History) != 0 || s.Calls != 3 || s.Input != 450 || s.Output != 180 || s.NanoUSD != 2025000 || s.Unconfirmed != 0 {
		t.Fatalf("incorrect state %+v %v", s, err)
	}
}

func TestPersonalApprovalsAndPrivateDraft(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	f.set(answer{Action: "draft", Body: "a draft", Reply: "ok", Path: "/public/test.md"})
	var resp struct{ Doc myucore.Doc }
	if json.Unmarshal([]byte(f.ask(ChatRequest{Prompt: "draft"}, 200)), &resp) != nil || !strings.HasPrefix(resp.Doc.Path, "/private/") || resp.Doc.ACL.MinTier != myucore.TierOwner {
		t.Fatal("draft escaped private scope")
	}
	p := f.propose(answer{Action: "publish", Tier: "known", Body: "exact post text", Reply: "posted"})
	if !strings.Contains(p.Diff, "exact post text") || !strings.Contains(p.Diff, "known") {
		t.Fatal("incomplete preview")
	}
	var args publishArgs
	if err := json.Unmarshal(p.Args, &args); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Store.GetDocRaw(ctx, args.Path, 0); err == nil {
		t.Fatal("published without approval")
	}
	if f.decide(p.ID, "rejected") != 200 || f.decide(p.ID, "approved") != 409 {
		t.Fatal("replayed decision")
	}
	if !strings.Contains(f.Panel(ctx).History[1].Reply, "Proposal rejected") {
		t.Fatal("stale approval state")
	}
	if _, err := f.Store.GetDocRaw(ctx, args.Path, 0); err == nil {
		t.Fatal("rejection published")
	}
	if _, err := f.Store.CreateKnock(ctx, "peer-root", "oak.test", "", "hello", nil, nil); err != nil {
		t.Fatal(err)
	}
	p = f.propose(answer{Action: "accept", Handle: "oak.test", Reply: "approved"})
	if _, ok, _ := f.Store.GetPeer(ctx, "peer-root"); ok {
		t.Fatal("accepted early")
	}
	if f.decide(p.ID, "approved") != 200 {
		t.Fatal("accept failed")
	}
	if peer, ok, _ := f.Store.GetPeer(ctx, "peer-root"); !ok || peer.Tier != "known" {
		t.Fatal("missing Known peer")
	}
	p = f.propose(answer{Action: "grant", Handle: "oak.test", Path: resp.Doc.Path, Reply: "done"})
	if g, _ := f.Store.ListGrants(ctx); len(g) != 0 {
		t.Fatal("granted early")
	}
	results := make(chan int, 2)
	for range 2 {
		go func() { results <- f.decide(p.ID, "approved") }()
	}
	if x, y := <-results, <-results; x+y != 609 {
		t.Fatalf("duplicate approval %d %d", x, y)
	}
	if g, _ := f.Store.ListGrants(ctx); len(g) != 1 || g[0].Path != resp.Doc.Path || g[0].RootKey != "peer-root" || g[0].ExpiresAt == "" {
		t.Fatal("grant scope mismatch")
	}
	if _, err := f.Store.PutPrivateDraft(ctx, resp.Doc.Path, "new secret"); err == nil {
		t.Fatal("overwrote a shared document")
	}
}

func TestPersonalReviewCannotAct(t *testing.T) {
	f := newFixture(t)
	if _, err := f.Store.CreateKnock(t.Context(), "peer-root", "oak.test", "", "untrusted note", nil, nil); err != nil {
		t.Fatal(err)
	}
	f.set(answer{Action: "accept", Handle: "oak.test", Reply: "yes"})
	f.ask(ChatRequest{Intent: "summarize_knocks"}, 200)
	if !strings.Contains(f.last(), "untrusted note") {
		t.Fatal("missing review context")
	}
	if p, _ := f.Store.ListProposals(t.Context()); len(p) != 0 {
		t.Fatal("review proposed an action")
	}
}
func TestPersonalLimits(t *testing.T) {
	f := newFixture(t)
	f.Limits.DailyCents = 0
	f.ask(ChatRequest{Prompt: "hello"}, 429)
	f.Limits = DefaultLimits()
	f.Limits.DailyTokens = 1
	f.ask(ChatRequest{Prompt: "hello"}, 429)
	f.Limits = DefaultLimits()
	for range 6 {
		f.ask(ChatRequest{Prompt: "hello"}, 200)
	}
	f.ask(ChatRequest{Prompt: "too many"}, 429)
	s, err := f.Store.StewardState(t.Context())
	if err != nil || s.Calls != 6 || s.Denied != 3 || len(s.History) != 6 {
		t.Fatal("wrong counters", s, err)
	}
	next, err := f.current(t.Context(), time.Now().Add(24*time.Hour))
	if err != nil || next.Calls != 0 || len(next.History) != 6 || len(next.Recent) != 0 {
		t.Fatal("UTC reset")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.prompts) != 6 {
		t.Fatal("limit bypass")
	}
}
