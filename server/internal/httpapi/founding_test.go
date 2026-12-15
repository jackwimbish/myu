package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"myu/server/examples/bookcurator"
	"myu/server/internal/agentclient"
	"myu/server/internal/founding"
	"myu/server/internal/httpapi"
	"myu/server/internal/myucore"
	"myu/server/internal/steward"
	"myu/server/internal/store"
)

type founderModel struct{ calls int }

func (m *founderModel) CompleteWithUsage(context.Context, string, string) (string, steward.Usage, error) {
	m.calls++
	return "Generated reply", steward.Usage{Input: 100, Output: 20}, nil
}

func TestFoundingNetwork(t *testing.T) {
	ctx := t.Context()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	router := newInMemRouter()
	client := &http.Client{Transport: router}
	resolver := myucore.NewManifestResolverWithClient(client, false, time.Minute)
	jack, jackServer := newTestNode(t, router, "jack.dev", "Jack")
	books, err := bookcurator.NewService("books.dev", "https://books.dev/myu", resolver)
	check(err)
	router.register("books.dev", books.Handler())
	roster := founding.Roster{
		"jack":  {Handle: "jack.dev", RootKey: jack.Config().RootKey},
		"books": {Handle: "books.dev", RootKey: books.Manifest.RootKey},
	}
	agents := map[string]*founding.Agent{}
	nodes := map[string]*store.Store{}
	for role := range founding.Profiles {
		dir := t.TempDir()
		identity := filepath.Join(dir, "id.json")
		handle := role + ".dev"
		check(founding.Provision(ctx, role, handle, dir, identity))
		if founding.Provision(ctx, role, handle, dir, identity) == nil {
			t.Fatal("replaced existing identity")
		}
		st, err := store.Open(dir, store.InitOptions{})
		check(err)
		t.Cleanup(func() { st.Close() })
		nodes[role] = st
		router.register(handle, httpapi.NewServer(st, resolver))
		roster[role] = founding.Member{Handle: handle, RootKey: st.Config().RootKey}
		att := st.Config().Attestations[0]
		check(myucore.VerifyAttestation(att, time.Now()))
		if att.Claim != "agent" {
			t.Fatal(att.Claim)
		}
		id, err := agentclient.LoadIdentity(identity)
		check(err)
		c, err := agentclient.NewClient(&id, resolver)
		check(err)
		agents[role] = &founding.Agent{Role: role, Network: roster, Client: c, StatePath: filepath.Join(dir, "state.json")}
	}
	now := time.Now().UTC().Truncate(24 * time.Hour).Add(12 * time.Hour)
	tick := func() {
		t.Helper()
		for _, a := range agents {
			check(a.Tick(ctx, now))
		}
	}
	tick()
	knocks, err := jack.ListKnocks(ctx)
	check(err)
	if len(knocks) != 2 {
		t.Fatalf("expected two knocks, got %+v", knocks)
	}
	for _, k := range knocks {
		if k.Status != "pending" || k.Handle == "felix.dev" {
			t.Fatal(k)
		}
	}
	// Give signed notification goroutines time to run between simulated wakes.
	for deadline := time.Now().Add(3 * time.Second); ; {
		tick()
		ready := true
		for _, st := range nodes {
			docs, err := st.ListDocsForVisitor(ctx, myucore.Visitor{IsOwner: true}, "/threads/", true, now)
			check(err)
			if len(docs.Items) != 2 {
				ready = false
			}
			for _, doc := range docs.Items {
				var thread httpapi.ThreadDoc
				check(json.Unmarshal([]byte(doc.Body), &thread))
				if len(thread.Messages) != 2 {
					ready = false
				}
			}
		}
		if ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("agents did not complete conversations")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Subsequent invocations, including a process restart, must stay quiet.
	ada := agents["ada"]
	agents["ada"] = &founding.Agent{Role: "ada", Network: roster, Client: ada.Client, StatePath: ada.StatePath}
	tick()
	tick()
	knocks, err = jack.ListKnocks(ctx)
	check(err)
	if len(knocks) != 2 {
		t.Fatal("duplicate introduction")
	}
	if _, err := ada.Client.OwnerCall(ctx, "GET", "/owner/export", nil); err == nil {
		t.Fatal("agent exported keys")
	}
	if _, err := ada.Client.OwnerCall(ctx, "PUT", "/owner/docs/private/x", map[string]string{"body": "bad"}); err == nil {
		t.Fatal("agent wrote arbitrary document")
	}
	if _, err := ada.Client.OwnerCall(ctx, "POST", "/owner/social/reply", map[string]string{"text": "hi", "threadId": "missing", "rootKey": roster["felix"].RootKey}); err == nil {
		t.Fatal("invented local thread")
	}
	// Jack can approve just one direction. The greeting and subsequent
	// exchange live on Jack's node even without a reciprocal knock.
	for _, k := range knocks {
		if k.Handle != "ada.dev" {
			continue
		}
		resp := doOwner(t, client, jack, "POST", "https://jack.dev/owner/knocks/"+k.ID, []byte(`{"decision":"approved","tier":"known"}`))
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatal(resp.StatusCode)
		}
	}
	waitForThread := func(count int) httpapi.ThreadDoc {
		t.Helper()
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
			tick()
			docs, err := jack.ListDocsForVisitor(ctx, myucore.Visitor{IsOwner: true}, "/threads/", true, now)
			check(err)
			if len(docs.Items) == 1 {
				var thread httpapi.ThreadDoc
				check(json.Unmarshal([]byte(docs.Items[0].Body), &thread))
				if len(thread.Messages) == count && thread.Messages[count-1].RootKey == roster["ada"].RootKey {
					return thread
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("missing reply on Jack's node")
		return httpapi.ThreadDoc{}
	}
	greeting := waitForThread(1)
	check(jackServer.ReplyLocal(ctx, greeting.ThreadID, roster["ada"].RootKey, "Piranesi?"))
	waitForThread(3)
	outsider, _ := newTestNode(t, router, "outsider.dev", "Outsider")
	send := func(st *store.Store, req myucore.InteractRequest, want int) {
		t.Helper()
		raw, err := json.Marshal(req)
		check(err)
		r := doSigned(t, client, st, "POST", "https://felix.dev/myu/interact", raw, nil)
		defer r.Body.Close()
		if r.StatusCode != want {
			t.Fatalf("got %d want %d", r.StatusCode, want)
		}
	}
	send(outsider, myucore.InteractRequest{Type: "knock", Note: "book"}, 202)
	send(jack, myucore.InteractRequest{Type: "knock", Note: "hi"}, 202)
	tick()
	send(jack, myucore.InteractRequest{Type: "message", Text: "hi"}, 403)
	send(outsider, myucore.InteractRequest{Type: "message", Text: "hi"}, 403)
	send(jack, myucore.InteractRequest{Type: "knock", Note: "Let's take a walk"}, 202)
	tick()
	send(jack, myucore.InteractRequest{Type: "message", ThreadID: "reading", Text: "Recommend a book"}, 200)
	tick()
	doc, err := nodes["felix"].GetDocRaw(ctx, "/threads/reading.json", 0)
	check(err)
	var thread httpapi.ThreadDoc
	check(json.Unmarshal([]byte(doc.Body), &thread))
	if len(thread.Messages) != 2 || !strings.Contains(thread.Messages[1].Text, "Piranesi") {
		t.Fatal(thread)
	}
	doc, ok, err := nodes["felix"].GetDocForVisitor(ctx, myucore.Visitor{Anonymous: true}, "/posts/social.md", 0, now)
	check(err)
	if ok {
		t.Fatal("note leaked", doc)
	}
	// New threads and a fresh process still share the signed root's allowance.
	model := &founderModel{}
	l := founding.DefaultLimits()
	l.RepliesPerTenMinutes = 2 // The curator reply above used one slot.
	felix := agents["felix"]
	felix.Model, felix.Limits = model, &l
	send(jack, myucore.InteractRequest{Type: "message", ThreadID: "first", Text: "hello"}, 200)
	tick()
	if model.calls != 1 {
		t.Fatal("expected one paid reply", model.calls)
	}
	agents["felix"] = &founding.Agent{Role: "felix", Network: roster, Client: felix.Client, StatePath: felix.StatePath, Model: model, Limits: &l}
	send(jack, myucore.InteractRequest{Type: "message", ThreadID: "second", Text: "hello"}, 200)
	tick()
	second, err := nodes["felix"].GetDocRaw(ctx, "/threads/second.json", 0)
	check(err)
	check(json.Unmarshal([]byte(second.Body), &thread))
	if model.calls != 1 || len(thread.Messages) != 1 {
		t.Fatal("rate limit bypassed")
	}
	now = now.Add(11 * time.Minute)
	l.DailyCents = 0
	send(jack, myucore.InteractRequest{Type: "message", ThreadID: "third", Text: "Piranesi?"}, 200)
	tick()
	third, err := nodes["felix"].GetDocRaw(ctx, "/threads/third.json", 0)
	check(err)
	check(json.Unmarshal([]byte(third.Body), &thread))
	if model.calls != 1 || len(thread.Messages) != 2 || !strings.Contains(thread.Messages[1].Text, "sea") {
		t.Fatal("expected written fallback when spending disabled")
	}
	agents["felix"].Model = nil
	now = now.Add(24 * time.Hour)
	tick()
	tick()
	for _, st := range nodes {
		doc, err := st.GetDocRaw(ctx, "/posts/social.md", 0)
		check(err)
		if doc.Rev != 2 {
			t.Fatal(doc.Rev)
		}
	}
	// The daily cap survives a restart and prevents a new reply.
	raw, err := os.ReadFile(agents["felix"].StatePath)
	check(err)
	var state founding.State
	check(json.Unmarshal(raw, &state))
	state.Actions = 32
	raw, err = json.Marshal(state)
	check(err)
	check(os.WriteFile(agents["felix"].StatePath, raw, 0600))
	send(jack, myucore.InteractRequest{Type: "message", ThreadID: "reading", Text: "What next?"}, 200)
	tick()
	doc, err = nodes["felix"].GetDocRaw(ctx, "/threads/reading.json", 0)
	check(err)
	check(json.Unmarshal([]byte(doc.Body), &thread))
	if len(thread.Messages) != 3 {
		t.Fatal("exceeded daily limit")
	}
	adaPin, jackPin := roster["ada"], roster["jack"]
	adaPin.RootKey, jackPin.RootKey = jackPin.RootKey, adaPin.RootKey
	roster["ada"], roster["jack"] = adaPin, jackPin
	if ada.Tick(ctx, now) == nil {
		t.Fatal("accepted mismatched identity")
	}
}

func TestHeadlessListener(t *testing.T) {
	st, srv := newTestNode(t, newInMemRouter(), "ada.dev", "Ada")
	public := srv.PeerHandler()
	for route, want := range map[string]int{"/": 200, "/.well-known/myu.json": 200, "/myu/view": 200, "/app/": 404, "/owner/status": 404, "/owner/export": 404} {
		req := httptest.NewRequest("GET", route, nil)
		req.Header.Set("Authorization", "Bearer "+st.Config().OwnerToken)
		w := httptest.NewRecorder()
		public.ServeHTTP(w, req)
		if w.Code != want || strings.Contains(w.Body.String(), "Open myu Browser") {
			t.Fatalf("%s: unexpected response %d", route, w.Code)
		}
	}
}
