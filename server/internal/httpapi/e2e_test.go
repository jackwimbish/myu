package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"myu/server/examples/bookcurator"
	"myu/server/internal/httpapi"
	"myu/server/internal/myucore"
	"myu/server/internal/steward"
	"myu/server/internal/store"
)

// inMemRouter routes HTTP requests between multiple nodes entirely in-memory (no OS sockets required).
type inMemRouter struct {
	mu     sync.RWMutex
	routes map[string]http.Handler
}

func newInMemRouter() *inMemRouter {
	return &inMemRouter{routes: make(map[string]http.Handler)}
}

func (m *inMemRouter) register(host string, h http.Handler) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.routes[strings.ToLower(host)] = h
}

func (m *inMemRouter) RoundTrip(req *http.Request) (*http.Response, error) {
	m.mu.RLock()
	h, ok := m.routes[strings.ToLower(req.URL.Host)]
	m.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("inMemRouter: unknown host %q", req.URL.Host)
	}
	rec := httptest.NewRecorder()
	// Clone request with clean RequestURI/Host for ServeMux.
	cloned := req.Clone(req.Context())
	if cloned.Body == nil {
		cloned.Body = http.NoBody
	}
	h.ServeHTTP(rec, cloned)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

func newTestNode(t *testing.T, router *inMemRouter, handle, displayName string) (*store.Store, *httpapi.Server) {
	t.Helper()
	st, err := store.Open(t.TempDir(), store.InitOptions{
		Handle:         handle,
		DisplayName:    displayName,
		Endpoint:       "https://" + handle + "/myu",
		AllowLocalHTTP: false,
	})
	if err != nil {
		t.Fatalf("open store for %s: %v", handle, err)
	}
	t.Cleanup(func() { _ = st.Close() })

	client := &http.Client{Transport: router, Timeout: 5 * time.Second}
	resolver := myucore.NewManifestResolverWithClient(client, false, 5*time.Minute)
	srv := httpapi.NewServer(st, resolver)
	agent := steward.NewAgent(st, steward.LocalFallbackAdapter{}, srv.NotifySubscribers)
	agent.OnEvent = srv.PublishEvent
	srv.Steward = agent
	router.register(handle, srv)
	return st, srv
}

func doSigned(t *testing.T, client *http.Client, caller *store.Store, method, urlStr string, body []byte, headers map[string]string) *http.Response {
	t.Helper()
	cfg := caller.Config()
	priv, err := cfg.ServerDevicePrivateKey()
	if err != nil {
		t.Fatalf("caller device key: %v", err)
	}
	req, err := http.NewRequest(method, urlStr, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if err := myucore.SignHTTPRequest(req, cfg.Handle, cfg.ServerKeyID, priv, body, time.Now().UTC(), ""); err != nil {
		t.Fatalf("sign request: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("do request %s %s: %v", method, urlStr, err)
	}
	return resp
}

func doOwner(t *testing.T, client *http.Client, node *store.Store, method, urlStr string, body []byte) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, urlStr, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("new owner request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+node.Config().OwnerToken)
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("owner request %s %s: %v", method, urlStr, err)
	}
	return resp
}

func TestEndToEndMultiNodeProtocol(t *testing.T) {
	ctx := context.Background()
	router := newInMemRouter()
	client := &http.Client{Transport: router, Timeout: 5 * time.Second}

	// Spin up Alice, Bob, Eve, and the external Book Curator AI service node.
	aliceStore, aliceSrv := newTestNode(t, router, "alice.dev", "Alice")
	bobStore, _ := newTestNode(t, router, "bob.dev", "Bob")
	eveStore, _ := newTestNode(t, router, "eve.dev", "Eve")

	aiResolver := myucore.NewManifestResolverWithClient(client, false, 5*time.Minute)
	bookAI, err := bookcurator.NewService("books.cool-ai.net", "https://books.cool-ai.net/myu", aiResolver)
	if err != nil {
		t.Fatalf("new book curator: %v", err)
	}
	router.register("books.cool-ai.net", bookAI.Handler())

	// Seed Alice's node: public post, friend post, reading list, links.json, and a Friend-only photo.
	_, _ = aliceStore.PutDoc(ctx, "/posts/hello.md", "text/markdown", nil, "Welcome to my public node!", &myucore.ACLRule{MinTier: myucore.TierPublic})
	_, _ = aliceStore.PutDoc(ctx, "/posts/secret-coffee.md", "text/markdown", nil, "Friends-only Austin coffee spots.", &myucore.ACLRule{MinTier: myucore.TierFriend})
	_, _ = aliceStore.PutDoc(ctx, "/lists/reading-list.md", "text/markdown", nil, "- Dune\n- Neuromancer", &myucore.ACLRule{MinTier: myucore.TierFriend})
	linksJSON, _ := json.Marshal([]myucore.LinkEntry{
		{Handle: "books.cool-ai.net", Kind: myucore.NodeKindService, Note: "Great book curator", MinTier: myucore.TierPublic},
		{Handle: "charlie.dev", Kind: "human", Note: "Close friend", MinTier: myucore.TierFriend},
	})
	_, _ = aliceStore.PutDoc(ctx, "/links.json", "application/json", nil, string(linksJSON), &myucore.ACLRule{MinTier: myucore.TierPublic})
	friendPhoto, err := aliceStore.PutAsset(ctx, "austin.png", "image/png", []byte("FRIEND_ONLY_PHOTO_BYTES"), myucore.ACLRule{MinTier: myucore.TierFriend})
	if err != nil {
		t.Fatalf("PutAsset: %v", err)
	}

	// 1. Anonymous visit + Public HTML fallback.
	t.Run("AnonymousVisitAndPublicHTMLFallback", func(t *testing.T) {
		resp, err := client.Get("https://alice.dev/myu/docs")
		if err != nil {
			t.Fatalf("anon docs: %v", err)
		}
		defer resp.Body.Close()
		var list myucore.DocListResponse
		_ = json.NewDecoder(resp.Body).Decode(&list)
		for _, d := range list.Items {
			if d.Path == "/posts/secret-coffee.md" || d.Path == "/lists/reading-list.md" {
				t.Fatalf("anonymous visitor leaked private doc %s", d.Path)
			}
		}

		// Anonymous denied Friend-tier binary asset.
		assetResp, _ := client.Get("https://alice.dev/myu/assets/" + friendPhoto.ID)
		assetResp.Body.Close()
		if assetResp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 for anonymous asset read, got %d", assetResp.StatusCode)
		}

		// Public HTML fallback renders XSS-safe HTML with myu:// deep link & CSP.
		htmlResp, err := client.Get("https://alice.dev/")
		if err != nil {
			t.Fatalf("public html: %v", err)
		}
		defer htmlResp.Body.Close()
		htmlBody, _ := io.ReadAll(htmlResp.Body)
		if !strings.Contains(string(htmlBody), `href="/app/"`) || !strings.Contains(string(htmlBody), "Welcome to my public node!") {
			t.Fatalf("unexpected public HTML fallback: %s", string(htmlBody))
		}
		if strings.Contains(string(htmlBody), "Friends-only Austin coffee spots") {
			t.Fatalf("public HTML fallback leaked friend post")
		}
		if htmlResp.Header.Get("Content-Security-Policy") == "" {
			t.Fatalf("expected CSP header on public HTML fallback")
		}
	})

	// 2. Visible Chain of Vouching on Knocks + Anti-Spam Policy.
	t.Run("VisibleChainOfVouchingAndKnockPolicy", func(t *testing.T) {
		// Alice has a trusted Friend (charlie.dev) whose cached links.json vouches for bob.dev.
		if err := aliceStore.UpsertPeer(ctx, store.PeerRecord{
			RootKey:        "ed25519:CHARLIE_ROOT",
			Handle:         "charlie.dev",
			Tier:           myucore.TierFriend,
			VouchedHandles: []string{"bob.dev"},
		}); err != nil {
			t.Fatalf("upsert charlie: %v", err)
		}

		// Set Alice's knockPolicy to vouched-by-friend.
		resp := doOwner(t, client, aliceStore, http.MethodPut, "https://alice.dev/owner/settings", []byte(`{"knockPolicy":"vouched-by-friend"}`))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("update settings status %d", resp.StatusCode)
		}

		// Unvouched stranger (Eve) is rejected by vouched-by-friend policy.
		eveKnock := doSigned(t, client, eveStore, http.MethodPost, "https://alice.dev/myu/interact", []byte(`{"type":"knock","note":"spam"}`), nil)
		eveKnock.Body.Close()
		if eveKnock.StatusCode != http.StatusForbidden {
			t.Fatalf("expected unvouched Eve knock 403, got %d", eveKnock.StatusCode)
		}

		// Bob (vouched by charlie.dev) succeeds and gets badged with charlie.dev!
		bobKnock := doSigned(t, client, bobStore, http.MethodPost, "https://alice.dev/myu/interact", []byte(`{"type":"knock","note":"Hey from Charlie!"}`), nil)
		defer bobKnock.Body.Close()
		if bobKnock.StatusCode != http.StatusAccepted {
			b, _ := io.ReadAll(bobKnock.Body)
			t.Fatalf("expected Bob knock 202, got %d: %s", bobKnock.StatusCode, string(b))
		}
		var knockOut struct {
			KnockID   string   `json:"knockId"`
			VouchedBy []string `json:"vouchedBy"`
		}
		_ = json.NewDecoder(bobKnock.Body).Decode(&knockOut)
		if len(knockOut.VouchedBy) != 1 || knockOut.VouchedBy[0] != "charlie.dev" {
			t.Fatalf("expected vouchedBy=[charlie.dev], got %v", knockOut.VouchedBy)
		}

		// Alice approves Bob's knock to Friend tier.
		approveResp := doOwner(t, client, aliceStore, http.MethodPost, "https://alice.dev/owner/knocks/"+knockOut.KnockID, []byte(`{"decision":"approved","tier":"friend"}`))
		approveResp.Body.Close()
		if approveResp.StatusCode != http.StatusOK {
			t.Fatalf("approve knock status %d", approveResp.StatusCode)
		}
	})

	// 3. Progressive Disclosure + Private Assets + Preview As.
	t.Run("ProgressiveDisclosureAndPreviewAs", func(t *testing.T) {
		// Bob now sees Friend post, Friend-tier links.json entry, AND private photo asset!
		viewResp := doSigned(t, client, bobStore, http.MethodGet, "https://alice.dev/myu/view", nil, nil)
		defer viewResp.Body.Close()
		var view myucore.ViewResponse
		_ = json.NewDecoder(viewResp.Body).Decode(&view)
		foundFriendPost := false
		foundCharlieLink := false
		for _, b := range view.Blocks {
			for _, it := range b.Items {
				if it.Path == "/posts/secret-coffee.md" {
					foundFriendPost = true
				}
			}
			for _, lnk := range b.Links {
				if lnk.Handle == "charlie.dev" {
					foundCharlieLink = true
				}
			}
		}
		if !foundFriendPost || !foundCharlieLink {
			t.Fatalf("expected Bob (Friend) to see friend post (%v) and friend link (%v)", foundFriendPost, foundCharlieLink)
		}

		assetResp := doSigned(t, client, bobStore, http.MethodGet, "https://alice.dev/myu/assets/"+friendPhoto.ID, nil, nil)
		defer assetResp.Body.Close()
		rawPhoto, _ := io.ReadAll(assetResp.Body)
		if assetResp.StatusCode != http.StatusOK || string(rawPhoto) != "FRIEND_ONLY_PHOTO_BYTES" {
			t.Fatalf("expected Bob to fetch Friend photo, got %d %q", assetResp.StatusCode, string(rawPhoto))
		}

		// Alice uses Preview As to verify Public vs peer:bob.dev.
		prevPub := doOwner(t, client, aliceStore, http.MethodGet, "https://alice.dev/owner/preview?as=public", nil)
		defer prevPub.Body.Close()
		var pubOut struct {
			Docs []myucore.Doc `json:"docs"`
		}
		_ = json.NewDecoder(prevPub.Body).Decode(&pubOut)
		for _, d := range pubOut.Docs {
			if d.Path == "/posts/secret-coffee.md" {
				t.Fatalf("Preview As public leaked friend doc")
			}
		}
	})

	// 4. Host-Owned DM Threads + Auto-Subscribe + Targeted Pings.
	t.Run("HostOwnedDMsAndTargetedPings", func(t *testing.T) {
		dmResp := doSigned(t, client, bobStore, http.MethodPost, "https://alice.dev/myu/interact", []byte(`{"type":"message","threadId":"alice-bob-1","text":"Hey Alice, grab coffee?"}`), nil)
		defer dmResp.Body.Close()
		if dmResp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(dmResp.Body)
			t.Fatalf("DM failed %d: %s", dmResp.StatusCode, string(b))
		}

		// Bob can read the host-owned DM thread; Eve cannot.
		bobRead := doSigned(t, client, bobStore, http.MethodGet, "https://alice.dev/myu/docs/threads/alice-bob-1.json", nil, nil)
		bobRead.Body.Close()
		if bobRead.StatusCode != http.StatusOK {
			t.Fatalf("expected Bob to read DM thread, got %d", bobRead.StatusCode)
		}
		eveRead := doSigned(t, client, eveStore, http.MethodGet, "https://alice.dev/myu/docs/threads/alice-bob-1.json", nil, nil)
		eveRead.Body.Close()
		if eveRead.StatusCode != http.StatusNotFound {
			t.Fatalf("expected Eve denied DM thread (404), got %d", eveRead.StatusCode)
		}

		// Alice replies to the DM thread -> Bob receives targeted ping in Bob's Updates feed!
		replyResp := doSigned(t, client, aliceStore, http.MethodPost, "https://alice.dev/myu/interact", []byte(`{"type":"message","threadId":"alice-bob-1","text":"Sure, 3pm!"}`), nil)
		replyResp.Body.Close()
		if replyResp.StatusCode != http.StatusOK {
			t.Fatalf("Alice DM reply failed: %d", replyResp.StatusCode)
		}

		// Wait briefly for async ping goroutine to land in Bob's updates.
		deadline := time.Now().Add(2 * time.Second)
		gotPing := false
		for time.Now().Before(deadline) {
			updates, _ := bobStore.ListUpdates(ctx, 10)
			for _, u := range updates {
				if u.PeerHandle == "alice.dev" && u.Reason == "message" {
					gotPing = true
					break
				}
			}
			if gotPing {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !gotPing {
			t.Fatalf("expected Bob to receive targeted message ping from Alice")
		}
	})

	// 5. Explicit subscribe + cursor incremental sync + tombstones on deletion.
	t.Run("SubscribeCursorAndTombstones", func(t *testing.T) {
		subResp := doSigned(t, client, bobStore, http.MethodPost, "https://alice.dev/myu/interact", []byte(`{"type":"subscribe","prefixes":["/posts"]}`), nil)
		subResp.Body.Close()
		if subResp.StatusCode != http.StatusOK {
			t.Fatalf("subscribe status %d", subResp.StatusCode)
		}

		// Only a listing that included the post can receive its tombstone.
		putResp := doOwner(t, client, aliceStore, http.MethodPut, "https://alice.dev/owner/docs/posts/temp.md", []byte(`{"body":"ephemeral","acl":{"minTier":"friend"}}`))
		putResp.Body.Close()
		sync1 := doSigned(t, client, bobStore, http.MethodGet, "https://alice.dev/myu/docs?prefix=/posts", nil, nil)
		var list1 myucore.DocListResponse
		_ = json.NewDecoder(sync1.Body).Decode(&list1)
		sync1.Body.Close()

		delResp := doOwner(t, client, aliceStore, http.MethodDelete, "https://alice.dev/owner/docs/posts/temp.md", nil)
		delResp.Body.Close()

		// Incremental sync from list1.NextCursor must report /posts/temp.md in deleted[].
		sync2 := doSigned(t, client, bobStore, http.MethodGet, "https://alice.dev/myu/docs?prefix=/posts&cursor="+list1.NextCursor, nil, nil)
		defer sync2.Body.Close()
		var list2 myucore.DocListResponse
		_ = json.NewDecoder(sync2.Body).Decode(&list2)
		foundTombstone := false
		for _, p := range list2.Deleted {
			if p == "/posts/temp.md" {
				foundTombstone = true
			}
		}
		if !foundTombstone {
			t.Fatalf("expected /posts/temp.md tombstone in deleted[], got %+v", list2)
		}
	})

	// 6. Steward Guardrails: auto-allowed private draft vs 1-click proposal for publishing.
	t.Run("StewardGuardrailsAndApprovalCards", func(t *testing.T) {
		// Auto-allowed draft under /private/.
		draftResp := doOwner(t, client, aliceStore, http.MethodPost, "https://alice.dev/owner/steward/chat", []byte(`{"intent":"draft_private","args":{"path":"/private/ideas.md","body":"Draft 1"}}`))
		draftResp.Body.Close()
		if draftResp.StatusCode != http.StatusOK {
			t.Fatalf("expected private draft 200, got %d", draftResp.StatusCode)
		}

		// Auto-draft outside /private/ MUST be rejected!
		badDraft := doOwner(t, client, aliceStore, http.MethodPost, "https://alice.dev/owner/steward/chat", []byte(`{"intent":"draft_private","args":{"path":"/posts/sneaky.md","body":"Nope"}}`))
		badDraft.Body.Close()
		if badDraft.StatusCode != http.StatusForbidden {
			t.Fatalf("expected non-private auto-draft 403, got %d", badDraft.StatusCode)
		}

		// Propose publishing creates a pending proposal without exposing the doc yet.
		propResp := doOwner(t, client, aliceStore, http.MethodPost, "https://alice.dev/owner/steward/chat", []byte(`{"intent":"propose_publish","args":{"path":"/posts/steward-launch.md","body":"Hello from Steward!","minTier":"public"}}`))
		defer propResp.Body.Close()
		var propOut struct {
			Proposal store.StewardProposal `json:"proposal"`
		}
		_ = json.NewDecoder(propResp.Body).Decode(&propOut)
		if propOut.Proposal.ID == "" || !strings.Contains(propOut.Proposal.Diff, "/posts/steward-launch.md") {
			t.Fatalf("expected structured proposal with deterministic diff, got %+v", propOut.Proposal)
		}

		// Before approval, public visitor must NOT see the post.
		preResp, _ := client.Get("https://alice.dev/myu/docs/posts/steward-launch.md")
		preResp.Body.Close()
		if preResp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 before proposal approval, got %d", preResp.StatusCode)
		}

		// 1-click owner approval publishes the doc!
		okResp := doOwner(t, client, aliceStore, http.MethodPost, "https://alice.dev/owner/steward/proposals/"+propOut.Proposal.ID, []byte(`{"decision":"approved"}`))
		okResp.Body.Close()
		if okResp.StatusCode != http.StatusOK {
			t.Fatalf("approve proposal status %d", okResp.StatusCode)
		}
		postResp, _ := client.Get("https://alice.dev/myu/docs/posts/steward-launch.md")
		postResp.Body.Close()
		if postResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 after proposal approval, got %d", postResp.StatusCode)
		}
	})

	// 7. External AI Service Node (Book Curator): Scoped Read Grant + SSE Streaming + Immediate Revocation.
	t.Run("ExternalAIServiceScopedGrantSSEAndRevocation", func(t *testing.T) {
		// Before grant: Book Curator streams general pick (cannot read Alice's reading list).
		sse1 := doSigned(t, client, aliceStore, http.MethodPost, "https://books.cool-ai.net/myu/interact",
			[]byte(`{"type":"action","name":"recommend_books","input":{"mood":"sci-fi"}}`),
			map[string]string{"Accept": "text/event-stream", "Content-Type": "application/json"},
		)
		sse1Body, _ := io.ReadAll(sse1.Body)
		sse1.Body.Close()
		if sse1.StatusCode != http.StatusOK || !strings.Contains(string(sse1Body), "No reading-list grant active") {
			t.Fatalf("expected no-grant SSE fallback, got %d: %s", sse1.StatusCode, string(sse1Body))
		}

		// Alice grants books.cool-ai.net scoped read access to /lists/reading-list.md.
		grantResp := doOwner(t, client, aliceStore, http.MethodPost, "https://alice.dev/owner/grants", []byte(`{"handle":"books.cool-ai.net","path":"/lists/reading-list.md"}`))
		defer grantResp.Body.Close()
		var grant myucore.ScopedGrant
		_ = json.NewDecoder(grantResp.Body).Decode(&grant)
		if grantResp.StatusCode != http.StatusCreated {
			t.Fatalf("create grant status %d", grantResp.StatusCode)
		}

		// Now Book Curator fetches Alice's reading list via signed GET and streams personalized SSE!
		sse2 := doSigned(t, client, aliceStore, http.MethodPost, "https://books.cool-ai.net/myu/interact",
			[]byte(`{"type":"action","name":"recommend_books","input":{"mood":"sci-fi"}}`),
			map[string]string{"Accept": "text/event-stream", "Content-Type": "application/json"},
		)
		sse2Body, _ := io.ReadAll(sse2.Body)
		sse2.Body.Close()
		if sse2.StatusCode != http.StatusOK || !strings.Contains(string(sse2Body), "Dune") || !strings.Contains(string(sse2Body), "Left Hand of Darkness") {
			t.Fatalf("expected personalized SSE using granted reading list, got %d: %s", sse2.StatusCode, string(sse2Body))
		}

		// Alice revokes the grant -> access cut off immediately!
		revResp := doOwner(t, client, aliceStore, http.MethodDelete, "https://alice.dev/owner/grants/"+grant.ID, nil)
		revResp.Body.Close()
		if revResp.StatusCode != http.StatusOK {
			t.Fatalf("revoke grant status %d", revResp.StatusCode)
		}
		sse3 := doSigned(t, client, aliceStore, http.MethodPost, "https://books.cool-ai.net/myu/interact",
			[]byte(`{"type":"action","name":"recommend_books","input":{"mood":"sci-fi"}}`),
			map[string]string{"Accept": "text/event-stream", "Content-Type": "application/json"},
		)
		sse3Body, _ := io.ReadAll(sse3.Body)
		sse3.Body.Close()
		if strings.Contains(string(sse3Body), "Dune") {
			t.Fatalf("revoked AI grant still leaked reading list: %s", string(sse3Body))
		}
	})

	// 8. Device Key Enrollment + Instant Revocation.
	t.Run("DeviceKeyEnrollmentAndRevocation", func(t *testing.T) {
		devPub, devPriv, _ := myucore.GenerateKeypair()
		enrollBody, _ := json.Marshal(myucore.DeviceKey{
			KeyID:     "laptop-2",
			Scopes:    []string{myucore.ScopePeerVisit},
			PublicKey: myucore.EncodePublicKey(devPub),
		})
		enrResp := doOwner(t, client, bobStore, http.MethodPost, "https://bob.dev/owner/devices", enrollBody)
		enrResp.Body.Close()
		if enrResp.StatusCode != http.StatusCreated {
			t.Fatalf("enroll device status %d", enrResp.StatusCode)
		}

		// Bob calls Alice using the newly enrolled laptop-2 device key.
		req1, _ := http.NewRequest(http.MethodGet, "https://alice.dev/myu/docs/posts/secret-coffee.md", nil)
		_ = myucore.SignHTTPRequest(req1, "bob.dev", "laptop-2", devPriv, nil, time.Now().UTC(), "")
		resp1, err := client.Do(req1)
		if err != nil || resp1.StatusCode != http.StatusOK {
			t.Fatalf("expected enrolled laptop-2 to succeed, got resp=%v err=%v", resp1, err)
		}
		resp1.Body.Close()

		// Bob revokes laptop-2 on his home node; Alice invalidates cache on key mismatch/revocation.
		revResp := doOwner(t, client, bobStore, http.MethodDelete, "https://bob.dev/owner/devices/laptop-2", nil)
		revResp.Body.Close()
		if revResp.StatusCode != http.StatusOK {
			t.Fatalf("revoke device status %d", revResp.StatusCode)
		}
		// Force Alice's manifest cache refresh to simulate TTL expiry after revocation.
		router.mu.RLock()
		aliceSrv := router.routes["alice.dev"].(*httpapi.Server)
		router.mu.RUnlock()
		aliceSrv.Resolver.Invalidate("bob.dev")

		req2, _ := http.NewRequest(http.MethodGet, "https://alice.dev/myu/docs/posts/secret-coffee.md", nil)
		_ = myucore.SignHTTPRequest(req2, "bob.dev", "laptop-2", devPriv, nil, time.Now().UTC(), "")
		resp2, _ := client.Do(req2)
		resp2.Body.Close()
		if resp2.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected revoked laptop-2 to fail with 401, got %d", resp2.StatusCode)
		}
	})

	// 9. Scoped Device Keys: least-privilege delegation for headless agents.
	t.Run("ScopedDeviceKeyDelegation", func(t *testing.T) {
		// Enroll a Steward-only drafting agent key on Bob's node (cannot approve proposals or visit peers).
		draftPub, draftPriv, _ := myucore.GenerateKeypair()
		draftBody, _ := json.Marshal(myucore.DeviceKey{
			KeyID:     "agent-drafter",
			PublicKey: myucore.EncodePublicKey(draftPub),
			Scopes:    []string{myucore.ScopeStewardDraft},
		})
		enr1 := doOwner(t, client, bobStore, http.MethodPost, "https://bob.dev/owner/devices", draftBody)
		enr1.Body.Close()
		if enr1.StatusCode != http.StatusCreated {
			t.Fatalf("enroll agent-drafter status %d", enr1.StatusCode)
		}

		// A delegated draft key cannot read or erase personal Steward memory or spend its budget.
		for _, body := range []string{`{"prompt":"read my history"}`, `{"intent":"summarize_knocks"}`, `{"intent":"clear_history"}`} {
			r, _ := http.NewRequest(http.MethodPost, "https://bob.dev/owner/steward/chat", strings.NewReader(body))
			_ = myucore.SignHTTPRequest(r, "bob.dev", "agent-drafter", draftPriv, []byte(body), time.Now().UTC(), "")
			res, err := client.Do(r)
			if err != nil || res.StatusCode != http.StatusForbidden {
				t.Fatal("draft-only device accessed the personal Steward", err)
			}
			res.Body.Close()
		}

		// agent-drafter CAN propose a publish via Steward chat.
		propBytes := []byte(`{"intent":"propose_publish","args":{"path":"/posts/agent-note.md","body":"Drafted by agent","minTier":"public"}}`)
		reqProp, _ := http.NewRequest(http.MethodPost, "https://bob.dev/owner/steward/chat", bytes.NewReader(propBytes))
		_ = myucore.SignHTTPRequest(reqProp, "bob.dev", "agent-drafter", draftPriv, propBytes, time.Now().UTC(), "")
		respProp, err := client.Do(reqProp)
		if err != nil || respProp.StatusCode != http.StatusAccepted {
			t.Fatalf("expected agent-drafter Steward proposal 202, got resp=%v err=%v", respProp, err)
		}
		var propOut struct {
			Proposal store.StewardProposal `json:"proposal"`
		}
		_ = json.NewDecoder(respProp.Body).Decode(&propOut)
		respProp.Body.Close()

		// agent-drafter CANNOT self-approve its own proposal (requires owner:admin -> 403).
		apprBytes := []byte(`{"decision":"approved"}`)
		reqAppr, _ := http.NewRequest(http.MethodPost, "https://bob.dev/owner/steward/proposals/"+propOut.Proposal.ID, bytes.NewReader(apprBytes))
		_ = myucore.SignHTTPRequest(reqAppr, "bob.dev", "agent-drafter", draftPriv, apprBytes, time.Now().UTC(), "")
		respAppr, _ := client.Do(reqAppr)
		respAppr.Body.Close()
		if respAppr.StatusCode != http.StatusForbidden {
			t.Fatalf("expected agent-drafter self-approval rejected with 403, got %d", respAppr.StatusCode)
		}

		// agent-drafter CANNOT directly write docs or export archive (403).
		putBytes := []byte(`{"body":"bypass","acl":{"minTier":"public"}}`)
		reqPut, _ := http.NewRequest(http.MethodPut, "https://bob.dev/owner/docs/posts/bypass.md", bytes.NewReader(putBytes))
		_ = myucore.SignHTTPRequest(reqPut, "bob.dev", "agent-drafter", draftPriv, putBytes, time.Now().UTC(), "")
		respPut, _ := client.Do(reqPut)
		respPut.Body.Close()
		if respPut.StatusCode != http.StatusForbidden {
			t.Fatalf("expected agent-drafter direct PUT rejected with 403, got %d", respPut.StatusCode)
		}

		// agent-drafter CANNOT visit external peer Alice (lacks peer:visit -> 401).
		reqExt, _ := http.NewRequest(http.MethodGet, "https://alice.dev/myu/docs/posts/secret-coffee.md", nil)
		_ = myucore.SignHTTPRequest(reqExt, "bob.dev", "agent-drafter", draftPriv, nil, time.Now().UTC(), "")
		respExt, _ := client.Do(reqExt)
		respExt.Body.Close()
		if respExt.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected agent-drafter external visit rejected with 401, got %d", respExt.StatusCode)
		}

		// Now enroll a reader+visitor agent key (["owner:read", "peer:visit"]).
		visPub, visPriv, _ := myucore.GenerateKeypair()
		visBody, _ := json.Marshal(myucore.DeviceKey{
			KeyID:     "agent-scout",
			PublicKey: myucore.EncodePublicKey(visPub),
			Scopes:    []string{myucore.ScopeOwnerRead, myucore.ScopePeerVisit},
		})
		enr2 := doOwner(t, client, bobStore, http.MethodPost, "https://bob.dev/owner/devices", visBody)
		enr2.Body.Close()
		if enr2.StatusCode != http.StatusCreated {
			t.Fatalf("enroll agent-scout status %d", enr2.StatusCode)
		}

		// agent-scout CAN visit Alice (has peer:visit) and read Bob's /owner/status (has owner:read).
		reqVisit, _ := http.NewRequest(http.MethodGet, "https://alice.dev/myu/docs/posts/secret-coffee.md", nil)
		_ = myucore.SignHTTPRequest(reqVisit, "bob.dev", "agent-scout", visPriv, nil, time.Now().UTC(), "")
		respVisit, _ := client.Do(reqVisit)
		respVisit.Body.Close()
		if respVisit.StatusCode != http.StatusOK {
			t.Fatalf("expected agent-scout external visit 200, got %d", respVisit.StatusCode)
		}

		reqRead, _ := http.NewRequest(http.MethodGet, "https://bob.dev/owner/status", nil)
		_ = myucore.SignHTTPRequest(reqRead, "bob.dev", "agent-scout", visPriv, nil, time.Now().UTC(), "")
		respRead, _ := client.Do(reqRead)
		respRead.Body.Close()
		if respRead.StatusCode != http.StatusOK {
			t.Fatalf("expected agent-scout /owner/status 200, got %d", respRead.StatusCode)
		}

		// agent-scout CANNOT export Bob's private archive (requires owner:admin -> 403).
		reqExp, _ := http.NewRequest(http.MethodGet, "https://bob.dev/owner/export", nil)
		_ = myucore.SignHTTPRequest(reqExp, "bob.dev", "agent-scout", visPriv, nil, time.Now().UTC(), "")
		respExp, _ := client.Do(reqExp)
		respExp.Body.Close()
		if respExp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected agent-scout /owner/export rejected with 403, got %d", respExp.StatusCode)
		}
	})

	// 10. Browser Session Auth, Peer Protocol CORS, and Home-Node Signing Proxy.
	t.Run("BrowserSessionAuthCORSAndSigningProxy", func(t *testing.T) {
		// Peer Protocol emits CORS headers for direct anonymous browser browsing.
		mResp, err := client.Get("https://alice.dev/.well-known/myu.json")
		if err != nil {
			t.Fatalf("manifest CORS check: %v", err)
		}
		mResp.Body.Close()
		if mResp.Header.Get("Access-Control-Allow-Origin") != "*" {
			t.Fatalf("expected Access-Control-Allow-Origin: * on manifest, got %q", mResp.Header.Get("Access-Control-Allow-Origin"))
		}

		// Bob logs into his Home Node web client with his owner token -> receives HttpOnly session cookie.
		loginPayload, _ := json.Marshal(map[string]string{
			"ownerToken": bobStore.Config().OwnerToken,
			"label":      "MacBook Safari",
		})
		loginReq, _ := http.NewRequest(http.MethodPost, "https://bob.dev/owner/auth/login", bytes.NewReader(loginPayload))
		loginReq.Header.Set("Content-Type", "application/json")
		loginResp, err := client.Do(loginReq)
		if err != nil || loginResp.StatusCode != http.StatusOK {
			t.Fatalf("browser login failed: resp=%v err=%v", loginResp, err)
		}
		var sessionCookie *http.Cookie
		for _, c := range loginResp.Cookies() {
			if c.Name == "myu_session" {
				sessionCookie = c
			}
		}
		var loginOut struct {
			Session store.BrowserSession `json:"session"`
		}
		_ = json.NewDecoder(loginResp.Body).Decode(&loginOut)
		loginResp.Body.Close()
		if sessionCookie == nil || !sessionCookie.HttpOnly {
			t.Fatalf("expected HttpOnly myu_session cookie, got %+v", sessionCookie)
		}

		// Using ONLY the HttpOnly cookie, Bob's browser proxies an identified visit to Alice (signed by bob.dev's node-1 key!).
		pvReq, _ := http.NewRequest(http.MethodPost, "https://bob.dev/owner/proxy/visit", bytes.NewReader([]byte(`{"handle":"alice.dev"}`)))
		pvReq.Header.Set("Content-Type", "application/json")
		pvReq.AddCookie(sessionCookie)
		pvResp, err := client.Do(pvReq)
		if err != nil || pvResp.StatusCode != http.StatusOK {
			t.Fatalf("proxy visit failed: resp=%v err=%v", pvResp, err)
		}
		pvBody, _ := io.ReadAll(pvResp.Body)
		pvResp.Body.Close()
		if !strings.Contains(string(pvBody), "/posts/secret-coffee.md") {
			t.Fatalf("expected proxy visit to receive Friend-tier content from Alice, got: %s", string(pvBody))
		}

		// Proxy private binary asset fetch works natively with HttpOnly cookie!
		paReq, _ := http.NewRequest(http.MethodGet, "https://bob.dev/owner/proxy/asset?endpoint=https://alice.dev/myu&id="+friendPhoto.ID, nil)
		paReq.AddCookie(sessionCookie)
		paResp, err := client.Do(paReq)
		if err != nil || paResp.StatusCode != http.StatusOK {
			t.Fatalf("proxy asset failed: resp=%v err=%v", paResp, err)
		}
		paBytes, _ := io.ReadAll(paResp.Body)
		paResp.Body.Close()
		if string(paBytes) != "FRIEND_ONLY_PHOTO_BYTES" {
			t.Fatalf("unexpected proxied asset bytes: %q", string(paBytes))
		}

		// Revoking the session immediately invalidates the browser cookie!
		revReq, _ := http.NewRequest(http.MethodDelete, "https://bob.dev/owner/sessions/"+loginOut.Session.ID, nil)
		revReq.AddCookie(sessionCookie)
		revResp, _ := client.Do(revReq)
		revResp.Body.Close()
		if revResp.StatusCode != http.StatusOK {
			t.Fatalf("revoke session status %d", revResp.StatusCode)
		}
		afterReq, _ := http.NewRequest(http.MethodGet, "https://bob.dev/owner/status", nil)
		afterReq.AddCookie(sessionCookie)
		afterResp, _ := client.Do(afterReq)
		afterResp.Body.Close()
		if afterResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected revoked session cookie rejected with 401, got %d", afterResp.StatusCode)
		}
	})

	// 11. Web-Native Polish: anonymous proxy mode, HTTPS invite & /open handoff, and login rate limiting.
	t.Run("AnonymousProxyHTTPSInvitesAndLoginRateLimit", func(t *testing.T) {
		// Create a fresh session for Bob.
		loginPayload, _ := json.Marshal(map[string]string{"ownerToken": bobStore.Config().OwnerToken})
		loginReq, _ := http.NewRequest(http.MethodPost, "https://bob.dev/owner/auth/login", bytes.NewReader(loginPayload))
		loginReq.Header.Set("Content-Type", "application/json")
		loginReq.Header.Set("X-Forwarded-For", "198.51.100.10")
		loginResp, err := client.Do(loginReq)
		if err != nil || loginResp.StatusCode != http.StatusOK {
			t.Fatalf("bob login failed: resp=%v err=%v", loginResp, err)
		}
		var bobCookie *http.Cookie
		for _, c := range loginResp.Cookies() {
			if c.Name == "myu_session" {
				bobCookie = c
			}
		}
		loginResp.Body.Close()
		if bobCookie == nil {
			t.Fatalf("missing session cookie")
		}

		// Anonymous Home-Node proxy visit to Alice strips X-Myu-* headers -> public view only, identified=false.
		anonReq, _ := http.NewRequest(http.MethodPost, "https://bob.dev/owner/proxy/visit", bytes.NewReader([]byte(`{"handle":"alice.dev","anonymous":true}`)))
		anonReq.Header.Set("Content-Type", "application/json")
		anonReq.AddCookie(bobCookie)
		anonResp, err := client.Do(anonReq)
		if err != nil || anonResp.StatusCode != http.StatusOK {
			t.Fatalf("anonymous proxy visit failed: resp=%v err=%v", anonResp, err)
		}
		anonBytes, _ := io.ReadAll(anonResp.Body)
		anonResp.Body.Close()
		if strings.Contains(string(anonBytes), "/posts/secret-coffee.md") {
			t.Fatalf("anonymous proxy visit leaked Friend-tier content: %s", string(anonBytes))
		}
		if !strings.Contains(string(anonBytes), `"identified":false`) {
			t.Fatalf("expected identified:false on anonymous proxy visit, got: %s", string(anonBytes))
		}

		// HTTPS invite link & zero-JS /open Home-Node handoff.
		invResp := doOwner(t, client, aliceStore, http.MethodPost, "https://alice.dev/owner/invites", []byte(`{"tier":"friend"}`))
		var invOut struct {
			Link    string `json:"link"`
			AppLink string `json:"appLink"`
			Invite  struct {
				Token string `json:"token"`
			} `json:"invite"`
		}
		_ = json.NewDecoder(invResp.Body).Decode(&invOut)
		invResp.Body.Close()
		if !strings.HasPrefix(invOut.Link, "https://alice.dev/?invite=") {
			t.Fatalf("expected HTTPS invite link, got %q", invOut.Link)
		}
		if !strings.Contains(invOut.AppLink, "/app/?visit=alice.dev&invite=") {
			t.Fatalf("expected /app/ deep link, got %q", invOut.AppLink)
		}

		// Public fallback page with ?invite=... renders invite handoff form with strict CSP.
		fbResp, err := client.Get(invOut.Link)
		if err != nil || fbResp.StatusCode != http.StatusOK {
			t.Fatalf("invite fallback page failed: resp=%v err=%v", fbResp, err)
		}
		fbBytes, _ := io.ReadAll(fbResp.Body)
		fbResp.Body.Close()
		if !strings.Contains(string(fbBytes), `action="/open"`) || !strings.Contains(string(fbBytes), invOut.Invite.Token) {
			t.Fatalf("expected /open handoff form with invite token in fallback HTML")
		}

		// GET /open redirects safely to visitor's Home Node /app/?visit=...&invite=... (no-redirect client).
		noRedirectClient := &http.Client{
			Transport: client.Transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		openResp, err := noRedirectClient.Get("https://alice.dev/open?home=bob.dev&visit=alice.dev&invite=" + invOut.Invite.Token)
		if err != nil || openResp.StatusCode != http.StatusFound {
			t.Fatalf("expected 302 from /open, got resp=%v err=%v", openResp, err)
		}
		loc := openResp.Header.Get("Location")
		openResp.Body.Close()
		expectedLoc := "https://bob.dev/app/?invite=" + invOut.Invite.Token + "&visit=alice.dev"
		if loc != expectedLoc {
			t.Fatalf("unexpected /open redirect location: got %q want %q", loc, expectedLoc)
		}

		// Malicious /open home parameter is rejected (prevents open redirect / javascript:).
		badOpen, _ := noRedirectClient.Get("https://alice.dev/open?home=javascript:alert(1)")
		badOpen.Body.Close()
		if badOpen.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 on invalid /open home handle, got %d", badOpen.StatusCode)
		}

		// Per-IP brute-force rate limit on POST /owner/auth/login.
		attackerIP := "203.0.113.77"
		for i := 0; i < 10; i++ {
			req, _ := http.NewRequest(http.MethodPost, "https://bob.dev/owner/auth/login", bytes.NewReader([]byte(`{"ownerToken":"wrong-token"}`)))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Forwarded-For", attackerIP)
			resp, _ := client.Do(req)
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("attempt %d: expected 401, got %d", i+1, resp.StatusCode)
			}
		}
		blockedReq, _ := http.NewRequest(http.MethodPost, "https://bob.dev/owner/auth/login", bytes.NewReader([]byte(`{"ownerToken":"wrong-token"}`)))
		blockedReq.Header.Set("Content-Type", "application/json")
		blockedReq.Header.Set("X-Forwarded-For", attackerIP)
		blockedResp, _ := client.Do(blockedReq)
		blockedResp.Body.Close()
		if blockedResp.StatusCode != http.StatusTooManyRequests || blockedResp.Header.Get("Retry-After") == "" {
			t.Fatalf("expected 429 with Retry-After on 11th failed attempt, got status=%d retry=%q", blockedResp.StatusCode, blockedResp.Header.Get("Retry-After"))
		}

		// A different IP can still log in cleanly.
		okReq, _ := http.NewRequest(http.MethodPost, "https://bob.dev/owner/auth/login", bytes.NewReader(loginPayload))
		okReq.Header.Set("Content-Type", "application/json")
		okReq.Header.Set("X-Forwarded-For", "198.51.100.99")
		okResp, _ := client.Do(okReq)
		okResp.Body.Close()
		if okResp.StatusCode != http.StatusOK {
			t.Fatalf("expected other IP login to succeed with 200, got %d", okResp.StatusCode)
		}
	})

	// 12. Real-Time Owner SSE Push (GET /owner/events).
	t.Run("OwnerEventsSSEStream", func(t *testing.T) {
		// Unauthenticated /owner/events must be rejected.
		unauthResp, err := client.Get("https://alice.dev/owner/events")
		if err != nil {
			t.Fatalf("unauth /owner/events: %v", err)
		}
		unauthResp.Body.Close()
		if unauthResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 for unauth /owner/events, got %d", unauthResp.StatusCode)
		}

		// Connect a streaming SSE writer directly to Alice's Server with a cancellable context.
		pr, pw := io.Pipe()
		sseWriter := &pipeSSEWriter{header: make(http.Header), pw: pw}
		ctx, cancel := context.WithCancel(context.Background())
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://alice.dev/owner/events", nil)
		req.Header.Set("Authorization", "Bearer "+aliceStore.Config().OwnerToken)

		done := make(chan struct{})
		go func() {
			defer close(done)
			defer pw.Close()
			aliceSrv.ServeHTTP(sseWriter, req)
		}()

		// Read until ready, then trigger a real peer ping from Bob + a Steward proposal on Alice!
		buf := make([]byte, 4096)
		readChunk := func() string {
			n, rErr := pr.Read(buf)
			if rErr != nil {
				t.Fatalf("read SSE chunk: %v", rErr)
			}
			return string(buf[:n])
		}

		ready := readChunk()
		if !strings.Contains(ready, "event: ready") {
			t.Fatalf("expected initial ready event, got %q", ready)
		}

		// Trigger a live peer ping from Bob -> Alice.
		pingResp := doSigned(t, client, bobStore, http.MethodPost, "https://alice.dev/myu/interact",
			[]byte(`{"type":"ping","reason":"updated","prefix":"/posts"}`), nil)
		pingResp.Body.Close()
		if pingResp.StatusCode != http.StatusAccepted {
			t.Fatalf("ping status %d", pingResp.StatusCode)
		}
		pingChunk := readChunk()
		if !strings.Contains(pingChunk, "event: ping") || !strings.Contains(pingChunk, "bob.dev") {
			t.Fatalf("expected live SSE ping event, got %q", pingChunk)
		}

		// Trigger a live Steward proposal on Alice.
		propResp := doOwner(t, client, aliceStore, http.MethodPost, "https://alice.dev/owner/steward/chat",
			[]byte(`{"intent":"propose_publish","args":{"path":"/posts/live.md","body":"Live!","minTier":"public"}}`))
		propResp.Body.Close()
		if propResp.StatusCode != http.StatusAccepted {
			t.Fatalf("steward proposal status %d", propResp.StatusCode)
		}
		propChunk := readChunk()
		if !strings.Contains(propChunk, "event: proposal") || !strings.Contains(propChunk, "/posts/live.md") {
			t.Fatalf("expected live SSE proposal event, got %q", propChunk)
		}

		cancel()
		_ = pr.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("SSE handler did not exit cleanly after context cancel")
		}
	})

	// 13. Node Roles ("person" | "service") & Decentralized Human Attestations (myu-attest-v1).
	t.Run("PersonServiceAndHumanAttestations", func(t *testing.T) {
		// Verify manifests advertise "person" vs "service".
		if aliceStore.Config().Manifest().Kind != myucore.NodeKindPerson {
			t.Fatalf("expected Alice kind=person, got %q", aliceStore.Config().Manifest().Kind)
		}
		bmResp, _ := client.Get("https://books.cool-ai.net/.well-known/myu.json")
		var bm myucore.Manifest
		_ = json.NewDecoder(bmResp.Body).Decode(&bm)
		bmResp.Body.Close()
		if bm.Kind != myucore.NodeKindService {
			t.Fatalf("expected Book Curator kind=service, got %q", bm.Kind)
		}

		// Bob self-attests as human on his manifest.
		saResp := doOwner(t, client, bobStore, http.MethodPost, "https://bob.dev/owner/attestations/self", []byte(`{"enabled":true}`))
		saResp.Body.Close()
		if saResp.StatusCode != http.StatusOK {
			t.Fatalf("self attest status %d", saResp.StatusCode)
		}

		// Eve configures knockPolicy="human-attested" and trusts Alice as a Trusted Attester.
		setResp := doOwner(t, client, eveStore, http.MethodPut, "https://eve.dev/owner/settings", []byte(`{"knockPolicy":"human-attested"}`))
		setResp.Body.Close()
		if setResp.StatusCode != http.StatusOK {
			t.Fatalf("eve settings status %d", setResp.StatusCode)
		}
		attesterResp := doOwner(t, client, eveStore, http.MethodPut, "https://eve.dev/owner/attesters", []byte(`{"handle":"alice.dev","label":"Alice Attester"}`))
		attesterResp.Body.Close()
		if attesterResp.StatusCode != http.StatusOK {
			t.Fatalf("eve add attester status %d", attesterResp.StatusCode)
		}

		// Bob's self-attested-only knock to Eve is rejected under "human-attested" policy (403).
		k1 := doSigned(t, client, bobStore, http.MethodPost, "https://eve.dev/myu/interact", []byte(`{"type":"knock","note":"Self-attested only"}`), nil)
		k1.Body.Close()
		if k1.StatusCode != http.StatusForbidden {
			t.Fatalf("expected uncorroborated knock rejected with 403, got %d", k1.StatusCode)
		}

		// Alice issues an in-person human attestation for Bob and pushes it to Bob's node!
		// First ensure Bob trusts Alice as a peer so Bob accepts direct attestation push.
		_ = bobStore.UpsertPeer(ctx, store.PeerRecord{
			RootKey:  aliceStore.Config().RootKey,
			Handle:   "alice.dev",
			Endpoint: "https://alice.dev/myu",
			Kind:     myucore.NodeKindPerson,
			Tier:     myucore.TierFriend,
		})
		issBody, _ := json.Marshal(map[string]any{
			"handle":   "bob.dev",
			"rootKey":  bobStore.Config().RootKey,
			"endpoint": "https://bob.dev/myu",
			"method":   "in-person",
			"deliver":  true,
		})
		issResp := doOwner(t, client, aliceStore, http.MethodPost, "https://alice.dev/owner/attestations/issue", issBody)
		var issOut struct {
			Delivered   bool                `json:"delivered"`
			Attestation myucore.Attestation `json:"attestation"`
		}
		_ = json.NewDecoder(issResp.Body).Decode(&issOut)
		issResp.Body.Close()
		if issResp.StatusCode != http.StatusCreated || !issOut.Delivered {
			t.Fatalf("expected Alice attestation created & delivered, status=%d delivered=%v", issResp.StatusCode, issOut.Delivered)
		}

		// Bob now knocks on Eve (also attaching the attestation selectively so cached manifests don't delay verification!).
		knockPayload, _ := json.Marshal(myucore.InteractRequest{
			Type:         "knock",
			Note:         "Met Alice in person!",
			Attestations: []myucore.Attestation{issOut.Attestation},
		})
		k2 := doSigned(t, client, bobStore, http.MethodPost, "https://eve.dev/myu/interact", knockPayload, nil)
		var k2Out struct {
			HumanAttestedBy []string `json:"humanAttestedBy"`
		}
		_ = json.NewDecoder(k2.Body).Decode(&k2Out)
		k2.Body.Close()
		if k2.StatusCode != http.StatusAccepted || len(k2Out.HumanAttestedBy) != 1 || k2Out.HumanAttestedBy[0] != "Alice Attester" {
			t.Fatalf("expected corroborated knock accepted with Alice Attester badge, status=%d badges=%v", k2.StatusCode, k2Out.HumanAttestedBy)
		}
	})
}

type pipeSSEWriter struct {
	header http.Header
	status int
	pw     *io.PipeWriter
}

func (w *pipeSSEWriter) Header() http.Header         { return w.header }
func (w *pipeSSEWriter) WriteHeader(code int)        { w.status = code }
func (w *pipeSSEWriter) Write(p []byte) (int, error) { return w.pw.Write(p) }
func (w *pipeSSEWriter) Flush()                      {}
