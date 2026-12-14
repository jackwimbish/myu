package webui_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"myu/server/internal/httpapi"
	"myu/server/internal/myucore"
	"myu/server/internal/steward"
	"myu/server/internal/store"
	"myu/server/internal/webui"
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

func newNode(t *testing.T, router *memRouter, handle, name string) (*store.Store, *httpapi.Server) {
	t.Helper()
	st, err := store.Open(t.TempDir(), store.InitOptions{
		Handle:      handle,
		DisplayName: name,
		Endpoint:    "https://" + handle + "/myu",
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	client := &http.Client{Transport: router, Timeout: 5 * time.Second}
	srv := httpapi.NewServer(st, myucore.NewManifestResolverWithClient(client, false, myucore.DefaultManifestTTL))
	srv.WebUI = webui.NewHandler(srv)
	ag := steward.NewAgent(st, steward.LocalFallbackAdapter{}, srv.NotifySubscribers)
	ag.OnEvent = srv.PublishEvent
	srv.Steward = ag
	router.mu.Lock()
	router.routes[strings.ToLower(handle)] = srv
	router.mu.Unlock()
	return st, srv
}

func TestServerRenderedHTMXWebUI(t *testing.T) {
	router := &memRouter{routes: make(map[string]http.Handler)}
	noRedir := &http.Client{
		Transport: router,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	aliceStore, aliceSrv := newNode(t, router, "alice.dev", "Alice")
	bobStore, _ := newNode(t, router, "bob.dev", "Bob")

	// Seed Alice with a public doc, a friend-only doc, and a self-signed human attestation; add Bob as Friend.
	ctx := context.Background()
	_, _ = aliceStore.PutDoc(ctx, "/posts/public-hello.md", "text/markdown", json.RawMessage(`{}`), "Hello open world", &myucore.ACLRule{MinTier: myucore.TierPublic})
	_, _ = aliceStore.PutDoc(ctx, "/posts/friends-secret.md", "text/markdown", json.RawMessage(`{}`), "Secret coffee spot", &myucore.ACLRule{MinTier: myucore.TierFriend})
	_ = aliceStore.UpsertPeer(ctx, store.PeerRecord{
		RootKey:  bobStore.Config().RootKey,
		Handle:   "bob.dev",
		Endpoint: "https://bob.dev/myu",
		Kind:     myucore.NodeKindPerson,
		Tier:     myucore.TierFriend,
	})
	if _, err := aliceSrv.ToggleSelfHumanAttestation(true); err != nil {
		t.Fatalf("alice self attest: %v", err)
	}

	// 1. Static vendored HTMX & PWA manifest serve cleanly without auth.
	for _, path := range []string{"/app/static/htmx.min.js", "/app/static/manifest.webmanifest", "/app/static/app.js", "/app/static/style.css"} {
		resp, err := noRedir.Get("https://bob.dev" + path)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("static %s: status=%v err=%v", path, resp, err)
		}
		resp.Body.Close()
	}

	// 2. Unauthenticated GET /app/ redirects to /app/login preserving deep link.
	unauthResp, err := noRedir.Get("https://bob.dev/app/?visit=alice.dev")
	if err != nil || unauthResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 redirect on unauth /app/, got resp=%v err=%v", unauthResp, err)
	}
	loginLoc := unauthResp.Header.Get("Location")
	unauthResp.Body.Close()
	if !strings.HasPrefix(loginLoc, "/app/login?next=") {
		t.Fatalf("unexpected login redirect: %q", loginLoc)
	}

	// Login page renders cleanly.
	loginPageResp, _ := noRedir.Get("https://bob.dev" + loginLoc)
	loginHTML, _ := io.ReadAll(loginPageResp.Body)
	loginPageResp.Body.Close()
	if loginPageResp.StatusCode != http.StatusOK || !strings.Contains(string(loginHTML), "Sign in to your Home Node") {
		t.Fatalf("unexpected login page (%d)", loginPageResp.StatusCode)
	}

	// 3. Invalid token returns 401 text/html error; valid token sets HttpOnly cookie and redirects.
	badForm := url.Values{"password": {"wrong"}, "next": {"/app/?visit=alice.dev"}}
	badReq, _ := http.NewRequest(http.MethodPost, "https://bob.dev/app/login", strings.NewReader(badForm.Encode()))
	badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badResp, _ := noRedir.Do(badReq)
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized || !strings.Contains(badResp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("expected 401 text/html on bad login, got %d %q", badResp.StatusCode, badResp.Header.Get("Content-Type"))
	}

	goodForm := url.Values{"password": {bobStore.Config().OwnerToken}, "next": {"/app/?visit=alice.dev"}}
	goodReq, _ := http.NewRequest(http.MethodPost, "https://bob.dev/app/login", strings.NewReader(goodForm.Encode()))
	goodReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	goodResp, _ := noRedir.Do(goodReq)
	var sessCookie *http.Cookie
	for _, c := range goodResp.Cookies() {
		if c.Name == "myu_session" {
			sessCookie = c
		}
	}
	goodResp.Body.Close()
	if goodResp.StatusCode != http.StatusSeeOther || sessCookie == nil || !sessCookie.HttpOnly {
		t.Fatalf("expected 303 + HttpOnly cookie, got status=%d cookie=%+v", goodResp.StatusCode, sessCookie)
	}

	getAuthed := func(path string) (int, string) {
		req, _ := http.NewRequest(http.MethodGet, "https://bob.dev"+path, nil)
		req.AddCookie(sessCookie)
		resp, err := noRedir.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, string(b)
	}

	// 4. Anonymous browse of Alice hides Friend-only doc; identified browse reveals it!
	code, anonHTML := getAuthed("/app/?visit=alice.dev&identify=0")
	if code != http.StatusOK || !strings.Contains(anonHTML, "Hello open world") || strings.Contains(anonHTML, "Secret coffee spot") {
		t.Fatalf("anonymous browse failed (status=%d)", code)
	}
	code, idHTML := getAuthed("/app/?visit=alice.dev&identify=1")
	if code != http.StatusOK || !strings.Contains(idHTML, "Secret coffee spot") || !strings.Contains(idHTML, "Identified (Signed)") {
		t.Fatalf("identified browse failed (status=%d)", code)
	}
	if !strings.Contains(idHTML, "Person") || !strings.Contains(idHTML, "Self-attested human") {
		t.Fatalf("expected Person + Self-attested human badges in Trusted Chrome")
	}

	// 5. Invite deep link renders native Claim Invite confirmation modal.
	code, invHTML := getAuthed("/app/?visit=alice.dev&invite=inv_demo_token_123456")
	if code != http.StatusOK || !strings.Contains(invHTML, "Claim one-time invite from alice.dev?") {
		t.Fatalf("invite modal missing (status=%d)", code)
	}

	// 6. All Owner Workspace tabs render cleanly (My Node, Preview As, Connections, Updates, Settings).
	for _, p := range []string{"/app/my-node", "/app/my-node/preview?as=public", "/app/connections", "/app/updates", "/app/settings"} {
		c, body := getAuthed(p)
		if c != http.StatusOK || len(body) < 100 {
			t.Fatalf("GET %s failed: status=%d len=%d", p, c, len(body))
		}
	}

	// 7. Cross-site CSRF check blocks Sec-Fetch-Site: cross-site on mutating POST.
	csrfForm := url.Values{"path": {"/posts/pwned.md"}, "body": {"nope"}, "minTier": {"public"}}
	csrfReq, _ := http.NewRequest(http.MethodPost, "https://bob.dev/app/my-node/docs/save", strings.NewReader(csrfForm.Encode()))
	csrfReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	csrfReq.Header.Set("Sec-Fetch-Site", "cross-site")
	csrfReq.AddCookie(sessCookie)
	csrfResp, _ := noRedir.Do(csrfReq)
	csrfResp.Body.Close()
	if csrfResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site POST, got %d", csrfResp.StatusCode)
	}

	// 8. Same-origin HTMX POST to save a doc and propose via Steward works cleanly!
	saveForm := url.Values{"path": {"/posts/htmx-note.md"}, "body": {"Built with Go + HTMX"}, "minTier": {"public"}}
	saveReq, _ := http.NewRequest(http.MethodPost, "https://bob.dev/app/my-node/docs/save", strings.NewReader(saveForm.Encode()))
	saveReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	saveReq.Header.Set("HX-Request", "true")
	saveReq.Header.Set("Sec-Fetch-Site", "same-origin")
	saveReq.AddCookie(sessCookie)
	saveResp, _ := noRedir.Do(saveReq)
	saveBody, _ := io.ReadAll(saveResp.Body)
	saveResp.Body.Close()
	if saveResp.StatusCode != http.StatusOK || !strings.Contains(string(saveBody), "Saved /posts/htmx-note.md") {
		t.Fatalf("HTMX save doc failed: status=%d body=%s", saveResp.StatusCode, string(saveBody))
	}

	// Steward proposal via HTMX sets HX-Trigger: myu:proposals.
	stForm := url.Values{"intent": {"propose_publish"}, "prompt": {"Hello from Steward"}}
	stReq, _ := http.NewRequest(http.MethodPost, "https://bob.dev/app/steward/chat", strings.NewReader(stForm.Encode()))
	stReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	stReq.Header.Set("HX-Request", "true")
	stReq.AddCookie(sessCookie)
	stResp, _ := noRedir.Do(stReq)
	stResp.Body.Close()
	if stResp.StatusCode != http.StatusOK || stResp.Header.Get("HX-Trigger") != "myu:proposals" {
		t.Fatalf("Steward HTMX proposal failed: status=%d trigger=%q", stResp.StatusCode, stResp.Header.Get("HX-Trigger"))
	}
}
