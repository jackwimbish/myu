package webui_test

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"myu/server/internal/myucore"
	"myu/server/internal/store"
)

type browser struct {
	t      *testing.T
	client *http.Client
	origin string
	cookie *http.Cookie
}

func signedIn(t *testing.T, router *memRouter, st *store.Store) browser {
	t.Helper()
	_, token, err := st.CreateSession(t.Context(), "test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return browser{t, &http.Client{Transport: router, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, "https://" + st.Config().Handle, &http.Cookie{Name: "myu_session", Value: token}}
}

func (b browser) request(path string, form url.Values, want int, contains ...string) (http.Header, string) {
	b.t.Helper()
	method := "GET"
	if form != nil {
		method = "POST"
	}
	req, err := http.NewRequest(method, b.origin+"/app/"+path, strings.NewReader(form.Encode()))
	if err != nil {
		b.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(b.cookie)
	res, err := b.client.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != want {
		b.t.Fatalf("%s got %d: %s %v", path, res.StatusCode, body, err)
	}
	for _, expected := range contains {
		if !strings.Contains(string(body), expected) {
			b.t.Fatalf("%s missing %q in %s", path, expected, body)
		}
	}
	return res.Header, string(body)
}

func TestPrivateDefaultsAndPeerControls(t *testing.T) {
	ctx := t.Context()
	router := &memRouter{routes: make(map[string]http.Handler)}
	alice, _ := newNode(t, router, "alice.dev", "Alice")
	bob, bobSrv := newNode(t, router, "bob.dev", "Bob")
	web := signedIn(t, router, alice)
	web.request("my-node", nil, 200, `value="owner" selected`)
	web.request("my-node/docs/save", url.Values{"path": {"/draft"}, "body": {"my private notes"}}, 200)
	doc, err := alice.GetDocRaw(ctx, "/draft", 0)
	if err != nil || doc.ACL == nil || doc.ACL.MinTier != myucore.TierOwner {
		t.Fatal(doc, err)
	}
	web.request("settings/devices/enroll", url.Values{"publicKey": {bob.Config().RootKey}, "keyId": {"empty"}}, 200, "choose at least one device scope")
	if len(alice.Config().DeviceKeys) != 1 {
		t.Fatal("unscoped key enrolled")
	}
	peer := store.PeerRecord{RootKey: bob.Config().RootKey, Handle: "bob.dev", Tier: myucore.TierFriend}
	if err := alice.UpsertPeer(ctx, peer); err != nil {
		t.Fatal(err)
	}
	_, err = alice.PutDoc(ctx, "/friends", "text/plain", nil, "hello", &myucore.ACLRule{MinTier: myucore.TierFriend})
	if err != nil {
		t.Fatal(err)
	}
	web.request("connections", nil, 200, "Manage access for bob.dev")
	change := "connections/peers/change"
	f := url.Values{"rootKey": {peer.RootKey}, "tier": {"known"}, "circles": {"books, bikes"}, "action": {"edit"}}
	confirm := func(body string) {
		t.Helper()
		match := regexp.MustCompile(`name="confirm" value="([a-f0-9]+)"`).FindStringSubmatch(body)
		if len(match) != 2 {
			t.Fatal("missing confirmation")
		}
		f.Set("confirm", match[1])
	}
	_, body := web.request(change, f, 200, "Loses access (1)", "/friends", "books, bikes", "Confirm edit")
	if p, _, _ := alice.GetPeer(ctx, peer.RootKey); p.Tier != myucore.TierFriend {
		t.Fatal("preview modified peer")
	}
	confirm(body)
	_, err = alice.PutDoc(ctx, "/new", "text/plain", nil, "added later", &myucore.ACLRule{Circles: []string{"books"}})
	if err != nil {
		t.Fatal(err)
	}
	_, body = web.request(change, f, 200, "Access changed since the last preview", "/new")
	confirm(body)
	web.request(change, f, 303)
	if p, _, _ := alice.GetPeer(ctx, peer.RootKey); p.Tier != myucore.TierKnown || len(p.Circles) != 2 {
		t.Fatal(p)
	}
	f.Set("tier", "owner")
	web.request(change, f, 400)
	f.Set("action", "block")
	f.Del("confirm")
	_, body = web.request(change, f, 200, "Confirm block")
	confirm(body)
	web.request(change, f, 303)
	web.request("connections", nil, 200, "Blocked identities", "Unblock")
	knock := func() error {
		return bobSrv.SendSignedInteract(ctx, alice.Config().Endpoint, myucore.InteractRequest{Type: "knock", Note: "hello"})
	}
	if knock() == nil {
		t.Fatal("blocked knock accepted")
	}
	f.Set("action", "unblock")
	web.request(change, f, 303)
	if err := knock(); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := alice.GetPeer(ctx, peer.RootKey); ok {
		t.Fatal("unblocked peer restored")
	}
	web.request("updates", nil, 200, "Review introductions")
}

func TestOpenUpdatesAndReplyAcrossNodes(t *testing.T) {
	ctx := t.Context()
	router := &memRouter{routes: make(map[string]http.Handler)}
	alice, aliceSrv := newNode(t, router, "alice.dev", "Alice")
	bob, _ := newNode(t, router, "bob.dev", "Bob")
	aw, bw := signedIn(t, router, alice), signedIn(t, router, bob)
	if err := alice.UpsertPeer(ctx, store.PeerRecord{RootKey: bob.Config().RootKey, Handle: "bob.dev", Tier: myucore.TierKnown}); err != nil {
		t.Fatal(err)
	}
	bw.request("?visit=alice.dev&identify=1", nil, 200, "Message alice.dev", `name="threadId"`)
	form := url.Values{"kind": {"message"}, "endpoint": {alice.Config().Endpoint}, "identified": {"1"}, "text": {"first note"}}
	h, _ := bw.request("interact", form, 200, "first note")
	id := h.Get("X-Myu-Thread")
	if id == "" {
		t.Fatal("missing thread ID")
	}
	form.Set("threadId", id)
	form.Set("text", "second note")
	if h, _ := bw.request("interact", form, 200, "second note"); h.Get("X-Myu-Thread") != id {
		t.Fatal("thread changed")
	}
	aw.request("updates", nil, 200, "Open conversation")
	aw.request("updates/1/open", url.Values{}, 200, "first note", "second note", "Reply to bob.dev")
	aw.request("updates/1/open", url.Values{"reply": {"host response"}}, 200, "host response")
	var remote string
	for deadline := time.Now().Add(2 * time.Second); ; {
		events, err := bob.ListUpdates(ctx, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(events) > 0 {
			remote = fmt.Sprintf("updates/%d/open", events[0].ID)
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("missing message notification")
		}
		time.Sleep(time.Millisecond * 5)
	}
	bw.request(remote, url.Values{}, 200, "host response", "first note")
	bw.request(remote, url.Values{"reply": {"remote response"}}, 200, "remote response")
	aw.request("updates/1/open", url.Values{}, 200, "remote response")
	_, err := alice.PutDoc(ctx, "/posts/title", "text/plain", nil, "reading schedule <test>", &myucore.ACLRule{MinTier: myucore.TierKnown})
	if err != nil {
		t.Fatal(err)
	}
	if err := aliceSrv.SendSignedInteract(ctx, bob.Config().Endpoint, myucore.InteractRequest{Type: "ping", Prefix: "/posts/title", Reason: "updated"}); err != nil {
		t.Fatal(err)
	}
	bw.request("updates", nil, 200, "Read document")
	events, _ := bob.ListUpdates(ctx, 20)
	for _, e := range events {
		if e.DocPath != "/posts/title" {
			continue
		}
		path := fmt.Sprintf("updates/%d/open", e.ID)
		bw.request(path, url.Values{}, 200, "reading schedule &lt;test&gt;")
		if err := alice.Disconnect(ctx, bob.Config().RootKey, false); err != nil {
			t.Fatal(err)
		}
		bw.request(path, url.Values{}, 200, "unavailable")
		aw.request("updates/1/open", url.Values{}, 200, "read-only")
		return
	}
	t.Fatal("missing document event")
}

func TestHomeActivityAndNetwork(t *testing.T) {
	ctx := t.Context()
	router := &memRouter{routes: make(map[string]http.Handler)}
	home, homeSrv := newNode(t, router, "jack.dev", "Jack")
	peer, srv := newNode(t, router, "myu-ada.dev", "Ada")
	web := signedIn(t, router, home)
	web.request("", nil, 200, "Browse nodes", "Your inbox is quiet", "Create a one-time invitation")
	if err := srv.SendSignedInteract(ctx, home.Config().Endpoint, myucore.InteractRequest{Type: "knock", Note: "A private introduction"}); err != nil {
		t.Fatal(err)
	}
	web.request("", nil, 200, `data-pending-knocks="1"`, "Sent you a knock", "myu-ada.dev", "Review knocks")
	web.request("connections", nil, 200, "A private introduction", `name="decision" value="approved"`, `name="decision" value="ignored"`)
	knocks, err := home.ListKnocks(ctx)
	if err != nil || len(knocks) != 1 {
		t.Fatal(err, knocks)
	}
	web.request("connections/knocks/resolve", url.Values{"decision": {"approved"}, "tier": {"known"}, "id": {knocks[0].ID}}, 200, `data-pending-knocks="0"`, "Manage access for myu-ada.dev")
	if _, err := home.PutDoc(ctx, "/links.json", "application/json", nil, `[{"handle":"myu-ada.dev","note":"Reading partner"}]`, &myucore.ACLRule{MinTier: myucore.TierOwner}); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", web.origin+"/app/", nil)
	req.AddCookie(web.cookie)
	req.Header.Set("HX-Request", "true")
	resp, err := web.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 || strings.Contains(string(raw), "<main") || !strings.Contains(string(raw), "Reading partner") || strings.Count(string(raw), `class="person" href="/app/?visit=myu-ada.dev"`) != 1 {
		t.Fatal(err, string(raw))
	}
	if err := peer.UpdateConfig(func(c *store.NodeConfig) error {
		priv, err := c.RootPrivateKey()
		if err != nil {
			return err
		}
		att := myucore.Attestation{Claim: myucore.ClaimAgent, SubjectRootKey: c.RootKey, Method: myucore.AttestMethodSelf}
		myucore.SignAttestation(priv, &att)
		c.Attestations = []myucore.Attestation{att}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	homeSrv.Resolver.Invalidate("myu-ada.dev")
	web.request("?visit=myu-ada.dev&identify=0", nil, 200, "Self-attested agent", "Anonymous")
}

func TestConnectionAccessDirections(t *testing.T) {
	ctx := t.Context()
	router := &memRouter{routes: make(map[string]http.Handler)}
	alice, _ := newNode(t, router, "alice.dev", "Alice")
	bob, bobServer := newNode(t, router, "bob.dev", "Bob")
	web := signedIn(t, router, alice)
	peer := store.PeerRecord{RootKey: bob.Config().RootKey, Handle: "bob.dev", Tier: myucore.TierFriend}
	if err := alice.UpsertPeer(ctx, peer); err != nil {
		t.Fatal(err)
	}
	const check = "connections/peers/access"
	form := url.Values{"rootKey": {peer.RootKey}}
	const unknown = `role="status">Unknown</span>`
	const local = `badge-green">Friend</span>`
	// A connection or a generic ping doesn't establish our remote tier.
	if err := alice.RecordUpdate(ctx, store.UpdateEvent{PeerHandle: peer.Handle, PeerRootKey: peer.RootKey, Reason: "trust_changed"}); err != nil {
		t.Fatal(err)
	}
	calls := 0
	router.routes["bob.dev"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		bobServer.ServeHTTP(w, r)
	})
	web.request("connections", nil, 200, "Their access to you", local, "Your access to them", unknown)
	web.request(check, url.Values{"rootKey": {"unlisted"}}, 404)
	if calls != 0 {
		t.Fatal("contacted a peer without an explicit check")
	}
	web.request(check, form, 303)
	web.request("connections", nil, 200, local, `role="status">Public</span>`, "Checked")
	for _, tier := range []myucore.Tier{myucore.TierKnown, myucore.TierFriend, myucore.TierClose} {
		if err := bob.UpsertPeer(ctx, store.PeerRecord{RootKey: alice.Config().RootKey, Handle: "alice.dev", Tier: tier}); err != nil {
			t.Fatal(err)
		}
		web.request("?visit=bob.dev&identify=1", nil, 200, "Your access · Known&#43;")
	}
	web.request("?visit=bob.dev&identify=0", nil, 200, "Anonymous")
	web.request("connections", nil, 200, local, `role="status">Known&#43;</span>`)
	if err := bob.UpsertPeer(ctx, store.PeerRecord{RootKey: alice.Config().RootKey, Handle: "alice.dev", Tier: myucore.TierPublic}); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest("POST", web.origin+"/app/"+check, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("HX-Request", "true")
	req.AddCookie(web.cookie)
	fragment, err := web.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(fragment.Body)
	fragment.Body.Close()
	if err != nil || fragment.StatusCode != 200 || !strings.Contains(string(body), `role="status">Public</span>`) || strings.Contains(string(body), "Their access to you") {
		t.Fatalf("unexpected access fragment %s (%v)", body, err)
	}
	web.request("connections", nil, 200, local, `role="status">Public</span>`)
	res, err := web.client.Get("https://bob.dev/myu/view")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.Header.Get("X-Myu-Access") != "" {
		t.Fatal("anonymous visit received an access report")
	}

	// Legacy, invalid and failed responses must never imply Public access.
	for _, header := range []string{"", "owner", "unreachable"} {
		router.routes["bob.dev"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/myu/view" {
				bobServer.ServeHTTP(w, r)
				return
			}
			if header == "unreachable" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if header != "" {
				w.Header().Set("X-Myu-Access", header)
			}
			fmt.Fprint(w, `{"mode":"blocks"}`)
		})
		web.request(check, form, 303)
		web.request("connections", nil, 200, local, unknown)
	}
}

func TestCheckAccessPinsIdentity(t *testing.T) {
	router := &memRouter{routes: make(map[string]http.Handler)}
	alice, _ := newNode(t, router, "alice.dev", "Alice")
	bob, _ := newNode(t, router, "bob.dev", "Bob")
	_, replacement := newNode(t, router, "bob.dev", "Replacement")
	router.routes["bob.dev"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(myucore.HeaderActor) != "" {
			t.Fatal("sent a signed request to a replacement identity")
		}
		replacement.ServeHTTP(w, r)
	})
	peer := store.PeerRecord{RootKey: bob.Config().RootKey, Handle: "bob.dev", Tier: myucore.TierKnown}
	if err := alice.UpsertPeer(t.Context(), peer); err != nil {
		t.Fatal(err)
	}
	web := signedIn(t, router, alice)
	web.request("connections/peers/access", url.Values{"rootKey": {peer.RootKey}}, 303)
	web.request("connections", nil, 200, "Unknown", "Couldn’t check access")
}
