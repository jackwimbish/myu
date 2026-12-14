package httpapi_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"myu/server/internal/myucore"
	"myu/server/internal/store"
)

func TestSyncFollowsVisitorAccess(t *testing.T) {
	ctx := t.Context()
	router := newInMemRouter()
	client := &http.Client{Transport: router}
	host, srv := newTestNode(t, router, "host.dev", "Host")
	bob, _ := newTestNode(t, router, "bob.dev", "Bob")
	eve, _ := newTestNode(t, router, "eve.dev", "Eve")
	peer := store.PeerRecord{RootKey: bob.Config().RootKey, Handle: "bob.dev", Tier: myucore.TierKnown}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(host.UpsertPeer(ctx, peer))
	put := func(path string, acl myucore.ACLRule) {
		_, err := host.PutDoc(ctx, path, "text/plain", nil, "text", &acl)
		must(err)
	}
	sync := func(node *store.Store, prefix, cursor, etag string, status int) (myucore.DocListResponse, string) {
		t.Helper()
		r := doSigned(t, client, node, "GET", "https://host.dev/myu/docs?prefix="+prefix+"&cursor="+cursor, nil, map[string]string{"If-None-Match": etag})
		defer r.Body.Close()
		if r.StatusCode != status {
			t.Fatalf("listing status %d, want %d", r.StatusCode, status)
		}
		var resp myucore.DocListResponse
		if status == 200 {
			must(json.NewDecoder(r.Body).Decode(&resp))
			if resp.NextCursor == "" {
				t.Fatal("missing cursor")
			}
		}
		return resp, r.Header.Get("ETag")
	}
	put("/posts/book", myucore.ACLRule{MinTier: myucore.TierFriend, Circles: []string{"books"}})
	first, tag := sync(bob, "/posts", "", "", 200)
	if len(first.Items) != 0 {
		t.Fatal(first)
	}
	put("/posts/hidden", myucore.ACLRule{MinTier: myucore.TierOwner})
	put("/posts/gone", myucore.ACLRule{MinTier: myucore.TierOwner})
	must(host.DeleteDoc(ctx, "/posts/gone"))
	hidden, _ := sync(bob, "/posts", first.NextCursor, "", 200)
	if len(hidden.Deleted)+len(hidden.Items) != 0 || first.NextCursor != hidden.NextCursor {
		t.Fatalf("disclosed private changes: %+v", hidden)
	}
	sync(bob, "/posts", "", tag, 304)
	sync(eve, "/posts", first.NextCursor, "", 410)
	sync(bob, "/other", first.NextCursor, "", 410)
	sync(bob, "/posts", "42", "", 410)
	peer.Circles = []string{"books"}
	must(host.UpsertPeer(ctx, peer))
	added, _ := sync(bob, "/posts", first.NextCursor, "", 200)
	if len(added.Items) != 1 || added.Items[0].Path != "/posts/book" {
		t.Fatal(added)
	}
	sync(bob, "/posts", "", tag, 200)
	peer.Circles = nil
	peer.Tier = myucore.TierFriend
	must(host.UpsertPeer(ctx, peer))
	same, _ := sync(bob, "/posts", added.NextCursor, "", 200)
	if len(same.Deleted)+len(same.Items) != 0 {
		t.Fatal(same)
	}
	peer.Tier = myucore.TierKnown
	must(host.UpsertPeer(ctx, peer))
	lost, _ := sync(bob, "/posts", same.NextCursor, "", 200)
	if !slices.Equal(lost.Deleted, []string{"/posts/book"}) {
		t.Fatal(lost)
	}
	grant, err := host.CreateGrant(ctx, myucore.ScopedGrant{RootKey: peer.RootKey, Path: "/posts/hidden"})
	must(err)
	allowed, _ := sync(bob, "/posts", lost.NextCursor, "", 200)
	if len(allowed.Items) != 1 || allowed.Items[0].Path != grant.Path {
		t.Fatal(allowed)
	}
	must(host.DeleteGrant(ctx, grant.ID))
	revoked, _ := sync(bob, "/posts", allowed.NextCursor, "", 200)
	if !slices.Equal(revoked.Deleted, []string{grant.Path}) {
		t.Fatal(revoked)
	}
	peer.Tier = myucore.TierFriend
	must(host.UpsertPeer(ctx, peer))
	put("/posts/book", myucore.ACLRule{MinTier: myucore.TierOwner})
	tightened, _ := sync(bob, "/posts", added.NextCursor, "", 200)
	if !slices.Equal(tightened.Deleted, []string{"/posts/book"}) {
		t.Fatal(tightened)
	}
	if host.CanNotify(ctx, peer.RootKey, "/posts/book", false, time.Now()) {
		t.Fatal("private ping allowed")
	}
	if host.CanNotify(ctx, peer.RootKey, "/posts/gone", true, time.Now()) {
		t.Fatal("private deletion ping allowed")
	}
	must(host.UpsertSubscription(ctx, store.SubscriptionRecord{RootKey: peer.RootKey, Handle: peer.Handle, Endpoint: bob.Config().Endpoint, Prefix: "/"}))
	srv.NotifySubscribers(ctx, "/posts/book", "updated")
	put("/posts/visible", myucore.ACLRule{MinTier: myucore.TierFriend})
	srv.NotifySubscribers(ctx, "/posts/visible", "updated")
	for deadline := time.Now().Add(2 * time.Second); ; {
		events, err := bob.ListUpdates(ctx, 10)
		must(err)
		if len(events) > 0 {
			if len(events) != 1 || events[0].DocPath != "/posts/visible" {
				t.Fatal(events)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("missing permitted notification")
		}
		time.Sleep(time.Millisecond * 5)
	}
}

func TestExplicitDeviceScopes(t *testing.T) {
	router := newInMemRouter()
	client := &http.Client{Transport: router}
	owner, _ := newTestNode(t, router, "host.dev", "Host")
	pub, _, _ := myucore.GenerateKeypair()
	for _, scopes := range [][]string{nil, {}, {" "}, {"unknown"}, {myucore.ScopeOwnerAdmin}} {
		payload, _ := json.Marshal(myucore.DeviceKey{KeyID: "agent", PublicKey: myucore.EncodePublicKey(pub), Scopes: scopes})
		resp := doOwner(t, client, owner, "POST", "https://host.dev/owner/devices", payload)
		resp.Body.Close()
		want := 400
		if slices.Contains(scopes, myucore.ScopeOwnerAdmin) {
			want = 201
		}
		if resp.StatusCode != want {
			t.Fatalf("scopes %v got %d", scopes, resp.StatusCode)
		}
	}
}
