package store

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"myu/server/internal/myucore"
)

func TestStoreRevisionsACLsInvitesAndPortableArchive(t *testing.T) {
	ctx := context.Background()
	dir1 := t.TempDir()

	st, err := Open(dir1, InitOptions{
		Handle:         "alice.dev",
		DisplayName:    "Alice",
		AllowLocalHTTP: true,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// Verify manifest self-validates handleSig + device rootSig.
	m := st.Config().Manifest()
	if err := myucore.VerifyHandleBinding(m); err != nil {
		t.Fatalf("manifest handleSig invalid: %v", err)
	}
	if _, err := myucore.FindVerifiedDeviceKey(m, st.Config().ServerKeyID, time.Now()); err != nil {
		t.Fatalf("manifest device cert invalid: %v", err)
	}

	// Put doc rev 1 (Private), then promote to rev 2 (Friend) on the same semantic path.
	doc1, err := st.PutDoc(ctx, "/posts/austin.md", "text/markdown", json.RawMessage(`{"title":"Draft"}`), "v1 draft", &myucore.ACLRule{MinTier: myucore.TierOwner})
	if err != nil {
		t.Fatalf("PutDoc rev1: %v", err)
	}
	if doc1.Rev != 1 {
		t.Fatalf("expected rev 1, got %d", doc1.Rev)
	}

	doc2, err := st.PutDoc(ctx, "/posts/austin.md", "text/markdown", json.RawMessage(`{"title":"Austin"}`), "v2 published", &myucore.ACLRule{MinTier: myucore.TierFriend})
	if err != nil {
		t.Fatalf("PutDoc rev2: %v", err)
	}
	if doc2.Rev != 2 {
		t.Fatalf("expected rev 2, got %d", doc2.Rev)
	}

	// Owner can inspect addressable revision 1.
	rev1, ok, err := st.GetDocForVisitor(ctx, myucore.Visitor{IsOwner: true, Tier: myucore.TierOwner}, "/posts/austin.md", 1, time.Now())
	if err != nil || !ok || rev1.Body != "v1 draft" {
		t.Fatalf("expected owner to read rev 1, got ok=%v body=%q err=%v", ok, rev1.Body, err)
	}

	// Store a Friend-only binary asset.
	asset, err := st.PutAsset(ctx, "photo.png", "image/png", []byte("PNGDATA"), myucore.ACLRule{MinTier: myucore.TierFriend})
	if err != nil {
		t.Fatalf("PutAsset: %v", err)
	}

	// Create and atomically claim a one-time invite.
	inv, err := st.CreateInvite(ctx, myucore.TierFriend, []string{"austin"}, "met at coffee", "")
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	if _, err := st.ClaimInvite(ctx, inv.Token, PeerRecord{
		RootKey: "ed25519:BOB_ROOT",
		Handle:  "bob.dev",
		Kind:    "human",
	}, time.Now()); err != nil {
		t.Fatalf("ClaimInvite: %v", err)
	}
	// Second claim must fail atomically.
	if _, err := st.ClaimInvite(ctx, inv.Token, PeerRecord{
		RootKey: "ed25519:EVE_ROOT",
		Handle:  "eve.dev",
	}, time.Now()); err == nil {
		t.Fatalf("expected second invite claim to fail")
	}

	// Export entire portable node archive and re-import into a brand-new directory.
	var archiveBuf bytes.Buffer
	if err := st.ExportArchive(&archiveBuf); err != nil {
		t.Fatalf("ExportArchive: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	dir2 := t.TempDir()
	if err := ImportArchive(&archiveBuf, dir2); err != nil {
		t.Fatalf("ImportArchive: %v", err)
	}
	st2, err := Open(dir2, InitOptions{AllowLocalHTTP: true})
	if err != nil {
		t.Fatalf("Open imported dir: %v", err)
	}
	defer st2.Close()

	if st2.Config().RootKey != m.RootKey {
		t.Fatalf("imported rootKey mismatch: got %s want %s", st2.Config().RootKey, m.RootKey)
	}
	peer, ok, err := st2.GetPeer(ctx, "ed25519:BOB_ROOT")
	if err != nil || !ok || peer.Tier != myucore.TierFriend {
		t.Fatalf("imported peer trust lost: ok=%v peer=%+v err=%v", ok, peer, err)
	}
	_, rawAsset, ok, err := st2.GetAssetForVisitor(ctx, myucore.Visitor{RootKey: peer.RootKey, Tier: peer.Tier}, asset.ID, time.Now())
	if err != nil || !ok || string(rawAsset) != "PNGDATA" {
		t.Fatalf("imported asset failed: ok=%v data=%q err=%v", ok, string(rawAsset), err)
	}
	// Anonymous visitor must be denied the Friend-tier asset.
	_, _, anonOK, err := st2.GetAssetForVisitor(ctx, myucore.Visitor{Tier: myucore.TierPublic, Anonymous: true}, asset.ID, time.Now())
	if err != nil || anonOK {
		t.Fatalf("expected anonymous visitor denied friend asset")
	}
}

func TestLegacyServerCertificateMigration(t *testing.T) {
	dir := t.TempDir()
	cfg, err := LoadOrInitConfig(dir, InitOptions{Handle: "alice.dev"})
	if err != nil {
		t.Fatal(err)
	}
	root, err := cfg.RootPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg.DeviceKeys[0].Scopes = nil
	myucore.SignDeviceCert(root, &cfg.DeviceKeys[0])
	legacy := cfg.DeviceKeys[0]
	legacy.KeyID = "old-agent"
	myucore.SignDeviceCert(root, &legacy)
	cfg.DeviceKeys = append(cfg.DeviceKeys, legacy)
	if err := SaveConfig(dir, cfg); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadOrInitConfig(dir, InitOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Manifest().DeviceKeys) != 1 {
		t.Fatal("unscoped key published")
	}
	if loaded.RootKey != cfg.RootKey || !myucore.DeviceHasScope(loaded.DeviceKeys[0], myucore.ScopeOwnerAdmin) || myucore.DeviceHasScope(loaded.DeviceKeys[1], myucore.ScopeOwnerAdmin) {
		t.Fatal("incorrect migration")
	}
	if err := myucore.VerifyDeviceCert(loaded.RootKey, loaded.DeviceKeys[0], time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestAccessPreviewAndDisconnect(t *testing.T) {
	ctx := t.Context()
	st, err := Open(t.TempDir(), InitOptions{Handle: "alice.dev"})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	peer := PeerRecord{RootKey: "bob", Handle: "bob.dev", Tier: myucore.TierFriend}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.UpsertPeer(ctx, peer))
	now := time.Now().UTC().Truncate(time.Second)
	for path, acl := range map[string]myucore.ACLRule{
		"/friends": {MinTier: myucore.TierFriend},
		"/club":    {Circles: []string{"club"}},
		"/thread":  {AllowRootKeys: []string{"bob", "eve"}},
		"/grant":   {MinTier: myucore.TierOwner},
	} {
		_, err := st.PutDoc(ctx, path, "text/plain", nil, path, &acl)
		must(err)
	}
	asset, err := st.PutAsset(ctx, "a", "text/plain", []byte("a"), myucore.ACLRule{MinTier: myucore.TierOwner, AllowRootKeys: []string{"bob"}})
	must(err)
	_, err = st.CreateGrant(ctx, myucore.ScopedGrant{RootKey: "bob", Path: "/grant", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)})
	must(err)
	must(st.UpsertSubscription(ctx, SubscriptionRecord{RootKey: "bob", Endpoint: "https://bob.dev/myu", Prefix: "/"}))
	if !st.CanNotify(ctx, "bob", "/grant", false, now) || st.CanNotify(ctx, "bob", "/grant", false, now.Add(time.Hour)) {
		t.Fatal("grant expiry not enforced")
	}
	next := peer
	next.Tier = myucore.TierKnown
	next.Circles = []string{"club"}
	preview, err := st.PreviewAccess(ctx, peer, &next, now)
	must(err)
	if len(preview.Gained) != 1 || preview.Gained[0] != "/club" || len(preview.Lost) != 1 || preview.Lost[0] != "/friends" || len(preview.Retained) != 3 {
		t.Fatalf("preview %+v", preview)
	}
	must(st.Disconnect(ctx, "bob", true))
	if ok, err := st.IsBlocked(ctx, "bob"); err != nil || !ok {
		t.Fatal("block missing")
	}
	if err := st.UpsertPeer(ctx, peer); err == nil {
		t.Fatal("unexpected restoration")
	}
	must(st.Unblock(ctx, "bob"))
	for _, key := range []string{"bob", "eve"} {
		v := myucore.Visitor{RootKey: key, Tier: myucore.TierPublic}
		_, ok, err := st.GetDocForVisitor(ctx, v, "/thread", 0, now)
		must(err)
		if ok != (key == "eve") {
			t.Fatal("incorrect direct thread permission", key)
		}
		_, _, ok, err = st.GetAssetForVisitor(ctx, v, asset.ID, now)
		must(err)
		if ok {
			t.Fatal("asset access retained")
		}
	}
	subs, err := st.ListSubscribersForPath(ctx, "/friends")
	must(err)
	grants, err := st.ListGrants(ctx)
	must(err)
	if len(subs)+len(grants) != 0 {
		t.Fatal("subscriptions or grants retained")
	}
}
