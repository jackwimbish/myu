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
