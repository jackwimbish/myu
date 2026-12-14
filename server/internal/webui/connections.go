package webui

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"myu/server/internal/myucore"
	"myu/server/internal/store"
)

type peerReview struct {
	Peer        store.PeerRecord
	Action      string
	Tier        myucore.Tier
	Circles     []string
	Changes     store.AccessChanges
	Fingerprint string
	Stale       bool
}

func parseCircles(raw string) []string {
	var circles []string
	for _, c := range strings.Split(raw, ",") {
		if c = strings.TrimSpace(c); c != "" {
			circles = append(circles, c)
		}
	}
	return circles
}

func (u *UI) handlePeerChange(w http.ResponseWriter, r *http.Request, sess store.BrowserSession) {
	ctx := r.Context()
	root := r.PostFormValue("rootKey")
	action := r.PostFormValue("action")
	if root == "" || root == u.srv.Store.Config().RootKey {
		http.Error(w, "Invalid peer", 400)
		return
	}
	if action == "unblock" {
		if err := u.srv.Store.Unblock(ctx, root); err != nil {
			http.Error(w, "Unable to unblock", 500)
			return
		}
	} else {
		peer, ok, err := u.srv.Store.GetPeer(ctx, root)
		if err != nil || !ok {
			http.Error(w, "Connection unavailable", 404)
			return
		}
		review := peerReview{Peer: peer, Action: action, Tier: myucore.Tier(r.PostFormValue("tier")), Circles: parseCircles(r.PostFormValue("circles"))}
		var next *store.PeerRecord
		switch action {
		case "edit":
			updated := peer
			updated.Tier, updated.Circles = review.Tier, review.Circles
			next = &updated
		case "remove", "block":
		default:
			http.Error(w, "Invalid change", 400)
			return
		}
		review.Changes, err = u.srv.Store.PreviewAccess(ctx, peer, next, time.Now().UTC())
		if err != nil {
			http.Error(w, "Unable to preview this change", 400)
			return
		}
		// If permissions or the proposed change shifted after preview, show
		// the new impact before applying it.
		raw, err := json.Marshal(review)
		if err != nil {
			http.Error(w, "Unable to prepare review", 500)
			return
		}
		review.Fingerprint = fmt.Sprintf("%x", sha256.Sum256(raw))
		confirmed := r.PostFormValue("confirm")
		if confirmed != review.Fingerprint {
			review.Stale = confirmed != ""
			data := u.basePage(ctx, sess, "connections", "Review connection")
			data.Review = &review
			u.render(w, "layout", data)
			return
		}
		if action == "edit" {
			err = u.srv.Store.UpsertPeer(ctx, *next)
		} else {
			err = u.srv.DisconnectPeer(ctx, root, action == "block")
		}
		if err != nil {
			http.Error(w, "Could not update connection", 500)
			return
		}
	}
	u.srv.PublishEvent("peer_changed", fmt.Sprintf("Connection updated (%s)", action), "", "")
	http.Redirect(w, r, "/app/connections", http.StatusSeeOther)
}
