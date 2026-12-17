package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"myu/server/internal/myucore"
	"myu/server/internal/store"
)

func (s *Server) handleManifest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, s.Store.Config().Manifest())
}

func (s *Server) handleHostedManifest(w http.ResponseWriter, r *http.Request) {
	userFile := r.PathValue("user")
	user := strings.TrimSuffix(userFile, ".json")
	cfg := s.Store.Config()
	parsed, err := myucore.ParseHandle(cfg.Handle, cfg.AllowLocalHTTP)
	if err != nil || parsed.Kind != "hosted" || parsed.User != user {
		writeError(w, http.StatusNotFound, "node not found")
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, cfg.Manifest())
}

func (s *Server) handleGetDoc(w http.ResponseWriter, r *http.Request) {
	visitor, err := s.authenticateVisitor(r, nil)
	if err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	docPath := "/" + strings.TrimPrefix(r.PathValue("path"), "/")
	var rev int64
	if rawRev := r.URL.Query().Get("rev"); rawRev != "" {
		rev, err = strconv.ParseInt(rawRev, 10, 64)
		if err != nil || rev < 1 {
			writeError(w, http.StatusBadRequest, "invalid rev")
			return
		}
	}

	doc, ok, err := s.Store.GetDocForVisitor(r.Context(), visitor, docPath, rev, time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read doc")
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "document not found")
		return
	}

	w.Header().Set("ETag", fmt.Sprintf(`W/"rev-%d"`, doc.Rev))
	writeJSON(w, http.StatusOK, doc)
}

func (s *Server) handleGetAsset(w http.ResponseWriter, r *http.Request) {
	visitor, err := s.authenticateVisitor(r, nil)
	if err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	id := r.PathValue("id")
	rec, raw, ok, err := s.Store.GetAssetForVisitor(r.Context(), visitor, id, time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read asset")
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "asset not found")
		return
	}

	w.Header().Set("Content-Type", rec.ContentType)
	if rec.ACL.MinTier == myucore.TierPublic {
		w.Header().Set("Cache-Control", "public, max-age=300")
	} else {
		w.Header().Set("Cache-Control", "private, no-store")
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// Report only the Known threshold to the signed visitor. Finer trust
// distinctions, circle membership and individual grants stay private.
const (
	accessHeader    = "X-Myu-Access"
	accessPublic    = "public"
	accessKnownPlus = "known+"
)

func (s *Server) handleGetView(w http.ResponseWriter, r *http.Request) {
	visitor, err := s.authenticateVisitor(r, nil)
	if err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	viewPath := "/" + strings.TrimPrefix(r.PathValue("path"), "/")
	view, err := s.buildFilteredView(r.Context(), viewPath, visitor, time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to build view")
		return
	}
	if !visitor.Anonymous {
		w.Header().Set("Cache-Control", "private, no-store")
		switch visitor.Tier {
		case myucore.TierPublic:
			w.Header().Set(accessHeader, accessPublic)
		case myucore.TierKnown, myucore.TierFriend, myucore.TierClose:
			w.Header().Set(accessHeader, accessKnownPlus)
		}
	}
	writeJSON(w, http.StatusOK, view)
}

// buildFilteredView deterministically filters blocks, feeds, and links.json entries per visitor.
func (s *Server) buildFilteredView(ctx context.Context, viewPath string, visitor myucore.Visitor, now time.Time) (myucore.ViewResponse, error) {
	raw, err := s.Store.GetView(ctx, viewPath)
	if err != nil {
		return myucore.ViewResponse{}, err
	}
	if raw.Mode == "sandbox" {
		return raw, nil
	}

	grants, err := s.Store.ListGrants(ctx)
	if err != nil {
		return myucore.ViewResponse{}, err
	}
	defaults := myucore.DefaultFolderRules()

	filtered := make([]myucore.Block, 0, len(raw.Blocks))
	for _, b := range raw.Blocks {
		// Check optional block-level ACL gate.
		if b.MinTier != "" || len(b.Circles) > 0 {
			gate := &myucore.ACLRule{MinTier: b.MinTier, Circles: b.Circles}
			if !myucore.EvaluateACL("/__block__", gate, defaults, grants, visitor, now) {
				continue
			}
		}

		// Hydrate Feed blocks deterministically without leaking unauthorized paths.
		if b.Type == "Feed" && b.Source != "" {
			list, err := s.Store.ListDocsForVisitor(ctx, visitor, b.Source, true, now)
			if err != nil {
				return myucore.ViewResponse{}, err
			}
			items := list.Items
			if b.Limit > 0 && len(items) > b.Limit {
				items = items[:b.Limit]
			}
			b.Items = items
			// Clear raw source path if nothing is visible to avoid leaking private path structure.
			if len(items) == 0 && !visitor.IsOwner {
				continue
			}
		}

		// Hydrate NodeLinks blocks with per-entry tier/circle filtering from /links.json.
		if b.Type == "NodeLinks" && b.Source != "" {
			doc, ok, err := s.Store.GetDocForVisitor(ctx, visitor, b.Source, 0, now)
			if err != nil {
				return myucore.ViewResponse{}, err
			}
			if !ok {
				continue
			}
			b.Links = nil
			if doc.Body != "" {
				var entries []myucore.LinkEntry
				if json.Unmarshal([]byte(doc.Body), &entries) == nil {
					visibleLinks := make([]myucore.LinkEntry, 0, len(entries))
					for _, e := range entries {
						tier := e.MinTier
						if tier == "" {
							tier = myucore.TierPublic
						}
						rule := &myucore.ACLRule{MinTier: tier, Circles: e.Circles}
						if myucore.EvaluateACL("/__link__", rule, defaults, grants, visitor, now) {
							visibleLinks = append(visibleLinks, e)
						}
					}
					b.Links = visibleLinks
				}
			}
		}

		filtered = append(filtered, b)
	}

	raw.Blocks = filtered
	return raw, nil
}

// ThreadMessage represents a single message inside a host-owned thread document.
type ThreadMessage struct {
	ID        string    `json:"id"`
	Sender    string    `json:"sender"`
	RootKey   string    `json:"rootKey"`
	Text      string    `json:"text"`
	CreatedAt time.Time `json:"createdAt"`
}

// ThreadDoc is stored at /threads/<threadId>.json on the hosting node.
type ThreadDoc struct {
	ThreadID     string          `json:"threadId"`
	Participants []string        `json:"participants"`
	Messages     []ThreadMessage `json:"messages"`
}

func (s *Server) handleInteract(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyLimited(r, 1<<20)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	visitor, err := s.authenticateVisitor(r, body)
	if err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	var req myucore.InteractRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	switch req.Type {
	case "knock":
		s.handleInteractKnock(w, r, visitor, req)
	case "claim_invite":
		s.handleInteractClaimInvite(w, r, visitor, req)
	case "message":
		s.handleInteractMessage(w, r, visitor, req)
	case "subscribe":
		s.handleInteractSubscribe(w, r, visitor, req)
	case "unsubscribe":
		s.handleInteractUnsubscribe(w, r, visitor, req)
	case "ping":
		s.handleInteractPing(w, r, visitor, req)
	case "attest":
		s.handleInteractAttest(w, r, visitor, req)
	case "action":
		if handler, ok := s.Actions[req.Name]; ok {
			handler(w, r, visitor, req)
			return
		}
		writeError(w, http.StatusNotFound, fmt.Sprintf("unknown action %q", req.Name))
	default:
		writeError(w, http.StatusBadRequest, fmt.Sprintf("unsupported interact type %q", req.Type))
	}
}

func (s *Server) handleInteractKnock(w http.ResponseWriter, r *http.Request, visitor myucore.Visitor, req myucore.InteractRequest) {
	if visitor.Anonymous || visitor.RootKey == "" {
		writeError(w, http.StatusUnauthorized, "signed identity required to knock")
		return
	}
	cfg := s.Store.Config()
	if cfg.KnockPolicy == store.KnockPolicyInviteOnly {
		writeError(w, http.StatusForbidden, "this node is invite-only")
		return
	}

	vouchedBy, err := s.Store.FindMutualVouches(r.Context(), visitor.Handle)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "vouch lookup failed")
		return
	}
	if cfg.KnockPolicy == store.KnockPolicyVouchedByFriend && len(vouchedBy) == 0 {
		writeError(w, http.StatusForbidden, "this node only accepts knocks vouched by a trusted friend")
		return
	}

	// Collect public attestations from visitor's manifest + any selectively-attached attestations on the knock.
	var allAtts []myucore.Attestation
	if m, mErr := s.Resolver.Resolve(r.Context(), visitor.Handle); mErr == nil {
		allAtts = append(allAtts, m.Attestations...)
	}
	allAtts = append(allAtts, req.Attestations...)
	humanSummary := s.Store.EvaluateHumanAttestations(r.Context(), visitor.RootKey, allAtts, time.Now().UTC())
	if cfg.KnockPolicy == store.KnockPolicyHumanAttested && len(humanSummary.VerifiedBy) == 0 {
		writeError(w, http.StatusForbidden, "this node requires a verified human attestation from a trusted peer or attester")
		return
	}

	knock, err := s.Store.CreateKnock(r.Context(), visitor.RootKey, visitor.Handle, visitor.Endpoint, req.Note, vouchedBy, humanSummary.VerifiedBy)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to record knock")
		return
	}
	summary := fmt.Sprintf("Knock from %s", visitor.Handle)
	if len(vouchedBy) > 0 {
		summary += fmt.Sprintf(" (Vouched by %s)", strings.Join(vouchedBy, ", "))
	}
	if len(humanSummary.VerifiedBy) > 0 {
		summary += fmt.Sprintf(" [Human attested by %s]", strings.Join(humanSummary.VerifiedBy, ", "))
	}
	_ = s.Store.RecordUpdate(r.Context(), store.UpdateEvent{
		PeerHandle:  visitor.Handle,
		PeerRootKey: visitor.RootKey,
		Reason:      "knock",
		Summary:     summary,
	})
	s.PublishEvent("knock", summary, visitor.Handle, knock.ID)
	writeJSON(w, http.StatusAccepted, map[string]any{
		"status":          "pending",
		"knockId":         knock.ID,
		"vouchedBy":       knock.VouchedBy,
		"humanAttestedBy": knock.HumanAttestedBy,
	})
}

func (s *Server) handleInteractAttest(w http.ResponseWriter, r *http.Request, visitor myucore.Visitor, req myucore.InteractRequest) {
	if visitor.Anonymous || visitor.RootKey == "" {
		writeError(w, http.StatusUnauthorized, "signed identity required to deliver attestation")
		return
	}
	if req.Attestation == nil {
		writeError(w, http.StatusBadRequest, "attestation required")
		return
	}
	att := *req.Attestation
	cfg := s.Store.Config()
	if att.SubjectRootKey != cfg.RootKey {
		writeError(w, http.StatusBadRequest, "attestation subjectRootKey does not match this node")
		return
	}
	if att.IssuerRootKey != visitor.RootKey {
		writeError(w, http.StatusForbidden, "attestation issuerRootKey must match authenticated caller")
		return
	}
	if att.IssuerHandle == "" {
		att.IssuerHandle = visitor.Handle
	}
	if err := myucore.VerifyAttestation(att, time.Now().UTC()); err != nil {
		writeError(w, http.StatusBadRequest, "invalid attestation: "+err.Error())
		return
	}
	// Accept direct delivery from connected peers (Known+) or configured Trusted Attesters.
	rank, _ := myucore.TierRank(visitor.Tier)
	trustedAttester := false
	if attesters, err := s.Store.ListTrustedAttesters(r.Context()); err == nil {
		for _, a := range attesters {
			if a.RootKey == visitor.RootKey {
				trustedAttester = true
				break
			}
		}
	}
	if !visitor.IsOwner && rank < 1 && !trustedAttester {
		writeError(w, http.StatusForbidden, "only connected peers or trusted attesters can push attestations directly")
		return
	}
	if err := s.ImportAttestation(att); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	summary := fmt.Sprintf("Received %q attestation from %s", att.Claim, visitor.Handle)
	_ = s.Store.RecordUpdate(r.Context(), store.UpdateEvent{
		PeerHandle:  visitor.Handle,
		PeerRootKey: visitor.RootKey,
		Reason:      "attestation",
		Summary:     summary,
	})
	s.PublishEvent("peer_changed", summary, visitor.Handle, att.Claim)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "accepted",
		"attestation": att,
	})
}

func (s *Server) handleInteractClaimInvite(w http.ResponseWriter, r *http.Request, visitor myucore.Visitor, req myucore.InteractRequest) {
	if visitor.Anonymous || visitor.RootKey == "" {
		writeError(w, http.StatusUnauthorized, "signed identity required to claim invite")
		return
	}
	if strings.TrimSpace(req.Token) == "" {
		writeError(w, http.StatusBadRequest, "invite token required")
		return
	}
	inv, err := s.Store.ClaimInvite(r.Context(), req.Token, store.PeerRecord{
		RootKey:  visitor.RootKey,
		Handle:   visitor.Handle,
		Endpoint: visitor.Endpoint,
		Kind:     myucore.NodeKindPerson,
	}, time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	s.PublishEvent("peer_changed", fmt.Sprintf("%s claimed invite (%s)", visitor.Handle, inv.Tier), visitor.Handle, inv.Token)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "connected",
		"tier":    inv.Tier,
		"circles": inv.Circles,
	})
}

func (s *Server) handleInteractMessage(w http.ResponseWriter, r *http.Request, visitor myucore.Visitor, req myucore.InteractRequest) {
	if visitor.Anonymous || visitor.RootKey == "" {
		writeError(w, http.StatusUnauthorized, "signed identity required to send message")
		return
	}
	if strings.TrimSpace(req.Text) == "" {
		writeError(w, http.StatusBadRequest, "message text required")
		return
	}
	rank, _ := myucore.TierRank(visitor.Tier)
	if !visitor.IsOwner && rank < 1 {
		writeError(w, http.StatusForbidden, "must be at least Known tier to message this node")
		return
	}

	out, status, err := s.appendMessage(r.Context(), visitor, req, "")
	if err != nil {
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, status, out)
}

// ReplyLocal appends only to an existing thread with the expected participant.
func (s *Server) ReplyLocal(ctx context.Context, threadID, peer, text string) error {
	if peer == "" || threadID == "" || strings.TrimSpace(text) == "" {
		return errors.New("missing thread, peer, or message")
	}
	cfg := s.Store.Config()
	_, _, err := s.appendMessage(ctx, myucore.Visitor{IsOwner: true, RootKey: cfg.RootKey, Handle: cfg.Handle}, myucore.InteractRequest{ThreadID: threadID, Text: text}, peer)
	return err
}

func (s *Server) appendMessage(ctx context.Context, visitor myucore.Visitor, req myucore.InteractRequest, expectedPeer string) (map[string]any, int, error) {
	s.threadMu.Lock()
	defer s.threadMu.Unlock()
	// A peer may have been removed while waiting on another write.
	if !visitor.IsOwner {
		peer, ok, err := s.Store.GetPeer(ctx, visitor.RootKey)
		if err != nil || !ok || peer.Tier == myucore.TierPublic {
			return nil, http.StatusForbidden, errors.New("connection required")
		}
	}
	threadID := strings.TrimSpace(req.ThreadID)
	if threadID == "" {
		tok, _ := myucore.RandomToken(8)
		threadID = "thr_" + tok
	}
	if strings.ContainsAny(threadID, "/\\.") {
		return nil, 400, fmt.Errorf("invalid threadId")
	}
	threadPath := "/threads/" + threadID + ".json"

	var thread ThreadDoc
	var allowRootKeys []string
	existing, err := s.Store.GetDocRaw(ctx, threadPath, 0)
	if err == nil {
		if existing.ACL == nil || json.Unmarshal([]byte(existing.Body), &thread) != nil || thread.ThreadID != threadID {
			return nil, 403, fmt.Errorf("unavailable thread")
		}
		allowRootKeys = existing.ACL.AllowRootKeys
		if (!visitor.IsOwner && !slices.Contains(allowRootKeys, visitor.RootKey)) || (expectedPeer != "" && !slices.Contains(allowRootKeys, expectedPeer)) {
			return nil, 403, fmt.Errorf("not a participant of this thread")
		}
	} else {
		if !errors.Is(err, sql.ErrNoRows) || expectedPeer != "" {
			return nil, 404, fmt.Errorf("thread unavailable")
		}
		thread = ThreadDoc{
			ThreadID:     threadID,
			Participants: []string{s.Store.Config().Handle, visitor.Handle},
		}
		if !visitor.IsOwner {
			allowRootKeys = []string{visitor.RootKey}
		}
	}

	msgID, _ := myucore.RandomToken(8)
	msg := ThreadMessage{
		ID:        "msg_" + msgID,
		Sender:    visitor.Handle,
		RootKey:   visitor.RootKey,
		Text:      req.Text,
		CreatedAt: time.Now().UTC(),
	}
	thread.Messages = append(thread.Messages, msg)
	threadJSON, _ := json.MarshalIndent(thread, "", "  ")

	acl := &myucore.ACLRule{
		MinTier:       myucore.TierOwner,
		AllowRootKeys: allowRootKeys,
	}
	doc, err := s.Store.PutDoc(ctx, threadPath, "application/json", json.RawMessage(`{"kind":"thread"}`), string(threadJSON), acl)
	if err != nil {
		return nil, 500, fmt.Errorf("failed to save message")
	}

	// Auto-subscribe external thread participant so owner replies trigger instant pings.
	if !visitor.IsOwner && visitor.Endpoint != "" {
		_ = s.Store.UpsertSubscription(ctx, store.SubscriptionRecord{
			RootKey:  visitor.RootKey,
			Handle:   visitor.Handle,
			Endpoint: visitor.Endpoint,
			Prefix:   threadPath,
		})
	}
	if !visitor.IsOwner {
		msgSummary := fmt.Sprintf("Message from %s in %s", visitor.Handle, threadID)
		_ = s.Store.RecordUpdate(ctx, store.UpdateEvent{
			PeerHandle:  visitor.Handle,
			PeerRootKey: visitor.RootKey,
			DocPath:     threadPath,
			Reason:      "message",
			LocalThread: true,
			Summary:     msgSummary,
		})
		s.PublishEvent("message", msgSummary, visitor.Handle, threadID)
	}

	// Notify other subscribed participants (e.g., when owner replies to Bob's thread).
	s.NotifySubscribers(ctx, threadPath, "message")

	return map[string]any{
		"threadId": threadID,
		"path":     doc.Path,
		"rev":      doc.Rev,
		"message":  msg,
	}, http.StatusOK, nil
}

func (s *Server) handleInteractSubscribe(w http.ResponseWriter, r *http.Request, visitor myucore.Visitor, req myucore.InteractRequest) {
	if visitor.Anonymous || visitor.RootKey == "" {
		writeError(w, http.StatusUnauthorized, "signed identity required to subscribe")
		return
	}
	rank, _ := myucore.TierRank(visitor.Tier)
	if !visitor.IsOwner && rank < 1 {
		writeError(w, http.StatusForbidden, "must be connected peer to subscribe")
		return
	}
	if visitor.Endpoint == "" {
		writeError(w, http.StatusBadRequest, "actor manifest missing endpoint")
		return
	}
	prefixes := req.Prefixes
	if len(prefixes) == 0 {
		prefixes = []string{"/"}
	}
	for _, pref := range prefixes {
		if err := s.Store.UpsertSubscription(r.Context(), store.SubscriptionRecord{
			RootKey:  visitor.RootKey,
			Handle:   visitor.Handle,
			Endpoint: visitor.Endpoint,
			Prefix:   pref,
		}); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "subscribed",
		"prefixes": prefixes,
	})
}

func (s *Server) handleInteractUnsubscribe(w http.ResponseWriter, r *http.Request, visitor myucore.Visitor, req myucore.InteractRequest) {
	if visitor.Anonymous || visitor.RootKey == "" {
		writeError(w, http.StatusUnauthorized, "signed identity required")
		return
	}
	for _, pref := range req.Prefixes {
		_ = s.Store.DeleteSubscription(r.Context(), visitor.RootKey, pref)
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "unsubscribed"})
}

func (s *Server) handleInteractPing(w http.ResponseWriter, r *http.Request, visitor myucore.Visitor, req myucore.InteractRequest) {
	if visitor.Anonymous || visitor.RootKey == "" {
		writeError(w, http.StatusUnauthorized, "signed identity required to ping")
		return
	}
	reason := req.Reason
	if reason == "" {
		reason = "updated"
	}
	pingSummary := fmt.Sprintf("Ping (%s) from %s", reason, visitor.Handle)
	_ = s.Store.RecordUpdate(r.Context(), store.UpdateEvent{
		PeerHandle:  visitor.Handle,
		PeerRootKey: visitor.RootKey,
		DocPath:     req.Prefix,
		Reason:      reason,
		Summary:     pingSummary,
	})
	s.PublishEvent("ping", pingSummary, visitor.Handle, req.Prefix)
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "ok"})
}
