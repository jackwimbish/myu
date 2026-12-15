package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"myu/server/internal/myucore"
	"myu/server/internal/store"
)

func (s *Server) handleOwnerStatus(w http.ResponseWriter, r *http.Request) {
	cfg := s.Store.Config()
	peers, _ := s.Store.ListPeers(r.Context())
	knocks, _ := s.Store.ListKnocks(r.Context())
	grants, _ := s.Store.ListGrants(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"handle":      cfg.Handle,
		"displayName": cfg.DisplayName,
		"kind":        cfg.Kind,
		"custodyMode": cfg.CustodyMode,
		"rootKey":     cfg.RootKey,
		"endpoint":    cfg.Endpoint,
		"knockPolicy": cfg.KnockPolicy,
		"deviceKeys":  cfg.DeviceKeys,
		"counts": map[string]int{
			"peers":  len(peers),
			"knocks": len(knocks),
			"grants": len(grants),
		},
	})
}

func (s *Server) handleOwnerListDocs(w http.ResponseWriter, r *http.Request) {
	owner := myucore.Visitor{IsOwner: true, Tier: myucore.TierOwner}
	prefix := r.URL.Query().Get("prefix")
	includeBody := r.URL.Query().Get("includeBody") == "true"
	resp, err := s.Store.ListDocsForVisitor(r.Context(), owner, prefix, includeBody, time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleOwnerGetDoc(w http.ResponseWriter, r *http.Request) {
	docPath := "/" + strings.TrimPrefix(r.PathValue("path"), "/")
	var rev int64
	if rawRev := r.URL.Query().Get("rev"); rawRev != "" {
		parsed, err := strconv.ParseInt(rawRev, 10, 64)
		if err != nil || parsed < 1 {
			writeError(w, http.StatusBadRequest, "invalid rev")
			return
		}
		rev = parsed
	}
	doc, err := s.Store.GetDocRaw(r.Context(), docPath, rev)
	if err != nil {
		writeError(w, http.StatusNotFound, "document not found")
		return
	}
	writeJSON(w, http.StatusOK, doc)
}

func (s *Server) handleOwnerPutDoc(w http.ResponseWriter, r *http.Request) {
	docPath := "/" + strings.TrimPrefix(r.PathValue("path"), "/")
	body, err := readBodyLimited(r, 4<<20)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var payload struct {
		ContentType string           `json:"contentType"`
		Metadata    json.RawMessage  `json:"metadata"`
		Body        string           `json:"body"`
		ACL         *myucore.ACLRule `json:"acl"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	doc, err := s.Store.PutDoc(r.Context(), docPath, payload.ContentType, payload.Metadata, payload.Body, payload.ACL)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Fire targeted pings to peers subscribed to this path prefix.
	s.NotifySubscribers(r.Context(), doc.Path, "updated")
	s.PublishEvent("doc_changed", "Updated "+doc.Path, s.Store.Config().Handle, doc.Path)
	writeJSON(w, http.StatusOK, doc)
}

func (s *Server) handleOwnerDeleteDoc(w http.ResponseWriter, r *http.Request) {
	docPath := "/" + strings.TrimPrefix(r.PathValue("path"), "/")
	if err := s.Store.DeleteDoc(r.Context(), docPath); err != nil {
		writeError(w, http.StatusNotFound, "document not found")
		return
	}
	s.NotifySubscribers(r.Context(), docPath, "deleted")
	s.PublishEvent("doc_changed", "Deleted "+docPath, s.Store.Config().Handle, docPath)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleOwnerRevisions(w http.ResponseWriter, r *http.Request) {
	docPath := "/" + strings.TrimPrefix(r.PathValue("path"), "/")
	revs, err := s.Store.ListDocRevisions(r.Context(), docPath)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"path": docPath, "revisions": revs})
}

func (s *Server) handleOwnerUploadAsset(w http.ResponseWriter, r *http.Request) {
	data, err := readBodyLimited(r, 16<<20)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	filename := r.URL.Query().Get("filename")
	if filename == "" {
		filename = "asset.bin"
	}
	contentType := r.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	tier := myucore.Tier(r.URL.Query().Get("minTier"))
	if tier == "" {
		tier = myucore.TierFriend
	}
	var circles []string
	if rawCircles := r.URL.Query().Get("circles"); rawCircles != "" {
		for _, c := range strings.Split(rawCircles, ",") {
			if trimmed := strings.TrimSpace(c); trimmed != "" {
				circles = append(circles, trimmed)
			}
		}
	}
	rec, err := s.Store.PutAsset(r.Context(), filename, contentType, data, myucore.ACLRule{
		MinTier: tier,
		Circles: circles,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, rec)
}

func (s *Server) handleOwnerListPeers(w http.ResponseWriter, r *http.Request) {
	peers, err := s.Store.ListPeers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"peers": peers})
}

func (s *Server) handleOwnerUpsertPeer(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyLimited(r, 1<<20)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var peer store.PeerRecord
	if err := json.Unmarshal(body, &peer); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	// Resolve handle automatically if rootKey wasn't supplied.
	if peer.RootKey == "" && peer.Handle != "" {
		m, err := s.Resolver.Resolve(r.Context(), peer.Handle)
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("resolve peer handle: %v", err))
			return
		}
		peer.RootKey = m.RootKey
		peer.Handle = m.Handle
		peer.Endpoint = m.Endpoint
		peer.DisplayName = m.DisplayName
		peer.Kind = m.Kind
	}
	if err := s.Store.UpsertPeer(r.Context(), peer); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.PublishEvent("peer_changed", fmt.Sprintf("Updated peer %s (%s)", peer.Handle, peer.Tier), peer.Handle, peer.RootKey)
	writeJSON(w, http.StatusOK, peer)
}

func (s *Server) handleOwnerListGrants(w http.ResponseWriter, r *http.Request) {
	grants, err := s.Store.ListGrants(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"grants": grants})
}

func (s *Server) handleOwnerCreateGrant(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyLimited(r, 1<<20)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var grant myucore.ScopedGrant
	if err := json.Unmarshal(body, &grant); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if grant.RootKey == "" && grant.Handle != "" {
		m, err := s.Resolver.Resolve(r.Context(), grant.Handle)
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("resolve handle: %v", err))
			return
		}
		grant.RootKey = m.RootKey
		grant.Handle = m.Handle
	}
	created, err := s.Store.CreateGrant(r.Context(), grant)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleOwnerDeleteGrant(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.Store.DeleteGrant(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, "grant not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (s *Server) handleOwnerCreateInvite(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyLimited(r, 1<<20)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		Tier      myucore.Tier `json:"tier"`
		Circles   []string     `json:"circles"`
		Note      string       `json:"note"`
		ExpiresAt string       `json:"expiresAt"`
	}
	if len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON")
			return
		}
	}
	inv, err := s.Store.CreateInvite(r.Context(), req.Tier, req.Circles, req.Note, req.ExpiresAt)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cfg := s.Store.Config()
	baseURL := strings.TrimSuffix(strings.TrimSuffix(cfg.Endpoint, "/"), "/myu")
	if baseURL == "" {
		baseURL = "https://" + cfg.Handle
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"invite":  inv,
		"link":    fmt.Sprintf("%s/?invite=%s", baseURL, url.QueryEscape(inv.Token)),
		"appLink": fmt.Sprintf("%s/app/?visit=%s&invite=%s", baseURL, url.QueryEscape(cfg.Handle), url.QueryEscape(inv.Token)),
	})
}

func (s *Server) handleOwnerListKnocks(w http.ResponseWriter, r *http.Request) {
	knocks, err := s.Store.ListKnocks(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"knocks": knocks})
}

func (s *Server) handleOwnerResolveKnock(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	body, err := readBodyLimited(r, 1<<20)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		Decision string       `json:"decision"` // "approved" | "ignored"
		Tier     myucore.Tier `json:"tier"`
		Circles  []string     `json:"circles"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if req.Decision != "approved" && req.Decision != "ignored" {
		writeError(w, http.StatusBadRequest, "decision must be 'approved' or 'ignored'")
		return
	}
	s.resolveKnock(w, r, id, req.Decision, req.Tier, req.Circles)
}

func (s *Server) resolveKnock(w http.ResponseWriter, r *http.Request, id, decision string, tier myucore.Tier, circles []string) {
	k, err := s.Store.ResolveKnock(r.Context(), id, decision, tier, circles)
	if err != nil {
		writeError(w, http.StatusNotFound, "knock not found")
		return
	}
	s.NotifyKnockDecision(k)
	writeJSON(w, http.StatusOK, k)
}

func (s *Server) NotifyKnockDecision(k store.KnockRecord) {
	decision := k.Status
	if decision == "approved" && k.Endpoint != "" {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = s.SendSignedInteract(ctx, k.Endpoint, myucore.InteractRequest{
				Type:   "ping",
				Reason: "trust_changed",
			})
		}()
	}
	s.PublishEvent("peer_changed", fmt.Sprintf("Knock from %s %s", k.Handle, decision), k.Handle, k.ID)
}

func (s *Server) handleOwnerGetView(w http.ResponseWriter, r *http.Request) {
	viewPath := r.URL.Query().Get("path")
	if viewPath == "" {
		viewPath = "/"
	}
	v, err := s.Store.GetView(r.Context(), viewPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleOwnerPutView(w http.ResponseWriter, r *http.Request) {
	viewPath := r.URL.Query().Get("path")
	if viewPath == "" {
		viewPath = "/"
	}
	body, err := readBodyLimited(r, 2<<20)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var v myucore.ViewResponse
	if err := json.Unmarshal(body, &v); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := s.Store.PutView(r.Context(), viewPath, v); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// handleOwnerPreviewAs runs the exact same deterministic filter as real visitors.
func (s *Server) handleOwnerPreviewAs(w http.ResponseWriter, r *http.Request) {
	as := strings.TrimSpace(r.URL.Query().Get("as"))
	if as == "" {
		as = "public"
	}
	viewPath := r.URL.Query().Get("path")
	if viewPath == "" {
		viewPath = "/"
	}

	var visitor myucore.Visitor
	switch {
	case as == "owner":
		visitor = myucore.Visitor{IsOwner: true, Tier: myucore.TierOwner}
	case as == "public" || as == "known" || as == "friend" || as == "close":
		visitor = myucore.Visitor{Tier: myucore.Tier(as)}
	case strings.HasPrefix(as, "circle:"):
		visitor = myucore.Visitor{Tier: myucore.TierPublic, Circles: []string{strings.TrimPrefix(as, "circle:")}}
	case strings.HasPrefix(as, "peer:"):
		handle := strings.TrimPrefix(as, "peer:")
		peer, ok, err := s.Store.GetPeerByHandle(r.Context(), handle)
		if err != nil || !ok {
			writeError(w, http.StatusNotFound, "peer not found")
			return
		}
		visitor = myucore.Visitor{Handle: peer.Handle, RootKey: peer.RootKey, Tier: peer.Tier, Circles: peer.Circles}
	default:
		writeError(w, http.StatusBadRequest, "invalid 'as' parameter")
		return
	}

	now := time.Now().UTC()
	view, err := s.buildFilteredView(r.Context(), viewPath, visitor, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	docs, err := s.Store.ListDocsForVisitor(r.Context(), visitor, "", false, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"as":      as,
		"visitor": visitor,
		"view":    view,
		"docs":    docs.Items,
	})
}

func (s *Server) handleOwnerListUpdates(w http.ResponseWriter, r *http.Request) {
	updates, err := s.Store.ListUpdates(r.Context(), 50)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"updates": updates})
}

func (s *Server) handleOwnerRegisterDevice(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyLimited(r, 1<<20)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var dk myucore.DeviceKey
	if err := json.Unmarshal(body, &dk); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if dk.KeyID == "" || dk.PublicKey == "" {
		writeError(w, http.StatusBadRequest, "keyId and publicKey required")
		return
	}
	normScopes, err := myucore.ValidateScopes(dk.Scopes)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	dk.Scopes = normScopes
	if dk.CreatedAt == "" {
		dk.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}

	err = s.Store.UpdateConfig(func(cfg *store.NodeConfig) error {
		if dk.RootSig == "" {
			// In custodial mode, sign the device certificate with the node's root key.
			rootPriv, err := cfg.RootPrivateKey()
			if err != nil {
				return fmt.Errorf("self-sovereign node requires pre-signed rootSig: %w", err)
			}
			myucore.SignDeviceCert(rootPriv, &dk)
		}
		if err := myucore.VerifyDeviceCert(cfg.RootKey, dk, time.Now().UTC()); err != nil {
			return err
		}
		for i := range cfg.DeviceKeys {
			if cfg.DeviceKeys[i].KeyID == dk.KeyID {
				cfg.DeviceKeys[i] = dk
				return nil
			}
		}
		cfg.DeviceKeys = append(cfg.DeviceKeys, dk)
		return nil
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, dk)
}

func (s *Server) handleOwnerRevokeDevice(w http.ResponseWriter, r *http.Request) {
	keyID := r.PathValue("keyId")
	err := s.Store.UpdateConfig(func(cfg *store.NodeConfig) error {
		if keyID == cfg.ServerKeyID {
			return fmt.Errorf("cannot revoke active server device key %q", keyID)
		}
		next := make([]myucore.DeviceKey, 0, len(cfg.DeviceKeys))
		found := false
		for _, dk := range cfg.DeviceKeys {
			if dk.KeyID == keyID {
				found = true
				continue
			}
			next = append(next, dk)
		}
		if !found {
			return fmt.Errorf("device key %q not found", keyID)
		}
		cfg.DeviceKeys = next
		return nil
	})
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "keyId": keyID})
}

func (s *Server) handleOwnerExportArchive(w http.ResponseWriter, r *http.Request) {
	cfg := s.Store.Config()
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-archive.tar.gz"`, strings.ReplaceAll(cfg.Handle, ":", "_")))
	if err := s.Store.ExportArchive(w); err != nil {
		// Headers already written if streaming failed mid-way.
		return
	}
}

func (s *Server) handleOwnerUpdateSettings(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyLimited(r, 1<<20)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		DisplayName string            `json:"displayName"`
		KnockPolicy store.KnockPolicy `json:"knockPolicy"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	err = s.Store.UpdateConfig(func(cfg *store.NodeConfig) error {
		if req.DisplayName != "" {
			cfg.DisplayName = req.DisplayName
		}
		if req.KnockPolicy != "" {
			switch req.KnockPolicy {
			case store.KnockPolicyOpen, store.KnockPolicyVouchedByFriend, store.KnockPolicyHumanAttested, store.KnockPolicyInviteOnly:
				cfg.KnockPolicy = req.KnockPolicy
			default:
				return fmt.Errorf("invalid knockPolicy %q", req.KnockPolicy)
			}
		}
		return nil
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.Store.Config())
}
