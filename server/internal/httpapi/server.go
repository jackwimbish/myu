package httpapi

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"myu/server/internal/myucore"
	"myu/server/internal/store"
)

// StewardAPI is an optional hook mounted at /owner/steward/* when the Steward agent is enabled.
type StewardAPI interface {
	HandleChat(w http.ResponseWriter, r *http.Request)
	HandleListProposals(w http.ResponseWriter, r *http.Request)
	HandleDecideProposal(w http.ResponseWriter, r *http.Request)
}

// ActionHandler handles custom POST /myu/interact type="action" calls.
type ActionHandler func(w http.ResponseWriter, r *http.Request, visitor myucore.Visitor, req myucore.InteractRequest)

// Server serves both the 5-endpoint Peer Node Protocol, Public HTML fallback, and Home-Node Owner API.
type Server struct {
	Store    *store.Store
	Resolver *myucore.ManifestResolver
	Nonces   *myucore.NonceCache
	Steward  StewardAPI
	Actions  map[string]ActionHandler
	mux      *http.ServeMux
}

// NewServer builds a configured HTTP server for a myu Home Node.
func NewServer(st *store.Store, resolver *myucore.ManifestResolver) *Server {
	if resolver == nil {
		cfg := st.Config()
		resolver = myucore.NewManifestResolver(myucore.SSRFConfig{AllowLoopback: cfg.AllowLocalHTTP}, myucore.DefaultManifestTTL)
	}
	s := &Server{
		Store:    st,
		Resolver: resolver,
		Nonces:   myucore.NewNonceCache(),
		Actions:  map[string]ActionHandler{},
		mux:      http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) registerRoutes() {
	// Lightweight Public HTML fallback.
	s.mux.HandleFunc("GET /{$}", s.handlePublicHTML)

	// 1. Manifest (/.well-known/myu.json and hosted /.well-known/myu/{user}.json).
	s.mux.HandleFunc("GET /.well-known/myu.json", s.handleManifest)
	s.mux.HandleFunc("GET /.well-known/myu/{user}", s.handleHostedManifest)

	// 2–5. Peer Node Protocol (/myu/...).
	s.mux.HandleFunc("GET /myu/docs", s.handleListDocs)
	s.mux.HandleFunc("GET /myu/docs/{path...}", s.handleGetDoc)
	s.mux.HandleFunc("GET /myu/assets/{id}", s.handleGetAsset)
	s.mux.HandleFunc("GET /myu/view", s.handleGetView)
	s.mux.HandleFunc("GET /myu/view/{path...}", s.handleGetView)
	s.mux.HandleFunc("POST /myu/interact", s.handleInteract)

	// Separated Home-Node Owner API (/owner/...).
	s.mux.HandleFunc("GET /owner/status", s.requireOwner(s.handleOwnerStatus))
	s.mux.HandleFunc("GET /owner/docs", s.requireOwner(s.handleOwnerListDocs))
	s.mux.HandleFunc("GET /owner/docs/{path...}", s.requireOwner(s.handleOwnerGetDoc))
	s.mux.HandleFunc("PUT /owner/docs/{path...}", s.requireOwner(s.handleOwnerPutDoc))
	s.mux.HandleFunc("DELETE /owner/docs/{path...}", s.requireOwner(s.handleOwnerDeleteDoc))
	s.mux.HandleFunc("GET /owner/revisions/{path...}", s.requireOwner(s.handleOwnerRevisions))
	s.mux.HandleFunc("POST /owner/assets", s.requireOwner(s.handleOwnerUploadAsset))
	s.mux.HandleFunc("GET /owner/peers", s.requireOwner(s.handleOwnerListPeers))
	s.mux.HandleFunc("PUT /owner/peers", s.requireOwner(s.handleOwnerUpsertPeer))
	s.mux.HandleFunc("GET /owner/grants", s.requireOwner(s.handleOwnerListGrants))
	s.mux.HandleFunc("POST /owner/grants", s.requireOwner(s.handleOwnerCreateGrant))
	s.mux.HandleFunc("DELETE /owner/grants/{id}", s.requireOwner(s.handleOwnerDeleteGrant))
	s.mux.HandleFunc("POST /owner/invites", s.requireOwner(s.handleOwnerCreateInvite))
	s.mux.HandleFunc("GET /owner/knocks", s.requireOwner(s.handleOwnerListKnocks))
	s.mux.HandleFunc("POST /owner/knocks/{id}", s.requireOwner(s.handleOwnerResolveKnock))
	s.mux.HandleFunc("GET /owner/view", s.requireOwner(s.handleOwnerGetView))
	s.mux.HandleFunc("PUT /owner/view", s.requireOwner(s.handleOwnerPutView))
	s.mux.HandleFunc("GET /owner/preview", s.requireOwner(s.handleOwnerPreviewAs))
	s.mux.HandleFunc("GET /owner/updates", s.requireOwner(s.handleOwnerListUpdates))
	s.mux.HandleFunc("POST /owner/devices", s.requireOwner(s.handleOwnerRegisterDevice))
	s.mux.HandleFunc("DELETE /owner/devices/{keyId}", s.requireOwner(s.handleOwnerRevokeDevice))
	s.mux.HandleFunc("GET /owner/export", s.requireOwner(s.handleOwnerExportArchive))
	s.mux.HandleFunc("PUT /owner/settings", s.requireOwner(s.handleOwnerUpdateSettings))

	// Steward Owner endpoints (if Steward is wired).
	s.mux.HandleFunc("POST /owner/steward/chat", s.requireOwner(func(w http.ResponseWriter, r *http.Request) {
		if s.Steward == nil {
			writeError(w, http.StatusNotImplemented, "steward not configured")
			return
		}
		s.Steward.HandleChat(w, r)
	}))
	s.mux.HandleFunc("GET /owner/steward/proposals", s.requireOwner(func(w http.ResponseWriter, r *http.Request) {
		if s.Steward == nil {
			writeError(w, http.StatusNotImplemented, "steward not configured")
			return
		}
		s.Steward.HandleListProposals(w, r)
	}))
	s.mux.HandleFunc("POST /owner/steward/proposals/{id}", s.requireOwner(func(w http.ResponseWriter, r *http.Request) {
		if s.Steward == nil {
			writeError(w, http.StatusNotImplemented, "steward not configured")
			return
		}
		s.Steward.HandleDecideProposal(w, r)
	}))
}

// targetOrigin derives the canonical origin expected in X-Myu-Signature.
func (s *Server) targetOrigin(r *http.Request) string {
	cfg := s.Store.Config()
	if u, err := url.Parse(cfg.Endpoint); err == nil && u.Scheme != "" && u.Host != "" {
		return myucore.CanonicalOrigin(u)
	}
	scheme := "https"
	if r.TLS == nil && cfg.AllowLocalHTTP {
		scheme = "http"
	}
	return myucore.CanonicalOrigin(&url.URL{Scheme: scheme, Host: r.Host})
}

// authenticateVisitor verifies optional Ed25519 signed headers and resolves the visitor's trust state.
func (s *Server) authenticateVisitor(r *http.Request, body []byte) (myucore.Visitor, error) {
	actor := strings.TrimSpace(r.Header.Get(myucore.HeaderActor))
	if actor == "" {
		return myucore.Visitor{
			Tier:      myucore.TierPublic,
			Anonymous: true,
		}, nil
	}
	keyID := strings.TrimSpace(r.Header.Get(myucore.HeaderKeyID))
	if keyID == "" {
		return myucore.Visitor{}, errors.New("missing X-Myu-Key-Id")
	}

	now := time.Now().UTC()
	cfg := s.Store.Config()

	// Fast-path: check if the caller is our own node (owner device key).
	var m myucore.Manifest
	if strings.EqualFold(actor, cfg.Handle) {
		m = cfg.Manifest()
	} else {
		var err error
		m, err = s.Resolver.Resolve(r.Context(), actor)
		if err != nil {
			return myucore.Visitor{}, fmt.Errorf("resolve actor %q: %w", actor, err)
		}
	}

	dk, err := myucore.FindVerifiedDeviceKey(m, keyID, now)
	if err != nil {
		// Invalidate once in case actor just rotated/enrolled a new device key.
		s.Resolver.Invalidate(actor)
		if !strings.EqualFold(actor, cfg.Handle) {
			if refreshed, rErr := s.Resolver.Resolve(r.Context(), actor); rErr == nil {
				m = refreshed
				dk, err = myucore.FindVerifiedDeviceKey(m, keyID, now)
			}
		}
		if err != nil {
			return myucore.Visitor{}, fmt.Errorf("verify device key: %w", err)
		}
	}

	devPub, err := myucore.DecodePublicKey(dk.PublicKey)
	if err != nil {
		return myucore.Visitor{}, err
	}
	if err := myucore.VerifyHTTPRequestSignature(r, s.targetOrigin(r), body, devPub, now, myucore.DefaultReplayWindow, s.Nonces); err != nil {
		return myucore.Visitor{}, err
	}

	if m.RootKey == cfg.RootKey {
		return myucore.Visitor{
			Handle:   m.Handle,
			RootKey:  m.RootKey,
			KeyID:    keyID,
			Endpoint: m.Endpoint,
			Tier:     myucore.TierOwner,
			IsOwner:  true,
		}, nil
	}

	v := myucore.Visitor{
		Handle:   m.Handle,
		RootKey:  m.RootKey,
		KeyID:    keyID,
		Endpoint: m.Endpoint,
		Tier:     myucore.TierPublic,
	}
	if peer, ok, err := s.Store.GetPeer(r.Context(), m.RootKey); err == nil && ok {
		v.Tier = peer.Tier
		v.Circles = peer.Circles
	}
	return v, nil
}

func (s *Server) requireOwner(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cfg := s.Store.Config()
		auth := r.Header.Get("Authorization")
		if strings.HasPrefix(auth, "Bearer ") {
			tok := strings.TrimPrefix(auth, "Bearer ")
			if subtle.ConstantTimeCompare([]byte(tok), []byte(cfg.OwnerToken)) == 1 {
				next(w, r)
				return
			}
		}
		// Alternatively allow owner signed device requests.
		if r.Header.Get(myucore.HeaderActor) != "" {
			body, err := readBodyLimited(r, 4<<20)
			if err != nil {
				writeError(w, http.StatusBadRequest, "failed to read body")
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			v, err := s.authenticateVisitor(r, body)
			if err == nil && v.IsOwner {
				next(w, r)
				return
			}
		}
		writeError(w, http.StatusUnauthorized, "owner authentication required")
	}
}

// SendSignedInteract fires a signed POST /interact request from this Home Node to targetEndpoint.
func (s *Server) SendSignedInteract(ctx context.Context, targetEndpoint string, payload myucore.InteractRequest) error {
	cfg := s.Store.Config()
	priv, err := cfg.ServerDevicePrivateKey()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	urlStr := strings.TrimSuffix(targetEndpoint, "/") + "/interact"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, urlStr, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if err := myucore.SignHTTPRequest(req, cfg.Handle, cfg.ServerKeyID, priv, raw, time.Now().UTC(), ""); err != nil {
		return err
	}
	resp, err := s.Resolver.Client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("peer interact returned %d", resp.StatusCode)
	}
	return nil
}

// NotifySubscribers fires lightweight data-free pings to peers subscribed to docPath.
func (s *Server) NotifySubscribers(ctx context.Context, docPath, reason string) {
	subs, err := s.Store.ListSubscribersForPath(ctx, docPath)
	if err != nil || len(subs) == 0 {
		return
	}
	for _, sub := range subs {
		sub := sub
		go func() {
			pingCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = s.SendSignedInteract(pingCtx, sub.Endpoint, myucore.InteractRequest{
				Type:   "ping",
				Reason: reason,
				Prefix: docPath,
			})
		}()
	}
}

func readBodyLimited(r *http.Request, maxBytes int64) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	defer r.Body.Close()
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errors.New("request body too large")
	}
	return data, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
