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
	"sync"
	"time"

	"myu/server/internal/appearance"
	"myu/server/internal/myucore"
	"myu/server/internal/steward"
	"myu/server/internal/store"
)

// StewardAPI is an optional hook mounted at /owner/steward/* when the Steward agent is enabled.
type StewardAPI interface {
	Panel(context.Context) steward.Panel
	HandleChat(w http.ResponseWriter, r *http.Request)
	HandleListProposals(w http.ResponseWriter, r *http.Request)
	HandleDecideProposal(w http.ResponseWriter, r *http.Request)
}

// ActionHandler handles custom POST /myu/interact type="action" calls.
type ActionHandler func(w http.ResponseWriter, r *http.Request, visitor myucore.Visitor, req myucore.InteractRequest)

// Server serves both the 5-endpoint Peer Node Protocol, Public HTML fallback, embedded Web Client (/app), and Home-Node Owner API.
type Server struct {
	threadMu     sync.Mutex
	Store        *store.Store
	Resolver     *myucore.ManifestResolver
	Nonces       *myucore.NonceCache
	Events       *EventBroker
	Steward      StewardAPI
	WebUI        http.Handler
	Actions      map[string]ActionHandler
	syncState    syncCache
	loginLimiter *loginRateLimiter
	challenges   *webauthnChallengeStore
	mux          *http.ServeMux
}

// NewServer builds a configured HTTP server for a myu Home Node.
func NewServer(st *store.Store, resolver *myucore.ManifestResolver) *Server {
	if resolver == nil {
		cfg := st.Config()
		resolver = myucore.NewManifestResolver(myucore.SSRFConfig{AllowLoopback: cfg.AllowLocalHTTP}, myucore.DefaultManifestTTL)
	}
	s := &Server{
		Store:        st,
		Resolver:     resolver,
		Nonces:       myucore.NewNonceCache(),
		Events:       NewEventBroker(),
		Actions:      map[string]ActionHandler{},
		loginLimiter: newLoginRateLimiter(10, 5*time.Minute),
		challenges:   newWebAuthnChallengeStore(),
		mux:          http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/myu/") || strings.HasPrefix(r.URL.Path, "/owner/") {
		w.Header().Set("Cache-Control", "private, no-store")
	}
	s.mux.ServeHTTP(w, r)
}

// PeerHandler restricts a headless node's Internet listener to discovery,
// peer interactions and the public landing page.
func (s *Server) PeerHandler() http.Handler {
	mux := http.NewServeMux()
	appearance.Mount(mux)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { s.renderPublicHTML(w, r, false) })
	for _, pattern := range []string{"GET /open", "/.well-known/", "/myu/"} {
		mux.Handle(pattern, s)
	}
	return mux
}

func (s *Server) registerRoutes() {
	appearance.Mount(s.mux)
	// Lightweight Public HTML fallback & zero-JS "Open in my Home Node" redirect handoff.
	s.mux.HandleFunc("GET /{$}", s.handlePublicHTML)
	s.mux.HandleFunc("GET /open", s.handleOpenInHomeNode)

	// Embedded Home-Node Web Client (/app and /app/*).
	s.mux.HandleFunc("GET /app", func(w http.ResponseWriter, r *http.Request) {
		target := "/app/"
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusFound)
	})
	s.mux.HandleFunc("/app/", func(w http.ResponseWriter, r *http.Request) {
		if s.WebUI == nil {
			writeError(w, http.StatusNotFound, "web client bundle not embedded")
			return
		}
		http.StripPrefix("/app", s.WebUI).ServeHTTP(w, r)
	})

	// 1. Manifest (/.well-known/myu.json and hosted /.well-known/myu/{user}.json) with Peer CORS.
	s.mux.HandleFunc("GET /.well-known/myu.json", withPeerCORS(s.handleManifest))
	s.mux.HandleFunc("OPTIONS /.well-known/myu.json", withPeerCORS(func(http.ResponseWriter, *http.Request) {}))
	s.mux.HandleFunc("GET /.well-known/myu/{user}", withPeerCORS(s.handleHostedManifest))
	s.mux.HandleFunc("OPTIONS /.well-known/myu/{user}", withPeerCORS(func(http.ResponseWriter, *http.Request) {}))

	// 2–5. Peer Node Protocol (/myu/...) with stateless Peer CORS for direct anonymous browser visits.
	s.mux.HandleFunc("GET /myu/docs", withPeerCORS(s.handleListDocs))
	s.mux.HandleFunc("OPTIONS /myu/docs", withPeerCORS(func(http.ResponseWriter, *http.Request) {}))
	s.mux.HandleFunc("GET /myu/docs/{path...}", withPeerCORS(s.handleGetDoc))
	s.mux.HandleFunc("OPTIONS /myu/docs/{path...}", withPeerCORS(func(http.ResponseWriter, *http.Request) {}))
	s.mux.HandleFunc("GET /myu/assets/{id}", withPeerCORS(s.handleGetAsset))
	s.mux.HandleFunc("OPTIONS /myu/assets/{id}", withPeerCORS(func(http.ResponseWriter, *http.Request) {}))
	s.mux.HandleFunc("GET /myu/view", withPeerCORS(s.handleGetView))
	s.mux.HandleFunc("OPTIONS /myu/view", withPeerCORS(func(http.ResponseWriter, *http.Request) {}))
	s.mux.HandleFunc("GET /myu/view/{path...}", withPeerCORS(s.handleGetView))
	s.mux.HandleFunc("OPTIONS /myu/view/{path...}", withPeerCORS(func(http.ResponseWriter, *http.Request) {}))
	s.mux.HandleFunc("POST /myu/interact", withPeerCORS(s.handleInteract))
	s.mux.HandleFunc("OPTIONS /myu/interact", withPeerCORS(func(http.ResponseWriter, *http.Request) {}))

	// Browser Session Auth (HttpOnly; SameSite=Strict cookies on the Home Node) + Passkeys (WebAuthn).
	s.mux.HandleFunc("GET /owner/auth/session", s.handleAuthSessionInfo)
	s.mux.HandleFunc("POST /owner/auth/login", s.handleAuthLogin)
	s.mux.HandleFunc("POST /owner/auth/logout", s.handleAuthLogout)
	s.mux.HandleFunc("POST /owner/auth/passkeys/login/begin", s.handlePasskeyLoginBegin)
	s.mux.HandleFunc("POST /owner/auth/passkeys/login/finish", s.handlePasskeyLoginFinish)
	s.mux.HandleFunc("POST /owner/auth/passkeys/register/begin", s.requireOwnerScope(s.handlePasskeyRegisterBegin, myucore.ScopeOwnerAdmin))
	s.mux.HandleFunc("POST /owner/auth/passkeys/register/finish", s.requireOwnerScope(s.handlePasskeyRegisterFinish, myucore.ScopeOwnerAdmin))

	// Separated Home-Node Owner API (/owner/...), enforced by browser session, owner token, or scoped device key.
	s.mux.HandleFunc("GET /owner/events", s.requireOwnerScope(s.handleOwnerEvents, myucore.ScopeOwnerRead))
	s.mux.HandleFunc("GET /owner/passkeys", s.requireOwnerScope(s.handleOwnerListPasskeys, myucore.ScopeOwnerRead))
	s.mux.HandleFunc("DELETE /owner/passkeys/{id}", s.requireOwnerScope(s.handleOwnerDeletePasskey, myucore.ScopeOwnerAdmin))
	s.mux.HandleFunc("GET /owner/sessions", s.requireOwnerScope(s.handleOwnerListSessions, myucore.ScopeOwnerRead))
	s.mux.HandleFunc("DELETE /owner/sessions/{id}", s.requireOwnerScope(s.handleOwnerDeleteSession, myucore.ScopeOwnerAdmin))
	s.mux.HandleFunc("POST /owner/proxy/visit", s.requireOwnerScope(s.handleOwnerProxyVisit, myucore.ScopeOwnerAdmin))
	s.mux.HandleFunc("POST /owner/proxy/interact", s.requireOwnerScope(s.handleOwnerProxyInteract, myucore.ScopeOwnerAdmin))
	s.mux.HandleFunc("GET /owner/proxy/asset", s.requireOwnerScope(s.handleOwnerProxyAsset, myucore.ScopeOwnerAdmin))
	s.mux.HandleFunc("GET /owner/status", s.requireOwnerScope(s.handleOwnerStatus, myucore.ScopeOwnerRead))
	s.mux.HandleFunc("GET /owner/docs", s.requireOwnerScope(s.handleOwnerListDocs, myucore.ScopeOwnerRead))
	s.mux.HandleFunc("GET /owner/docs/{path...}", s.requireOwnerScope(s.handleOwnerGetDoc, myucore.ScopeOwnerRead))
	s.mux.HandleFunc("PUT /owner/docs/{path...}", s.requireOwnerScope(s.handleOwnerPutDoc, myucore.ScopeOwnerAdmin))
	s.mux.HandleFunc("DELETE /owner/docs/{path...}", s.requireOwnerScope(s.handleOwnerDeleteDoc, myucore.ScopeOwnerAdmin))
	s.mux.HandleFunc("GET /owner/revisions/{path...}", s.requireOwnerScope(s.handleOwnerRevisions, myucore.ScopeOwnerRead))
	s.mux.HandleFunc("POST /owner/assets", s.requireOwnerScope(s.handleOwnerUploadAsset, myucore.ScopeOwnerAdmin))
	s.mux.HandleFunc("GET /owner/peers", s.requireOwnerScope(s.handleOwnerListPeers, myucore.ScopeOwnerRead))
	s.mux.HandleFunc("PUT /owner/peers", s.requireOwnerScope(s.handleOwnerUpsertPeer, myucore.ScopeOwnerAdmin))
	s.mux.HandleFunc("GET /owner/grants", s.requireOwnerScope(s.handleOwnerListGrants, myucore.ScopeOwnerRead))
	s.mux.HandleFunc("POST /owner/grants", s.requireOwnerScope(s.handleOwnerCreateGrant, myucore.ScopeOwnerAdmin))
	s.mux.HandleFunc("DELETE /owner/grants/{id}", s.requireOwnerScope(s.handleOwnerDeleteGrant, myucore.ScopeOwnerAdmin))
	s.mux.HandleFunc("POST /owner/invites", s.requireOwnerScope(s.handleOwnerCreateInvite, myucore.ScopeOwnerAdmin))
	s.mux.HandleFunc("GET /owner/knocks", s.requireOwnerScope(s.handleOwnerListKnocks, myucore.ScopeOwnerRead))
	s.mux.HandleFunc("POST /owner/knocks/{id}", s.requireOwnerScope(s.handleOwnerResolveKnock, myucore.ScopeOwnerAdmin))
	s.mux.HandleFunc("POST /owner/social/knocks/{id}", s.requireOwnerScope(s.handleSocialKnock, myucore.ScopeOwnerSocial))
	s.mux.HandleFunc("POST /owner/social/reply", s.requireOwnerScope(s.handleSocialReply, myucore.ScopeOwnerSocial))
	s.mux.HandleFunc("POST /owner/social/note", s.requireOwnerScope(s.handleSocialNote, myucore.ScopeOwnerSocial))
	s.mux.HandleFunc("GET /owner/view", s.requireOwnerScope(s.handleOwnerGetView, myucore.ScopeOwnerRead))
	s.mux.HandleFunc("PUT /owner/view", s.requireOwnerScope(s.handleOwnerPutView, myucore.ScopeOwnerAdmin))
	s.mux.HandleFunc("GET /owner/preview", s.requireOwnerScope(s.handleOwnerPreviewAs, myucore.ScopeOwnerRead))
	s.mux.HandleFunc("GET /owner/updates", s.requireOwnerScope(s.handleOwnerListUpdates, myucore.ScopeOwnerRead))
	s.mux.HandleFunc("POST /owner/devices", s.requireOwnerScope(s.handleOwnerRegisterDevice, myucore.ScopeOwnerAdmin))
	s.mux.HandleFunc("DELETE /owner/devices/{keyId}", s.requireOwnerScope(s.handleOwnerRevokeDevice, myucore.ScopeOwnerAdmin))
	s.mux.HandleFunc("POST /owner/attestations/self", s.requireOwnerScope(s.handleOwnerSelfAttest, myucore.ScopeOwnerAdmin))
	s.mux.HandleFunc("POST /owner/attestations/issue", s.requireOwnerScope(s.handleOwnerIssueAttestation, myucore.ScopeOwnerAdmin))
	s.mux.HandleFunc("POST /owner/attestations/import", s.requireOwnerScope(s.handleOwnerImportAttestation, myucore.ScopeOwnerAdmin))
	s.mux.HandleFunc("GET /owner/attesters", s.requireOwnerScope(s.handleOwnerListAttesters, myucore.ScopeOwnerRead))
	s.mux.HandleFunc("PUT /owner/attesters", s.requireOwnerScope(s.handleOwnerUpsertAttester, myucore.ScopeOwnerAdmin))
	s.mux.HandleFunc("DELETE /owner/attesters/{rootKey}", s.requireOwnerScope(s.handleOwnerDeleteAttester, myucore.ScopeOwnerAdmin))
	s.mux.HandleFunc("GET /owner/export", s.requireOwnerScope(s.handleOwnerExportArchive, myucore.ScopeOwnerAdmin))
	s.mux.HandleFunc("PUT /owner/settings", s.requireOwnerScope(s.handleOwnerUpdateSettings, myucore.ScopeOwnerAdmin))

	// Steward Owner endpoints (steward:draft can draft & propose, but ONLY owner:admin can approve/reject).
	s.mux.HandleFunc("POST /owner/steward/chat", s.requireOwnerScope(func(w http.ResponseWriter, r *http.Request) {
		if s.Steward == nil {
			writeError(w, http.StatusNotImplemented, "steward not configured")
			return
		}
		s.Steward.HandleChat(w, r)
	}, myucore.ScopeStewardDraft))
	s.mux.HandleFunc("GET /owner/steward/proposals", s.requireOwnerScope(func(w http.ResponseWriter, r *http.Request) {
		if s.Steward == nil {
			writeError(w, http.StatusNotImplemented, "steward not configured")
			return
		}
		s.Steward.HandleListProposals(w, r)
	}, myucore.ScopeOwnerRead))
	s.mux.HandleFunc("POST /owner/steward/proposals/{id}", s.requireOwnerScope(func(w http.ResponseWriter, r *http.Request) {
		if s.Steward == nil {
			writeError(w, http.StatusNotImplemented, "steward not configured")
			return
		}
		s.Steward.HandleDecideProposal(w, r)
	}, myucore.ScopeOwnerAdmin))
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
		// Only the owner API checks individual owner scopes. Do not let
		// a delegated key use peer routes as an unrestricted local owner.
		if !strings.HasPrefix(r.URL.Path, "/owner/") && !myucore.DeviceHasScope(dk, myucore.ScopeOwnerAdmin) {
			return myucore.Visitor{}, errors.New("local owner access requires owner:admin on peer routes")
		}
		return myucore.Visitor{
			Handle:       m.Handle,
			RootKey:      m.RootKey,
			KeyID:        keyID,
			Endpoint:     m.Endpoint,
			Tier:         myucore.TierOwner,
			DeviceScopes: myucore.EffectiveScopes(dk.Scopes),
			IsOwner:      true,
		}, nil
	}

	// External visitors MUST present a device key authorized with peer:visit (or owner:admin).
	if !myucore.DeviceHasScope(dk, myucore.ScopePeerVisit) {
		return myucore.Visitor{}, fmt.Errorf("device key %q lacks %q scope for external visits", keyID, myucore.ScopePeerVisit)
	}

	v := myucore.Visitor{
		Handle:       m.Handle,
		RootKey:      m.RootKey,
		KeyID:        keyID,
		Endpoint:     m.Endpoint,
		Tier:         myucore.TierPublic,
		DeviceScopes: myucore.EffectiveScopes(dk.Scopes),
	}
	if blocked, err := s.Store.IsBlocked(r.Context(), m.RootKey); err != nil || blocked {
		return myucore.Visitor{}, errors.New("peer access denied")
	}
	if peer, ok, err := s.Store.GetPeer(r.Context(), m.RootKey); err != nil {
		return myucore.Visitor{}, err
	} else if ok {
		v.Tier = peer.Tier
		v.Circles = peer.Circles
	}
	return v, nil
}

func (s *Server) requireOwnerScope(next http.HandlerFunc, allowedScopes ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cfg := s.Store.Config()
		// 1. HttpOnly browser session cookie (full owner:admin authority).
		if cookie, err := r.Cookie(sessionCookieName); err == nil {
			if _, ok, err := s.Store.ValidateSession(r.Context(), cookie.Value, time.Now().UTC()); err == nil && ok {
				next(w, r)
				return
			}
		}
		// 2. Bearer owner token (full owner:admin authority).
		auth := r.Header.Get("Authorization")
		if strings.HasPrefix(auth, "Bearer ") {
			tok := strings.TrimPrefix(auth, "Bearer ")
			if subtle.ConstantTimeCompare([]byte(tok), []byte(cfg.OwnerToken)) == 1 {
				next(w, r)
				return
			}
		}
		// 3. Owner signed device requests (enforces least-privilege device scopes).
		if r.Header.Get(myucore.HeaderActor) != "" {
			body, err := readBodyLimited(r, 4<<20)
			if err != nil {
				writeError(w, http.StatusBadRequest, "failed to read body")
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			v, err := s.authenticateVisitor(r, body)
			if err == nil && v.IsOwner {
				if myucore.HasAnyScope(v.DeviceScopes, allowedScopes...) {
					if !myucore.HasScope(v.DeviceScopes, myucore.ScopeOwnerAdmin) && r.URL.Path == "/owner/steward/chat" {
						r = steward.DraftOnly(r)
					}
					next(w, r)
					return
				}
				writeError(w, http.StatusForbidden, fmt.Sprintf("device key %q lacks required scope (%s)", v.KeyID, strings.Join(allowedScopes, " or ")))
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
	// A signed interaction (including a reply or notification) belongs
	// only to the resolved endpoint.
	client := *s.Resolver.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("peer interact returned %d", resp.StatusCode)
	}
	return nil
}

// DisconnectPeer serializes removal with thread writes, so an in-flight
// message cannot restore a revoked participant from an older ACL.
func (s *Server) DisconnectPeer(ctx context.Context, root string, block bool) error {
	s.threadMu.Lock()
	defer s.threadMu.Unlock()
	return s.Store.Disconnect(ctx, root, block)
}

// NotifySubscribers sends change notices only to authorized subscribers.
func (s *Server) NotifySubscribers(ctx context.Context, docPath, reason string) {
	subs, err := s.Store.ListSubscribersForPath(ctx, docPath)
	if err != nil || len(subs) == 0 {
		return
	}
	for _, sub := range subs {
		if !s.Store.CanNotify(ctx, sub.RootKey, docPath, reason == "deleted", time.Now().UTC()) {
			continue
		}
		go func() {
			pingCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			m, err := s.Resolver.Resolve(pingCtx, sub.Handle)
			if err != nil || m.RootKey != sub.RootKey || !s.Store.CanNotify(pingCtx, sub.RootKey, docPath, reason == "deleted", time.Now().UTC()) {
				return
			}
			ping := myucore.InteractRequest{Type: "ping", Reason: reason, Prefix: docPath}
			if reason == "deleted" {
				ping.Prefix = ""
			}
			_ = s.SendSignedInteract(pingCtx, m.Endpoint, ping)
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
