package httpapi

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"myu/server/internal/myucore"
	"myu/server/internal/store"
)

// ValidateBrowserSession validates the HttpOnly myu_session cookie on an incoming request.
func (s *Server) ValidateBrowserSession(r *http.Request) (store.BrowserSession, bool) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return store.BrowserSession{}, false
	}
	sess, ok, err := s.Store.ValidateSession(r.Context(), cookie.Value, time.Now().UTC())
	if err != nil || !ok {
		return store.BrowserSession{}, false
	}
	return sess, true
}

// LoginWithOwnerToken verifies ownerToken with per-IP rate limiting, creates a revocable
// browser session, and sets the HttpOnly; Secure; SameSite=Strict myu_session cookie.
func (s *Server) LoginWithOwnerToken(w http.ResponseWriter, r *http.Request, token, label string) (store.BrowserSession, int, string) {
	now := time.Now().UTC()
	ip := clientIP(r)
	if s.loginLimiter != nil {
		if ok, retryAfter := s.loginLimiter.check(ip, now); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())))
			return store.BrowserSession{}, http.StatusTooManyRequests, "too many failed sign-in attempts; try again later"
		}
	}
	cfg := s.Store.Config()
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(token)), []byte(cfg.OwnerToken)) != 1 {
		if s.loginLimiter != nil {
			s.loginLimiter.recordFailure(ip, now)
		}
		return store.BrowserSession{}, http.StatusUnauthorized, "invalid owner token"
	}
	if s.loginLimiter != nil {
		s.loginLimiter.reset(ip)
	}
	label = strings.TrimSpace(label)
	if label == "" {
		label = friendlySessionLabel(r.UserAgent())
	}
	sess, rawTok, err := s.Store.CreateSession(r.Context(), label, 30*24*time.Hour)
	if err != nil {
		return store.BrowserSession{}, http.StatusInternalServerError, "failed to create session"
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    rawTok,
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPSRequest(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   30 * 24 * 3600,
	})
	return sess, http.StatusOK, ""
}

// LogoutBrowserSession revokes the current browser session cookie and clears it.
func (s *Server) LogoutBrowserSession(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookieName); err == nil {
		_ = s.Store.DeleteSessionByToken(r.Context(), cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPSRequest(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

// BuildFilteredView builds the deterministic per-visitor ViewResponse for this Home Node.
func (s *Server) BuildFilteredView(ctx context.Context, path string, visitor myucore.Visitor) (myucore.ViewResponse, error) {
	return s.buildFilteredView(ctx, path, visitor, time.Now().UTC())
}

// ResolvePreviewVisitor resolves a Preview As specifier ("public", "known", "friend", "close",
// "owner", "circle:<name>", or "peer:<handle>") into a Visitor struct.
func (s *Server) ResolvePreviewVisitor(ctx context.Context, as string) (myucore.Visitor, error) {
	as = strings.TrimSpace(as)
	if as == "" {
		as = "public"
	}
	switch {
	case as == "owner":
		return myucore.Visitor{IsOwner: true, Tier: myucore.TierOwner}, nil
	case as == "public" || as == "known" || as == "friend" || as == "close":
		return myucore.Visitor{Tier: myucore.Tier(as)}, nil
	case strings.HasPrefix(as, "circle:"):
		return myucore.Visitor{Tier: myucore.TierPublic, Circles: []string{strings.TrimPrefix(as, "circle:")}}, nil
	case strings.HasPrefix(as, "peer:"):
		handle := strings.TrimPrefix(as, "peer:")
		peer, ok, err := s.Store.GetPeerByHandle(ctx, handle)
		if err != nil || !ok {
			return myucore.Visitor{}, fmt.Errorf("peer %q not found", handle)
		}
		return myucore.Visitor{Handle: peer.Handle, RootKey: peer.RootKey, Tier: peer.Tier, Circles: peer.Circles}, nil
	default:
		return myucore.Visitor{}, fmt.Errorf("invalid preview target %q", as)
	}
}

// ProxyVisitNode resolves rawHandle and fetches GET /view from the target node.
// When anonymous is false, signs the outbound request with this Home Node's device key.
// When anonymous is true, strips all X-Myu-* headers (IP-private anonymous browsing).
func (s *Server) ProxyVisitNode(ctx context.Context, rawHandle, viewPath string, anonymous bool) (myucore.Manifest, myucore.ViewResponse, bool, error) {
	cfg := s.Store.Config()
	parsed, err := myucore.ParseHandle(rawHandle, cfg.AllowLocalHTTP)
	if err != nil {
		return myucore.Manifest{}, myucore.ViewResponse{}, false, err
	}

	if strings.EqualFold(parsed.Normalized, cfg.Handle) {
		vp := "/" + strings.TrimPrefix(strings.TrimSpace(viewPath), "/")
		visitor := myucore.Visitor{
			Handle:   cfg.Handle,
			RootKey:  cfg.RootKey,
			KeyID:    cfg.ServerKeyID,
			Endpoint: cfg.Endpoint,
			Tier:     myucore.TierOwner,
			IsOwner:  true,
		}
		if anonymous {
			visitor = myucore.Visitor{Tier: myucore.TierPublic, Anonymous: true}
		}
		view, err := s.buildFilteredView(ctx, vp, visitor, time.Now().UTC())
		if err != nil {
			return myucore.Manifest{}, myucore.ViewResponse{}, false, err
		}
		return cfg.Manifest(), view, !anonymous, nil
	}

	manifest, err := s.Resolver.Resolve(ctx, parsed.Normalized)
	if err != nil {
		return myucore.Manifest{}, myucore.ViewResponse{}, false, fmt.Errorf("resolve %s: %w", parsed.Normalized, err)
	}

	cleanSub := strings.TrimPrefix(strings.TrimSpace(viewPath), "/")
	viewURL := strings.TrimSuffix(manifest.Endpoint, "/") + "/view"
	if cleanSub != "" {
		viewURL += "/" + cleanSub
	}

	upReq, err := http.NewRequestWithContext(ctx, http.MethodGet, viewURL, nil)
	if err != nil {
		return myucore.Manifest{}, myucore.ViewResponse{}, false, err
	}
	upReq.Header.Set("Accept", "application/json")
	if !anonymous {
		priv, err := cfg.ServerDevicePrivateKey()
		if err != nil {
			return myucore.Manifest{}, myucore.ViewResponse{}, false, err
		}
		if err := myucore.SignHTTPRequest(upReq, cfg.Handle, cfg.ServerKeyID, priv, nil, time.Now().UTC(), ""); err != nil {
			return myucore.Manifest{}, myucore.ViewResponse{}, false, err
		}
	}

	upResp, err := s.Resolver.Client().Do(upReq)
	if err != nil {
		return myucore.Manifest{}, myucore.ViewResponse{}, false, fmt.Errorf("GET /view failed: %w", err)
	}
	defer upResp.Body.Close()
	rawView, err := io.ReadAll(io.LimitReader(upResp.Body, 4<<20))
	if err != nil {
		return myucore.Manifest{}, myucore.ViewResponse{}, false, err
	}
	if upResp.StatusCode >= 300 {
		return myucore.Manifest{}, myucore.ViewResponse{}, false, fmt.Errorf("target GET /view (%d): %s", upResp.StatusCode, strings.TrimSpace(string(rawView)))
	}
	var view myucore.ViewResponse
	if err := json.Unmarshal(rawView, &view); err != nil {
		return myucore.Manifest{}, myucore.ViewResponse{}, false, fmt.Errorf("decode view: %w", err)
	}
	return manifest, view, !anonymous, nil
}

// ProxyInteractNode sends a POST /interact request to an external node (optionally signed and/or SSE).
func (s *Server) ProxyInteractNode(ctx context.Context, endpoint string, payload []byte, streamSSE, anonymous bool) (int, string, string, []string, error) {
	cfg := s.Store.Config()
	interactURL := strings.TrimSuffix(strings.TrimSpace(endpoint), "/") + "/interact"
	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, interactURL, bytes.NewReader(payload))
	if err != nil {
		return 0, "", "", nil, err
	}
	upReq.Header.Set("Content-Type", "application/json")
	if streamSSE {
		upReq.Header.Set("Accept", "text/event-stream")
	} else {
		upReq.Header.Set("Accept", "application/json")
	}
	if !anonymous {
		priv, err := cfg.ServerDevicePrivateKey()
		if err != nil {
			return 0, "", "", nil, err
		}
		if err := myucore.SignHTTPRequest(upReq, cfg.Handle, cfg.ServerKeyID, priv, payload, time.Now().UTC(), ""); err != nil {
			return 0, "", "", nil, err
		}
	}
	upResp, err := s.Resolver.Client().Do(upReq)
	if err != nil {
		return 0, "", "", nil, fmt.Errorf("POST /interact failed: %w", err)
	}
	defer upResp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(upResp.Body, 4<<20))
	if err != nil {
		return 0, "", "", nil, err
	}
	ct := upResp.Header.Get("Content-Type")
	respBody := string(respBytes)
	sseChunks := []string{}
	if strings.Contains(ct, "text/event-stream") {
		for _, line := range strings.Split(respBody, "\n") {
			if chunk, ok := strings.CutPrefix(line, "data: "); ok {
				sseChunks = append(sseChunks, chunk)
			}
		}
	}
	return upResp.StatusCode, ct, respBody, sseChunks, nil
}
