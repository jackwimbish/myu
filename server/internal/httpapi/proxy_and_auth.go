package httpapi

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"myu/server/internal/myucore"
)

const sessionCookieName = "myu_session"

// withPeerCORS adds permissive CORS headers to stateless Peer Node Protocol endpoints.
// Because myu authenticates peer calls via stateless X-Myu-* header signatures (never cookies),
// Access-Control-Allow-Origin: * is safe and lets browser clients browse anonymously without a proxy.
func withPeerCORS(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept, If-None-Match, X-Myu-Actor, X-Myu-Key-Id, X-Myu-Timestamp, X-Myu-Nonce, X-Myu-Signature")
		w.Header().Set("Access-Control-Expose-Headers", "ETag")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next(w, r)
	}
}

func isHTTPSRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func friendlySessionLabel(ua string) string {
	lower := strings.ToLower(ua)
	if lower == "" {
		return "Web Browser"
	}
	browser := "Browser"
	switch {
	case strings.Contains(lower, "edg/"):
		browser = "Edge"
	case strings.Contains(lower, "firefox/"):
		browser = "Firefox"
	case strings.Contains(lower, "chrome/") || strings.Contains(lower, "crios/"):
		browser = "Chrome"
	case strings.Contains(lower, "safari/"):
		browser = "Safari"
	}
	osName := ""
	switch {
	case strings.Contains(lower, "iphone") || strings.Contains(lower, "ipad"):
		osName = "iOS"
	case strings.Contains(lower, "android"):
		osName = "Android"
	case strings.Contains(lower, "mac os x") || strings.Contains(lower, "macintosh"):
		osName = "macOS"
	case strings.Contains(lower, "windows"):
		osName = "Windows"
	case strings.Contains(lower, "linux"):
		osName = "Linux"
	}
	if osName != "" {
		return browser + " on " + osName
	}
	return browser
}

func (s *Server) handleAuthSessionInfo(w http.ResponseWriter, r *http.Request) {
	cfg := s.Store.Config()
	resp := map[string]any{
		"authenticated": false,
		"handle":        cfg.Handle,
		"displayName":   cfg.DisplayName,
		"kind":          cfg.Kind,
		"rootKey":       cfg.RootKey,
	}
	if cookie, err := r.Cookie(sessionCookieName); err == nil {
		if sess, ok, err := s.Store.ValidateSession(r.Context(), cookie.Value, time.Now().UTC()); err == nil && ok {
			resp["authenticated"] = true
			resp["sessionId"] = sess.ID
			resp["sessionLabel"] = sess.Label
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyLimited(r, 64<<10)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		OwnerToken string `json:"ownerToken"`
		Label      string `json:"label"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	cfg := s.Store.Config()
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(req.OwnerToken)), []byte(cfg.OwnerToken)) != 1 {
		writeError(w, http.StatusUnauthorized, "invalid owner token")
		return
	}
	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = friendlySessionLabel(r.UserAgent())
	}
	sess, rawTok, err := s.Store.CreateSession(r.Context(), label, 30*24*time.Hour)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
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
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"session":       sess,
		"handle":        cfg.Handle,
		"displayName":   cfg.DisplayName,
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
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
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (s *Server) handleOwnerListSessions(w http.ResponseWriter, r *http.Request) {
	sessions, err := s.Store.ListSessions(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
}

func (s *Server) handleOwnerDeleteSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.Store.DeleteSession(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, "session not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "id": id})
}

// handleOwnerProxyVisit resolves target handle and fetches GET /view signed by this Home Node's device key.
func (s *Server) handleOwnerProxyVisit(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyLimited(r, 64<<10)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		Handle   string `json:"handle"`
		ViewPath string `json:"viewPath"`
	}
	if err := json.Unmarshal(body, &req); err != nil || strings.TrimSpace(req.Handle) == "" {
		writeError(w, http.StatusBadRequest, "handle required")
		return
	}

	cfg := s.Store.Config()
	parsed, err := myucore.ParseHandle(req.Handle, cfg.AllowLocalHTTP)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Fast-path when visiting our own Home Node as identified owner!
	if strings.EqualFold(parsed.Normalized, cfg.Handle) {
		viewPath := "/" + strings.TrimPrefix(strings.TrimSpace(req.ViewPath), "/")
		ownerVisitor := myucore.Visitor{
			Handle:   cfg.Handle,
			RootKey:  cfg.RootKey,
			KeyID:    cfg.ServerKeyID,
			Endpoint: cfg.Endpoint,
			Tier:     myucore.TierOwner,
			IsOwner:  true,
		}
		view, err := s.buildFilteredView(r.Context(), viewPath, ownerVisitor, time.Now().UTC())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"manifest":   cfg.Manifest(),
			"view":       view,
			"identified": true,
		})
		return
	}

	manifest, err := s.Resolver.Resolve(r.Context(), parsed.Normalized)
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("resolve %s: %v", parsed.Normalized, err))
		return
	}

	cleanSub := strings.TrimPrefix(strings.TrimSpace(req.ViewPath), "/")
	viewURL := strings.TrimSuffix(manifest.Endpoint, "/") + "/view"
	if cleanSub != "" {
		viewURL += "/" + cleanSub
	}

	priv, err := cfg.ServerDevicePrivateKey()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, viewURL, nil)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	upReq.Header.Set("Accept", "application/json")
	if err := myucore.SignHTTPRequest(upReq, cfg.Handle, cfg.ServerKeyID, priv, nil, time.Now().UTC(), ""); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	upResp, err := s.Resolver.Client().Do(upReq)
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("GET /view failed: %v", err))
		return
	}
	defer upResp.Body.Close()
	rawView, err := io.ReadAll(io.LimitReader(upResp.Body, 4<<20))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if upResp.StatusCode >= 300 {
		writeError(w, upResp.StatusCode, fmt.Sprintf("target GET /view (%d): %s", upResp.StatusCode, strings.TrimSpace(string(rawView))))
		return
	}
	var view json.RawMessage = rawView
	writeJSON(w, http.StatusOK, map[string]any{
		"manifest":   manifest,
		"view":       view,
		"identified": true,
	})
}

// handleOwnerProxyInteract sends a Home-Node-signed POST /interact to an external node (with SSE chunk support).
func (s *Server) handleOwnerProxyInteract(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyLimited(r, 2<<20)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		Endpoint  string          `json:"endpoint"`
		Payload   json.RawMessage `json:"payload"`
		StreamSSE bool            `json:"streamSse"`
	}
	if err := json.Unmarshal(body, &req); err != nil || strings.TrimSpace(req.Endpoint) == "" {
		writeError(w, http.StatusBadRequest, "endpoint and payload required")
		return
	}

	cfg := s.Store.Config()
	priv, err := cfg.ServerDevicePrivateKey()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	interactURL := strings.TrimSuffix(req.Endpoint, "/") + "/interact"
	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, interactURL, bytes.NewReader(req.Payload))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	upReq.Header.Set("Content-Type", "application/json")
	if req.StreamSSE {
		upReq.Header.Set("Accept", "text/event-stream")
	} else {
		upReq.Header.Set("Accept", "application/json")
	}
	if err := myucore.SignHTTPRequest(upReq, cfg.Handle, cfg.ServerKeyID, priv, req.Payload, time.Now().UTC(), ""); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	upResp, err := s.Resolver.Client().Do(upReq)
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("POST /interact failed: %v", err))
		return
	}
	defer upResp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(upResp.Body, 4<<20))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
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
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      upResp.StatusCode,
		"contentType": ct,
		"body":        respBody,
		"sseChunks":   sseChunks,
	})
}

// handleOwnerProxyAsset fetches an ACL-protected binary asset from a peer using a Home-Node-signed GET.
func (s *Server) handleOwnerProxyAsset(w http.ResponseWriter, r *http.Request) {
	endpoint := strings.TrimSpace(r.URL.Query().Get("endpoint"))
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if endpoint == "" || id == "" || strings.ContainsAny(id, "/\\.") {
		writeError(w, http.StatusBadRequest, "endpoint and valid asset id required")
		return
	}

	cfg := s.Store.Config()
	priv, err := cfg.ServerDevicePrivateKey()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	target := strings.TrimSuffix(endpoint, "/") + "/assets/" + id
	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := myucore.SignHTTPRequest(upReq, cfg.Handle, cfg.ServerKeyID, priv, nil, time.Now().UTC(), ""); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	upResp, err := s.Resolver.Client().Do(upReq)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer upResp.Body.Close()
	if upResp.StatusCode != http.StatusOK {
		writeError(w, upResp.StatusCode, "asset unavailable")
		return
	}
	ct := upResp.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "private, no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, io.LimitReader(upResp.Body, 16<<20))
}
