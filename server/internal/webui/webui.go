package webui

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"html/template"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"myu/server/internal/httpapi"
	"myu/server/internal/myucore"
	"myu/server/internal/store"
)

//go:embed all:static all:templates
var embeddedFS embed.FS

var (
	reCSPMeta = regexp.MustCompile(`(?i)<meta[^>]*http-equiv=["']?content-security-policy["']?[^>]*>`)
	reBaseTag = regexp.MustCompile(`(?i)<base[^>]*>`)
	reHeadTag = regexp.MustCompile(`(?i)<head[^>]*>`)
	reHTMLTag = regexp.MustCompile(`(?i)<html[^>]*>`)
)

// UI serves the Home-Node server-rendered HTML + HTMX browser client mounted at /app/.
type UI struct {
	srv  *httpapi.Server
	tmpl *template.Template
	mux  *http.ServeMux

	mu             sync.RWMutex
	reports        map[string]accessReport        // Last signed visit to each connected root key.
	allowedOrigins map[string]map[string][]string // sessionID -> rootKey -> origins
}

// NewHandler constructs the embedded Go html/template + HTMX web client for srv.
func NewHandler(srv *httpapi.Server) http.Handler {
	funcs := template.FuncMap{
		"urlquery": url.QueryEscape,
		"dict": func(kv ...any) map[string]any {
			m := make(map[string]any, len(kv)/2)
			for i := 0; i+1 < len(kv); i += 2 {
				if k, ok := kv[i].(string); ok {
					m[k] = kv[i+1]
				}
			}
			return m
		},
		"joinStrings": strings.Join,
		"tierLabel": func(t myucore.Tier) string {
			switch t {
			case myucore.TierPublic:
				return "Public"
			case myucore.TierKnown:
				return "Known"
			case myucore.TierFriend:
				return "Friend"
			case myucore.TierClose:
				return "Close"
			}
			return "Unknown"
		},
		"initial": func(label string) string {
			label = strings.TrimSpace(label)
			if label == "" {
				return "?"
			}
			r, _ := utf8.DecodeRuneInString(label)
			return strings.ToUpper(string(r))
		},
		"avatarLabel": func(handle string) string { return strings.TrimPrefix(handle, "myu-") },
		"tone": func(handle string) uint32 {
			h := fnv.New32a()
			h.Write([]byte(handle))
			return h.Sum32() % 6
		},
		"activity": func(ev store.UpdateEvent) string {
			switch ev.Reason {
			case "message":
				return "New message"
			case "knock":
				return "Sent you a knock"
			case "trust_changed":
				return "Changed your access"
			case "attestation":
				return "New attestation"
			case "deleted":
				return "Removed a document"
			case "updated":
				return "Updated a document"
			}
			return ev.Summary
		},
		"timestamp":     func(t time.Time) string { return t.UTC().Format(time.RFC3339) },
		"normalizeKind": myucore.NormalizeNodeKind,
		"formatTime": func(t time.Time) string {
			if t.IsZero() {
				return ""
			}
			return t.UTC().Format("2006-01-02 15:04 UTC")
		},
		"formatDate": func(t time.Time) string {
			if t.IsZero() {
				return ""
			}
			return t.UTC().Format("2006-01-02")
		},
		"algLabel": func(alg int) string {
			switch alg {
			case -7:
				return "ES256"
			case -8:
				return "Ed25519"
			case -257:
				return "RS256"
			default:
				return fmt.Sprintf("alg:%d", alg)
			}
		},
		"wrapSandbox": wrapSandboxedHTML,
	}

	tmpl := template.Must(template.New("webui").Funcs(funcs).ParseFS(embeddedFS, "templates/*.html"))
	u := &UI{
		srv:            srv,
		tmpl:           tmpl,
		mux:            http.NewServeMux(),
		reports:        make(map[string]accessReport),
		allowedOrigins: make(map[string]map[string][]string),
	}
	u.registerRoutes()
	return u
}

func (u *UI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u.mux.ServeHTTP(w, r)
}

func (u *UI) registerRoutes() {
	staticSub, err := fs.Sub(embeddedFS, "static")
	if err != nil {
		panic(err)
	}
	u.mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticSub))))

	// Unauthenticated sign-in / sign-out routes.
	u.mux.HandleFunc("GET /login", u.handleLoginPage)
	u.mux.HandleFunc("POST /login", u.csrfGuard(u.handleLoginPost))
	u.mux.HandleFunc("POST /logout", u.csrfGuard(u.handleLogoutPost))

	// Authenticated Home-Node workspace routes.
	u.mux.HandleFunc("GET /{$}", u.requireSession(u.handleBrowse))
	u.mux.HandleFunc("POST /interact", u.csrfGuard(u.requireSession(u.handleInteract)))
	u.mux.HandleFunc("POST /knock", u.csrfGuard(u.requireSession(u.handleSendKnock)))
	u.mux.HandleFunc("POST /invite/claim", u.csrfGuard(u.requireSession(u.handleClaimInvite)))
	u.mux.HandleFunc("POST /grants/create", u.csrfGuard(u.requireSession(u.handleCreateGrant)))
	u.mux.HandleFunc("POST /origins/allow", u.csrfGuard(u.requireSession(u.handleAllowOrigins)))
	u.mux.HandleFunc("POST /origins/revoke", u.csrfGuard(u.requireSession(u.handleRevokeOrigins)))
	u.mux.HandleFunc("GET /modal/{kind}", u.requireSession(u.handleModal))

	u.mux.HandleFunc("GET /my-node", u.requireSession(u.handleMyNode))
	u.mux.HandleFunc("GET /my-node/preview", u.requireSession(u.handleMyNodePreview))
	u.mux.HandleFunc("GET /my-node/editor", u.requireSession(u.handleMyNodeEditor))
	u.mux.HandleFunc("POST /my-node/docs/save", u.csrfGuard(u.requireSession(u.handleSaveDoc)))
	u.mux.HandleFunc("POST /my-node/docs/delete", u.csrfGuard(u.requireSession(u.handleDeleteDoc)))

	u.mux.HandleFunc("GET /connections", u.requireSession(u.handleConnections))
	u.mux.HandleFunc("POST /connections/knocks/resolve", u.csrfGuard(u.requireSession(u.handleResolveKnock)))
	u.mux.HandleFunc("POST /connections/invites/create", u.csrfGuard(u.requireSession(u.handleCreateInvite)))
	u.mux.HandleFunc("POST /connections/grants/revoke", u.csrfGuard(u.requireSession(u.handleRevokeGrant)))
	u.mux.HandleFunc("POST /connections/peers/access", u.csrfGuard(u.requireSession(u.handleCheckAccess)))
	u.mux.HandleFunc("POST /connections/peers/change", u.csrfGuard(u.requireSession(u.handlePeerChange)))
	u.mux.HandleFunc("POST /connections/peers/attest", u.csrfGuard(u.requireSession(u.handleAttestPeer)))
	u.mux.HandleFunc("POST /connections/attesters/add", u.csrfGuard(u.requireSession(u.handleAddAttester)))
	u.mux.HandleFunc("POST /connections/attesters/remove", u.csrfGuard(u.requireSession(u.handleRemoveAttester)))

	u.mux.HandleFunc("POST /updates/{id}/open", u.csrfGuard(u.requireSession(u.handleOpenUpdate)))
	u.mux.HandleFunc("GET /updates", u.requireSession(u.handleUpdates))

	u.mux.HandleFunc("GET /settings", u.requireSession(u.handleSettings))
	u.mux.HandleFunc("POST /settings/attestations/self", u.csrfGuard(u.requireSession(u.handleSelfAttest)))
	u.mux.HandleFunc("POST /settings/attestations/remove", u.csrfGuard(u.requireSession(u.handleRemoveAttestation)))
	u.mux.HandleFunc("POST /settings/passkeys/revoke", u.csrfGuard(u.requireSession(u.handleRevokePasskey)))
	u.mux.HandleFunc("POST /settings/sessions/revoke", u.csrfGuard(u.requireSession(u.handleRevokeSession)))
	u.mux.HandleFunc("POST /settings/devices/enroll", u.csrfGuard(u.requireSession(u.handleEnrollDevice)))
	u.mux.HandleFunc("POST /settings/devices/revoke", u.csrfGuard(u.requireSession(u.handleRevokeDevice)))

	u.mux.HandleFunc("GET /steward/panel", u.requireSession(func(w http.ResponseWriter, r *http.Request, _ store.BrowserSession) { u.stewardPanel(w, r, "", "") }))
	u.mux.HandleFunc("GET /steward/proposals", u.requireSession(u.handleStewardProposals))
	u.mux.HandleFunc("POST /steward/chat", u.csrfGuard(u.requireSession(u.handleStewardChat)))
	u.mux.HandleFunc("POST /steward/proposals/decide", u.csrfGuard(u.requireSession(u.handleStewardDecide)))
}

// csrfGuard provides belt-and-suspenders same-origin enforcement alongside SameSite=Strict cookies.
func (u *UI) csrfGuard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
			http.Error(w, "cross-site request blocked", http.StatusForbidden)
			return
		}
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && r.Host != "" {
			if parsed, err := url.Parse(origin); err != nil || !strings.EqualFold(parsed.Host, r.Host) {
				http.Error(w, "origin mismatch", http.StatusForbidden)
				return
			}
		}
		next(w, r)
	}
}

type authedHandler func(w http.ResponseWriter, r *http.Request, sess store.BrowserSession)

func (u *UI) requireSession(next authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := u.srv.ValidateBrowserSession(r)
		if !ok {
			nextURL := "/app" + r.URL.RequestURI()
			loginURL := "/app/login?next=" + url.QueryEscape(safeAppRedirect(nextURL))
			if r.Header.Get("HX-Request") == "true" {
				w.Header().Set("HX-Redirect", loginURL)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, loginURL, http.StatusFound)
			return
		}
		next(w, r, sess)
	}
}

func safeAppRedirect(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "/app/") && !strings.HasPrefix(raw, "//") {
		return raw
	}
	return "/app/"
}

func isHTMX(r *http.Request) bool {
	return r.Header.Get("HX-Request") == "true"
}

func (u *UI) render(w http.ResponseWriter, name string, data any) {
	u.renderStatus(w, http.StatusOK, name, data)
}

func (u *UI) renderStatus(w http.ResponseWriter, status int, name string, data any) {
	var buf bytes.Buffer
	if err := u.tmpl.ExecuteTemplate(&buf, name, data); err != nil {
		http.Error(w, "template error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// --- Shared Shell Data ---

type PinnedNode struct {
	Label  string
	Handle string
}

type ViewRenderContext struct {
	View           *myucore.ViewResponse
	Handle         string
	Endpoint       string
	RootKey        string
	Identified     bool
	AllowedOrigins []string
}

type ModalData struct {
	Kind         string
	Handle       string
	Endpoint     string
	RootKey      string
	Path         string
	Reason       string
	Expires      string
	Token        string
	TokenPreview string
	Origins      []string
	OriginsCSV   string
	ReturnTo     string
}

type PageData struct {
	PageTitle        string
	ActiveTab        string
	HomeHandle       string
	HomeName         string
	Address          string
	CurrentSessionID string
	PinnedNodes      []PinnedNode
	PendingKnocks    int
	PendingProposals []store.StewardProposal
	Notice           string
	Error            string
	InitialModal     *ModalData

	// Browse tab
	OfferMessage           bool
	SelfAttestedAgent      bool
	Manifest               *myucore.Manifest
	HumanAttestation       store.HumanAttestationSummary
	View                   *myucore.ViewResponse
	ViewCtx                ViewRenderContext
	Identified             bool
	VisitAccess            string
	VisitError             string
	NodeGrantCount         int
	DeclaredOrigins        []string
	DeclaredOriginsCSV     string
	ExternalOriginsAllowed bool
	CurrentBrowseURL       string

	// My Node tab
	PreviewAs      string
	PreviewView    *myucore.ViewResponse
	PreviewViewCtx ViewRenderContext
	PreviewDocs    []myucore.Doc
	Docs           []myucore.Doc
	EditPath       string
	EditBody       string
	EditTier       string
	EditCircles    string
	Revisions      []myucore.Doc

	// Connections tab
	Reports          map[string]accessReport
	Review           *peerReview
	Blocked          []store.PeerRecord
	Peers            []store.PeerRecord
	Knocks           []store.KnockRecord
	Grants           []myucore.ScopedGrant
	TrustedAttesters []store.TrustedAttester

	// Updates tab
	Updates []store.UpdateEvent

	// Settings tab
	NodeKind          string
	SelfAttestedHuman bool
	Attestations      []myucore.Attestation
	Passkeys          []store.PasskeyRecord
	Sessions          []store.BrowserSession
	DeviceKeys        []myucore.DeviceKey
}

func (u *UI) basePage(ctx context.Context, sess store.BrowserSession, activeTab, title string) PageData {
	cfg := u.srv.Store.Config()
	pins := []PinnedNode{{Label: "My Home Node", Handle: cfg.Handle}}
	if doc, err := u.srv.Store.GetDocRaw(ctx, "/links.json", 0); err == nil && doc.Body != "" {
		var entries []myucore.LinkEntry
		if json.Unmarshal([]byte(doc.Body), &entries) == nil {
			for _, e := range entries {
				if e.Handle == "" || strings.EqualFold(e.Handle, cfg.Handle) {
					continue
				}
				lbl := e.Note
				if lbl == "" {
					lbl = e.Handle
				}
				pins = append(pins, PinnedNode{Label: lbl, Handle: e.Handle})
			}
		}
	}
	knocks, _ := u.srv.Store.ListKnocks(ctx)
	pendingKnocks := 0
	for _, k := range knocks {
		if k.Status == "pending" {
			pendingKnocks++
		}
	}
	allProps, _ := u.srv.Store.ListProposals(ctx)
	var pendingProps []store.StewardProposal
	for _, p := range allProps {
		if p.Status == "pending" {
			pendingProps = append(pendingProps, p)
		}
	}
	return PageData{
		PageTitle:        title,
		ActiveTab:        activeTab,
		HomeHandle:       cfg.Handle,
		HomeName:         cfg.DisplayName,
		CurrentSessionID: sess.ID,
		PinnedNodes:      pins,
		PendingKnocks:    pendingKnocks,
		PendingProposals: pendingProps,
	}
}

// --- Auth Handlers ---

func (u *UI) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := u.srv.ValidateBrowserSession(r); ok {
		http.Redirect(w, r, safeAppRedirect(r.URL.Query().Get("next")), http.StatusFound)
		return
	}
	u.renderLogin(w, r, http.StatusOK, "")
}

func (u *UI) renderLogin(w http.ResponseWriter, r *http.Request, status int, errMsg string) {
	cfg := u.srv.Store.Config()
	pks, _ := u.srv.Store.ListPasskeys(r.Context())
	nextURL := safeAppRedirect(r.URL.Query().Get("next"))
	if formNext := r.FormValue("next"); formNext != "" {
		nextURL = safeAppRedirect(formNext)
	}
	var visit, invite string
	if parsed, err := url.Parse(nextURL); err == nil {
		visit = parsed.Query().Get("visit")
		invite = parsed.Query().Get("invite")
	}
	u.renderStatus(w, status, "login", map[string]any{
		"Handle":       cfg.Handle,
		"PasskeyCount": len(pks),
		"RedirectURL":  nextURL,
		"Visit":        visit,
		"Invite":       invite,
		"Error":        errMsg,
	})
}

func (u *UI) handleLoginPost(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	token := r.FormValue("password")
	nextURL := safeAppRedirect(r.FormValue("next"))
	_, status, errMsg := u.srv.LoginWithOwnerToken(w, r, token, "")
	if status != http.StatusOK {
		u.renderLogin(w, r, status, errMsg)
		return
	}
	http.Redirect(w, r, nextURL, http.StatusSeeOther)
}

func (u *UI) handleLogoutPost(w http.ResponseWriter, r *http.Request) {
	if sess, ok := u.srv.ValidateBrowserSession(r); ok {
		u.mu.Lock()
		delete(u.allowedOrigins, sess.ID)
		u.mu.Unlock()
	}
	u.srv.LogoutBrowserSession(w, r)
	http.Redirect(w, r, "/app/login", http.StatusSeeOther)
}

// --- Browse Tab & Interactions ---

func normalizeInputHandle(raw string) string {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(cleaned), "http://") || strings.HasPrefix(strings.ToLower(cleaned), "https://") {
		if parsed, err := url.Parse(cleaned); err == nil && parsed.Host != "" {
			return strings.ToLower(parsed.Host)
		}
	}
	cleaned = strings.TrimPrefix(strings.TrimPrefix(cleaned, "myu://"), "MYU://")
	return strings.TrimSuffix(cleaned, "/")
}

func (u *UI) shouldAutoIdentify(ctx context.Context, targetHandle string) bool {
	cfg := u.srv.Store.Config()
	norm := strings.ToLower(strings.TrimSpace(targetHandle))
	if norm == "" {
		return false
	}
	if strings.EqualFold(cfg.Handle, norm) {
		return true
	}
	now := time.Now().UTC()
	grants, _ := u.srv.Store.ListGrants(ctx)
	for _, g := range grants {
		if strings.EqualFold(g.Handle, norm) {
			if g.ExpiresAt == "" {
				return true
			}
			if exp, err := time.Parse(time.RFC3339, g.ExpiresAt); err == nil && exp.After(now) {
				return true
			}
		}
	}
	peers, _ := u.srv.Store.ListPeers(ctx)
	for _, p := range peers {
		if strings.EqualFold(p.Handle, norm) && (p.Tier != myucore.TierPublic || len(p.Circles) > 0) {
			return true
		}
	}
	return false
}

func (u *UI) handleBrowse(w http.ResponseWriter, r *http.Request, sess store.BrowserSession) {
	data := u.basePage(r.Context(), sess, "browse", "Browse Nodes")
	data.Notice = strings.TrimSpace(r.URL.Query().Get("notice"))

	rawVisit := normalizeInputHandle(r.URL.Query().Get("visit"))
	viewPath := strings.TrimSpace(r.URL.Query().Get("path"))
	inviteTok := strings.TrimSpace(r.URL.Query().Get("invite"))
	identifyParam := strings.TrimSpace(r.URL.Query().Get("identify"))

	if rawVisit == "" && inviteTok != "" {
		rawVisit = data.HomeHandle
	}
	if rawVisit == "" {
		data.Updates, _ = u.srv.Store.ListUpdates(r.Context(), 5)
		peers, _ := u.srv.Store.ListPeers(r.Context())
		pinned := make(map[string]bool)
		for _, pin := range data.PinnedNodes {
			pinned[strings.ToLower(pin.Handle)] = true
		}
		for _, p := range peers {
			if !pinned[strings.ToLower(p.Handle)] {
				data.Peers = append(data.Peers, p)
			}
		}
		if isHTMX(r) {
			u.render(w, "home_activity", data)
			return
		}
	}
	if rawVisit != "" {
		data.Address = rawVisit
		var identify bool
		switch identifyParam {
		case "1", "true":
			identify = true
		case "0", "false":
			identify = false
		default:
			identify = u.shouldAutoIdentify(r.Context(), rawVisit)
		}

		visit, err := u.srv.ProxyVisitNode(r.Context(), rawVisit, viewPath, !identify, "")
		if err != nil {
			data.VisitError = err.Error()
		} else {
			manifest, view, isID := visit.Manifest, visit.View, visit.Identified
			if isID && manifest.RootKey != u.srv.Store.Config().RootKey {
				report := newAccessReport(manifest.Handle, visit.Access)
				data.VisitAccess = report.Label
				if peer, ok, err := u.srv.Store.GetPeer(r.Context(), manifest.RootKey); err == nil && ok && peer.Handle == manifest.Handle {
					u.saveReport(peer.RootKey, report)
				}
			}
			data.Manifest = &manifest
			for _, att := range manifest.Attestations {
				if att.Claim == myucore.ClaimAgent && att.SubjectRootKey == manifest.RootKey && att.IssuerRootKey == manifest.RootKey && myucore.VerifyAttestation(att, time.Now()) == nil {
					data.SelfAttestedAgent = true
					break
				}
			}
			data.HumanAttestation = u.srv.Store.EvaluateHumanAttestations(r.Context(), manifest.RootKey, manifest.Attestations, time.Now().UTC())
			data.View = &view
			data.Identified = isID
			data.OfferMessage = isID && manifest.Handle != data.HomeHandle && myucore.NormalizeNodeKind(manifest.Kind) == myucore.NodeKindPerson
			for _, block := range view.Blocks {
				if block.Type == "Chat" {
					data.OfferMessage = false
				}
			}
			data.PageTitle = manifest.Handle

			grants, _ := u.srv.Store.ListGrants(r.Context())
			for _, g := range grants {
				if g.RootKey == manifest.RootKey {
					data.NodeGrantCount++
				}
			}

			declared := collectExternalOrigins(view)
			data.DeclaredOrigins = declared
			data.DeclaredOriginsCSV = strings.Join(declared, ",")
			allowed := u.getAllowedOrigins(sess.ID, manifest.RootKey)
			data.ExternalOriginsAllowed = len(declared) > 0 && containsAll(allowed, declared)

			q := url.Values{}
			q.Set("visit", manifest.Handle)
			if viewPath != "" {
				q.Set("path", viewPath)
			}
			if isID {
				q.Set("identify", "1")
			} else {
				q.Set("identify", "0")
			}
			data.CurrentBrowseURL = "/app/?" + q.Encode()

			data.ViewCtx = ViewRenderContext{
				View:           &view,
				Handle:         manifest.Handle,
				Endpoint:       manifest.Endpoint,
				RootKey:        manifest.RootKey,
				Identified:     isID,
				AllowedOrigins: allowed,
			}

			if inviteTok != "" {
				preview := inviteTok
				if len(preview) > 14 {
					preview = preview[:14] + "..."
				}
				data.InitialModal = &ModalData{
					Kind:         "claimInvite",
					Handle:       manifest.Handle,
					Endpoint:     manifest.Endpoint,
					Token:        inviteTok,
					TokenPreview: preview,
				}
			}
		}
	}

	u.render(w, "layout", data)
}

func (u *UI) handleInteract(w http.ResponseWriter, r *http.Request, _ store.BrowserSession) {
	_ = r.ParseForm()
	endpoint := strings.TrimSpace(r.FormValue("endpoint"))
	identified := r.FormValue("identified") == "1"
	kind := strings.TrimSpace(r.FormValue("kind"))
	streamSSE := r.FormValue("stream") == "1"

	var payload map[string]any
	switch kind {
	case "message":
		text := strings.TrimSpace(r.FormValue("text"))
		if text == "" {
			return
		}
		payload = map[string]any{"type": "message", "text": text, "threadId": r.PostFormValue("threadId")}
	case "action":
		action := strings.TrimSpace(r.FormValue("action"))
		var input any = map[string]any{}
		if raw := strings.TrimSpace(r.FormValue("input")); raw != "" {
			_ = json.Unmarshal([]byte(raw), &input)
		}
		payload = map[string]any{"type": "action", "name": action, "input": input}
	default:
		http.Error(w, "unsupported interaction", http.StatusBadRequest)
		return
	}

	rawPayload, _ := json.Marshal(payload)
	status, _, body, chunks, err := u.srv.ProxyInteractNode(r.Context(), endpoint, rawPayload, streamSSE, !identified)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err != nil {
		fmt.Fprintf(w, `<div class="diff-box" style="color:var(--red)">Error: %s</div>`, template.HTMLEscapeString(err.Error()))
		return
	}
	out := body
	if len(chunks) > 0 {
		out = strings.Join(chunks, "\n")
	}
	if kind == "message" {
		var sent struct {
			ThreadID string `json:"threadId"`
		}
		if status >= 200 && status < 300 && json.Unmarshal([]byte(body), &sent) == nil && sent.ThreadID != "" {
			w.Header().Set("X-Myu-Thread", url.QueryEscape(sent.ThreadID))
			fmt.Fprintf(w, `<div class="diff-box">You: %s</div>`, template.HTMLEscapeString(r.PostFormValue("text")))
			return
		}
		userText := template.HTMLEscapeString(strings.TrimSpace(r.FormValue("text")))
		fmt.Fprintf(w, `<div class="diff-box">You: %s</div><div class="diff-box">Node (%d): %s</div>`, userText, status, template.HTMLEscapeString(out))
		return
	}
	if status >= 200 && status < 300 {
		var result struct {
			Recommendation string `json:"recommendation"`
		}
		if json.Unmarshal([]byte(out), &result) == nil && result.Recommendation != "" {
			fmt.Fprintf(w, `<p class="notice">%s</p>`, template.HTMLEscapeString(result.Recommendation))
			return
		}
	}
	fmt.Fprintf(w, `<div class="diff-box">Status %d: %s</div>`, status, template.HTMLEscapeString(out))
}

func (u *UI) handleSendKnock(w http.ResponseWriter, r *http.Request, _ store.BrowserSession) {
	_ = r.ParseForm()
	handle := strings.TrimSpace(r.FormValue("handle"))
	endpoint := strings.TrimSpace(r.FormValue("endpoint"))
	note := strings.TrimSpace(r.FormValue("note"))
	if note == "" {
		note = "Hello from myu!"
	}
	raw, _ := json.Marshal(map[string]string{"type": "knock", "note": note})
	status, _, body, _, err := u.srv.ProxyInteractNode(r.Context(), endpoint, raw, false, false)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err != nil || status >= 300 {
		msg := body
		if err != nil {
			msg = err.Error()
		}
		fmt.Fprintf(w, `<div class="modal-backdrop"><div class="modal-card"><h3 style="margin:0 0 8px">Knock Failed</h3><p style="color:var(--red)">%s</p><div class="modal-actions"><button type="button" class="btn" onclick="document.getElementById('modal-root').innerHTML=''">Close</button></div></div></div>`, template.HTMLEscapeString(msg))
		return
	}
	fmt.Fprintf(w, `<div class="modal-backdrop"><div class="modal-card"><div class="badge badge-green" style="margin-bottom:8px">Signed Knock Sent</div><h3 style="margin:0 0 8px">Knocked on %s</h3><p class="muted">Your signed introduction was delivered.</p><div class="modal-actions"><button type="button" class="btn btn-primary" onclick="document.getElementById('modal-root').innerHTML=''">Done</button></div></div></div>`, template.HTMLEscapeString(handle))
}

func (u *UI) handleClaimInvite(w http.ResponseWriter, r *http.Request, _ store.BrowserSession) {
	_ = r.ParseForm()
	handle := strings.TrimSpace(r.FormValue("handle"))
	endpoint := strings.TrimSpace(r.FormValue("endpoint"))
	token := strings.TrimSpace(r.FormValue("token"))
	raw, _ := json.Marshal(map[string]string{"type": "claim_invite", "token": token})
	status, _, body, _, err := u.srv.ProxyInteractNode(r.Context(), endpoint, raw, false, false)
	q := url.Values{}
	q.Set("visit", handle)
	if err != nil || status >= 300 {
		msg := body
		if err != nil {
			msg = err.Error()
		}
		q.Set("notice", fmt.Sprintf("Failed to claim invite: %s", strings.TrimSpace(msg)))
		http.Redirect(w, r, "/app/?"+q.Encode(), http.StatusSeeOther)
		return
	}
	q.Set("identify", "1")
	q.Set("notice", fmt.Sprintf("Invite from %s claimed — viewing identified view.", handle))
	http.Redirect(w, r, "/app/?"+q.Encode(), http.StatusSeeOther)
}

func (u *UI) handleCreateGrant(w http.ResponseWriter, r *http.Request, _ store.BrowserSession) {
	_ = r.ParseForm()
	handle := strings.TrimSpace(r.FormValue("handle"))
	rootKey := strings.TrimSpace(r.FormValue("rootKey"))
	path := strings.TrimSpace(r.FormValue("path"))
	expires := strings.TrimSpace(r.FormValue("expiresAt"))
	_, err := u.srv.Store.CreateGrant(r.Context(), myucore.ScopedGrant{
		Handle:    handle,
		RootKey:   rootKey,
		Path:      path,
		ExpiresAt: expires,
	})
	q := url.Values{}
	q.Set("visit", handle)
	q.Set("identify", "1")
	if err != nil {
		q.Set("notice", "Grant failed: "+err.Error())
	} else {
		q.Set("notice", fmt.Sprintf("Granted %s read access to %s.", handle, path))
	}
	http.Redirect(w, r, "/app/?"+q.Encode(), http.StatusSeeOther)
}

func (u *UI) handleAllowOrigins(w http.ResponseWriter, r *http.Request, sess store.BrowserSession) {
	_ = r.ParseForm()
	rootKey := strings.TrimSpace(r.FormValue("rootKey"))
	returnTo := safeAppRedirect(r.FormValue("returnTo"))
	var origins []string
	for _, raw := range strings.Split(r.FormValue("origins"), ",") {
		if o := validateHTTPSOrigin(raw); o != "" {
			origins = append(origins, o)
		}
	}
	if rootKey != "" && len(origins) > 0 {
		u.mu.Lock()
		if u.allowedOrigins[sess.ID] == nil {
			u.allowedOrigins[sess.ID] = make(map[string][]string)
		}
		u.allowedOrigins[sess.ID][rootKey] = origins
		u.mu.Unlock()
	}
	http.Redirect(w, r, returnTo, http.StatusSeeOther)
}

func (u *UI) handleRevokeOrigins(w http.ResponseWriter, r *http.Request, sess store.BrowserSession) {
	_ = r.ParseForm()
	rootKey := strings.TrimSpace(r.FormValue("rootKey"))
	returnTo := safeAppRedirect(r.FormValue("returnTo"))
	u.mu.Lock()
	if m := u.allowedOrigins[sess.ID]; m != nil {
		delete(m, rootKey)
	}
	u.mu.Unlock()
	http.Redirect(w, r, returnTo, http.StatusSeeOther)
}

func (u *UI) handleModal(w http.ResponseWriter, r *http.Request, _ store.BrowserSession) {
	kind := r.PathValue("kind")
	q := r.URL.Query()
	m := &ModalData{
		Kind:     kind,
		Handle:   q.Get("handle"),
		Endpoint: q.Get("endpoint"),
		RootKey:  q.Get("rootKey"),
		Path:     q.Get("path"),
		Reason:   q.Get("reason"),
		Expires:  q.Get("expires"),
		ReturnTo: safeAppRedirect(q.Get("returnTo")),
	}
	if kind == "origins" {
		m.Kind = "externalOrigins"
		m.OriginsCSV = q.Get("origins")
		for _, raw := range strings.Split(m.OriginsCSV, ",") {
			if o := validateHTTPSOrigin(raw); o != "" {
				m.Origins = append(m.Origins, o)
			}
		}
	}
	u.render(w, "modal_content", m)
}

// --- My Node & Preview As ---

func (u *UI) populateMyNode(ctx context.Context, data *PageData, as, editPath string) {
	if as == "" {
		as = "public"
	}
	data.PreviewAs = as
	peers, _ := u.srv.Store.ListPeers(ctx)
	data.Peers = peers

	ownerVis := myucore.Visitor{IsOwner: true, Tier: myucore.TierOwner}
	allDocs, _ := u.srv.Store.ListDocsForVisitor(ctx, ownerVis, "", true, time.Now().UTC())
	data.Docs = allDocs.Items

	vis, err := u.srv.ResolvePreviewVisitor(ctx, as)
	if err != nil {
		data.Error = err.Error()
		vis = myucore.Visitor{Tier: myucore.TierPublic}
	}
	if v, err := u.srv.BuildFilteredView(ctx, "/", vis); err == nil {
		data.PreviewView = &v
		data.PreviewViewCtx = ViewRenderContext{
			View:       &v,
			Handle:     data.HomeHandle,
			Endpoint:   u.srv.Store.Config().Endpoint,
			RootKey:    u.srv.Store.Config().RootKey,
			Identified: true,
		}
	}
	if pDocs, err := u.srv.Store.ListDocsForVisitor(ctx, vis, "", false, time.Now().UTC()); err == nil {
		data.PreviewDocs = pDocs.Items
	}

	if editPath != "" {
		if doc, err := u.srv.Store.GetDocRaw(ctx, editPath, 0); err == nil {
			data.EditPath = doc.Path
			data.EditBody = doc.Body
			if doc.ACL != nil {
				data.EditTier = string(doc.ACL.MinTier)
				data.EditCircles = strings.Join(doc.ACL.Circles, ", ")
			}
			data.Revisions, _ = u.srv.Store.ListDocRevisions(ctx, doc.Path)
			return
		}
	}
	data.EditTier = "owner"
}

func (u *UI) handleMyNode(w http.ResponseWriter, r *http.Request, sess store.BrowserSession) {
	data := u.basePage(r.Context(), sess, "my-node", "My Node")
	u.populateMyNode(r.Context(), &data, r.URL.Query().Get("as"), r.URL.Query().Get("edit"))
	if isHTMX(r) {
		u.render(w, "my_node_body", data)
		return
	}
	u.render(w, "layout", data)
}

func (u *UI) handleMyNodePreview(w http.ResponseWriter, r *http.Request, sess store.BrowserSession) {
	data := u.basePage(r.Context(), sess, "my-node", "My Node")
	u.populateMyNode(r.Context(), &data, r.URL.Query().Get("as"), "")
	u.render(w, "preview_pane", data)
}

func (u *UI) handleMyNodeEditor(w http.ResponseWriter, r *http.Request, sess store.BrowserSession) {
	data := u.basePage(r.Context(), sess, "my-node", "My Node")
	u.populateMyNode(r.Context(), &data, "public", r.URL.Query().Get("path"))
	u.render(w, "doc_editor_card", data)
}

func (u *UI) handleSaveDoc(w http.ResponseWriter, r *http.Request, sess store.BrowserSession) {
	_ = r.ParseForm()
	docPath := strings.TrimSpace(r.FormValue("path"))
	body := r.FormValue("body")
	minTier := myucore.Tier(strings.TrimSpace(r.FormValue("minTier")))
	if minTier == "" {
		minTier = myucore.TierOwner
	}
	if _, ok := myucore.TierRank(minTier); !ok {
		http.Error(w, "Invalid tier", 400)
		return
	}
	circles := parseCircles(r.FormValue("circles"))
	ct := "text/markdown"
	if strings.HasSuffix(docPath, ".json") {
		ct = "application/json"
	}
	data := u.basePage(r.Context(), sess, "my-node", "My Node")
	doc, err := u.srv.Store.PutDoc(r.Context(), docPath, ct, json.RawMessage(`{}`), body, &myucore.ACLRule{
		MinTier: minTier,
		Circles: circles,
	})
	if err != nil {
		data.Error = err.Error()
	} else {
		u.srv.NotifySubscribers(r.Context(), doc.Path, "updated")
		u.srv.PublishEvent("doc_changed", "Updated "+doc.Path, data.HomeHandle, doc.Path)
		data.Notice = fmt.Sprintf("Saved %s (rev %d).", doc.Path, doc.Rev)
	}
	u.populateMyNode(r.Context(), &data, "public", docPath)
	if isHTMX(r) {
		u.render(w, "my_node_body", data)
		return
	}
	u.render(w, "layout", data)
}

func (u *UI) handleDeleteDoc(w http.ResponseWriter, r *http.Request, sess store.BrowserSession) {
	_ = r.ParseForm()
	docPath := strings.TrimSpace(r.FormValue("path"))
	data := u.basePage(r.Context(), sess, "my-node", "My Node")
	if err := u.srv.Store.DeleteDoc(r.Context(), docPath); err != nil {
		data.Error = err.Error()
	} else {
		u.srv.NotifySubscribers(r.Context(), docPath, "deleted")
		u.srv.PublishEvent("doc_changed", "Deleted "+docPath, data.HomeHandle, docPath)
		data.Notice = "Deleted " + docPath
	}
	u.populateMyNode(r.Context(), &data, "public", "")
	if isHTMX(r) {
		u.render(w, "my_node_body", data)
		return
	}
	u.render(w, "layout", data)
}

// --- Connections & Trust ---

func (u *UI) populateConnections(ctx context.Context, data *PageData) {
	data.Peers, _ = u.srv.Store.ListPeers(ctx)
	data.Reports = make(map[string]accessReport)
	u.mu.RLock()
	for _, peer := range data.Peers {
		if report, ok := u.reports[peer.RootKey]; ok && report.Handle == peer.Handle {
			data.Reports[peer.RootKey] = report
		}
	}
	u.mu.RUnlock()
	data.Blocked, _ = u.srv.Store.BlockedPeers(ctx)
	data.Knocks, _ = u.srv.Store.ListKnocks(ctx)
	data.PendingKnocks = 0
	for _, k := range data.Knocks {
		if k.Status == "pending" {
			data.PendingKnocks++
		}
	}
	data.Grants, _ = u.srv.Store.ListGrants(ctx)
	data.TrustedAttesters, _ = u.srv.Store.ListTrustedAttesters(ctx)
}

func (u *UI) handleConnections(w http.ResponseWriter, r *http.Request, sess store.BrowserSession) {
	data := u.basePage(r.Context(), sess, "connections", "Connections & Trust")
	u.populateConnections(r.Context(), &data)
	if isHTMX(r) {
		u.render(w, "connections_body", data)
		return
	}
	u.render(w, "layout", data)
}

func (u *UI) handleResolveKnock(w http.ResponseWriter, r *http.Request, sess store.BrowserSession) {
	_ = r.ParseForm()
	id := strings.TrimSpace(r.FormValue("id"))
	decision := strings.TrimSpace(r.FormValue("decision"))
	tier := myucore.Tier(strings.TrimSpace(r.FormValue("tier")))
	data := u.basePage(r.Context(), sess, "connections", "Connections & Trust")
	k, err := u.srv.Store.ResolveKnock(r.Context(), id, decision, tier, nil)
	if err != nil {
		data.Error = err.Error()
	} else {
		if decision == "approved" && k.Endpoint != "" {
			go func() {
				_ = u.srv.SendSignedInteract(context.Background(), k.Endpoint, myucore.InteractRequest{
					Type:   "ping",
					Reason: "trust_changed",
				})
			}()
		}
		u.srv.PublishEvent("peer_changed", fmt.Sprintf("Knock from %s %s", k.Handle, decision), k.Handle, k.ID)
		data.Notice = fmt.Sprintf("Knock from %s marked %s.", k.Handle, decision)
	}
	u.populateConnections(r.Context(), &data)
	if isHTMX(r) {
		u.render(w, "connections_body", data)
		return
	}
	u.render(w, "layout", data)
}

func (u *UI) handleCreateInvite(w http.ResponseWriter, r *http.Request, _ store.BrowserSession) {
	_ = r.ParseForm()
	tier := myucore.Tier(strings.TrimSpace(r.FormValue("tier")))
	if tier == "" {
		tier = myucore.TierFriend
	}
	inv, err := u.srv.Store.CreateInvite(r.Context(), tier, nil, "", "")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err != nil {
		fmt.Fprintf(w, `<p style="color:var(--red)">%s</p>`, template.HTMLEscapeString(err.Error()))
		return
	}
	cfg := u.srv.Store.Config()
	baseURL := strings.TrimSuffix(strings.TrimSuffix(cfg.Endpoint, "/"), "/myu")
	if baseURL == "" {
		baseURL = "https://" + cfg.Handle
	}
	link := fmt.Sprintf("%s/?invite=%s", baseURL, url.QueryEscape(inv.Token))
	fmt.Fprintf(w, `<div class="diff-box" style="margin-top:10px">Shareable HTTPS Invite (%s tier):
%s</div>`, template.HTMLEscapeString(string(inv.Tier)), template.HTMLEscapeString(link))
}

func (u *UI) handleRevokeGrant(w http.ResponseWriter, r *http.Request, sess store.BrowserSession) {
	_ = r.ParseForm()
	id := strings.TrimSpace(r.FormValue("id"))
	data := u.basePage(r.Context(), sess, "connections", "Connections & Trust")
	if err := u.srv.Store.DeleteGrant(r.Context(), id); err != nil {
		data.Error = err.Error()
	} else {
		data.Notice = "Revoked scoped read grant."
	}
	u.populateConnections(r.Context(), &data)
	if isHTMX(r) {
		u.render(w, "connections_body", data)
		return
	}
	u.render(w, "layout", data)
}

func (u *UI) handleAttestPeer(w http.ResponseWriter, r *http.Request, sess store.BrowserSession) {
	_ = r.ParseForm()
	handle := strings.TrimSpace(r.FormValue("handle"))
	rootKey := strings.TrimSpace(r.FormValue("rootKey"))
	endpoint := strings.TrimSpace(r.FormValue("endpoint"))
	data := u.basePage(r.Context(), sess, "connections", "Connections & Trust")
	_, delivered, err := u.srv.IssueHumanAttestation(r.Context(), handle, rootKey, endpoint, myucore.AttestMethodInPerson, true)
	if err != nil {
		data.Error = err.Error()
	} else if delivered {
		data.Notice = fmt.Sprintf("Signed in-person human attestation for %s and delivered it to their node.", handle)
	} else {
		data.Notice = fmt.Sprintf("Signed in-person human attestation for %s (could not push directly; they can import it manually).", handle)
	}
	u.populateConnections(r.Context(), &data)
	if isHTMX(r) {
		u.render(w, "connections_body", data)
		return
	}
	u.render(w, "layout", data)
}

func (u *UI) handleAddAttester(w http.ResponseWriter, r *http.Request, sess store.BrowserSession) {
	_ = r.ParseForm()
	handle := normalizeInputHandle(r.FormValue("handle"))
	label := strings.TrimSpace(r.FormValue("label"))
	data := u.basePage(r.Context(), sess, "connections", "Connections & Trust")
	if handle == "" {
		data.Error = "attester handle required"
	} else if m, err := u.srv.Resolver.Resolve(r.Context(), handle); err != nil {
		data.Error = fmt.Sprintf("resolve %s: %v", handle, err)
	} else {
		if label == "" {
			label = m.DisplayName
		}
		if err := u.srv.Store.UpsertTrustedAttester(r.Context(), store.TrustedAttester{
			RootKey: m.RootKey,
			Handle:  m.Handle,
			Label:   label,
			Claims:  []string{myucore.ClaimHuman},
		}); err != nil {
			data.Error = err.Error()
		} else {
			data.Notice = fmt.Sprintf("Added %s as a Trusted Attester for human claims.", m.Handle)
		}
	}
	u.populateConnections(r.Context(), &data)
	if isHTMX(r) {
		u.render(w, "connections_body", data)
		return
	}
	u.render(w, "layout", data)
}

func (u *UI) handleRemoveAttester(w http.ResponseWriter, r *http.Request, sess store.BrowserSession) {
	_ = r.ParseForm()
	rk := strings.TrimSpace(r.FormValue("rootKey"))
	data := u.basePage(r.Context(), sess, "connections", "Connections & Trust")
	if err := u.srv.Store.DeleteTrustedAttester(r.Context(), rk); err != nil {
		data.Error = err.Error()
	} else {
		data.Notice = "Removed Trusted Attester."
	}
	u.populateConnections(r.Context(), &data)
	if isHTMX(r) {
		u.render(w, "connections_body", data)
		return
	}
	u.render(w, "layout", data)
}

// --- Updates ---

func (u *UI) handleUpdates(w http.ResponseWriter, r *http.Request, sess store.BrowserSession) {
	data := u.basePage(r.Context(), sess, "updates", "Updates & Pings")
	data.Updates, _ = u.srv.Store.ListUpdates(r.Context(), 50)
	if isHTMX(r) {
		u.render(w, "updates_body", data)
		return
	}
	u.render(w, "layout", data)
}

// --- Settings (Passkeys, Sessions & Scoped Keys) ---

func (u *UI) populateSettings(ctx context.Context, data *PageData) {
	cfg := u.srv.Store.Config()
	data.NodeKind = myucore.NormalizeNodeKind(cfg.Kind)
	data.Attestations = cfg.Attestations
	summary := u.srv.Store.EvaluateHumanAttestations(ctx, cfg.RootKey, cfg.Attestations, time.Now().UTC())
	data.SelfAttestedHuman = summary.SelfAttested
	data.Passkeys, _ = u.srv.Store.ListPasskeys(ctx)
	data.Sessions, _ = u.srv.Store.ListSessions(ctx)
	data.DeviceKeys = cfg.DeviceKeys
}

func (u *UI) handleSettings(w http.ResponseWriter, r *http.Request, sess store.BrowserSession) {
	data := u.basePage(r.Context(), sess, "settings", "Passkeys & Keys")
	u.populateSettings(r.Context(), &data)
	if isHTMX(r) {
		u.render(w, "settings_body", data)
		return
	}
	u.render(w, "layout", data)
}

func (u *UI) handleSelfAttest(w http.ResponseWriter, r *http.Request, sess store.BrowserSession) {
	_ = r.ParseForm()
	enable := r.FormValue("enabled") == "1" || strings.EqualFold(r.FormValue("enabled"), "true")
	data := u.basePage(r.Context(), sess, "settings", "Passkeys & Keys")
	if _, err := u.srv.ToggleSelfHumanAttestation(enable); err != nil {
		data.Error = err.Error()
	} else if enable {
		data.Notice = "Published self-signed human attestation on your manifest."
	} else {
		data.Notice = "Removed self-signed human attestation."
	}
	u.populateSettings(r.Context(), &data)
	if isHTMX(r) {
		u.render(w, "settings_body", data)
		return
	}
	u.render(w, "layout", data)
}

func (u *UI) handleRemoveAttestation(w http.ResponseWriter, r *http.Request, sess store.BrowserSession) {
	_ = r.ParseForm()
	issuer := strings.TrimSpace(r.FormValue("issuerRootKey"))
	claim := strings.TrimSpace(r.FormValue("claim"))
	data := u.basePage(r.Context(), sess, "settings", "Passkeys & Keys")
	if err := u.srv.RemoveAttestation(issuer, claim); err != nil {
		data.Error = err.Error()
	} else {
		data.Notice = "Removed attestation from your manifest."
	}
	u.populateSettings(r.Context(), &data)
	if isHTMX(r) {
		u.render(w, "settings_body", data)
		return
	}
	u.render(w, "layout", data)
}

func (u *UI) handleRevokePasskey(w http.ResponseWriter, r *http.Request, sess store.BrowserSession) {
	_ = r.ParseForm()
	id := strings.TrimSpace(r.FormValue("id"))
	data := u.basePage(r.Context(), sess, "settings", "Passkeys & Keys")
	if err := u.srv.Store.DeletePasskey(r.Context(), id); err != nil {
		data.Error = err.Error()
	} else {
		data.Notice = "Revoked passkey " + id
	}
	u.populateSettings(r.Context(), &data)
	if isHTMX(r) {
		u.render(w, "settings_body", data)
		return
	}
	u.render(w, "layout", data)
}

func (u *UI) handleRevokeSession(w http.ResponseWriter, r *http.Request, sess store.BrowserSession) {
	_ = r.ParseForm()
	id := strings.TrimSpace(r.FormValue("id"))
	data := u.basePage(r.Context(), sess, "settings", "Passkeys & Keys")
	if err := u.srv.Store.DeleteSession(r.Context(), id); err != nil {
		data.Error = err.Error()
	} else {
		u.mu.Lock()
		delete(u.allowedOrigins, id)
		u.mu.Unlock()
		data.Notice = "Revoked browser session " + id
	}
	if id == sess.ID {
		w.Header().Set("HX-Redirect", "/app/login")
		http.Redirect(w, r, "/app/login", http.StatusSeeOther)
		return
	}
	u.populateSettings(r.Context(), &data)
	if isHTMX(r) {
		u.render(w, "settings_body", data)
		return
	}
	u.render(w, "layout", data)
}

func (u *UI) handleEnrollDevice(w http.ResponseWriter, r *http.Request, sess store.BrowserSession) {
	_ = r.ParseForm()
	keyID := strings.TrimSpace(r.FormValue("keyId"))
	pubKey := strings.TrimSpace(r.FormValue("publicKey"))
	scopes, scopeErr := myucore.ValidateScopes(r.PostForm["scopes"])
	data := u.basePage(r.Context(), sess, "settings", "Passkeys & Keys")
	if keyID == "" || pubKey == "" {
		data.Error = "keyId and publicKey are required"
	} else if scopeErr != nil {
		data.Error = scopeErr.Error()
	} else if _, err := myucore.DecodePublicKey(pubKey); err != nil {
		data.Error = "invalid ed25519 public key: " + err.Error()
	} else {
		err := u.srv.Store.UpdateConfig(func(cfg *store.NodeConfig) error {
			rootPriv, err := cfg.RootPrivateKey()
			if err != nil {
				return err
			}
			dk := myucore.DeviceKey{
				KeyID:     keyID,
				PublicKey: pubKey,
				CreatedAt: time.Now().UTC().Format(time.RFC3339),
				Scopes:    scopes,
			}
			myucore.SignDeviceCert(rootPriv, &dk)
			replaced := false
			for i := range cfg.DeviceKeys {
				if cfg.DeviceKeys[i].KeyID == dk.KeyID {
					cfg.DeviceKeys[i] = dk
					replaced = true
					break
				}
			}
			if !replaced {
				cfg.DeviceKeys = append(cfg.DeviceKeys, dk)
			}
			return nil
		})
		if err != nil {
			data.Error = err.Error()
		} else {
			data.Notice = fmt.Sprintf("Enrolled scoped key %s.", keyID)
		}
	}
	u.populateSettings(r.Context(), &data)
	if isHTMX(r) {
		u.render(w, "settings_body", data)
		return
	}
	u.render(w, "layout", data)
}

func (u *UI) handleRevokeDevice(w http.ResponseWriter, r *http.Request, sess store.BrowserSession) {
	_ = r.ParseForm()
	keyID := strings.TrimSpace(r.FormValue("keyId"))
	data := u.basePage(r.Context(), sess, "settings", "Passkeys & Keys")
	if keyID == "node-1" {
		data.Error = "cannot revoke primary Home Node server key node-1"
	} else {
		err := u.srv.Store.UpdateConfig(func(cfg *store.NodeConfig) error {
			out := make([]myucore.DeviceKey, 0, len(cfg.DeviceKeys))
			found := false
			for _, dk := range cfg.DeviceKeys {
				if dk.KeyID == keyID {
					found = true
					continue
				}
				out = append(out, dk)
			}
			if !found {
				return fmt.Errorf("device key %q not found", keyID)
			}
			cfg.DeviceKeys = out
			return nil
		})
		if err != nil {
			data.Error = err.Error()
		} else {
			data.Notice = "Revoked device key " + keyID
		}
	}
	u.populateSettings(r.Context(), &data)
	if isHTMX(r) {
		u.render(w, "settings_body", data)
		return
	}
	u.render(w, "layout", data)
}

// --- Steward Drawer ---

func (u *UI) handleStewardProposals(w http.ResponseWriter, r *http.Request, _ store.BrowserSession) {
	allProps, _ := u.srv.Store.ListProposals(r.Context())
	var pending []store.StewardProposal
	for _, p := range allProps {
		if p.Status == "pending" {
			pending = append(pending, p)
		}
	}
	u.render(w, "steward_proposals", pending)
}

func (u *UI) stewardPanel(w http.ResponseWriter, r *http.Request, notice, problem string) {
	if u.srv.Steward == nil {
		http.Error(w, "Steward unavailable", 503)
		return
	}
	panel := u.srv.Steward.Panel(r.Context())
	props, _ := u.srv.Store.ListProposals(r.Context())
	var pending []store.StewardProposal
	for _, p := range props {
		if p.Status == "pending" {
			pending = append(pending, p)
		}
	}
	u.render(w, "steward_panel", map[string]any{"Panel": panel, "Notice": notice, "Error": problem, "Pending": pending})
}

func (u *UI) handleStewardChat(w http.ResponseWriter, r *http.Request, _ store.BrowserSession) {
	if u.srv.Steward == nil {
		http.Error(w, "Steward unavailable", 503)
		return
	}
	prompt := strings.TrimSpace(r.PostFormValue("prompt"))
	intent := r.PostFormValue("intent")
	payload := map[string]any{"prompt": prompt, "intent": intent, "noContext": r.PostFormValue("context") != "on", "document": strings.TrimSpace(r.PostFormValue("document"))}
	if intent == "draft_private" || intent == "propose_publish" {
		if prompt == "" {
			u.stewardPanel(w, r, "", "Enter the text you want to save or publish.")
			return
		}
		id, err := myucore.RandomToken(9)
		if err != nil {
			u.stewardPanel(w, r, "", "Could not create document ID.")
			return
		}
		if intent == "draft_private" {
			payload["args"] = map[string]string{"path": "/private/steward-" + id + ".md", "body": prompt}
		} else {
			payload["args"] = map[string]string{"path": "/posts/steward-" + id + ".md", "body": prompt, "minTier": "public"}
		}
	}
	raw, _ := json.Marshal(payload)
	req, _ := http.NewRequestWithContext(r.Context(), "POST", "/owner/steward/chat", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	u.srv.Steward.HandleChat(rec, req)
	var resp struct {
		Error                         string
		RequiresApproval, AutoApplied bool
		Doc                           myucore.Doc
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || rec.Code >= 300 {
		if resp.Error == "" {
			resp.Error = "The Steward could not complete the request."
		}
		u.stewardPanel(w, r, "", resp.Error)
		return
	}
	if intent != "clear_history" && intent != "summarize_knocks" {
		w.Header().Set("X-Steward-Sent", "true")
	}
	notice := ""
	if resp.RequiresApproval {
		w.Header().Set("HX-Trigger", "myu:proposals")
	}
	if resp.AutoApplied {
		w.Header().Set("HX-Trigger", "myu:docs")
		if resp.Doc.Path != "" {
			notice = "Saved privately at " + resp.Doc.Path
		}
	}
	u.stewardPanel(w, r, notice, "")
}

func (u *UI) handleStewardDecide(w http.ResponseWriter, r *http.Request, _ store.BrowserSession) {
	id := strings.TrimSpace(r.PostFormValue("id"))
	decision := r.PostFormValue("decision")
	if u.srv.Steward == nil || id == "" {
		http.Error(w, "Missing proposal", 400)
		return
	}
	raw, _ := json.Marshal(map[string]string{"decision": decision})
	req, _ := http.NewRequestWithContext(r.Context(), "POST", "/owner/steward/proposals/", bytes.NewReader(raw))
	req.SetPathValue("id", id)
	rec := httptest.NewRecorder()
	u.srv.Steward.HandleDecideProposal(rec, req)
	if rec.Code >= 300 {
		u.stewardPanel(w, r, "", "Could not apply that decision. Review the current proposals and node settings.")
		return
	}
	notice := "Proposal rejected."
	if decision == "approved" {
		notice = "Approved and applied."
	}
	u.stewardPanel(w, r, notice, "")
}

// --- Sandbox CSP & External Origin Helpers ---

func (u *UI) getAllowedOrigins(sessionID, rootKey string) []string {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if m := u.allowedOrigins[sessionID]; m != nil {
		return append([]string(nil), m[rootKey]...)
	}
	return nil
}

func validateHTTPSOrigin(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Host == "" {
		return ""
	}
	return "https://" + strings.ToLower(parsed.Host)
}

func collectExternalOrigins(v myucore.ViewResponse) []string {
	seen := map[string]struct{}{}
	var out []string
	add := func(list []string) {
		for _, raw := range list {
			if o := validateHTTPSOrigin(raw); o != "" {
				if _, ok := seen[o]; !ok {
					seen[o] = struct{}{}
					out = append(out, o)
				}
			}
		}
	}
	add(v.ExternalOrigins)
	for _, b := range v.Blocks {
		add(b.ExternalOrigins)
	}
	return out
}

func containsAll(have, want []string) bool {
	set := make(map[string]struct{}, len(have))
	for _, h := range have {
		set[h] = struct{}{}
	}
	for _, w := range want {
		if _, ok := set[w]; !ok {
			return false
		}
	}
	return true
}

func buildSandboxCSP(allowedOrigins []string) string {
	var extras []string
	seen := map[string]struct{}{}
	for _, raw := range allowedOrigins {
		if o := validateHTTPSOrigin(raw); o != "" {
			if _, ok := seen[o]; !ok {
				seen[o] = struct{}{}
				extras = append(extras, o)
			}
		}
	}
	if len(extras) == 0 {
		return "default-src 'none'; connect-src 'none'; img-src blob: data:; media-src blob: data:; font-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'"
	}
	extraStr := strings.Join(extras, " ")
	return fmt.Sprintf("default-src 'none'; connect-src 'none'; img-src blob: data: %s; media-src blob: data: %s; font-src data: %s; style-src 'unsafe-inline' %s; script-src 'unsafe-inline' %s; frame-src %s",
		extraStr, extraStr, extraStr, extraStr, extraStr, extraStr)
}

func wrapSandboxedHTML(rawHTML string, allowedOrigins []string) string {
	csp := strings.ReplaceAll(buildSandboxCSP(allowedOrigins), `"`, "&quot;")
	meta := `<meta http-equiv="Content-Security-Policy" content="` + csp + `">`
	cleaned := reBaseTag.ReplaceAllString(reCSPMeta.ReplaceAllString(rawHTML, ""), "")
	if loc := reHeadTag.FindStringIndex(cleaned); loc != nil {
		return cleaned[:loc[1]] + meta + cleaned[loc[1]:]
	}
	if loc := reHTMLTag.FindStringIndex(cleaned); loc != nil {
		return cleaned[:loc[1]] + "<head>" + meta + "</head>" + cleaned[loc[1]:]
	}
	return "<!doctype html><html><head>" + meta + "</head><body>" + cleaned + "</body></html>"
}
