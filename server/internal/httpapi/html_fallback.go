package httpapi

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"myu/server/internal/myucore"
)

var publicFallbackTmpl = template.Must(template.New("public").Parse(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{{.View.Title}} — myu</title>
  <style>
    :root {
      --bg: #0f1115;
      --surface: #171a21;
      --border: #2a3140;
      --text: #e6ebf5;
      --muted: #98a3b8;
      --accent: {{if .View.Theme.Accent}}{{.View.Theme.Accent}}{{else}}#34d399{{end}};
    }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); line-height: 1.6; }
    .topbar { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; padding: 12px 24px; background: var(--surface); border-bottom: 1px solid var(--border); font-size: 14px; }
    .pill { display: inline-block; padding: 2px 10px; border-radius: 999px; background: rgba(52,211,153,0.14); color: var(--accent); font-weight: 600; font-size: 12px; }
    .open-btn { background: var(--accent); color: #0b1110; text-decoration: none; font-weight: 600; padding: 6px 14px; border-radius: 8px; border: none; cursor: pointer; font-size: 13px; }
    main { max-width: 780px; margin: 36px auto; padding: 0 20px 60px; }
    .hero { margin-bottom: 28px; padding-bottom: 20px; border-bottom: 1px solid var(--border); }
    .hero h1 { margin: 0 0 6px; font-size: 32px; }
    .hero p { margin: 0; color: var(--muted); }
    .card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 18px 20px; margin-bottom: 16px; }
    .card-accent { border-color: var(--accent); }
    .card h3 { margin: 0 0 8px; font-size: 18px; }
    .muted { color: var(--muted); font-size: 13px; }
    pre { white-space: pre-wrap; font-family: inherit; margin: 0; }
    ul.links { list-style: none; padding: 0; margin: 0; }
    ul.links li { padding: 8px 0; border-bottom: 1px solid var(--border); }
    ul.links li:last-child { border-bottom: none; }
    a { color: var(--accent); }
    .handoff { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }
    .handoff input { flex: 1 1 220px; background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; font-size: 14px; }
  </style>
</head>
<body>
  <header class="topbar">
    <div>
      <strong>{{.Handle}}</strong>
      <span class="pill">{{.Kind}}</span>
      <span class="muted"> · Public Preview</span>
    </div>
    {{if .Browser}}<a class="open-btn" href="/app/{{if .Invite}}?visit={{.Handle}}&amp;invite={{.Invite}}{{end}}">Open myu Browser</a>{{end}}
  </header>
  <main>
    {{if .Invite}}
      <section class="card card-accent">
        <h3>You've been invited to connect with {{.Handle}}</h3>
        <p class="muted">Enter your own myu Home Node handle to open this node and claim your one-time invite securely:</p>
        <form class="handoff" method="GET" action="/open">
          <input type="hidden" name="visit" value="{{.Handle}}" />
          <input type="hidden" name="invite" value="{{.Invite}}" />
          <input type="text" name="home" placeholder="your-node.example.com" required autocomplete="off" />
          <button type="submit" class="open-btn">Open in my Home Node</button>
        </form>
      </section>
    {{end}}
    {{range .View.Blocks}}
      {{if eq .Type "Hero"}}
        <section class="hero">
          <h1>{{.Heading}}</h1>
          {{if .Subtitle}}<p>{{.Subtitle}}</p>{{end}}
        </section>
      {{else if eq .Type "Markdown"}}
        <article class="card"><pre>{{.Body}}</pre></article>
      {{else if eq .Type "Card"}}
        <article class="card">
          {{if .Heading}}<h3>{{.Heading}}</h3>{{end}}
          <pre>{{.Body}}</pre>
        </article>
      {{else if eq .Type "Feed"}}
        <section>
          {{range .Items}}
            <article class="card">
              <div class="muted">{{.Path}} · rev {{.Rev}}</div>
              <pre>{{.Body}}</pre>
            </article>
          {{end}}
        </section>
      {{else if eq .Type "NodeLinks"}}
        {{if .Links}}
          <section class="card">
            <h3>Recommended Nodes</h3>
            <ul class="links">
              {{range .Links}}
                <li>
                  <a href="/app/?visit={{.Handle}}"><strong>{{.Handle}}</strong></a>
                  <span class="muted">({{.Kind}})</span>
                  {{if .Note}} — {{.Note}}{{end}}
                </li>
              {{end}}
            </ul>
          </section>
        {{end}}
      {{else if eq .Type "Widget"}}
        <section class="card">
          <div class="muted">Interactive sandbox widget — open in the <strong>myu</strong> browser to interact.</div>
        </section>
      {{end}}
    {{end}}
    {{if not .Invite}}
      <section class="card">
        <div class="muted">Have your own myu Home Node? Open <strong>{{.Handle}}</strong> from your node to identify, knock, or interact:</div>
        <form class="handoff" method="GET" action="/open">
          <input type="hidden" name="visit" value="{{.Handle}}" />
          <input type="text" name="home" placeholder="your-node.example.com" required autocomplete="off" />
          <button type="submit" class="open-btn">Open in my Home Node</button>
        </form>
      </section>
    {{end}}
  </main>
</body>
</html>
`))

func (s *Server) handlePublicHTML(w http.ResponseWriter, r *http.Request) {
	s.renderPublicHTML(w, r, true)
}

func (s *Server) renderPublicHTML(w http.ResponseWriter, r *http.Request, browser bool) {
	anon := myucore.Visitor{Tier: myucore.TierPublic, Anonymous: true}
	view, err := s.buildFilteredView(r.Context(), "/", anon, time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to render public view")
		return
	}
	cfg := s.Store.Config()
	invite := strings.TrimSpace(r.URL.Query().Get("invite"))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self';")
	_ = publicFallbackTmpl.Execute(w, map[string]any{
		"Browser": browser,
		"Handle":  cfg.Handle,
		"Kind":    cfg.Kind,
		"View":    view,
		"Invite":  invite,
	})
}

// handleOpenInHomeNode validates a visitor's Home Node handle and redirects to its /app/ deep link.
// This keeps GET / 100% JS-free (default-src 'none') while enabling 1-click cross-node & invite handoff.
func (s *Server) handleOpenInHomeNode(w http.ResponseWriter, r *http.Request) {
	cfg := s.Store.Config()
	rawHome := strings.TrimSpace(r.URL.Query().Get("home"))
	if rawHome == "" {
		http.Redirect(w, r, "/app/", http.StatusFound)
		return
	}
	parsedHome, err := myucore.ParseHandle(rawHome, cfg.AllowLocalHTTP)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid Home Node handle")
		return
	}
	rawVisit := strings.TrimSpace(r.URL.Query().Get("visit"))
	if rawVisit == "" {
		rawVisit = cfg.Handle
	}
	parsedVisit, err := myucore.ParseHandle(rawVisit, cfg.AllowLocalHTTP)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid target handle")
		return
	}
	q := url.Values{}
	q.Set("visit", parsedVisit.Normalized)
	if inv := strings.TrimSpace(r.URL.Query().Get("invite")); inv != "" {
		q.Set("invite", inv)
	}
	scheme := "https"
	if cfg.AllowLocalHTTP && (strings.HasPrefix(parsedHome.Host, "localhost") || strings.HasPrefix(parsedHome.Host, "127.0.0.1") || strings.HasPrefix(parsedHome.Host, "[::1]")) {
		scheme = "http"
	}
	dest := fmt.Sprintf("%s://%s/app/?%s", scheme, parsedHome.Host, q.Encode())
	http.Redirect(w, r, dest, http.StatusFound)
}
