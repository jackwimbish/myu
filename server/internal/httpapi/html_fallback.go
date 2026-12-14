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
  <link rel="stylesheet" href="/assets/myu/base.css">
  <link rel="icon" href="/assets/myu/mark.svg">
</head>
<body class="public">
  <header class="public-header">
    <a class="brand" href="/"><img src="/assets/myu/mark.svg" alt="" width="39" height="39">myu</a>
    {{if .Browser}}<a class="btn" href="/app/{{if .Invite}}?visit={{.Handle}}&amp;invite={{.Invite}}{{end}}">Open myu Browser ↗</a>{{end}}
  </header>
  <main>
    <section class="landscape">
      <small>{{.Kind}} · Public preview</small>
      <h1>{{.Name}}</h1>
      <strong>{{.Handle}}</strong>
    </section>
    <div class="public-content">
    {{if .Invite}}
      <section class="card">
        <h3>You've been invited to connect with {{.Handle}}</h3>
        <p class="muted">Enter your Home Node handle to review your one-time invite.</p>
        <form class="handoff" method="GET" action="/open">
          <input type="hidden" name="visit" value="{{.Handle}}" />
          <input type="hidden" name="invite" value="{{.Invite}}" />
          <input class="input" type="text" aria-label="Your Home Node handle" name="home" placeholder="your-node.example.com" required autocomplete="off" />
          <button type="submit" class="btn btn-primary">Open in my Home Node</button>
        </form>
      </section>
    {{end}}
    {{range .View.Blocks}}
      {{if eq .Type "Hero"}}
        {{if or (ne .Heading $.Name) .Subtitle}}
          <section class="intro">
            {{if ne .Heading $.Name}}<h2>{{.Heading}}</h2>{{end}}
            {{if .Subtitle}}<p>{{.Subtitle}}</p>{{end}}
          </section>
        {{end}}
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
        <h3>Connect through myu</h3>
        <p class="muted">Enter your Home Node handle to visit {{.Handle}} and send a knock.</p>
        <form class="handoff" method="GET" action="/open">
          <input type="hidden" name="visit" value="{{.Handle}}" />
          <input class="input" type="text" aria-label="Your Home Node handle" name="home" placeholder="your-node.example.com" required autocomplete="off" />
          <button type="submit" class="btn btn-primary">Open in my Home Node</button>
        </form>
      </section>
    {{end}}
    </div>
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
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self';")
	_ = publicFallbackTmpl.Execute(w, map[string]any{
		"Browser": browser,
		"Name":    cfg.DisplayName,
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
