package httpapi

import (
	"html/template"
	"net/http"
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
    .topbar { display: flex; justify-content: space-between; align-items: center; padding: 12px 24px; background: var(--surface); border-bottom: 1px solid var(--border); font-size: 14px; }
    .pill { display: inline-block; padding: 2px 10px; border-radius: 999px; background: rgba(52,211,153,0.14); color: var(--accent); font-weight: 600; font-size: 12px; }
    .open-btn { background: var(--accent); color: #0b1110; text-decoration: none; font-weight: 600; padding: 6px 14px; border-radius: 8px; }
    main { max-width: 780px; margin: 36px auto; padding: 0 20px 60px; }
    .hero { margin-bottom: 28px; padding-bottom: 20px; border-bottom: 1px solid var(--border); }
    .hero h1 { margin: 0 0 6px; font-size: 32px; }
    .hero p { margin: 0; color: var(--muted); }
    .card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 18px 20px; margin-bottom: 16px; }
    .card h3 { margin: 0 0 8px; font-size: 18px; }
    .muted { color: var(--muted); font-size: 13px; }
    pre { white-space: pre-wrap; font-family: inherit; margin: 0; }
    ul.links { list-style: none; padding: 0; margin: 0; }
    ul.links li { padding: 8px 0; border-bottom: 1px solid var(--border); }
    ul.links li:last-child { border-bottom: none; }
    a { color: var(--accent); }
  </style>
</head>
<body>
  <header class="topbar">
    <div>
      <strong>{{.Handle}}</strong>
      <span class="pill">{{.Kind}}</span>
      <span class="muted"> · Public Fallback Preview</span>
    </div>
    <a class="open-btn" href="myu://{{.Handle}}">Open in myu</a>
  </header>
  <main>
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
                  <a href="myu://{{.Handle}}"><strong>{{.Handle}}</strong></a>
                  <span class="muted">({{.Kind}})</span>
                  {{if .Note}} — {{.Note}}{{end}}
                </li>
              {{end}}
            </ul>
          </section>
        {{end}}
      {{else if eq .Type "Widget"}}
        <section class="card">
          <div class="muted">Interactive sandbox widget — open in the <strong>myu</strong> desktop browser to interact.</div>
        </section>
      {{end}}
    {{end}}
  </main>
</body>
</html>
`))

func (s *Server) handlePublicHTML(w http.ResponseWriter, r *http.Request) {
	anon := myucore.Visitor{Tier: myucore.TierPublic, Anonymous: true}
	view, err := s.buildFilteredView(r.Context(), "/", anon, time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to render public view")
		return
	}
	cfg := s.Store.Config()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:;")
	_ = publicFallbackTmpl.Execute(w, map[string]any{
		"Handle": cfg.Handle,
		"Kind":   cfg.Kind,
		"View":   view,
	})
}
