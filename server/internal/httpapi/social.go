package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"

	"myu/server/internal/myucore"
)

// Social devices can act on a pending introduction but cannot assign circles
// or elevated tiers. They never receive general document write access.
func (s *Server) handleSocialKnock(w http.ResponseWriter, r *http.Request) {
	var req struct{ Decision string }
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req) != nil || (req.Decision != "approved" && req.Decision != "ignored") {
		writeError(w, 400, "expected approved or ignored")
		return
	}
	s.resolveKnock(w, r, r.PathValue("id"), req.Decision, myucore.TierKnown, nil)
}

func (s *Server) handleSocialReply(w http.ResponseWriter, r *http.Request) {
	var req struct{ ThreadID, RootKey, Text string }
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req) != nil || len(req.Text) > 4096 {
		writeError(w, 400, "invalid reply")
		return
	}
	p, ok, err := s.Store.GetPeer(r.Context(), req.RootKey)
	if err != nil || !ok || p.Tier == myucore.TierPublic || s.ReplyLocal(r.Context(), req.ThreadID, req.RootKey, req.Text) != nil {
		writeError(w, 403, "thread unavailable")
		return
	}
	writeJSON(w, 200, map[string]bool{"sent": true})
}

func (s *Server) handleSocialNote(w http.ResponseWriter, r *http.Request) {
	var req struct{ Text string }
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req) != nil || strings.TrimSpace(req.Text) == "" || len(req.Text) > 2048 {
		writeError(w, 400, "invalid note")
		return
	}
	doc, err := s.Store.PutDoc(r.Context(), "/posts/social.md", "text/plain", nil, req.Text, &myucore.ACLRule{MinTier: myucore.TierKnown})
	if err != nil {
		writeError(w, 500, "could not save note")
		return
	}
	s.NotifySubscribers(r.Context(), doc.Path, "updated")
	s.PublishEvent("doc_changed", "Updated "+doc.Path, s.Store.Config().Handle, doc.Path)
	writeJSON(w, 200, map[string]int64{"rev": doc.Rev})
}
