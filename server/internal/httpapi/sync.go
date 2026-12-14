package httpapi

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"myu/server/internal/myucore"
)

// Retain only paths and revisions disclosed in a particular listing. Comparing
// visible sets also catches ACL-only changes and grant expiry without writes.
type listingSnapshot struct {
	root, prefix string
	revisions    map[string]int64
}

// Losing a baseline is safe: require a fresh listing, never guess a tombstone.
type syncCache struct {
	mu        sync.Mutex
	salt      string
	snapshots map[string]listingSnapshot
	fifo      []string
	paths     int
}

func (c *syncCache) delta(root, prefix, cursor string, list *myucore.DocListResponse) bool {
	current := listingSnapshot{root, prefix, make(map[string]int64, len(list.Items))}
	for _, d := range list.Items {
		current.revisions[d.Path] = d.Rev
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.snapshots == nil {
		c.snapshots = make(map[string]listingSnapshot)
		c.salt = rand.Text()
	}
	if cursor != "" && cursor != "0" {
		old, ok := c.snapshots[cursor]
		if !ok || old.root != root || old.prefix != prefix {
			return false
		}
		changed := list.Items[:0]
		for _, d := range list.Items {
			if old.revisions[d.Path] != d.Rev {
				changed = append(changed, d)
			}
		}
		list.Items = changed
		for path := range old.revisions {
			if _, ok := current.revisions[path]; !ok {
				list.Deleted = append(list.Deleted, path)
			}
		}
		sort.Strings(list.Deleted)
	}
	// Repeated reads of an unchanged view reuse the same cursor. Changes
	// outside this audience must not advance the cursor or validator.
	raw, _ := json.Marshal([]any{c.salt, root, prefix, current.revisions})
	token := fmt.Sprintf("%x", sha256.Sum256(raw))
	if _, ok := c.snapshots[token]; !ok {
		for len(c.fifo) > 0 && (len(c.fifo) >= 256 || c.paths+len(current.revisions) > 100000) {
			first := c.fifo[0]
			c.fifo = c.fifo[1:]
			c.paths -= len(c.snapshots[first].revisions)
			delete(c.snapshots, first)
		}
		c.snapshots[token] = current
		c.paths += len(current.revisions)
		c.fifo = append(c.fifo, token)
	}
	list.NextCursor = token
	return true
}

func (s *Server) handleListDocs(w http.ResponseWriter, r *http.Request) {
	visitor, err := s.authenticateVisitor(r, nil)
	if err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	q := r.URL.Query()
	prefix := strings.TrimSpace(q.Get("prefix"))
	cursor := q.Get("cursor")
	body := q.Get("includeBody") == "true"
	result, err := s.Store.ListDocsForVisitor(r.Context(), visitor, prefix, body, time.Now().UTC())
	if err != nil {
		writeError(w, 500, "failed to list docs")
		return
	}
	if !s.syncState.delta(visitor.RootKey, prefix, cursor, &result) {
		writeError(w, http.StatusGone, "cursor unavailable; discard this listing and sync without a cursor")
		return
	}
	etag := fmt.Sprintf(`W/"%x"`, sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%t", result.NextCursor, cursor, body))))
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	writeJSON(w, http.StatusOK, result)
}
