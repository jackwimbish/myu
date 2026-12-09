package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// OwnerEvent is a live Server-Sent Event pushed over GET /owner/events to connected /app/ browser tabs.
type OwnerEvent struct {
	Type      string `json:"type"` // knock | message | ping | proposal | peer_changed | doc_changed
	Summary   string `json:"summary"`
	Actor     string `json:"actor,omitempty"`
	RefID     string `json:"refId,omitempty"`
	Timestamp string `json:"timestamp"`
}

// EventBroker fans out live OwnerEvents to active SSE subscribers without ever blocking callers.
type EventBroker struct {
	mu   sync.RWMutex
	subs map[chan OwnerEvent]struct{}
}

func NewEventBroker() *EventBroker {
	return &EventBroker{
		subs: make(map[chan OwnerEvent]struct{}),
	}
}

func (b *EventBroker) Subscribe() (ch chan OwnerEvent, unsubscribe func()) {
	ch = make(chan OwnerEvent, 32)
	b.mu.Lock()
	b.subs[ch] = struct{}{}
	b.mu.Unlock()
	return ch, func() {
		b.mu.Lock()
		if _, ok := b.subs[ch]; ok {
			delete(b.subs, ch)
			close(ch)
		}
		b.mu.Unlock()
	}
}

func (b *EventBroker) Publish(ev OwnerEvent) {
	if b == nil {
		return
	}
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	for ch := range b.subs {
		select {
		case ch <- ev:
		default:
			// Drop if subscriber buffer is full so slow clients never stall server handlers.
		}
	}
}

// PublishEvent emits a live OwnerEvent to all connected browser sessions on this Home Node.
func (s *Server) PublishEvent(eventType, summary, actor, refID string) {
	if s.Events == nil {
		return
	}
	s.Events.Publish(OwnerEvent{
		Type:      eventType,
		Summary:   summary,
		Actor:     actor,
		RefID:     refID,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})
}

// handleOwnerEvents streams real-time Server-Sent Events (knocks, DMs, peer pings, Steward proposals)
// to authenticated /app/ tabs over a single persistent HTTP connection.
func (s *Server) handleOwnerEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	ch, unsub := s.Events.Subscribe()
	defer unsub()

	// Send immediate ready event so clients know the stream is live.
	_, _ = fmt.Fprintf(w, "event: ready\ndata: {\"status\":\"connected\"}\n\n")
	flusher.Flush()

	keepalive := time.NewTicker(25 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev, open := <-ch:
			if !open {
				return
			}
			raw, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, string(raw))
			flusher.Flush()
		case <-keepalive.C:
			_, _ = fmt.Fprint(w, ": keepalive\n\n")
			flusher.Flush()
		}
	}
}
