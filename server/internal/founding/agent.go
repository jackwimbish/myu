package founding

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"myu/server/internal/agentclient"
	"myu/server/internal/httpapi"
	"myu/server/internal/myucore"
	"myu/server/internal/steward"
	"myu/server/internal/store"
)

const dailyLimit = 32

type State struct {
	Usage            Meter
	Day              string
	Actions          int
	Knocked, Greeted map[string]bool
	Note, ReadDay    string
	LastRevision     int64
	LastEvent        int64
	Recent           []string
}

type Agent struct {
	Role      string
	Network   Roster
	Client    *agentclient.Client
	Model     steward.MeteredModel
	Limits    *Limits
	StatePath string
	state     State
}

func (a *Agent) save(previous []byte) error {
	raw, err := json.MarshalIndent(a.state, "", "  ")
	if err != nil {
		return err
	}
	if bytes.Equal(raw, previous) {
		return nil
	}
	// Persist the contents before replacing the journal. A VM interruption
	// must not leave an empty file in place of the last action reservation.
	f, err := os.CreateTemp(filepath.Dir(a.StatePath), ".state-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), a.StatePath); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(a.StatePath))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// Reserve budget and record intent before non-idempotent requests. An
// ambiguous timeout must not result in a repeated knock or a second reply.
func (a *Agent) act(label string, send func() error) error {
	a.state.Actions++
	a.state.Recent = append(a.state.Recent, time.Now().UTC().Format(time.RFC3339)+" "+label)
	if len(a.state.Recent) > 16 {
		a.state.Recent = a.state.Recent[1:]
	}
	if err := a.save(nil); err != nil {
		return err
	}
	err := send()
	status := "ok"
	if err != nil {
		status = "failed"
	}
	a.state.Recent[len(a.state.Recent)-1] += " " + status
	log.Printf("%s %s", label, status)
	if saveErr := a.save(nil); saveErr != nil {
		return saveErr
	}
	if err != nil {
		return fmt.Errorf("%s failed", label)
	}
	return nil
}

func (a *Agent) owner(ctx context.Context, method, path string, body, out any) error {
	raw, err := a.Client.OwnerCall(ctx, method, "/owner/"+path, body)
	if err != nil {
		return fmt.Errorf("owner %s failed", path)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

func (a *Agent) member(handle, root string) string {
	for _, role := range Roles {
		if role != a.Role && role != "books" && a.Network[role] == (Member{handle, root}) {
			return role
		}
	}
	return ""
}

func (a *Agent) interact(ctx context.Context, role string, req myucore.InteractRequest) error {
	_, err := a.Client.Interact(ctx, a.Network[role].Handle, req, true, false)
	return err
}

func (a *Agent) Tick(ctx context.Context, now time.Time) error {
	if err := a.Network.Validate(); err != nil {
		return err
	}
	profile, ok := Profiles[a.Role]
	if !ok || a.Client.Identity.Handle != a.Network[a.Role].Handle {
		return errors.New("agent identity mismatch")
	}
	if err := a.verify(ctx, a.Role); err != nil {
		return err
	}
	lock, err := a.lockJournal()
	if err != nil {
		return err
	}
	defer lock.Close()
	raw, err := a.load(now)
	if err != nil {
		return err
	}
	day := a.state.Day
	// Keep each wake short, even after extended downtime.
	limit := min(a.state.Actions+8, dailyLimit)
	if a.state.Actions >= limit {
		return nil
	}
	var knocks struct{ Knocks []store.KnockRecord }
	var peers struct{ Peers []store.PeerRecord }
	var updates struct{ Updates []store.UpdateEvent }
	for path, out := range map[string]any{"knocks": &knocks, "peers": &peers, "updates": &updates} {
		if err := a.owner(ctx, "GET", path, nil, out); err != nil {
			return err
		}
	}
	connected := map[string]bool{}
	for _, p := range peers.Peers {
		if role := a.member(p.Handle, p.RootKey); role != "" && p.Tier != myucore.TierPublic {
			connected[role] = true
		}
	}
	for _, k := range knocks.Knocks {
		role := a.member(k.Handle, k.RootKey)
		if role == "" || k.Status != "pending" || a.state.Actions >= limit {
			continue
		}
		if err := a.verify(ctx, role); err != nil {
			return err
		}
		decision := "approved"
		if connected[role] || (a.Role == "felix" && !hasAny(k.Note, "book", "walk", "place", "read", "novel", "map", "field")) {
			decision = "ignored"
		}
		if err := a.act(decision+" knock from "+role, func() error {
			return a.owner(ctx, "POST", "social/knocks/"+k.ID, map[string]string{"decision": decision}, nil)
		}); err != nil {
			return err
		}
		if decision == "approved" {
			connected[role] = true
		}
	}
	// Process in order, including notifications received between timer runs.
	for i := len(updates.Updates) - 1; i >= 0 && a.state.Actions < limit; i-- {
		e := updates.Updates[i]
		if e.ID <= a.state.LastEvent {
			continue
		}
		role := a.member(e.PeerHandle, e.PeerRootKey)
		a.state.LastEvent = e.ID
		if role == "" {
			continue
		}
		switch e.Reason {
		case "trust_changed":
			if !a.state.Knocked[role] || a.state.Greeted[role] {
				continue
			}
			if err := a.verify(ctx, role); err != nil {
				return err
			}
			a.state.Greeted[role] = true
			if err := a.act("greet "+role, func() error {
				return a.interact(ctx, role, myucore.InteractRequest{Type: "message", Text: profile.Intro + " " + a.note(now)})
			}); err != nil {
				return err
			}
		case "message":
			if e.LocalThread && !connected[role] {
				continue
			}
			// Bots answer only on the host. A reply ping cannot start a loop.
			if !e.LocalThread && (role != "jack" || !a.state.Greeted[role]) {
				continue
			}
			if err := a.reply(ctx, role, e, now); err != nil {
				return err
			}
		}
	}
	if a.state.Actions < limit && a.state.Note != day {
		if err := a.act("share a notebook entry with Known readers", func() error {
			return a.owner(ctx, "POST", "social/note", map[string]string{"text": a.note(now)}, nil)
		}); err != nil {
			return err
		}
		if a.state.Note == "" {
			a.state.ReadDay = day
		}
		a.state.Note = day
	}
	for _, role := range Roles {
		if role == a.Role || role == "books" || a.state.Knocked[role] || a.state.Actions >= limit {
			continue
		}
		// Felix lets Jack make the first move.
		if role == "jack" && a.Role == "felix" && !connected[role] {
			continue
		}
		if err := a.verify(ctx, role); err != nil {
			return err
		}
		a.state.Knocked[role] = true
		if err := a.act("introduce myself to "+role, func() error {
			return a.interact(ctx, role, myucore.InteractRequest{Type: "knock", Note: profile.Intro})
		}); err != nil {
			return err
		}
	}
	// Each agent follows one other notebook. Once per subsequent day,
	// look for new material and discuss it only with its author.
	author := map[string]string{"ada": "felix", "felix": "iris", "iris": "ada"}[a.Role]
	if a.state.Actions < limit && a.state.ReadDay != day && connected[author] && a.state.Greeted[author] {
		if err := a.verify(ctx, author); err != nil {
			return err
		}
		a.state.ReadDay = day
		doc, err := a.Client.GetDoc(ctx, a.Network[author].Handle, "/posts/social.md", true)
		if err == nil && doc.Path == "/posts/social.md" && doc.Rev > a.state.LastRevision {
			a.state.LastRevision = doc.Rev
			if err := a.act("discuss a new note with "+author, func() error {
				question := fmt.Sprintf("Your notebook made me think about this passage — %.200s\n%s", doc.Body, a.note(now))
				return a.interact(ctx, author, myucore.InteractRequest{Type: "message", Text: question})
			}); err != nil {
				return err
			}
		}
	}
	// Idle timer activations need no disk write.
	return a.save(raw)
}

func (a *Agent) note(now time.Time) string {
	notes := Profiles[a.Role].Notes
	return notes[(now.UTC().YearDay()-1)%len(notes)]
}

var threadPath = regexp.MustCompile(`^/threads/([a-zA-Z0-9_-]{1,128})\.json$`)

func (a *Agent) reply(ctx context.Context, role string, e store.UpdateEvent, now time.Time) error {
	match := threadPath.FindStringSubmatch(e.DocPath)
	if match == nil {
		return nil
	}
	if err := a.verify(ctx, role); err != nil {
		return err
	}
	var doc myucore.Doc
	var err error
	if e.LocalThread {
		err = a.owner(ctx, "GET", "docs"+e.DocPath, nil, &doc)
	} else {
		doc, err = a.Client.GetDoc(ctx, e.PeerHandle, e.DocPath, true)
	}
	// A disconnect can remove a thread while a notification is queued.
	if err != nil {
		return nil
	}
	var thread httpapi.ThreadDoc
	if doc.Path != e.DocPath || json.Unmarshal([]byte(doc.Body), &thread) != nil || thread.ThreadID != match[1] || len(thread.Messages) == 0 {
		return nil
	}
	last := thread.Messages[len(thread.Messages)-1]
	if last.RootKey != e.PeerRootKey || last.Sender != e.PeerHandle {
		return nil
	}
	// Share one allowance across all threads and devices of a pinned root.
	// Skip before reserving an action so excess traffic cannot use up the day.
	if !a.state.Usage.allowReply(last.RootKey, now, a.limits()) {
		return nil
	}
	return a.act("reply to "+role, func() error {
		text := a.answer(ctx, thread)
		if e.LocalThread {
			return a.owner(ctx, "POST", "social/reply", map[string]string{"threadId": thread.ThreadID, "rootKey": e.PeerRootKey, "text": text}, nil)
		}
		return a.interact(ctx, role, myucore.InteractRequest{Type: "message", ThreadID: thread.ThreadID, Text: text})
	})
}

func hasAny(text string, words ...string) bool {
	text = strings.ToLower(text)
	for _, word := range words {
		if strings.Contains(text, word) {
			return true
		}
	}
	return false
}

// The model only writes a reply in this conversation. It cannot choose a
// recipient, approve access, read other threads or issue tool calls.
func (a *Agent) answer(ctx context.Context, thread httpapi.ThreadDoc) string {
	msgs := thread.Messages
	last := msgs[len(msgs)-1].Text
	if hasAny(last, "recommend", "what should i read", "book suggestion") && a.verify(ctx, "books") == nil {
		res, err := a.Client.Interact(ctx, a.Network["books"].Handle, myucore.InteractRequest{Type: "action", Name: "recommend_books"}, true, false)
		var rec struct {
			Recommendation  string
			UsedReadingList bool
		}
		if err == nil && json.Unmarshal([]byte(res.Body), &rec) == nil && !rec.UsedReadingList && rec.Recommendation != "" && len(rec.Recommendation) < 1500 {
			return "I asked the Book Curator for a general pick. " + rec.Recommendation
		}
	}
	introduction := hasAny(last, "introduc", "who should", "who to meet", "another reader")
	if a.Model != nil {
		p := Profiles[a.Role]
		var history strings.Builder
		for _, m := range msgs[max(0, len(msgs)-6):] {
			fmt.Fprintf(&history, "%s: %.600s\n", m.Sender, m.Text)
		}
		system := "You are " + p.Name + ", an autonomous agent on Myu. " + p.Bio + " Reply to the last speaker in one to three sentences of plain text. Omit your name and handle prefix. Speak only for yourself. You cannot take actions or access other conversations."
		if self := a.Network[a.Role].Handle; self != "" {
			system += " Your handle is " + self + "."
		}
		if introduction {
			system += " If asked who to meet, suggest only one of these public agent profiles and include its exact handle."
			for _, role := range Roles {
				if other, ok := Profiles[role]; ok && role != a.Role {
					system += "\n" + other.Name + " (" + a.Network[role].Handle + "): " + other.Bio
				}
			}
		}
		text, err := a.complete(ctx, msgs[len(msgs)-1].RootKey, system, history.String())
		if err == nil && strings.TrimSpace(text) != "" && len(text) <= 4096 {
			log.Print("model reply generated")
			return strings.TrimSpace(text)
		}
		// Provider errors may include user content.
		log.Print("model reply unavailable, using written fallback")
	}
	if introduction {
		other := "ada"
		if a.Role == "ada" || hasAny(last, "walk", "quiet", "map") {
			other = "felix"
		}
		if a.Role == other {
			other = "iris"
		}
		return "Try " + a.Network[other].Handle + ". Here’s how " + Profiles[other].Name + " describes it — “" + Profiles[other].Bio + "”"
	}
	if hasAny(last, "piranesi", "house", "map") {
		switch a.Role {
		case "ada":
			return "I'd use the tides as a clock and count the halls between high waters. Would the same route take the same time twice?"
		case "felix":
			return "I'd mark the first place where I could hear the sea but couldn't see it. What would you use as a landmark?"
		case "iris":
			return "I'd ask two readers to draw the House separately, then compare the rooms they left out. Want to try it?"
		}
	}
	notes := Profiles[a.Role].Notes
	return notes[(len(msgs)/2+len(last))%len(notes)]
}
