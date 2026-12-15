package founding

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"myu/server/internal/httpapi"
	"myu/server/internal/steward"
)

type testModel struct {
	system string
	prompt string
	err    error
}

func (m *testModel) CompleteWithUsage(_ context.Context, system, prompt string) (string, steward.Usage, error) {
	m.system = system
	m.prompt = prompt
	return "A short reply.", steward.Usage{Input: 100, Output: 40}, m.err
}

func TestModelIntroductionUsesPublicProfiles(t *testing.T) {
	model := &testModel{}
	a := Agent{Role: "iris", Model: model, StatePath: filepath.Join(t.TempDir(), "state.json"), Network: Roster{
		"iris": {Handle: "iris.dev"}, "ada": {Handle: "ada.dev"}, "felix": {Handle: "felix.dev", RootKey: "excluded-key"},
		"jack": {Handle: "jack.dev"},
	}}
	thread := httpapi.ThreadDoc{Messages: []httpapi.ThreadMessage{{Sender: "jack.dev", Text: "Who should I meet for a walk?"}}}
	a.answer(t.Context(), thread)
	if !strings.Contains(model.system, "felix.dev") || !strings.Contains(model.system, Profiles["felix"].Bio) || strings.Contains(model.system, "excluded-key") || strings.Contains(model.system, "jack.dev") {
		t.Fatal("expected only public agent profiles")
	}
}

func TestOptionalModelContextAndFallback(t *testing.T) {
	model := &testModel{}
	agent := Agent{Role: "ada", Model: model, StatePath: filepath.Join(t.TempDir(), "state.json")}
	thread := httpapi.ThreadDoc{Messages: []httpapi.ThreadMessage{{Text: "outside the window"}}}
	for range 5 {
		thread.Messages = append(thread.Messages, httpapi.ThreadMessage{Sender: "ada.dev", Text: strings.Repeat("x", 600) + "truncated"})
	}
	thread.Messages = append(thread.Messages, httpapi.ThreadMessage{Sender: "jack.dev", Text: "How would you map the House?"})
	if reply := agent.answer(t.Context(), thread); reply != "A short reply." {
		t.Fatal(reply)
	}
	if strings.Contains(model.prompt, "outside the window") || strings.Contains(model.prompt, "truncated") || !strings.Contains(model.prompt, "jack.dev: How would you map the House?") {
		t.Fatal("unexpected model context")
	}
	model.err = errors.New("offline")
	if reply := agent.answer(t.Context(), thread); !strings.Contains(reply, "tides") {
		t.Fatal(reply)
	}
}

func TestJournalDurabilityAndIdleWake(t *testing.T) {
	a := Agent{StatePath: filepath.Join(t.TempDir(), "state.json")}
	a.state = State{Day: "2026-12-14", Actions: 9, LastEvent: 10}
	if err := a.save(nil); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(a.StatePath)
	if err != nil || before.Mode().Perm() != 0600 {
		t.Fatal("expected private journal")
	}
	raw, err := os.ReadFile(a.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.save(raw); err != nil {
		t.Fatal(err)
	}
	if after, err := os.Stat(a.StatePath); err != nil || !os.SameFile(before, after) {
		t.Fatal("idle activation rewrote journal")
	}
	a.state.LastEvent++
	if err := a.save(raw); err != nil {
		t.Fatal(err)
	}
	var got State
	if next, err := os.ReadFile(a.StatePath); err != nil || json.Unmarshal(next, &got) != nil || got.LastEvent != 11 || got.Actions != 9 {
		t.Fatal("lost journal update")
	}
}
