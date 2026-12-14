package founding

import (
	"context"
	"errors"
	"strings"
	"testing"

	"myu/server/internal/httpapi"
)

type testModel struct {
	prompt string
	err    error
}

func (m *testModel) Complete(_ context.Context, _, prompt string) (string, error) {
	m.prompt = prompt
	return "A short reply.", m.err
}

func TestOptionalModelContextAndFallback(t *testing.T) {
	model := &testModel{}
	agent := Agent{Role: "ada", Model: model}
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
