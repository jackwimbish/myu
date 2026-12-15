package steward

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGeminiUsageIncludesThinkingOnIncompleteReply(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"usageMetadata":{"promptTokenCount":23,"candidatesTokenCount":10,"thoughtsTokenCount":17,"totalTokenCount":50},"candidates":[{"finishReason":"MAX_TOKENS"}]}`))
	}))
	defer srv.Close()
	g := GeminiAdapter{BaseURL: srv.URL, Model: "gemini-4-hydrogen", transport: srv.Client().Transport}
	text, u, err := g.CompleteWithUsage(t.Context(), "persona", "message")
	if text != "" || err == nil || u.Input != 23 || u.Output != 27 {
		t.Fatal(text, u, err)
	}
}

func TestOpenAIUsageAndReplyLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Limit int `json:"max_tokens"`
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil || req.Limit != ReplyTokenLimit {
			t.Error("missing output limit")
		}
		w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":14,"total_tokens":24}}`))
	}))
	defer srv.Close()
	m := OpenAICompatAdapter{BaseURL: srv.URL, Model: "example"}
	text, u, err := m.CompleteWithUsage(t.Context(), "persona", "message")
	if text != "ok" || u.Input != 10 || u.Output != 14 || err != nil {
		t.Fatal(text, u, err)
	}
}

func TestInvalidUsageKeepsReserve(t *testing.T) {
	for _, u := range [][3]int64{{0, 0, 0}, {1, -1, 2}, {10, 5, 12}, {0, 20, 20}, {23, 0, 23}, {12, 1, 1 << 40}} {
		if reportedUsage(u[0], u[1], u[2]) != (Usage{}) {
			t.Error("trusted incomplete usage", u)
		}
	}
}
