package steward

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGeminiReply(t *testing.T) {
	for _, key := range []string{"", "test-key"} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "POST" || r.URL.String() != "/google/v1beta/models/gemini-4-hydrogen:generateContent" ||
				r.Header.Get("Content-Type") != "application/json" || r.Header.Get("x-goog-api-key") != key || r.Header.Get("Authorization") != "" {
				t.Error("unexpected request")
			}
			type content struct{ Parts []struct{ Text string } }
			var body struct {
				SystemInstruction content
				Contents          []content
				GenerationConfig  struct {
					ThinkingConfig  struct{ ThinkingLevel string }
					MaxOutputTokens int
				}
				Tools json.RawMessage
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil || len(body.SystemInstruction.Parts) != 1 || body.SystemInstruction.Parts[0].Text != "persona" ||
				len(body.Contents) != 1 || len(body.Contents[0].Parts) != 1 || body.Contents[0].Parts[0].Text != "thread" ||
				body.GenerationConfig.ThinkingConfig.ThinkingLevel != "LOW" || body.GenerationConfig.MaxOutputTokens != 1024 || body.Tools != nil {
				t.Error("unexpected generation parameters")
			}
			w.Write([]byte(`{"candidates":[{"finishReason":"STOP","content":{"parts":[{"thought":true,"text":"private"},{"text":"Hello"},{"text":" there! "}]}}]}`))
		}))
		a := GeminiAdapter{BaseURL: srv.URL + "/google/v1beta/", Model: "gemini-4-hydrogen", APIKey: key, transport: srv.Client().Transport}
		got, err := a.Complete(t.Context(), "persona", "thread")
		srv.Close()
		if err != nil || got != "Hello there!" {
			t.Fatalf("reply %q, error %v", got, err)
		}
	}
}

func TestGeminiRejectsUnsafeOrUnusableReplies(t *testing.T) {
	for _, test := range []struct {
		status int
		body   string
	}{
		{307, "private"},
		{429, "private"},
		{200, "private"},
		{200, `{"candidates":[]}`},
		{200, `{"candidates":[{"finishReason":"MAX_TOKENS","content":{"parts":[{"text":"private"}]}}]}`},
		{200, `{"candidates":[{"finishReason":"SAFETY","content":{"parts":[{"text":"private"}]}}]}`},
		{200, `{"candidates":[{"finishReason":"STOP","content":{"parts":[{"thought":true,"text":"private"}]}}]}`},
	} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/redirect" {
				t.Error("followed redirect")
			}
			w.Header().Set("Location", "/redirect")
			w.WriteHeader(test.status)
			w.Write([]byte(test.body))
		}))
		a := GeminiAdapter{BaseURL: srv.URL, Model: "gemini-4-hydrogen", transport: srv.Client().Transport}
		got, err := a.Complete(t.Context(), "", "")
		srv.Close()
		if got != "" || err == nil || strings.Contains(err.Error(), "private") {
			t.Errorf("unexpected reply %q, error %v", got, err)
		}
	}
}
