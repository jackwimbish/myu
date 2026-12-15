package steward

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// GeminiAdapter uses the native generateContent API. BaseURL includes the API
// version. Managed gateways can authenticate the VM without an API key.
type GeminiAdapter struct {
	BaseURL, Model, APIKey string
	transport              http.RoundTripper
}

var geminiModelID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)

func (a *GeminiAdapter) Complete(ctx context.Context, systemPrompt, userPrompt string) (string, error) {
	if !geminiModelID.MatchString(a.Model) {
		return "", errors.New("invalid Gemini model ID")
	}
	content := func(text string) map[string]any {
		return map[string]any{"parts": []map[string]string{{"text": text}}}
	}
	payload, err := json.Marshal(map[string]any{
		"systemInstruction": content(systemPrompt),
		"contents":          []any{content(userPrompt)},
		"generationConfig": map[string]any{
			"thinkingConfig":  map[string]string{"thinkingLevel": "LOW"},
			"maxOutputTokens": 1024,
		},
	})
	if err != nil {
		return "", err
	}
	endpoint := strings.TrimRight(a.BaseURL, "/") + "/models/" + a.Model + ":generateContent"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil || req.URL.Scheme != "https" || req.URL.Host == "" || req.URL.User != nil || req.URL.RawQuery != "" || req.URL.Fragment != "" {
		return "", errors.New("expected an HTTPS Gemini base URL")
	}
	req.Header.Set("Content-Type", "application/json")
	if a.APIKey != "" {
		req.Header.Set("x-goog-api-key", a.APIKey)
	}
	client := &http.Client{
		Transport:     a.transport,
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", errors.New("Gemini request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("Gemini HTTP %d", resp.StatusCode)
	}
	var result struct {
		Candidates []struct {
			FinishReason string
			Content      struct {
				Parts []struct {
					Text    string
					Thought bool
				}
			}
		}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); err != nil {
		return "", errors.New("invalid Gemini response")
	}
	if len(result.Candidates) == 0 || result.Candidates[0].FinishReason != "STOP" {
		return "", errors.New("Gemini returned no complete reply")
	}
	var text strings.Builder
	for _, part := range result.Candidates[0].Content.Parts {
		if !part.Thought {
			text.WriteString(part.Text)
		}
	}
	reply := strings.TrimSpace(text.String())
	if reply == "" {
		return "", errors.New("empty Gemini reply")
	}
	return reply, nil
}
