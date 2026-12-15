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
	text, _, err := a.CompleteWithUsage(ctx, systemPrompt, userPrompt)
	return text, err
}

func (a *GeminiAdapter) CompleteWithUsage(ctx context.Context, systemPrompt, userPrompt string) (string, Usage, error) {
	return a.generate(ctx, systemPrompt, userPrompt, nil)
}

func (a *GeminiAdapter) generate(ctx context.Context, systemPrompt, userPrompt string, schema map[string]any) (string, Usage, error) {
	var usage Usage
	if !geminiModelID.MatchString(a.Model) {
		return "", usage, errors.New("invalid Gemini model ID")
	}
	content := func(text string) map[string]any {
		return map[string]any{"parts": []map[string]string{{"text": text}}}
	}
	config := map[string]any{
		"thinkingConfig":  map[string]string{"thinkingLevel": "LOW"},
		"maxOutputTokens": ReplyTokenLimit,
	}
	if schema != nil {
		config["responseMimeType"] = "application/json"
		config["responseJsonSchema"] = schema
	}
	payload, err := json.Marshal(map[string]any{
		"systemInstruction": content(systemPrompt),
		"contents":          []any{content(userPrompt)},
		"generationConfig":  config,
	})
	if err != nil {
		return "", usage, err
	}
	endpoint := strings.TrimRight(a.BaseURL, "/") + "/models/" + a.Model + ":generateContent"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil || req.URL.Scheme != "https" || req.URL.Host == "" || req.URL.User != nil || req.URL.RawQuery != "" || req.URL.Fragment != "" {
		return "", usage, errors.New("expected an HTTPS Gemini base URL")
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
		return "", usage, errors.New("Gemini request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", usage, fmt.Errorf("Gemini HTTP %d", resp.StatusCode)
	}
	var result struct {
		UsageMetadata struct {
			PromptTokenCount, CandidatesTokenCount, ThoughtsTokenCount, TotalTokenCount int64
		}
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
		return "", usage, errors.New("invalid Gemini response")
	}
	u := result.UsageMetadata
	if u.CandidatesTokenCount >= 0 && u.ThoughtsTokenCount >= 0 && u.CandidatesTokenCount <= 1<<30 && u.ThoughtsTokenCount <= 1<<30 {
		usage = reportedUsage(u.PromptTokenCount, u.CandidatesTokenCount+u.ThoughtsTokenCount, u.TotalTokenCount)
	}
	if len(result.Candidates) == 0 || result.Candidates[0].FinishReason != "STOP" {
		return "", usage, errors.New("Gemini returned no complete reply")
	}
	var text strings.Builder
	for _, part := range result.Candidates[0].Content.Parts {
		if !part.Thought {
			text.WriteString(part.Text)
		}
	}
	reply := strings.TrimSpace(text.String())
	if reply == "" {
		return "", usage, errors.New("empty Gemini reply")
	}
	return reply, usage, nil
}
