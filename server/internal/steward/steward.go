package steward

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"myu/server/internal/myucore"
	"myu/server/internal/store"
)

// ModelAdapter abstracts pluggable LLM backends (OpenAI-compatible, Anthropic, Gemini, Ollama, or local fallback).
type ModelAdapter interface {
	Complete(ctx context.Context, systemPrompt, userPrompt string) (string, error)
}

// OpenAICompatAdapter calls any OpenAI-compatible chat completions endpoint (OpenAI, Ollama, OpenRouter, etc.).
type OpenAICompatAdapter struct {
	BaseURL string
	APIKey  string
	Model   string
	Client  *http.Client
}

func (a *OpenAICompatAdapter) Complete(ctx context.Context, systemPrompt, userPrompt string) (string, error) {
	text, _, err := a.complete(ctx, systemPrompt, userPrompt, false)
	return text, err
}

func (a *OpenAICompatAdapter) CompleteWithUsage(ctx context.Context, systemPrompt, userPrompt string) (string, Usage, error) {
	return a.complete(ctx, systemPrompt, userPrompt, true)
}

func (a *OpenAICompatAdapter) complete(ctx context.Context, systemPrompt, userPrompt string, metered bool) (string, Usage, error) {
	var usage Usage
	client := a.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	payload := map[string]any{
		"model": a.Model,
		"messages": []map[string]string{
			{"role": "system", "content": systemPrompt},
			{"role": "user", "content": userPrompt},
		},
	}
	if metered {
		payload["max_tokens"] = ReplyTokenLimit
	}
	raw, _ := json.Marshal(payload)
	url := strings.TrimSuffix(a.BaseURL, "/") + "/chat/completions"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return "", usage, err
	}
	req.Header.Set("Content-Type", "application/json")
	if a.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+a.APIKey)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", usage, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return "", usage, fmt.Errorf("llm status %d: %s", resp.StatusCode, string(b))
	}
	var parsed struct {
		Usage struct {
			Prompt     int64 `json:"prompt_tokens"`
			Completion int64 `json:"completion_tokens"`
			Total      int64 `json:"total_tokens"`
		} `json:"usage"`
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return "", usage, err
	}
	usage = reportedUsage(parsed.Usage.Prompt, parsed.Usage.Completion, parsed.Usage.Total)
	if len(parsed.Choices) == 0 {
		return "", usage, fmt.Errorf("llm returned no choices")
	}
	return parsed.Choices[0].Message.Content, usage, nil
}

// LocalFallbackAdapter provides deterministic offline Steward responses when no external LLM key is configured.
type LocalFallbackAdapter struct{}

func (LocalFallbackAdapter) Complete(_ context.Context, _ string, userPrompt string) (string, error) {
	return "Steward (offline mode) received: " + strings.TrimSpace(userPrompt), nil
}

// Agent runs on the Home Node with strict separation between auto-allowed reversible private ops
// and 1-click owner-approved proposals for publishing, trust edits, grants, and live view changes.
type Agent struct {
	chatMu   sync.Mutex
	Limits   Limits
	OnKnock  func(store.KnockRecord)
	Store    *store.Store
	Adapter  ModelAdapter
	OnNotify func(ctx context.Context, docPath, reason string)
	OnEvent  func(eventType, summary, actor, refID string)
}

func (a *Agent) emit(eventType, summary, refID string) {
	if a.OnEvent != nil {
		a.OnEvent(eventType, summary, "steward", refID)
	}
}

func NewAgent(st *store.Store, adapter ModelAdapter, onNotify func(ctx context.Context, docPath, reason string)) *Agent {
	if adapter == nil {
		adapter = LocalFallbackAdapter{}
	}
	return &Agent{Limits: DefaultLimits(), Store: st, Adapter: adapter, OnNotify: onNotify}
}

// ChatRequest supports natural-language prompts plus explicit structured tool requests.
type ChatRequest struct {
	NoContext bool            `json:"noContext,omitempty"`
	Document  string          `json:"document,omitempty"`
	Prompt    string          `json:"prompt"`
	Intent    string          `json:"intent,omitempty"` // optional: draft_private | propose_publish | propose_grant | summarize_knocks
	Args      json.RawMessage `json:"args,omitempty"`
}

// HandleChat handles POST /owner/steward/chat.
func (a *Agent) HandleChat(w http.ResponseWriter, r *http.Request) {
	var req ChatRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeStewardJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}

	if r.Context().Value(draftOnlyKey{}) == true && req.Intent != "draft_private" && req.Intent != "propose_publish" && req.Intent != "propose_grant" {
		writeStewardJSON(w, 403, map[string]string{"error": "personal Steward chat requires owner:admin"})
		return
	}
	switch req.Intent {
	case "draft_private":
		// Auto-allowed (versioned & reversible): only permitted under /private/.
		var args struct {
			Path string `json:"path"`
			Body string `json:"body"`
		}
		if err := json.Unmarshal(req.Args, &args); err != nil {
			writeStewardJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid draft args"})
			return
		}
		norm, err := myucore.NormalizePath(args.Path)
		if err != nil || !strings.HasPrefix(norm, "/private/") {
			writeStewardJSON(w, http.StatusForbidden, map[string]string{"error": "auto-allowed drafts must stay under /private/"})
			return
		}
		doc, err := a.Store.PutPrivateDraft(r.Context(), norm, args.Body)
		if err != nil {
			writeStewardJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeStewardJSON(w, http.StatusOK, map[string]any{
			"autoApplied": true,
			"doc":         doc,
		})
		return

	case "propose_publish":
		// Widening visibility ALWAYS creates a deterministic 1-click approval card.
		var args publishArgs
		if err := json.Unmarshal(req.Args, &args); err != nil {
			writeStewardJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid publish args"})
			return
		}
		norm, err := myucore.NormalizePath(args.Path)
		if err != nil {
			writeStewardJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if _, ok := myucore.TierRank(args.MinTier); !ok || strings.TrimSpace(args.Body) == "" || strings.HasPrefix(norm, "/threads/") {
			writeStewardJSON(w, 400, map[string]string{"error": "invalid post or audience"})
			return
		}
		prop, err := a.Store.CreateProposal(r.Context(), publication(norm, args.Body, args.MinTier, args.Circles))
		if err != nil {
			writeStewardJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		a.emit("proposal", "Steward proposal: "+prop.Summary, prop.ID)
		writeStewardJSON(w, http.StatusAccepted, map[string]any{
			"requiresApproval": true,
			"proposal":         prop,
		})
		return

	case "propose_grant":
		var args myucore.ScopedGrant
		if err := json.Unmarshal(req.Args, &args); err != nil {
			writeStewardJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid grant args"})
			return
		}
		argsBytes, _ := json.Marshal(args)
		diff := fmt.Sprintf("GRANT READ ACCESS\nPEER:    %s (%s)\nPATH:    %s\nEXPIRES: %s", args.Handle, args.RootKey, args.Path, args.ExpiresAt)
		prop, err := a.Store.CreateProposal(r.Context(), store.StewardProposal{
			Action:  "create_grant",
			Summary: fmt.Sprintf("Grant %s read access to %s", args.Handle, args.Path),
			Args:    argsBytes,
			Diff:    diff,
		})
		if err != nil {
			writeStewardJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		a.emit("proposal", "Steward proposal: "+prop.Summary, prop.ID)
		writeStewardJSON(w, http.StatusAccepted, map[string]any{
			"requiresApproval": true,
			"proposal":         prop,
		})
		return

	case "", "clear_history", "summarize_knocks":
		a.personal(w, r, req)
	default:
		writeStewardJSON(w, 400, map[string]string{"error": "unsupported Steward request"})
	}
}

func (a *Agent) HandleListProposals(w http.ResponseWriter, r *http.Request) {
	props, err := a.Store.ListProposals(r.Context())
	if err != nil {
		writeStewardJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeStewardJSON(w, http.StatusOK, map[string]any{"proposals": props})
}

// HandleDecideProposal executes the exact structured args on 1-click owner approval.
func (a *Agent) HandleDecideProposal(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Decision string `json:"decision"` // "approved" | "rejected"
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeStewardJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	prop, err := a.Store.GetProposal(r.Context(), id)
	if err != nil {
		writeStewardJSON(w, http.StatusNotFound, map[string]string{"error": "proposal not found"})
		return
	}
	if prop.Status != "pending" {
		writeStewardJSON(w, http.StatusConflict, map[string]string{"error": "proposal already resolved"})
		return
	}
	if req.Decision == "rejected" {
		if err := a.Store.ClaimProposal(r.Context(), id, "rejected"); err != nil {
			writeStewardJSON(w, 409, map[string]string{"error": "proposal already resolved"})
			return
		}
		a.emit("proposal", "Rejected proposal: "+prop.Summary, id)
		writeStewardJSON(w, http.StatusOK, map[string]string{"status": "rejected"})
		return
	}
	if req.Decision != "approved" {
		writeStewardJSON(w, http.StatusBadRequest, map[string]string{"error": "decision must be approved or rejected"})
		return
	}

	if err := a.Store.ClaimProposal(r.Context(), id, "applying"); err != nil {
		writeStewardJSON(w, 409, map[string]string{"error": "proposal already resolved"})
		return
	}
	applied := false
	defer func() {
		status := "failed"
		if applied {
			status = "approved"
		}
		_ = a.Store.SetProposalStatus(context.WithoutCancel(r.Context()), id, status)
	}()
	// Execute deterministically from stored structured args.
	switch prop.Action {
	case "publish_doc":
		var args publishArgs
		if err := json.Unmarshal(prop.Args, &args); err != nil {
			writeStewardJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		doc, err := a.Store.PutDoc(r.Context(), args.Path, "text/markdown", json.RawMessage(`{"approvedProposal":"`+id+`"}`), args.Body, &myucore.ACLRule{
			MinTier: args.MinTier,
			Circles: args.Circles,
		})
		if err != nil {
			writeStewardJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		applied = true
		if a.OnNotify != nil {
			a.OnNotify(r.Context(), doc.Path, "updated")
		}
		a.emit("proposal", "Approved proposal: "+prop.Summary, id)
		a.emit("doc_changed", "Published "+doc.Path, doc.Path)
		writeStewardJSON(w, http.StatusOK, map[string]any{"status": "approved", "doc": doc})

	case "accept_knock":
		var args knockArgs
		if json.Unmarshal(prop.Args, &args) != nil {
			writeStewardJSON(w, 400, map[string]string{"error": "invalid introduction"})
			return
		}
		if _, exists, err := a.Store.GetPeer(r.Context(), args.RootKey); err != nil || exists {
			writeStewardJSON(w, 409, map[string]string{"error": "connection changed"})
			return
		}
		k, err := a.Store.ResolveKnock(r.Context(), args.ID, "approved", myucore.TierKnown, nil)
		if err != nil {
			writeStewardJSON(w, 409, map[string]string{"error": "introduction no longer pending"})
			return
		}
		applied = true
		if a.OnKnock != nil {
			a.OnKnock(k)
		}
		writeStewardJSON(w, 200, map[string]string{"status": "approved"})
	case "create_grant", "grant_document":
		var args myucore.ScopedGrant
		if err := json.Unmarshal(prop.Args, &args); err != nil {
			writeStewardJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if prop.Action == "grant_document" {
			peer, ok, err := a.Store.GetPeer(r.Context(), args.RootKey)
			expires, parseErr := time.Parse(time.RFC3339, args.ExpiresAt)
			_, docErr := a.Store.GetDocRaw(r.Context(), args.Path, 0)
			if err != nil || !ok || peer.Handle != args.Handle || parseErr != nil || !expires.After(time.Now()) || docErr != nil {
				writeStewardJSON(w, 409, map[string]string{"error": "grant expired or connection or document changed"})
				return
			}
		}
		g, err := a.Store.CreateGrant(r.Context(), args)
		if err != nil {
			writeStewardJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		applied = true
		a.emit("proposal", "Approved proposal: "+prop.Summary, id)
		a.emit("peer_changed", "Granted "+args.Handle+" access to "+args.Path, g.ID)
		writeStewardJSON(w, http.StatusOK, map[string]any{"status": "approved", "grant": g})

	default:
		writeStewardJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported proposal action"})
	}
}

func writeStewardJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
