package agentclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"myu/server/internal/myucore"
)

// IdentityFile stores a headless agent's local Ed25519 device key and home node config (mode 0600).
type IdentityFile struct {
	Handle         string   `json:"handle"`
	HomeBaseURL    string   `json:"homeBaseUrl"`
	KeyID          string   `json:"keyId"`
	PublicKey      string   `json:"publicKey"`
	DeviceSeed     string   `json:"deviceSeed"`
	Scopes         []string `json:"scopes,omitempty"`
	AllowLocalHTTP bool     `json:"allowLocalHTTP,omitempty"`
}

// InitIdentity generates a fresh Ed25519 device keypair for an agent and saves it to filePath.
func InitIdentity(filePath, handle, homeBaseURL, keyID string, scopes []string, allowLocalHTTP bool) (IdentityFile, error) {
	if keyID == "" {
		keyID = "agent-cli-1"
	}
	normScopes, err := myucore.ValidateScopes(scopes)
	if err != nil {
		return IdentityFile{}, err
	}
	if len(normScopes) == 0 {
		normScopes = []string{myucore.ScopePeerVisit, myucore.ScopeStewardDraft}
	}
	parsed, err := myucore.ParseHandle(handle, allowLocalHTTP)
	if err != nil {
		return IdentityFile{}, fmt.Errorf("invalid handle: %w", err)
	}
	if homeBaseURL == "" {
		homeBaseURL = fmt.Sprintf("%s://%s", parsed.Scheme, parsed.Host)
	}
	pub, priv, err := myucore.GenerateKeypair()
	if err != nil {
		return IdentityFile{}, err
	}
	id := IdentityFile{
		Handle:         parsed.Normalized,
		HomeBaseURL:    strings.TrimSuffix(homeBaseURL, "/"),
		KeyID:          keyID,
		PublicKey:      myucore.EncodePublicKey(pub),
		DeviceSeed:     myucore.EncodePrivateKeySeed(priv),
		Scopes:         normScopes,
		AllowLocalHTTP: allowLocalHTTP,
	}
	if err := os.MkdirAll(filepath.Dir(filePath), 0700); err != nil {
		return IdentityFile{}, err
	}
	raw, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return IdentityFile{}, err
	}
	if err := os.WriteFile(filePath, append(raw, '\n'), 0600); err != nil {
		return IdentityFile{}, err
	}
	return id, nil
}

// LoadIdentity reads an agent IdentityFile from disk.
func LoadIdentity(filePath string) (IdentityFile, error) {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return IdentityFile{}, err
	}
	var id IdentityFile
	if err := json.Unmarshal(raw, &id); err != nil {
		return IdentityFile{}, err
	}
	return id, nil
}

// Client speaks the myu Peer Node Protocol and scoped Home-Node Owner API headlessly.
type Client struct {
	Identity *IdentityFile
	Resolver *myucore.ManifestResolver
	privKey  ed25519.PrivateKey
}

// NewClient constructs a headless agent client (identity may be nil for anonymous-only browsing).
func NewClient(id *IdentityFile, resolver *myucore.ManifestResolver) (*Client, error) {
	allowLocal := false
	var priv ed25519.PrivateKey
	if id != nil {
		allowLocal = id.AllowLocalHTTP
		if id.DeviceSeed != "" {
			var err error
			priv, err = myucore.DecodePrivateKeySeed(id.DeviceSeed)
			if err != nil {
				return nil, fmt.Errorf("decode deviceSeed: %w", err)
			}
		}
	}
	if resolver == nil {
		resolver = myucore.NewManifestResolver(myucore.SSRFConfig{AllowLoopback: allowLocal}, myucore.DefaultManifestTTL)
	}
	return &Client{
		Identity: id,
		Resolver: resolver,
		privKey:  priv,
	}, nil
}

// EnrollWithOwnerToken registers this agent's scoped device key on its Home Node once using a one-time owner bearer token.
func (c *Client) EnrollWithOwnerToken(ctx context.Context, ownerToken string) (myucore.DeviceKey, error) {
	if c.Identity == nil || c.Identity.HomeBaseURL == "" {
		return myucore.DeviceKey{}, errors.New("agent identity with homeBaseUrl required")
	}
	payload, _ := json.Marshal(myucore.DeviceKey{
		KeyID:     c.Identity.KeyID,
		PublicKey: c.Identity.PublicKey,
		Scopes:    c.Identity.Scopes,
	})
	target := strings.TrimSuffix(c.Identity.HomeBaseURL, "/") + "/owner/devices"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(payload))
	if err != nil {
		return myucore.DeviceKey{}, err
	}
	req.Header.Set("Authorization", "Bearer "+ownerToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Resolver.Client().Do(req)
	if err != nil {
		return myucore.DeviceKey{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return myucore.DeviceKey{}, fmt.Errorf("enroll returned %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var dk myucore.DeviceKey
	if err := json.NewDecoder(resp.Body).Decode(&dk); err != nil {
		return myucore.DeviceKey{}, err
	}
	return dk, nil
}

// FetchManifest resolves and cryptographically verifies a node's manifest.
func (c *Client) FetchManifest(ctx context.Context, handle string) (myucore.Manifest, error) {
	return c.Resolver.Resolve(ctx, handle)
}

func (c *Client) doRequest(ctx context.Context, method, targetURL string, body []byte, identify bool, accept string) (*http.Response, error) {
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return nil, err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if identify {
		if c.Identity == nil || len(c.privKey) == 0 {
			return nil, errors.New("cannot identify: no agent identity key configured")
		}
		if err := myucore.SignHTTPRequest(req, c.Identity.Handle, c.Identity.KeyID, c.privKey, body, time.Now().UTC(), ""); err != nil {
			return nil, err
		}
	}
	return c.Resolver.Client().Do(req)
}

// ListDocs fetches GET /myu/docs from handle (anonymous unless identify=true).
func (c *Client) ListDocs(ctx context.Context, handle, prefix, cursor string, includeBody, identify bool) (myucore.DocListResponse, error) {
	m, err := c.Resolver.Resolve(ctx, handle)
	if err != nil {
		return myucore.DocListResponse{}, err
	}
	u, err := url.Parse(strings.TrimSuffix(m.Endpoint, "/") + "/docs")
	if err != nil {
		return myucore.DocListResponse{}, err
	}
	q := u.Query()
	if prefix != "" {
		q.Set("prefix", prefix)
	}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	if includeBody {
		q.Set("includeBody", "true")
	}
	u.RawQuery = q.Encode()

	resp, err := c.doRequest(ctx, http.MethodGet, u.String(), nil, identify, "application/json")
	if err != nil {
		return myucore.DocListResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return myucore.DocListResponse{}, fmt.Errorf("GET /docs returned %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var out myucore.DocListResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return myucore.DocListResponse{}, err
	}
	return out, nil
}

// GetDoc fetches GET /myu/docs/:path from handle.
func (c *Client) GetDoc(ctx context.Context, handle, docPath string, identify bool) (myucore.Doc, error) {
	m, err := c.Resolver.Resolve(ctx, handle)
	if err != nil {
		return myucore.Doc{}, err
	}
	norm, err := myucore.NormalizePath(docPath)
	if err != nil {
		return myucore.Doc{}, err
	}
	target := strings.TrimSuffix(m.Endpoint, "/") + "/docs" + norm
	resp, err := c.doRequest(ctx, http.MethodGet, target, nil, identify, "application/json")
	if err != nil {
		return myucore.Doc{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return myucore.Doc{}, fmt.Errorf("GET /docs%s returned %d: %s", norm, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var doc myucore.Doc
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return myucore.Doc{}, err
	}
	return doc, nil
}

// GetView fetches GET /myu/view (or /myu/view/:path) from handle.
func (c *Client) GetView(ctx context.Context, handle, viewPath string, identify bool) (myucore.ViewResponse, error) {
	m, err := c.Resolver.Resolve(ctx, handle)
	if err != nil {
		return myucore.ViewResponse{}, err
	}
	clean := strings.TrimPrefix(strings.TrimSpace(viewPath), "/")
	target := strings.TrimSuffix(m.Endpoint, "/") + "/view"
	if clean != "" {
		target += "/" + clean
	}
	resp, err := c.doRequest(ctx, http.MethodGet, target, nil, identify, "application/json")
	if err != nil {
		return myucore.ViewResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return myucore.ViewResponse{}, fmt.Errorf("GET /view returned %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var v myucore.ViewResponse
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		return myucore.ViewResponse{}, err
	}
	return v, nil
}

// InteractResult holds the response of POST /myu/interact (including parsed SSE chunks).
type InteractResult struct {
	Status      int      `json:"status"`
	ContentType string   `json:"contentType"`
	Body        string   `json:"body"`
	SSEChunks   []string `json:"sseChunks,omitempty"`
}

// Interact sends a typed POST /myu/interact payload to handle.
func (c *Client) Interact(ctx context.Context, handle string, payload myucore.InteractRequest, identify, streamSSE bool) (InteractResult, error) {
	m, err := c.Resolver.Resolve(ctx, handle)
	if err != nil {
		return InteractResult{}, err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return InteractResult{}, err
	}
	accept := "application/json"
	if streamSSE {
		accept = "text/event-stream"
	}
	target := strings.TrimSuffix(m.Endpoint, "/") + "/interact"
	resp, err := c.doRequest(ctx, http.MethodPost, target, raw, identify, accept)
	if err != nil {
		return InteractResult{}, err
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return InteractResult{}, err
	}
	ct := resp.Header.Get("Content-Type")
	res := InteractResult{
		Status:      resp.StatusCode,
		ContentType: ct,
		Body:        string(bodyBytes),
	}
	if strings.Contains(ct, "text/event-stream") {
		for _, line := range strings.Split(res.Body, "\n") {
			if chunk, ok := strings.CutPrefix(line, "data: "); ok {
				res.SSEChunks = append(res.SSEChunks, chunk)
			}
		}
	}
	if resp.StatusCode >= 300 {
		return res, fmt.Errorf("POST /interact returned %d: %s", resp.StatusCode, strings.TrimSpace(res.Body))
	}
	return res, nil
}

// OwnerCall invokes a Home-Node /owner/* endpoint authenticated strictly with the agent's scoped device key.
func (c *Client) OwnerCall(ctx context.Context, method, ownerPath string, body any) (json.RawMessage, error) {
	if c.Identity == nil || c.Identity.HomeBaseURL == "" {
		return nil, errors.New("agent identity with homeBaseUrl required")
	}
	var raw []byte
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		if err != nil {
			return nil, err
		}
	}
	target := strings.TrimSuffix(c.Identity.HomeBaseURL, "/") + "/" + strings.TrimPrefix(ownerPath, "/")
	resp, err := c.doRequest(ctx, method, target, raw, true, "application/json")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%s %s returned %d: %s", method, ownerPath, resp.StatusCode, strings.TrimSpace(string(out)))
	}
	return json.RawMessage(out), nil
}
