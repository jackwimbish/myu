package bookcurator

import (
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

// Service is a minimal (<120 lines) external AI Service Node implementing the myu Peer Protocol:
// signed visits, scoped doc reads back to the user's Home Node, SSE streaming, and a sandboxed Widget.
type Service struct {
	Handle   string
	Endpoint string
	RootPub  ed25519.PublicKey
	RootPriv ed25519.PrivateKey
	DevKeyID string
	DevPriv  ed25519.PrivateKey
	Manifest myucore.Manifest
	Resolver *myucore.ManifestResolver
	Nonces   *myucore.NonceCache
}

// NewPersistentService loads or generates persistent Ed25519 keys in keyFile so restarts preserve rootKey grants.
func NewPersistentService(handle, endpoint, keyFile string, resolver *myucore.ManifestResolver) (*Service, error) {
	if keyFile == "" {
		return NewService(handle, endpoint, resolver)
	}
	type persistedKeys struct {
		RootSeed string `json:"rootSeed"`
		DevSeed  string `json:"devSeed"`
	}
	var rootPriv, devPriv ed25519.PrivateKey
	if raw, err := os.ReadFile(keyFile); err == nil {
		var pk persistedKeys
		if err := json.Unmarshal(raw, &pk); err != nil {
			return nil, err
		}
		if rootPriv, err = myucore.DecodePrivateKeySeed(pk.RootSeed); err != nil {
			return nil, err
		}
		if devPriv, err = myucore.DecodePrivateKeySeed(pk.DevSeed); err != nil {
			return nil, err
		}
	} else if errors.Is(err, os.ErrNotExist) {
		var err error
		if _, rootPriv, err = myucore.GenerateKeypair(); err != nil {
			return nil, err
		}
		if _, devPriv, err = myucore.GenerateKeypair(); err != nil {
			return nil, err
		}
		_ = os.MkdirAll(filepath.Dir(keyFile), 0700)
		out, _ := json.MarshalIndent(persistedKeys{
			RootSeed: myucore.EncodePrivateKeySeed(rootPriv),
			DevSeed:  myucore.EncodePrivateKeySeed(devPriv),
		}, "", "  ")
		if err := os.WriteFile(keyFile, append(out, '\n'), 0600); err != nil {
			return nil, err
		}
	} else {
		return nil, err
	}
	return newServiceWithKeys(handle, endpoint, rootPriv, devPriv, resolver), nil
}

func NewService(handle, endpoint string, resolver *myucore.ManifestResolver) (*Service, error) {
	_, rootPriv, err := myucore.GenerateKeypair()
	if err != nil {
		return nil, err
	}
	_, devPriv, err := myucore.GenerateKeypair()
	if err != nil {
		return nil, err
	}
	return newServiceWithKeys(handle, endpoint, rootPriv, devPriv, resolver), nil
}

func newServiceWithKeys(handle, endpoint string, rootPriv, devPriv ed25519.PrivateKey, resolver *myucore.ManifestResolver) *Service {
	rootPub := rootPriv.Public().(ed25519.PublicKey)
	devPub := devPriv.Public().(ed25519.PublicKey)
	dk := myucore.DeviceKey{
		KeyID:     "srv-1",
		PublicKey: myucore.EncodePublicKey(devPub),
		CreatedAt: "2026-12-01T00:00:00Z",
		Scopes:    []string{myucore.ScopePeerVisit},
	}
	myucore.SignDeviceCert(rootPriv, &dk)
	m := myucore.Manifest{
		MyuVersion:  myucore.ProtocolVersion,
		Handle:      handle,
		Kind:        myucore.NodeKindService,
		DisplayName: "Book Curator AI",
		RootKey:     myucore.EncodePublicKey(rootPub),
		HandleSig:   myucore.SignHandleBinding(rootPriv, handle, endpoint),
		Endpoint:    endpoint,
		DeviceKeys:  []myucore.DeviceKey{dk},
		Capabilities: []myucore.Capability{{
			Name:        "recommend_books",
			Description: "Suggest books using your optional scoped /lists/reading-list.md grant",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"mood":{"type":"string"}}}`),
		}},
	}
	return &Service{
		Handle: handle, Endpoint: endpoint, RootPub: rootPub, RootPriv: rootPriv,
		DevKeyID: dk.KeyID, DevPriv: devPriv, Manifest: m, Resolver: resolver, Nonces: myucore.NewNonceCache(),
	}
}

func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	cors := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept, If-None-Match, X-Myu-Actor, X-Myu-Key-Id, X-Myu-Timestamp, X-Myu-Nonce, X-Myu-Signature")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next(w, r)
		}
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><html><body style="font-family:system-ui;background:#0f1115;color:#e6ebf5;padding:40px;max-width:680px;margin:auto"><h1>Book Curator AI</h1><p>External <code>myu</code> AI Service Node (<code>%s</code>). Visit this handle from any <strong>myu</strong> Home Node browser.</p><p><a style="color:#60a5fa" href="/.well-known/myu.json">Manifest</a> · <a style="color:#34d399" href="/myu/view">Public View JSON</a></p></body></html>`, s.Handle)
	})
	mux.HandleFunc("GET /.well-known/myu.json", cors(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.Manifest)
	}))
	mux.HandleFunc("OPTIONS /.well-known/myu.json", cors(func(http.ResponseWriter, *http.Request) {}))
	mux.HandleFunc("GET /myu/view", cors(func(w http.ResponseWriter, r *http.Request) {
		view := myucore.ViewResponse{
			Mode:  "blocks",
			Title: "Book Curator AI",
			Theme: myucore.Theme{Accent: "#60a5fa", Surface: "dark", Font: "sans"},
			Blocks: []myucore.Block{
				{Type: "Hero", Heading: "Book Curator AI", Subtitle: "Grant /lists/reading-list.md for personalized recs."},
				{Type: "Widget", Height: 200, HTML: `<!doctype html><body><button onclick="parent.postMessage({method:'requestGrant',args:{path:'/lists/reading-list.md',reason:'Personalize book recommendations'}},'*')">Share Reading List</button></body>`},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(view)
	}))
	mux.HandleFunc("OPTIONS /myu/view", cors(func(http.ResponseWriter, *http.Request) {}))
	mux.HandleFunc("POST /myu/interact", cors(s.handleInteract))
	mux.HandleFunc("OPTIONS /myu/interact", cors(func(http.ResponseWriter, *http.Request) {}))
	return mux
}

func (s *Service) handleInteract(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var req myucore.InteractRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}

	// Verify visitor if identified; fetch their reading list using our own signed request.
	readingList := ""
	actor := strings.TrimSpace(r.Header.Get(myucore.HeaderActor))
	if actor != "" {
		m, err := s.Resolver.Resolve(r.Context(), actor)
		if err != nil {
			http.Error(w, "actor lookup failed", http.StatusUnauthorized)
			return
		}
		dk, err := myucore.FindVerifiedDeviceKey(m, r.Header.Get(myucore.HeaderKeyID), time.Now().UTC())
		if err != nil || !myucore.DeviceHasScope(dk, myucore.ScopePeerVisit) {
			http.Error(w, "invalid or unscoped device cert", http.StatusUnauthorized)
			return
		}
		pub, _ := myucore.DecodePublicKey(dk.PublicKey)
		u, _ := url.Parse(s.Endpoint)
		if err := myucore.VerifyHTTPRequestSignature(r, myucore.CanonicalOrigin(u), body, pub, time.Now().UTC(), myucore.DefaultReplayWindow, s.Nonces); err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		readingList, _ = s.FetchPeerDoc(r.Context(), m.Endpoint, "/lists/reading-list.md")
	}

	chunks := []string{"Thinking about your mood..."}
	if readingList != "" {
		chunks = append(chunks, "Read your granted reading list: "+strings.TrimSpace(readingList))
		chunks = append(chunks, "Recommendation: The Left Hand of Darkness (matched to your list).")
	} else {
		chunks = append(chunks, "No reading-list grant active — general pick: Piranesi by Susanna Clarke.")
	}

	// Stream via SSE when requested, otherwise return standard JSON.
	if strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		flusher, _ := w.(http.Flusher)
		for _, c := range chunks {
			fmt.Fprintf(w, "data: %s\n\n", c)
			if flusher != nil {
				flusher.Flush()
			}
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"usedReadingList": readingList != "",
		"recommendation":  strings.Join(chunks, " "),
	})
}

// FetchPeerDoc performs a normal signed GET /docs/:path against a user's Home Node.
func (s *Service) FetchPeerDoc(ctx context.Context, peerEndpoint, docPath string) (string, error) {
	target := strings.TrimSuffix(peerEndpoint, "/") + "/docs" + docPath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", err
	}
	if err := myucore.SignHTTPRequest(req, s.Handle, s.DevKeyID, s.DevPriv, nil, time.Now().UTC(), ""); err != nil {
		return "", err
	}
	resp, err := s.Resolver.Client().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("peer returned %d", resp.StatusCode)
	}
	var doc myucore.Doc
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return "", err
	}
	return doc.Body, nil
}
