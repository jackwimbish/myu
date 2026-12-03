package bookcurator

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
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

func NewService(handle, endpoint string, resolver *myucore.ManifestResolver) (*Service, error) {
	rootPub, rootPriv, err := myucore.GenerateKeypair()
	if err != nil {
		return nil, err
	}
	devPub, devPriv, err := myucore.GenerateKeypair()
	if err != nil {
		return nil, err
	}
	dk := myucore.DeviceKey{
		KeyID:     "srv-1",
		PublicKey: myucore.EncodePublicKey(devPub),
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	myucore.SignDeviceCert(rootPriv, &dk)
	m := myucore.Manifest{
		MyuVersion:  myucore.ProtocolVersion,
		Handle:      handle,
		Kind:        "agent",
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
	}, nil
}

func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/myu.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.Manifest)
	})
	mux.HandleFunc("GET /myu/view", func(w http.ResponseWriter, r *http.Request) {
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
	})
	mux.HandleFunc("POST /myu/interact", s.handleInteract)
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
