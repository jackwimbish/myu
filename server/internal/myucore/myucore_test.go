package myucore

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func vectorsDir(t *testing.T) string {
	t.Helper()
	return filepath.Join("..", "..", "..", "spec", "test-vectors")
}

func TestHandleGoldenVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(vectorsDir(t), "handles.json"))
	if err != nil {
		t.Fatalf("read handles.json: %v", err)
	}
	var doc struct {
		Cases []struct {
			Name           string `json:"name"`
			Input          string `json:"input"`
			AllowLocalHTTP bool   `json:"allowLocalHTTP"`
			Valid          bool   `json:"valid"`
			Normalized     string `json:"normalized"`
			Kind           string `json:"kind"`
			Host           string `json:"host"`
			User           string `json:"user"`
			ManifestURL    string `json:"manifestUrl"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal handles.json: %v", err)
	}
	for _, tc := range doc.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			got, err := ParseHandle(tc.Input, tc.AllowLocalHTTP)
			if tc.Valid {
				if err != nil {
					t.Fatalf("expected valid handle for %q, got err: %v", tc.Input, err)
				}
				if got.Normalized != tc.Normalized || got.Kind != tc.Kind || got.Host != tc.Host || got.User != tc.User || got.ManifestURL != tc.ManifestURL {
					t.Fatalf("mismatch:\ngot:  %+v\nwant: norm=%q kind=%q host=%q user=%q url=%q", got, tc.Normalized, tc.Kind, tc.Host, tc.User, tc.ManifestURL)
				}
			} else if err == nil {
				t.Fatalf("expected invalid handle for %q, got %+v", tc.Input, got)
			}
		})
	}
}

func TestACLGoldenVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(vectorsDir(t), "acl.json"))
	if err != nil {
		t.Fatalf("read acl.json: %v", err)
	}
	var doc struct {
		Now            string          `json:"now"`
		FolderDefaults []FolderDefault `json:"folderDefaults"`
		PathACLs       []ACLRule       `json:"pathACLs"`
		Grants         []ScopedGrant   `json:"grants"`
		Cases          []struct {
			Name    string  `json:"name"`
			Visitor Visitor `json:"visitor"`
			Path    string  `json:"path"`
			Allow   bool    `json:"allow"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal acl.json: %v", err)
	}
	now, err := time.Parse(time.RFC3339, doc.Now)
	if err != nil {
		t.Fatalf("parse now: %v", err)
	}
	aclByPath := make(map[string]*ACLRule, len(doc.PathACLs))
	for i := range doc.PathACLs {
		rule := doc.PathACLs[i]
		aclByPath[rule.Path] = &rule
	}

	for _, tc := range doc.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			got := EvaluateACL(tc.Path, aclByPath[tc.Path], doc.FolderDefaults, doc.Grants, tc.Visitor, now)
			if got != tc.Allow {
				t.Fatalf("EvaluateACL(%q, %+v) = %v, want %v", tc.Path, tc.Visitor, got, tc.Allow)
			}
		})
	}
}

type cryptoVectorFile struct {
	Version    string `json:"version"`
	RootSeed   string `json:"rootSeed"`
	RootKey    string `json:"rootKey"`
	DeviceSeed string `json:"deviceSeed"`
	DeviceKey  struct {
		KeyID     string `json:"keyId"`
		PublicKey string `json:"publicKey"`
		CreatedAt string `json:"createdAt"`
		ExpiresAt string `json:"expiresAt"`
		Canonical string `json:"canonical"`
		RootSig   string `json:"rootSig"`
	} `json:"deviceKey"`
	ScopedDeviceKey struct {
		KeyID     string   `json:"keyId"`
		PublicKey string   `json:"publicKey"`
		CreatedAt string   `json:"createdAt"`
		ExpiresAt string   `json:"expiresAt"`
		Scopes    []string `json:"scopes"`
		Canonical string   `json:"canonical"`
		RootSig   string   `json:"rootSig"`
	} `json:"scopedDeviceKey"`
	HandleBinding struct {
		Handle    string `json:"handle"`
		Endpoint  string `json:"endpoint"`
		Canonical string `json:"canonical"`
		HandleSig string `json:"handleSig"`
	} `json:"handleBinding"`
	HumanAttestation struct {
		Claim          string `json:"claim"`
		SubjectRootKey string `json:"subjectRootKey"`
		IssuerRootKey  string `json:"issuerRootKey"`
		IssuerHandle   string `json:"issuerHandle"`
		Method         string `json:"method"`
		IssuedAt       string `json:"issuedAt"`
		ExpiresAt      string `json:"expiresAt"`
		Canonical      string `json:"canonical"`
		Sig            string `json:"sig"`
	} `json:"humanAttestation"`
	HTTPRequests []struct {
		Name         string `json:"name"`
		Method       string `json:"method"`
		URL          string `json:"url"`
		Actor        string `json:"actor"`
		KeyID        string `json:"keyId"`
		Timestamp    string `json:"timestamp"`
		Nonce        string `json:"nonce"`
		Body         string `json:"body"`
		BodySHA256   string `json:"bodySha256"`
		PathAndQuery string `json:"pathAndQuery"`
		Canonical    string `json:"canonical"`
		Signature    string `json:"signature"`
	} `json:"httpRequests"`
}

func TestCryptoGoldenVectors(t *testing.T) {
	vecPath := filepath.Join(vectorsDir(t), "crypto.json")
	if os.Getenv("MYU_GENERATE_VECTORS") == "1" {
		if err := generateCryptoVectors(vecPath); err != nil {
			t.Fatalf("generate crypto vectors: %v", err)
		}
	}

	raw, err := os.ReadFile(vecPath)
	if err != nil {
		t.Fatalf("read crypto.json: %v", err)
	}
	var vec cryptoVectorFile
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatalf("unmarshal crypto.json: %v", err)
	}

	rootPriv, err := DecodePrivateKeySeed(vec.RootSeed)
	if err != nil {
		t.Fatalf("decode rootSeed: %v", err)
	}
	rootPub := rootPriv.Public().(ed25519.PublicKey)
	if EncodePublicKey(rootPub) != vec.RootKey {
		t.Fatalf("rootKey mismatch")
	}

	devPriv, err := DecodePrivateKeySeed(vec.DeviceSeed)
	if err != nil {
		t.Fatalf("decode deviceSeed: %v", err)
	}
	devPub := devPriv.Public().(ed25519.PublicKey)
	if EncodePublicKey(devPub) != vec.DeviceKey.PublicKey {
		t.Fatalf("device publicKey mismatch")
	}

	// Verify handle binding canonical + signature.
	gotHandleCanon := CanonicalHandleBinding(vec.HandleBinding.Handle, vec.HandleBinding.Endpoint, vec.RootKey)
	if gotHandleCanon != vec.HandleBinding.Canonical {
		t.Fatalf("handle canonical mismatch:\ngot:  %q\nwant: %q", gotHandleCanon, vec.HandleBinding.Canonical)
	}
	if err := VerifyHandleBinding(Manifest{
		Handle:    vec.HandleBinding.Handle,
		Endpoint:  vec.HandleBinding.Endpoint,
		RootKey:   vec.RootKey,
		HandleSig: vec.HandleBinding.HandleSig,
	}); err != nil {
		t.Fatalf("VerifyHandleBinding: %v", err)
	}

	// Verify device delegation cert canonical + signature.
	dk := DeviceKey{
		KeyID:     vec.DeviceKey.KeyID,
		PublicKey: vec.DeviceKey.PublicKey,
		CreatedAt: vec.DeviceKey.CreatedAt,
		ExpiresAt: vec.DeviceKey.ExpiresAt,
		RootSig:   vec.DeviceKey.RootSig,
	}
	if CanonicalDeviceCert(vec.RootKey, dk) != vec.DeviceKey.Canonical {
		t.Fatalf("device cert canonical mismatch")
	}
	checkTime := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	if err := VerifyDeviceCert(vec.RootKey, dk, checkTime); err != nil {
		t.Fatalf("VerifyDeviceCert: %v", err)
	}
	if DeviceHasScope(dk, ScopeOwnerAdmin) || DeviceHasScope(dk, ScopePeerVisit) {
		t.Fatal("unscoped certificate must have no authority")
	}

	// Verify scoped device delegation cert + tamper rejection.
	sdk := DeviceKey{
		KeyID:     vec.ScopedDeviceKey.KeyID,
		PublicKey: vec.ScopedDeviceKey.PublicKey,
		CreatedAt: vec.ScopedDeviceKey.CreatedAt,
		ExpiresAt: vec.ScopedDeviceKey.ExpiresAt,
		Scopes:    vec.ScopedDeviceKey.Scopes,
		RootSig:   vec.ScopedDeviceKey.RootSig,
	}
	if got := CanonicalDeviceCert(vec.RootKey, sdk); got != vec.ScopedDeviceKey.Canonical {
		t.Fatalf("scoped device cert canonical mismatch:\ngot:  %q\nwant: %q", got, vec.ScopedDeviceKey.Canonical)
	}
	if err := VerifyDeviceCert(vec.RootKey, sdk, checkTime); err != nil {
		t.Fatalf("VerifyDeviceCert(scoped): %v", err)
	}
	if DeviceHasScope(sdk, ScopeOwnerAdmin) || !DeviceHasScope(sdk, ScopePeerVisit) || !DeviceHasScope(sdk, ScopeStewardDraft) {
		t.Fatalf("unexpected scope evaluation for scoped device cert: %v", sdk.Scopes)
	}
	// Stripping scopes to escalate to owner:admin MUST fail signature verification.
	tampered := sdk
	tampered.Scopes = nil
	if err := VerifyDeviceCert(vec.RootKey, tampered, checkTime); err == nil {
		t.Fatalf("expected stripping scopes to invalidate rootSig")
	}
	// Adding owner:admin MUST fail signature verification.
	tampered.Scopes = append([]string{ScopeOwnerAdmin}, sdk.Scopes...)
	if err := VerifyDeviceCert(vec.RootKey, tampered, checkTime); err == nil {
		t.Fatalf("expected adding owner:admin scope to invalidate rootSig")
	}

	// Verify myu-attest-v1 human attestation canonical + signature + tamper/expiry rejection.
	att := Attestation{
		Claim:          vec.HumanAttestation.Claim,
		SubjectRootKey: vec.HumanAttestation.SubjectRootKey,
		IssuerRootKey:  vec.HumanAttestation.IssuerRootKey,
		IssuerHandle:   vec.HumanAttestation.IssuerHandle,
		Method:         vec.HumanAttestation.Method,
		IssuedAt:       vec.HumanAttestation.IssuedAt,
		ExpiresAt:      vec.HumanAttestation.ExpiresAt,
		Sig:            vec.HumanAttestation.Sig,
	}
	if got := CanonicalAttestationPayload(att); got != vec.HumanAttestation.Canonical {
		t.Fatalf("attestation canonical mismatch:\ngot:  %q\nwant: %q", got, vec.HumanAttestation.Canonical)
	}
	if err := VerifyAttestation(att, checkTime); err != nil {
		t.Fatalf("VerifyAttestation: %v", err)
	}
	tamperedAtt := att
	tamperedAtt.Claim = ClaimAgent
	if err := VerifyAttestation(tamperedAtt, checkTime); err == nil {
		t.Fatalf("expected tampering attestation claim to fail verification")
	}
	if err := VerifyAttestation(att, time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)); err == nil {
		t.Fatalf("expected expired attestation to fail verification")
	}

	// Verify HTTP request vectors + replay protection.
	nonces := NewNonceCache()
	for _, tc := range vec.HTTPRequests {
		t.Run(tc.Name, func(t *testing.T) {
			u, err := url.Parse(tc.URL)
			if err != nil {
				t.Fatalf("parse url: %v", err)
			}
			if got := CanonicalPathAndQuery(u); got != tc.PathAndQuery {
				t.Fatalf("pathAndQuery = %q, want %q", got, tc.PathAndQuery)
			}
			if got := BodySHA256Hex([]byte(tc.Body)); got != tc.BodySHA256 {
				t.Fatalf("bodySha256 = %q, want %q", got, tc.BodySHA256)
			}
			gotCanon := CanonicalHTTPString(tc.Method, CanonicalOrigin(u), tc.PathAndQuery, tc.Timestamp, tc.Nonce, []byte(tc.Body))
			if gotCanon != tc.Canonical {
				t.Fatalf("canonical mismatch:\ngot:  %q\nwant: %q", gotCanon, tc.Canonical)
			}

			req, err := http.NewRequest(tc.Method, tc.URL, strings.NewReader(tc.Body))
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			tsInt, _ := time.ParseDuration("0s")
			_ = tsInt
			req.Header.Set(HeaderActor, tc.Actor)
			req.Header.Set(HeaderKeyID, tc.KeyID)
			req.Header.Set(HeaderTimestamp, tc.Timestamp)
			if tc.Nonce != "" {
				req.Header.Set(HeaderNonce, tc.Nonce)
			}
			req.Header.Set(HeaderSignature, tc.Signature)

			now := time.Unix(1796169600, 0) // 2026-12-02T00:00:00Z
			if err := VerifyHTTPRequestSignature(req, CanonicalOrigin(u), []byte(tc.Body), devPub, now, DefaultReplayWindow, nonces); err != nil {
				t.Fatalf("VerifyHTTPRequestSignature failed: %v", err)
			}
			// Replaying a POST nonce must fail.
			if tc.Method == http.MethodPost {
				if err := VerifyHTTPRequestSignature(req, CanonicalOrigin(u), []byte(tc.Body), devPub, now, DefaultReplayWindow, nonces); err == nil {
					t.Fatalf("expected replayed POST nonce to fail")
				}
			}
		})
	}
}

func TestSSRFProtection(t *testing.T) {
	blocked := []string{"127.0.0.1", "::1", "10.0.0.5", "169.254.169.254", "172.16.0.1", "192.168.1.10", "100.64.0.1", "0.0.0.0"}
	for _, s := range blocked {
		addr := netip.MustParseAddr(s)
		if !IsBlockedIP(addr, false) {
			t.Errorf("expected %s to be blocked when allowLoopback=false", s)
		}
	}
	if IsBlockedIP(netip.MustParseAddr("127.0.0.1"), true) {
		t.Errorf("expected 127.0.0.1 allowed when allowLoopback=true")
	}
	if !IsBlockedIP(netip.MustParseAddr("169.254.169.254"), true) {
		t.Errorf("expected link-local metadata IP blocked even when allowLoopback=true")
	}
	if IsBlockedIP(netip.MustParseAddr("93.184.216.34"), false) {
		t.Errorf("expected public IP 93.184.216.34 to be allowed")
	}

	// Verify dialer control validation directly (works even in socket-restricted sandboxes).
	if err := CheckDialAddress("127.0.0.1:8080", false); err == nil {
		t.Fatalf("expected CheckDialAddress to block loopback when allowLoopback=false")
	}
	if err := CheckDialAddress("127.0.0.1:8080", true); err != nil {
		t.Fatalf("expected CheckDialAddress to allow loopback when allowLoopback=true: %v", err)
	}
	if err := CheckDialAddress("169.254.169.254:80", true); err == nil {
		t.Fatalf("expected CheckDialAddress to block cloud metadata IP even when allowLoopback=true")
	}
	if err := CheckDialAddress("93.184.216.34:443", false); err != nil {
		t.Fatalf("expected CheckDialAddress to allow public IP: %v", err)
	}

	// Verify actual HTTP dialer blocks loopback when AllowLoopback=false.
	strictClient := NewSSRFSafeHTTPClient(SSRFConfig{AllowLoopback: false})
	if _, err := strictClient.Get("http://127.0.0.1:1"); err == nil {
		t.Fatalf("expected strict SSRF client to block loopback")
	}
}

func generateCryptoVectors(outPath string) error {
	rootSeed := make([]byte, ed25519.SeedSize)
	devSeed := make([]byte, ed25519.SeedSize)
	for i := range rootSeed {
		rootSeed[i] = byte(i + 1)
		devSeed[i] = byte(i + 101)
	}
	rootPriv := ed25519.NewKeyFromSeed(rootSeed)
	rootPub := rootPriv.Public().(ed25519.PublicKey)
	rootKey := EncodePublicKey(rootPub)

	devPriv := ed25519.NewKeyFromSeed(devSeed)
	devPub := devPriv.Public().(ed25519.PublicKey)
	devKeyStr := EncodePublicKey(devPub)

	handle := "alice@myu.social"
	endpoint := "https://myu.social/users/alice/myu"
	handleCanon := CanonicalHandleBinding(handle, endpoint, rootKey)
	handleSig := SignHandleBinding(rootPriv, handle, endpoint)

	dk := DeviceKey{
		KeyID:     "laptop-1",
		PublicKey: devKeyStr,
		CreatedAt: "2026-12-01T00:00:00Z",
		ExpiresAt: "2027-12-01T00:00:00Z",
	}
	SignDeviceCert(rootPriv, &dk)
	dkCanon := CanonicalDeviceCert(rootKey, dk)

	var vec cryptoVectorFile
	vec.Version = ProtocolVersion
	vec.RootSeed = EncodePrivateKeySeed(rootPriv)
	vec.RootKey = rootKey
	vec.DeviceSeed = EncodePrivateKeySeed(devPriv)
	vec.DeviceKey.KeyID = dk.KeyID
	vec.DeviceKey.PublicKey = dk.PublicKey
	vec.DeviceKey.CreatedAt = dk.CreatedAt
	vec.DeviceKey.ExpiresAt = dk.ExpiresAt
	vec.DeviceKey.Canonical = dkCanon
	vec.DeviceKey.RootSig = dk.RootSig

	sdk := DeviceKey{
		KeyID:     "agent-cli-1",
		PublicKey: devKeyStr,
		CreatedAt: "2026-12-01T00:00:00Z",
		ExpiresAt: "2027-12-01T00:00:00Z",
		Scopes:    []string{ScopeStewardDraft, ScopePeerVisit}, // intentionally unsorted to test canonical sorting
	}
	SignDeviceCert(rootPriv, &sdk)
	vec.ScopedDeviceKey.KeyID = sdk.KeyID
	vec.ScopedDeviceKey.PublicKey = sdk.PublicKey
	vec.ScopedDeviceKey.CreatedAt = sdk.CreatedAt
	vec.ScopedDeviceKey.ExpiresAt = sdk.ExpiresAt
	vec.ScopedDeviceKey.Scopes = sdk.Scopes
	vec.ScopedDeviceKey.Canonical = CanonicalDeviceCert(rootKey, sdk)
	vec.ScopedDeviceKey.RootSig = sdk.RootSig

	vec.HandleBinding.Handle = handle
	vec.HandleBinding.Endpoint = endpoint
	vec.HandleBinding.Canonical = handleCanon
	vec.HandleBinding.HandleSig = handleSig

	att := Attestation{
		Claim:          ClaimHuman,
		SubjectRootKey: devKeyStr,
		IssuerHandle:   handle,
		Method:         AttestMethodInPerson,
		IssuedAt:       "2026-12-01T00:00:00Z",
		ExpiresAt:      "2027-12-01T00:00:00Z",
	}
	SignAttestation(rootPriv, &att)
	vec.HumanAttestation.Claim = att.Claim
	vec.HumanAttestation.SubjectRootKey = att.SubjectRootKey
	vec.HumanAttestation.IssuerRootKey = att.IssuerRootKey
	vec.HumanAttestation.IssuerHandle = att.IssuerHandle
	vec.HumanAttestation.Method = att.Method
	vec.HumanAttestation.IssuedAt = att.IssuedAt
	vec.HumanAttestation.ExpiresAt = att.ExpiresAt
	vec.HumanAttestation.Canonical = CanonicalAttestationPayload(att)
	vec.HumanAttestation.Sig = att.Sig

	ts := "1796169600" // 2026-12-02T00:00:00Z
	reqs := []struct {
		name, method, rawURL, nonce, body string
	}{
		{
			name:   "signed GET with unsorted query params",
			method: http.MethodGet,
			rawURL: "https://jack.dev:443/myu/docs?prefix=%2Fposts&includeBody=true&cursor=42",
			nonce:  "",
			body:   "",
		},
		{
			name:   "signed POST interact with nonce and JSON body",
			method: http.MethodPost,
			rawURL: "https://jack.dev/myu/interact",
			nonce:  "nonce_2026_12_02_abc123",
			body:   `{"type":"knock","note":"Met at the Austin meetup!"}`,
		},
	}

	for _, r := range reqs {
		u, err := url.Parse(r.rawURL)
		if err != nil {
			return err
		}
		pq := CanonicalPathAndQuery(u)
		canon := CanonicalHTTPString(r.method, CanonicalOrigin(u), pq, ts, r.nonce, []byte(r.body))
		sig := EncodeSignature(ed25519.Sign(devPriv, []byte(canon)))
		vec.HTTPRequests = append(vec.HTTPRequests, struct {
			Name         string `json:"name"`
			Method       string `json:"method"`
			URL          string `json:"url"`
			Actor        string `json:"actor"`
			KeyID        string `json:"keyId"`
			Timestamp    string `json:"timestamp"`
			Nonce        string `json:"nonce"`
			Body         string `json:"body"`
			BodySHA256   string `json:"bodySha256"`
			PathAndQuery string `json:"pathAndQuery"`
			Canonical    string `json:"canonical"`
			Signature    string `json:"signature"`
		}{
			Name:         r.name,
			Method:       r.method,
			URL:          r.rawURL,
			Actor:        handle,
			KeyID:        dk.KeyID,
			Timestamp:    ts,
			Nonce:        r.nonce,
			Body:         r.body,
			BodySHA256:   BodySHA256Hex([]byte(r.body)),
			PathAndQuery: pq,
			Canonical:    canon,
			Signature:    sig,
		})
	}

	out, err := json.MarshalIndent(vec, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(outPath, append(out, '\n'), 0644)
}
