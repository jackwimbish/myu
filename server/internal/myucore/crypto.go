package myucore

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	HeaderActor     = "X-Myu-Actor"
	HeaderKeyID     = "X-Myu-Key-Id"
	HeaderTimestamp = "X-Myu-Timestamp"
	HeaderNonce     = "X-Myu-Nonce"
	HeaderSignature = "X-Myu-Signature"

	DefaultReplayWindow = 60 * time.Second
)

// GenerateKeypair creates a fresh Ed25519 keypair.
func GenerateKeypair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// EncodePublicKey encodes an Ed25519 public key as "ed25519:<base64>".
func EncodePublicKey(pub ed25519.PublicKey) string {
	return "ed25519:" + base64.StdEncoding.EncodeToString(pub)
}

// DecodePublicKey decodes an "ed25519:<base64>" public key.
func DecodePublicKey(encoded string) (ed25519.PublicKey, error) {
	if !strings.HasPrefix(encoded, "ed25519:") {
		return nil, fmt.Errorf("public key missing ed25519: prefix")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, "ed25519:"))
	if err != nil {
		return nil, fmt.Errorf("decode public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid ed25519 public key length: %d", len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

// EncodeSignature encodes a 64-byte Ed25519 signature as "ed25519:<base64>".
func EncodeSignature(sig []byte) string {
	return "ed25519:" + base64.StdEncoding.EncodeToString(sig)
}

// DecodeSignature decodes an "ed25519:<base64>" signature.
func DecodeSignature(encoded string) ([]byte, error) {
	if !strings.HasPrefix(encoded, "ed25519:") {
		return nil, fmt.Errorf("signature missing ed25519: prefix")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, "ed25519:"))
	if err != nil {
		return nil, fmt.Errorf("decode signature: %w", err)
	}
	if len(raw) != ed25519.SignatureSize {
		return nil, fmt.Errorf("invalid ed25519 signature length: %d", len(raw))
	}
	return raw, nil
}

// EncodePrivateKeySeed encodes the 32-byte Ed25519 seed as "ed25519-seed:<base64>".
func EncodePrivateKeySeed(priv ed25519.PrivateKey) string {
	return "ed25519-seed:" + base64.StdEncoding.EncodeToString(priv.Seed())
}

// DecodePrivateKeySeed decodes an "ed25519-seed:<base64>" seed into a private key.
func DecodePrivateKeySeed(encoded string) (ed25519.PrivateKey, error) {
	if !strings.HasPrefix(encoded, "ed25519-seed:") {
		return nil, fmt.Errorf("seed missing ed25519-seed: prefix")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, "ed25519-seed:"))
	if err != nil {
		return nil, fmt.Errorf("decode seed: %w", err)
	}
	if len(raw) != ed25519.SeedSize {
		return nil, fmt.Errorf("invalid ed25519 seed length: %d", len(raw))
	}
	return ed25519.NewKeyFromSeed(raw), nil
}

// CanonicalHandleBinding builds the canonical string signed by rootKey for handleSig.
func CanonicalHandleBinding(handle, endpoint, rootKey string) string {
	return strings.Join([]string{
		"myu-handle-v1",
		strings.ToLower(strings.TrimSpace(handle)),
		strings.TrimSpace(endpoint),
		strings.TrimSpace(rootKey),
	}, "\n")
}

// SignHandleBinding signs a node's handle + endpoint binding with rootPriv.
func SignHandleBinding(rootPriv ed25519.PrivateKey, handle, endpoint string) string {
	rootKey := EncodePublicKey(rootPriv.Public().(ed25519.PublicKey))
	msg := CanonicalHandleBinding(handle, endpoint, rootKey)
	return EncodeSignature(ed25519.Sign(rootPriv, []byte(msg)))
}

// VerifyHandleBinding verifies a manifest's handleSig against its rootKey.
func VerifyHandleBinding(m Manifest) error {
	pub, err := DecodePublicKey(m.RootKey)
	if err != nil {
		return fmt.Errorf("rootKey: %w", err)
	}
	sig, err := DecodeSignature(m.HandleSig)
	if err != nil {
		return fmt.Errorf("handleSig: %w", err)
	}
	msg := CanonicalHandleBinding(m.Handle, m.Endpoint, m.RootKey)
	if !ed25519.Verify(pub, []byte(msg), sig) {
		return errors.New("invalid handleSig")
	}
	return nil
}

// CanonicalAttestationPayload builds the canonical string signed by issuerRootKey for myu-attest-v1.
func CanonicalAttestationPayload(att Attestation) string {
	return strings.Join([]string{
		"myu-attest-v1",
		strings.ToLower(strings.TrimSpace(att.Claim)),
		strings.TrimSpace(att.SubjectRootKey),
		strings.TrimSpace(att.IssuerRootKey),
		strings.ToLower(strings.TrimSpace(att.Method)),
		strings.TrimSpace(att.IssuedAt),
		strings.TrimSpace(att.ExpiresAt),
	}, "\n")
}

// SignAttestation signs a myu-attest-v1 claim using issuerPriv, populating IssuerRootKey and Sig.
func SignAttestation(issuerPriv ed25519.PrivateKey, att *Attestation) {
	att.Claim = strings.ToLower(strings.TrimSpace(att.Claim))
	att.Method = strings.ToLower(strings.TrimSpace(att.Method))
	att.IssuerRootKey = EncodePublicKey(issuerPriv.Public().(ed25519.PublicKey))
	if att.IssuedAt == "" {
		att.IssuedAt = time.Now().UTC().Format(time.RFC3339)
	}
	msg := CanonicalAttestationPayload(*att)
	att.Sig = EncodeSignature(ed25519.Sign(issuerPriv, []byte(msg)))
}

// VerifyAttestation cryptographically verifies a myu-attest-v1 signature and optional expiry.
func VerifyAttestation(att Attestation, now time.Time) error {
	if strings.TrimSpace(att.Claim) == "" {
		return errors.New("attestation missing claim")
	}
	if _, err := DecodePublicKey(att.SubjectRootKey); err != nil {
		return fmt.Errorf("subjectRootKey: %w", err)
	}
	issuerPub, err := DecodePublicKey(att.IssuerRootKey)
	if err != nil {
		return fmt.Errorf("issuerRootKey: %w", err)
	}
	sig, err := DecodeSignature(att.Sig)
	if err != nil {
		return fmt.Errorf("sig: %w", err)
	}
	if att.IssuedAt == "" {
		return errors.New("attestation missing issuedAt")
	}
	if _, err := time.Parse(time.RFC3339, att.IssuedAt); err != nil {
		return fmt.Errorf("invalid issuedAt: %w", err)
	}
	if att.ExpiresAt != "" {
		exp, err := time.Parse(time.RFC3339, att.ExpiresAt)
		if err != nil {
			return fmt.Errorf("invalid expiresAt: %w", err)
		}
		if now.After(exp) {
			return errors.New("attestation expired")
		}
	}
	msg := CanonicalAttestationPayload(att)
	if !ed25519.Verify(issuerPub, []byte(msg), sig) {
		return errors.New("invalid attestation signature")
	}
	return nil
}

// NormalizeScopes trims, lowercases, deduplicates, and sorts device scopes deterministically.
func NormalizeScopes(scopes []string) []string {
	if len(scopes) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(scopes))
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		norm := strings.ToLower(strings.TrimSpace(s))
		if norm == "" {
			continue
		}
		if _, ok := seen[norm]; !ok {
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	sort.Strings(out)
	return out
}

// ValidateScopes verifies every scope is one of the known standard scopes.
func ValidateScopes(scopes []string) ([]string, error) {
	norm := NormalizeScopes(scopes)
	if len(norm) == 0 {
		return nil, errors.New("choose at least one device scope")
	}
	for _, s := range norm {
		switch s {
		case ScopeOwnerAdmin, ScopeOwnerRead, ScopeOwnerSocial, ScopePeerVisit, ScopeStewardDraft:
		default:
			return nil, fmt.Errorf("unknown device scope %q", s)
		}
	}
	return norm, nil
}

// EffectiveScopes denies all authority for unscoped or invalid certificates.
func EffectiveScopes(scopes []string) []string {
	norm, _ := ValidateScopes(scopes)
	return norm
}

// HasScope returns true if the granted scopes satisfy requiredScope (owner:admin implies all).
func HasScope(granted []string, requiredScope string) bool {
	eff := EffectiveScopes(granted)
	for _, s := range eff {
		if s == ScopeOwnerAdmin || s == requiredScope {
			return true
		}
	}
	return false
}

// HasAnyScope returns true if granted scopes satisfy at least one of requiredScopes.
func HasAnyScope(granted []string, requiredScopes ...string) bool {
	for _, req := range requiredScopes {
		if HasScope(granted, req) {
			return true
		}
	}
	return false
}

// DeviceHasScope checks whether dk is authorized for requiredScope.
func DeviceHasScope(dk DeviceKey, requiredScope string) bool {
	return HasScope(dk.Scopes, requiredScope)
}

// CanonicalDeviceCert builds the canonical string signed by rootKey for device rootSig.
func CanonicalDeviceCert(rootKey string, dk DeviceKey) string {
	lines := []string{
		"myu-device-v1",
		strings.TrimSpace(rootKey),
		strings.TrimSpace(dk.KeyID),
		strings.TrimSpace(dk.PublicKey),
		strings.TrimSpace(dk.CreatedAt),
		strings.TrimSpace(dk.ExpiresAt),
	}
	if normScopes := NormalizeScopes(dk.Scopes); len(normScopes) > 0 {
		lines = append(lines, "scopes:"+strings.Join(normScopes, ","))
	}
	return strings.Join(lines, "\n")
}

// SignDeviceCert signs a device key delegation certificate with rootPriv.
func SignDeviceCert(rootPriv ed25519.PrivateKey, dk *DeviceKey) {
	dk.Scopes = NormalizeScopes(dk.Scopes)
	rootKey := EncodePublicKey(rootPriv.Public().(ed25519.PublicKey))
	msg := CanonicalDeviceCert(rootKey, *dk)
	dk.RootSig = EncodeSignature(ed25519.Sign(rootPriv, []byte(msg)))
}

// VerifyDeviceCert verifies that dk was signed by rootKey and is not expired at now.
func VerifyDeviceCert(rootKey string, dk DeviceKey, now time.Time) error {
	rootPub, err := DecodePublicKey(rootKey)
	if err != nil {
		return fmt.Errorf("rootKey: %w", err)
	}
	if _, err := DecodePublicKey(dk.PublicKey); err != nil {
		return fmt.Errorf("device publicKey: %w", err)
	}
	sig, err := DecodeSignature(dk.RootSig)
	if err != nil {
		return fmt.Errorf("device rootSig: %w", err)
	}
	if dk.ExpiresAt != "" {
		exp, err := time.Parse(time.RFC3339, dk.ExpiresAt)
		if err != nil {
			return fmt.Errorf("invalid expiresAt: %w", err)
		}
		if now.After(exp) {
			return errors.New("device certificate expired")
		}
	}
	msg := CanonicalDeviceCert(rootKey, dk)
	if !ed25519.Verify(rootPub, []byte(msg), sig) {
		return errors.New("invalid device rootSig")
	}
	return nil
}

// CanonicalOrigin normalizes scheme://host[:port], omitting default 80/443 ports.
func CanonicalOrigin(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Host)
	if scheme == "https" && strings.HasSuffix(host, ":443") {
		host = strings.TrimSuffix(host, ":443")
	}
	if scheme == "http" && strings.HasSuffix(host, ":80") {
		host = strings.TrimSuffix(host, ":80")
	}
	return scheme + "://" + host
}

// CanonicalPathAndQuery formats path + lexicographically sorted RFC 3986 query string.
func CanonicalPathAndQuery(u *url.URL) string {
	path := u.Path
	if path == "" {
		path = "/"
	}
	if u.RawQuery == "" {
		return path
	}
	q := u.Query()
	type kv struct {
		k, v string
	}
	pairs := make([]kv, 0, len(q))
	for k, vs := range q {
		for _, v := range vs {
			pairs = append(pairs, kv{k: k, v: v})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	var b strings.Builder
	b.WriteString(path)
	b.WriteByte('?')
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(rfc3986Escape(p.k))
		b.WriteByte('=')
		b.WriteString(rfc3986Escape(p.v))
	}
	return b.String()
}

func rfc3986Escape(s string) string {
	// url.QueryEscape encodes space as '+', whereas RFC 3986 uses '%20'.
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

// BodySHA256Hex returns the lowercase hex SHA-256 of body bytes.
func BodySHA256Hex(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// CanonicalHTTPString constructs the exact canonical signing payload for an HTTP request.
func CanonicalHTTPString(method, origin, pathAndQuery, timestamp, nonce string, body []byte) string {
	return strings.Join([]string{
		"myu-http-v1",
		strings.ToUpper(strings.TrimSpace(method)),
		strings.ToLower(strings.TrimSpace(origin)),
		pathAndQuery,
		strings.TrimSpace(timestamp),
		strings.TrimSpace(nonce),
		BodySHA256Hex(body),
	}, "\n")
}

// RandomToken returns a URL-safe base64 random token with at least nBytes of entropy.
func RandomToken(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// SignHTTPRequest attaches all required X-Myu-* signature headers to req.
func SignHTTPRequest(req *http.Request, actorHandle, keyID string, devicePriv ed25519.PrivateKey, body []byte, now time.Time, nonce string) error {
	if req.URL == nil {
		return errors.New("request URL is nil")
	}
	method := strings.ToUpper(req.Method)
	if method == http.MethodPost && nonce == "" {
		var err error
		nonce, err = RandomToken(16)
		if err != nil {
			return fmt.Errorf("generate nonce: %w", err)
		}
	}
	ts := strconv.FormatInt(now.Unix(), 10)
	origin := CanonicalOrigin(req.URL)
	pq := CanonicalPathAndQuery(req.URL)
	payload := CanonicalHTTPString(method, origin, pq, ts, nonce, body)
	sig := EncodeSignature(ed25519.Sign(devicePriv, []byte(payload)))

	req.Header.Set(HeaderActor, strings.ToLower(strings.TrimSpace(actorHandle)))
	req.Header.Set(HeaderKeyID, keyID)
	req.Header.Set(HeaderTimestamp, ts)
	if nonce != "" {
		req.Header.Set(HeaderNonce, nonce)
	}
	req.Header.Set(HeaderSignature, sig)
	return nil
}

// VerifyHTTPRequestSignature verifies the timestamp window, POST nonce, and Ed25519 signature.
func VerifyHTTPRequestSignature(
	req *http.Request,
	targetOrigin string,
	body []byte,
	devicePub ed25519.PublicKey,
	now time.Time,
	window time.Duration,
	nonces *NonceCache,
) error {
	if window <= 0 {
		window = DefaultReplayWindow
	}
	tsStr := strings.TrimSpace(req.Header.Get(HeaderTimestamp))
	if tsStr == "" {
		return errors.New("missing X-Myu-Timestamp")
	}
	tsUnix, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return errors.New("invalid X-Myu-Timestamp")
	}
	diff := now.Sub(time.Unix(tsUnix, 0))
	if diff < -window || diff > window {
		return errors.New("request timestamp outside replay window")
	}

	nonce := strings.TrimSpace(req.Header.Get(HeaderNonce))
	method := strings.ToUpper(req.Method)
	if method == http.MethodPost && nonce == "" {
		return errors.New("missing X-Myu-Nonce on POST request")
	}

	sigStr := strings.TrimSpace(req.Header.Get(HeaderSignature))
	sig, err := DecodeSignature(sigStr)
	if err != nil {
		return fmt.Errorf("invalid X-Myu-Signature: %w", err)
	}

	pq := CanonicalPathAndQuery(req.URL)
	payload := CanonicalHTTPString(method, targetOrigin, pq, tsStr, nonce, body)
	if !ed25519.Verify(devicePub, []byte(payload), sig) {
		return errors.New("signature verification failed")
	}

	if nonce != "" && nonces != nil {
		actor := strings.ToLower(strings.TrimSpace(req.Header.Get(HeaderActor)))
		cacheKey := actor + ":" + nonce
		if !nonces.CheckAndRecord(cacheKey, now, window*2) {
			return errors.New("replayed request nonce")
		}
	}
	return nil
}

// NonceCache is an in-memory replay cache with automatic TTL pruning.
type NonceCache struct {
	mu      sync.Mutex
	entries map[string]time.Time
}

// NewNonceCache initializes a NonceCache.
func NewNonceCache() *NonceCache {
	return &NonceCache{entries: make(map[string]time.Time)}
}

// CheckAndRecord returns false if key was already seen and not expired; otherwise records it.
func (c *NonceCache) CheckAndRecord(key string, now time.Time, ttl time.Duration) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, exp := range c.entries {
		if now.After(exp) {
			delete(c.entries, k)
		}
	}
	if exp, exists := c.entries[key]; exists && !now.After(exp) {
		return false
	}
	c.entries[key] = now.Add(ttl)
	return true
}
