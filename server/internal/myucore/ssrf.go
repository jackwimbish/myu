package myucore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

const (
	DefaultManifestMaxBytes = 64 * 1024 // 64 KiB
	DefaultManifestTTL      = 5 * time.Minute
	DefaultHTTPTimeout      = 5 * time.Second
)

// SSRFConfig controls outbound network safety for manifest & peer lookups.
type SSRFConfig struct {
	AllowLoopback bool // ONLY true for local development / automated tests
	Timeout       time.Duration
}

// IsBlockedIP returns true if addr is private, loopback, link-local, multicast, or unspecified.
func IsBlockedIP(addr netip.Addr, allowLoopback bool) bool {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return true
	}
	if addr.IsLoopback() {
		return !allowLoopback
	}
	if addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() {
		return true
	}
	// Block CGNAT 100.64.0.0/10 (RFC 6598) as non-public.
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	if cgnat.Contains(addr) {
		return true
	}
	return false
}

// CheckDialAddress validates a resolved host:port dial target against SSRF rules.
func CheckDialAddress(address string, allowLoopback bool) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("ssrf: invalid dial address %q: %w", address, err)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("ssrf: non-IP dial target %q: %w", host, err)
	}
	if IsBlockedIP(addr, allowLoopback) {
		return fmt.Errorf("ssrf: blocked non-public IP %s", addr.String())
	}
	return nil
}

// NewSSRFSafeHTTPClient creates an http.Client whose dialer blocks private/internal IPs post-DNS.
func NewSSRFSafeHTTPClient(cfg SSRFConfig) *http.Client {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultHTTPTimeout
	}
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			return CheckDialAddress(address, cfg.AllowLoopback)
		},
	}
	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ForceAttemptHTTP2:     true,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
}

type cachedManifest struct {
	manifest  Manifest
	expiresAt time.Time
}

// ManifestResolver fetches, validates, and caches external node manifests safely.
type ManifestResolver struct {
	client         *http.Client
	allowLocalHTTP bool
	ttl            time.Duration
	maxBytes       int64

	mu    sync.RWMutex
	cache map[string]cachedManifest
}

// NewManifestResolver creates a ManifestResolver with SSRF protection and short-TTL caching.
func NewManifestResolver(cfg SSRFConfig, ttl time.Duration) *ManifestResolver {
	return NewManifestResolverWithClient(NewSSRFSafeHTTPClient(cfg), cfg.AllowLoopback, ttl)
}

// NewManifestResolverWithClient creates a ManifestResolver using a custom http.Client (e.g. for in-memory tests).
func NewManifestResolverWithClient(client *http.Client, allowLocalHTTP bool, ttl time.Duration) *ManifestResolver {
	if ttl <= 0 {
		ttl = DefaultManifestTTL
	}
	return &ManifestResolver{
		client:         client,
		allowLocalHTTP: allowLocalHTTP,
		ttl:            ttl,
		maxBytes:       DefaultManifestMaxBytes,
		cache:          make(map[string]cachedManifest),
	}
}

// Client returns the underlying SSRF-safe HTTP client for peer calls.
func (r *ManifestResolver) Client() *http.Client {
	return r.client
}

// Resolve fetches and validates a handle's manifest (using short-TTL cache).
func (r *ManifestResolver) Resolve(ctx context.Context, rawHandle string) (Manifest, error) {
	parsed, err := ParseHandle(rawHandle, r.allowLocalHTTP)
	if err != nil {
		return Manifest{}, fmt.Errorf("parse handle: %w", err)
	}

	now := time.Now()
	r.mu.RLock()
	if entry, ok := r.cache[parsed.Normalized]; ok && now.Before(entry.expiresAt) {
		r.mu.RUnlock()
		return entry.manifest, nil
	}
	r.mu.RUnlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.ManifestURL, nil)
	if err != nil {
		return Manifest{}, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := r.client.Do(req)
	if err != nil {
		return Manifest{}, fmt.Errorf("fetch manifest %s: %w", parsed.ManifestURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return Manifest{}, fmt.Errorf("manifest %s returned status %d", parsed.ManifestURL, resp.StatusCode)
	}

	limited := io.LimitReader(resp.Body, r.maxBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return Manifest{}, fmt.Errorf("read manifest: %w", err)
	}
	if int64(len(raw)) > r.maxBytes {
		return Manifest{}, errors.New("manifest exceeds size limit")
	}

	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return Manifest{}, fmt.Errorf("decode manifest: %w", err)
	}

	// Ensure manifest handle matches requested handle and handleSig is cryptographically valid.
	mParsed, err := ParseHandle(m.Handle, r.allowLocalHTTP)
	if err != nil || mParsed.Normalized != parsed.Normalized {
		return Manifest{}, fmt.Errorf("manifest handle mismatch: got %q want %q", m.Handle, parsed.Normalized)
	}
	if err := VerifyHandleBinding(m); err != nil {
		return Manifest{}, fmt.Errorf("verify handle binding: %w", err)
	}

	r.mu.Lock()
	r.cache[parsed.Normalized] = cachedManifest{
		manifest:  m,
		expiresAt: now.Add(r.ttl),
	}
	r.mu.Unlock()

	return m, nil
}

// Invalidate drops a cached manifest (useful after revocation or key mismatch).
func (r *ManifestResolver) Invalidate(rawHandle string) {
	parsed, err := ParseHandle(rawHandle, r.allowLocalHTTP)
	if err != nil {
		return
	}
	r.mu.Lock()
	delete(r.cache, parsed.Normalized)
	r.mu.Unlock()
}

// FindVerifiedDeviceKey finds keyID in manifest and validates its rootSig delegation cert.
func FindVerifiedDeviceKey(m Manifest, keyID string, now time.Time) (DeviceKey, error) {
	for _, dk := range m.DeviceKeys {
		if dk.KeyID == keyID {
			if err := VerifyDeviceCert(m.RootKey, dk, now); err != nil {
				return DeviceKey{}, err
			}
			return dk, nil
		}
	}
	return DeviceKey{}, fmt.Errorf("device key %q not found in manifest", keyID)
}
