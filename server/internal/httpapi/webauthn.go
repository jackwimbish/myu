package httpapi

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	coseAlgES256 = -7
	coseAlgEdDSA = -8
	coseAlgRS256 = -257
)

type webauthnChallenge struct {
	Kind      string // "register" | "login"
	RPID      string
	Origin    string
	ExpiresAt time.Time
}

type webauthnChallengeStore struct {
	mu    sync.Mutex
	items map[string]webauthnChallenge
}

func newWebAuthnChallengeStore() *webauthnChallengeStore {
	return &webauthnChallengeStore{items: make(map[string]webauthnChallenge)}
}

func (c *webauthnChallengeStore) Issue(kind, rpID, origin string, ttl time.Duration) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	tok := base64.RawURLEncoding.EncodeToString(raw)
	now := time.Now().UTC()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.items) > 1024 {
		for k, v := range c.items {
			if now.After(v.ExpiresAt) {
				delete(c.items, k)
			}
		}
	}
	c.items[tok] = webauthnChallenge{
		Kind:      kind,
		RPID:      rpID,
		Origin:    origin,
		ExpiresAt: now.Add(ttl),
	}
	return tok, nil
}

func (c *webauthnChallengeStore) Consume(tok, expectedKind string) (webauthnChallenge, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch, ok := c.items[tok]
	if !ok {
		return webauthnChallenge{}, false
	}
	delete(c.items, tok) // single-use atomic consumption
	if ch.Kind != expectedKind || time.Now().UTC().After(ch.ExpiresAt) {
		return webauthnChallenge{}, false
	}
	return ch, true
}

// webauthnRPInfo derives (rpID, expectedOrigin) from the incoming HTTP request and node config.
func (s *Server) webauthnRPInfo(r *http.Request) (rpID string, origin string) {
	cfg := s.Store.Config()
	host := strings.TrimSpace(r.Host)
	if host == "" {
		if u, err := url.Parse(cfg.Endpoint); err == nil {
			host = u.Host
		}
	}
	scheme := "http"
	if isHTTPSRequest(r) || strings.EqualFold(r.URL.Scheme, "https") {
		scheme = "https"
	} else if originHdr := strings.TrimSpace(r.Header.Get("Origin")); strings.HasPrefix(strings.ToLower(originHdr), "https://") {
		scheme = "https"
	} else if u, err := url.Parse(cfg.Endpoint); err == nil && strings.EqualFold(u.Scheme, "https") && strings.EqualFold(u.Host, host) {
		scheme = "https"
	}
	rpID = host
	if h, _, err := net.SplitHostPort(host); err == nil {
		rpID = h
	}
	rpID = strings.Trim(strings.ToLower(rpID), "[]")
	origin = fmt.Sprintf("%s://%s", scheme, strings.ToLower(host))
	return rpID, origin
}

func (s *Server) handleOwnerListPasskeys(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListPasskeys(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"passkeys": list})
}

func (s *Server) handleOwnerDeletePasskey(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.Store.DeletePasskey(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, "passkey not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "id": id})
}

// handlePasskeyRegisterBegin creates a WebAuthn registration challenge for the authenticated owner.
func (s *Server) handlePasskeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	cfg := s.Store.Config()
	rpID, origin := s.webauthnRPInfo(r)
	challenge, err := s.challenges.Issue("register", rpID, origin, 5*time.Minute)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create challenge")
		return
	}
	existing, _ := s.Store.ListPasskeys(r.Context())
	exclude := make([]map[string]any, 0, len(existing))
	for _, pk := range existing {
		exclude = append(exclude, map[string]any{
			"type": "public-key",
			"id":   pk.CredentialID,
		})
	}
	userIDSum := sha256.Sum256([]byte(cfg.RootKey))
	displayName := cfg.DisplayName
	if displayName == "" {
		displayName = cfg.Handle
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"challenge": challenge,
		"rp": map[string]string{
			"id":   rpID,
			"name": "myu (" + cfg.Handle + ")",
		},
		"user": map[string]string{
			"id":          base64.RawURLEncoding.EncodeToString(userIDSum[:]),
			"name":        cfg.Handle,
			"displayName": displayName,
		},
		"pubKeyCredParams": []map[string]any{
			{"type": "public-key", "alg": coseAlgES256},
			{"type": "public-key", "alg": coseAlgEdDSA},
			{"type": "public-key", "alg": coseAlgRS256},
		},
		"authenticatorSelection": map[string]any{
			"residentKey":      "preferred",
			"userVerification": "preferred",
		},
		"attestation":        "none",
		"timeout":            60000,
		"excludeCredentials": exclude,
	})
}

// handlePasskeyRegisterFinish verifies an attestationObject + clientDataJSON and saves the passkey.
func (s *Server) handlePasskeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyLimited(r, 128<<10)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		Challenge         string `json:"challenge"`
		Label             string `json:"label"`
		ClientDataJSON    string `json:"clientDataJSON"`    // base64url
		AttestationObject string `json:"attestationObject"` // base64url
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	ch, ok := s.challenges.Consume(req.Challenge, "register")
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid or expired registration challenge")
		return
	}

	clientDataBytes, err := decodeBase64URL(req.ClientDataJSON)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid clientDataJSON encoding")
		return
	}
	if err := verifyClientData(clientDataBytes, "webauthn.create", req.Challenge, ch.Origin); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	attBytes, err := decodeBase64URL(req.AttestationObject)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid attestationObject encoding")
		return
	}
	credID, pubSPKI, alg, signCount, err := parseAttestationObject(attBytes, ch.RPID)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid attestation: %v", err))
		return
	}

	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = "Passkey (" + friendlySessionLabel(r.UserAgent()) + ")"
	}
	rec, err := s.Store.CreatePasskey(r.Context(), base64.RawURLEncoding.EncodeToString(credID), pubSPKI, alg, signCount, label)
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"passkey": rec})
}

// handlePasskeyLoginBegin issues a WebAuthn assertion challenge for passwordless owner sign-in.
func (s *Server) handlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	ip := clientIP(r)
	if s.loginLimiter != nil {
		if ok, retryAfter := s.loginLimiter.check(ip, now); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())))
			writeError(w, http.StatusTooManyRequests, "too many failed sign-in attempts; try again later")
			return
		}
	}

	passkeys, err := s.Store.ListPasskeys(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(passkeys) == 0 {
		writeError(w, http.StatusNotFound, "no passkeys enrolled on this Home Node")
		return
	}
	rpID, origin := s.webauthnRPInfo(r)
	challenge, err := s.challenges.Issue("login", rpID, origin, 5*time.Minute)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create challenge")
		return
	}
	allow := make([]map[string]any, 0, len(passkeys))
	for _, pk := range passkeys {
		allow = append(allow, map[string]any{
			"type": "public-key",
			"id":   pk.CredentialID,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"challenge":        challenge,
		"rpId":             rpID,
		"timeout":          60000,
		"userVerification": "preferred",
		"allowCredentials": allow,
	})
}

// handlePasskeyLoginFinish verifies a WebAuthn assertion and issues an HttpOnly browser session cookie.
func (s *Server) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	ip := clientIP(r)
	if s.loginLimiter != nil {
		if ok, retryAfter := s.loginLimiter.check(ip, now); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())))
			writeError(w, http.StatusTooManyRequests, "too many failed sign-in attempts; try again later")
			return
		}
	}

	body, err := readBodyLimited(r, 128<<10)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		Challenge         string `json:"challenge"`
		CredentialID      string `json:"credentialId"`      // base64url
		ClientDataJSON    string `json:"clientDataJSON"`    // base64url
		AuthenticatorData string `json:"authenticatorData"` // base64url
		Signature         string `json:"signature"`         // base64url
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	fail := func(code int, msg string) {
		if s.loginLimiter != nil {
			s.loginLimiter.recordFailure(ip, now)
		}
		writeError(w, code, msg)
	}

	ch, ok := s.challenges.Consume(req.Challenge, "login")
	if !ok {
		fail(http.StatusUnauthorized, "invalid or expired sign-in challenge")
		return
	}
	pk, found, err := s.Store.GetPasskeyByCredentialID(r.Context(), strings.TrimRight(strings.TrimSpace(req.CredentialID), "="))
	if err != nil || !found {
		fail(http.StatusUnauthorized, "unknown passkey credential")
		return
	}

	clientDataBytes, err := decodeBase64URL(req.ClientDataJSON)
	if err != nil {
		fail(http.StatusBadRequest, "invalid clientDataJSON encoding")
		return
	}
	if err := verifyClientData(clientDataBytes, "webauthn.get", req.Challenge, ch.Origin); err != nil {
		fail(http.StatusUnauthorized, err.Error())
		return
	}

	authData, err := decodeBase64URL(req.AuthenticatorData)
	if err != nil || len(authData) < 37 {
		fail(http.StatusUnauthorized, "invalid authenticatorData")
		return
	}
	rpHash := sha256.Sum256([]byte(ch.RPID))
	if subtle.ConstantTimeCompare(authData[:32], rpHash[:]) != 1 {
		fail(http.StatusUnauthorized, "rpIdHash mismatch")
		return
	}
	flags := authData[32]
	if flags&0x01 == 0 {
		fail(http.StatusUnauthorized, "user presence flag not set")
		return
	}
	newSignCount := binary.BigEndian.Uint32(authData[33:37])
	// Per W3C WebAuthn §7.2: if either counter is non-zero, signCount must strictly increase;
	// synced passkeys (Apple/1Password/Google) legitimately keep signCount == 0.
	if (pk.SignCount > 0 || newSignCount > 0) && newSignCount <= pk.SignCount {
		fail(http.StatusUnauthorized, "passkey signCount did not advance (possible cloned authenticator)")
		return
	}

	sigBytes, err := decodeBase64URL(req.Signature)
	if err != nil {
		fail(http.StatusUnauthorized, "invalid signature encoding")
		return
	}
	clientHash := sha256.Sum256(clientDataBytes)
	signedPayload := make([]byte, len(authData)+len(clientHash))
	copy(signedPayload, authData)
	copy(signedPayload[len(authData):], clientHash[:])

	if err := verifyWebAuthnSignature(pk.PublicKeySPKI, pk.Alg, signedPayload, sigBytes); err != nil {
		fail(http.StatusUnauthorized, "invalid passkey signature")
		return
	}

	if s.loginLimiter != nil {
		s.loginLimiter.reset(ip)
	}
	_ = s.Store.TouchPasskey(r.Context(), pk.ID, newSignCount, now)

	label := friendlySessionLabel(r.UserAgent()) + " · Passkey"
	sess, rawTok, err := s.Store.CreateSession(r.Context(), label, 30*24*time.Hour)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    rawTok,
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPSRequest(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   30 * 24 * 3600,
	})
	cfg := s.Store.Config()
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"session":       sess,
		"handle":        cfg.Handle,
		"displayName":   cfg.DisplayName,
	})
}

func decodeBase64URL(s string) ([]byte, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	return base64.RawURLEncoding.DecodeString(s)
}

func verifyClientData(raw []byte, expectedType, expectedChallenge, expectedOrigin string) error {
	var cd struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}
	if err := json.Unmarshal(raw, &cd); err != nil {
		return errors.New("malformed clientDataJSON")
	}
	if cd.Type != expectedType {
		return fmt.Errorf("unexpected clientData type %q", cd.Type)
	}
	if subtle.ConstantTimeCompare([]byte(strings.TrimRight(cd.Challenge, "=")), []byte(strings.TrimRight(expectedChallenge, "="))) != 1 {
		return errors.New("challenge mismatch")
	}
	if !strings.EqualFold(strings.TrimSuffix(cd.Origin, "/"), strings.TrimSuffix(expectedOrigin, "/")) {
		return fmt.Errorf("origin mismatch: got %q want %q", cd.Origin, expectedOrigin)
	}
	return nil
}

func verifyWebAuthnSignature(pubSPKI []byte, alg int, signedPayload, sig []byte) error {
	pub, err := x509.ParsePKIXPublicKey(pubSPKI)
	if err != nil {
		return err
	}
	switch alg {
	case coseAlgES256:
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("key type mismatch for ES256")
		}
		digest := sha256.Sum256(signedPayload)
		if !ecdsa.VerifyASN1(ecPub, digest[:], sig) {
			return errors.New("ES256 signature verification failed")
		}
		return nil
	case coseAlgEdDSA:
		edPub, ok := pub.(ed25519.PublicKey)
		if !ok {
			return errors.New("key type mismatch for Ed25519")
		}
		if !ed25519.Verify(edPub, signedPayload, sig) {
			return errors.New("Ed25519 signature verification failed")
		}
		return nil
	case coseAlgRS256:
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("key type mismatch for RS256")
		}
		digest := sha256.Sum256(signedPayload)
		return rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, digest[:], sig)
	default:
		return fmt.Errorf("unsupported COSE alg %d", alg)
	}
}

// parseAttestationObject decodes a CBOR WebAuthn attestationObject and extracts
// (credentialID, SPKI public key bytes, COSE alg, signCount) while checking rpIdHash and UP/AT flags.
func parseAttestationObject(attBytes []byte, rpID string) ([]byte, []byte, int, uint32, error) {
	dec := &cborDecoder{b: attBytes}
	topVal, err := dec.readValue()
	if err != nil {
		return nil, nil, 0, 0, fmt.Errorf("decode CBOR attestationObject: %w", err)
	}
	topMap, ok := topVal.(map[any]any)
	if !ok {
		return nil, nil, 0, 0, errors.New("attestationObject must be a CBOR map")
	}
	authData, ok := topMap["authData"].([]byte)
	if !ok || len(authData) < 55 {
		return nil, nil, 0, 0, errors.New("missing or truncated authData")
	}
	rpHash := sha256.Sum256([]byte(rpID))
	if subtle.ConstantTimeCompare(authData[:32], rpHash[:]) != 1 {
		return nil, nil, 0, 0, errors.New("rpIdHash mismatch")
	}
	flags := authData[32]
	if flags&0x01 == 0 {
		return nil, nil, 0, 0, errors.New("user presence flag not set")
	}
	if flags&0x40 == 0 {
		return nil, nil, 0, 0, errors.New("attested credential data flag not set")
	}
	signCount := binary.BigEndian.Uint32(authData[33:37])
	credIDLen := int(binary.BigEndian.Uint16(authData[53:55]))
	if credIDLen == 0 || len(authData) < 55+credIDLen+1 {
		return nil, nil, 0, 0, errors.New("invalid credentialId length")
	}
	credID := append([]byte(nil), authData[55:55+credIDLen]...)
	coseBytes := authData[55+credIDLen:]

	coseDec := &cborDecoder{b: coseBytes}
	coseVal, err := coseDec.readValue()
	if err != nil {
		return nil, nil, 0, 0, fmt.Errorf("decode COSE key: %w", err)
	}
	coseMap, ok := coseVal.(map[any]any)
	if !ok {
		return nil, nil, 0, 0, errors.New("COSE key must be a CBOR map")
	}
	pubSPKI, alg, err := coseKeyToSPKI(coseMap)
	if err != nil {
		return nil, nil, 0, 0, err
	}
	return credID, pubSPKI, alg, signCount, nil
}

func coseKeyToSPKI(m map[any]any) ([]byte, int, error) {
	kty, ok1 := asInt64(m[int64(1)])
	alg, ok2 := asInt64(m[int64(3)])
	if !ok1 || !ok2 {
		return nil, 0, errors.New("COSE key missing kty or alg")
	}
	switch {
	case kty == 2 && alg == coseAlgES256:
		crv, _ := asInt64(m[int64(-1)])
		xBytes, okX := m[int64(-2)].([]byte)
		yBytes, okY := m[int64(-3)].([]byte)
		if crv != 1 || !okX || !okY || len(xBytes) != 32 || len(yBytes) != 32 {
			return nil, 0, errors.New("invalid ES256 P-256 COSE key")
		}
		x := new(big.Int).SetBytes(xBytes)
		y := new(big.Int).SetBytes(yBytes)
		if !elliptic.P256().IsOnCurve(x, y) {
			return nil, 0, errors.New("ES256 point not on P-256 curve")
		}
		spki, err := x509.MarshalPKIXPublicKey(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y})
		return spki, coseAlgES256, err

	case kty == 1 && alg == coseAlgEdDSA:
		crv, _ := asInt64(m[int64(-1)])
		pubBytes, okP := m[int64(-2)].([]byte)
		if crv != 6 || !okP || len(pubBytes) != ed25519.PublicKeySize {
			return nil, 0, errors.New("invalid Ed25519 COSE key")
		}
		spki, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(pubBytes))
		return spki, coseAlgEdDSA, err

	case kty == 3 && alg == coseAlgRS256:
		nBytes, okN := m[int64(-1)].([]byte)
		eBytes, okE := m[int64(-2)].([]byte)
		if !okN || !okE || len(nBytes) < 128 || len(eBytes) == 0 || len(eBytes) > 8 {
			return nil, 0, errors.New("invalid RS256 COSE key")
		}
		eInt := int(new(big.Int).SetBytes(eBytes).Int64())
		if eInt < 3 {
			return nil, 0, errors.New("invalid RSA exponent")
		}
		spki, err := x509.MarshalPKIXPublicKey(&rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: eInt,
		})
		return spki, coseAlgRS256, err

	default:
		return nil, 0, fmt.Errorf("unsupported COSE key kty=%d alg=%d", kty, alg)
	}
}

func asInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case uint64:
		return int64(n), true
	default:
		return 0, false
	}
}

// Minimal RFC 8949 CBOR decoder (zero external dependencies) for WebAuthn attestationObject & COSE keys.
type cborDecoder struct {
	b     []byte
	pos   int
	depth int
}

func (d *cborDecoder) readByte() (byte, error) {
	if d.pos >= len(d.b) {
		return 0, errors.New("unexpected EOF in CBOR")
	}
	v := d.b[d.pos]
	d.pos++
	return v, nil
}

func (d *cborDecoder) readUint(ai byte) (uint64, error) {
	switch {
	case ai < 24:
		return uint64(ai), nil
	case ai == 24:
		v, err := d.readByte()
		return uint64(v), err
	case ai == 25:
		if d.pos+2 > len(d.b) {
			return 0, errors.New("truncated CBOR uint16")
		}
		v := uint64(binary.BigEndian.Uint16(d.b[d.pos : d.pos+2]))
		d.pos += 2
		return v, nil
	case ai == 26:
		if d.pos+4 > len(d.b) {
			return 0, errors.New("truncated CBOR uint32")
		}
		v := uint64(binary.BigEndian.Uint32(d.b[d.pos : d.pos+4]))
		d.pos += 4
		return v, nil
	case ai == 27:
		if d.pos+8 > len(d.b) {
			return 0, errors.New("truncated CBOR uint64")
		}
		v := binary.BigEndian.Uint64(d.b[d.pos : d.pos+8])
		d.pos += 8
		return v, nil
	default:
		return 0, fmt.Errorf("unsupported CBOR additional info %d", ai)
	}
}

func (d *cborDecoder) readValue() (any, error) {
	if d.depth > 16 {
		return nil, errors.New("CBOR nesting too deep")
	}
	head, err := d.readByte()
	if err != nil {
		return nil, err
	}
	major := head >> 5
	ai := head & 0x1f

	switch major {
	case 0: // unsigned integer
		u, err := d.readUint(ai)
		return int64(u), err
	case 1: // negative integer (-1 - n)
		u, err := d.readUint(ai)
		return -1 - int64(u), err
	case 2: // byte string
		n, err := d.readUint(ai)
		if err != nil || n > uint64(len(d.b)-d.pos) {
			return nil, errors.New("truncated CBOR byte string")
		}
		out := append([]byte(nil), d.b[d.pos:d.pos+int(n)]...)
		d.pos += int(n)
		return out, nil
	case 3: // text string
		n, err := d.readUint(ai)
		if err != nil || n > uint64(len(d.b)-d.pos) {
			return nil, errors.New("truncated CBOR text string")
		}
		out := string(d.b[d.pos : d.pos+int(n)])
		d.pos += int(n)
		return out, nil
	case 4: // array
		n, err := d.readUint(ai)
		if err != nil || n > 1024 {
			return nil, errors.New("invalid CBOR array length")
		}
		d.depth++
		defer func() { d.depth-- }()
		arr := make([]any, 0, int(n))
		for i := 0; i < int(n); i++ {
			v, err := d.readValue()
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		return arr, nil
	case 5: // map
		n, err := d.readUint(ai)
		if err != nil || n > 1024 {
			return nil, errors.New("invalid CBOR map length")
		}
		d.depth++
		defer func() { d.depth-- }()
		m := make(map[any]any, int(n))
		for i := 0; i < int(n); i++ {
			k, err := d.readValue()
			if err != nil {
				return nil, err
			}
			v, err := d.readValue()
			if err != nil {
				return nil, err
			}
			m[k] = v
		}
		return m, nil
	case 6: // semantic tag: skip tag number, read inner value
		if _, err := d.readUint(ai); err != nil {
			return nil, err
		}
		d.depth++
		defer func() { d.depth-- }()
		return d.readValue()
	case 7: // simple/float
		switch ai {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22, 23:
			return nil, nil
		default:
			return nil, fmt.Errorf("unsupported CBOR simple value %d", ai)
		}
	default:
		return nil, errors.New("invalid CBOR major type")
	}
}
