package httpapi_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"testing"

	"myu/server/internal/httpapi"
	"myu/server/internal/myucore"
	"myu/server/internal/store"
)

// Minimal CBOR encoder helpers for constructing authentic WebAuthn attestationObjects in tests.
func cborHead(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{(major << 5) | byte(n)}
	case n < 256:
		return []byte{(major << 5) | 24, byte(n)}
	default:
		out := []byte{(major << 5) | 25, 0, 0}
		binary.BigEndian.PutUint16(out[1:], uint16(n))
		return out
	}
}
func cborUint(n uint64) []byte  { return cborHead(0, n) }
func cborNeg(n int64) []byte    { return cborHead(1, uint64(-1-n)) }
func cborBytes(b []byte) []byte { return append(cborHead(2, uint64(len(b))), b...) }
func cborText(s string) []byte  { return append(cborHead(3, uint64(len(s))), []byte(s)...) }

func buildES256Attestation(rpID string, credID []byte, pub *ecdsa.PublicKey, signCount uint32) []byte {
	xBytes := make([]byte, 32)
	yBytes := make([]byte, 32)
	pub.X.FillBytes(xBytes)
	pub.Y.FillBytes(yBytes)

	// COSE EC2 P-256 key map: {1: 2, 3: -7, -1: 1, -2: x, -3: y}
	var cose bytes.Buffer
	cose.Write(cborHead(5, 5))
	cose.Write(cborUint(1))
	cose.Write(cborUint(2))
	cose.Write(cborUint(3))
	cose.Write(cborNeg(-7))
	cose.Write(cborNeg(-1))
	cose.Write(cborUint(1))
	cose.Write(cborNeg(-2))
	cose.Write(cborBytes(xBytes))
	cose.Write(cborNeg(-3))
	cose.Write(cborBytes(yBytes))

	return wrapAttestationObject(rpID, credID, cose.Bytes(), signCount)
}

func buildEd25519Attestation(rpID string, credID []byte, pub ed25519.PublicKey, signCount uint32) []byte {
	// COSE OKP Ed25519 key map: {1: 1, 3: -8, -1: 6, -2: pub}
	var cose bytes.Buffer
	cose.Write(cborHead(5, 4))
	cose.Write(cborUint(1))
	cose.Write(cborUint(1))
	cose.Write(cborUint(3))
	cose.Write(cborNeg(-8))
	cose.Write(cborNeg(-1))
	cose.Write(cborUint(6))
	cose.Write(cborNeg(-2))
	cose.Write(cborBytes(pub))

	return wrapAttestationObject(rpID, credID, cose.Bytes(), signCount)
}

func wrapAttestationObject(rpID string, credID, coseKey []byte, signCount uint32) []byte {
	rpHash := sha256.Sum256([]byte(rpID))
	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(0x41) // UP (0x01) | AT (0x40)
	var sc [4]byte
	binary.BigEndian.PutUint32(sc[:], signCount)
	authData.Write(sc[:])
	authData.Write(make([]byte, 16)) // AAGUID
	var cidLen [2]byte
	binary.BigEndian.PutUint16(cidLen[:], uint16(len(credID)))
	authData.Write(cidLen[:])
	authData.Write(credID)
	authData.Write(coseKey)

	// attestationObject map: {"fmt": "none", "attStmt": {}, "authData": authData}
	var att bytes.Buffer
	att.Write(cborHead(5, 3))
	att.Write(cborText("fmt"))
	att.Write(cborText("none"))
	att.Write(cborText("attStmt"))
	att.Write(cborHead(5, 0))
	att.Write(cborText("authData"))
	att.Write(cborBytes(authData.Bytes()))
	return att.Bytes()
}

func buildAssertionAuthData(rpID string, signCount uint32) []byte {
	rpHash := sha256.Sum256([]byte(rpID))
	out := make([]byte, 37)
	copy(out[:32], rpHash[:])
	out[32] = 0x05 // UP | UV
	binary.BigEndian.PutUint32(out[33:37], signCount)
	return out
}

func TestPasskeyWebAuthnEndToEnd(t *testing.T) {
	router := newInMemRouter()
	client := &http.Client{Transport: router}
	st, _ := store.Open(t.TempDir(), store.InitOptions{
		Handle:      "jack.dev",
		DisplayName: "Jack",
		Endpoint:    "https://jack.dev/myu",
	})
	t.Cleanup(func() { _ = st.Close() })
	srv := httpapi.NewServer(st, myucore.NewManifestResolverWithClient(client, false, myucore.DefaultManifestTTL))
	router.register("jack.dev", srv)

	b64 := base64.RawURLEncoding.EncodeToString

	// 1. Login begin fails with 404 when no passkeys exist yet.
	r0, err := client.Post("https://jack.dev/owner/auth/passkeys/login/begin", "application/json", nil)
	if err != nil {
		t.Fatalf("login begin: %v", err)
	}
	r0.Body.Close()
	if r0.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 with zero passkeys, got %d", r0.StatusCode)
	}

	// 2. Register an ES256 (P-256) hardware passkey with signCount=1.
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen p256: %v", err)
	}
	ecCredID := []byte("cred-es256-test-01")

	regBegin := doOwner(t, client, st, http.MethodPost, "https://jack.dev/owner/auth/passkeys/register/begin", nil)
	if regBegin.StatusCode != http.StatusOK {
		t.Fatalf("register/begin status %d", regBegin.StatusCode)
	}
	var regOpts struct {
		Challenge string `json:"challenge"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
	}
	_ = json.NewDecoder(regBegin.Body).Decode(&regOpts)
	regBegin.Body.Close()
	if regOpts.RP.ID != "jack.dev" {
		t.Fatalf("expected rp.id=jack.dev, got %q", regOpts.RP.ID)
	}

	cdCreate, _ := json.Marshal(map[string]string{
		"type":      "webauthn.create",
		"challenge": regOpts.Challenge,
		"origin":    "https://jack.dev",
	})
	attObj := buildES256Attestation("jack.dev", ecCredID, &ecPriv.PublicKey, 1)
	regFinishBody, _ := json.Marshal(map[string]string{
		"challenge":         regOpts.Challenge,
		"label":             "MacBook Touch ID",
		"clientDataJSON":    b64(cdCreate),
		"attestationObject": b64(attObj),
	})
	regFinish := doOwner(t, client, st, http.MethodPost, "https://jack.dev/owner/auth/passkeys/register/finish", regFinishBody)
	if regFinish.StatusCode != http.StatusCreated {
		t.Fatalf("register/finish status %d", regFinish.StatusCode)
	}
	var regOut struct {
		Passkey store.PasskeyRecord `json:"passkey"`
	}
	_ = json.NewDecoder(regFinish.Body).Decode(&regOut)
	regFinish.Body.Close()
	if regOut.Passkey.Alg != -7 || regOut.Passkey.Label != "MacBook Touch ID" {
		t.Fatalf("unexpected stored passkey: %+v", regOut.Passkey)
	}

	// Session info now reports passkeyCount=1.
	sessInfoResp, _ := client.Get("https://jack.dev/owner/auth/session")
	var sessInfo struct {
		PasskeyCount int `json:"passkeyCount"`
	}
	_ = json.NewDecoder(sessInfoResp.Body).Decode(&sessInfo)
	sessInfoResp.Body.Close()
	if sessInfo.PasskeyCount != 1 {
		t.Fatalf("expected passkeyCount=1, got %d", sessInfo.PasskeyCount)
	}

	// Helper to run an ES256 login attempt.
	attemptES256Login := func(origin string, signCount uint32, tamperSig bool) (*http.Response, string) {
		lbReq, _ := http.NewRequest(http.MethodPost, "https://jack.dev/owner/auth/passkeys/login/begin", nil)
		lbReq.Header.Set("X-Forwarded-Proto", "https")
		lbResp, err := client.Do(lbReq)
		if err != nil || lbResp.StatusCode != http.StatusOK {
			t.Fatalf("login/begin failed: resp=%v err=%v", lbResp, err)
		}
		var lOpts struct {
			Challenge string `json:"challenge"`
		}
		_ = json.NewDecoder(lbResp.Body).Decode(&lOpts)
		lbResp.Body.Close()

		cdGet, _ := json.Marshal(map[string]string{
			"type":      "webauthn.get",
			"challenge": lOpts.Challenge,
			"origin":    origin,
		})
		authData := buildAssertionAuthData("jack.dev", signCount)
		cdHash := sha256.Sum256(cdGet)
		signed := append(append([]byte(nil), authData...), cdHash[:]...)
		digest := sha256.Sum256(signed)
		sig, err := ecdsa.SignASN1(rand.Reader, ecPriv, digest[:])
		if err != nil {
			t.Fatalf("ecdsa sign: %v", err)
		}
		if tamperSig {
			sig[len(sig)-1] ^= 0xff
		}
		lfBody, _ := json.Marshal(map[string]string{
			"challenge":         lOpts.Challenge,
			"credentialId":      b64(ecCredID),
			"clientDataJSON":    b64(cdGet),
			"authenticatorData": b64(authData),
			"signature":         b64(sig),
		})
		lfReq, _ := http.NewRequest(http.MethodPost, "https://jack.dev/owner/auth/passkeys/login/finish", bytes.NewReader(lfBody))
		lfReq.Header.Set("Content-Type", "application/json")
		lfReq.Header.Set("X-Forwarded-Proto", "https")
		resp, err := client.Do(lfReq)
		if err != nil {
			t.Fatalf("login/finish: %v", err)
		}
		return resp, string(lfBody)
	}

	// 3. Valid ES256 passkey sign-in (signCount=2 > 1) succeeds and returns HttpOnly session cookie!
	okResp, replayPayload := attemptES256Login("https://jack.dev", 2, false)
	var cookie *http.Cookie
	for _, c := range okResp.Cookies() {
		if c.Name == "myu_session" {
			cookie = c
		}
	}
	okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK || cookie == nil || !cookie.HttpOnly {
		t.Fatalf("expected 200 + HttpOnly cookie on valid passkey login, got status=%d cookie=%+v", okResp.StatusCode, cookie)
	}

	// Cookie works on /owner/status!
	stReq, _ := http.NewRequest(http.MethodGet, "https://jack.dev/owner/status", nil)
	stReq.AddCookie(cookie)
	stResp, _ := client.Do(stReq)
	stResp.Body.Close()
	if stResp.StatusCode != http.StatusOK {
		t.Fatalf("expected /owner/status 200 with passkey session cookie, got %d", stResp.StatusCode)
	}

	// 4. Security negative tests:
	// 4a. Challenge replay rejected (401).
	repReq, _ := http.NewRequest(http.MethodPost, "https://jack.dev/owner/auth/passkeys/login/finish", bytes.NewReader([]byte(replayPayload)))
	repReq.Header.Set("Content-Type", "application/json")
	repResp, _ := client.Do(repReq)
	repResp.Body.Close()
	if repResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replayed challenge, got %d", repResp.StatusCode)
	}

	// 4b. Wrong origin (phishing site) rejected (401).
	badOriginResp, _ := attemptES256Login("https://evil-phish.example", 3, false)
	badOriginResp.Body.Close()
	if badOriginResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on origin mismatch, got %d", badOriginResp.StatusCode)
	}

	// 4c. Tampered signature rejected (401).
	badSigResp, _ := attemptES256Login("https://jack.dev", 3, true)
	badSigResp.Body.Close()
	if badSigResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on invalid signature, got %d", badSigResp.StatusCode)
	}

	// 4d. SignCount regression (cloned hardware key: 1 <= stored 2) rejected (401).
	cloneResp, _ := attemptES256Login("https://jack.dev", 1, false)
	cloneResp.Body.Close()
	if cloneResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on signCount regression, got %d", cloneResp.StatusCode)
	}

	// 5. Enroll and sign in with a synced Ed25519 (EdDSA) passkey (signCount=0 -> 0 allowed per W3C spec).
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen ed25519: %v", err)
	}
	edCredID := []byte("cred-ed25519-synced-01")
	regBegin2 := doOwner(t, client, st, http.MethodPost, "https://jack.dev/owner/auth/passkeys/register/begin", nil)
	var regOpts2 struct {
		Challenge string `json:"challenge"`
	}
	_ = json.NewDecoder(regBegin2.Body).Decode(&regOpts2)
	regBegin2.Body.Close()

	cdCreate2, _ := json.Marshal(map[string]string{
		"type":      "webauthn.create",
		"challenge": regOpts2.Challenge,
		"origin":    "https://jack.dev",
	})
	edAtt := buildEd25519Attestation("jack.dev", edCredID, edPub, 0)
	regFinishBody2, _ := json.Marshal(map[string]string{
		"challenge":         regOpts2.Challenge,
		"label":             "1Password Synced Passkey",
		"clientDataJSON":    b64(cdCreate2),
		"attestationObject": b64(edAtt),
	})
	regFinish2 := doOwner(t, client, st, http.MethodPost, "https://jack.dev/owner/auth/passkeys/register/finish", regFinishBody2)
	regFinish2.Body.Close()
	if regFinish2.StatusCode != http.StatusCreated {
		t.Fatalf("ed25519 register/finish status %d", regFinish2.StatusCode)
	}

	// Sign in with Ed25519 synced passkey (signCount=0).
	lb2, _ := client.Post("https://jack.dev/owner/auth/passkeys/login/begin", "application/json", nil)
	var lOpts2 struct {
		Challenge string `json:"challenge"`
	}
	_ = json.NewDecoder(lb2.Body).Decode(&lOpts2)
	lb2.Body.Close()
	cdGet2, _ := json.Marshal(map[string]string{
		"type":      "webauthn.get",
		"challenge": lOpts2.Challenge,
		"origin":    "https://jack.dev",
	})
	authData2 := buildAssertionAuthData("jack.dev", 0)
	cdHash2 := sha256.Sum256(cdGet2)
	signed2 := append(append([]byte(nil), authData2...), cdHash2[:]...)
	edSig := ed25519.Sign(edPriv, signed2)
	lf2Body, _ := json.Marshal(map[string]string{
		"challenge":         lOpts2.Challenge,
		"credentialId":      b64(edCredID),
		"clientDataJSON":    b64(cdGet2),
		"authenticatorData": b64(authData2),
		"signature":         b64(edSig),
	})
	lf2Resp, _ := client.Post("https://jack.dev/owner/auth/passkeys/login/finish", "application/json", bytes.NewReader(lf2Body))
	lf2Resp.Body.Close()
	if lf2Resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on Ed25519 synced passkey login, got %d", lf2Resp.StatusCode)
	}

	// 6. Revoking the ES256 passkey blocks future sign-in with it.
	delResp := doOwner(t, client, st, http.MethodDelete, "https://jack.dev/owner/passkeys/"+regOut.Passkey.ID, nil)
	delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("delete passkey status %d", delResp.StatusCode)
	}
	revokedResp, _ := attemptES256Login("https://jack.dev", 5, false)
	revokedResp.Body.Close()
	if revokedResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after revoking passkey, got %d", revokedResp.StatusCode)
	}
}
