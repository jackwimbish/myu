package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"myu/server/internal/myucore"
	"myu/server/internal/store"
)

// ToggleSelfHumanAttestation adds or removes a root-signed self-attestation (claim="human", method="self")
// on this Home Node's manifest.
func (s *Server) ToggleSelfHumanAttestation(enable bool) (myucore.Attestation, error) {
	var created myucore.Attestation
	err := s.Store.UpdateConfig(func(cfg *store.NodeConfig) error {
		filtered := make([]myucore.Attestation, 0, len(cfg.Attestations)+1)
		for _, a := range cfg.Attestations {
			if a.IssuerRootKey == cfg.RootKey && strings.EqualFold(a.Claim, myucore.ClaimHuman) {
				continue
			}
			filtered = append(filtered, a)
		}
		if enable {
			rootPriv, err := cfg.RootPrivateKey()
			if err != nil {
				return err
			}
			att := myucore.Attestation{
				Claim:          myucore.ClaimHuman,
				SubjectRootKey: cfg.RootKey,
				IssuerHandle:   cfg.Handle,
				Method:         myucore.AttestMethodSelf,
				IssuedAt:       time.Now().UTC().Format(time.RFC3339),
			}
			myucore.SignAttestation(rootPriv, &att)
			filtered = append(filtered, att)
			created = att
		}
		cfg.Attestations = filtered
		return nil
	})
	return created, err
}

// ImportAttestation verifies a myu-attest-v1 attestation for this node and stores it on the manifest.
func (s *Server) ImportAttestation(att myucore.Attestation) error {
	cfg := s.Store.Config()
	if att.SubjectRootKey != cfg.RootKey {
		return errors.New("attestation subjectRootKey does not match this node")
	}
	if err := myucore.VerifyAttestation(att, time.Now().UTC()); err != nil {
		return err
	}
	return s.Store.UpdateConfig(func(c *store.NodeConfig) error {
		out := make([]myucore.Attestation, 0, len(c.Attestations)+1)
		for _, existing := range c.Attestations {
			if existing.IssuerRootKey == att.IssuerRootKey && strings.EqualFold(existing.Claim, att.Claim) {
				continue
			}
			out = append(out, existing)
		}
		out = append(out, att)
		c.Attestations = out
		return nil
	})
}

// RemoveAttestation removes an attestation by issuerRootKey + claim from this node's manifest.
func (s *Server) RemoveAttestation(issuerRootKey, claim string) error {
	return s.Store.UpdateConfig(func(c *store.NodeConfig) error {
		out := make([]myucore.Attestation, 0, len(c.Attestations))
		removed := false
		for _, a := range c.Attestations {
			if a.IssuerRootKey == issuerRootKey && strings.EqualFold(a.Claim, claim) {
				removed = true
				continue
			}
			out = append(out, a)
		}
		if !removed {
			return errors.New("attestation not found")
		}
		c.Attestations = out
		return nil
	})
}

// IssueHumanAttestation signs a myu-attest-v1 claim="human" certificate for a target node
// using this Home Node's rootKey and optionally pushes it to the target node via POST /myu/interact.
func (s *Server) IssueHumanAttestation(ctx context.Context, targetHandle, targetRootKey, targetEndpoint, method string, deliver bool) (myucore.Attestation, bool, error) {
	if targetRootKey == "" && targetHandle != "" {
		m, err := s.Resolver.Resolve(ctx, targetHandle)
		if err != nil {
			return myucore.Attestation{}, false, fmt.Errorf("resolve %s: %w", targetHandle, err)
		}
		targetRootKey = m.RootKey
		targetHandle = m.Handle
		if targetEndpoint == "" {
			targetEndpoint = m.Endpoint
		}
	}
	if targetRootKey == "" {
		return myucore.Attestation{}, false, errors.New("target handle or rootKey required")
	}
	if strings.TrimSpace(method) == "" {
		method = myucore.AttestMethodInPerson
	}
	cfg := s.Store.Config()
	rootPriv, err := cfg.RootPrivateKey()
	if err != nil {
		return myucore.Attestation{}, false, err
	}
	att := myucore.Attestation{
		Claim:          myucore.ClaimHuman,
		SubjectRootKey: targetRootKey,
		IssuerHandle:   cfg.Handle,
		Method:         method,
		IssuedAt:       time.Now().UTC().Format(time.RFC3339),
	}
	myucore.SignAttestation(rootPriv, &att)

	delivered := false
	if deliver && targetEndpoint != "" {
		if err := s.SendSignedInteract(ctx, targetEndpoint, myucore.InteractRequest{
			Type:        "attest",
			Attestation: &att,
		}); err == nil {
			delivered = true
		}
	}
	return att, delivered, nil
}

func (s *Server) handleOwnerSelfAttest(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyLimited(r, 64<<10)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req := struct {
		Enabled bool `json:"enabled"`
	}{Enabled: true}
	if len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON")
			return
		}
	}
	att, err := s.ToggleSelfHumanAttestation(req.Enabled)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":     req.Enabled,
		"attestation": att,
	})
}

func (s *Server) handleOwnerIssueAttestation(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyLimited(r, 64<<10)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		Handle   string `json:"handle"`
		RootKey  string `json:"rootKey"`
		Endpoint string `json:"endpoint"`
		Method   string `json:"method"`
		Deliver  bool   `json:"deliver"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	att, delivered, err := s.IssueHumanAttestation(r.Context(), req.Handle, req.RootKey, req.Endpoint, req.Method, req.Deliver)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"attestation": att,
		"delivered":   delivered,
	})
}

func (s *Server) handleOwnerImportAttestation(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyLimited(r, 64<<10)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var att myucore.Attestation
	if err := json.Unmarshal(body, &att); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := s.ImportAttestation(att); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "imported", "attestation": att})
}

func (s *Server) handleOwnerListAttesters(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListTrustedAttesters(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"attesters": list})
}

func (s *Server) handleOwnerUpsertAttester(w http.ResponseWriter, r *http.Request) {
	body, err := readBodyLimited(r, 64<<10)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var rec store.TrustedAttester
	if err := json.Unmarshal(body, &rec); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if rec.RootKey == "" && rec.Handle != "" {
		m, err := s.Resolver.Resolve(r.Context(), rec.Handle)
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("resolve attester %s: %v", rec.Handle, err))
			return
		}
		rec.RootKey = m.RootKey
		rec.Handle = m.Handle
		if rec.Label == "" {
			rec.Label = m.DisplayName
		}
	}
	if err := s.Store.UpsertTrustedAttester(r.Context(), rec); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleOwnerDeleteAttester(w http.ResponseWriter, r *http.Request) {
	rk := r.PathValue("rootKey")
	if err := s.Store.DeleteTrustedAttester(r.Context(), rk); err != nil {
		writeError(w, http.StatusNotFound, "trusted attester not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}
