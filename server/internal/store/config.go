package store

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"myu/server/internal/myucore"
)

// KnockPolicy controls how incoming knocks from strangers are handled.
type KnockPolicy string

const (
	KnockPolicyOpen            KnockPolicy = "open"
	KnockPolicyVouchedByFriend KnockPolicy = "vouched-by-friend"
	KnockPolicyHumanAttested   KnockPolicy = "human-attested"
	KnockPolicyInviteOnly      KnockPolicy = "invite-only"
)

// NodeConfig holds node identity, keys, and server settings stored inside the portable data dir.
type NodeConfig struct {
	Handle           string                `json:"handle"`
	Kind             string                `json:"kind"` // "person" | "service"
	DisplayName      string                `json:"displayName"`
	Endpoint         string                `json:"endpoint"`
	CustodyMode      string                `json:"custodyMode"` // "custodial" | "self-sovereign"
	RootKey          string                `json:"rootKey"`
	RootSeed         string                `json:"rootSeed,omitempty"` // omitted if offline self-sovereign
	HandleSig        string                `json:"handleSig"`
	DeviceKeys       []myucore.DeviceKey   `json:"deviceKeys"`
	Attestations     []myucore.Attestation `json:"attestations,omitempty"`
	ServerKeyID      string                `json:"serverKeyId"`
	ServerDeviceSeed string                `json:"serverDeviceSeed"`
	OwnerToken       string                `json:"ownerToken"`
	KnockPolicy      KnockPolicy           `json:"knockPolicy"`
	Capabilities     []myucore.Capability  `json:"capabilities,omitempty"`
	AllowLocalHTTP   bool                  `json:"allowLocalHTTP,omitempty"`
}

// InitOptions configures first-boot initialization of a Home Node directory.
type InitOptions struct {
	Handle         string
	Kind           string
	DisplayName    string
	Endpoint       string
	CustodyMode    string
	KnockPolicy    KnockPolicy
	AllowLocalHTTP bool
}

// LoadOrInitConfig loads config.json from dataDir, or generates fresh Ed25519 keys on first run.
func LoadOrInitConfig(dataDir string, opts InitOptions) (*NodeConfig, error) {
	if err := os.MkdirAll(filepath.Join(dataDir, "assets"), 0700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	cfgPath := filepath.Join(dataDir, "config.json")
	if raw, err := os.ReadFile(cfgPath); err == nil {
		var cfg NodeConfig
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return nil, fmt.Errorf("parse config.json: %w", err)
		}
		dirty := false
		if normKind := myucore.NormalizeNodeKind(cfg.Kind); normKind != cfg.Kind {
			cfg.Kind = normKind
			dirty = true
		}
		if opts.Endpoint != "" && cfg.Endpoint != opts.Endpoint {
			cfg.Endpoint = opts.Endpoint
			if cfg.RootSeed != "" {
				if rootPriv, err := myucore.DecodePrivateKeySeed(cfg.RootSeed); err == nil {
					cfg.HandleSig = myucore.SignHandleBinding(rootPriv, cfg.Handle, cfg.Endpoint)
				}
			}
			dirty = true
		}
		// Only reissue the node's own legacy certificate. Other unscoped
		// devices stay disabled until their owner explicitly enrolls them.
		for i := range cfg.DeviceKeys {
			dk := &cfg.DeviceKeys[i]
			if dk.KeyID != cfg.ServerKeyID || len(dk.Scopes) != 0 || cfg.RootSeed == "" {
				continue
			}
			key, err := cfg.ServerDevicePrivateKey()
			if err != nil || myucore.EncodePublicKey(key.Public().(ed25519.PublicKey)) != dk.PublicKey {
				return nil, errors.New("legacy server certificate does not match server key")
			}
			root, err := cfg.RootPrivateKey()
			if err != nil || myucore.EncodePublicKey(root.Public().(ed25519.PublicKey)) != cfg.RootKey {
				return nil, errors.New("legacy server certificate root mismatch")
			}
			if err := myucore.VerifyDeviceCert(cfg.RootKey, *dk, time.Now()); err != nil {
				return nil, err
			}
			dk.Scopes = []string{myucore.ScopeOwnerAdmin}
			myucore.SignDeviceCert(root, dk)
			dirty = true
		}
		if dirty {
			if err := SaveConfig(dataDir, &cfg); err != nil {
				return nil, err
			}
		}
		return &cfg, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	parsed, err := myucore.ParseHandle(opts.Handle, opts.AllowLocalHTTP)
	if err != nil {
		return nil, fmt.Errorf("invalid handle %q: %w", opts.Handle, err)
	}
	opts.Kind = myucore.NormalizeNodeKind(opts.Kind)
	if opts.DisplayName == "" {
		opts.DisplayName = parsed.Normalized
	}
	if opts.CustodyMode == "" {
		opts.CustodyMode = "custodial"
	}
	if opts.KnockPolicy == "" {
		opts.KnockPolicy = KnockPolicyOpen
	}
	if opts.Endpoint == "" {
		opts.Endpoint = fmt.Sprintf("%s://%s/myu", parsed.Scheme, parsed.Host)
	}

	rootPub, rootPriv, err := myucore.GenerateKeypair()
	if err != nil {
		return nil, fmt.Errorf("generate root key: %w", err)
	}
	srvPub, srvPriv, err := myucore.GenerateKeypair()
	if err != nil {
		return nil, fmt.Errorf("generate server device key: %w", err)
	}
	ownerTok, err := myucore.RandomToken(24)
	if err != nil {
		return nil, fmt.Errorf("generate owner token: %w", err)
	}

	rootKeyStr := myucore.EncodePublicKey(rootPub)
	dk := myucore.DeviceKey{
		KeyID:     "node-1",
		Scopes:    []string{myucore.ScopeOwnerAdmin},
		PublicKey: myucore.EncodePublicKey(srvPub),
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	myucore.SignDeviceCert(rootPriv, &dk)

	cfg := &NodeConfig{
		Handle:           parsed.Normalized,
		Kind:             opts.Kind,
		DisplayName:      opts.DisplayName,
		Endpoint:         opts.Endpoint,
		CustodyMode:      opts.CustodyMode,
		RootKey:          rootKeyStr,
		RootSeed:         myucore.EncodePrivateKeySeed(rootPriv),
		HandleSig:        myucore.SignHandleBinding(rootPriv, parsed.Normalized, opts.Endpoint),
		DeviceKeys:       []myucore.DeviceKey{dk},
		ServerKeyID:      dk.KeyID,
		ServerDeviceSeed: myucore.EncodePrivateKeySeed(srvPriv),
		OwnerToken:       ownerTok,
		KnockPolicy:      opts.KnockPolicy,
		AllowLocalHTTP:   opts.AllowLocalHTTP,
	}
	if err := SaveConfig(dataDir, cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// SaveConfig writes config.json atomically inside dataDir.
func SaveConfig(dataDir string, cfg *NodeConfig) error {
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dataDir, "config.json.tmp")
	final := filepath.Join(dataDir, "config.json")
	if err := os.WriteFile(tmp, append(raw, '\n'), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, final)
}

// Manifest builds the public /.well-known/myu.json manifest from NodeConfig.
func (c NodeConfig) Manifest() myucore.Manifest {
	// Older peers interpret a missing scope list as full delegation.
	keys := make([]myucore.DeviceKey, 0, len(c.DeviceKeys))
	for _, key := range c.DeviceKeys {
		if len(myucore.EffectiveScopes(key.Scopes)) > 0 {
			keys = append(keys, key)
		}
	}
	return myucore.Manifest{
		MyuVersion:   myucore.ProtocolVersion,
		Handle:       c.Handle,
		Kind:         myucore.NormalizeNodeKind(c.Kind),
		DisplayName:  c.DisplayName,
		RootKey:      c.RootKey,
		HandleSig:    c.HandleSig,
		Endpoint:     c.Endpoint,
		DeviceKeys:   keys,
		Attestations: c.Attestations,
		Capabilities: c.Capabilities,
	}
}

// ServerDevicePrivateKey returns the node's Ed25519 device signing key.
func (c NodeConfig) ServerDevicePrivateKey() (ed25519.PrivateKey, error) {
	return myucore.DecodePrivateKeySeed(c.ServerDeviceSeed)
}

// RootPrivateKey returns the node's Ed25519 root key if custodial/local.
func (c NodeConfig) RootPrivateKey() (ed25519.PrivateKey, error) {
	if c.RootSeed == "" {
		return nil, errors.New("root private key is offline (self-sovereign mode)")
	}
	return myucore.DecodePrivateKeySeed(c.RootSeed)
}
