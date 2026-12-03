package myucore

import (
	"encoding/json"
	"time"
)

const ProtocolVersion = "0.1"

// Tier represents the 4-tier progressive trust ladder plus owner-only.
type Tier string

const (
	TierPublic Tier = "public"
	TierKnown  Tier = "known"
	TierFriend Tier = "friend"
	TierClose  Tier = "close"
	TierOwner  Tier = "owner"
)

// TierRank returns the numeric ordering for a trust tier.
func TierRank(t Tier) (int, bool) {
	switch t {
	case TierPublic:
		return 0, true
	case TierKnown:
		return 1, true
	case TierFriend:
		return 2, true
	case TierClose:
		return 3, true
	case TierOwner:
		return 4, true
	default:
		return -1, false
	}
}

// Manifest is published at /.well-known/myu.json or /.well-known/myu/<user>.json.
type Manifest struct {
	MyuVersion   string       `json:"myuVersion"`
	Handle       string       `json:"handle"`
	Kind         string       `json:"kind"` // "human" | "agent"
	DisplayName  string       `json:"displayName"`
	RootKey      string       `json:"rootKey"`
	HandleSig    string       `json:"handleSig"`
	Endpoint     string       `json:"endpoint"`
	DeviceKeys   []DeviceKey  `json:"deviceKeys"`
	Capabilities []Capability `json:"capabilities,omitempty"`
}

// Standard device key scopes for least-privilege agent & device delegation.
const (
	ScopeOwnerAdmin   = "owner:admin"
	ScopeOwnerRead    = "owner:read"
	ScopePeerVisit    = "peer:visit"
	ScopeStewardDraft = "steward:draft"
)

// DeviceKey is a root-signed per-device Ed25519 certificate.
type DeviceKey struct {
	KeyID     string   `json:"keyId"`
	PublicKey string   `json:"publicKey"`
	CreatedAt string   `json:"createdAt"`
	ExpiresAt string   `json:"expiresAt,omitempty"`
	Scopes    []string `json:"scopes,omitempty"`
	RootSig   string   `json:"rootSig"`
}

// Capability describes a structured action exposed via POST /interact.
type Capability struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
}

// ACLRule defines semantic path access controls.
type ACLRule struct {
	Path          string   `json:"path,omitempty"`
	MinTier       Tier     `json:"minTier"`
	Circles       []string `json:"circles,omitempty"`
	AllowRootKeys []string `json:"allowRootKeys,omitempty"`
}

// FolderDefault applies when a path has no explicit ACLRule.
type FolderDefault struct {
	Prefix  string `json:"prefix"`
	MinTier Tier   `json:"minTier"`
}

// ScopedGrant grants a specific peer rootKey read access to a path or prefix.
type ScopedGrant struct {
	ID        string `json:"id,omitempty"`
	RootKey   string `json:"rootKey"`
	Handle    string `json:"handle,omitempty"`
	Path      string `json:"path"` // exact path or prefix ending in "/"
	ExpiresAt string `json:"expiresAt,omitempty"`
	CreatedAt string `json:"createdAt,omitempty"`
}

// Visitor represents the authenticated (or anonymous) caller evaluated by ACLs.
type Visitor struct {
	Handle       string   `json:"handle,omitempty"`
	RootKey      string   `json:"rootKey,omitempty"`
	KeyID        string   `json:"keyId,omitempty"`
	Endpoint     string   `json:"endpoint,omitempty"`
	Tier         Tier     `json:"tier"`
	Circles      []string `json:"circles,omitempty"`
	DeviceScopes []string `json:"deviceScopes,omitempty"`
	IsOwner      bool     `json:"isOwner,omitempty"`
	Anonymous    bool     `json:"anonymous,omitempty"`
}

// Doc is the standard JSON envelope for GET /docs/:path.
type Doc struct {
	Path        string          `json:"path"`
	Rev         int64           `json:"rev"`
	ContentType string          `json:"contentType"`
	Metadata    json.RawMessage `json:"metadata,omitempty"`
	Body        string          `json:"body,omitempty"`
	ACL         *ACLRule        `json:"acl,omitempty"`
	UpdatedAt   time.Time       `json:"updatedAt"`
}

// DocListResponse is returned by GET /docs.
type DocListResponse struct {
	Items      []Doc    `json:"items"`
	Deleted    []string `json:"deleted,omitempty"`
	NextCursor string   `json:"nextCursor"`
}

// InteractRequest is the unified typed payload for POST /interact.
type InteractRequest struct {
	Type     string          `json:"type"` // knock | claim_invite | message | action | subscribe | unsubscribe | ping
	Note     string          `json:"note,omitempty"`
	Token    string          `json:"token,omitempty"`
	ThreadID string          `json:"threadId,omitempty"`
	Text     string          `json:"text,omitempty"`
	Name     string          `json:"name,omitempty"`
	Input    json.RawMessage `json:"input,omitempty"`
	Prefixes []string        `json:"prefixes,omitempty"`
	Reason   string          `json:"reason,omitempty"`
	Prefix   string          `json:"prefix,omitempty"`
}

// Theme defines visual tokens for declarative views.
type Theme struct {
	Accent  string `json:"accent,omitempty"`
	Surface string `json:"surface,omitempty"`
	Font    string `json:"font,omitempty"`
}

// Block is a declarative UI primitive (or embedded sandboxed Widget).
type Block struct {
	Type            string          `json:"type"`
	Heading         string          `json:"heading,omitempty"`
	Subtitle        string          `json:"subtitle,omitempty"`
	Body            string          `json:"body,omitempty"`
	Source          string          `json:"source,omitempty"`
	Limit           int             `json:"limit,omitempty"`
	Height          int             `json:"height,omitempty"`
	HTML            string          `json:"html,omitempty"`
	Action          string          `json:"action,omitempty"`
	Label           string          `json:"label,omitempty"`
	Target          string          `json:"target,omitempty"`
	MinTier         Tier            `json:"minTier,omitempty"`
	Circles         []string        `json:"circles,omitempty"`
	Items           []Doc           `json:"items,omitempty"`
	Links           []LinkEntry     `json:"links,omitempty"`
	ExternalOrigins []string        `json:"externalOrigins,omitempty"`
	Props           json.RawMessage `json:"props,omitempty"`
}

// ViewResponse is returned by GET /view and GET /view/:path.
type ViewResponse struct {
	Mode            string   `json:"mode"` // "blocks" | "sandbox"
	Title           string   `json:"title"`
	Theme           Theme    `json:"theme,omitempty"`
	Blocks          []Block  `json:"blocks,omitempty"`
	HTML            string   `json:"html,omitempty"`
	ExternalOrigins []string `json:"externalOrigins,omitempty"`
}

// LinkEntry is a single entry in /links.json ("Vouching Webrings").
type LinkEntry struct {
	Handle  string   `json:"handle"`
	Kind    string   `json:"kind"` // "human" | "agent"
	Note    string   `json:"note,omitempty"`
	Tags    []string `json:"tags,omitempty"`
	MinTier Tier     `json:"minTier,omitempty"`
	Circles []string `json:"circles,omitempty"`
}
