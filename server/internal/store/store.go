package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"myu/server/internal/myucore"
)

// PeerRecord stores asymmetric trust state keyed by peer rootKey.
type PeerRecord struct {
	RootKey        string       `json:"rootKey"`
	Handle         string       `json:"handle"`
	Endpoint       string       `json:"endpoint,omitempty"`
	DisplayName    string       `json:"displayName,omitempty"`
	Kind           string       `json:"kind,omitempty"`
	Tier           myucore.Tier `json:"tier"`
	Circles        []string     `json:"circles,omitempty"`
	VouchedHandles []string     `json:"vouchedHandles,omitempty"`
	UpdatedAt      time.Time    `json:"updatedAt"`
}

// AssetRecord describes an ACL-protected binary blob stored in <data-dir>/assets/.
type AssetRecord struct {
	ID          string          `json:"id"`
	Filename    string          `json:"filename"`
	ContentType string          `json:"contentType"`
	SizeBytes   int64           `json:"sizeBytes"`
	ACL         myucore.ACLRule `json:"acl"`
	CreatedAt   time.Time       `json:"createdAt"`
}

// InviteRecord represents a high-entropy single-use invite token.
type InviteRecord struct {
	Token     string       `json:"token"`
	Tier      myucore.Tier `json:"tier"`
	Circles   []string     `json:"circles,omitempty"`
	Note      string       `json:"note,omitempty"`
	ExpiresAt string       `json:"expiresAt,omitempty"`
	ClaimedBy string       `json:"claimedBy,omitempty"`
	ClaimedAt string       `json:"claimedAt,omitempty"`
	CreatedAt time.Time    `json:"createdAt"`
}

// KnockRecord stores an incoming intro request with visible mutual-vouch and human-attestation badges.
type KnockRecord struct {
	ID              string    `json:"id"`
	RootKey         string    `json:"rootKey"`
	Handle          string    `json:"handle"`
	Endpoint        string    `json:"endpoint,omitempty"`
	Note            string    `json:"note"`
	VouchedBy       []string  `json:"vouchedBy,omitempty"`
	HumanAttestedBy []string  `json:"humanAttestedBy,omitempty"`
	Status          string    `json:"status"` // pending | approved | ignored
	CreatedAt       time.Time `json:"createdAt"`
}

// TrustedAttester is a peer or service node whose rootKey this Home Node trusts to attest claims (e.g. "human").
type TrustedAttester struct {
	RootKey   string    `json:"rootKey"`
	Handle    string    `json:"handle"`
	Label     string    `json:"label,omitempty"`
	Claims    []string  `json:"claims,omitempty"` // default ["human"]
	CreatedAt time.Time `json:"createdAt"`
}

// HumanAttestationSummary is the subjective evaluation of a subject node's "human" attestations.
type HumanAttestationSummary struct {
	SelfAttested bool     `json:"selfAttested"`
	VerifiedBy   []string `json:"verifiedBy,omitempty"`
}

// SubscriptionRecord tracks a peer opted into targeted update pings for a path prefix.
type SubscriptionRecord struct {
	RootKey   string    `json:"rootKey"`
	Handle    string    `json:"handle"`
	Endpoint  string    `json:"endpoint"`
	Prefix    string    `json:"prefix"`
	CreatedAt time.Time `json:"createdAt"`
}

// UpdateEvent records an incoming update/DM notification for the owner's Left Rail.
type UpdateEvent struct {
	ID          int64     `json:"id"`
	LocalThread bool      `json:"localThread,omitempty"`
	PeerHandle  string    `json:"peerHandle"`
	PeerRootKey string    `json:"peerRootKey"`
	DocPath     string    `json:"docPath,omitempty"`
	Reason      string    `json:"reason"`
	Summary     string    `json:"summary"`
	CreatedAt   time.Time `json:"createdAt"`
}

// StewardProposal is a deterministic 1-click owner approval card.
type StewardProposal struct {
	ID        string          `json:"id"`
	Action    string          `json:"action"`
	Summary   string          `json:"summary"`
	Args      json.RawMessage `json:"args"`
	Diff      string          `json:"diff"`
	Status    string          `json:"status"` // pending | approved | rejected
	CreatedAt time.Time       `json:"createdAt"`
}

// BrowserSession represents a revocable HttpOnly browser login session on the Home Node.
type BrowserSession struct {
	ID         string    `json:"id"`
	TokenHash  string    `json:"-"`
	Label      string    `json:"label"`
	CreatedAt  time.Time `json:"createdAt"`
	LastSeenAt time.Time `json:"lastSeenAt"`
	ExpiresAt  time.Time `json:"expiresAt"`
}

// Store encapsulates SQLite + local asset blobs inside a single portable node directory.
type Store struct {
	dataDir string
	db      *sql.DB
	mu      sync.Mutex
	cfg     *NodeConfig
}

// Open initializes or opens the portable node directory (config.json, myu.db, assets/).
func Open(dataDir string, initOpts InitOptions) (*Store, error) {
	cfg, err := LoadOrInitConfig(dataDir, initOpts)
	if err != nil {
		return nil, err
	}

	dbPath := filepath.Join(dataDir, "myu.db")
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1) // Serialize writes cleanly on SQLite.

	s := &Store{
		dataDir: dataDir,
		db:      db,
		cfg:     cfg,
	}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate sqlite: %w", err)
	}
	return s, nil
}

// Close cleanly closes the SQLite connection.
func (s *Store) Close() error {
	return s.db.Close()
}

// DataDir returns the root directory of the portable node archive.
func (s *Store) DataDir() string {
	return s.dataDir
}

// Config returns a copy of the current node configuration.
func (s *Store) Config() NodeConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	return *s.cfg
}

// UpdateConfig mutates and persists NodeConfig safely.
func (s *Store) UpdateConfig(fn func(*NodeConfig) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := fn(s.cfg); err != nil {
		return err
	}
	return SaveConfig(s.dataDir, s.cfg)
}

func (s *Store) migrate() error {
	const schema = `
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
INSERT OR IGNORE INTO meta (key, value) VALUES ('sync_seq', '0');

CREATE TABLE IF NOT EXISTS docs (
  path TEXT PRIMARY KEY,
  rev INTEGER NOT NULL,
  sync_seq INTEGER NOT NULL,
  content_type TEXT NOT NULL,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  body TEXT NOT NULL,
  acl_json TEXT NOT NULL,
  deleted INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS doc_revisions (
  path TEXT NOT NULL,
  rev INTEGER NOT NULL,
  content_type TEXT NOT NULL,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  body TEXT NOT NULL,
  acl_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (path, rev)
);

CREATE TABLE IF NOT EXISTS assets (
  id TEXT PRIMARY KEY,
  filename TEXT NOT NULL,
  content_type TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  acl_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS blocked_peers (root_key TEXT PRIMARY KEY,handle TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS peers (
  root_key TEXT PRIMARY KEY,
  handle TEXT NOT NULL,
  endpoint TEXT NOT NULL DEFAULT '',
  display_name TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'human',
  tier TEXT NOT NULL,
  circles_json TEXT NOT NULL DEFAULT '[]',
  vouched_handles_json TEXT NOT NULL DEFAULT '[]',
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS grants (
  id TEXT PRIMARY KEY,
  root_key TEXT NOT NULL,
  handle TEXT NOT NULL,
  path TEXT NOT NULL,
  expires_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS invites (
  token TEXT PRIMARY KEY,
  tier TEXT NOT NULL,
  circles_json TEXT NOT NULL DEFAULT '[]',
  note TEXT NOT NULL DEFAULT '',
  expires_at TEXT NOT NULL DEFAULT '',
  claimed_by TEXT NOT NULL DEFAULT '',
  claimed_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS knocks (
  id TEXT PRIMARY KEY,
  root_key TEXT NOT NULL,
  handle TEXT NOT NULL,
  endpoint TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL,
  vouched_by_json TEXT NOT NULL DEFAULT '[]',
  human_attested_by_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'pending',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS subscriptions (
  root_key TEXT NOT NULL,
  handle TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  prefix TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (root_key, prefix)
);

CREATE TABLE IF NOT EXISTS views (
  path TEXT PRIMARY KEY,
  view_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS updates (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  local_thread INTEGER NOT NULL DEFAULT 0,
  peer_handle TEXT NOT NULL,
  peer_root_key TEXT NOT NULL,
  doc_path TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL,
  summary TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS steward_state (
  id INTEGER PRIMARY KEY CHECK (id=1),
  version INTEGER NOT NULL,
  data TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS steward_proposals (
  id TEXT PRIMARY KEY,
  action TEXT NOT NULL,
  summary TEXT NOT NULL,
  args_json TEXT NOT NULL,
  diff_text TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS browser_sessions (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  label TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS passkeys (
  id TEXT PRIMARY KEY,
  credential_id TEXT NOT NULL UNIQUE,
  public_key_spki BLOB NOT NULL,
  alg INTEGER NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0,
  label TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  last_used_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS trusted_attesters (
  root_key TEXT PRIMARY KEY,
  handle TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT '',
  claims_json TEXT NOT NULL DEFAULT '["human"]',
  created_at TEXT NOT NULL
);
`
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}
	// Older nodes distinguished incoming messages from remote pings in the summary.
	var hasLocalThread bool
	if err := s.db.QueryRow("SELECT EXISTS(SELECT 1 FROM pragma_table_info('updates') WHERE name='local_thread')").Scan(&hasLocalThread); err != nil {
		return err
	}
	if !hasLocalThread {
		if _, err := s.db.Exec(`ALTER TABLE updates ADD COLUMN local_thread INTEGER NOT NULL DEFAULT 0;
     UPDATE updates SET local_thread=1 WHERE reason='message' AND summary LIKE 'Message from %'`); err != nil {
			return err
		}
	}
	_, _ = s.db.Exec(`ALTER TABLE knocks ADD COLUMN human_attested_by_json TEXT NOT NULL DEFAULT '[]'`)
	return nil
}

func (s *Store) nextSyncSeqTx(ctx context.Context, tx *sql.Tx) (int64, error) {
	var raw string
	if err := tx.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = 'sync_seq'`).Scan(&raw); err != nil {
		return 0, err
	}
	seq, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, err
	}
	seq++
	if _, err := tx.ExecContext(ctx, `UPDATE meta SET value = ? WHERE key = 'sync_seq'`, strconv.FormatInt(seq, 10)); err != nil {
		return 0, err
	}
	return seq, nil
}

// PutDoc creates or updates a document, recording an immutable revision snapshot and incrementing sync_seq.
func (s *Store) PutDoc(ctx context.Context, rawPath, contentType string, metadata json.RawMessage, body string, acl *myucore.ACLRule) (myucore.Doc, error) {
	return s.putDoc(ctx, rawPath, contentType, metadata, body, acl, false)
}

// A scoped grant can override even an Owner ACL. Validate in the write transaction.
func (s *Store) PutPrivateDraft(ctx context.Context, path, body string) (myucore.Doc, error) {
	return s.putDoc(ctx, path, "text/markdown", json.RawMessage(`{"authoredBy":"steward"}`), body, &myucore.ACLRule{MinTier: myucore.TierOwner}, true)
}

func (s *Store) putDoc(ctx context.Context, rawPath, contentType string, metadata json.RawMessage, body string, acl *myucore.ACLRule, privateDraft bool) (myucore.Doc, error) {
	normPath, err := myucore.NormalizePath(rawPath)
	if err != nil {
		return myucore.Doc{}, err
	}
	if contentType == "" {
		contentType = "text/markdown"
	}
	if len(metadata) == 0 {
		metadata = json.RawMessage(`{}`)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return myucore.Doc{}, err
	}
	defer tx.Rollback()

	if privateDraft {
		if !strings.HasPrefix(normPath, "/private/") {
			return myucore.Doc{}, errors.New("expected private path")
		}
		rows, err := tx.QueryContext(ctx, "SELECT root_key,path,expires_at FROM grants")
		if err != nil {
			return myucore.Doc{}, err
		}
		defer rows.Close()
		for rows.Next() {
			var g myucore.ScopedGrant
			if err := rows.Scan(&g.RootKey, &g.Path, &g.ExpiresAt); err != nil {
				return myucore.Doc{}, err
			}
			if myucore.EvaluateACL(normPath, acl, nil, []myucore.ScopedGrant{g}, myucore.Visitor{RootKey: g.RootKey}, time.Now()) {
				return myucore.Doc{}, errors.New("a read grant covers the private draft path")
			}
		}
		if err := rows.Err(); err != nil {
			return myucore.Doc{}, err
		}
	}

	var currentRev int64
	var existingACL string
	err = tx.QueryRowContext(ctx, `SELECT rev, acl_json FROM docs WHERE path = ?`, normPath).Scan(&currentRev, &existingACL)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return myucore.Doc{}, err
	}

	var effectiveACL myucore.ACLRule
	if acl != nil {
		effectiveACL = *acl
		if effectiveACL.MinTier == "" {
			effectiveACL.MinTier = myucore.TierOwner
		}
	} else if existingACL != "" {
		_ = json.Unmarshal([]byte(existingACL), &effectiveACL)
	} else {
		// Apply default folder rule if none explicitly provided.
		effectiveACL = myucore.ACLRule{MinTier: myucore.TierOwner}
		for _, fd := range myucore.DefaultFolderRules() {
			if strings.HasPrefix(normPath, fd.Prefix) {
				effectiveACL.MinTier = fd.MinTier
			}
		}
	}
	aclBytes, err := json.Marshal(effectiveACL)
	if err != nil {
		return myucore.Doc{}, err
	}

	newRev := currentRev + 1
	seq, err := s.nextSyncSeqTx(ctx, tx)
	if err != nil {
		return myucore.Doc{}, err
	}
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)

	_, err = tx.ExecContext(ctx, `
INSERT INTO docs (path, rev, sync_seq, content_type, metadata_json, body, acl_json, deleted, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
ON CONFLICT(path) DO UPDATE SET
  rev = excluded.rev,
  sync_seq = excluded.sync_seq,
  content_type = excluded.content_type,
  metadata_json = excluded.metadata_json,
  body = excluded.body,
  acl_json = excluded.acl_json,
  deleted = 0,
  updated_at = excluded.updated_at
`, normPath, newRev, seq, contentType, string(metadata), body, string(aclBytes), nowStr)
	if err != nil {
		return myucore.Doc{}, err
	}

	_, err = tx.ExecContext(ctx, `
INSERT INTO doc_revisions (path, rev, content_type, metadata_json, body, acl_json, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?)
`, normPath, newRev, contentType, string(metadata), body, string(aclBytes), nowStr)
	if err != nil {
		return myucore.Doc{}, err
	}

	if err := tx.Commit(); err != nil {
		return myucore.Doc{}, err
	}

	return myucore.Doc{
		Path:        normPath,
		Rev:         newRev,
		ContentType: contentType,
		Metadata:    metadata,
		Body:        body,
		ACL:         &effectiveACL,
		UpdatedAt:   now,
	}, nil
}

// DeleteDoc marks a document deleted (recording a tombstone sync_seq so polling peers remove it).
func (s *Store) DeleteDoc(ctx context.Context, rawPath string) error {
	normPath, err := myucore.NormalizePath(rawPath)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	seq, err := s.nextSyncSeqTx(ctx, tx)
	if err != nil {
		return err
	}
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := tx.ExecContext(ctx, `UPDATE docs SET deleted = 1, sync_seq = ?, updated_at = ? WHERE path = ? AND deleted = 0`, seq, nowStr, normPath)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return tx.Commit()
}

// GetDocRaw fetches a document (current revision or explicit rev > 0) without ACL filtering.
func (s *Store) GetDocRaw(ctx context.Context, rawPath string, rev int64) (myucore.Doc, error) {
	normPath, err := myucore.NormalizePath(rawPath)
	if err != nil {
		return myucore.Doc{}, err
	}
	var doc myucore.Doc
	var metaStr, aclStr, tsStr string
	if rev > 0 {
		err = s.db.QueryRowContext(ctx, `
SELECT path, rev, content_type, metadata_json, body, acl_json, created_at
FROM doc_revisions WHERE path = ? AND rev = ?`, normPath, rev).
			Scan(&doc.Path, &doc.Rev, &doc.ContentType, &metaStr, &doc.Body, &aclStr, &tsStr)
	} else {
		err = s.db.QueryRowContext(ctx, `
SELECT path, rev, content_type, metadata_json, body, acl_json, updated_at
FROM docs WHERE path = ? AND deleted = 0`, normPath).
			Scan(&doc.Path, &doc.Rev, &doc.ContentType, &metaStr, &doc.Body, &aclStr, &tsStr)
	}
	if err != nil {
		return myucore.Doc{}, err
	}
	doc.Metadata = json.RawMessage(metaStr)
	var acl myucore.ACLRule
	if err := json.Unmarshal([]byte(aclStr), &acl); err != nil {
		return myucore.Doc{}, err
	}
	doc.ACL = &acl
	doc.UpdatedAt, _ = time.Parse(time.RFC3339Nano, tsStr)
	return doc, nil
}

// ListDocRevisions returns all immutable revision numbers for a path (owner/Steward undo).
func (s *Store) ListDocRevisions(ctx context.Context, rawPath string) ([]myucore.Doc, error) {
	normPath, err := myucore.NormalizePath(rawPath)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT path, rev, content_type, metadata_json, body, acl_json, created_at
FROM doc_revisions WHERE path = ? ORDER BY rev DESC`, normPath)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []myucore.Doc
	for rows.Next() {
		var doc myucore.Doc
		var metaStr, aclStr, tsStr string
		if err := rows.Scan(&doc.Path, &doc.Rev, &doc.ContentType, &metaStr, &doc.Body, &aclStr, &tsStr); err != nil {
			return nil, err
		}
		doc.Metadata = json.RawMessage(metaStr)
		var acl myucore.ACLRule
		if err := json.Unmarshal([]byte(aclStr), &acl); err == nil {
			doc.ACL = &acl
		}
		doc.UpdatedAt, _ = time.Parse(time.RFC3339Nano, tsStr)
		out = append(out, doc)
	}
	return out, rows.Err()
}

// ListDocsForVisitor returns the current readable set. Peer sync compares these sets.
func (s *Store) ListDocsForVisitor(
	ctx context.Context,
	visitor myucore.Visitor,
	prefix string,
	includeBody bool,
	now time.Time,
) (myucore.DocListResponse, error) {
	grants, err := s.ListGrants(ctx)
	if err != nil {
		return myucore.DocListResponse{}, err
	}
	defaults := myucore.DefaultFolderRules()

	normPrefix := strings.TrimSpace(prefix)
	if normPrefix != "" && !strings.HasPrefix(normPrefix, "/") {
		normPrefix = "/" + normPrefix
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT path, rev, content_type, metadata_json, CASE WHEN ? THEN body ELSE '' END, acl_json, updated_at
FROM docs WHERE deleted=0 AND instr(path,?)=1 ORDER BY path`, includeBody, normPrefix)
	if err != nil {
		return myucore.DocListResponse{}, err
	}
	defer rows.Close()

	resp := myucore.DocListResponse{
		Items: []myucore.Doc{},
	}

	for rows.Next() {
		var p, contentType, metaStr, body, aclStr, tsStr string
		var rev int64
		if err := rows.Scan(&p, &rev, &contentType, &metaStr, &body, &aclStr, &tsStr); err != nil {
			return myucore.DocListResponse{}, err
		}
		var acl myucore.ACLRule
		if err := json.Unmarshal([]byte(aclStr), &acl); err != nil {
			return myucore.DocListResponse{}, err
		}
		if !myucore.EvaluateACL(p, &acl, defaults, grants, visitor, now) {
			continue
		}

		ts, _ := time.Parse(time.RFC3339Nano, tsStr)
		item := myucore.Doc{
			Path:        p,
			Rev:         rev,
			ContentType: contentType,
			Metadata:    json.RawMessage(metaStr),
			UpdatedAt:   ts,
		}
		if includeBody {
			item.Body = body
		}
		if visitor.IsOwner {
			item.ACL = &acl
		}
		resp.Items = append(resp.Items, item)
	}
	return resp, rows.Err()
}

// GetDocForVisitor fetches a single doc only if the visitor passes deterministic ACL evaluation.
func (s *Store) GetDocForVisitor(ctx context.Context, visitor myucore.Visitor, rawPath string, rev int64, now time.Time) (myucore.Doc, bool, error) {
	if rev > 0 && !visitor.IsOwner {
		// Revision history addressing is owner/Steward-only by default.
		return myucore.Doc{}, false, nil
	}
	doc, err := s.GetDocRaw(ctx, rawPath, rev)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return myucore.Doc{}, false, nil
		}
		return myucore.Doc{}, false, err
	}
	grants, err := s.ListGrants(ctx)
	if err != nil {
		return myucore.Doc{}, false, err
	}
	if !myucore.EvaluateACL(doc.Path, doc.ACL, myucore.DefaultFolderRules(), grants, visitor, now) {
		return myucore.Doc{}, false, nil
	}
	if !visitor.IsOwner {
		doc.ACL = nil
	}
	return doc, true, nil
}

// PutAsset stores binary media under <data-dir>/assets/<id> with SQLite ACL metadata.
func (s *Store) PutAsset(ctx context.Context, filename, contentType string, data []byte, acl myucore.ACLRule) (AssetRecord, error) {
	id, err := myucore.RandomToken(12)
	if err != nil {
		return AssetRecord{}, err
	}
	if acl.MinTier == "" {
		acl.MinTier = myucore.TierOwner
	}
	aclBytes, err := json.Marshal(acl)
	if err != nil {
		return AssetRecord{}, err
	}
	blobPath := filepath.Join(s.dataDir, "assets", id)
	if err := os.WriteFile(blobPath, data, 0600); err != nil {
		return AssetRecord{}, err
	}
	now := time.Now().UTC()
	_, err = s.db.ExecContext(ctx, `
INSERT INTO assets (id, filename, content_type, size_bytes, acl_json, created_at)
VALUES (?, ?, ?, ?, ?, ?)`, id, filename, contentType, int64(len(data)), string(aclBytes), now.Format(time.RFC3339Nano))
	if err != nil {
		_ = os.Remove(blobPath)
		return AssetRecord{}, err
	}
	return AssetRecord{
		ID:          id,
		Filename:    filename,
		ContentType: contentType,
		SizeBytes:   int64(len(data)),
		ACL:         acl,
		CreatedAt:   now,
	}, nil
}

// GetAssetForVisitor returns an asset's metadata and bytes only if ACL permits the visitor.
func (s *Store) GetAssetForVisitor(ctx context.Context, visitor myucore.Visitor, id string, now time.Time) (AssetRecord, []byte, bool, error) {
	if strings.ContainsAny(id, "/\\.") || id == "" {
		return AssetRecord{}, nil, false, nil
	}
	var rec AssetRecord
	var aclStr, tsStr string
	err := s.db.QueryRowContext(ctx, `
SELECT id, filename, content_type, size_bytes, acl_json, created_at FROM assets WHERE id = ?`, id).
		Scan(&rec.ID, &rec.Filename, &rec.ContentType, &rec.SizeBytes, &aclStr, &tsStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return AssetRecord{}, nil, false, nil
		}
		return AssetRecord{}, nil, false, err
	}
	_ = json.Unmarshal([]byte(aclStr), &rec.ACL)
	rec.CreatedAt, _ = time.Parse(time.RFC3339Nano, tsStr)

	grants, err := s.ListGrants(ctx)
	if err != nil {
		return AssetRecord{}, nil, false, err
	}
	assetPath := "/assets/" + id
	if !myucore.EvaluateACL(assetPath, &rec.ACL, myucore.DefaultFolderRules(), grants, visitor, now) {
		return AssetRecord{}, nil, false, nil
	}
	raw, err := os.ReadFile(filepath.Join(s.dataDir, "assets", id))
	if err != nil {
		return AssetRecord{}, nil, false, err
	}
	return rec, raw, true, nil
}

// UpsertPeer records or updates a peer's asymmetric trust tier, circles, and cached vouches.
func (s *Store) UpsertPeer(ctx context.Context, peer PeerRecord) error {
	if peer.RootKey == "" {
		return errors.New("peer rootKey required")
	}
	if peer.Tier == "" {
		peer.Tier = myucore.TierPublic
	}
	if !validPeerTier(peer.Tier) {
		return errors.New("invalid peer tier")
	}
	if blocked, err := s.IsBlocked(ctx, peer.RootKey); err != nil {
		return err
	} else if blocked {
		return errors.New("unblock this peer first")
	}
	circlesBytes, _ := json.Marshal(peer.Circles)
	if peer.Circles == nil {
		circlesBytes = []byte("[]")
	}
	vouchedBytes, _ := json.Marshal(peer.VouchedHandles)
	if peer.VouchedHandles == nil {
		vouchedBytes = []byte("[]")
	}
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx, `
INSERT INTO peers (root_key, handle, endpoint, display_name, kind, tier, circles_json, vouched_handles_json, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(root_key) DO UPDATE SET
  handle = CASE WHEN excluded.handle != '' THEN excluded.handle ELSE peers.handle END,
  endpoint = CASE WHEN excluded.endpoint != '' THEN excluded.endpoint ELSE peers.endpoint END,
  display_name = CASE WHEN excluded.display_name != '' THEN excluded.display_name ELSE peers.display_name END,
  kind = CASE WHEN excluded.kind != '' THEN excluded.kind ELSE peers.kind END,
  tier = excluded.tier,
  circles_json = excluded.circles_json,
  vouched_handles_json = CASE WHEN excluded.vouched_handles_json != '[]' THEN excluded.vouched_handles_json ELSE peers.vouched_handles_json END,
  updated_at = excluded.updated_at
`, peer.RootKey, strings.ToLower(peer.Handle), peer.Endpoint, peer.DisplayName, peer.Kind, string(peer.Tier), string(circlesBytes), string(vouchedBytes), nowStr)
	return err
}

// GetPeer looks up trust state by peer rootKey.
func (s *Store) GetPeer(ctx context.Context, rootKey string) (PeerRecord, bool, error) {
	var p PeerRecord
	var tierStr, circlesStr, vouchedStr, tsStr string
	err := s.db.QueryRowContext(ctx, `
SELECT root_key, handle, endpoint, display_name, kind, tier, circles_json, vouched_handles_json, updated_at
FROM peers WHERE root_key = ?`, rootKey).
		Scan(&p.RootKey, &p.Handle, &p.Endpoint, &p.DisplayName, &p.Kind, &tierStr, &circlesStr, &vouchedStr, &tsStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return PeerRecord{}, false, nil
		}
		return PeerRecord{}, false, err
	}
	p.Tier = myucore.Tier(tierStr)
	_ = json.Unmarshal([]byte(circlesStr), &p.Circles)
	_ = json.Unmarshal([]byte(vouchedStr), &p.VouchedHandles)
	p.UpdatedAt, _ = time.Parse(time.RFC3339Nano, tsStr)
	return p, true, nil
}

// GetPeerByHandle looks up trust state by normalized handle.
func (s *Store) GetPeerByHandle(ctx context.Context, handle string) (PeerRecord, bool, error) {
	var p PeerRecord
	var tierStr, circlesStr, vouchedStr, tsStr string
	err := s.db.QueryRowContext(ctx, `
SELECT root_key, handle, endpoint, display_name, kind, tier, circles_json, vouched_handles_json, updated_at
FROM peers WHERE handle = ?`, strings.ToLower(strings.TrimSpace(handle))).
		Scan(&p.RootKey, &p.Handle, &p.Endpoint, &p.DisplayName, &p.Kind, &tierStr, &circlesStr, &vouchedStr, &tsStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return PeerRecord{}, false, nil
		}
		return PeerRecord{}, false, err
	}
	p.Tier = myucore.Tier(tierStr)
	_ = json.Unmarshal([]byte(circlesStr), &p.Circles)
	_ = json.Unmarshal([]byte(vouchedStr), &p.VouchedHandles)
	p.UpdatedAt, _ = time.Parse(time.RFC3339Nano, tsStr)
	return p, true, nil
}

// ListPeers returns all known/trusted peers.
func (s *Store) ListPeers(ctx context.Context) ([]PeerRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT root_key, handle, endpoint, display_name, kind, tier, circles_json, vouched_handles_json, updated_at
FROM peers ORDER BY handle ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PeerRecord{}
	for rows.Next() {
		var p PeerRecord
		var tierStr, circlesStr, vouchedStr, tsStr string
		if err := rows.Scan(&p.RootKey, &p.Handle, &p.Endpoint, &p.DisplayName, &p.Kind, &tierStr, &circlesStr, &vouchedStr, &tsStr); err != nil {
			return nil, err
		}
		p.Tier = myucore.Tier(tierStr)
		_ = json.Unmarshal([]byte(circlesStr), &p.Circles)
		_ = json.Unmarshal([]byte(vouchedStr), &p.VouchedHandles)
		p.UpdatedAt, _ = time.Parse(time.RFC3339Nano, tsStr)
		out = append(out, p)
	}
	return out, rows.Err()
}

// FindMutualVouches returns handles of trusted peers (Friend/Close) who vouch for targetHandle in their links.
func (s *Store) FindMutualVouches(ctx context.Context, targetHandle string) ([]string, error) {
	target := strings.ToLower(strings.TrimSpace(targetHandle))
	peers, err := s.ListPeers(ctx)
	if err != nil {
		return nil, err
	}
	var vouchers []string
	for _, p := range peers {
		rank, ok := myucore.TierRank(p.Tier)
		if !ok || rank < 2 { // Friend (2) or Close (3)
			continue
		}
		for _, vh := range p.VouchedHandles {
			if strings.ToLower(strings.TrimSpace(vh)) == target {
				vouchers = append(vouchers, p.Handle)
				break
			}
		}
	}
	return vouchers, nil
}

// CreateGrant creates a revocable scoped read grant for a peer rootKey.
func (s *Store) CreateGrant(ctx context.Context, grant myucore.ScopedGrant) (myucore.ScopedGrant, error) {
	if grant.RootKey == "" || grant.Path == "" {
		return myucore.ScopedGrant{}, errors.New("rootKey and path required")
	}
	id, err := myucore.RandomToken(12)
	if err != nil {
		return myucore.ScopedGrant{}, err
	}
	grant.ID = "grt_" + id
	grant.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	_, err = s.db.ExecContext(ctx, `
INSERT INTO grants (id, root_key, handle, path, expires_at, created_at)
VALUES (?, ?, ?, ?, ?, ?)`, grant.ID, grant.RootKey, strings.ToLower(grant.Handle), grant.Path, grant.ExpiresAt, grant.CreatedAt)
	return grant, err
}

// DeleteGrant immediately revokes a scoped read grant.
func (s *Store) DeleteGrant(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM grants WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ListGrants returns all active/recorded scoped grants.
func (s *Store) ListGrants(ctx context.Context) ([]myucore.ScopedGrant, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, root_key, handle, path, expires_at, created_at FROM grants ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []myucore.ScopedGrant{}
	for rows.Next() {
		var g myucore.ScopedGrant
		if err := rows.Scan(&g.ID, &g.RootKey, &g.Handle, &g.Path, &g.ExpiresAt, &g.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// CreateInvite mints a high-entropy (192-bit) one-time invite token.
func (s *Store) CreateInvite(ctx context.Context, tier myucore.Tier, circles []string, note, expiresAt string) (InviteRecord, error) {
	tok, err := myucore.RandomToken(24) // 192 bits >= 128-bit minimum
	if err != nil {
		return InviteRecord{}, err
	}
	if tier == "" {
		tier = myucore.TierKnown
	}
	if !validPeerTier(tier) {
		return InviteRecord{}, errors.New("invalid invite tier")
	}
	circlesBytes, _ := json.Marshal(circles)
	if circles == nil {
		circlesBytes = []byte("[]")
	}
	now := time.Now().UTC()
	rec := InviteRecord{
		Token:     "inv_" + tok,
		Tier:      tier,
		Circles:   circles,
		Note:      note,
		ExpiresAt: expiresAt,
		CreatedAt: now,
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO invites (token, tier, circles_json, note, expires_at, created_at)
VALUES (?, ?, ?, ?, ?, ?)`, rec.Token, string(rec.Tier), string(circlesBytes), rec.Note, rec.ExpiresAt, now.Format(time.RFC3339Nano))
	return rec, err
}

// ClaimInvite atomically redeems a single-use invite token and promotes the claiming peer.
func (s *Store) ClaimInvite(ctx context.Context, token string, peer PeerRecord, now time.Time) (InviteRecord, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return InviteRecord{}, err
	}
	defer tx.Rollback()

	var rec InviteRecord
	var tierStr, circlesStr, createdStr string
	err = tx.QueryRowContext(ctx, `
SELECT token, tier, circles_json, note, expires_at, claimed_by, claimed_at, created_at
FROM invites WHERE token = ?`, token).
		Scan(&rec.Token, &tierStr, &circlesStr, &rec.Note, &rec.ExpiresAt, &rec.ClaimedBy, &rec.ClaimedAt, &createdStr)
	if err != nil {
		return InviteRecord{}, errors.New("invalid invite token")
	}
	if rec.ClaimedBy != "" {
		return InviteRecord{}, errors.New("invite token already claimed")
	}
	if rec.ExpiresAt != "" {
		exp, err := time.Parse(time.RFC3339, rec.ExpiresAt)
		if err != nil || now.After(exp) {
			return InviteRecord{}, errors.New("invite token expired")
		}
	}
	rec.Tier = myucore.Tier(tierStr)
	if !validPeerTier(rec.Tier) {
		return InviteRecord{}, errors.New("invalid invite tier")
	}
	_ = json.Unmarshal([]byte(circlesStr), &rec.Circles)
	rec.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)

	nowStr := now.UTC().Format(time.RFC3339Nano)
	res, err := tx.ExecContext(ctx, `UPDATE invites SET claimed_by = ?, claimed_at = ? WHERE token = ? AND claimed_by = ''`, peer.RootKey, nowStr, token)
	if err != nil {
		return InviteRecord{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return InviteRecord{}, errors.New("invite token already claimed")
	}

	_, err = tx.ExecContext(ctx, `
INSERT INTO peers (root_key, handle, endpoint, display_name, kind, tier, circles_json, vouched_handles_json, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, '[]', ?)
ON CONFLICT(root_key) DO UPDATE SET
  handle = excluded.handle,
  endpoint = excluded.endpoint,
  display_name = excluded.display_name,
  kind = excluded.kind,
  tier = excluded.tier,
  circles_json = excluded.circles_json,
  updated_at = excluded.updated_at
`, peer.RootKey, strings.ToLower(peer.Handle), peer.Endpoint, peer.DisplayName, peer.Kind, string(rec.Tier), circlesStr, nowStr)
	if err != nil {
		return InviteRecord{}, err
	}

	if err := tx.Commit(); err != nil {
		return InviteRecord{}, err
	}
	rec.ClaimedBy = peer.RootKey
	rec.ClaimedAt = nowStr
	return rec, nil
}

// CreateKnock records an incoming knock enriched with visible mutual-vouch and human-attestation badges.
func (s *Store) CreateKnock(ctx context.Context, rootKey, handle, endpoint, note string, vouchedBy, humanAttestedBy []string) (KnockRecord, error) {
	id, err := myucore.RandomToken(12)
	if err != nil {
		return KnockRecord{}, err
	}
	vouchedBytes, _ := json.Marshal(vouchedBy)
	if vouchedBy == nil {
		vouchedBytes = []byte("[]")
	}
	attestedBytes, _ := json.Marshal(humanAttestedBy)
	if humanAttestedBy == nil {
		attestedBytes = []byte("[]")
	}
	now := time.Now().UTC()
	rec := KnockRecord{
		ID:              "knk_" + id,
		RootKey:         rootKey,
		Handle:          strings.ToLower(handle),
		Endpoint:        endpoint,
		Note:            note,
		VouchedBy:       vouchedBy,
		HumanAttestedBy: humanAttestedBy,
		Status:          "pending",
		CreatedAt:       now,
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO knocks (id, root_key, handle, endpoint, note, vouched_by_json, human_attested_by_json, status, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)`, rec.ID, rec.RootKey, rec.Handle, rec.Endpoint, rec.Note, string(vouchedBytes), string(attestedBytes), now.Format(time.RFC3339Nano))
	return rec, err
}

// ListKnocks returns incoming knocks ordered newest first.
func (s *Store) ListKnocks(ctx context.Context) ([]KnockRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, root_key, handle, endpoint, note, vouched_by_json, human_attested_by_json, status, created_at
FROM knocks ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []KnockRecord{}
	for rows.Next() {
		var k KnockRecord
		var vouchedStr, attestedStr, tsStr string
		if err := rows.Scan(&k.ID, &k.RootKey, &k.Handle, &k.Endpoint, &k.Note, &vouchedStr, &attestedStr, &k.Status, &tsStr); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(vouchedStr), &k.VouchedBy)
		_ = json.Unmarshal([]byte(attestedStr), &k.HumanAttestedBy)
		k.CreatedAt, _ = time.Parse(time.RFC3339Nano, tsStr)
		out = append(out, k)
	}
	return out, rows.Err()
}

// ResolveKnock approves (promoting the peer) or ignores a pending knock.
func (s *Store) ResolveKnock(ctx context.Context, id, status string, tier myucore.Tier, circles []string) (KnockRecord, error) {
	var k KnockRecord
	var vouchedStr, attestedStr, tsStr string
	err := s.db.QueryRowContext(ctx, `
SELECT id, root_key, handle, endpoint, note, vouched_by_json, human_attested_by_json, status, created_at FROM knocks WHERE id = ?`, id).
		Scan(&k.ID, &k.RootKey, &k.Handle, &k.Endpoint, &k.Note, &vouchedStr, &attestedStr, &k.Status, &tsStr)
	if err != nil {
		return KnockRecord{}, err
	}
	_ = json.Unmarshal([]byte(vouchedStr), &k.VouchedBy)
	_ = json.Unmarshal([]byte(attestedStr), &k.HumanAttestedBy)
	k.CreatedAt, _ = time.Parse(time.RFC3339Nano, tsStr)

	if status != "ignored" && (status != "approved" || (tier != "" && !validPeerTier(tier))) {
		return KnockRecord{}, errors.New("invalid decision or tier")
	}
	result, err := s.db.ExecContext(ctx, `UPDATE knocks SET status=? WHERE id=? AND status='pending'`, status, id)
	if err == nil {
		if n, _ := result.RowsAffected(); n != 1 {
			return KnockRecord{}, errors.New("knock already resolved")
		}
	}
	if err != nil {
		return KnockRecord{}, err
	}
	k.Status = status

	if status == "approved" {
		if tier == "" {
			tier = myucore.TierKnown
		}
		if err := s.UpsertPeer(ctx, PeerRecord{
			RootKey:  k.RootKey,
			Handle:   k.Handle,
			Endpoint: k.Endpoint,
			Kind:     myucore.NodeKindPerson,
			Tier:     tier,
			Circles:  circles,
		}); err != nil {
			return KnockRecord{}, err
		}
	}
	return k, nil
}

// UpsertSubscription subscribes a peer to targeted pings for a path prefix.
func (s *Store) UpsertSubscription(ctx context.Context, sub SubscriptionRecord) error {
	if sub.RootKey == "" || sub.Endpoint == "" || sub.Prefix == "" {
		return errors.New("subscription rootKey, endpoint, and prefix required")
	}
	if !strings.HasPrefix(sub.Prefix, "/") {
		sub.Prefix = "/" + sub.Prefix
	}
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx, `
INSERT INTO subscriptions (root_key, handle, endpoint, prefix, created_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(root_key, prefix) DO UPDATE SET
  handle = excluded.handle,
  endpoint = excluded.endpoint
`, sub.RootKey, strings.ToLower(sub.Handle), sub.Endpoint, sub.Prefix, nowStr)
	return err
}

// DeleteSubscription removes a peer's prefix subscription.
func (s *Store) DeleteSubscription(ctx context.Context, rootKey, prefix string) error {
	if !strings.HasPrefix(prefix, "/") {
		prefix = "/" + prefix
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM subscriptions WHERE root_key = ? AND prefix = ?`, rootKey, prefix)
	return err
}

// ListSubscribersForPath returns all peers subscribed to prefixes matching docPath.
func (s *Store) ListSubscribersForPath(ctx context.Context, docPath string) ([]SubscriptionRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT root_key, handle, endpoint, prefix, created_at FROM subscriptions`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[string]struct{}{}
	var out []SubscriptionRecord
	for rows.Next() {
		var sub SubscriptionRecord
		var tsStr string
		if err := rows.Scan(&sub.RootKey, &sub.Handle, &sub.Endpoint, &sub.Prefix, &tsStr); err != nil {
			return nil, err
		}
		if sub.Prefix == "/" || docPath == sub.Prefix || strings.HasPrefix(docPath, strings.TrimSuffix(sub.Prefix, "/")+"/") {
			if _, ok := seen[sub.RootKey]; !ok {
				seen[sub.RootKey] = struct{}{}
				sub.CreatedAt, _ = time.Parse(time.RFC3339Nano, tsStr)
				out = append(out, sub)
			}
		}
	}
	return out, rows.Err()
}

// PutView saves a node view definition (e.g. "/" or "/posts").
func (s *Store) PutView(ctx context.Context, viewPath string, v myucore.ViewResponse) error {
	if viewPath == "" {
		viewPath = "/"
	}
	if !strings.HasPrefix(viewPath, "/") {
		viewPath = "/" + viewPath
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.db.ExecContext(ctx, `
INSERT INTO views (path, view_json, updated_at) VALUES (?, ?, ?)
ON CONFLICT(path) DO UPDATE SET view_json = excluded.view_json, updated_at = excluded.updated_at
`, viewPath, string(raw), nowStr)
	return err
}

// GetView fetches a stored view definition (or returns a clean default declarative view).
func (s *Store) GetView(ctx context.Context, viewPath string) (myucore.ViewResponse, error) {
	if viewPath == "" {
		viewPath = "/"
	}
	if !strings.HasPrefix(viewPath, "/") {
		viewPath = "/" + viewPath
	}
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT view_json FROM views WHERE path = ?`, viewPath).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		cfg := s.Config()
		return myucore.ViewResponse{
			Mode:  "blocks",
			Title: cfg.DisplayName,
			Theme: myucore.Theme{Accent: "#34d399", Surface: "dark", Font: "sans"},
			Blocks: []myucore.Block{
				{Type: "Hero", Heading: cfg.DisplayName, Subtitle: fmt.Sprintf("Personal myu node (%s)", cfg.Handle)},
				{Type: "Feed", Source: "/posts", Limit: 10},
				{Type: "NodeLinks", Source: "/links.json"},
			},
		}, nil
	}
	if err != nil {
		return myucore.ViewResponse{}, err
	}
	var v myucore.ViewResponse
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return myucore.ViewResponse{}, err
	}
	return v, nil
}

// RecordUpdate stores an incoming ping/sync update for the owner's Updates feed.
func (s *Store) RecordUpdate(ctx context.Context, ev UpdateEvent) error {
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx, `
INSERT INTO updates (peer_handle, peer_root_key, doc_path, reason, summary, created_at,local_thread)
VALUES (?, ?, ?, ?, ?, ?,?)`, strings.ToLower(ev.PeerHandle), ev.PeerRootKey, ev.DocPath, ev.Reason, ev.Summary, nowStr, ev.LocalThread)
	return err
}

// GetUpdate uses the stored origin and sender, never a client-supplied endpoint.
func (s *Store) GetUpdate(ctx context.Context, id int64) (UpdateEvent, error) {
	var ev UpdateEvent
	err := s.db.QueryRowContext(ctx, `SELECT id,peer_handle,peer_root_key,doc_path,reason,summary,local_thread FROM updates WHERE id=?`, id).Scan(&ev.ID, &ev.PeerHandle, &ev.PeerRootKey, &ev.DocPath, &ev.Reason, &ev.Summary, &ev.LocalThread)
	return ev, err
}

// ListUpdates returns recent update events newest first.
func (s *Store) ListUpdates(ctx context.Context, limit int) ([]UpdateEvent, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, peer_handle, peer_root_key, doc_path, reason, summary, created_at,local_thread
FROM updates ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UpdateEvent{}
	for rows.Next() {
		var ev UpdateEvent
		var tsStr string
		if err := rows.Scan(&ev.ID, &ev.PeerHandle, &ev.PeerRootKey, &ev.DocPath, &ev.Reason, &ev.Summary, &tsStr, &ev.LocalThread); err != nil {
			return nil, err
		}
		ev.CreatedAt, _ = time.Parse(time.RFC3339Nano, tsStr)
		out = append(out, ev)
	}
	return out, rows.Err()
}

// CreateProposal saves a deterministic Steward 1-click approval card.
func (s *Store) CreateProposal(ctx context.Context, p StewardProposal) (StewardProposal, error) {
	id, err := myucore.RandomToken(12)
	if err != nil {
		return StewardProposal{}, err
	}
	p.ID = "prp_" + id
	p.Status = "pending"
	p.CreatedAt = time.Now().UTC()
	if len(p.Args) == 0 {
		p.Args = json.RawMessage(`{}`)
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO steward_proposals (id, action, summary, args_json, diff_text, status, created_at)
VALUES (?, ?, ?, ?, ?, 'pending', ?)`, p.ID, p.Action, p.Summary, string(p.Args), p.Diff, p.CreatedAt.Format(time.RFC3339Nano))
	return p, err
}

// GetProposal fetches a Steward approval proposal by ID.
func (s *Store) GetProposal(ctx context.Context, id string) (StewardProposal, error) {
	var p StewardProposal
	var argsStr, tsStr string
	err := s.db.QueryRowContext(ctx, `
SELECT id, action, summary, args_json, diff_text, status, created_at FROM steward_proposals WHERE id = ?`, id).
		Scan(&p.ID, &p.Action, &p.Summary, &argsStr, &p.Diff, &p.Status, &tsStr)
	if err != nil {
		return StewardProposal{}, err
	}
	p.Args = json.RawMessage(argsStr)
	p.CreatedAt, _ = time.Parse(time.RFC3339Nano, tsStr)
	return p, nil
}

// ListProposals returns all Steward proposals newest first.
func (s *Store) ListProposals(ctx context.Context) ([]StewardProposal, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, action, summary, args_json, diff_text, status, created_at FROM steward_proposals ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []StewardProposal{}
	for rows.Next() {
		var p StewardProposal
		var argsStr, tsStr string
		if err := rows.Scan(&p.ID, &p.Action, &p.Summary, &argsStr, &p.Diff, &p.Status, &tsStr); err != nil {
			return nil, err
		}
		p.Args = json.RawMessage(argsStr)
		p.CreatedAt, _ = time.Parse(time.RFC3339Nano, tsStr)
		out = append(out, p)
	}
	return out, rows.Err()
}

// SetProposalStatus updates a Steward proposal's status.
func (s *Store) SetProposalStatus(ctx context.Context, id, status string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE steward_proposals SET status = ? WHERE id = ?`, status, id)
	return err
}

// CreateSession creates a revocable browser login session and returns (session, rawCookieToken).
func (s *Store) CreateSession(ctx context.Context, label string, ttl time.Duration) (BrowserSession, string, error) {
	if ttl <= 0 {
		ttl = 30 * 24 * time.Hour
	}
	idTok, err := myucore.RandomToken(12)
	if err != nil {
		return BrowserSession{}, "", err
	}
	rawTok, err := myucore.RandomToken(32)
	if err != nil {
		return BrowserSession{}, "", err
	}
	hash := myucore.BodySHA256Hex([]byte(rawTok))
	now := time.Now().UTC()
	exp := now.Add(ttl)
	if strings.TrimSpace(label) == "" {
		label = "Web Browser"
	}
	sess := BrowserSession{
		ID:         "ses_" + idTok,
		TokenHash:  hash,
		Label:      label,
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  exp,
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO browser_sessions (id, token_hash, label, created_at, last_seen_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?)`,
		sess.ID, sess.TokenHash, sess.Label,
		now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), exp.Format(time.RFC3339Nano))
	if err != nil {
		return BrowserSession{}, "", err
	}
	return sess, rawTok, nil
}

// ValidateSession verifies a raw browser session cookie token and refreshes last_seen_at.
func (s *Store) ValidateSession(ctx context.Context, rawToken string, now time.Time) (BrowserSession, bool, error) {
	if strings.TrimSpace(rawToken) == "" {
		return BrowserSession{}, false, nil
	}
	hash := myucore.BodySHA256Hex([]byte(rawToken))
	var sess BrowserSession
	var createdStr, seenStr, expStr string
	err := s.db.QueryRowContext(ctx, `
SELECT id, token_hash, label, created_at, last_seen_at, expires_at
FROM browser_sessions WHERE token_hash = ?`, hash).
		Scan(&sess.ID, &sess.TokenHash, &sess.Label, &createdStr, &seenStr, &expStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return BrowserSession{}, false, nil
		}
		return BrowserSession{}, false, err
	}
	sess.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	sess.LastSeenAt, _ = time.Parse(time.RFC3339Nano, seenStr)
	sess.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expStr)
	if now.After(sess.ExpiresAt) {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM browser_sessions WHERE id = ?`, sess.ID)
		return BrowserSession{}, false, nil
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE browser_sessions SET last_seen_at = ? WHERE id = ?`, now.UTC().Format(time.RFC3339Nano), sess.ID)
	return sess, true, nil
}

// ListSessions returns active browser sessions newest first.
func (s *Store) ListSessions(ctx context.Context) ([]BrowserSession, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, label, created_at, last_seen_at, expires_at
FROM browser_sessions ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BrowserSession{}
	now := time.Now().UTC()
	for rows.Next() {
		var sess BrowserSession
		var createdStr, seenStr, expStr string
		if err := rows.Scan(&sess.ID, &sess.Label, &createdStr, &seenStr, &expStr); err != nil {
			return nil, err
		}
		sess.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
		sess.LastSeenAt, _ = time.Parse(time.RFC3339Nano, seenStr)
		sess.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expStr)
		if now.After(sess.ExpiresAt) {
			continue
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

// DeleteSession immediately revokes a browser session by ID.
func (s *Store) DeleteSession(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM browser_sessions WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// DeleteSessionByToken revokes the current cookie's session on logout.
func (s *Store) DeleteSessionByToken(ctx context.Context, rawToken string) error {
	if strings.TrimSpace(rawToken) == "" {
		return nil
	}
	hash := myucore.BodySHA256Hex([]byte(rawToken))
	_, err := s.db.ExecContext(ctx, `DELETE FROM browser_sessions WHERE token_hash = ?`, hash)
	return err
}

// PasskeyRecord represents a WebAuthn passkey enrolled for passwordless owner sign-in on this Home Node.
type PasskeyRecord struct {
	ID            string    `json:"id"`
	CredentialID  string    `json:"credentialId"` // base64url unpadded
	PublicKeySPKI []byte    `json:"-"`
	Alg           int       `json:"alg"` // COSE alg: -7 (ES256), -8 (Ed25519), -257 (RS256)
	SignCount     uint32    `json:"signCount"`
	Label         string    `json:"label"`
	CreatedAt     time.Time `json:"createdAt"`
	LastUsedAt    string    `json:"lastUsedAt,omitempty"`
}

// CreatePasskey stores a newly verified WebAuthn passkey credential.
func (s *Store) CreatePasskey(ctx context.Context, credID string, pubSPKI []byte, alg int, signCount uint32, label string) (PasskeyRecord, error) {
	if strings.TrimSpace(credID) == "" || len(pubSPKI) == 0 {
		return PasskeyRecord{}, fmt.Errorf("credentialId and publicKey required")
	}
	idTok, err := myucore.RandomToken(10)
	if err != nil {
		return PasskeyRecord{}, err
	}
	now := time.Now().UTC()
	if strings.TrimSpace(label) == "" {
		label = "Passkey"
	}
	rec := PasskeyRecord{
		ID:            "pk_" + idTok,
		CredentialID:  credID,
		PublicKeySPKI: append([]byte(nil), pubSPKI...),
		Alg:           alg,
		SignCount:     signCount,
		Label:         strings.TrimSpace(label),
		CreatedAt:     now,
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO passkeys (id, credential_id, public_key_spki, alg, sign_count, label, created_at, last_used_at)
VALUES (?, ?, ?, ?, ?, ?, ?, '')`,
		rec.ID, rec.CredentialID, rec.PublicKeySPKI, rec.Alg, rec.SignCount, rec.Label, now.Format(time.RFC3339Nano))
	if err != nil {
		return PasskeyRecord{}, err
	}
	return rec, nil
}

// GetPasskeyByCredentialID looks up an enrolled passkey by its base64url credential ID.
func (s *Store) GetPasskeyByCredentialID(ctx context.Context, credID string) (PasskeyRecord, bool, error) {
	var rec PasskeyRecord
	var createdStr string
	err := s.db.QueryRowContext(ctx, `
SELECT id, credential_id, public_key_spki, alg, sign_count, label, created_at, last_used_at
FROM passkeys WHERE credential_id = ?`, credID).
		Scan(&rec.ID, &rec.CredentialID, &rec.PublicKeySPKI, &rec.Alg, &rec.SignCount, &rec.Label, &createdStr, &rec.LastUsedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return PasskeyRecord{}, false, nil
		}
		return PasskeyRecord{}, false, err
	}
	rec.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	return rec, true, nil
}

// ListPasskeys returns all enrolled passkeys newest first.
func (s *Store) ListPasskeys(ctx context.Context) ([]PasskeyRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, credential_id, alg, sign_count, label, created_at, last_used_at
FROM passkeys ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PasskeyRecord{}
	for rows.Next() {
		var rec PasskeyRecord
		var createdStr string
		if err := rows.Scan(&rec.ID, &rec.CredentialID, &rec.Alg, &rec.SignCount, &rec.Label, &createdStr, &rec.LastUsedAt); err != nil {
			return nil, err
		}
		rec.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
		out = append(out, rec)
	}
	return out, rows.Err()
}

// TouchPasskey updates a passkey's sign_count and last_used_at after a verified sign-in.
func (s *Store) TouchPasskey(ctx context.Context, id string, signCount uint32, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `
UPDATE passkeys SET sign_count = ?, last_used_at = ? WHERE id = ?`,
		signCount, now.UTC().Format(time.RFC3339Nano), id)
	return err
}

// DeletePasskey revokes an enrolled passkey by ID.
func (s *Store) DeletePasskey(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM passkeys WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// UpsertTrustedAttester adds or updates a node trusted by this Home Node to sign attestations.
func (s *Store) UpsertTrustedAttester(ctx context.Context, att TrustedAttester) error {
	if strings.TrimSpace(att.RootKey) == "" || strings.TrimSpace(att.Handle) == "" {
		return errors.New("attester rootKey and handle required")
	}
	if len(att.Claims) == 0 {
		att.Claims = []string{myucore.ClaimHuman}
	}
	claimsBytes, _ := json.Marshal(att.Claims)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx, `
INSERT INTO trusted_attesters (root_key, handle, label, claims_json, created_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(root_key) DO UPDATE SET
  handle = excluded.handle,
  label = excluded.label,
  claims_json = excluded.claims_json`,
		strings.TrimSpace(att.RootKey), strings.ToLower(strings.TrimSpace(att.Handle)), strings.TrimSpace(att.Label), string(claimsBytes), now)
	return err
}

// ListTrustedAttesters returns all configured Trusted Attester nodes.
func (s *Store) ListTrustedAttesters(ctx context.Context) ([]TrustedAttester, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT root_key, handle, label, claims_json, created_at FROM trusted_attesters ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TrustedAttester{}
	for rows.Next() {
		var rec TrustedAttester
		var claimsStr, tsStr string
		if err := rows.Scan(&rec.RootKey, &rec.Handle, &rec.Label, &claimsStr, &tsStr); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(claimsStr), &rec.Claims)
		rec.CreatedAt, _ = time.Parse(time.RFC3339Nano, tsStr)
		out = append(out, rec)
	}
	return out, rows.Err()
}

// DeleteTrustedAttester removes a Trusted Attester by rootKey.
func (s *Store) DeleteTrustedAttester(ctx context.Context, rootKey string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM trusted_attesters WHERE root_key = ?`, rootKey)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// EvaluateHumanAttestations cryptographically verifies every claim="human" attestation for subjectRootKey
// and reports whether it is self-attested and which trusted peers (Friend+) or Trusted Attesters corroborate it.
func (s *Store) EvaluateHumanAttestations(ctx context.Context, subjectRootKey string, atts []myucore.Attestation, now time.Time) HumanAttestationSummary {
	var summary HumanAttestationSummary
	if subjectRootKey == "" || len(atts) == 0 {
		return summary
	}

	// Build issuer lookup map of trusted peers (Friend/Close), configured Trusted Attesters, and self.
	cfg := s.Config()
	trustedIssuers := map[string]string{
		cfg.RootKey: cfg.Handle + " (you)",
	}
	if peers, err := s.ListPeers(ctx); err == nil {
		for _, p := range peers {
			if rank, ok := myucore.TierRank(p.Tier); ok && rank >= 2 {
				trustedIssuers[p.RootKey] = p.Handle
			}
		}
	}
	if attesters, err := s.ListTrustedAttesters(ctx); err == nil {
		for _, a := range attesters {
			allowsHuman := len(a.Claims) == 0
			for _, c := range a.Claims {
				if strings.EqualFold(c, myucore.ClaimHuman) {
					allowsHuman = true
					break
				}
			}
			if allowsHuman {
				lbl := a.Label
				if lbl == "" {
					lbl = a.Handle
				}
				trustedIssuers[a.RootKey] = lbl
			}
		}
	}

	seen := map[string]struct{}{}
	for _, att := range atts {
		if !strings.EqualFold(att.Claim, myucore.ClaimHuman) {
			continue
		}
		if att.SubjectRootKey != subjectRootKey {
			continue
		}
		if err := myucore.VerifyAttestation(att, now); err != nil {
			continue
		}
		if att.IssuerRootKey == subjectRootKey {
			summary.SelfAttested = true
			continue
		}
		if label, ok := trustedIssuers[att.IssuerRootKey]; ok {
			if _, dup := seen[att.IssuerRootKey]; !dup {
				seen[att.IssuerRootKey] = struct{}{}
				summary.VerifiedBy = append(summary.VerifiedBy, label)
			}
		}
	}
	return summary
}
