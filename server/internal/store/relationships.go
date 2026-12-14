package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"myu/server/internal/myucore"
)

func validPeerTier(t myucore.Tier) bool {
	_, ok := myucore.TierRank(t)
	return ok && t != myucore.TierOwner
}

func (s *Store) IsBlocked(ctx context.Context, root string) (bool, error) {
	var blocked bool
	err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM blocked_peers WHERE root_key=?)", root).Scan(&blocked)
	return blocked, err
}

func (s *Store) BlockedPeers(ctx context.Context) ([]PeerRecord, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT root_key,handle FROM blocked_peers ORDER BY handle")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var peers []PeerRecord
	for rows.Next() {
		var p PeerRecord
		if err := rows.Scan(&p.RootKey, &p.Handle); err != nil {
			return nil, err
		}
		peers = append(peers, p)
	}
	return peers, rows.Err()
}

// Disconnect clears every local source of private access, including direct
// thread membership. Historical revisions are owner-only and remain intact.
func (s *Store) Disconnect(ctx context.Context, root string, block bool) error {
	if root == "" || root == s.Config().RootKey {
		return errors.New("invalid peer")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var handle string
	err = tx.QueryRowContext(ctx, "SELECT handle FROM peers WHERE root_key=?", root).Scan(&handle)
	if err != nil {
		return err
	}
	if block {
		if _, err = tx.ExecContext(ctx, "INSERT INTO blocked_peers(root_key,handle) VALUES (?,?)", root, handle); err != nil {
			return err
		}
	}
	for _, q := range []string{
		"DELETE FROM peers WHERE root_key=?",
		"DELETE FROM grants WHERE root_key=?",
		"DELETE FROM subscriptions WHERE root_key=?",
		"DELETE FROM trusted_attesters WHERE root_key=?",
		"UPDATE knocks SET status='ignored' WHERE root_key=? AND status='pending'",
	} {
		if _, err = tx.ExecContext(ctx, q, root); err != nil {
			return err
		}
	}
	for _, table := range []string{"docs", "assets"} {
		// Keep every other explicit reader, including on soft-deleted documents.
		_, err = tx.ExecContext(ctx, `UPDATE `+table+` SET acl_json=json_set(acl_json,'$.allowRootKeys',
    json((SELECT json_group_array(value) FROM json_each(acl_json,'$.allowRootKeys') WHERE value<>?)))
    WHERE EXISTS(SELECT 1 FROM json_each(acl_json,'$.allowRootKeys') WHERE value=?)`, root, root)
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) Unblock(ctx context.Context, root string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM blocked_peers WHERE root_key=?", root)
	return err
}

// AccessChanges compares the same document and asset ACLs used for reads.
// Passing nil as the proposed peer models removal, including direct grants.
type AccessChanges struct{ Gained, Lost, Retained []string }

func (s *Store) PreviewAccess(ctx context.Context, peer PeerRecord, next *PeerRecord, now time.Time) (AccessChanges, error) {
	var changes AccessChanges
	old := myucore.Visitor{RootKey: peer.RootKey, Tier: peer.Tier, Circles: peer.Circles}
	proposed := myucore.Visitor{Tier: myucore.TierPublic}
	if next != nil {
		if !validPeerTier(next.Tier) || next.RootKey != peer.RootKey {
			return changes, errors.New("invalid peer tier or identity")
		}
		proposed = myucore.Visitor{RootKey: peer.RootKey, Tier: next.Tier, Circles: next.Circles}
	}
	grants, err := s.ListGrants(ctx)
	if err != nil {
		return changes, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT path,acl_json FROM docs WHERE deleted=0 UNION ALL SELECT '/assets/'||id,acl_json FROM assets ORDER BY 1`)
	if err != nil {
		return changes, err
	}
	defer rows.Close()
	for rows.Next() {
		var path string
		var raw []byte
		var acl myucore.ACLRule
		if err := rows.Scan(&path, &raw); err != nil {
			return changes, err
		}
		if err := json.Unmarshal(raw, &acl); err != nil {
			return changes, err
		}
		visible := func(v myucore.Visitor) bool { return myucore.EvaluateACL(path, &acl, nil, grants, v, now) }
		before, after := visible(old), visible(proposed)
		switch {
		case before && !after:
			changes.Lost = append(changes.Lost, path)
		case !before && after:
			changes.Gained = append(changes.Gained, path)
		case after && !visible(myucore.Visitor{Tier: myucore.TierPublic}):
			changes.Retained = append(changes.Retained, path)
		}
	}
	return changes, rows.Err()
}

// CanNotify checks the stored ACL even for a just-deleted document. Only
// currently connected subscribers are eligible for a change notification.
func (s *Store) CanNotify(ctx context.Context, root, path string, deleted bool, now time.Time) bool {
	peer, ok, err := s.GetPeer(ctx, root)
	if err != nil || !ok || peer.Tier == myucore.TierPublic {
		return false
	}
	grants, err := s.ListGrants(ctx)
	if err != nil {
		return false
	}
	var acl myucore.ACLRule
	var raw []byte
	err = s.db.QueryRowContext(ctx, "SELECT acl_json FROM docs WHERE path=? AND deleted=?", path, deleted).Scan(&raw)
	if err != nil || json.Unmarshal(raw, &acl) != nil {
		return false
	}
	return myucore.EvaluateACL(path, &acl, nil, grants, myucore.Visitor{RootKey: root, Tier: peer.Tier, Circles: peer.Circles}, now)
}
