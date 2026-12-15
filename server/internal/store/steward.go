package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// Steward data stays outside the document namespace and peer sync.
type StewardTurn struct {
	Prompt, Reply string
	ProposalID    string `json:",omitempty"`
}
type StewardState struct {
	Version                    int64 `json:"-"`
	History                    []StewardTurn
	Day                        string
	Input, Output, NanoUSD     int64
	Calls, Unconfirmed, Denied int
	Recent                     []int64
}

func (s *Store) StewardState(ctx context.Context) (StewardState, error) {
	var v StewardState
	var raw string
	err := s.db.QueryRowContext(ctx, "SELECT version, data FROM steward_state WHERE id=1").Scan(&v.Version, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return v, nil
	}
	if err != nil {
		return v, err
	}
	if json.Unmarshal([]byte(raw), &v) != nil || v.Input < 0 || v.Output < 0 || v.NanoUSD < 0 || v.Calls < 0 || v.Unconfirmed < 0 || v.Unconfirmed > v.Calls {
		return v, errors.New("invalid Steward state")
	}
	return v, nil
}

// A stale request must not overwrite a reservation or bring back cleared history.
func (s *Store) SaveStewardState(ctx context.Context, v *StewardState) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO steward_state(id,version,data) VALUES(1,?,?)
 ON CONFLICT(id) DO UPDATE SET version=excluded.version,data=excluded.data WHERE steward_state.version=?`, v.Version+1, string(raw), v.Version)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errors.New("Steward state changed")
	}
	v.Version++
	return nil
}

// Claim the decision before applying its side effect, even on simultaneous
// approvals from different owner sessions.
func (s *Store) ClaimProposal(ctx context.Context, id, decision string) error {
	res, err := s.db.ExecContext(ctx, "UPDATE steward_proposals SET status=? WHERE id=? AND status='pending'", decision, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errors.New("proposal already decided")
	}
	return nil
}
