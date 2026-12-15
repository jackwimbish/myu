package founding

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"myu/server/internal/steward"
)

type countingModel struct {
	calls   int
	usage   steward.Usage
	err     error
	inspect func()
}

func (m *countingModel) CompleteWithUsage(_ context.Context, _, _ string) (string, steward.Usage, error) {
	m.calls++
	if m.inspect != nil {
		m.inspect()
	}
	return "hello", m.usage, m.err
}

func TestMeterReservesAndReconciles(t *testing.T) {
	now := time.Now().UTC()
	model := &countingModel{usage: steward.Usage{Input: 250, Output: 125}}
	a := Agent{Model: model, StatePath: filepath.Join(t.TempDir(), "state.json")}
	model.inspect = func() {
		b := Agent{Model: model, StatePath: a.StatePath}
		if _, err := b.load(now); err != nil {
			t.Fatal(err)
		}
		m := b.state.Usage
		if m.Calls != 1 || m.Unconfirmed != 1 || m.Input < 256 || m.Output != 1024 || m.NanoUSD <= 0 {
			t.Fatalf("missing reservation %+v", m)
		}
		if _, err := b.CheckModel(t.Context(), now); err == nil || !strings.Contains(err.Error(), "journal lock") {
			t.Fatalf("concurrent check %v", err)
		}
	}
	if _, err := a.CheckModel(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	restart := Agent{StatePath: a.StatePath}
	summary, err := restart.UsageSummary(now)
	if err != nil || !strings.Contains(summary, "375/24000") || strings.Contains(summary, "operator") {
		t.Fatalf("summary %q %v", summary, err)
	}
	m := restart.state.Usage
	if m.Unconfirmed != 0 || m.Input != 250 || m.Output != 125 || m.NanoUSD != 1_312_500 || m.Peers["operator"].Charge != m.Charge {
		t.Fatalf("incorrect settlement %+v", m)
	}
}

func TestMeterLimitsSurviveRestart(t *testing.T) {
	now := time.Date(2026, 12, 14, 23, 59, 0, 0, time.UTC)
	for _, tc := range []struct {
		name          string
		tokens, cents int64
		reason        string
	}{
		{"tokens", 2000, 50, "token limit"},
		{"cost", 50000, 1, "spending limit"},
		{"disabled", 24000, 0, "spending limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := DefaultLimits()
			l.DailyTokens, l.DailyCents, l.PeerPercent = tc.tokens, tc.cents, 100
			model := &countingModel{err: context.DeadlineExceeded}
			a := Agent{StatePath: filepath.Join(t.TempDir(), "state.json"), Model: model, Limits: &l}
			if tc.cents != 0 {
				if _, err := a.CheckModel(t.Context(), now); !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal(err)
				}
				if a.state.Usage.Unconfirmed != 1 {
					t.Fatal("lost timeout charge")
				}
			}
			b := Agent{StatePath: a.StatePath, Model: model, Limits: &l}
			calls := model.calls
			if _, err := b.CheckModel(t.Context(), now); err == nil || err.Error() != tc.reason || calls != model.calls || b.state.Usage.Denied != 1 {
				t.Fatalf("limit bypass %v %+v", err, b.state.Usage)
			}
			if tc.cents == 0 {
				return
			}
			model.err = nil
			if _, err := b.CheckModel(t.Context(), now.Add(time.Minute)); err != nil || b.state.Usage.Calls != 1 || b.state.Usage.Unconfirmed != 1 || b.state.Usage.Denied != 0 {
				t.Fatalf("midnight reset %v %+v", err, b.state.Usage)
			}
			if _, err := b.CheckModel(t.Context(), now); err == nil {
				t.Fatal("clock rollback reset journal")
			}
		})
	}
}

func TestPeerBudgetAndRates(t *testing.T) {
	now := time.Date(2026, 12, 14, 23, 59, 0, 0, time.UTC)
	model := &countingModel{}
	a := Agent{StatePath: filepath.Join(t.TempDir(), "state.json"), Model: model}
	if _, err := a.load(now); err != nil {
		t.Fatal(err)
	}
	l := DefaultLimits()
	l.RepliesPerDay = 5
	m := &a.state.Usage
	for range 4 {
		if !m.allowReply("one", now, l) {
			t.Fatal("early limit")
		}
	}
	if m.allowReply("one", now.Add(9*time.Minute), l) || !m.allowReply("two", now, l) {
		t.Fatal("burst accounting")
	}
	if err := a.save(nil); err != nil {
		t.Fatal(err)
	}
	if !m.allowReply("one", now.Add(10*time.Minute), l) || m.allowReply("one", now.Add(21*time.Minute), l) {
		t.Fatal("daily limit")
	}
	if _, err := a.load(now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if m.allowReply("one", now.Add(time.Minute), l) || !m.allowReply("one", now.Add(10*time.Minute), l) || m.Peers["one"].Replies != 1 {
		t.Fatal("rolling window across midnight")
	}
	// A single root can use only its share, even across different threads.
	l.DailyTokens = 3600
	a.Limits = &l
	if _, err := a.complete(t.Context(), "one", "system", "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.complete(t.Context(), "one", "system", "b"); err == nil || err.Error() != "identity budget" {
		t.Fatal(err)
	}
	if _, err := a.complete(t.Context(), "two", "system", "c"); err != nil || model.calls != 2 {
		t.Fatal("denied a different peer", err)
	}
}

func TestInvalidLimitsOrJournalNeverDispatch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "limits.json")
	for _, raw := range []string{`{"DailyCents":-1}`, `{"DailyCent":1}`, `{"DailyTokens":null}`, `{"PeerPercent":101}`, `{"InputMicrosPerThousand":0}`, `{}{}`} {
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadLimits(path); err == nil {
			t.Fatal("accepted", raw)
		}
	}
	if err := os.WriteFile(path, []byte(`{"DailyTokens":9876}`), 0600); err != nil {
		t.Fatal(err)
	}
	if l, err := LoadLimits(path); err != nil || l.DailyTokens != 9876 || l.DailyCents != 6 {
		t.Fatal("override", l, err)
	}
	model := &countingModel{}
	a := Agent{Model: model, StatePath: filepath.Join(dir, "state.json")}
	for _, raw := range []string{`{"Usage":{"Input":-20}}`, `{"Usage":{"Peers":{"one":null}}}`, `{"Usage":{"NanoUSD":1000}}`, `bad`} {
		if err := os.WriteFile(a.StatePath, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := a.CheckModel(t.Context(), time.Now()); err == nil || model.calls != 0 {
			t.Fatal("accepted journal", raw)
		}
	}
	// Original journals had no usage fields. Preserve existing activity.
	prev := []byte(`{"Actions":9,"Day":"2026-12-14","LastEvent":10,"Knocked":{"jack":true},"Greeted":{}}`)
	if err := os.WriteFile(a.StatePath, prev, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.CheckModel(t.Context(), time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(a.StatePath)
	var state State
	if err != nil || json.Unmarshal(raw, &state) != nil || state.Actions != 9 || state.LastEvent != 10 || !state.Knocked["jack"] {
		t.Fatal("journal migration")
	}
}

func TestBudgetBoundary(t *testing.T) {
	l := DefaultLimits()
	l.PeerPercent = 100
	extra := l.charge(steward.Usage{Input: 500, Output: 1024})
	m := Meter{Charge: Charge{Input: l.DailyTokens - extra.tokens(), NanoUSD: l.DailyCents*nanosPerCent - extra.NanoUSD}}
	if m.blocked(l, Charge{}, extra) != "" {
		t.Fatal("exact reservation refused")
	}
	m.Input++
	if m.blocked(l, Charge{}, extra) != "token limit" {
		t.Fatal("one token over")
	}
	m.Input--
	m.NanoUSD++
	if m.blocked(l, Charge{}, extra) != "spending limit" {
		t.Fatal("one nanodollar over")
	}
	l.PeerPercent = 50
	m = Meter{}
	if m.blocked(l, Charge{NanoUSD: l.DailyCents * nanosPerCent / 2}, extra) != "identity budget" {
		t.Fatal("per-peer spending limit bypass")
	}
}
