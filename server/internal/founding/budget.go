package founding

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"syscall"
	"time"

	"myu/server/internal/steward"
)

// Prices use microdollars per thousand tokens, numerically equivalent to
// nanodollars per token. Keep fractional cents across calls and restarts.
type Limits struct {
	DailyTokens             int64
	DailyCents              int64
	RepliesPerTenMinutes    int
	RepliesPerDay           int
	PeerPercent             int64
	InputMicrosPerThousand  int64
	OutputMicrosPerThousand int64
}

const nanosPerCent = 10_000_000

func DefaultLimits() Limits {
	return Limits{
		DailyTokens: 24000, DailyCents: 6,
		RepliesPerTenMinutes: 4, RepliesPerDay: 10, PeerPercent: 50,
		InputMicrosPerThousand: 1500, OutputMicrosPerThousand: 7500,
	}
}

// A missing file uses defaults. Invalid overrides fail closed, including
// misspelled fields. Zero daily allowances explicitly turn off generation.
func LoadLimits(path string) (Limits, error) {
	l := DefaultLimits()
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return l, nil
	}
	if err != nil {
		return l, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(&l); err != nil || d.Decode(new(any)) != io.EOF || bytes.Contains(raw, []byte("null")) ||
		l.DailyTokens < 0 || l.DailyTokens > 1_000_000_000 || l.DailyCents < 0 || l.DailyCents > 1_000_000 ||
		l.RepliesPerTenMinutes < 1 || l.RepliesPerTenMinutes > dailyLimit || l.RepliesPerDay < 1 || l.RepliesPerDay > dailyLimit ||
		l.PeerPercent < 1 || l.PeerPercent > 100 ||
		l.InputMicrosPerThousand < 1 || l.InputMicrosPerThousand > 10_000_000 ||
		l.OutputMicrosPerThousand < 1 || l.OutputMicrosPerThousand > 10_000_000 {
		return l, errors.New("invalid founding agent limits")
	}
	return l, nil
}

type Charge struct {
	Input, Output, NanoUSD int64
}

func (c Charge) tokens() int64 { return c.Input + c.Output }
func (c *Charge) add(other Charge) {
	c.Input += other.Input
	c.Output += other.Output
	c.NanoUSD += other.NanoUSD
}

func (l Limits) charge(u steward.Usage) Charge {
	return Charge{u.Input, u.Output, u.Input*l.InputMicrosPerThousand + u.Output*l.OutputMicrosPerThousand}
}

type PeerUsage struct {
	Charge
	Replies int
	Recent  []int64
}

type Meter struct {
	Charge
	Calls, Unconfirmed, Denied, RateLimited int
	Peers                                   map[string]*PeerUsage
}

func (m *Meter) peer(root string) *PeerUsage {
	if m.Peers == nil {
		m.Peers = map[string]*PeerUsage{}
	}
	if m.Peers[root] == nil {
		m.Peers[root] = &PeerUsage{}
	}
	return m.Peers[root]
}

func (m *Meter) allowReply(root string, now time.Time, l Limits) bool {
	p := m.peer(root)
	cutoff := now.Add(-10 * time.Minute).Unix()
	for len(p.Recent) > 0 && p.Recent[0] <= cutoff {
		p.Recent = p.Recent[1:]
	}
	if p.Replies >= l.RepliesPerDay || len(p.Recent) >= l.RepliesPerTenMinutes {
		m.RateLimited++
		log.Print("identity reply limit reached")
		return false
	}
	p.Recent = append(p.Recent, now.Unix())
	p.Replies++
	return true
}

func (m Meter) blocked(l Limits, peer Charge, extra Charge) string {
	if m.NanoUSD+extra.NanoUSD > l.DailyCents*nanosPerCent {
		return "spending limit"
	}
	if m.tokens()+extra.tokens() > l.DailyTokens {
		return "token limit"
	}
	if peer.tokens()+extra.tokens() > l.DailyTokens*l.PeerPercent/100 ||
		peer.NanoUSD+extra.NanoUSD > l.DailyCents*nanosPerCent*l.PeerPercent/100 {
		return "identity budget"
	}
	return ""
}

// complete reserves before dispatch. A timeout, interrupted process or
// missing usage leaves the conservative charge in the durable journal.
func (a *Agent) complete(ctx context.Context, root, system, prompt string) (string, error) {
	m, l := &a.state.Usage, a.limits()
	// Text only. Budget one token per UTF-8 byte plus message framing.
	reserve := l.charge(steward.Usage{Input: int64(len(system)+len(prompt)) + 256, Output: steward.ReplyTokenLimit})
	p := m.peer(root)
	if reason := m.blocked(l, p.Charge, reserve); reason != "" {
		m.Denied++
		log.Printf("model request skipped (%s)", reason)
		if err := a.save(nil); err != nil {
			return "", err
		}
		return "", errors.New(reason)
	}
	m.add(reserve)
	p.add(reserve)
	m.Calls++
	m.Unconfirmed++
	if err := a.save(nil); err != nil {
		return "", err
	}
	text, usage, err := a.Model.CompleteWithUsage(ctx, system, prompt)
	if usage.Input > 0 && usage.Output > 0 {
		actual := l.charge(usage)
		delta := Charge{actual.Input - reserve.Input, actual.Output - reserve.Output, actual.NanoUSD - reserve.NanoUSD}
		m.add(delta)
		p.add(delta)
		m.Unconfirmed--
		if saveErr := a.save(nil); saveErr != nil {
			return "", saveErr
		}
	}
	log.Printf("model usage calls=%d input=%d output=%d estimated_usd=%.6f unconfirmed=%d", m.Calls, m.Input, m.Output, float64(m.NanoUSD)/1e9, m.Unconfirmed)
	return text, err
}

func (a *Agent) limits() Limits {
	if a.Limits != nil {
		return *a.Limits
	}
	return DefaultLimits()
}

func (m Meter) Summary(l Limits) string {
	status := "Model budget available"
	minimum := l.charge(steward.Usage{Input: 256, Output: steward.ReplyTokenLimit})
	if reason := m.blocked(l, Charge{}, minimum); reason != "" {
		status = "Generation paused (" + reason + ")"
	}
	return fmt.Sprintf("%s | %d calls (%d unconfirmed) | %d/%d tokens (%d input, %d output) | estimated $%.6f/$%.2f | %d budget skips, %d rate limited",
		status, m.Calls, m.Unconfirmed, m.tokens(), l.DailyTokens, m.Input, m.Output, float64(m.NanoUSD)/1e9, float64(l.DailyCents)/100, m.Denied, m.RateLimited)
}

func (a *Agent) load(now time.Time) ([]byte, error) {
	a.state = State{}
	raw, err := os.ReadFile(a.StatePath)
	if err == nil {
		if json.Unmarshal(raw, &a.state) != nil || a.state.Knocked == nil || a.state.Greeted == nil ||
			a.state.Actions < 0 || a.state.Actions > dailyLimit || !a.state.Usage.valid() {
			return nil, errors.New("invalid journal")
		}
		if _, err := time.Parse(time.DateOnly, a.state.Day); err != nil {
			return nil, errors.New("invalid journal date")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	} else {
		a.state.Knocked, a.state.Greeted = map[string]bool{}, map[string]bool{}
	}
	day := now.UTC().Format(time.DateOnly)
	if a.state.Day > day {
		return nil, errors.New("journal date is in the future")
	}
	if a.state.Day != day {
		a.state.Day = day
		a.state.Actions = 0
		// Keep the rolling ten-minute window across midnight.
		next := Meter{}
		for root, p := range a.state.Usage.Peers {
			for _, t := range p.Recent {
				if t > now.Add(-10*time.Minute).Unix() {
					peer := next.peer(root)
					peer.Recent = append(peer.Recent, t)
				}
			}
		}
		a.state.Usage = next
	}
	return raw, nil
}

func (m Meter) valid() bool {
	if m.Calls < 0 || m.Unconfirmed < 0 || m.Unconfirmed > m.Calls || m.RateLimited < 0 || m.Denied < 0 ||
		m.Input < 0 || m.Output < 0 || m.NanoUSD < 0 || len(m.Peers) > len(Roles)+1 {
		return false
	}
	var total Charge
	for _, p := range m.Peers {
		if p == nil || p.Replies < 0 || p.Input < 0 || p.Output < 0 || p.NanoUSD < 0 || p.Input > 1<<40 || p.Output > 1<<40 || p.NanoUSD > 1<<57 {
			return false
		}
		total.add(p.Charge)
	}
	return total == m.Charge
}

// CheckModel shares the budget with normal replies, without opening a thread.
func (a *Agent) CheckModel(ctx context.Context, now time.Time) (string, error) {
	lock, err := a.lockJournal()
	if err != nil {
		return "", err
	}
	defer lock.Close()
	if _, err := a.load(now); err != nil {
		return "", err
	}
	return a.complete(ctx, "operator", "Reply briefly in plain text.", "Name one thing you might see on a walk by a lake.")
}

func (a *Agent) UsageSummary(now time.Time) (string, error) {
	if _, err := a.load(now); err != nil {
		return "", err
	}
	return a.state.Day + " UTC | " + a.state.Usage.Summary(a.limits()), nil
}

// Lock a stable sibling, since saves replace the journal inode. This also
// serializes the operator's model check against timer-driven activations.
func (a *Agent) lockJournal() (*os.File, error) {
	f, err := os.OpenFile(a.StatePath+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("journal lock: %w", err)
	}
	return f, nil
}
