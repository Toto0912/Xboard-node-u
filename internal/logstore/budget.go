package logstore

import (
	"errors"
	"time"

	"github.com/cedar2025/xboard-node/internal/logfs"
	"github.com/cedar2025/xboard-node/internal/logpolicy"
)

// HistoryLimits deliberately omits mode. Changing auto to on, or reloading
// unrelated settings, is not consent to discard a protected history.
type HistoryLimits struct {
	SegmentMiB    int `json:"segment_mib"`
	Segments      int `json:"segments"`
	RetentionDays int `json:"retention_days"`
}

func limits(p logpolicy.History) HistoryLimits {
	return HistoryLimits{p.SegmentMiB, p.Segments, p.RetentionDays}
}
func (p HistoryLimits) valid() bool {
	return p.SegmentMiB >= 1 && p.SegmentMiB <= 64 && p.Segments >= 2 && p.Segments <= 16 &&
		p.SegmentMiB*p.Segments <= 256 && p.RetentionDays >= 1 && p.RetentionDays <= 30
}
func (p HistoryLimits) bytes() int64 { return int64(p.SegmentMiB) * logpolicy.MiB }

// HistoryBudget is committed with the owned file identities in segments.json.
// The catalog mirrors the decision for readers, but isn't a recovery receipt.
// A legacy index with no effective limits is never assumed to use defaults.
type HistoryBudget struct {
	Effective        HistoryLimits `json:"effective,omitzero"`
	Rejected         HistoryLimits `json:"rejected,omitzero"`
	Reason           string        `json:"reason,omitempty"`
	ProtectedThrough uint64        `json:"protected_through,omitempty"`
	ProtectedUntil   time.Time     `json:"protected_until,omitzero"`
}

func (b HistoryBudget) paused() bool { return b.Reason == "history_write_paused" }

func (b HistoryBudget) valid(high uint64) bool {
	switch b.Reason {
	case "":
		return (b == HistoryBudget{}) || (b.Effective.valid() && b == HistoryBudget{Effective: b.Effective})
	case "history_budget_rejected":
		if !b.Effective.valid() {
			return false
		}
	case "history_write_paused":
		if b.Effective != (HistoryLimits{}) {
			return false
		}
	default:
		return false
	}
	return b.Rejected.valid() && b.ProtectedThrough > 0 && b.ProtectedThrough <= high && !b.ProtectedUntil.IsZero()
}

// A plan describes removals only. No file is opened for writing, sealed or
// removed while deciding whether the snapshot can survive the next rotation.
type evictionPlan map[uint64]bool // true for expiry, false for capacity

func (s *segments) plan(p HistoryLimits, now time.Time, reserve bool) evictionPlan {
	cutoff := now.Add(-time.Duration(p.RetentionDays) * 24 * time.Hour)
	space := p.bytes() * int64(p.Segments)
	slots := p.Segments
	if reserve {
		slots--
		space -= maxLine // one complete worst-case record in a new segment
	}
	drop := make(evictionPlan)
	// Keep a contiguous suffix of the live files, newest first. An oversized
	// file cannot be split or silently retained under the new per-file limit.
	for i := len(s.files) - 1; i >= 0; i-- {
		f := s.files[i]
		if !f.last.IsZero() && f.last.Before(cutoff) {
			drop[f.number] = true
			continue
		}
		if slots == 0 || f.size > p.bytes() || f.size > space {
			slots = 0
			drop[f.number] = false
			continue
		}
		slots--
		space -= f.size
	}
	return drop
}

// Validate sizes and identities before a destructive change, including the
// files which should survive it. Also check the result before advertising it.
func (s *segments) checkFiles() error {
	files, err := listSegments(s.dir)
	if err != nil {
		return err
	}
	if len(files) != len(s.files) {
		return logfs.ErrUnsafe
	}
	for i, f := range files {
		got := s.files[i]
		if f.number != got.number || f.id != got.id || f.size != got.size {
			return logfs.ErrUnsafe
		}
	}
	return nil
}

func (s *segments) fits(p HistoryLimits) bool {
	if !p.valid() || len(s.files) > p.Segments {
		return false
	}
	var total int64
	for _, f := range s.files {
		if f.size < 0 || f.size > p.bytes() {
			return false
		}
		total += f.size
	}
	return total <= p.bytes()*int64(p.Segments)
}

func (s *segments) reclaim(plan evictionPlan) error {
	if len(plan) == 0 {
		return nil
	}
	if err := s.checkFiles(); err != nil {
		return err
	}
	if _, drop := plan[s.files[len(s.files)-1].number]; drop {
		if err := s.seal(); err != nil {
			return err
		}
	}
	for i := 0; i < len(s.files); {
		age, drop := plan[s.files[i].number]
		if !drop {
			i++
			continue
		}
		if err := s.remove(i, age); err != nil {
			return err
		}
	}
	return s.checkFiles()
}

func (s *segments) secureUntil(plan evictionPlan, through uint64, now time.Time, days int) time.Time {
	var until time.Time
	for _, f := range s.files {
		if f.number > through || f.count == 0 {
			continue
		}
		end := f.last.Add(time.Duration(days) * 24 * time.Hour)
		if end.Before(now) {
			continue
		}
		if _, drop := plan[f.number]; !drop {
			return time.Time{}
		}
		if end.After(until) {
			until = end
		}
	}
	return until
}

func (s *segments) protected(b HistoryBudget, now time.Time) bool {
	if b.Reason == "" || b.ProtectedUntil.Before(now) {
		return false
	}
	for _, f := range s.files {
		if f.number <= b.ProtectedThrough && f.count > 0 {
			return true
		}
	}
	return false
}

var errSuperseded = errors.New("history settings superseded")

// decide is called only by the exclusive writer, before the first write
// under a changed policy. The approval boundary precedes candidate logs.
func (s *segments) decide(p HistoryLimits, through uint64, current func() bool) error {
	if !p.valid() {
		return logfs.ErrInvalid
	}
	if err := s.checkFiles(); err != nil {
		return err
	}
	now := s.now()
	old := s.budget
	next := HistoryBudget{Effective: p}
	if old.Rejected == p && s.protected(old, now) {
		// Keep the original deadline. Appending or restarting must not turn a
		// previously refused request into a fresh deletion opportunity.
		next = old
	} else if p != old.Effective && (!old.Effective.valid() || p.SegmentMiB < old.Effective.SegmentMiB || p.Segments < old.Effective.Segments) {
		through = max(through, s.initialHigh)
		days := old.Effective.RetentionDays
		if days == 0 {
			days = s.legacyDays
		}
		// The conservative preview includes the next rotation even on a quiet
		// start. The real reservation happens only when the first line is ready.
		preview := s.plan(p, now, true)
		if until := s.secureUntil(preview, through, now, days); !until.IsZero() {
			next = HistoryBudget{Effective: old.Effective, Rejected: p, Reason: "history_budget_rejected", ProtectedThrough: through, ProtectedUntil: until}
			if !s.fits(old.Effective) {
				next.Effective = HistoryLimits{}
				next.Reason = "history_write_paused"
			}
		}
	}
	if !current() {
		return errSuperseded
	}
	if !next.paused() {
		if err := s.reclaim(s.plan(next.Effective, now, false)); err != nil {
			return err
		}
		if !s.fits(next.Effective) {
			return logfs.ErrInvalid
		}
	}
	if next != old {
		s.budget = next
		if err := s.persist(); err != nil {
			s.budget = old
			return err
		}
	}
	return nil
}
