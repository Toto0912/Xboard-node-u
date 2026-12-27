package logstore

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cedar2025/xboard-node/internal/logevent"
	"github.com/cedar2025/xboard-node/internal/logfs"
	"github.com/cedar2025/xboard-node/internal/logpolicy"
	"github.com/cedar2025/xboard-node/internal/logqueue"
)

type Options struct {
	Dir, StateDir, ConfigPath string
	Policy                    logpolicy.History
	Managed                   bool
	Now                       func() time.Time
	Alerts                    *logqueue.Alerts
	Application               func() logqueue.Stats
}
type settings struct {
	policy  logpolicy.History
	through uint64
	on      bool
	tx      logpolicy.Transaction
	unknown bool
	pending atomic.Bool
}

// Manager is created once per process. The writer exclusively owns all file
// descriptors. No owner or queue lock is held across a filesystem operation.
type Manager struct {
	opts        Options
	now         func() time.Time
	run         string
	process     Process
	q           *logqueue.Queue[record]
	settings    atomic.Pointer[settings]
	mu          sync.Mutex
	scopes      map[string]*Scope
	links       map[string]link
	revision    atomic.Uint64
	unassigned  atomic.Uint64
	lastSegment atomic.Uint64
	stopped     atomic.Bool
	initialized atomic.Bool
	origin      string
	writer      *writer
}

func New(o Options) *Manager { return newManager(o, nil) }
func newManager(o Options, before func(string)) *Manager {
	if o.Dir == "" {
		o.Dir = logpolicy.EventsDir
	}
	if o.StateDir == "" {
		o.StateDir = logpolicy.StateDir
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	m := &Manager{opts: o, now: o.Now, run: logfs.Token("run-"), process: ProcessAt(os.Getpid()), links: map[string]link{}, scopes: map[string]*Scope{}}
	m.q = logqueue.New[record]("history", 4096, 16*logpolicy.MiB, maxLine, o.Alerts)
	m.configure(o.Policy, 0)
	m.origin = fmt.Sprintf("%x", sha256.Sum256([]byte(o.ConfigPath)))
	m.writer = &writer{m: m, before: before}
	if d, err := logfs.OpenDir(o.StateDir, false); err == nil {
		var data mapping
		err = d.ReadJSON(mappingName, &data)
		_ = d.Close()
		if err == nil && data.valid() && data.Origin == m.origin {
			m.links = data.Items
			m.writer.known = true
		} else if !errors.Is(err, os.ErrNotExist) {
			o.Alerts.Report("bindings", "invalid", false)
		}
	}
	go m.q.Run(m.writer)
	return m
}

func (m *Manager) configure(p logpolicy.History, through uint64) {
	if p.Mode == "" {
		p, _ = logpolicy.Defaults()
	}
	tx, err := logpolicy.CurrentTransaction(m.opts.ConfigPath)
	next := &settings{policy: p, through: through, on: p.Mode == "on" || p.Mode == "auto" && m.opts.Managed, tx: tx, unknown: err != nil}
	next.pending.Store(err != nil || tx.Version != "" && !tx.Committed)
	m.settings.Store(next)
}
func (m *Manager) Configure(p logpolicy.History) {
	m.ConfigureSince(p, m.HistoryBoundary())
}

// HistoryBoundary is sampled before a reload emits any new diagnostic or
// restart records. An event from that reload cannot stand in for prior history.
func (m *Manager) HistoryBoundary() uint64 { return m.lastSegment.Load() }

func (m *Manager) ConfigureSince(p logpolicy.History, through uint64) {
	m.configure(p, through)
	m.changed()
}
func (m *Manager) Enabled() bool {
	return m != nil && !m.stopped.Load() && m.settings.Load().on && !m.q.Paused()
}
func (m *Manager) Stats() logqueue.Stats { return m.q.Stats() }
func (m *Manager) Close() {
	if m.stopped.CompareAndSwap(false, true) {
		m.q.Close()
	}
}
func (m *Manager) Wait(ctx context.Context) error { return m.q.Wait(ctx) }
func (m *Manager) changed()                       { m.revision.Add(1); m.q.Notify() }

func (m *Manager) TryEmit(e logevent.Event) bool {
	if !m.Enabled() {
		return false
	}
	if m.settings.Load().pending.Load() && e.Scope != "process" {
		e.Phase = "starting"
	}
	if e.Time.IsZero() {
		e.Time = m.now().UTC()
	} else {
		e.Time = e.Time.UTC()
	}
	if e.Scope == "process" && e.Source == "kernel" {
		m.unassigned.Add(1)
	}
	if !safe(&e) {
		m.q.Filter()
		return false
	}
	r := record{event: e}
	// Account for the stored value and encoded size before admission. A
	// maximum-width sequence is reserved until the writer assigns its key.
	cost, err := sizeForQueue(&r, m.run)
	if err != nil {
		m.q.Filter()
		return false
	}
	return m.q.Try(r, cost, rank(e.Level) >= rank("warn"))
}

func (m *Manager) snapshot(s *settings, stop bool) (Catalog, mapping, uint64) {
	c := Catalog{Schema: 1, RunID: m.run, Process: m.process, Version: s.tx.Version, Enabled: s.on, Stopped: stop, Updated: m.now().UTC(), RetentionDays: s.policy.RetentionDays, History: m.q.Stats(), Unassigned: m.unassigned.Load()}
	if c.Unassigned != 0 {
		c.UnassignedReason = "kernel_without_owner"
	}
	if m.opts.Application != nil {
		stats := m.opts.Application()
		c.Application = &stats
	}
	m.mu.Lock()
	rev := m.revision.Load()
	data := mapping{1, s.tx.Version, m.origin, maps.Clone(m.links)}
	c.Entries = make([]Entry, 0, len(m.scopes))
	for _, sc := range m.scopes {
		e := sc.entry
		if stop && e.Status != "failed" {
			e.Status = "stopped"
			e.Phase = ""
		}
		c.Entries = append(c.Entries, e)
	}
	m.mu.Unlock()
	slices.SortFunc(c.Entries, func(a, b Entry) int {
		if v := strings.Compare(a.InstanceRef, b.InstanceRef); v != 0 {
			return v
		}
		if a.NodeID != b.NodeID {
			return a.NodeID - b.NodeID
		}
		return strings.Compare(a.Scope, b.Scope)
	})
	return c, data, rev
}

type writer struct {
	m                        *Manager
	files                    *segments
	mapDir                   *logfs.Dir
	stateLock                *os.File
	settings                 *settings
	applied                  *settings
	partial                  bool
	revision                 uint64
	seq                      uint64
	counts                   logqueue.Stats
	published, known         bool
	lastCleanup, nextAttempt time.Time
	failures                 int
	fault                    string
	// A test-only barrier may be installed before starting a dedicated
	// writer. Production leaves all file operations on this one worker.
	before func(string)
}

func (w *writer) open() error {
	if w.files == nil {
		st, err := openSegments(w.m.opts.Dir, w.m.now, w.m.run)
		if err != nil {
			return err
		}
		w.files = st
		w.m.lastSegment.Store(st.initialHigh)
	}
	return nil
}
func (w *writer) ready(s *settings) bool {
	if w.m.settings.Load() != s {
		return false
	}
	if !s.pending.Load() {
		return true
	}
	if s.unknown {
		return false
	}
	tx, err := logpolicy.CurrentTransaction(w.m.opts.ConfigPath)
	if err != nil || !tx.Committed || tx.Version != s.tx.Version || tx.Digest != s.tx.Digest {
		return false
	}
	s.pending.Store(false)
	return true
}
func (w *writer) publish(s *settings, stop bool) error {
	if !w.ready(s) || (s.on && w.applied != s) {
		return nil
	}
	// Only an existing installation may update identity receipts with
	// logging off. Never create a history, or act for an unrelated auto
	// configuration. Discovery changes can outlive the disabled period.
	if w.files == nil && (!w.known || s.policy.Mode != "off" || !w.m.initialized.Load()) {
		return nil
	}
	if w.mapDir == nil {
		d, err := logfs.OpenDir(w.m.opts.StateDir, true)
		if err != nil {
			return err
		}
		lock, err := d.Lock(".bindings.lock")
		if err != nil {
			d.Close()
			return err
		}
		w.mapDir = d
		w.stateLock = lock
	}
	if w.before != nil {
		w.before("catalog")
	}
	if w.m.settings.Load() != s {
		return nil
	}
	c, m, rev := w.m.snapshot(s, stop)
	if w.m.settings.Load() != s {
		return nil
	}
	if w.m.initialized.Load() && (!w.published || w.revision != rev || w.settings != s || stop) {
		if err := w.mapDir.Atomic(mappingName, m); err != nil {
			return err
		}
		w.known = true
	}
	if w.files != nil {
		c.Budget = w.files.budget
		if c.Budget.Effective.valid() {
			c.RetentionDays = c.Budget.Effective.RetentionDays
		} else {
			c.RetentionDays = w.files.legacyDays
		}
		// Keep the last budget decision for recovery, even when this
		// configuration disables history independently of that decision.
		c.DisabledByConfig = !s.on
		c.Enabled = s.on && !c.Budget.paused()
		if !stop && c.Enabled {
			c.WriterFD = int(w.files.lock.Fd())
		}
		c.Earliest, c.Evicted, c.Expired = w.files.earliest(), w.files.evicted, w.files.expired
		if err := w.files.dir.Atomic(catalogName, c); err != nil {
			return err
		}
	}
	w.settings, w.revision, w.counts, w.published = s, rev, c.History, true
	return nil
}
func (w *writer) release() {
	if w.files != nil {
		if err := w.files.close(); err != nil {
			w.m.opts.Alerts.Report("history", "sync", false)
		}
		w.files = nil
		w.applied = nil
	}
	if w.stateLock != nil {
		_ = w.stateLock.Close()
		_ = w.mapDir.Close()
		w.mapDir = nil
		w.stateLock = nil
	}
	w.published = false
}

// A policy decision is serialized with event writes. The classifier is
// independent of the history queue so that a pause remains observable.
func (w *writer) applyPolicy(s *settings, now time.Time) error {
	old := w.files.budget
	if err := w.files.decide(limits(s.policy), s.through, func() bool { return w.ready(s) }); err != nil {
		return err
	}
	b := w.files.budget
	first := w.applied == nil
	w.applied = s
	w.lastCleanup = now
	w.m.q.SetPaused(b.paused())
	if old == b && !first {
		return nil
	}
	w.published = false
	if b.Reason != "" {
		target := b.Rejected
		msg := fmt.Sprintf("history_budget_rejected target=%dMiB*%d days=%d", target.SegmentMiB, target.Segments, target.RetentionDays)
		if b.paused() {
			w.m.opts.Alerts.Notice(msg + " history_write_paused: no verified prior budget; preserve or migrate history, then raise limits")
			return nil
		}
		w.m.opts.Alerts.Notice(fmt.Sprintf("%s effective=%dMiB*%d days=%d; export history before reducing limits", msg, b.Effective.SegmentMiB, b.Effective.Segments, b.Effective.RetentionDays))
		if old != b {
			logevent.EmitApp(w.m, logevent.Identity{Scope: "process"}, w.m.now(), "WARN", "history budget rejected, keeping previous limits")
		}
	} else if old.paused() {
		w.m.opts.Alerts.Notice("history_write_resumed: history budget applied")
		logevent.EmitApp(w.m, logevent.Identity{Scope: "process"}, w.m.now(), "INFO", "history write resumed")
	} else if old != b && old.Effective.valid() {
		w.m.opts.Alerts.Notice(fmt.Sprintf("history_budget_applied effective=%dMiB*%d days=%d", b.Effective.SegmentMiB, b.Effective.Segments, b.Effective.RetentionDays))
	}
	return nil
}

func (w *writer) Write(r *record) error {
	if w.before != nil {
		w.before("event")
	}
	if err := w.open(); err != nil {
		return err
	}
	s := w.m.settings.Load()
	if r.offset == 0 && s.on && w.applied != s && w.ready(s) {
		if err := w.applyPolicy(s, time.Now()); err != nil {
			return err
		}
	}
	b := w.files.budget
	if b.paused() {
		return logqueue.ErrSuppressed
	}
	p := b.Effective
	provisional := w.applied != s
	if !p.valid() {
		// A candidate on a new installation has no predecessor. It may only
		// write without deleting anything until its transaction commits.
		p = limits(s.policy)
	}
	if provisional && s.on && s.pending.Load() && len(w.files.files) > 0 && p != limits(s.policy) && w.files.file == nil {
		return logqueue.ErrSuppressed
	}
	if r.line == nil {
		w.seq++
		b, err := encode(r.event, w.m.run, w.seq)
		if err != nil {
			return logqueue.ErrPartial
		}
		r.line = b
	}
	err := w.files.write(r, p, provisional)
	w.partial = err != nil && r.offset > 0 && !errors.Is(err, logqueue.ErrPartial)
	if err == nil {
		w.m.lastSegment.Store(r.segment)
	}
	if errors.Is(err, logqueue.ErrSuppressed) && r.offset == 0 {
		w.seq--
	}
	return err
}
func (w *writer) maintenance(s *settings, now time.Time) error {
	if !s.on {
		if w.files == nil && (w.revision != w.m.revision.Load() || w.settings != s) {
			return w.publish(s, false)
		}
		if w.files != nil && w.m.Stats().Pending() == 0 {
			if err := w.publish(s, false); err != nil {
				return err
			}
			w.release()
		}
		return nil
	}
	if err := w.open(); err != nil {
		return err
	}
	if w.partial || !w.ready(s) {
		return nil
	}
	if w.applied != s || now.Sub(w.lastCleanup) >= time.Minute {
		if err := w.applyPolicy(s, now); err != nil {
			if errors.Is(err, errSuperseded) {
				return nil
			}
			return err
		}
	}
	cur := w.m.Stats()
	if !w.published || w.revision != w.m.revision.Load() || w.settings != s || cur.Submitted != w.counts.Submitted || cur.Written != w.counts.Written || cur.Fault != w.counts.Fault || cur.Dropped != w.counts.Dropped || cur.Suppressed != w.counts.Suppressed {
		return w.publish(s, false)
	}
	return nil
}
func (w *writer) Tick(now time.Time) {
	if now.Before(w.nextAttempt) {
		return
	}
	err := w.maintenance(w.m.settings.Load(), now)
	if err != nil {
		w.fault = logqueue.Class(err)
		w.m.opts.Alerts.Report("catalog", w.fault, false)
		w.nextAttempt = now.Add(logqueue.Backoff(w.failures))
		w.failures++
	} else if w.fault != "" {
		w.m.opts.Alerts.Report("catalog", w.fault, true)
		w.failures = 0
		w.fault = ""
	}
}
func (w *writer) Finish() {
	if w.files != nil || !w.m.settings.Load().on {
		if err := w.publish(w.m.settings.Load(), true); err != nil {
			w.m.opts.Alerts.Report("catalog", logqueue.Class(err), false)
		}
	}
	w.release()
}

// writeRemaining resumes only a known offset. An impossible byte count
// is not a retryable short write.
func writeRemaining(f io.Writer, b []byte, offset *int) error {
	for *offset < len(b) {
		n, err := f.Write(b[*offset:])
		if n < 0 || n > len(b)-*offset {
			return logqueue.ErrPartial
		}
		*offset += n
		if *offset == len(b) {
			return nil
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
