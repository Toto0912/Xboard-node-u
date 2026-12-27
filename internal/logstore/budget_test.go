//go:build linux

package logstore

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/logpolicy"
	"github.com/cedar2025/xboard-node/internal/logqueue"
)

func reducedHistory() logpolicy.History {
	return logpolicy.History{Mode: "on", SegmentMiB: 1, Segments: 2, RetentionDays: 3}
}
func budgetChild(m *Manager) *Scope {
	return m.Reconcile([]*config.Config{static("retained", 41)})[0].Child(41)
}
func fillHistory(t *testing.T, m *Manager, n int) *Scope {
	t.Helper()
	sc := budgetChild(m)
	body := strings.Repeat("x", 6850)
	for i := 0; i < n; i++ {
		inject(t, sc, fmt.Sprintf("%d %s", i, body))
	}
	eventually(t, func() bool { return m.Stats().Pending() == 0 })
	return sc
}
func waitBudget(t *testing.T, r *Reader, m *Manager, reason string, p HistoryLimits) Catalog {
	t.Helper()
	var c Catalog
	eventually(t, func() bool {
		var err error
		c, err = r.Catalog()
		return err == nil && c.RunID == m.run && c.Budget.Reason == reason && c.Budget.Effective == p && !c.Stopped
	})
	return c
}
func TestNodeLogBudgetProtection(t *testing.T) {
	for _, tt := range []struct {
		name     string
		cold     bool
		count    int
		onlyUnit bool
	}{
		{"hot", false, 390, false}, {"cold", true, 390, false}, {"under_total", false, 190, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			o := tempOptions(t)
			var notices bytes.Buffer
			o.Alerts = logqueue.NewAlerts(&notices)
			m := startManager(t, o)
			sc := fillHistory(t, m, tt.count)
			r := readerAt(t, o)
			before := segmentSizes(t, r)
			if len(before) != 1 || before[0] <= logpolicy.MiB || (before[0] <= 2*logpolicy.MiB) != tt.onlyUnit {
				t.Fatal(before)
			}
			p := reducedHistory()
			if tt.onlyUnit {
				p.Segments = 4
				p.RetentionDays = 7
			}
			if tt.cold {
				stopManager(t, m)
				o2 := o
				o2.Policy = p
				m = startManager(t, o2)
				sc = budgetChild(m)
				inject(t, sc, "first small startup record")
			} else {
				m.Configure(p)
			}
			c := waitBudget(t, r, m, "history_budget_rejected", limits(o.Policy))
			if c.Budget.Rejected != limits(p) || !c.Enabled || c.RetentionDays != 7 || c.Budget.ProtectedThrough != 1 {
				t.Fatal(c)
			}
			original := c.Budget
			for i := 0; i < 3; i++ {
				inject(t, sc, "ordinary traffic")
				m.Configure(p)
				eventually(t, func() bool { return m.Stats().Pending() == 0 })
			}
			stopManager(t, m)
			if got := catalog(t, r); got.Budget != original || got.Evicted != 0 || got.Expired != 0 || got.History.Dropped != 0 {
				t.Fatal(got)
			}
			if rows := query(t, r, Selector{Node: 41}, 1000); !strings.HasPrefix(rows[0].Message, "0 ") {
				t.Fatal("lost original")
			}
			noErr(t, o.Alerts.Close(t.Context()))
			if strings.Count(notices.String(), "history_budget_rejected") != 1 {
				t.Fatal(notices.String())
			}
			t.Logf("R04/R05 initial=%v retained=%v reason=%s effective=%+v rejected=%+v no alert storm", before, segmentSizes(t, r), original.Reason, original.Effective, original.Rejected)
			// A new run has a tiny additional segment. It must not reset the refusal.
			o.Alerts = nil
			o.Policy = p
			o.Policy.Mode = "auto"
			o.Managed = true
			m = startManager(t, o)
			sc = budgetChild(m)
			inject(t, sc, "another small startup record")
			stopManager(t, m)
			if got := catalog(t, r); got.Budget != original || got.Evicted != 0 {
				t.Fatal(got)
			}
			if rows := query(t, r, Selector{Node: 41}, 1000); !strings.HasPrefix(rows[0].Message, "0 ") {
				t.Fatal("protection lost on restart")
			}
		})
	}
}

func TestNodeLogBudgetMigrationAndResume(t *testing.T) {
	o := tempOptions(t)
	m := startManager(t, o)
	fillHistory(t, m, 390)
	stopManager(t, m)
	r := readerAt(t, o)
	sizes := segmentSizes(t, r)
	// Strip the new receipt to simulate a pre-upgrade directory.
	var idx index
	noErr(t, r.dir.ReadJSON("segments.json", &idx))
	idx.Budget = HistoryBudget{}
	noErr(t, r.dir.Atomic("segments.json", idx))
	legacy, err := os.ReadFile(filepath.Join(o.Dir, "segments.json"))
	noErr(t, err)
	if bytes.Contains(legacy, []byte("budget")) {
		t.Fatal("not a legacy index")
	}
	o.Policy = reducedHistory()
	var notices bytes.Buffer
	o.Alerts = logqueue.NewAlerts(&notices)
	entered, release := make(chan struct{}), make(chan struct{})
	var block, finish sync.Once
	defer finish.Do(func() { close(release) })
	m = newManager(o, func(string) { block.Do(func() { close(entered); <-release }) })
	t.Cleanup(func() { stopManager(t, m) })
	sc := budgetChild(m)
	// The worker may reach the catalog before the first producer.
	m.TryEmit(marker(sc, "pending"))
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("writer did not start")
	}
	for i := 0; i < 15; i++ {
		m.TryEmit(marker(sc, "during preflight"))
	}
	finish.Do(func() { close(release) })
	c := waitBudget(t, r, m, "history_write_paused", HistoryLimits{})
	if c.Enabled || m.Enabled() || c.RetentionDays != 7 {
		t.Fatal(c)
	}
	eventually(t, func() bool { return m.Stats().Pending() == 0 })
	before := m.Stats()
	_, _, report, readErr := r.Replay(t.Context(), selectLog(t, r, Selector{All: true}), 1)
	noErr(t, readErr)
	if report.Incomplete || report.Gap || report.Bad != 0 {
		t.Fatal("policy pause falsely marked retained records incomplete", report)
	}
	for i := 0; i < 1000; i++ {
		if sc.TryEmit(marker(sc, "paused")) {
			t.Fatal("admitted while paused")
		}
	}
	if after := m.Stats(); after.Submitted != before.Submitted || after.Pending() != 0 || after.Dropped != 0 || after.Congested != 0 || after.Suppressed != after.Submitted || !after.Balanced() || after.Fault != "" {
		t.Fatal(after)
	}
	if !slices.Equal(sizes, segmentSizes(t, r)) || len(query(t, r, Selector{Node: 41}, 1000)) != 390 {
		t.Fatal("legacy history damaged")
	}
	t.Logf("R06 prior_bytes=%v paused=%s submitted=%d suppressed=%d pending=%d", sizes, c.Budget.Reason, before.Submitted, before.Suppressed, before.Pending())
	m.Configure(o.Policy)
	o.Policy.SegmentMiB = 4
	m.Configure(o.Policy)
	c = waitBudget(t, r, m, "", limits(o.Policy))
	if !m.Enabled() || !c.Enabled {
		t.Fatal("not resumed")
	}
	inject(t, sc, "visible after recovery")
	m.Configure(o.Policy)
	stopManager(t, m)
	noErr(t, o.Alerts.Close(t.Context()))
	if strings.Count(notices.String(), "history_write_paused") != 1 || strings.Count(notices.String(), "history_write_resumed") != 1 {
		t.Fatal(notices.String())
	}
	if events := query(t, r, Selector{Process: true}, 10); len(events) != 1 || events[0].Code != "history_write_resumed" {
		t.Fatal(events)
	}
	rows := query(t, r, Selector{Node: 41}, 1000)
	_, _, report, readErr = r.Replay(t.Context(), selectLog(t, r, Selector{All: true}), 1000)
	noErr(t, readErr)
	if report.Incomplete || report.Gap || report.Bad != 0 {
		t.Fatal("recovery has false gap", report)
	}
	if len(rows) != 391 || rows[390].Message != "visible after recovery" {
		t.Fatal(len(rows))
	}
	t.Logf("R07 recovered=%+v on_disk=%v resumed_once=true", c.Budget.Effective, segmentSizes(t, r))
}

func TestNodeLogBudgetSafeReclaim(t *testing.T) {
	o := tempOptions(t)
	m := startManager(t, o)
	fillHistory(t, m, 390)
	stopManager(t, m)
	r := readerAt(t, o)
	for j := 0; j < 3; j++ {
		m = startManager(t, o)
		inject(t, budgetChild(m), fmt.Sprint("young", j))
		stopManager(t, m)
	}
	keep := filepath.Join(o.Dir, "notes.txt")
	noErr(t, os.WriteFile(keep, []byte("kept"), 0600))
	if sizes := segmentSizes(t, r); len(sizes) != 4 || sizes[0] < 2*logpolicy.MiB {
		t.Fatal(sizes)
	}
	// A real capacity reduction can discard the large, oldest segment if
	// it preserves recent pre-request records. A quiet start reserves no slot.
	o.Policy = reducedHistory()
	o.Policy.Segments = 4
	m = startManager(t, o)
	sc := budgetChild(m)
	c := waitBudget(t, r, m, "", limits(o.Policy))
	if c.Evicted != 390 || c.Expired != 0 || len(segmentSizes(t, r)) != 3 {
		t.Fatal(c, segmentSizes(t, r))
	}
	o.Policy.Segments = 2
	m.Configure(o.Policy)
	c = waitBudget(t, r, m, "", limits(o.Policy))
	if c.Evicted != 391 || len(segmentSizes(t, r)) != 2 {
		t.Fatal(c)
	}
	inject(t, sc, "first")
	eventually(t, func() bool { return m.Stats().Written == 1 })
	o.Policy.SegmentMiB = 8
	m.Configure(o.Policy)
	c = waitBudget(t, r, m, "", limits(o.Policy))
	stopManager(t, m)
	if data, _ := os.ReadFile(keep); string(data) != "kept" {
		t.Fatal("foreign file")
	}
	rows := query(t, r, Selector{All: true}, 10)
	if len(rows) != 2 || rows[0].Message != "young2" || rows[1].Message != "first" || c.Evicted != 392 || c.History.Dropped != 0 {
		t.Fatal(rows, c)
	}
	t.Logf("R04 safe shrink, count reduction, expansion: retained=%v evicted=%d foreign=kept", segmentSizes(t, r), c.Evicted)
}

func TestNodeLogBudgetRollbackAndExpiry(t *testing.T) {
	o := tempOptions(t)
	var shift atomic.Int64
	now := time.Now().UTC()
	o.Now = func() time.Time { return now.Add(time.Duration(shift.Load())) }
	o.ConfigPath = filepath.Join(filepath.Dir(o.Dir), "config.yml")
	noErr(t, os.WriteFile(o.ConfigPath, []byte("old"), 0600))
	m := startManager(t, o)
	fillHistory(t, m, 390)
	stopManager(t, m)
	r := readerAt(t, o)
	prior := catalog(t, r)
	before := segmentSizes(t, r)
	change, err := logpolicy.Prepare(o.ConfigPath, []byte("candidate"))
	noErr(t, err)
	noErr(t, os.WriteFile(o.ConfigPath, []byte("candidate"), 0600))
	next := o
	next.Policy = reducedHistory()
	m = startManager(t, next)
	inject(t, budgetChild(m), "uncommitted")
	eventually(t, func() bool { return m.Stats().Pending() == 0 })
	stopManager(t, m)
	if got := catalog(t, r); got.RunID != prior.RunID || !slices.Equal(before, segmentSizes(t, r)) {
		t.Fatal("pending shrink leaked", got)
	}
	noErr(t, os.WriteFile(o.ConfigPath, []byte("old"), 0600))
	noErr(t, change.Finish())
	m = startManager(t, o)
	sc := budgetChild(m)
	waitBudget(t, r, m, "", limits(o.Policy))
	original := m.HistoryBoundary()
	inject(t, sc, "small event while reloading")
	eventually(t, func() bool { return m.Stats().Written == 1 })
	m.ConfigureSince(next.Policy, original)
	b := waitBudget(t, r, m, "history_budget_rejected", limits(o.Policy))
	if b.Budget.ProtectedThrough != 1 || b.Evicted != 0 {
		t.Fatal(b)
	}
	// The rejection summary itself is asynchronous. Drain it before advancing
	// the test clock so this case tests expiry of a complete, idle history.
	eventually(t, func() bool { stats := m.Stats(); return stats.Written == 2 && stats.Pending() == 0 })
	shift.Store(int64(8 * 24 * time.Hour))
	m.Configure(next.Policy)
	c := waitBudget(t, r, m, "", limits(next.Policy))
	if c.Expired != 392 || c.Evicted != 0 || len(segmentSizes(t, r)) != 0 {
		t.Fatal(c)
	}
	stopManager(t, m)
	t.Logf("R04/R05 pending rollback unchanged, original through=%d recovery after expiry=%d", original, c.Expired)
}
