//go:build linux

package logstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/logevent"
	"github.com/cedar2025/xboard-node/internal/logfs"
	"github.com/cedar2025/xboard-node/internal/logpolicy"
)

func noErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func tempOptions(t *testing.T) Options {
	t.Helper()
	d := t.TempDir()
	h, _ := logpolicy.Defaults()
	h.Mode = "on"
	return Options{Dir: filepath.Join(d, "events"), StateDir: filepath.Join(d, "mapping"), Policy: h}
}
func startManager(t *testing.T, o Options) *Manager {
	t.Helper()
	m := New(o)
	t.Cleanup(func() { stopManager(t, m) })
	return m
}
func stopManager(t *testing.T, m *Manager) {
	t.Helper()
	m.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	noErr(t, m.Wait(ctx))
	if s := m.Stats(); !s.Balanced() || s.Pending() != 0 {
		t.Fatal(s)
	}
}
func readerAt(t *testing.T, o Options) *Reader {
	t.Helper()
	r, err := OpenReader(o.Dir, o.StateDir)
	noErr(t, err)
	if o.Now != nil {
		r.now = o.Now
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}
func eventually(t *testing.T, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(12 * time.Second)
	for !ready() {
		if time.Now().After(deadline) {
			t.Fatal("condition timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
func catalog(t *testing.T, r *Reader) Catalog {
	t.Helper()
	c, err := r.Catalog()
	noErr(t, err)
	return c
}
func selectLog(t *testing.T, r *Reader, s Selector) Filter {
	t.Helper()
	f, err := s.Resolve(catalog(t, r))
	noErr(t, err)
	return f
}
func query(t *testing.T, r *Reader, s Selector, n int) []Event {
	t.Helper()
	rows, _, rep, err := r.Replay(t.Context(), selectLog(t, r, s), n)
	noErr(t, err)
	if rep.Bad != 0 || rep.Gap {
		t.Fatalf("unexpected read issue %+v", rep)
	}
	return rows
}
func static(id string, node int) *config.Config {
	return &config.Config{InstanceID: id, Panel: config.PanelConfig{URL: "https://" + id + ".invalid/base", NodeID: node}}
}
func machine(id string) *config.Config {
	cfg := static(id, 0)
	cfg.Machine = &config.MachineConfig{MachineID: 8}
	return cfg
}
func standalone(id string) *config.Config {
	return &config.Config{InstanceID: id, Standalone: &config.StandaloneConfig{Enabled: true}}
}
func marker(s *Scope, msg string) logevent.Event {
	return logevent.Event{Identity: s.Identity(), Source: "node-u", Level: "info", NativeLevel: "INFO", Module: "test", Code: "marker", Message: msg}
}
func inject(t *testing.T, s *Scope, msg string) {
	t.Helper()
	if !s.TryEmit(marker(s, msg)) {
		t.Fatalf("marker rejected %+v", s.m.Stats())
	}
}
func mustEntry(t *testing.T, m *Manager, s *Scope) Entry {
	t.Helper()
	c, _, _ := m.snapshot(m.settings.Load(), false)
	for _, e := range c.Entries {
		if e.BindingID == s.Identity().BindingID {
			return e
		}
	}
	t.Fatal("binding absent")
	return Entry{}
}

func TestNodeLogSamePortSameNodeDisjoint(t *testing.T) {
	o := tempOptions(t)
	m := startManager(t, o)
	parents := m.Reconcile([]*config.Config{static("one", 17), static("two", 17), static("three", 117)})
	var port int
	var children []*Scope
	for i, p := range parents {
		ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.%d:%d", i+1, port))
		noErr(t, err)
		t.Cleanup(func() { _ = ln.Close() })
		port = ln.Addr().(*net.TCPAddr).Port
		node := 17
		if i == 2 {
			node = 117
		}
		sc := p.Child(node)
		sc.Begin("singbox", "vless", port).Phase("active")
		children = append(children, sc)
	}
	expected := [3][]string{}
	for n := 0; n < 1000; n++ {
		for i, sc := range children {
			msg := fmt.Sprintf("case-%d-%04d opposite=117/17 %d one two tag=vless-in", i, n, port)
			expected[i] = append(expected[i], msg)
			inject(t, sc, msg)
		}
	}
	stopManager(t, m)
	r := readerAt(t, o)
	c := catalog(t, r)
	if _, err := (Selector{Node: 17}).Resolve(c); !errors.Is(err, ErrAmbiguous) {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for i, sc := range children {
		id := sc.Identity()
		got := query(t, r, Selector{Instance: id.InstanceRef, Node: id.NodeID}, 1000)
		if len(got) != 1000 {
			t.Fatal(i, len(got), m.Stats())
		}
		h := sha256.New()
		for j, v := range got {
			if v.Message != expected[i][j] || seen[v.Message] || v.BindingID != id.BindingID || v.ListenPort != port || v.Seq != uint64(1+i+3*j) {
				t.Fatal(i, j, v.Seq)
			}
			fmt.Fprintln(h, v.Message)
			seen[v.Message] = true
		}
		t.Logf("F3-03/04 loopback=%d node=%d binding=%s port=%d rows=%d expected_seq=1+%d+3*j missing=0 excess=0 order_errors=0 sha256=%x", i+1, id.NodeID, id.BindingID, port, len(got), i, h.Sum(nil))
	}
	if len(seen) != 3000 || c.History.Written != 3000 || c.History.Dropped != 0 {
		t.Fatal(len(seen), c.History)
	}
	t.Logf("F3-03/04 pairwise_intersection=0 union=%d ambiguous_17=true stats=%+v", len(seen), c.History)
}

// Simulate an event visible before the next catalog is published. The new
// member is the most recent match, so emitting the older record prematurely
// would be wrong even if the late event were delivered on the second poll.
func TestNodeLogMachineInitialReplay(t *testing.T) {
	o := tempOptions(t)
	m := startManager(t, o)
	p := m.Reconcile([]*config.Config{machine("late")})[0]
	first := p.Child(37)
	inject(t, first, "first")
	eventually(t, func() bool { return m.Stats().Written == 1 })
	late := p.Child(38)
	inject(t, late, "late")
	stopManager(t, m)
	r := readerAt(t, o)
	window, current, err := r.CaptureReplay()
	noErr(t, err)
	old := current
	old.Entries = slices.DeleteFunc(slices.Clone(current.Entries), func(e Entry) bool { return e.NodeID == 38 })
	sel := Selector{Instance: p.Identity().InstanceRef}
	stale, err := sel.Resolve(old)
	noErr(t, err)
	verified, err := sel.Resolve(current)
	noErr(t, err)
	if window.published != 2 {
		t.Fatal(window.published)
	}
	rows, _, report, err := r.ReplayWindow(t.Context(), stale, 1, window)
	noErr(t, err)
	if report.AwaitBinding || len(rows) != 1 || rows[0].Seq != 1 {
		t.Fatal("previously retired child blocked replay")
	}
	window.published = 1
	for n := 0; n <= 2; n++ {
		rows, cur, rep, err := r.ReplayWindow(t.Context(), stale, n, window)
		noErr(t, err)
		if len(rows) != 0 || rep.AwaitBinding != (n > 0) || n == 0 && cur.Seq != 2 || n > 0 && cur != (Cursor{}) {
			t.Fatal("premature output or unexpected cursor", n, cur)
		}
		rows, cur, rep, err = r.ReplayWindow(t.Context(), verified, n, window)
		noErr(t, err)
		if len(rows) != n || rep.AwaitBinding || cur.Seq != 2 || n > 0 && rows[n-1].Seq != 2 {
			t.Fatal("wrong initial tail", n, rows, cur)
		}
	}
	t.Log("R01 initial tail includes the newly confirmed match, -n 0 still starts at EOF")
}

func TestNodeLogInstanceParentAndChildren(t *testing.T) {
	o := tempOptions(t)
	m := startManager(t, o)
	a := static("a", 0)
	a.Nodes = []config.NodeEntry{{NodeID: 17}, {NodeID: 117}}
	ps := m.Reconcile([]*config.Config{a, machine("b"), standalone("c"), standalone("d")})
	ps[1].Discovery([]int{3, 4}, true)
	for i, p := range ps {
		inject(t, p, "instance")
		ids := [][]int{{17, 117}, {3, 4}, {0}, {0}}
		for _, v := range ids[i] {
			inject(t, p.Child(v), "child")
		}
	}
	stopManager(t, m)
	r := readerAt(t, o)
	c := catalog(t, r)
	if len(c.Entries) != 10 {
		t.Fatal(len(c.Entries))
	}
	refs := map[string]bool{}
	for i, p := range ps {
		ref := p.Identity().InstanceRef
		if refs[ref] {
			t.Fatal("collision")
		}
		refs[ref] = true
		rows := query(t, r, Selector{Instance: ref}, 10)
		if len(rows) != []int{3, 3, 2, 2}[i] || rows[0].Scope != "instance" {
			t.Fatal(i, rows)
		}
		for _, v := range rows[1:] {
			b, _ := json.Marshal(v)
			if v.Scope != "node" || v.Message != "child" || i == 1 && v.MachineID != 8 || i > 1 && bytes.Contains(b, []byte("\"node_id\"")) {
				t.Fatal(i, v)
			}
			if got := query(t, r, Selector{Binding: v.BindingID}, 10); len(got) != 1 {
				t.Fatal(got)
			}
		}
	}
	data, _ := json.Marshal(c.Entries)
	t.Logf("F3-05 scoped catalog=%s", data)
}

func TestNodeLogIdleStatusTransitions(t *testing.T) {
	o := tempOptions(t)
	m := startManager(t, o)
	defer stopManager(t, m)
	s := m.Reconcile([]*config.Config{static("idle", 17)})[0].Child(17)
	runtime := s.Begin("singbox", "vless", 18042)
	runtime.Phase("active")
	runtime.Phase("stopped")
	// The kernel callback has set the same status, but the service still
	// has to clear the previous generation's listening parameters.
	for _, status := range []string{"stopped", "starting", "failed", "waiting"} {
		s.Status(status)
		row := mustEntry(t, m, s)
		if row.Status != status || row.ListenPort != 0 || row.Kernel != "" || row.Generation != 0 || row.Protocol != "" || row.Level != "" {
			t.Fatal(row)
		}
		s.Status(status)
		if got := mustEntry(t, m, s); got != row {
			t.Fatalf("repeated %q changed the catalog", status)
		}
	}
}

func TestNodeLogGenerationBoundaries(t *testing.T) {
	o := tempOptions(t)
	m := startManager(t, o)
	s := m.Reconcile([]*config.Config{static("a", 17)})[0].Child(17)
	first := s.Begin("singbox", "vless", 20001)
	first.Phase("active")
	s.Level("info")
	first.Native("warn", "WARN", "core", "timeout")
	old := s.Identity()
	second := s.Begin("xray", "trojan", 20002)
	second.Native("error", "ERROR", "core", "address already in use")
	second.Phase("failed")
	row := mustEntry(t, m, s)
	if row.Identity != old || row.Candidate == nil || row.Candidate.Phase != "failed" || row.Status != "running" {
		t.Fatal(row)
	}
	t.Logf("F3-07 failed_candidate=%+v preserved=%+v", *row.Candidate, old)
	third := s.Begin("xray", "trojan", 20003)
	third.Phase("active")
	first.Phase("retiring")
	first.Native("warn", "WARN", "core", "connection reset")
	first.Phase("stopped")
	second.Phase("active")
	third.Native("warn", "WARNING", "core", "TLS handshake")
	if v := s.Identity(); v.Generation != 3 || v.ListenPort != 20003 || v.Kernel != "xray" || v.Protocol != "trojan" {
		t.Fatal(v)
	}
	stopManager(t, m)
	got := query(t, readerAt(t, o), Selector{Node: 17}, 20)
	if len(got) != 4 {
		t.Fatal(got)
	}
	for i, v := range got {
		if v.Generation != []uint64{1, 2, 1, 3}[i] || v.ListenPort != []int{20001, 20002, 20001, 20003}[i] || v.Phase != []string{"active", "starting", "retiring", "active"}[i] {
			t.Fatal(i, v)
		}
		t.Logf("F3-07 seq=%d producer=%s:%d generation=%d phase=%s", v.Seq, v.Kernel, v.ListenPort, v.Generation, v.Phase)
	}
}

func TestNodeLogDiscoveryAndReassignment(t *testing.T) {
	o := tempOptions(t)
	m := startManager(t, o)
	p := m.Reconcile([]*config.Config{machine("a")})[0]
	p.Discovery([]int{17}, true)
	s := p.Child(17)
	original := s.Begin("xray", "vless", 12345)
	original.Phase("active")
	inject(t, s, "original")
	bid := s.Identity().BindingID
	p.Discovery(nil, false)
	if v := mustEntry(t, m, s); v.Status != "unknown" || v.BindingID != bid {
		t.Fatal(v)
	}
	p.Discovery([]int{17}, true)
	if v := mustEntry(t, m, s); v.Status != "running" || v.BindingID != bid {
		t.Fatal(v)
	}
	p.Discovery(nil, true)
	p.Discovery([]int{17}, true)
	next := p.Child(17)
	if bid == next.Identity().BindingID {
		t.Fatal("reused binding")
	}
	inject(t, next, "replacement")
	original.Phase("stopped")
	s.Status("failed")
	s.End()
	if v := mustEntry(t, m, next); v.Status != "starting" {
		t.Fatal(v)
	}
	stopManager(t, m)
	r := readerAt(t, o)
	for id, want := range map[string]string{bid: "original", next.Identity().BindingID: "replacement"} {
		rows := query(t, r, Selector{Binding: id}, 10)
		if len(rows) != 1 || rows[0].Message != want {
			t.Fatal(rows)
		}
	}
	// An explicit binding transaction changes revision even if no history
	// writer was alive at the time of the change.
	prev := next.Identity().BindingID
	for j := 0; j < 2; j++ {
		cfg := machine("a")
		cfg.BindingRevision = logfs.Token("rev-")
		if j == 1 {
			disabled := o
			disabled.Policy.Mode = "off"
			off := startManager(t, disabled)
			off.Reconcile([]*config.Config{cfg})
			stopManager(t, off)
		}
		m2 := startManager(t, o)
		n := m2.Reconcile([]*config.Config{cfg})[0].Child(17)
		if n.Identity().BindingID == prev {
			t.Fatal(j, "rebound to old history")
		}
		t.Logf("F3-09 rebind during_off=%v previous=%s next=%s", j == 1, prev, n.Identity().BindingID)
		prev = n.Identity().BindingID
		stopManager(t, m2)
	}
}

func TestNodeLogStableMappingAndUnknownIdentity(t *testing.T) {
	o := tempOptions(t)
	// Six runs here test identity, independently of the four-segment retention test.
	o.Policy.Segments = 8
	a, b := static("alpha", 17), static("beta", 17)
	run := func(items []*config.Config, i int) logevent.Identity {
		m := startManager(t, o)
		sc := m.Reconcile(items)[i].Child(17)
		sc.Begin("xray", "vless", 443).Phase("active")
		inject(t, sc, "same alias")
		stopManager(t, m)
		return sc.Identity()
	}
	initial := run([]*config.Config{a, b}, 0)
	reload := run([]*config.Config{b, a}, 1)
	if initial.BindingID != reload.BindingID || initial.InstanceRef != reload.InstanceRef || reload.Generation != 2 {
		t.Fatal(initial, reload)
	}
	a.Panel.URL = "https://other.invalid/changed"
	other := run([]*config.Config{b, a}, 1)
	if reload.BindingID == other.BindingID {
		t.Fatal(other)
	}
	a.InstanceID = ""
	a.Nodes = []config.NodeEntry{{NodeID: 17}, {NodeID: 117}}
	a.Panel.NodeID = 0
	set1 := run([]*config.Config{a, b}, 0)
	a.Nodes = append(a.Nodes, config.NodeEntry{NodeID: 8})
	set2 := run([]*config.Config{a, b}, 0)
	if set1.BindingID == set2.BindingID {
		t.Fatal(set1, set2)
	}
	noErr(t, os.WriteFile(filepath.Join(o.StateDir, mappingName), []byte("broken"), 0600))
	damaged := run([]*config.Config{a, b}, 0)
	if set2.BindingID == damaged.BindingID {
		t.Fatal("guessed linked history")
	}
	r := readerAt(t, o)
	hist, rep, err := r.Historical(t.Context())
	noErr(t, err)
	if len(hist) != 5 || rep.Bad != 0 {
		t.Fatal(len(hist), rep)
	}
	for _, row := range hist {
		if row.Status != "historical" {
			t.Fatal(row)
		}
	}
	c := catalog(t, r)
	if _, err := r.ResolveName("alpha", c); !errors.Is(err, ErrTarget) {
		t.Fatal(err)
	}
	mm, err := r.mapping()
	noErr(t, err)
	for k, v := range mm.Items {
		v.Raw = "same"
		mm.Items[k] = v
	}
	data, _ := json.Marshal(mm)
	noErr(t, os.WriteFile(filepath.Join(o.StateDir, mappingName), data, 0600))
	if _, err = r.ResolveName("same", c); !errors.Is(err, ErrAmbiguous) {
		t.Fatal(err)
	}
	t.Logf("F3-10 generations=%d/%d same=%s panel_change=%s set=%s->%s uncertain=%s historical=%d ambiguous=true", initial.Generation, reload.Generation, reload.BindingID, other.BindingID, set1.BindingID, set2.BindingID, damaged.BindingID, len(hist))
}

func TestNodeLogActivationReceipt(t *testing.T) {
	o := tempOptions(t)
	o.ConfigPath = filepath.Join(filepath.Dir(o.Dir), "config.yml")
	noErr(t, os.WriteFile(o.ConfigPath, []byte("old"), 0600))
	m := startManager(t, o)
	old := m.Reconcile([]*config.Config{static("old", 17)})[0].Child(17)
	inject(t, old, "old")
	stopManager(t, m)
	r := readerAt(t, o)
	original := catalog(t, r)
	for _, commit := range []bool{false, true} {
		change, err := logpolicy.Prepare(o.ConfigPath, []byte("new"))
		noErr(t, err)
		noErr(t, os.WriteFile(o.ConfigPath, []byte("new"), 0600))
		pending := startManager(t, o)
		candidate := pending.Reconcile([]*config.Config{static("new", 17)})[0].Child(17)
		inject(t, candidate, "candidate")
		eventually(t, func() bool { return pending.Stats().Written == 1 })
		time.Sleep(180 * time.Millisecond)
		if v := catalog(t, r); v.RunID != original.RunID || !pending.settings.Load().pending.Load() {
			t.Fatal("candidate published early", v)
		}
		if commit {
			noErr(t, change.Commit())
			noErr(t, change.Finish())
			eventually(t, func() bool { v, e := r.Catalog(); return e == nil && v.RunID == pending.run && v.Version != "" })
			_, e := r.ResolveName("new", catalog(t, r))
			noErr(t, e)
		} else {
			stopManager(t, pending)
			noErr(t, os.WriteFile(o.ConfigPath, []byte("old"), 0600))
			noErr(t, change.Finish())
			if v := catalog(t, r); v.RunID != original.RunID {
				t.Fatal(v)
			}
			_, e := r.ResolveName("old", catalog(t, r))
			noErr(t, e)
		}
		stopManager(t, pending)
		v := catalog(t, r)
		if slices.ContainsFunc(v.Entries, func(e Entry) bool { return e.BindingID == old.Identity().BindingID }) == commit {
			t.Fatal("wrong active mapping", v)
		}
		rows := query(t, r, Selector{Binding: candidate.Identity().BindingID}, 5)
		if len(rows) != 1 || rows[0].Phase != "starting" {
			t.Fatal(rows)
		}
		t.Logf("F3-07 pending_hidden=true commit=%v original=%s selected=%s receipt_present=%v", commit, original.RunID, v.RunID, v.Version != "")
	}
}

func TestNodeLogLiveProcessProof(t *testing.T) {
	p := ProcessAt(os.Getpid())
	if !p.Live() {
		t.Fatal(p)
	}
	v := p
	v.Started += "0"
	if v.Live() {
		t.Fatal("PID reuse")
	}
	v = p
	v.Boot = "other"
	if v.Live() {
		t.Fatal("reboot")
	}
	if (Process{}).Live() {
		t.Fatal("no proof")
	}
	o := tempOptions(t)
	m := startManager(t, o)
	sc := m.Reconcile([]*config.Config{static("idle", 17)})[0].Child(17)
	if row := mustEntry(t, m, sc); row.Status != "starting" || row.Kernel != "" {
		t.Fatal(row)
	}
	sc.Begin("singbox", "vmess", 4017).Phase("active")
	c, _, _ := m.snapshot(m.settings.Load(), false)
	c.Updated = c.Updated.Add(-48 * time.Hour)
	if !c.Process.Live() {
		t.Fatal(c)
	}
	stopManager(t, m)
	stopped := catalog(t, readerAt(t, o))
	if !stopped.Stopped || strings.Contains(fmt.Sprint(stopped.Entries), " running ") {
		t.Fatal(stopped)
	}
	t.Logf("F3-11 age=48h live=true pid_reuse=false wrong_boot=false manager_stop=%v", stopped.Stopped)
}

func TestNodeLogDiscoveryAcrossDisabledRestart(t *testing.T) {
	o := tempOptions(t)
	cfg := []*config.Config{machine("a")}
	m := startManager(t, o)
	p := m.Reconcile(cfg)[0]
	p.Discovery([]int{17, 18}, true)
	old, sibling := p.Child(17), p.Child(18)
	inject(t, old, "before")
	stopManager(t, m)
	off := o
	off.Policy.Mode = "off"
	m = startManager(t, off)
	p = m.Reconcile(cfg)[0]
	p.Discovery([]int{18}, true)
	p.Discovery([]int{17, 18}, true)
	changed := p.Child(17)
	if changed.Identity().BindingID == old.Identity().BindingID || m.TryEmit(marker(changed, "hidden")) {
		t.Fatal("disabled period linked")
	}
	stopManager(t, m)
	m = startManager(t, o)
	p = m.Reconcile(cfg)[0]
	p.Discovery([]int{17, 18}, true)
	current, stable := p.Child(17), p.Child(18)
	if current.Identity().BindingID != changed.Identity().BindingID || stable.Identity().BindingID != sibling.Identity().BindingID {
		t.Fatal("wrong reassignment after disabled restart")
	}
	inject(t, current, "after")
	stopManager(t, m)
	r := readerAt(t, o)
	if got := query(t, r, Selector{Node: 17}, 10); len(got) != 1 || got[0].Message != "after" {
		t.Fatal(got)
	}
	if got := query(t, r, Selector{All: true}, 10); len(got) != 2 {
		t.Fatal(got)
	}
	t.Logf("F3-09 machine disabled restart old=%s new=%s sibling_stable=true disabled_events=0", old.Identity().BindingID, current.Identity().BindingID)
}
