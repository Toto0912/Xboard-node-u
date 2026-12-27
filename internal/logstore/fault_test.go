//go:build linux

package logstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/logevent"
	"github.com/cedar2025/xboard-node/internal/logfs"
	"github.com/cedar2025/xboard-node/internal/logqueue"
)

func TestNodeLogModeSelectionAndToggle(t *testing.T) {
	for _, tc := range []struct {
		mode          string
		managed, want bool
	}{{"auto", false, false}, {"auto", true, true}, {"on", false, true}, {"off", true, false}} {
		o := tempOptions(t)
		o.Managed = tc.managed
		o.Policy.Mode = tc.mode
		m := startManager(t, o)
		s := m.Reconcile([]*config.Config{static("x", 17)})[0].Child(17)
		if m.Enabled() != tc.want || m.TryEmit(marker(s, "before")) != tc.want {
			t.Fatal(tc)
		}
		if tc.want {
			eventually(t, func() bool { return m.Stats().Written == 1 })
			h := o.Policy
			h.Mode = "off"
			m.Configure(h)
			if m.TryEmit(marker(s, "off")) {
				t.Fatal("disabled writer accepted")
			}
			eventually(t, func() bool { _, e := os.Stat(filepath.Join(o.Dir, catalogName)); return e == nil })
			r := readerAt(t, o)
			eventually(t, func() bool { v, e := r.Catalog(); return e == nil && !v.Enabled })
			if rows := query(t, r, Selector{Node: 17}, 10); len(rows) != 1 {
				t.Fatal(rows)
			}
			m.Configure(o.Policy)
			inject(t, s, "after")
			stopManager(t, m)
			if rows := query(t, r, Selector{Node: 17}, 10); len(rows) != 2 || rows[1].Seq != 2 {
				t.Fatal(rows)
			}
		} else {
			stopManager(t, m)
			if _, err := os.Stat(o.Dir); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("disabled created history")
			}
		}
		t.Logf("F3-02/22 mode=%s managed=%v enabled=%v submitted=%d", tc.mode, tc.managed, tc.want, m.Stats().Submitted)
	}
	if Managed(filepath.Join(t.TempDir(), "config.yml")) {
		t.Fatal("unmanaged path auto-enabled")
	}
}

func TestNodeLogHistoryCongestion(t *testing.T) {
	o := tempOptions(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var once, finish sync.Once
	defer finish.Do(func() { close(release) })
	m := newManager(o, func(phase string) {
		if phase == "event" {
			once.Do(func() { close(entered); <-release })
		}
	})
	sc := m.Reconcile([]*config.Config{static("a", 17)})[0].Child(17)
	inject(t, sc, "first")
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("no barrier")
	}
	low := marker(sc, "normal")
	high := low
	high.Level = "warn"
	high.NativeLevel = "WARN"
	started := time.Now()
	for i := 0; i < 100000; i++ {
		m.TryEmit(low)
	}
	for i := 0; i < 410; i++ {
		if !m.TryEmit(high) {
			t.Fatal(i, m.Stats())
		}
	}
	peak := m.Stats()
	if peak.Submitted != 100411 || peak.InFlight != 1 || peak.Queued != 4096 || peak.PeakBytes > 16<<20 || peak.HighDropped != 0 || peak.Written != 0 || !peak.Balanced() {
		t.Fatal(peak)
	}
	t.Logf("F3-18 producers_finished_before_release=%s blocked=%+v", time.Since(started), peak)
	finish.Do(func() { close(release) })
	stopManager(t, m)
	end := m.Stats()
	if end.Written != 4097 || end.HighWritten != 410 || end.Dropped != 100000-3686 || end.Congested != end.Dropped {
		t.Fatal(end)
	}
	t.Logf("F3-18 drained low_written=%d warn_written=%d dropped=%d inflight=%d balanced=%v", end.Written-end.HighWritten, end.HighWritten, end.Dropped, end.Pending(), end.Balanced())
}

func TestNodeLogWriterExclusionAndRecovery(t *testing.T) {
	o := tempOptions(t)
	owner := startManager(t, o)
	a := owner.Reconcile([]*config.Config{static("real", 3)})[0].Child(3)
	inject(t, a, "exclusive")
	eventually(t, func() bool { return owner.Stats().Written == 1 })
	path := filepath.Join(o.Dir, segmentName(1))
	read := func() [32]byte { b, err := os.ReadFile(path); noErr(t, err); return sha256.Sum256(b) }
	sum := read()
	var notices bytes.Buffer
	o.Alerts = logqueue.NewAlerts(&notices)
	second := startManager(t, o)
	other := second.Reconcile([]*config.Config{static("second", 4)})[0].Child(4)
	inject(t, other, "later")
	eventually(t, func() bool { return second.Stats().Fault == "locked" })
	if read() != sum {
		t.Fatal("owner contents changed")
	}
	stopManager(t, owner)
	eventually(t, func() bool { return second.Stats().Written == 1 })
	stopManager(t, second)
	noErr(t, o.Alerts.Close(t.Context()))
	if read() != sum || strings.Count(notices.String(), "history/locked failed") != 1 || strings.Count(notices.String(), "history/locked recovered") != 1 {
		t.Fatal(notices.String())
	}
	t.Logf("F3-17 protected_sha256=%x recoveries=1 stats=%+v", sum, second.Stats())
}

func TestNodeLogBoundedBlockedHistory(t *testing.T) {
	for _, stage := range []string{"event", "catalog"} {
		t.Run(stage, func(t *testing.T) {
			o := tempOptions(t)
			ready, release := make(chan struct{}), make(chan struct{})
			var once, finish sync.Once
			defer finish.Do(func() { close(release) })
			m := newManager(o, func(s string) {
				if s == stage {
					once.Do(func() { close(ready); <-release })
				}
			})
			sc := m.Reconcile([]*config.Config{static("a", 17)})[0].Child(17)
			inject(t, sc, "start")
			select {
			case <-ready:
			case <-time.After(3 * time.Second):
				t.Fatal("barrier")
			}
			for j := 0; j < 100; j++ {
				sc.Status("waiting")
				sc.Begin("xray", "vless", 443).Phase("active")
				inject(t, sc, "state")
			}
			m.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
			defer cancel()
			if !errors.Is(m.Wait(ctx), context.DeadlineExceeded) {
				t.Fatal(stage)
			}
			if m.Stats().Pending() == 0 {
				t.Fatal("unaccounted wait")
			}
			t.Logf("F3-23/24 blocked=%s producers_complete=true pending=%d", stage, m.Stats().Pending())
			finish.Do(func() { close(release) })
			stopManager(t, m)
			if m.Stats().Written != 101 {
				t.Fatal(m.Stats())
			}
		})
	}
}

func TestNodeLogPermissionsAndSelectors(t *testing.T) {
	o := tempOptions(t)
	m := startManager(t, o)
	sc := m.Reconcile([]*config.Config{static("a", 17)})[0].Child(17)
	inject(t, sc, "valid")
	stopManager(t, m)
	r := readerAt(t, o)
	c := catalog(t, r)
	for _, bad := range []Selector{{}, {Node: -1}, {All: true, Process: true}, {All: true, Node: 17}, {Instance: "../../test"}, {Node: 17, Source: "diagnostics"}, {Level: "no", Process: true}, {Binding: "--help"}, {Binding: sc.Identity().BindingID, Instance: sc.Identity().InstanceRef}} {
		if _, err := bad.Resolve(c); !errors.Is(err, ErrSelector) {
			t.Fatal(bad, err)
		}
	}
	for _, bad := range []string{"../", "/root", "a\n", "a\x1b[0m", "..", "x\\y"} {
		if _, err := r.ResolveName(bad, c); !errors.Is(err, ErrSelector) {
			t.Fatal("unsafe input")
		}
	}
	for _, d := range []string{o.Dir, o.StateDir} {
		info, err := os.Stat(d)
		noErr(t, err)
		if info.Mode().Perm() != 0700 {
			t.Fatal(info.Mode())
		}
		list, err := os.ReadDir(d)
		noErr(t, err)
		for _, v := range list {
			info, err := v.Info()
			noErr(t, err)
			if info.Mode().Perm() != 0600 {
				t.Fatal(info.Mode())
			}
		}
	}
	foreign := filepath.Join(filepath.Dir(o.Dir), "foreign")
	noErr(t, os.WriteFile(foreign, []byte("unrelated"), 0600))
	name := filepath.Join(o.Dir, segmentName(2))
	f := selectLog(t, r, Selector{All: true})
	for _, kind := range []string{"symlink", "hardlink", "fifo", "directory", "open"} {
		switch kind {
		case "symlink":
			noErr(t, os.Symlink(foreign, name))
		case "hardlink":
			noErr(t, os.Link(foreign, name))
		case "fifo":
			noErr(t, syscall.Mkfifo(name, 0600))
		case "directory":
			noErr(t, os.Mkdir(name, 0700))
		case "open":
			noErr(t, os.WriteFile(name, []byte("user"), 0600))
			noErr(t, os.Chmod(name, 0644))
		}
		if rows, _, _, err := r.Replay(t.Context(), f, 10); !errors.Is(err, ErrPermission) || len(rows) != 0 {
			t.Fatal(kind, err)
		}
		if _, err := openSegments(o.Dir, time.Now, "run"); !errors.Is(err, logfs.ErrUnsafe) {
			t.Fatal(kind, err)
		}
		noErr(t, os.Remove(name))
	}
	moved := o.Dir + "-moved"
	noErr(t, os.Rename(o.Dir, moved))
	noErr(t, os.Symlink(moved, o.Dir))
	if _, err := r.Catalog(); !errors.Is(err, ErrPermission) {
		t.Fatal(err)
	}
	if _, err := OpenReader(o.Dir, o.StateDir); !errors.Is(err, ErrPermission) {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(foreign); string(b) != "unrelated" {
		t.Fatal("changed external data")
	}
	t.Log("F3-21 0700/0600 symlink,hardlink,fifo,directory,0644,replaced_parent denied selectors=15 rejected unchanged=true")
}

func TestNodeLogPrivateMappingAndSanitization(t *testing.T) {
	o := tempOptions(t)
	m := startManager(t, o)
	id := "fixture-private-custom-39"
	cfg := static(id, 17)
	cfg.Panel.URL = "https://host-private-39.invalid/prefix-private-39"
	auto := static("", 117)
	auto.Panel.URL = cfg.Panel.URL
	expected, _ := auto.EffectiveInstanceID()
	probes := []string{id, "host-private-39", "prefix-private-39", "token-39-synthetic", "auth-test-39", "fake39@domain.invalid", "198.51.100.39", "01234567-89ab-cdef-0123-456789abcdef", "client-hello-39", "dada390039ac", "sni-39", expected}
	body := strings.Join(probes, " ")
	parents := m.Reconcile([]*config.Config{cfg, auto})
	for i, p := range parents {
		sc := p.Child([]int{17, 117}[i])
		secret := fmt.Errorf("TLS handshake: %w", errors.New(body))
		kernel := sc.Begin("singbox", "vless", 443)
		kernel.Phase("active")
		kernel.Native("error", "ERROR", body, secret.Error())
		kernel.Native("debug", "DEBUG", "transport/"+body, "unrecognized "+body)
		kernel.Native("trace", "TRACE", body, body)
		logevent.EmitApp(sc, sc.Identity(), time.Now(), "WARN", "untrusted "+body)
	}
	stopManager(t, m)
	r := readerAt(t, o)
	if got := query(t, r, Selector{All: true}, 20); len(got) < 4 {
		t.Fatal("missing sanitized events")
	}
	c := catalog(t, r)
	if name, e := r.ResolveName(id, c); e != nil || name != parents[0].Identity().InstanceRef {
		t.Fatal("restricted lookup failed")
	}
	data, err := os.ReadFile(filepath.Join(o.StateDir, mappingName))
	noErr(t, err)
	if !bytes.Contains(data, []byte(id)) {
		t.Fatal("expected restricted mapping")
	}
	count := 0
	list, err := os.ReadDir(o.Dir)
	noErr(t, err)
	for _, v := range list {
		b, err := os.ReadFile(filepath.Join(o.Dir, v.Name()))
		noErr(t, err)
		for _, raw := range probes {
			if raw == "" {
				t.Fatal("invalid test probe")
			}
			normalized := strings.ReplaceAll(strings.ToLower(raw), "-", "")
			where := strings.ReplaceAll(strings.ToLower(v.Name()+string(b)), "-", "")
			if strings.Contains(where, normalized) {
				t.Fatal("private fragment exposed")
			}
			count++
		}
	}
	t.Logf("F3-19 restricted_lookup=ok private_map_separate=true normalized_checks=%d emitted=%d leak_count=0", count, m.Stats().Written)
}

func TestNodeLogTraversalDoesNotRequireListingParent(t *testing.T) {
	outer := t.TempDir()
	child := filepath.Join(outer, "child")
	noErr(t, os.Mkdir(child, 0700))
	noErr(t, os.Chmod(outer, 0111))
	defer os.Chmod(outer, 0700)
	d, err := logfs.OpenDir(child, false)
	noErr(t, err)
	noErr(t, d.Atomic("private", map[string]bool{"ok": true}))
	noErr(t, d.Close())
	t.Log("F3-21 execute-only ancestor with private 0700 leaf is usable without listing siblings")
}
