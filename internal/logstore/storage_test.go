//go:build linux

package logstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/cedar2025/xboard-node/internal/config"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/cedar2025/xboard-node/internal/logevent"
	"github.com/cedar2025/xboard-node/internal/logpolicy"
)

func TestNodeLogUTCAndBoundedEvents(t *testing.T) {
	o := tempOptions(t)
	m := startManager(t, o)
	s := m.Reconcile([]*config.Config{static("test", 17)})[0].Child(17)
	at := time.Now().In(time.FixedZone("test", 8*3600)).Truncate(time.Millisecond)
	for i, msg := range []string{"日本語", "测试\r\n\x1b]0;forged\a\x1b[32m{\"schema\":1} \u202e[ERROR]\u2028", strings.Repeat("测试<&>", 3000), "bad\xfftext"} {
		ev := marker(s, msg)
		ev.Time = at
		if i >= 2 {
			ev.Time = at.Add(-time.Hour)
		}
		if !m.TryEmit(ev) {
			t.Fatal(i)
		}
	}
	logevent.EmitApp(s, s.Identity(), at, "WARN", strings.Repeat("长", 5000))
	logevent.EmitNative(s, s.Identity(), "warn", "WARN", "connection", strings.Repeat("x", 18000))
	stopManager(t, m)
	r := readerAt(t, o)
	rows := query(t, r, Selector{All: true}, 10)
	if len(rows) != 6 {
		t.Fatal(len(rows))
	}
	b, err := os.ReadFile(filepath.Join(o.Dir, segmentName(1)))
	noErr(t, err)
	lines := bytes.Split(bytes.TrimSuffix(b, []byte("\n")), []byte("\n"))
	if len(lines) != len(rows) {
		t.Fatal("injected newline")
	}
	for i, line := range lines {
		v := rows[i]
		if !json.Valid(line) || len(line)+1 > maxLine || !utf8.Valid(line) || v.Seq != uint64(i+1) || v.Time.Location() != time.UTC || strings.ContainsAny(v.Message, "\n\r\x1b\a\u202e\u2028") || v.Truncated != (i == 2 || i >= 4) {
			t.Fatal(i, len(line), v.Truncated)
		}
		t.Logf("F3-12/20 seq=%d UTC=%s bytes_including_LF=%d truncated=%v", v.Seq, v.Time.Format(time.RFC3339Nano), len(line)+1, v.Truncated)
	}
	if !rows[0].Time.Equal(rows[1].Time) || !rows[2].Time.Before(rows[1].Time) || rows[0].Message != "日本語" {
		t.Fatal("clock order or UTF-8")
	}
}

func segmentSizes(t *testing.T, r *Reader) []int64 {
	t.Helper()
	files, err := listSegments(r.dir)
	noErr(t, err)
	var sizes []int64
	for _, seg := range files {
		sizes = append(sizes, seg.size)
	}
	return sizes
}

func TestNodeLogEmptyRestartsExpiryAndRetention(t *testing.T) {
	o := tempOptions(t)
	o.Policy.SegmentMiB = 1
	at := time.Now().UTC()
	var delta atomic.Int64
	o.Now = func() time.Time { return at.Add(time.Duration(delta.Load())) }
	m := startManager(t, o)
	sc := m.Reconcile([]*config.Config{static("old", 17)})[0].Child(17)
	text := strings.Repeat("X", 3930)
	for i := 0; i < 1650; i++ {
		inject(t, sc, fmt.Sprintf("%04d%s", i, text))
	}
	stopManager(t, m)
	r := readerAt(t, o)
	keep := filepath.Join(o.Dir, "events-not-managed.jsonl")
	noErr(t, os.WriteFile(keep, []byte("untouched"), 0600))
	before := segmentSizes(t, r)
	idx, err := listSegments(r.dir)
	noErr(t, err)
	c := catalog(t, r)
	if len(before) != 4 || idx[0].number < 3 || slices.Max(before) > 1<<20 || c.Evicted == 0 || c.History.Dropped != 0 || c.History.Written != 1650 {
		t.Fatal(before, c)
	}
	got := query(t, r, Selector{Binding: sc.Identity().BindingID}, 2000)
	if uint64(len(got))+c.Evicted != 1650 {
		t.Fatal(len(got), c.Evicted)
	}
	t.Logf("F3-13 segment=%d..%d byte_sizes=%v retained=%d evicted=%d expired=%d dropped=%d", idx[0].number, idx[len(idx)-1].number, before, len(got), c.Evicted, c.Expired, c.History.Dropped)
	for i := 0; i < 6; i++ {
		empty := startManager(t, o)
		empty.Reconcile(nil)
		stopManager(t, empty)
		if after := segmentSizes(t, r); !slices.Equal(after, before) {
			t.Fatal(after, before)
		}
	}
	delta.Store(int64(6 * 24 * time.Hour))
	m = startManager(t, o)
	sc = m.Reconcile([]*config.Config{static("next", 17)})[0].Child(17)
	inject(t, sc, "young")
	eventually(t, func() bool { return m.Stats().Written == 1 })
	if len(segmentSizes(t, r)) != 4 {
		t.Fatal("first event did not evict only one segment")
	}
	delta.Store(int64(8 * 24 * time.Hour))
	inject(t, sc, "younger")
	eventually(t, func() bool { return m.Stats().Written == 2 })
	if rows := query(t, r, Selector{All: true}, 3000); len(rows) != 2 {
		t.Fatal(len(rows))
	}
	m.Configure(o.Policy)
	eventually(t, func() bool { return len(segmentSizes(t, r)) == 1 })
	delta.Store(int64(14 * 24 * time.Hour))
	if rows := query(t, r, Selector{All: true}, 10); len(rows) != 1 || rows[0].Message != "younger" {
		t.Fatal(len(rows))
	}
	delta.Store(int64(16 * 24 * time.Hour))
	m.Configure(o.Policy)
	eventually(t, func() bool { return len(segmentSizes(t, r)) == 0 })
	stopManager(t, m)
	if data, _ := os.ReadFile(keep); string(data) != "untouched" {
		t.Fatal("unrelated deletion")
	}
	c = catalog(t, r)
	if c.Expired == 0 {
		t.Fatal(c)
	}
	t.Logf("F3-13 empty_restarts=6 low_volume_closed=true retained=0 evicted=%d expired=%d foreign=unchanged", c.Evicted, c.Expired)
}

func TestNodeLogWindowAfterWriterStops(t *testing.T) {
	o := tempOptions(t)
	o.Policy.RetentionDays = 1
	base := time.Now().UTC().Truncate(time.Second)
	o.Now = func() time.Time { return base }
	// The first run's segment expires entirely. Events from the second
	// run arrive out of order on both sides of the cutoff.
	for _, ages := range [][]int{{18}, {3, 15, 10, 1}} {
		m := startManager(t, o)
		sc := budgetChild(m)
		for _, h := range ages {
			e := marker(sc, "record")
			e.Time = base.Add(-time.Duration(h) * time.Hour)
			if !sc.TryEmit(e) {
				t.Fatal("event rejected")
			}
		}
		stopManager(t, m)
	}
	r := readerAt(t, o)
	f := selectLog(t, r, Selector{All: true})
	original := catalog(t, r)
	if !original.Stopped || len(segmentSizes(t, r)) != 2 {
		t.Fatal("fixture")
	}
	for _, tc := range []struct{ elapsed, age, count int }{{6, 18, 5}, {14, 10, 3}, {15, 3, 2}, {24, 0, 0}} {
		r.now = func() time.Time { return base.Add(time.Duration(tc.elapsed) * time.Hour) }
		var want time.Time
		if tc.count > 0 {
			want = base.Add(-time.Duration(tc.age) * time.Hour)
		}
		for _, limit := range []int{10, 1, 0} {
			rows, _, rep, err := r.Replay(t.Context(), f, limit)
			noErr(t, err)
			if len(rows) != min(tc.count, limit) {
				t.Fatal(tc, limit, len(rows))
			}
			r.ResolveEarliest(t.Context(), &rep)
			if !rep.Earliest.Equal(want) || !rep.NotBefore.IsZero() || rep.Bad > 0 || rep.Gap {
				t.Fatalf("elapsed=%dh limit=%d earliest=%v want=%v", tc.elapsed, limit, rep.Earliest, want)
			}
		}
	}

	// At +15 h the cutoff is -9 h but the oldest readable event is -3 h.
	r.now = func() time.Time { return base.Add(15 * time.Hour) }
	cutoff, want := r.now().Add(-24*time.Hour), base.Add(-3*time.Hour)
	_, cursor, _, err := r.Replay(t.Context(), f, 0)
	noErr(t, err)
	more, next, poll, err := r.ScanFollow(t.Context(), f, cursor, 10)
	noErr(t, err)
	if len(more) != 0 || next != cursor || !poll.Earliest.IsZero() || !poll.NotBefore.Equal(cutoff) {
		t.Fatal("poll should leave resolution to the viewer")
	}
	cancelled := poll
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r.ResolveEarliest(ctx, &cancelled)
	if !cancelled.Earliest.IsZero() || !cancelled.NotBefore.Equal(cutoff) {
		t.Fatal("cancelled lookup claimed an exact time")
	}
	r.ResolveEarliest(t.Context(), &poll)
	if !poll.Earliest.Equal(want) {
		t.Fatal("follow lookup failed")
	}
	// CheckCursor may run after a binding is lost. It must not
	// authorize another read just to refine a diagnostic.
	lost := cursor
	lost.Segment++
	gap, err := r.CheckCursor(lost)
	noErr(t, err)
	r.ResolveEarliest(t.Context(), &gap)
	if !gap.Gap || !gap.Earliest.IsZero() || !gap.NotBefore.Equal(cutoff) {
		t.Fatal("lost gap or used a revoked read window")
	}
	if !catalog(t, r).Updated.Equal(original.Updated) {
		t.Fatal("reader wrote catalog")
	}
}

func TestNodeLogWindowLookupLimits(t *testing.T) {
	o := tempOptions(t)
	base := time.Now().UTC().Truncate(time.Second)
	o.Now = func() time.Time { return base }
	m := startManager(t, o)
	sc := budgetChild(m)
	emit := func(age int) {
		e := marker(sc, "time")
		e.Time = base.Add(-time.Duration(age) * time.Hour)
		if !sc.TryEmit(e) {
			t.Fatal("event rejected")
		}
	}
	emit(30)
	emit(6)
	eventually(t, func() bool { return m.Stats().Written == 2 })
	r := readerAt(t, o)
	eventually(t, func() bool { c, e := r.Catalog(); return e == nil && c.History.Written == 2 })
	// Only the reader clock advances. Capture the end of the file before
	// a later append with an earlier timestamp.
	r.now = func() time.Time { return base.Add(6 * 24 * time.Hour) }
	window, c, err := r.CaptureReplay()
	noErr(t, err)
	f, err := (Selector{All: true}).Resolve(c)
	noErr(t, err)
	emit(20)
	stopManager(t, m)
	rows, _, rep, err := r.ReplayWindow(t.Context(), f, 1, window)
	noErr(t, err)
	if len(rows) != 1 || rows[0].Seq != 2 {
		t.Fatal(rows)
	}
	lost := rep
	r.ResolveEarliest(t.Context(), &rep)
	if !rep.Earliest.Equal(base.Add(-6 * time.Hour)) {
		t.Fatal("lookup crossed capture boundary")
	}
	_, _, latest, err := r.Replay(t.Context(), f, 1)
	noErr(t, err)
	r.ResolveEarliest(t.Context(), &latest)
	if !latest.Earliest.Equal(base.Add(-20 * time.Hour)) {
		t.Fatal("missed later append")
	}
	// If rotation removed the captured segment, do not reuse the expired
	// catalog minimum or label the cutoff as a real event.
	path := filepath.Join(o.Dir, segmentName(window.files[0].number))
	noErr(t, os.Rename(path, path+".rotated"))
	r.ResolveEarliest(t.Context(), &lost)
	if !lost.Earliest.IsZero() || !lost.NotBefore.Equal(base.Add(-24*time.Hour)) || lost.Gap || lost.Bad != 0 {
		t.Fatal(lost)
	}
}

// Run the full default-size exercise once per suite, separately from
// repeated small-segment and race stress tests.
func TestLogHistoryDefault64MiB(t *testing.T) {
	o := tempOptions(t)
	m := startManager(t, o)
	sc := m.Reconcile([]*config.Config{static("default", 1)})[0].Child(1)
	payload := strings.Repeat("a", 7300)
	for i := 0; i < 10100; i++ {
		if i%128 == 0 {
			eventually(t, func() bool { return m.Stats().Pending() < 256 })
		}
		inject(t, sc, fmt.Sprintf("seq-%05d %s", i, payload))
	}
	stopManager(t, m)
	r := readerAt(t, o)
	sizes := segmentSizes(t, r)
	c := catalog(t, r)
	var total int64
	for _, n := range sizes {
		total += n
	}
	if len(sizes) != 4 || total > 64*logpolicy.MiB || slices.Max(sizes) > 16*logpolicy.MiB || c.Evicted < 1 || c.History.Written != 10100 || c.History.Dropped != 0 {
		t.Fatal(sizes, c)
	}
	f := selectLog(t, r, Selector{All: true})
	cur := Cursor{}
	count := c.Evicted
	for {
		rows, rep, err := r.Next(t.Context(), f, &cur, 256)
		noErr(t, err)
		if rep.Bad != 0 || rep.Gap {
			t.Fatal(rep)
		}
		for _, v := range rows {
			count++
			if v.Seq != count {
				t.Fatal(count, v.Seq)
			}
		}
		if len(rows) < 256 {
			break
		}
	}
	if count != 10100 {
		t.Fatal(count)
	}
	t.Logf("F3-13/36 default_input_bytes_min=%d per_segment_bytes=%v total=%d cap=%d evicted=%d expired=%d retained=%d written=%d dropped=%d earliest=%s", len(payload)*10100, sizes, total, 64*logpolicy.MiB, c.Evicted, c.Expired, count-c.Evicted, c.History.Written, c.History.Dropped, c.Earliest.Format(time.RFC3339Nano))
}

func TestNodeLogReplayThenFollowUnderRotation(t *testing.T) {
	o := tempOptions(t)
	o.Policy.SegmentMiB = 1
	o.Policy.Segments = 3
	cfg := static("node", 17)
	m := startManager(t, o)
	s := m.Reconcile([]*config.Config{cfg})[0].Child(17)
	inject(t, s, "start")
	eventually(t, func() bool { return m.Stats().Written == 1 })
	eventually(t, func() bool { _, e := os.Stat(filepath.Join(o.Dir, catalogName)); return e == nil })
	r := readerAt(t, o)
	f := selectLog(t, r, Selector{Node: 17})
	rows, cur, _, err := r.Replay(t.Context(), f, 1)
	noErr(t, err)
	if len(rows) != 1 || rows[0].Message != "start" {
		t.Fatal(rows)
	}
	slow := cur
	fast := []Cursor{cur, cur}
	before := procFDs(t)
	seqs := [2]int{}
	run1 := cur.RunID
	payload := strings.Repeat("a", 4100)
	for i := 0; i < 16; i++ {
		if i == 9 {
			stopManager(t, m)
			m = startManager(t, o)
			s = m.Reconcile([]*config.Config{cfg})[0].Child(17)
			if !f.Includes(s.Identity().BindingID) {
				t.Fatal("restart identity changed")
			}
		}
		for j := 0; j < 100; j++ {
			inject(t, s, fmt.Sprintf("%04d %s", i*100+j, payload))
		}
		eventually(t, func() bool { return m.Stats().Pending() == 0 })
		for k := range fast {
			for {
				next, rep, err := r.Next(t.Context(), f, &fast[k], 37)
				noErr(t, err)
				if rep.Gap || rep.Bad != 0 {
					t.Fatal(i, k, rep)
				}
				for _, v := range next {
					if !strings.HasPrefix(v.Message, fmt.Sprintf("%04d ", seqs[k])) || (v.RunID == run1) != (i < 9) {
						t.Fatal(k, seqs[k], v.Seq)
					}
					seqs[k]++
				}
				if len(next) < 37 {
					break
				}
			}
			if seqs[k] != (i+1)*100 {
				t.Fatal(i, k, seqs[k])
			}
		}
	}
	after := procFDs(t)
	got, rep, err := r.Next(t.Context(), f, &slow, 1000)
	noErr(t, err)
	if !rep.Gap || len(got) == 0 || after > before+2 {
		t.Fatal(rep, len(got), before, after)
	}
	more, rep, err := r.Next(t.Context(), f, &slow, 1000)
	noErr(t, err)
	if rep.Gap || len(more) != 0 {
		t.Fatal(rep, len(more))
	}
	stopManager(t, m)
	t.Logf("F3-14/15 inserted_before_follow=100 per_fast_reader=%v restart_seq=%d run_changed=%v slow_gap=true retained=%d cursor=%+v fds=%d->%d", seqs, fast[0].Seq, fast[0].RunID != run1, len(got), slow, before, after)
}

func procFDs(t *testing.T) int {
	t.Helper()
	list, err := os.ReadDir("/proc/self/fd")
	noErr(t, err)
	for _, d := range list {
		s, _ := os.Readlink("/proc/self/fd/" + d.Name())
		if strings.Contains(s, "/events-") && strings.HasSuffix(s, " (deleted)") {
			t.Fatal("leaked segment")
		}
	}
	return len(list)
}

func TestNodeLogCrashTailAndBadSchema(t *testing.T) {
	o := tempOptions(t)
	m := startManager(t, o)
	s := m.Reconcile([]*config.Config{static("x", 17)})[0].Child(17)
	inject(t, s, "one")
	stopManager(t, m)
	r := readerAt(t, o)
	c := catalog(t, r)
	f := selectLog(t, r, Selector{Node: 17})
	cur := Cursor{}
	path := filepath.Join(o.Dir, segmentName(1))
	add := func(data []byte) {
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
		noErr(t, err)
		_, err = file.Write(data)
		noErr(t, err)
		noErr(t, file.Close())
	}
	next := marker(s, "two")
	next.Time = time.Now().UTC()
	line, err := encode(next, c.RunID, 2)
	noErr(t, err)
	c.Stopped = false
	noErr(t, r.dir.Atomic(catalogName, c))
	add(line[:len(line)/2])
	rows, pos, rep, err := r.Replay(t.Context(), f, 10)
	noErr(t, err)
	if len(rows) != 1 || rep.Bad != 0 {
		t.Fatal(rep, len(rows))
	}
	add(line[len(line)/2:])
	rows, rep, err = r.Next(t.Context(), f, &pos, 10)
	noErr(t, err)
	if len(rows) != 1 || rows[0].Seq != 2 || rep.Bad != 0 {
		t.Fatal(rep, len(rows))
	}
	add([]byte("bad-middle\n"))
	third, err := encode(next, c.RunID, 3)
	noErr(t, err)
	add(third)
	add([]byte("{\"tail\":"))
	c.Stopped = true
	noErr(t, r.dir.Atomic(catalogName, c))
	rows, rep, err = r.Next(t.Context(), f, &cur, 10)
	noErr(t, err)
	if len(rows) != 3 || rep.Bad != 2 {
		t.Fatal(len(rows), rep)
	}
	rows, _, rep, err = r.Replay(t.Context(), f, 10)
	noErr(t, err)
	if len(rows) != 3 || rep.Bad != 2 {
		t.Fatal(len(rows), rep)
	}
	noErr(t, os.WriteFile(filepath.Join(o.Dir, catalogName), []byte("broken"), 0600))
	if _, err = r.Catalog(); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	hist, rep, err := r.Historical(t.Context())
	noErr(t, err)
	if len(hist) != 1 || hist[0].Status != "historical" || !rep.Incomplete {
		t.Fatal(hist, rep)
	}
	c.Schema = 9
	noErr(t, r.dir.Atomic(catalogName, c))
	if _, _, _, err = r.Replay(t.Context(), f, 10); !errors.Is(err, ErrSchema) {
		t.Fatal(err)
	}
	c.Schema = 1
	noErr(t, r.dir.Atomic(catalogName, c))
	add([]byte("\n{\"schema\":2}\n"))
	if _, _, _, err = r.Replay(t.Context(), f, 10); !errors.Is(err, ErrSchema) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, _, err = r.Replay(ctx, f, 10); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	t.Log("F3-16 partial_waited=true resumed=1 bad=2 valid=3 recovered=historical unsupported_catalog=refused unsupported_event=refused")
}

func TestNodeLogFilterBeforeTail(t *testing.T) {
	o := tempOptions(t)
	m := startManager(t, o)
	p := m.Reconcile([]*config.Config{static("a", 17), static("b", 117)})
	a, b := p[0].Child(17), p[1].Child(117)
	for i := 0; i < 8; i++ {
		ev := marker(a, fmt.Sprint(i))
		ev.Source = "kernel"
		ev.Level = "error"
		ev.NativeLevel = "ERROR"
		if !a.TryEmit(ev) {
			t.Fatal("rejected")
		}
	}
	for i := 0; i < 900; i++ {
		inject(t, a, "low")
		inject(t, b, "other")
	}
	stopManager(t, m)
	r := readerAt(t, o)
	rows := query(t, r, Selector{Node: 17, Source: "kernel", Level: "warn"}, 3)
	if len(rows) != 3 || rows[0].Message != "5" || rows[2].Message != "7" {
		t.Fatal(rows)
	}
	if _, _, _, err := r.Replay(t.Context(), Filter{}, 100); !errors.Is(err, ErrSelector) {
		t.Fatal(err)
	}
	t.Log("F3-14 matching sequences 6,7,8 before 1800 distractors")
}
