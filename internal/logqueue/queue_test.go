package logqueue

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type countHandler struct{ partial bool }

func (h countHandler) Write(v *countHandler) error {
	if h.partial {
		v.partial = true
		return syscall.ENOSPC
	}
	return nil
}
func (h countHandler) Incomplete() bool { return h.partial }
func (countHandler) Tick(time.Time)     {}
func (countHandler) Finish()            {}

func TestNodeLogDualQueueLimits(t *testing.T) {
	for _, test := range []struct {
		name              string
		limit, bytes, max int
	}{{"history", 4096, 16 << 20, 8192}, {"application", 1024, 4 << 20, 1 << 20}} {
		for _, cost := range []int{10, 8100} {
			q := New[countHandler](test.name, test.limit, test.bytes, test.max, nil)
			for i := 0; i < 100000; i++ {
				q.Try(countHandler{}, cost, false)
			}
			low := q.Stats()
			if !low.Balanced() || low.PeakBytes > test.bytes*9/10 || low.Peak > test.limit*9/10 {
				t.Fatal(low)
			}
			admitted := 0
			for q.Try(countHandler{}, cost, true) {
				admitted++
			}
			if admitted == 0 {
				t.Fatal("no high-severity reserve")
			}
			high := q.Stats()
			if high.PeakBytes > test.bytes || high.Peak > test.limit || !high.Balanced() || high.HighDropped != 1 {
				t.Fatal(high)
			}
			q.Close()
			q.Run(countHandler{})
			done := q.Stats()
			if done.Pending() != 0 || done.HighWritten != uint64(admitted) || done.Written != uint64(high.Peak) || !done.Balanced() {
				t.Fatal(done)
			}
			t.Logf("F3-18/29 consumer=%s cost=%d ordinary=%d reserve=%d peak=%d bytes=%d submitted=%d written=%d dropped=%d pending=0", test.name, cost, low.Peak, admitted, high.Peak, high.PeakBytes, done.Submitted, done.Written, done.Dropped)
		}
	}
	q := New[countHandler]("application", 4, 800, 500, nil)
	q.Try(countHandler{}, 100, true)
	q.Close()
	q.Run(countHandler{partial: true})
	if s := q.Stats(); !s.Balanced() || s.Partial != 1 || s.Dropped != 0 || s.Fault != "full" {
		t.Fatal(s)
	}
	for i, want := range []int{1, 2, 4, 8, 16, 32, 60, 60, 60} {
		if Backoff(i) != time.Duration(want)*time.Second {
			t.Fatal(i)
		}
	}
	for err, want := range map[error]string{syscall.EROFS: "read_only", syscall.ENOSPC: "full", syscall.EACCES: "permission", io.ErrShortWrite: "short_write", ErrPartial: "partial"} {
		if Class(err) != want {
			t.Fatal(want)
		}
	}
}

type blockedNotices struct {
	entered, release chan struct{}
	once             sync.Once
	out              bytes.Buffer
}

func (b *blockedNotices) Write(p []byte) (int, error) {
	b.once.Do(func() { close(b.entered); <-b.release })
	return b.out.Write(p)
}

func TestNodeLogBoundedNotices(t *testing.T) {
	b := &blockedNotices{entered: make(chan struct{}), release: make(chan struct{})}
	a := NewAlerts(b)
	a.Report("history", "full", false)
	select {
	case <-b.entered:
	case <-time.After(time.Second):
		t.Fatal("missing alert")
	}
	for i := 0; i < 100000; i++ {
		a.Report("history", "full", false)
	}
	for i := 0; i < 30; i++ {
		a.Report("history", "full", true)
	}
	a.Incomplete(159)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	if !errors.Is(a.Close(ctx), context.DeadlineExceeded) {
		t.Fatal("blocked writer not cancelled")
	}
	close(b.release)
	if err := a.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	out := b.out.String()
	if strings.Count(out, "history/full failed") != 1 || strings.Count(out, "history/full recovered") != 1 || !strings.Contains(out, "pending=159") || cap(a.wake) != 1 {
		t.Fatal(out)
	}
	t.Logf("F3-17/23/24 repeated=100000 alert_queue=1 output=%q", out)
}
