//go:build linux

package nlog

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/logqueue"
)

func TestNodeLogRawCongestionAndRelease(t *testing.T) {
	p := rawPath(t)
	r := newRotator(p, rotation(1), nil)
	logCheck(t, r.open())
	entered, release := make(chan struct{}), make(chan struct{})
	var once, finish sync.Once
	defer finish.Do(func() { close(release) })
	r.hook = func(phase string) error {
		if phase == "write" {
			once.Do(func() { close(entered); <-release })
		}
		return nil
	}
	go r.q.Run((*fileConsumer)(r))
	setOutput(r, slog.LevelInfo, false, r)
	defer Init(os.Stdout, slog.LevelInfo, false)
	Core().Info("blocked")
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("writer did not block")
	}
	start := time.Now()
	for n := 0; n < 100000; n++ {
		Core().Info("traffic", "sample", n)
	}
	for n := 0; n < 103; n++ {
		Core().Warn("warning")
	}
	s := r.Stats()
	if !s.Balanced() || s.Submitted != 100104 || s.Queued != 1024 || s.InFlight != 1 || s.HighDropped != 0 || s.PeakBytes > 4<<20 {
		t.Fatal(s)
	}
	// This switch must not wait on a blocked outgoing disk.
	Init(io.Discard, slog.LevelInfo, false)
	if _, err := OpenRotator(p, rotation(1), nil); err == nil {
		t.Fatal("old writer did not retain its lock")
	}
	t.Logf("F3-24/29 blocked_stats=%+v production_and_switch=%s", s, time.Since(start))
	finish.Do(func() { close(release) })
	drainFile(t, r)
	s = r.Stats()
	if s.Written != 1025 || s.HighWritten != 103 || s.Partial != 0 || s.Dropped != 99079 || !s.Balanced() {
		t.Fatal(s)
	}
	if b := rawRead(t, p); bytes.Count(b, []byte("\n")) != 1025 || bytes.Count(b, []byte("warning")) != 103 {
		t.Fatal("written record mismatch")
	}
	drainFile(t, managedFile(t, p, rotation(1)))
	t.Logf("F3-29 re-opened=true drained=%+v", s)
}

func TestNodeLogFileFaultRecovery(t *testing.T) {
	var notices bytes.Buffer
	a := logqueue.NewAlerts(&notices)
	p := rawPath(t)
	r := newRotator(p, rotation(1), a)
	logCheck(t, r.open())
	first := true
	r.write = func(b []byte) (int, error) {
		if first {
			first = false
			n, e := r.file.Write(b[:3])
			if e != nil {
				return n, e
			}
			return n, syscall.ENOSPC
		}
		return r.file.Write(b)
	}
	go r.q.Run((*fileConsumer)(r))
	writeLine(t, r, []byte("complete\n"))
	drainFile(t, r)
	logCheck(t, a.Close(t.Context()))
	v := notices.String()
	if strings.Count(v, "application/full failed") != 1 || strings.Count(v, "application/full recovered") != 1 || strings.Contains(v, "complete") || string(rawRead(t, p)) != "complete\n" {
		t.Fatal(v)
	}
	if s := r.Stats(); s.Written != 1 || s.Partial != 0 || s.Errors["full"] != 1 {
		t.Fatal(s)
	}
	t.Logf("F3-29 resumed after first 3 bytes, original written once notices=%q", v)
}

func TestNodeLogResizeCannotApplyAfterTimeout(t *testing.T) {
	r := newRotator(rawPath(t), rotation(2), nil)
	logCheck(t, r.open())
	defer r.release()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Millisecond)
	defer cancel()
	if err := r.Update(ctx, rotation(1)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	(*fileConsumer)(r).Tick(time.Now())
	if r.policy.Load().FileMiB != 2 {
		t.Fatal("late resize changed prior policy")
	}
}
