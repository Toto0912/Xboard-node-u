package nlog

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"golang.org/x/term"

	"github.com/cedar2025/xboard-node/internal/logfs"
	"github.com/cedar2025/xboard-node/internal/logpolicy"
	"github.com/cedar2025/xboard-node/internal/logqueue"
)

// Outputs is owned by the process reload loop. The history writer may
// concurrently snapshot the counts without waiting for a file operation.
type Outputs struct {
	Alerts     *logqueue.Alerts
	current    atomic.Pointer[Rotator]
	retired    []*Rotator
	path, mode string
	staged     *candidate
}

type candidate struct {
	path, mode string
	level      slog.Level
	writer     io.Writer
	owner      io.Closer
	color      bool
	managed    *Rotator
}

func (o *Outputs) Stats() logqueue.Stats {
	if r := o.current.Load(); r != nil {
		return r.Stats()
	}
	return logqueue.Stats{}
}
func (o *Outputs) prune() {
	live := o.retired[:0]
	for _, r := range o.retired {
		select {
		case <-r.q.Done():
		default:
			live = append(live, r)
		}
	}
	o.retired = live
}
func (r *Rotator) submitOwned(line []byte, high bool) bool {
	return r.q.Try(rawLine{b: line}, len(line), high)
}

// Configure immediately publishes a target outside the service reload loop.
func (o *Outputs) Configure(path string, level slog.Level, p logpolicy.Rotation, protected []string) (error, error) {
	notice, err := o.Stage(path, level, p, protected)
	if err == nil {
		o.Publish()
	}
	return notice, err
}

// Stage runs before the caller takes working services down. The old
// destination is retained on rejection. Opening, updating and retiring are
// always outside the short publication lock.
func (o *Outputs) Stage(path string, level slog.Level, p logpolicy.Rotation, protected []string) (error, error) {
	if o.staged != nil {
		return nil, ErrConflict
	}
	if p.Mode == "" {
		_, p = logpolicy.Defaults()
	}
	path, mode, notice, err := ResolveRotation(path, p, protected)
	if err != nil {
		return nil, err
	}
	o.prune()
	old := o.current.Load()
	if old != nil && path == old.path {
		if mode != "internal" {
			return nil, ErrConflict
		}
		ctx, cancel := context.WithTimeout(context.Background(), 1250*time.Millisecond)
		defer cancel()
		if err = old.Update(ctx, p); err != nil {
			return nil, err
		}
		o.staged = &candidate{path, mode, level, old, old, false, old}
		return nil, nil
	}
	if old != nil && len(o.retired) >= 2 {
		return nil, errors.New("application writers still draining")
	}
	var w io.Writer
	var owner io.Closer
	var next *Rotator
	color := false
	switch mode {
	case "stream":
		f := os.Stdout
		if path == "stderr" {
			f = os.Stderr
		}
		w = f
		color = term.IsTerminal(int(f.Fd()))
	case "internal":
		next, err = OpenRotator(path, p, o.Alerts)
		if err != nil {
			return nil, err
		}
		w, owner = next, next
	default:
		var f *os.File
		if err = os.MkdirAll(filepath.Dir(path), 0755); err == nil {
			f, err = os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		}
		if err != nil {
			if mode != "compatible" || o.mode != "" {
				return nil, err
			}
			w = os.Stdout
			notice = errors.New("legacy log file unavailable; using stdout")
		} else {
			info, statErr := f.Stat()
			named, namedErr := os.Lstat(path)
			if statErr != nil || namedErr != nil || logfs.Linked(info) || !os.SameFile(info, named) {
				f.Close()
				return nil, ErrConflict
			}
			w, owner = f, f
		}
	}
	if o.path == path && o.mode == mode {
		notice = nil
	}
	o.staged = &candidate{path, mode, level, w, owner, color, next}
	return notice, nil
}

// Publish only after the previous generation has finished final reports.
// Until then shutdown notices and all other events belong to its old file.
func (o *Outputs) Publish() {
	c := o.staged
	if c == nil {
		return
	}
	o.staged = nil
	old := o.current.Load()
	setOutput(c.writer, c.level, c.color, c.owner)
	if old != nil && old != c.managed {
		o.retired = append(o.retired, old)
	}
	o.path, o.mode = c.path, c.mode
	o.current.Store(c.managed)
	slog.SetDefault(slog.New(slog.DiscardHandler))
}

func (o *Outputs) Close() {
	if c := o.staged; c != nil && c.owner != nil && c.owner != o.current.Load() {
		_ = c.owner.Close()
		if c.managed != nil {
			o.retired = append(o.retired, c.managed)
		}
	}
	o.staged = nil
	setOutput(io.Discard, slog.LevelError, false, nil)
	if r := o.current.Load(); r != nil {
		o.retired = append(o.retired, r)
	}
}
func (o *Outputs) Wait(ctx context.Context) uint64 {
	pending, _ := o.WaitStatus(ctx)
	return pending
}
func (o *Outputs) WaitStatus(ctx context.Context) (pending uint64, timeout bool) {
	for _, r := range o.retired {
		if r.Wait(ctx) != nil {
			pending += r.Stats().Pending()
			timeout = true
		}
	}
	return pending, timeout
}
