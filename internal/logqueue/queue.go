// Package logqueue provides bounded, single-consumer output queues. Neither
// file operations nor user-supplied callbacks run under the admission lock.
package logqueue

import (
	"context"
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cedar2025/xboard-node/internal/logfs"
)

type Stats struct {
	Submitted   uint64            `json:"submitted"`
	Written     uint64            `json:"written"`
	Dropped     uint64            `json:"dropped"`
	Partial     uint64            `json:"partial"`
	Suppressed  uint64            `json:"suppressed,omitempty"`
	Oversize    uint64            `json:"oversize"`
	Congested   uint64            `json:"congested"`
	Filtered    uint64            `json:"filtered"`
	Queued      uint64            `json:"queued"`
	InFlight    uint64            `json:"in_flight"`
	Bytes       int               `json:"queue_bytes"`
	Peak        int               `json:"peak"`
	PeakBytes   int               `json:"peak_bytes"`
	HighWritten uint64            `json:"high_written"`
	HighDropped uint64            `json:"high_dropped"`
	Errors      map[string]uint64 `json:"errors,omitempty"`
	Fault       string            `json:"fault,omitempty"`
}

func (s Stats) Pending() uint64 { return s.Queued + s.InFlight }
func (s Stats) Balanced() bool {
	return s.Submitted == s.Written+s.Dropped+s.Partial+s.Suppressed+s.Pending()
}

type entry[T any] struct {
	value T
	size  int
	high  bool
}

type Queue[T any] struct {
	mu                        sync.Mutex
	buf                       []entry[T]
	head, maxBytes, maxRecord int
	stats                     Stats
	paused                    atomic.Bool
	closed                    bool
	wake                      chan struct{}
	closing                   chan struct{}
	done                      chan struct{}
	alerts                    *Alerts
	name                      string
}

func New[T any](name string, limit, bytes, maxRecord int, a *Alerts) *Queue[T] {
	return &Queue[T]{buf: make([]entry[T], limit), maxBytes: bytes, maxRecord: maxRecord, stats: Stats{Errors: make(map[string]uint64)}, wake: make(chan struct{}, 1), closing: make(chan struct{}), done: make(chan struct{}), alerts: a, name: name}
}

func (q *Queue[T]) Notify() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}
func (q *Queue[T]) Filter() { q.mu.Lock(); q.stats.Filtered++; q.mu.Unlock() }

// Pause admission under the same lock used by Try. A producer that saw
// Enabled before a policy transition must not refill a paused queue.
func (q *Queue[T]) SetPaused(paused bool) {
	q.mu.Lock()
	q.paused.Store(paused)
	q.mu.Unlock()
}

func (q *Queue[T]) Paused() bool { return q.paused.Load() }

func (q *Queue[T]) Try(v T, size int, high bool) bool {
	q.mu.Lock()
	if q.paused.Load() {
		q.mu.Unlock()
		return false
	}
	s := &q.stats
	s.Submitted++
	countLimit, byteLimit := len(q.buf), q.maxBytes
	if !high {
		countLimit = countLimit * 9 / 10
		byteLimit = byteLimit * 9 / 10
	}
	if size < 0 || size > q.maxRecord || q.closed || s.Queued >= uint64(countLimit) || s.Bytes > byteLimit-size {
		s.Dropped++
		if high {
			s.HighDropped++
		}
		switch {
		case size < 0 || size > q.maxRecord:
			s.Oversize++
		case !q.closed:
			s.Congested++
		}
		q.mu.Unlock()
		return false
	}
	q.buf[(q.head+int(s.Queued))%len(q.buf)] = entry[T]{v, size, high}
	s.Queued++
	s.Bytes += size
	s.Peak = max(s.Peak, int(s.Queued))
	s.PeakBytes = max(s.PeakBytes, s.Bytes)
	first := s.Queued == 1
	q.mu.Unlock()
	if first {
		q.Notify()
	}
	return true
}

func (q *Queue[T]) Stats() Stats {
	q.mu.Lock()
	defer q.mu.Unlock()
	s := q.stats
	s.Errors = make(map[string]uint64, len(q.stats.Errors))
	for k, v := range q.stats.Errors {
		s.Errors[k] = v
	}
	return s
}
func (q *Queue[T]) next() (entry[T], bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.stats.Queued == 0 {
		return entry[T]{}, false
	}
	n := q.buf[q.head]
	q.buf[q.head] = entry[T]{}
	q.head = (q.head + 1) % len(q.buf)
	q.stats.Queued--
	q.stats.Bytes -= n.size
	q.stats.InFlight++
	return n, true
}
func (q *Queue[T]) Close() {
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		close(q.closing)
	}
	q.mu.Unlock()
}
func (q *Queue[T]) Done() <-chan struct{} { return q.done }
func (q *Queue[T]) Wait(ctx context.Context) error {
	select {
	case <-q.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (q *Queue[T]) Stopped() bool {
	select {
	case <-q.closing:
		return true
	default:
		return false
	}
}

// ErrSuppressed retires an already admitted record without I/O, retry or
// a congestion alarm when a policy preflight prevents its write.
var ErrSuppressed = errors.New("log write suppressed by policy")

var ErrPartial = errors.New("log write completion uncertain")

func Class(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, logfs.ErrLocked):
		return "locked"
	case errors.Is(err, logfs.ErrUnsafe), errors.Is(err, logfs.ErrInvalid), errors.Is(err, os.ErrExist):
		return "ownership"
	case errors.Is(err, os.ErrPermission):
		return "permission"
	case errors.Is(err, syscall.ENOSPC):
		return "full"
	case errors.Is(err, syscall.EROFS):
		return "read_only"
	case errors.Is(err, io.ErrShortWrite):
		return "short_write"
	case errors.Is(err, ErrPartial):
		return "partial"
	default:
		return "io"
	}
}

func (q *Queue[T]) Fault(err error) {
	kind := Class(err)
	q.mu.Lock()
	previous := q.stats.Fault
	q.stats.Fault = kind
	if kind != "" {
		q.stats.Errors[kind]++
	}
	q.mu.Unlock()
	if previous != "" && kind == "" {
		q.alerts.Report(q.name, previous, true)
	}
	if kind != "" {
		q.alerts.Report(q.name, kind, false)
	}
}

type Handler[T any] interface {
	// Write retains a known short-write offset in v. Only this goroutine
	// may retry it. ErrPartial retires the record without replay.
	Write(*T) error
	Tick(time.Time)
	Finish()
}

func Backoff(n int) time.Duration { return min(time.Second<<min(n, 6), time.Minute) }
func (q *Queue[T]) Run(h Handler[T]) {
	defer close(q.done)
	defer h.Finish()
	ticker := time.NewTicker(125 * time.Millisecond)
	defer ticker.Stop()
	var last uint64
	var congested bool
	tick := func(now time.Time) {
		s := q.Stats()
		if s.Congested > last {
			q.alerts.Report(q.name, "queue_full", false)
			congested = true
			last = s.Congested
		} else if congested && s.Queued == 0 {
			q.alerts.Report(q.name, "queue_full", true)
			congested = false
		}
		h.Tick(now)
	}
	for {
		select {
		case now := <-ticker.C:
			tick(now)
		default:
		}
		e, ok := q.next()
		if !ok {
			if q.Stopped() {
				if q.Stats().Queued != 0 {
					continue
				}
				tick(time.Now())
				return
			}
			select {
			case <-q.wake:
			case <-q.closing:
			case now := <-ticker.C:
				tick(now)
			}
			continue
		}
		var err error
		for i := 0; ; i++ {
			err = h.Write(&e.value)
			if errors.Is(err, ErrSuppressed) {
				q.Fault(nil)
				break
			}
			q.Fault(err)
			if err == nil || errors.Is(err, ErrPartial) || q.Stopped() {
				break
			}
			timer := time.NewTimer(Backoff(i))
		wait:
			for {
				select {
				case <-timer.C:
					break wait
				case <-q.closing:
					timer.Stop()
					break wait
				case now := <-ticker.C:
					tick(now)
				}
			}
			if q.Stopped() {
				break
			}
		}
		if err != nil {
			if partial, ok := any(&e.value).(interface{ Incomplete() bool }); ok && partial.Incomplete() {
				err = ErrPartial
			}
		}
		q.mu.Lock()
		s := &q.stats
		s.InFlight--
		switch {
		case err == nil:
			s.Written++
			if e.high {
				s.HighWritten++
			}
		case errors.Is(err, ErrSuppressed):
			s.Suppressed++
		case errors.Is(err, ErrPartial):
			s.Partial++
		default:
			s.Dropped++
			if e.high {
				s.HighDropped++
			}
		}
		q.mu.Unlock()
	}
}
