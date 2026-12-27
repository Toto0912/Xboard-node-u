package logqueue

import (
	"context"
	"fmt"
	"io"
	"sync"
	"time"
)

// Only code constants and counters enter this channel. The worker can be
// blocked on stderr without holding application, file or admission locks.
type Alerts struct {
	mu               sync.Mutex
	events           map[string]*alert
	pending          uint64
	incomplete       bool
	notices          map[string]bool
	wake, stop, done chan struct{}
	once             sync.Once
}
type alert struct {
	active               bool
	last                 time.Time
	failures, recoveries uint64
	send                 bool
}

func NewAlerts(w io.Writer) *Alerts {
	a := &Alerts{events: make(map[string]*alert), notices: make(map[string]bool), wake: make(chan struct{}, 1), stop: make(chan struct{}), done: make(chan struct{})}
	go a.run(w)
	return a
}
func (a *Alerts) Report(source, kind string, recovered bool) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	key := source + "/" + kind
	e := a.events[key]
	if e == nil {
		e = &alert{}
		a.events[key] = e
	}
	if recovered {
		if !e.active {
			return
		}
		e.active = false
		e.recoveries++
	} else {
		e.active = true
		e.failures++
		if time.Since(e.last) < time.Minute {
			return
		}
		e.last = time.Now()
		e.send = true
	}
	select {
	case a.wake <- struct{}{}:
	default:
	}
}
func (a *Alerts) run(w io.Writer) {
	defer close(a.done)
	flush := func() {
		var lines []string
		a.mu.Lock()
		if a.incomplete {
			lines = append(lines, fmt.Sprintf("logging shutdown incomplete pending=%d\n", a.pending))
			a.pending = 0
			a.incomplete = false
		}
		for notice := range a.notices {
			lines = append(lines, notice+"\n")
			delete(a.notices, notice)
		}
		for key, s := range a.events {
			if s.send {
				lines = append(lines, fmt.Sprintf("logging %s failed count=%d\n", key, s.failures))
				s.send = false
			}
			if s.recoveries > 0 {
				lines = append(lines, fmt.Sprintf("logging %s recovered count=%d\n", key, s.recoveries))
				s.recoveries = 0
			}
		}
		a.mu.Unlock()
		for _, line := range lines {
			_, _ = io.WriteString(w, line)
		}
	}
	for {
		select {
		case <-a.wake:
			flush()
		case <-a.stop:
			flush()
			return
		}
	}
}
func (a *Alerts) Close(ctx context.Context) error {
	if a == nil {
		return nil
	}
	a.once.Do(func() { close(a.stop) })
	select {
	case <-a.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (a *Alerts) Incomplete(n uint64) {
	a.mu.Lock()
	a.incomplete = true
	a.pending += n
	a.mu.Unlock()
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

// Notice accepts the finite set of safe messages produced by the reload
// loop. Coalesce while the one stderr consumer is blocked.
func (a *Alerts) Notice(message string) {
	if a == nil {
		return
	}
	a.mu.Lock()
	if len(a.notices) < 8 {
		a.notices[message] = true
	}
	a.mu.Unlock()
	select {
	case a.wake <- struct{}{}:
	default:
	}
}
