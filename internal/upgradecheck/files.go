package upgradecheck

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/cedar2025/xboard-node/internal/logstore"
)

// Keep upgrade requests independent of /run/xboard-node/port-hopping.
// Creating its parent as root would block unrelated unprivileged nodes.
const Directory = "/run/xboard-node-upgrade"
const DefaultWait = 180 * time.Second
const poll = 150 * time.Millisecond

type Store struct{ Dir string }
type request struct {
	ID, Version, Config, Probe string
	Timeout                    time.Duration
	Expires                    time.Time
}
type report struct {
	ID, Version, Probe string
	Process            logstore.Process
	State              result
}

func nonce() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
func (s Store) checkParent() error {
	parent := filepath.Dir(s.Dir)
	fi, err := os.Lstat(parent)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode().Perm()&0022 != 0 || fi.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("unsafe upgrade parent %q", parent)
	}
	return nil
}
func (s Store) safe() error {
	if err := s.checkParent(); err != nil {
		return err
	}
	fi, err := os.Lstat(s.Dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode().Perm()&0077 != 0 || fi.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("expected private owner-only upgrade directory %q", s.Dir)
	}
	return nil
}
func (s Store) save(name string, data []byte) error {
	f, err := os.CreateTemp(s.Dir, ".startup-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, werr := f.Write(data)
	if err := errors.Join(werr, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(s.Dir, name))
}
func (s Store) read(name string, dst any) error {
	path := filepath.Join(s.Dir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || info.Size() > 4<<20 {
		return errors.New("invalid upgrade record")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 4<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(data, dst)
}
func (s Store) current() (request, error) {
	var req request
	if err := s.safe(); err != nil {
		return req, err
	}
	if err := s.read("request.json", &req); err != nil {
		return req, err
	}
	id, err := hex.DecodeString(req.ID)
	if err != nil || len(id) != 16 || req.Timeout <= 0 || req.Timeout > 15*time.Minute || !time.Now().Before(req.Expires) {
		return req, errors.New("invalid or expired startup request")
	}
	return req, nil
}

// Begin and Cancel run under the existing installer lock. The expiry includes
// time for a previous process to stop. The actual waiting clock starts in Wait.
func (s Store) Begin(config, version string, timeout time.Duration) (string, error) {
	path, err := filepath.Abs(config)
	if err != nil {
		return "", err
	}
	if timeout <= 0 || timeout > 15*time.Minute || version == "" {
		return "", errors.New("invalid startup timeout or version")
	}
	if err := s.checkParent(); err != nil {
		return "", err
	}
	if err := os.Mkdir(s.Dir, 0700); err != nil && !os.IsExist(err) {
		return "", err
	}
	if err := s.safe(); err != nil {
		return "", err
	}
	// Reap the previous transaction's result, if an interrupted installer
	// could not remove it. An overlapping process can never reuse its nonce.
	var old request
	if err := s.read("request.json", &old); err == nil {
		if err := s.removeResult(old.ID); err != nil {
			return "", err
		}
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("cannot inspect previous startup request: %w", err)
	}
	req := request{ID: nonce(), Config: path, Version: version, Timeout: timeout, Expires: time.Now().Add(4*time.Minute + timeout)}
	data, err := json.Marshal(req)
	if err != nil {
		return "", err
	}
	if err := s.save("request.json", data); err != nil {
		return "", err
	}
	return req.ID, nil
}

func (s Store) Cancel(id string) error {
	if id == "" {
		return nil
	}
	if err := s.safe(); err != nil {
		return err
	}
	var req request
	if err := s.read("request.json", &req); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if req.ID != id {
		return errors.New("startup request superseded")
	}
	if err := os.Remove(filepath.Join(s.Dir, "request.json")); err != nil {
		return err
	}
	return s.removeResult(id)
}
func (s Store) removeResult(id string) error {
	if err := s.safe(); err != nil {
		return err
	}
	if b, e := hex.DecodeString(id); e != nil || len(b) != 16 {
		return errors.New("invalid request id")
	}
	if err := os.Remove(filepath.Join(s.Dir, "result-"+id+".json")); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Attach is called only by the normal service path. A disabled or inaccessible
// handshake must never block ordinary service startup.
func (s Store) Attach(config, version string) *Tracker {
	req, err := s.current()
	if err != nil || req.Version != version {
		return nil
	}
	path, err := filepath.Abs(config)
	if err != nil || path != req.Config {
		return nil
	}
	process := logstore.ProcessAt(os.Getpid())
	if process.Started == "" || process.Boot == "" {
		return nil
	}
	t := &Tracker{stop: make(chan struct{}), done: make(chan struct{})}
	go t.publish(s, req, process)
	return t
}
func (t *Tracker) Close() {
	if t == nil {
		return
	}
	close(t.stop)
	<-t.done
}

// Single writer coalesces transitions. A fresh probe forces another write even
// if nothing changed. An old successful file cannot stand in for a failed write.
func (t *Tracker) publish(s Store, req request, p logstore.Process) {
	defer close(t.done)
	defer func() {
		t.stopped.Store(true)
		t.mu.Lock()
		for _, h := range t.active {
			h.nodes = nil
			h.view = nil
		}
		t.active = nil
		t.state = result{}
		t.mu.Unlock()
	}()
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	var rev uint64
	var probe string
	for {
		final := false
		select {
		case <-t.stop:
			final = true
		case <-ticker.C:
		}
		cur, err := s.current()
		if err != nil || cur.ID != req.ID || cur.Version != req.Version || cur.Config != req.Config {
			_ = s.removeResult(req.ID)
			return
		}
		t.mu.Lock()
		next := t.state.Revision
		if next != rev || probe != cur.Probe || final {
			data, err := json.Marshal(report{ID: req.ID, Version: req.Version, Probe: cur.Probe, Process: p, State: t.state})
			t.mu.Unlock()
			if err == nil && s.save("result-"+req.ID+".json", data) == nil {
				rev, probe = next, cur.Probe
			}
			if again, e := s.current(); e != nil || again.ID != req.ID {
				_ = s.removeResult(req.ID)
				return
			}
		} else {
			t.mu.Unlock()
		}
		if final {
			return
		}
	}
}

// Wait runs after the service manager has confirmed a stable process. Check
// its identity throughout and require two fresh, same-revision acknowledgements.
func (s Store) Wait(ctx context.Context, id, version string, process logstore.Process, verify func(context.Context) error) (string, error) {
	req, err := s.current()
	if err != nil {
		return "", err
	}
	if req.ID != id || req.Version != version || !process.Live() || process.Boot == "" {
		return "", errors.New("startup request, version or process mismatch")
	}
	ctx, cancel := context.WithTimeout(ctx, req.Timeout)
	defer cancel()
	challenge := func() error {
		req.Probe = nonce()
		data, err := json.Marshal(req)
		if err != nil {
			return err
		}
		return s.save("request.json", data)
	}
	if err := challenge(); err != nil {
		return "", err
	}
	var previous uint64
	var lastCheck time.Time
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	pending := "no current startup report"
	for {
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("startup unconfirmed (%s): %w", pending, ctx.Err())
		case <-ticker.C:
		}
		if !process.Live() {
			return "", errors.New("candidate process changed during startup")
		}
		if time.Since(lastCheck) >= time.Second {
			if err := verify(ctx); err != nil {
				return "", err
			}
			lastCheck = time.Now()
		}
		cur, e := s.current()
		if e != nil || cur != req {
			return "", errors.New("startup request expired or superseded")
		}
		var r report
		if err := s.read("result-"+id+".json", &r); err != nil || r.ID != id || r.Version != version || r.Process != process || r.Probe != req.Probe {
			continue
		}
		summary, ready, err := r.State.evaluate()
		if err != nil {
			return "", err
		}
		if !ready {
			pending = summary
			previous = 0
			continue
		}
		if previous != 0 && previous == r.State.Revision {
			if err := verify(ctx); err != nil {
				return "", err
			}
			last, e := s.current()
			if e != nil || last != req || !process.Live() || ctx.Err() != nil {
				return "", errors.New("candidate no longer confirmed")
			}
			var latest report
			if e := s.read("result-"+id+".json", &latest); e != nil || latest.ID != id || latest.Process != process || latest.Probe != req.Probe || latest.Version != version || latest.State.Revision != previous {
				previous = 0
				pending = "startup report changed during final confirmation"
				continue
			}
			return summary, nil
		}
		previous = r.State.Revision
		pending = "confirming final generation"
		if err := challenge(); err != nil {
			return "", err
		}
	}
}

// Failure is diagnostic only. A service that exited before the stability
// interval may still have written its final fixed reason codes.
func (s Store) Failure(id, version string) error {
	req, err := s.current()
	if err != nil || req.ID != id || req.Version != version {
		return nil
	}
	var r report
	if err := s.read("result-"+id+".json", &r); err != nil || r.ID != id || r.Version != version {
		return nil
	}
	_, _, err = r.State.evaluate()
	return err
}
