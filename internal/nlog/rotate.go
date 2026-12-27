package nlog

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cedar2025/xboard-node/internal/logfs"
	"github.com/cedar2025/xboard-node/internal/logpolicy"
	"github.com/cedar2025/xboard-node/internal/logqueue"
)

var ErrBudget = errors.New("log_file_rotation.file_mib is too small for an existing file")
var ErrOwnership = errors.New("log.output requires a new private file or a verified owner")
var ErrConflict = errors.New("log.output conflicts with a protected or managed path")
var ErrUnconfirmed = errors.New("未确认轮转，文件可能持续增长")

const recordLimit = logpolicy.MiB

type archive struct {
	Number uint64   `json:"number"`
	ID     logfs.ID `json:"id"`
}
type transition struct {
	Staged string   `json:"staged"`
	NewID  logfs.ID `json:"new_id"`
}
type ownership struct {
	Schema   int         `json:"schema"`
	Active   logfs.ID    `json:"active"`
	High     uint64      `json:"high"`
	Archives []archive   `json:"archives"`
	Next     *transition `json:"next,omitempty"`
	Trimming bool        `json:"trimming,omitempty"`
}
type rawLine struct {
	b        []byte
	offset   int
	position int64
}

func (r *rawLine) Incomplete() bool { return r.offset != 0 }

type rotationRequest struct {
	policy logpolicy.Rotation
	done   chan error
	state  atomic.Int32
}
type Rotator struct {
	q                *logqueue.Queue[rawLine]
	path, base, meta string
	policy           atomic.Pointer[logpolicy.Rotation]
	commands         chan *rotationRequest
	dir              *logfs.Dir
	lock, file       *os.File
	owner            ownership
	size             int64
	evicted          atomic.Uint64
	hook             func(string) error
	write            func([]byte) (int, error)
}

func names(path string) (string, string) {
	base := filepath.Base(path)
	return base, "." + base + ".xb-log.json"
}
func archiveName(base string, n uint64) string { return fmt.Sprintf("%s.%020d", base, n) }
func reservedArchive(name string) bool {
	if len(name) < 22 {
		return false
	}
	suffix := name[len(name)-21:]
	if suffix[0] != '.' {
		return false
	}
	_, err := strconv.ParseUint(suffix[1:], 10, 64)
	return err == nil
}

// ResolveRotation returns a canonical path and the exclusive owner. Its
// notice is separate from a configuration error. Never claim an old file
// solely because it happens to be in a default log directory.
func ResolveRotation(path string, policy logpolicy.Rotation, protected []string) (string, string, error, error) {
	if path == "" || path == "stdout" || path == "stderr" {
		return path, "stream", nil, nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", "", nil, ErrConflict
	}
	// Do not allow a legacy or externally rotated output to append to
	// another log channel through a directory alias. Internal paths must
	// also pass the no-follow walk in logfs before any creation.
	probe := abs
	for {
		info, e := os.Lstat(probe)
		if e == nil {
			if probe == abs && (info.Mode()&os.ModeSymlink != 0 || logfs.Linked(info)) {
				return "", "", nil, ErrConflict
			}
			if dest, e := filepath.EvalSymlinks(probe); e != nil || dest != probe {
				return "", "", nil, ErrConflict
			}
			break
		}
		if !errors.Is(e, os.ErrNotExist) || probe == filepath.Dir(probe) {
			break
		}
		probe = filepath.Dir(probe)
	}
	parent := filepath.Dir(abs)
	base, meta := names(abs)
	forbidden := append([]string{logpolicy.EventsDir, logpolicy.StateDir, "/etc/xboard-node/credentials.env", "/etc/xboard-node/install-meta.json", "/etc/xboard-node/config", "/etc/xboard-node/config.yml"}, protected...)
	info, statErr := os.Lstat(abs)
	for _, p := range forbidden {
		if p == "" {
			continue
		}
		p, _ = filepath.Abs(p)
		if p == abs || strings.HasPrefix(abs, p+string(os.PathSeparator)) {
			return "", "", nil, ErrConflict
		}
		if info != nil {
			if f, e := os.Stat(p); e == nil && os.SameFile(info, f) {
				return "", "", nil, ErrConflict
			}
		}
	}
	if parent == "/var/log/xboard-node" && (base == "node.log" || base == "error.log" || strings.HasPrefix(base, "node.log.") || strings.HasPrefix(base, "error.log.")) {
		return "", "", nil, ErrConflict
	}
	if strings.Contains(base, ".xb-log.") || reservedArchive(base) || strings.ContainsAny(base, "\x00\r\n") {
		return "", "", nil, ErrConflict
	}
	_, me := os.Lstat(filepath.Join(parent, meta))
	owned := !errors.Is(me, os.ErrNotExist)
	dedicated := parent == "/var/log/xboard-node/app" || parent == "/etc/xboard-node/data/logs"
	switch policy.Mode {
	case "external":
		if owned {
			return "", "", nil, ErrConflict
		}
		return abs, "external", nil, nil
	case "internal":
		return abs, "internal", nil, nil
	case "auto", "":
		if owned || dedicated && errors.Is(statErr, os.ErrNotExist) {
			return abs, "internal", nil, nil
		}
		return abs, "compatible", ErrUnconfirmed, nil
	}
	return "", "", nil, ErrConflict
}

func newRotator(path string, p logpolicy.Rotation, a *logqueue.Alerts) *Rotator {
	base, meta := names(path)
	r := &Rotator{path: path, base: base, meta: meta, commands: make(chan *rotationRequest, 1)}
	r.q = logqueue.New[rawLine]("application", 1024, 4*logpolicy.MiB, recordLimit, a)
	r.policy.Store(&p)
	return r
}

func OpenRotator(path string, p logpolicy.Rotation, a *logqueue.Alerts) (*Rotator, error) {
	r := newRotator(path, p, a)
	if err := r.open(); err != nil {
		r.release()
		if errors.Is(err, logfs.ErrUnsafe) || errors.Is(err, logfs.ErrInvalid) || errors.Is(err, logfs.ErrLocked) || errors.Is(err, ErrBudget) || errors.Is(err, ErrOwnership) || errors.Is(err, os.ErrExist) {
			return nil, err
		}
		// A transient device failure has a bounded destination of its own.
		// Never redirect private application text to a console.
		r.q.Fault(err)
	}
	go r.q.Run((*fileConsumer)(r))
	return r, nil
}
func (r *Rotator) point(name string) error {
	if r.hook != nil {
		return r.hook(name)
	}
	return nil
}
func (r *Rotator) open() error {
	d, err := logfs.OpenDir(filepath.Dir(r.path), true)
	if err != nil {
		return err
	}
	r.dir = d
	r.lock, err = d.Lock("." + r.base + ".xb-log.lock")
	if err != nil {
		return err
	}
	if err = r.readOwner(); err != nil {
		return err
	}
	return r.attach()
}

func (r *Rotator) readOwner() error {
	var o ownership
	err := r.dir.ReadJSON(r.meta, &o)
	if errors.Is(err, os.ErrNotExist) {
		if _, _, e := r.dir.Stat(r.base); !errors.Is(e, os.ErrNotExist) {
			return ErrOwnership
		}
		r.owner = ownership{Schema: 1}
		if err = r.verifyList(); err != nil {
			return err
		}
		return r.stage()
	}
	if err != nil {
		return err
	}
	if o.Schema != 1 || len(o.Archives) > 15 || o.Active.Ino == 0 && o.Next == nil {
		return logfs.ErrInvalid
	}
	var last uint64
	for _, a := range o.Archives {
		if a.Number <= last || a.Number > o.High || a.ID.Ino == 0 {
			return logfs.ErrInvalid
		}
		last = a.Number
	}
	r.owner = o
	if o.Trimming {
		if len(o.Archives) == 0 || o.Next != nil {
			return logfs.ErrInvalid
		}
		if err = r.finishTrim(); err != nil {
			return err
		}
	}
	if o.Next != nil {
		if err = r.finishTransition(); err != nil {
			return err
		}
	}
	return r.verifyList()
}
func (r *Rotator) verifyList() error {
	known := map[string]bool{}
	for _, a := range r.owner.Archives {
		name := archiveName(r.base, a.Number)
		if err := r.dir.Same(name, a.ID); err != nil {
			return ErrOwnership
		}
		known[name] = true
	}
	names, err := r.dir.List()
	if err != nil {
		return err
	}
	for _, name := range names {
		if len(name) == len(r.base)+21 && strings.HasPrefix(name, r.base+".") && reservedArchive(name) && !known[name] {
			return ErrOwnership
		}
	}
	return nil
}
func (r *Rotator) attach() error {
	f, id, err := r.dir.Open(r.base, os.O_APPEND|os.O_WRONLY)
	if err != nil {
		return err
	}
	if id != r.owner.Active {
		f.Close()
		return ErrOwnership
	}
	r.file = f
	info, err := f.Stat()
	if err != nil {
		return err
	}
	r.size = info.Size()
	return r.resize(*r.policy.Load())
}
func (r *Rotator) checkResize(p logpolicy.Rotation) error {
	if r.file == nil || r.owner.Next != nil || r.owner.Trimming {
		return ErrOwnership
	}
	if err := r.verifyList(); err != nil {
		return err
	}
	budget := int64(p.FileMiB) * logpolicy.MiB
	if err := r.verifyActive(); err != nil {
		return err
	}
	if r.size > budget {
		return ErrBudget
	}
	for _, a := range r.owner.Archives {
		id, n, err := r.dir.Stat(archiveName(r.base, a.Number))
		if err != nil || id != a.ID {
			return ErrOwnership
		}
		if n > budget {
			return ErrBudget
		}
	}
	return nil
}
func (r *Rotator) resize(p logpolicy.Rotation) error {
	if err := r.checkResize(p); err != nil {
		return err
	}
	if err := r.trim(p.Files - 1); err != nil {
		return err
	}
	r.policy.Store(&p)
	return nil
}
func (r *Rotator) verifyActive() error {
	id, size, err := r.dir.Stat(r.base)
	if err != nil || r.file == nil || id != r.owner.Active || size != r.size {
		return ErrOwnership
	}
	if id, err = logfs.Identity(r.file); err != nil || id != r.owner.Active {
		return ErrOwnership
	}
	return nil
}
func (r *Rotator) trim(limit int) error {
	for len(r.owner.Archives) > limit {
		r.owner.Trimming = true
		if err := r.dir.Atomic(r.meta, r.owner); err != nil {
			return err
		}
		if err := r.finishTrim(); err != nil {
			return err
		}
	}
	return nil
}
func (r *Rotator) finishTrim() error {
	old := r.owner.Archives[0]
	name := archiveName(r.base, old.Number)
	if err := r.point("remove"); err != nil {
		return err
	}
	if err := r.dir.Same(name, old.ID); err == nil {
		if err = r.dir.Remove(name, old.ID); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return ErrOwnership
	}
	r.owner.Archives = r.owner.Archives[1:]
	r.owner.Trimming = false
	r.evicted.Add(1)
	return r.dir.Atomic(r.meta, r.owner)
}

// Persist the identity of the empty successor before moving either name.
// Recovery can distinguish all three states even if rename succeeded but
// recording the new active inode did not.
func (r *Rotator) stage() error {
	if r.owner.High == ^uint64(0) {
		return logfs.ErrInvalid
	}
	temp := logfs.Token(".xb-log.stage-")
	if err := r.point("create"); err != nil {
		return err
	}
	f, id, err := r.dir.Open(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	if err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	r.owner.Next = &transition{Staged: temp, NewID: id}
	if err = r.dir.Atomic(r.meta, r.owner); err != nil {
		// An atomic replace followed by a failed sync is ambiguous. Leave
		// the empty staged inode intact if the receipt might be visible.
		var disk ownership
		if e := r.dir.ReadJSON(r.meta, &disk); e == nil && disk.Next == nil {
			_ = r.dir.Remove(temp, id)
		}
		return err
	}
	return r.finishTransition()
}
func (r *Rotator) finishTransition() error {
	next := r.owner.Next
	if !logfs.ValidToken(next.Staged, ".xb-log.stage-") || next.NewID.Ino == 0 {
		return logfs.ErrInvalid
	}
	if r.owner.Active.Ino != 0 {
		seq := r.owner.High + 1
		name := archiveName(r.base, seq)
		if err := r.dir.Same(name, r.owner.Active); errors.Is(err, os.ErrNotExist) {
			if err = r.point("before-rename"); err != nil {
				return err
			}
			if err = r.dir.Rename(r.base, name, r.owner.Active); err != nil {
				return err
			}
			if err = r.point("after-rename"); err != nil {
				return err
			}
		} else if err != nil {
			return ErrOwnership
		}
		r.owner.Archives = append(r.owner.Archives, archive{seq, r.owner.Active})
		r.owner.High = seq
	}
	if err := r.dir.Same(r.base, next.NewID); errors.Is(err, os.ErrNotExist) {
		if err = r.dir.Rename(next.Staged, r.base, next.NewID); err != nil {
			return err
		}
		if err = r.point("after-create"); err != nil {
			return err
		}
	} else if err != nil {
		return ErrOwnership
	}
	r.owner.Active = next.NewID
	r.owner.Next = nil
	if err := r.point("before-manifest"); err != nil {
		return err
	}
	return r.dir.Atomic(r.meta, r.owner)
}
func (r *Rotator) rotate() error {
	if err := r.verifyActive(); err != nil {
		return err
	}
	if err := r.verifyList(); err != nil {
		return err
	}
	if err := r.trim(r.policy.Load().Files - 2); err != nil {
		return err
	}
	if err := r.closeActive(); err != nil {
		return err
	}
	if err := r.stage(); err != nil {
		return err
	}
	return r.attach()
}
func (r *Rotator) closeActive() error {
	if r.file == nil {
		return nil
	}
	f := r.file
	r.file = nil
	return errors.Join(f.Sync(), f.Close())
}
func (r *Rotator) release() {
	if err := r.closeActive(); err != nil {
		r.q.Fault(err)
	}
	if r.lock != nil {
		_ = r.lock.Close()
		r.lock = nil
	}
	if r.dir != nil {
		_ = r.dir.Close()
		r.dir = nil
	}
}
func (r *Rotator) Submit(b []byte, high bool) bool {
	if len(b) > recordLimit {
		return r.q.Try(rawLine{}, len(b), high)
	}
	return r.q.Try(rawLine{b: append([]byte(nil), b...)}, len(b), high)
}
func (r *Rotator) Write(b []byte) (int, error) {
	if !r.Submit(b, false) {
		return 0, io.ErrShortWrite
	}
	return len(b), nil
}
func (r *Rotator) Stats() logqueue.Stats          { return r.q.Stats() }
func (r *Rotator) Evicted() uint64                { return r.evicted.Load() }
func (r *Rotator) Close() error                   { r.q.Close(); return nil }
func (r *Rotator) Wait(ctx context.Context) error { return r.q.Wait(ctx) }
func (r *Rotator) Update(ctx context.Context, p logpolicy.Rotation) error {
	if p == *r.policy.Load() {
		return nil
	}
	req := &rotationRequest{policy: p, done: make(chan error, 1)}
	select {
	case r.commands <- req:
	case <-r.q.Done():
		return os.ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-req.done:
		return err
	case <-r.q.Done():
		return os.ErrClosed
	case <-ctx.Done():
		if req.state.CompareAndSwap(0, 2) {
			return ctx.Err()
		}
		// The worker already committed. No file operation between that
		// decision and the buffered acknowledgement can hold us here.
		return <-req.done
	}
}

type fileConsumer Rotator

func (w *fileConsumer) Tick(time.Time) {
	select {
	case req := <-w.commands:
		r := (*Rotator)(w)
		if req.state.Load() != 0 {
			return
		}
		err := r.checkResize(req.policy)
		if !req.state.CompareAndSwap(0, 1) {
			return
		}
		if err == nil {
			r.policy.Store(&req.policy)
		}
		req.done <- err
		if err == nil {
			// Serialize deletion with file writes. A failed trim leaves
			// the durable intent for the next write/restart to recover.
			if err = r.trim(req.policy.Files - 1); err != nil {
				r.q.Fault(err)
			}
		}
	default:
	}
}
func (w *fileConsumer) Finish() { (*Rotator)(w).release() }
func (w *fileConsumer) Write(v *rawLine) error {
	r := (*Rotator)(w)
	if r.dir == nil {
		if err := r.open(); err != nil {
			r.release()
			return err
		}
	}
	if r.file == nil || r.owner.Next != nil || r.owner.Trimming {
		if err := r.closeActive(); err != nil {
			return err
		}
		if err := r.readOwner(); err != nil {
			return err
		}
		if err := r.attach(); err != nil {
			return err
		}
	}
	if err := r.verifyActive(); err != nil {
		if v.offset != 0 {
			return logqueue.ErrPartial
		}
		return err
	}
	if v.offset == 0 {
		if r.size+int64(len(v.b)) > int64(r.policy.Load().FileMiB)*logpolicy.MiB {
			if err := r.rotate(); err != nil {
				return err
			}
		}
		v.position = r.size
	}
	if r.size != v.position+int64(v.offset) {
		return logqueue.ErrPartial
	}
	if err := r.point("write"); err != nil {
		return err
	}
	write := r.file.Write
	if r.write != nil {
		write = r.write
	}
	for v.offset < len(v.b) {
		n, err := write(v.b[v.offset:])
		if n < 0 || n > len(v.b)-v.offset {
			return logqueue.ErrPartial
		}
		r.size += int64(n)
		v.offset += n
		if v.offset == len(v.b) {
			return nil
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
