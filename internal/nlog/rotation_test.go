//go:build linux

package nlog

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/logfs"
	"github.com/cedar2025/xboard-node/internal/logpolicy"
	"github.com/cedar2025/xboard-node/internal/logqueue"
)

func rotation(mib int) logpolicy.Rotation {
	return logpolicy.Rotation{Mode: "internal", FileMiB: mib, Files: 3}
}
func logCheck(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func rawPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "private", "app.log")
}
func managedFile(t *testing.T, path string, p logpolicy.Rotation) *Rotator {
	t.Helper()
	r, err := OpenRotator(path, p, nil)
	logCheck(t, err)
	t.Cleanup(func() { drainFile(t, r) })
	return r
}
func drainFile(t *testing.T, r *Rotator) {
	t.Helper()
	logCheck(t, r.Close())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	logCheck(t, r.Wait(ctx))
	if s := r.Stats(); s.Pending() != 0 || !s.Balanced() {
		t.Fatal(s)
	}
}
func waitFile(t *testing.T, r *Rotator) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for r.Stats().Pending() != 0 {
		if time.Now().After(deadline) {
			t.Fatal(r.Stats())
		}
		time.Sleep(time.Millisecond)
	}
}
func writeLine(t *testing.T, r *Rotator, b []byte) {
	t.Helper()
	if !r.Submit(b, false) {
		t.Fatal(r.Stats())
	}
	waitFile(t, r)
}
func owned(t *testing.T, path string) ownership {
	t.Helper()
	_, meta := names(path)
	b, err := os.ReadFile(filepath.Join(filepath.Dir(path), meta))
	logCheck(t, err)
	var v ownership
	logCheck(t, json.Unmarshal(b, &v))
	return v
}
func rawRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	logCheck(t, err)
	return b
}

func exerciseBudget(t *testing.T, mib int) {
	t.Helper()
	path := rawPath(t)
	r := managedFile(t, path, rotation(mib))
	budget := mib * logpolicy.MiB
	expected := map[int][32]byte{}
	total := 0
	for cycle := 0; cycle < 7; cycle++ {
		h := sha256.New()
		appendLine := func(line []byte) {
			writeLine(t, r, line)
			_, _ = h.Write(line)
			total++
		}
		for j := 0; j < mib; j++ {
			n := recordLimit
			if j == mib-1 {
				n--
			}
			data := bytes.Repeat([]byte("x"), n)
			copy(data, fmt.Sprintf("行-%05d-%d ", total, cycle))
			data[n-1] = '\n'
			appendLine(data)
		}
		if s, err := os.Stat(path); err != nil || s.Size() != int64(budget-1) {
			t.Fatal(cycle, "one byte short", err)
		}
		appendLine([]byte("\n"))
		var digest [32]byte
		copy(digest[:], h.Sum(nil))
		expected[cycle] = digest
		report := owned(t, path)
		if int(report.High) != cycle || len(report.Archives) != min(cycle, 2) || report.Next != nil {
			t.Fatal(report)
		}
		var bytesOnDisk int
		for idx := max(cycle-2, 0); idx <= cycle; idx++ {
			name := path
			if idx < cycle {
				name = archiveName(path, uint64(idx+1))
			}
			data := rawRead(t, name)
			if len(data) != budget || sha256.Sum256(data) != expected[idx] {
				t.Fatal(cycle, idx, len(data))
			}
			bytesOnDisk += len(data)
		}
		if bytesOnDisk > 3*budget {
			t.Fatal(bytesOnDisk)
		}
		t.Logf("F3-26/36 mib=%d seq=%d archive_high=%d files=%d active=%d bytes=%d last_sha256=%x", mib, total, report.High, len(report.Archives)+1, budget, bytesOnDisk, digest)
	}
	if r.Submit(make([]byte, recordLimit+1), true) {
		t.Fatal("oversize accepted")
	}
	appendPayload := []byte("跨界整行\n")
	writeLine(t, r, appendPayload)
	if !bytes.Equal(rawRead(t, path), appendPayload) {
		t.Fatal("record split")
	}
	drainFile(t, r)
	if s := r.Stats(); s.Oversize != 1 || s.Dropped != 1 || int(s.Written) != total+1 || r.Evicted() != 5 || s.Partial != 0 {
		t.Fatal(s, r.Evicted())
	}
	t.Logf("F3-26 oversized=1 boundary=exact active_crossing=%d evicted_archives=%d stats=%+v", len(appendPayload), r.Evicted(), r.Stats())
}

func TestNodeLogManagedByteBoundary(t *testing.T) { exerciseBudget(t, 1) }
func TestLogRawDefault30MiB(t *testing.T)         { exerciseBudget(t, 10) }

func TestNodeLogExclusiveOwnership(t *testing.T) {
	p := rotation(1)
	foreign := filepath.Join(t.TempDir(), "untouched")
	noTouch := bytes.Repeat([]byte("Z"), 2<<20)
	logCheck(t, os.WriteFile(foreign, noTouch, 0600))
	for _, kind := range []string{"old", "hardlink", "symlink", "fifo", "directory", "parent", "alien-archive", "mode"} {
		path := rawPath(t)
		dir := filepath.Dir(path)
		if kind == "parent" {
			logCheck(t, os.Symlink(filepath.Dir(foreign), dir))
		} else {
			logCheck(t, os.Mkdir(dir, 0700))
		}
		switch kind {
		case "old":
			logCheck(t, os.WriteFile(path, noTouch, 0600))
		case "hardlink":
			logCheck(t, os.Link(foreign, path))
		case "symlink":
			logCheck(t, os.Symlink(foreign, path))
		case "fifo":
			logCheck(t, syscall.Mkfifo(path, 0600))
		case "directory":
			logCheck(t, os.Mkdir(path, 0700))
		case "mode":
			logCheck(t, os.Chmod(dir, 0755))
		case "alien-archive":
			logCheck(t, os.WriteFile(archiveName(path, 9), []byte("external"), 0600))
		}
		r, err := OpenRotator(path, p, nil)
		if err == nil {
			drainFile(t, r)
			t.Fatal("unexpected claim", kind)
		}
		if kind == "old" && !bytes.Equal(rawRead(t, path), noTouch) {
			t.Fatal("old file changed")
		}
		if kind == "hardlink" {
			logCheck(t, os.Remove(path))
		}
		t.Logf("F3-27 %s denied=%s", kind, logqueue.Class(err))
	}
	for _, v := range []string{"/etc/xboard-node/config.yml", "/etc/xboard-node/credentials.env", logpolicy.EventsDir + "/catalog.json", logpolicy.StateDir + "/bindings.json", "/var/log/xboard-node/node.log", "/var/log/xboard-node/error.log.1.gz", foreign, archiveName("app.log", 7), ".app.xb-log.json"} {
		if _, _, _, err := ResolveRotation(v, p, []string{foreign}); !errors.Is(err, ErrConflict) {
			t.Fatal("unsafe name accepted", v)
		}
	}
	path := rawPath(t)
	r := managedFile(t, path, p)
	writeLine(t, r, []byte("original\n"))
	mode, err := os.Stat(path)
	logCheck(t, err)
	dir, err := os.Stat(filepath.Dir(path))
	logCheck(t, err)
	if mode.Mode().Perm() != 0600 || dir.Mode().Perm() != 0700 {
		t.Fatal(mode.Mode(), dir.Mode())
	}
	if _, err = OpenRotator(path, p, nil); !errors.Is(err, logfs.ErrLocked) {
		t.Fatal(err)
	}
	if _, _, _, err := ResolveRotation(path, logpolicy.Rotation{Mode: "external"}, nil); !errors.Is(err, ErrConflict) {
		t.Fatal("dual ownership")
	}
	logCheck(t, os.Rename(path, path+".orig"))
	logCheck(t, os.WriteFile(path, []byte("replacement"), 0600))
	if !r.Submit([]byte("unsafe append\n"), false) {
		t.Fatal("not submitted")
	}
	drainFile(t, r)
	if r.Stats().Dropped != 1 || string(rawRead(t, path)) != "replacement" || string(rawRead(t, path+".orig")) != "original\n" || !bytes.Equal(noTouch, rawRead(t, foreign)) {
		t.Fatal(r.Stats())
	}
	t.Logf("F3-27 replaced_inode=true second_writer=locked unsafe_writes=0 permissions=0700/0600 foreign_sha256=%x", sha256.Sum256(noTouch))
}

func TestNodeLogRecoveryAfterInterruptedRename(t *testing.T) {
	payload := bytes.Repeat([]byte("R"), recordLimit)
	for _, point := range []string{"before-rename", "after-rename", "after-create", "before-manifest"} {
		t.Run(point, func(t *testing.T) {
			path := rawPath(t)
			r := newRotator(path, rotation(1), nil)
			logCheck(t, r.open())
			c := (*fileConsumer)(r)
			logCheck(t, c.Write(&rawLine{b: payload}))
			barrier := errors.New("simulated power loss")
			r.hook = func(name string) error {
				if name == point {
					return barrier
				}
				return nil
			}
			if err := c.Write(&rawLine{b: []byte("will retry")}); !errors.Is(err, barrier) {
				t.Fatal(err)
			}
			r.release()
			if owned(t, path).Next == nil {
				t.Fatal("no durable transition")
			}
			r = managedFile(t, path, rotation(1))
			writeLine(t, r, []byte("next\n"))
			drainFile(t, r)
			for i := 0; i < 4; i++ {
				drainFile(t, managedFile(t, path, rotation(1)))
			}
			meta := owned(t, path)
			if meta.Next != nil || meta.High != 1 || len(meta.Archives) != 1 || !bytes.Equal(rawRead(t, archiveName(path, 1)), payload) || string(rawRead(t, path)) != "next\n" {
				t.Fatal(meta)
			}
			t.Logf("F3-28 point=%s archives=%d high=%d empty_restarts=4 active=%d", point, len(meta.Archives), meta.High, len(rawRead(t, path)))
		})
	}
}

func TestNodeLogShrinkAndCorruptManifest(t *testing.T) {
	path := rawPath(t)
	r := managedFile(t, path, rotation(2))
	payload := bytes.Repeat([]byte("x"), recordLimit)
	writeLine(t, r, payload)
	writeLine(t, r, payload)
	if err := r.Update(t.Context(), rotation(1)); !errors.Is(err, ErrBudget) {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		writeLine(t, r, payload)
	}
	if err := r.Update(t.Context(), rotation(1)); !errors.Is(err, ErrBudget) {
		t.Fatal(err)
	}
	if p := r.policy.Load(); p.FileMiB != 2 || p.Files != 3 {
		t.Fatal(p)
	}
	p := rotation(2)
	p.Files = 2
	logCheck(t, r.Update(t.Context(), p))
	drainFile(t, r)
	if m := owned(t, path); m.High != 2 || len(m.Archives) != 1 || m.Archives[0].Number != 2 {
		t.Fatal(m)
	}
	before := sha256.Sum256(rawRead(t, path))
	_, meta := names(path)
	logCheck(t, os.WriteFile(filepath.Join(filepath.Dir(path), meta), []byte("broken"), 0600))
	if r, err := OpenRotator(path, p, nil); err == nil {
		drainFile(t, r)
		t.Fatal("cannot prove owner")
	}
	if sha256.Sum256(rawRead(t, path)) != before {
		t.Fatal("damaged owner changed active")
	}
	t.Logf("F3-28 shrink_active=denied shrink_archive=denied files=2 seq=2 corrupt_owner=untouched sha256=%x", before)
}

func TestNodeLogRawFailureOffsetsAndRetry(t *testing.T) {
	for _, kind := range []string{"short", "readonly", "full", "rename", "remove", "partial"} {
		t.Run(kind, func(t *testing.T) {
			path := rawPath(t)
			p := rotation(1)
			p.Files = 2
			r := newRotator(path, p, nil)
			logCheck(t, r.open())
			defer r.release()
			consumer := (*fileConsumer)(r)
			if kind == "remove" || kind == "rename" {
				fill := bytes.Repeat([]byte("x"), recordLimit)
				logCheck(t, consumer.Write(&rawLine{b: fill}))
				if kind == "remove" {
					logCheck(t, consumer.Write(&rawLine{b: fill}))
				}
			}
			want := []byte("01234567890123456789\n")
			record := &rawLine{b: want}
			switch kind {
			case "short", "partial":
				r.write = func(b []byte) (int, error) {
					if len(b) < len(want) {
						return 0, io.ErrShortWrite
					}
					n, err := r.file.Write(b[:5])
					if err != nil {
						return n, err
					}
					return n, syscall.ENOSPC
				}
			case "readonly", "full", "rename", "remove":
				r.hook = func(name string) error {
					if name == "write" && kind == "readonly" {
						return syscall.EROFS
					}
					if name == "write" && kind == "full" {
						return syscall.ENOSPC
					}
					if name == "before-rename" && kind == "rename" || name == "remove" && kind == "remove" {
						return syscall.EACCES
					}
					return nil
				}
			}
			err := consumer.Write(record)
			if err == nil {
				t.Fatal("missed fault")
			}
			off := record.offset
			if (kind == "short" || kind == "partial") != (off == 5) {
				t.Fatal(kind, off)
			}
			if kind == "partial" {
				logCheck(t, os.Rename(path, path+".old"))
				logCheck(t, os.WriteFile(path, []byte("foreign"), 0600))
				if err = consumer.Write(record); !errors.Is(err, logqueue.ErrPartial) || string(rawRead(t, path)) != "foreign" {
					t.Fatal(err)
				}
				t.Log("F3-29 partial offset=5 replaced file refused")
				return
			}
			r.write = nil
			r.hook = nil
			logCheck(t, consumer.Write(record))
			if !bytes.Equal(rawRead(t, path), want) {
				t.Fatal("whole record replay")
			}
			t.Logf("F3-29 fault=%s class=%s offset=%d complete_bytes=%d no_duplicates=true", kind, logqueue.Class(err), off, len(want))
		})
	}
}

func TestNodeLogOutputSwitchAndAbort(t *testing.T) {
	var o Outputs
	previous := rawPath(t)
	next := rawPath(t)
	defer Init(io.Discard, slog.LevelInfo, false)
	_, err := o.Configure(previous, slog.LevelInfo, rotation(1), nil)
	logCheck(t, err)
	r := o.current.Load()
	Core().Info("old")
	_, err = o.Configure(previous, slog.LevelInfo, rotation(1), nil)
	logCheck(t, err)
	if o.current.Load() != r {
		t.Fatal("duplicate writer")
	}
	_, err = o.Stage(next, slog.LevelWarn, rotation(1), nil)
	logCheck(t, err)
	Core().Info("during drain")
	o.Publish()
	Core().Info("hidden")
	Core().Warn("after publish")
	_, err = o.Configure("/var/log/xboard-node/error.log", slog.LevelInfo, rotation(1), nil)
	if !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	Core().Warn("after refusal")
	o.Close()
	if o.Wait(t.Context()) != 0 {
		t.Fatal("not drained")
	}
	if old := string(rawRead(t, previous)); strings.Count(old, "\n") != 2 || !strings.Contains(old, "during drain") {
		t.Fatal("bad previous target")
	}
	if current := string(rawRead(t, next)); strings.Count(current, "\n") != 2 || !strings.Contains(current, "after publish") || !strings.Contains(current, "after refusal") {
		t.Fatal("wrong new target")
	}
	if _, mode, notice, e := ResolveRotation(previous, logpolicy.Rotation{Mode: "auto"}, nil); e != nil || mode != "internal" || notice != nil {
		t.Fatal(mode, notice, e)
	}
	file := filepath.Join(t.TempDir(), "original.log")
	logCheck(t, os.WriteFile(file, []byte("user\n"), 0600))
	if _, mode, notice, e := ResolveRotation(file, logpolicy.Rotation{Mode: "auto"}, nil); e != nil || mode != "compatible" || !errors.Is(notice, ErrUnconfirmed) {
		t.Fatal(mode, notice, e)
	}
	_, err = o.Configure(file, slog.LevelInfo, logpolicy.Rotation{Mode: "external"}, nil)
	logCheck(t, err)
	Core().Info("external")
	if o.current.Load() != nil {
		t.Fatal("worker in external mode")
	}
	for _, stream := range []string{"stdout", "stderr", ""} {
		_, err = o.Configure(stream, slog.LevelInfo, rotation(1), nil)
		logCheck(t, err)
		if o.current.Load() != nil {
			t.Fatal("worker on standard output")
		}
	}
	o.Close()
	if got := string(rawRead(t, file)); !strings.HasPrefix(got, "user\n") || !strings.Contains(got, "external") {
		t.Fatal("legacy content")
	}
	t.Log("F3-22/25/28/30 same_path=one target_before=2 target_after=2 legacy=warned external_tasks=0 stream_tasks=0")
}

func TestNodeLogRawAliasesCannotCrossChannels(t *testing.T) {
	d := t.TempDir()
	real := filepath.Join(d, "owner")
	logCheck(t, os.Mkdir(real, 0700))
	target := filepath.Join(real, "private")
	logCheck(t, os.WriteFile(target, []byte("preserve"), 0600))
	logCheck(t, os.Link(target, filepath.Join(d, "hard")))
	logCheck(t, os.Symlink(target, filepath.Join(d, "sym")))
	logCheck(t, os.Symlink(real, filepath.Join(d, "dir")))
	for _, mode := range []string{"auto", "external", "internal"} {
		p := rotation(1)
		p.Mode = mode
		for _, tail := range []string{"sym", "hard", "dir/absent", "dir/missing/also-absent"} {
			if _, _, _, err := ResolveRotation(filepath.Join(d, tail), p, nil); !errors.Is(err, ErrConflict) {
				t.Fatal(mode, tail)
			}
		}
	}
	if string(rawRead(t, target)) != "preserve" {
		t.Fatal("cross-channel write")
	}
	t.Logf("F3-21/27/30 hard-link and alias conflict denied in 3 modes, untouched=true")
}
