// Package logfs confines service-owned logs and metadata to a private
// directory. Its errors are suitable for reporting by class, never by path.
package logfs

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var ErrUnsafe = errors.New("unsafe or replaced log file")
var ErrLocked = errors.New("log writer already active")
var ErrUnsupported = errors.New("managed logs require Linux")
var ErrInvalid = errors.New("invalid log metadata")

type ID struct {
	Dev uint64 `json:"device"`
	Ino uint64 `json:"inode"`
}
type Dir struct {
	file *os.File
	path string
	id   ID
}

func (d *Dir) Close() error { return d.file.Close() }
func Token(prefix string) string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}
func ValidToken(s, prefix string) bool {
	if !strings.HasPrefix(s, prefix) || len(s) != len(prefix)+32 {
		return false
	}
	_, err := hex.DecodeString(s[len(prefix):])
	return err == nil
}
func valid(name string) bool {
	return filepath.IsLocal(name) && filepath.Base(name) == name && name != "." && !strings.ContainsAny(name, "\x00\r\n")
}
func (d *Dir) List() ([]string, error) {
	if err := d.Verify(); err != nil {
		return nil, err
	}
	dir, err := d.openSelf()
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	return dir.Readdirnames(-1)
}
func (d *Dir) Read(name string, limit int64) ([]byte, error) {
	f, _, err := d.Open(name, os.O_RDONLY)
	// The catalog and receipts are atomically replaced, never appended.
	// On a busy filesystem both stat and the immediately repeated open can
	// observe the rename in progress (including a just-unlinked inode).
	// Reopen only these small snapshots with a bounded backoff. Each open
	// repeats the full directory, no-follow, owner, mode, link and ID checks.
	// Never retry an append, lock or segment open against a different ID.
	for attempt := 0; attempt < 8 && errors.Is(err, ErrUnsafe); attempt++ {
		if attempt != 0 {
			time.Sleep(125 * time.Microsecond << min(attempt-1, 5))
		}
		f, _, err = d.Open(name, os.O_RDONLY)
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(b)) > limit {
		return nil, ErrInvalid
	}
	return b, err
}
func (d *Dir) ReadJSON(name string, dst any) error {
	b, err := d.Read(name, 8<<20)
	if err != nil {
		return err
	}
	if json.Unmarshal(b, dst) != nil {
		return ErrInvalid
	}
	return nil
}
func (d *Dir) Atomic(name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) >= 8<<20 {
		return ErrInvalid
	}
	return d.Replace(name, append(b, '\n'))
}
func (d *Dir) Replace(name string, b []byte) error {
	if !valid(name) {
		return ErrUnsafe
	}
	old, _, err := d.Stat(name)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp := Token(".tmp-")
	f, id, err := d.Open(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	if err != nil {
		return err
	}
	defer func() {
		if d.Same(tmp, id) == nil {
			_ = d.unlink(tmp)
		}
	}()
	if n, werr := f.Write(b); werr != nil {
		err = werr
	} else if n != len(b) {
		err = io.ErrShortWrite
	} else {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if d.Same(tmp, id) != nil {
		return ErrUnsafe
	}
	if old.Ino != 0 && d.Same(name, old) != nil {
		return ErrUnsafe
	}
	if err = d.rename(tmp, name, old.Ino == 0); err != nil {
		return err
	}
	if d.Same(name, id) != nil {
		return ErrUnsafe
	}
	return d.file.Sync()
}
func (d *Dir) Same(name string, id ID) error {
	got, _, err := d.Stat(name)
	if err != nil {
		return err
	}
	if got != id || id.Ino == 0 {
		return ErrUnsafe
	}
	return nil
}
func (d *Dir) Rename(from, to string, id ID) error {
	if !valid(to) || d.Same(from, id) != nil {
		return ErrUnsafe
	}
	if err := d.rename(from, to, true); err != nil {
		return err
	}
	if err := d.Same(to, id); err != nil {
		_ = d.rename(to, from, true)
		return ErrUnsafe
	}
	return d.file.Sync()
}
func (d *Dir) Remove(name string, id ID) error {
	hold := Token(".retire-")
	if err := d.Rename(name, hold, id); err != nil {
		return err
	}
	if err := d.Same(hold, id); err != nil {
		return err
	}
	if err := d.unlink(hold); err != nil {
		_ = d.rename(hold, name, true)
		return err
	}
	return d.file.Sync()
}
