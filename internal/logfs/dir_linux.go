package logfs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Linked also protects a legacy file from aliasing a different owner's
// active file, control state, or an event segment via a second name.
func Linked(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode().IsRegular() && st.Nlink > 1
}
func Identity(f *os.File) (ID, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return ID{}, err
	}
	if err := regular(st); err != nil {
		return ID{}, err
	}
	return ID{uint64(st.Dev), st.Ino}, nil
}
func regular(st unix.Stat_t) error {
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Geteuid()) || st.Mode&07777 != 0600 || st.Nlink != 1 {
		return ErrUnsafe
	}
	return nil
}

// Walk each parent without following links. Sticky system temporary
// directories are safe only as ancestors of a private owned directory.
func OpenDir(path string, create bool) (*Dir, error) {
	abs, err := filepath.Abs(path)
	if err != nil || abs == "/" || path == "" {
		return nil, ErrUnsafe
	}
	parts := strings.Split(abs[1:], "/")
	const pathFlags = unix.O_DIRECTORY | unix.O_PATH | unix.O_CLOEXEC | unix.O_NOFOLLOW
	fd, err := unix.Open("/", pathFlags, 0)
	if err != nil {
		return nil, err
	}
	defer func() {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
	}()
	var st unix.Stat_t
	for i, part := range parts {
		// Only traversal is required for ancestors. An execute-only
		// parent need not grant the service permission to list siblings.
		flags := pathFlags
		if i == len(parts)-1 {
			flags = unix.O_DIRECTORY | unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW
		}
		next, e := unix.Openat(fd, part, flags, 0)
		if errors.Is(e, unix.ENOENT) && create {
			if e = unix.Mkdirat(fd, part, 0700); e != nil && !errors.Is(e, unix.EEXIST) {
				return nil, e
			}
			next, e = unix.Openat(fd, part, flags, 0)
		}
		if errors.Is(e, unix.ELOOP) || errors.Is(e, unix.ENOTDIR) {
			return nil, ErrUnsafe
		}
		if e != nil {
			return nil, e
		}
		_ = unix.Close(fd)
		fd = next
		if e = unix.Fstat(fd, &st); e != nil {
			return nil, e
		}
		owned := st.Uid == uint32(os.Geteuid())
		if !owned && st.Uid != 0 || st.Mode&0022 != 0 && st.Mode&unix.S_ISVTX == 0 {
			return nil, ErrUnsafe
		}
		if i == len(parts)-1 && (!owned || st.Mode&07777 != 0700) {
			return nil, ErrUnsafe
		}
	}
	d := &Dir{os.NewFile(uintptr(fd), abs), abs, ID{uint64(st.Dev), st.Ino}}
	fd = -1
	return d, nil
}
func (d *Dir) Verify() error {
	info, err := os.Lstat(d.path)
	if err != nil {
		return err
	}
	st := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || st.Mode&07777 != 0700 || st.Uid != uint32(os.Geteuid()) || (ID{uint64(st.Dev), st.Ino}) != d.id {
		return ErrUnsafe
	}
	return nil
}
func (d *Dir) openSelf() (*os.File, error) {
	fd, err := unix.Openat(int(d.file.Fd()), ".", unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), d.path), nil
}
func (d *Dir) Stat(name string) (ID, int64, error) {
	if !valid(name) {
		return ID{}, 0, ErrUnsafe
	}
	if err := d.Verify(); err != nil {
		return ID{}, 0, err
	}
	var st unix.Stat_t
	if err := unix.Fstatat(int(d.file.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return ID{}, 0, err
	}
	if err := regular(st); err != nil {
		return ID{}, 0, err
	}
	return ID{uint64(st.Dev), st.Ino}, st.Size, nil
}
func (d *Dir) Open(name string, flags int) (*os.File, ID, error) {
	if !valid(name) || flags&os.O_TRUNC != 0 {
		return nil, ID{}, ErrUnsafe
	}
	before, _, err := d.Stat(name)
	if err != nil {
		if !errors.Is(err, unix.ENOENT) || flags&os.O_CREATE == 0 {
			return nil, ID{}, err
		}
		flags |= os.O_EXCL
	}
	fd, err := unix.Openat(int(d.file.Fd()), name, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, ID{}, err
	}
	f := os.NewFile(uintptr(fd), filepath.Join(d.path, name))
	id, err := Identity(f)
	if err != nil || before.Ino != 0 && before != id || d.Same(name, id) != nil {
		_ = f.Close()
		return nil, ID{}, ErrUnsafe
	}
	return f, id, nil
}
func (d *Dir) Lock(name string) (*os.File, error) {
	f, id, err := d.Open(name, os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, err
	}
	if unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil || d.Same(name, id) != nil {
		_ = f.Close()
		return nil, ErrLocked
	}
	return f, nil
}
func (d *Dir) rename(from, to string, noreplace bool) error {
	fd := int(d.file.Fd())
	if noreplace {
		return unix.Renameat2(fd, from, fd, to, unix.RENAME_NOREPLACE)
	}
	return unix.Renameat(fd, from, fd, to)
}
func (d *Dir) unlink(name string) error { return unix.Unlinkat(int(d.file.Fd()), name, 0) }
