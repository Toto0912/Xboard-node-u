//go:build !linux

package logfs

import "os"

// Other platforms keep the original console and external file logger. Never
// silently claim exclusive management without the Linux ownership checks.
func Linked(os.FileInfo) bool                       { return false }
func Identity(*os.File) (ID, error)                 { return ID{}, ErrUnsupported }
func OpenDir(string, bool) (*Dir, error)            { return nil, ErrUnsupported }
func (*Dir) Verify() error                          { return ErrUnsupported }
func (*Dir) openSelf() (*os.File, error)            { return nil, ErrUnsupported }
func (*Dir) Stat(string) (ID, int64, error)         { return ID{}, 0, ErrUnsupported }
func (*Dir) Open(string, int) (*os.File, ID, error) { return nil, ID{}, ErrUnsupported }
func (*Dir) Lock(string) (*os.File, error)          { return nil, ErrUnsupported }
func (*Dir) rename(string, string, bool) error      { return ErrUnsupported }
func (*Dir) unlink(string) error                    { return ErrUnsupported }
