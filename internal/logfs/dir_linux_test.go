//go:build linux

package logfs

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestNodeLogPrivateAtomicStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "owner")
	d, err := OpenDir(path, true)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	name := "catalog.json"
	for _, bad := range []string{".", "..", "../catalog.json", "./catalog.json", "nested/name", "/invalid", "a\nb"} {
		if !errors.Is(d.Replace(bad, []byte("unsafe")), ErrUnsafe) {
			t.Fatal("invalid target accepted")
		}
	}
	old := []byte("original\n")
	newBody := []byte("replacement\n")
	if err = d.Replace(name, old); err != nil {
		t.Fatal(err)
	}
	oldFile, oldID, err := d.Open(name, os.O_RDONLY)
	if err != nil {
		t.Fatal(err)
	}
	defer oldFile.Close()
	if err = d.Replace(name, newBody); err != nil {
		t.Fatal(err)
	}
	id, size, err := d.Stat(name)
	if err != nil || id == oldID || size != int64(len(newBody)) {
		t.Fatal(id, size, err)
	}
	data := make([]byte, len(old))
	if _, err = oldFile.Read(data); err != nil || !bytes.Equal(data, old) {
		t.Fatal("torn previous snapshot", err)
	}
	if !errors.Is(d.Remove(name, oldID), ErrUnsafe) {
		t.Fatal("deleted replacement")
	}
	if _, err = d.Read(name, 1); !errors.Is(err, ErrInvalid) {
		t.Fatal("size cap missing", err)
	}
	if data, err = d.Read(name, 128); err != nil || !bytes.Equal(data, newBody) {
		t.Fatal("changed replacement", err)
	}
	if err = d.Replace("existing", old); err != nil {
		t.Fatal(err)
	}
	if err = d.Rename(name, "existing", id); !errors.Is(err, os.ErrExist) {
		t.Fatal("overwrote foreign file", err)
	}
	if data, err = d.Read("existing", 128); err != nil || !bytes.Equal(data, old) {
		t.Fatal("foreign content changed")
	}
	if err = d.Remove(name, id); err != nil {
		t.Fatal(err)
	}
	entries, err := d.List()
	if err != nil || len(entries) != 1 || entries[0] != "existing" {
		t.Fatal(err, entries)
	}
	t.Logf("F3-21/27 rename_noreplace=true old_fd_complete=true stale_removal_rejected=true foreign=%x", sha256.Sum256(data))
}
