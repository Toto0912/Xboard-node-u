//go:build linux

package logpolicy

import (
	"errors"
	"github.com/cedar2025/xboard-node/internal/logfs"
	"os"
	"path/filepath"
	"testing"
)

func TestNodeLogTransactionIsolation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yml")
	replace := func(b []byte) {
		t.Helper()
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	first := []byte("version: first\n")
	second := []byte("version: second\n")
	replace(first)
	tx, err := Prepare(path, first)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if tx != nil {
			tx.Finish()
		}
	}()
	pending, err := CurrentTransaction(path)
	if err != nil || pending.Version == "" || pending.Committed {
		t.Fatal("pending status", err)
	}
	if _, err = Prepare(path, second); !errors.Is(err, logfs.ErrLocked) {
		t.Fatal("concurrent transaction", err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err = tx.Finish(); err != nil {
		t.Fatal(err)
	}
	tx = nil
	committed, err := CurrentTransaction(path)
	if err != nil || committed.Version != pending.Version || !committed.Committed {
		t.Fatal(err)
	}
	tx, err = Prepare(path, second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = CurrentTransaction(path); !errors.Is(err, logfs.ErrInvalid) {
		t.Fatal("pending receipt matched old file", err)
	}
	replace(second)
	tentative, err := CurrentTransaction(path)
	if err != nil || tentative.Committed || tentative.Version == pending.Version {
		t.Fatal("candidate reused", err)
	}
	replace(first)
	if err = tx.Finish(); err != nil {
		t.Fatal(err)
	}
	tx = nil
	if active, e := CurrentTransaction(path); e != nil || active != committed {
		t.Fatal("rollback did not restore prior receipt", e)
	}
	replace(second)
	if current, e := CurrentTransaction(path); e != nil || current.Version != "" {
		t.Fatal("ordinary YAML edit followed old activation", e)
	}
	t.Log("F3-01/07 lock=true pending_digest_checked=true commit=true rollback=restored later_yaml=independent")
}
