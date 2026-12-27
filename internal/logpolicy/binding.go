package logpolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/cedar2025/xboard-node/internal/logfs"
)

// Transaction is a service activation receipt, separate from the daemon's
// catalog. Matching the config digest prevents a pending process from
// publishing a candidate during a rollback.
type Transaction struct {
	Version   string `json:"version"`
	Digest    string `json:"digest"`
	Committed bool   `json:"committed"`
}

func digest(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }
func txDir(path string) string {
	return filepath.Join(filepath.Dir(path), ".xbctl-log-"+digest([]byte(filepath.Base(path)))[:12])
}

const receipt = "activation.json"

func ReadTransaction(path string) (Transaction, error) {
	var tx Transaction
	if path == "" {
		return tx, nil
	}
	dir, err := logfs.OpenDir(txDir(path), false)
	if errors.Is(err, os.ErrNotExist) {
		return tx, nil
	}
	if err != nil {
		return tx, err
	}
	defer dir.Close()
	if err = dir.ReadJSON(receipt, &tx); errors.Is(err, os.ErrNotExist) {
		return Transaction{}, nil
	}
	if err != nil || !logfs.ValidToken(tx.Version, "tx-") || len(tx.Digest) != 64 {
		return Transaction{}, logfs.ErrInvalid
	}
	return tx, nil
}

func CurrentTransaction(path string) (Transaction, error) {
	tx, err := ReadTransaction(path)
	if err != nil || tx.Version == "" {
		return tx, err
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return Transaction{}, err
	}
	// A later ordinary YAML edit does not re-use an old pending candidate.
	if tx.Digest != digest(body) {
		if !tx.Committed {
			return Transaction{}, logfs.ErrInvalid
		}
		return Transaction{}, nil
	}
	return tx, nil
}

type Change struct {
	dir       *logfs.Dir
	lock      *os.File
	old       []byte
	next      Transaction
	committed bool
}

func Prepare(path string, candidate []byte) (*Change, error) {
	d, err := logfs.OpenDir(txDir(path), true)
	if err != nil {
		return nil, err
	}
	lock, err := d.Lock("transaction.lock")
	if err != nil {
		d.Close()
		return nil, err
	}
	tx := &Change{dir: d, lock: lock, next: Transaction{Version: logfs.Token("tx-"), Digest: digest(candidate)}}
	old, err := d.Read(receipt, 8192)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		tx.close()
		return nil, err
	}
	if len(old) > 0 && !json.Valid(old) {
		tx.close()
		return nil, logfs.ErrInvalid
	}
	tx.old = old
	if err = d.Atomic(receipt, tx.next); err != nil {
		tx.close()
		return nil, err
	}
	return tx, nil
}
func (t *Change) Commit() error {
	if t == nil {
		return nil
	}
	t.next.Committed = true
	if err := t.dir.Atomic(receipt, t.next); err != nil {
		return err
	}
	t.committed = true
	return nil
}
func (t *Change) close() { _ = t.lock.Close(); _ = t.dir.Close() }
func (t *Change) Finish() error {
	if t == nil {
		return nil
	}
	defer t.close()
	if t.committed {
		return nil
	}
	if len(t.old) > 0 {
		return t.dir.Replace(receipt, t.old)
	}
	id, _, err := t.dir.Stat(receipt)
	if err != nil {
		return err
	}
	return t.dir.Remove(receipt, id)
}
