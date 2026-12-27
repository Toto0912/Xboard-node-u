//go:build linux

package logfs

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

func TestNodeLogAtomicReadDuringRepeatedPublish(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private")
	d, err := OpenDir(path, true)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	name := "catalog.json"
	variants := [][]byte{bytes.Repeat([]byte("catalog-a"), 128), bytes.Repeat([]byte("catalog-b"), 512)}
	if err = d.Replace(name, variants[0]); err != nil {
		t.Fatal(err)
	}
	rd, err := OpenDir(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()
	var count atomic.Uint64
	var group sync.WaitGroup
	ready := make(chan struct{})
	start := make(chan struct{})
	done := make(chan struct{})
	firstError := make(chan error, 4)
	for i := 0; i < 4; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			ready <- struct{}{}
			<-start
			for {
				b, err := rd.Read(name, 8192)
				if err != nil || !bytes.Equal(b, variants[0]) && !bytes.Equal(b, variants[1]) {
					firstError <- fmt.Errorf("unverified or inaccessible snapshot length=%d error=%v", len(b), err)
					return
				}
				count.Add(1)
				select {
				case <-done:
					return
				default:
				}
			}
		}()
	}
	for i := 0; i < 4; i++ {
		<-ready
	}
	close(start)
	for i := 0; i < 200; i++ {
		if err = d.Replace(name, variants[i%2]); err != nil {
			break
		}
	}
	close(done)
	group.Wait()
	close(firstError)
	for failure := range firstError {
		t.Error(failure)
	}
	if err != nil || count.Load() < 4 {
		t.Fatal(count.Load(), err)
	}
	if err = os.Chmod(filepath.Join(path, name), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = rd.Read(name, 8192); !errors.Is(err, ErrUnsafe) {
		t.Fatal("persistent unsafe permissions accepted", err)
	}
	t.Logf("F3-14/15/21 atomic_refreshes=200 concurrent_reads=%d permanent_permission_change=rejected", count.Load())
}
