package nlog_test

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	boxlog "github.com/sagernet/sing-box/log"

	"github.com/cedar2025/xboard-node/internal/logevent"
	"github.com/cedar2025/xboard-node/internal/nlog"
)

type writerBarrier struct{ entered, release chan struct{} }

func (w writerBarrier) Write(p []byte) (int, error) {
	close(w.entered)
	<-w.release
	return len(p), nil
}

type logReceiver struct{ *logevent.Buffer }

func (r logReceiver) TryLog(_ boxlog.Level, tag, text string) {
	logevent.EmitNative(r, logevent.Identity{Scope: "node"}, "warn", "WARN", tag, text)
}

func TestNodeLogOriginalWriter(t *testing.T) {
	if os.Getenv("NODE_TEST_WRITER") != "1" {
		t.Run("F2-11/blocked-vs-congested", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNodeLogOriginalWriter$", "-test.v")
			cmd.Env = append(os.Environ(), "NODE_TEST_WRITER=1")
			output, err := cmd.CombinedOutput()
			t.Logf("subprocess:\n%s", output)
			if err != nil {
				t.Fatal(err)
			}
		})
		return
	}
	for _, src := range []string{"node-u", "singbox"} {
		for _, mode := range []string{"original", "both", "full-copy"} {
			start := time.Now()
			b := writerBarrier{make(chan struct{}), make(chan struct{})}
			var w io.Writer = b
			q := &logevent.Buffer{Ch: make(chan logevent.Event, 1)}
			if mode == "full-copy" {
				w = io.Discard
				q.Ch <- logevent.Event{}
			}
			var produce func()
			if src == "node-u" {
				nlog.Init(w, slog.LevelWarn, false)
				l := nlog.Core()
				if mode != "original" {
					l = l.ForScope(q, func() logevent.Identity { return logevent.Identity{Scope: "process"} })
				}
				produce = func() { l.Warn("node started") }
			} else {
				ctx := context.Background()
				if mode != "original" {
					ctx = boxlog.WithReceiver(ctx, logReceiver{q})
				}
				f := boxlog.NewDefaultFactory(ctx, boxlog.Formatter{}, w, "", nil, false)
				if err := f.Start(); err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				produce = func() { f.Logger().Warn("connection refused") }
			}
			done := make(chan struct{})
			go func() { defer close(done); produce() }()
			if mode != "full-copy" {
				select {
				case <-b.entered:
				case <-time.After(time.Second):
					t.Fatal("writer not entered")
				}
				select {
				case <-done:
					t.Fatal("unexpected asynchronous original")
				default:
				}
				stack := make([]byte, 1<<18)
				n := runtime.Stack(stack, true)
				found := false
				for _, g := range strings.Split(string(stack[:n]), "\n\n") {
					if strings.Contains(g, "writerBarrier.Write") {
						t.Logf("%s %s entered=%s queued=%d stack:\n%s", src, mode, time.Since(start), len(q.Ch), g)
						found = true
						break
					}
				}
				if !found || (len(q.Ch) == 1) != (mode == "both") {
					t.Fatal("barrier evidence")
				}
				close(b.release)
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("producer remained blocked")
			}
			t.Logf("%s %s returned=%s queued=%d dropped=%d", src, mode, time.Since(start), len(q.Ch), q.Dropped.Load())
			if mode == "full-copy" && q.Dropped.Load() != 1 {
				t.Fatal("full sink did not reject")
			}
		}
	}
}
