package singbox

import (
	"encoding/json"
	"net"
	"sync"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	boxlog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/service"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/testutil"
)

type missingLogInbound struct{ adapter.InboundManager }

func (missingLogInbound) Get(string) (adapter.Inbound, bool) { return nil, false }

func TestNodeLogSingBox(t *testing.T) {
	t.Run("F1-11/route-and-rebuild", func(t *testing.T) {
		s := New(config.KernelConfig{Type: "singbox", ConfigDir: t.TempDir(), LogLevel: "warn"})
		n := &model.NodeSpec{Protocol: "vless", Network: "tcp", ListenIP: "127.0.0.1", ServerPort: testutil.TCPPort(t)}
		if err := s.Start(n, testUsers[:1], kernel.TLSCert{}); err != nil {
			t.Fatal(err)
		}
		defer s.Stop()
		before := s.box
		old, _ := s.ReadLogLevel()
		applied, err := s.SetLogLevel(old, "info")
		if err != nil || applied.Level != "info" || n.KernelLogLevel != "" || s.nodeConfig.KernelLogLevel != "info" {
			t.Fatal(applied, err)
		}
		var raw map[string]json.RawMessage
		var logOptions struct {
			Level     string
			Timestamp bool
		}
		if json.Unmarshal(s.activeOptions.RawMessage, &raw) != nil || json.Unmarshal(raw["log"], &logOptions) != nil || logOptions.Level != "info" || !logOptions.Timestamp || s.activeOptions.Log.Level != "info" {
			t.Fatal("raw and typed options diverged")
		}
		route := *s.nodeConfig
		route.CustomRoutes = []map[string]any{{"domain": []string{"fixture.invalid"}, "outbound": "direct"}}
		if err = s.Reload(&route, testUsers[:1], kernel.TLSCert{}); err != nil || s.box != before {
			t.Fatalf("route rebuilt box %p -> %p: %v", before, s.box, err)
		}
		t.Logf("route reused box=%p generation=%d raw=%s", s.box, applied.Generation, raw["log"])
		// A change to any other logging option must never look route-only.
		altered := s.activeOptions
		raw["log"] = json.RawMessage(`{"level":"info","timestamp":false}`)
		altered.RawMessage, _ = json.Marshal(raw)
		if routeOnly(s.activeOptions, altered, s.cfg.ConfigDir) {
			t.Fatal("ignored timestamp")
		}
		if _, _, err = s.UpdateUsers(testUsers); err != nil {
			t.Fatal(err)
		}
		// Simulate a missing inbound to force UpdateUsers down the real
		// rebuild path with the adapter's cached spec.
		s.mu.Lock()
		im := service.FromContext[adapter.InboundManager](s.ctx)
		s.ctx = service.ContextWith[adapter.InboundManager](s.ctx, missingLogInbound{im})
		s.mu.Unlock()
		_, _, err = s.UpdateUsers(testUsers[:1])
		current, readErr := s.ReadLogLevel()
		t.Logf("after rebuild box=%p generation=%d threshold=%s", s.box, current.Generation, current.Level)
		if err != nil || readErr != nil || s.box == before || current.Generation == applied.Generation || current.Level != "info" || s.box.LogFactory().Level() != boxlog.LevelInfo {
			t.Fatal("internal rebuild", err, readErr, current)
		}
		if _, err = s.SetLogLevel(applied, "debug"); err == nil {
			t.Fatal("accepted stale generation")
		}
		busy, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer busy.Close()
		bad := *s.nodeConfig
		bad.ServerPort = busy.Addr().(*net.TCPAddr).Port
		bad.KernelLogLevel = "debug"
		err = s.Reload(&bad, testUsers[:1], kernel.TLSCert{})
		restored, readErr := s.ReadLogLevel()
		if err == nil || readErr != nil || restored.Level != "info" || s.nodeConfig.KernelLogLevel != "info" || s.activeOptions.Log.Level != "info" {
			t.Fatal("rollback threshold", err, readErr, restored)
		}
	})
	t.Run("F1-11/close-races", func(t *testing.T) {
		s := New(config.KernelConfig{Type: "singbox", LogLevel: "error", ConfigDir: t.TempDir()})
		n := &model.NodeSpec{Protocol: "vless", Network: "tcp", ListenIP: "127.0.0.1", ServerPort: testutil.TCPPort(t)}
		defer s.Stop()
		var prev kernel.LogLevelState
		for round := 1; round <= 100; round++ {
			if err := s.Start(n, testUsers[:1], kernel.TLSCert{}); err != nil {
				t.Fatal(err)
			}
			state, err := s.ReadLogLevel()
			if err != nil || state.Level != "error" || state.Generation <= prev.Generation {
				t.Fatal("bad start", state, err)
			}
			logger := s.box.LogFactory().Logger()
			if _, err := s.SetLogLevel(state, "warn"); err != nil {
				t.Fatal(err)
			}
			if _, err := s.SetLogLevel(prev, "info"); err == nil {
				t.Fatal("stale writer")
			}
			prev = state
			var wg sync.WaitGroup
			// Require a completed write submission and a live threshold
			// change before racing the remaining calls against Stop.
			ready := make(chan struct{}, 2)
			begin := make(chan struct{})
			wg.Add(2)
			go func() {
				defer wg.Done()
				logger.Error("old owner")
				ready <- struct{}{}
				<-begin
				for i := 0; i < 16; i++ {
					logger.Info("filtered")
				}
			}()
			go func() {
				defer wg.Done()
				from, e := s.ReadLogLevel()
				if e == nil {
					_, e = s.SetLogLevel(from, "error")
				}
				if e != nil {
					t.Error(e)
				}
				ready <- struct{}{}
				<-begin
				for i := 0; i < 16; i++ {
					if from, e := s.ReadLogLevel(); e == nil {
						_, _ = s.SetLogLevel(from, []string{"warn", "error"}[i%2])
					}
				}
			}()
			<-ready
			<-ready
			close(begin)
			s.Stop()
			wg.Wait()
			if _, err = s.ReadLogLevel(); err == nil || s.box != nil || s.IsRunning() {
				t.Fatal("still active")
			}
		}
		t.Logf("100 cycles, last generation=%d, active=false", prev.Generation)
	})
}
