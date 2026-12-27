//go:build linux

package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/logpolicy"
	"github.com/cedar2025/xboard-node/internal/logstore"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/testutil"
)

type testHistory struct {
	t     *testing.T
	opts  logstore.Options
	m     *logstore.Manager
	scope *logstore.Scope
}

func startTestHistory(t *testing.T) *testHistory {
	h, _ := logpolicy.Defaults()
	h.Mode = "on"
	path := t.TempDir()
	th := &testHistory{t: t, opts: logstore.Options{Dir: filepath.Join(path, "e"), StateDir: filepath.Join(path, "s"), Policy: h}}
	th.m = logstore.New(th.opts)
	t.Cleanup(th.stop)
	return th
}
func (h *testHistory) bind(s *Service) {
	h.scope = h.m.Reconcile([]*config.Config{s.cfg})[0].Child(s.cfg.Panel.NodeID)
	s.SetLogScope(h.scope)
}
func (h *testHistory) stop() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h.m.Close()
	if err := h.m.Wait(ctx); err != nil {
		h.t.Error(err)
	}
}
func (h *testHistory) rows() []logstore.Event {
	h.t.Helper()
	h.stop()
	r, err := logstore.OpenReader(h.opts.Dir, h.opts.StateDir)
	if err != nil {
		h.t.Fatal(err)
	}
	defer r.Close()
	c, err := r.Catalog()
	if err != nil || c.History.Dropped != 0 {
		h.t.Fatal("bad history", err, c.History)
	}
	f, err := (logstore.Selector{All: true}).Resolve(c)
	if err != nil {
		h.t.Fatal(err)
	}
	rows, _, rep, err := r.Replay(h.t.Context(), f, 5000)
	if err != nil || rep.Bad != 0 {
		h.t.Fatal(err, rep)
	}
	for _, v := range rows {
		if v.BindingID != h.scope.Identity().BindingID || v.Scope != "node" || v.NodeID != 17 {
			h.t.Fatal("misattributed event", v)
		}
	}
	return rows
}

func TestNodeLogServiceTimeline(t *testing.T) {
	for _, kind := range []string{"xray", "singbox"} {
		for _, source := range []string{"REST", "WS"} {
			t.Run(kind+"/"+source, func(t *testing.T) {
				h := startTestHistory(t)
				p := newLogWireAt(t, kind, source, `"info"`, "", "127.0.0.1", testutil.TCPPort(t), h.bind)
				if id := h.scope.Identity(); id.Kernel != "" || id.Generation != 0 || p.w.IsRunning() {
					t.Fatal("phantom runtime", id)
				}
				users := func(list string) {
					if source == "WS" {
						p.push("sync.users", `"users":[`+list+"]")
					} else {
						p.reply(`"info"`, list, 200)
						p.poll()
					}
				}
				users(logUser)
				first := h.scope.Identity()
				if first.Generation != 1 || first.Kernel != kind || first.ListenPort != p.port || first.Phase != "active" {
					t.Fatal(first)
				}
				echo := p.stream()
				echo()
				p.update(`"warn"`)
				if h.scope.Identity() != first {
					t.Fatal("level update created a new object")
				}
				echo()
				users(logUser + "," + logOther)
				if len(p.s.appliedState.Users) != 2 {
					t.Fatal("grant not applied")
				}
				users(logUser)
				if len(p.s.appliedState.Users) != 1 {
					t.Fatal("revocation not applied")
				}
				p.stream()()
				users("")
				if p.w.IsRunning() || h.scope.Identity().Generation != 0 {
					t.Fatal("cleared runtime", h.scope.Identity())
				}
				users(logUser)
				current := h.scope.Identity()
				if current.Generation <= first.Generation || current.BindingID != first.BindingID {
					t.Fatal(current)
				}
				p.stream()()
				p.s.trackAndEnforce(t.Context())
				p.s.stopKernel()
				p.s.pushReportSync(4 * time.Second)
				if p.reports.Load() != 1 || p.uploaded.Load() == 0 || p.downloaded.Load() == 0 {
					t.Fatal("missing final traffic", p.reports.Load(), p.uploaded.Load(), p.downloaded.Load())
				}
				rows := h.rows()
				seen := map[string]int{}
				native := 0
				for _, v := range rows {
					seen[v.Code]++
					if v.Source == "kernel" {
						if v.Kernel != kind || v.Generation == 0 || v.ListenPort != p.port {
							t.Fatal(v)
						}
						native++
					}
				}
				if seen["report_sent"] != 1 || seen["final_report"] != 1 || seen["log_level_applied"] < 1 || seen["waiting_users"] == 0 || native == 0 {
					t.Fatal("incomplete timeline", native, seen)
				}
				t.Logf("F3-06/36 %s %s waiting->start->level->grant->revoke->empty->restart generations=%d..%d reports=%d up=%d down=%d native=%d codes=%v", kind, source, first.Generation, current.Generation, p.reports.Load(), p.uploaded.Load(), p.downloaded.Load(), native, seen)
			})
		}
	}
}

func TestNodeLogCertificateAndValidationErrors(t *testing.T) {
	for _, which := range []string{"certificate", "invalid"} {
		t.Run(which, func(t *testing.T) {
			h := startTestHistory(t)
			cfg := &config.Config{InstanceID: "demo", Panel: config.PanelConfig{NodeID: 17}, Kernel: config.KernelConfig{Type: "singbox", ConfigDir: t.TempDir()}}
			var s *Service
			if which == "certificate" {
				cfg.Cert = config.CertConfig{CertMode: "file", CertFile: filepath.Join(t.TempDir(), "missing.pem"), KeyFile: "missing.key"}
				s = New(cfg)
				h.bind(s)
				if err := s.Run(t.Context()); err == nil {
					t.Fatal("invalid cert accepted")
				}
			} else {
				p := newLogWireAt(t, "singbox", "REST", `"warn"`, "", "127.0.0.1", testutil.TCPPort(t), h.bind)
				s = p.s
				p.port = 70001
				p.reply(`"warn"`, logUser, 200)
				p.poll()
				if s.kernel.IsRunning() {
					t.Fatal("bad config started")
				}
			}
			rows := h.rows()
			count := 0
			var codes []string
			for _, e := range rows {
				codes = append(codes, e.Code)
				if e.Level == "error" || e.Level == "warn" && e.Code != "waiting_users" {
					count++
				}
			}
			if count == 0 {
				t.Fatal(codes)
			}
			t.Logf("F3-06 denied=%s scoped_errors=%d codes=%v", which, count, codes)
		})
	}
}

// Exercise both the kernel's recovery and the service's outer rollback.
// A failed rollback is deliberately followed by a new real start.
func TestNodeLogServiceRecovery(t *testing.T) {
	for _, kind := range []string{"singbox", "xray"} {
		t.Run(kind, func(t *testing.T) {
			h := startTestHistory(t)
			p := newLogWireAt(t, kind, "REST", `"info"`, logUser, "127.0.0.1", testutil.TCPPort(t), h.bind)
			p.stream()()
			old := h.scope.Identity()
			desc := *p.s.lastConfig
			current := p.s.appliedState.Users
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			desc.ServerPort = ln.Addr().(*net.TCPAddr).Port
			result := p.s.applyKernelWithTLS(&desc, current, true, kernel.TLSCert{})
			after := h.scope.Identity()
			if result.applied || !p.w.IsRunning() || after.ListenPort != old.ListenPort || after.BindingID != old.BindingID || after.Phase != "active" {
				t.Fatal("kernel restoration failed", result.applied, after)
			}
			p.stream()()
			// Force a full service restart after a destructive reload failure.
			fake := &logRecoveryKernel{Kernel: p.w, refuse: desc.ServerPort}
			p.s.kernel = fake
			result = p.s.applyKernelWithTLS(&desc, current, true, kernel.TLSCert{})
			p.s.configOutcome(result, "recovery")
			p.s.configOutcome(result, "recovery") // same revision on forced REST retry
			restored := h.scope.Identity()
			if result.applied || result.rolledBackUsers == nil || restored.Generation != after.Generation+1 || restored.ListenPort != old.ListenPort || !p.w.IsRunning() {
				t.Fatal("outer rollback failed", result.applied, after, restored)
			}
			p.stream()()
			fake.both = true
			result = p.s.applyKernelWithTLS(&desc, current, true, kernel.TLSCert{})
			p.s.configOutcome(result, "recovery") // a worse outcome must still surface
			failed := h.scope.Identity()
			if result.applied || p.w.IsRunning() || failed.Phase != "failed" || failed.Kernel != "" {
				t.Fatal("failed restoration marked active", failed)
			}
			p.s.kernel = p.w
			if err = ln.Close(); err != nil {
				t.Fatal(err)
			}
			if !p.s.applyKernelWithTLS(&desc, current, false, kernel.TLSCert{}).applied {
				t.Fatal("new port could not start")
			}
			p.port = desc.ServerPort
			p.stream()()
			final := h.scope.Identity()
			if final.Generation != restored.Generation+1 || final.ListenPort != p.port || final.BindingID != old.BindingID {
				t.Fatal(final)
			}
			p.s.stopKernel()
			rows := h.rows()
			var recovered, denied int
			for _, row := range rows {
				switch row.Code {
				case "config_rollback_succeeded":
					recovered++
					if row.Level != "warn" || row.ListenPort != old.ListenPort {
						t.Fatal(row)
					}
				case "config_rollback_failed":
					denied++
					if row.Level != "error" {
						t.Fatal(row)
					}
				case "kernel_start_failed", "config_updated":
					t.Fatalf("incorrect outcome: %+v", row)
				}
			}
			if recovered != 1 || denied != 1 {
				t.Fatalf("A11 wrong rollback event counts: %d %d", recovered, denied)
			}
			t.Logf("F3-07/08 %s generation=%d kernel_recovery=%d service_restore=%d failed=%s new=%d ports=%d->%d real_echo=4 rows=%d", kind, old.Generation, after.Generation, restored.Generation, failed.Phase, final.Generation, old.ListenPort, final.ListenPort, len(rows))
		})
	}
}

type logRecoveryKernel struct {
	kernel.Kernel
	refuse int
	both   bool
}

func (k *logRecoveryKernel) Reload(*model.NodeSpec, []model.UserSpec, kernel.TLSCert) error {
	k.Kernel.Stop()
	return errors.New("simulated destructive reload")
}
func (k *logRecoveryKernel) Start(n *model.NodeSpec, u []model.UserSpec, tls kernel.TLSCert) error {
	if k.both || n.ServerPort == k.refuse {
		return fmt.Errorf("simulated %s start refusal", strings.TrimSpace(k.Name()))
	}
	return k.Kernel.Start(n, u, tls)
}
