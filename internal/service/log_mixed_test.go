package service

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
	"github.com/cedar2025/xboard-node/internal/testutil"
)

func TestNodeLogLocalLevels(t *testing.T) {
	for _, kind := range []string{"xray", "singbox"} {
		for _, level := range []string{"trace", "debug", "info", "warn", "warning", "error", "fatal", "panic"} {
			t.Run("F1-05/"+kind+"/"+level, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "node.yml")
				body := fmt.Sprintf(`id: standalone
standalone:
 enabled: true
 node: {protocol: vless, server_port: %d, listen_ip: "127.0.0.1", network: tcp}
 users: [{id: 1, uuid: "11111111-1111-4111-8111-111111111111"}]
kernel: {type: %s, log_level: %s}
log: {level: error}
`, testutil.TCPPort(t), kind, level)
				if err := os.WriteFile(path, []byte(body), 0600); err != nil {
					t.Fatal(err)
				}
				root, err := config.LoadRoot(path)
				if err != nil {
					t.Fatal(err)
				}
				nodes, err := root.NormalizeInstances()
				if err != nil {
					t.Fatal(err)
				}
				s := New(nodes[0])
				defer s.stopKernel()
				if err = s.initialSetup(t.Context()); err != nil {
					t.Fatal(err)
				}
				got, err := s.kernel.(kernel.LogLevelController).ReadLogLevel()
				want := level
				if want == "warning" {
					want = "warn"
				}
				if kind == "xray" {
					if want == "fatal" || want == "panic" {
						want = "error"
					}
					if want == "trace" {
						want = "debug"
					}
				}
				t.Logf("YAML=%s standalone=%q native=%+v application=%s", level, s.lastConfig.KernelLogLevel, got, s.cfg.Log.Level)
				if err != nil || got.Level != want || s.level.effective != want || s.cfg.Log.Level != "error" {
					t.Fatal(err, got, want)
				}
			})
		}
		t.Run("F1-05/"+kind+"/machine", func(t *testing.T) {
			base := &config.Config{Machine: &config.MachineConfig{MachineID: 8, Token: "fixture"}, Kernel: config.KernelConfig{Type: kind, ConfigDir: t.TempDir(), LogLevel: "error"}}
			s := newService(base.ExpandMachineNode(23, "vless"), nil)
			s.source = &zeroUserCertControlPlane{bootstrap: controlplane.Bootstrap{Config: &model.NodeSpec{Protocol: "vless", Network: "tcp", ListenIP: "127.0.0.1", ServerPort: testutil.TCPPort(t)}, Users: []model.UserSpec{{ID: 1, UUID: "11111111-1111-4111-8111-111111111111"}}}}
			defer s.stopKernel()
			if err := s.initialSetup(t.Context()); err != nil {
				t.Fatal(err)
			}
			for _, value := range []string{"", "info", ""} {
				config := *s.lastConfig
				config.KernelLogLevel = value
				s.handleWSEvent(t.Context(), controlplane.Event{Type: controlplane.EventSyncConfig, Config: &config})
				got, err := s.kernel.(kernel.LogLevelController).ReadLogLevel()
				want := value
				if want == "" {
					want = "error"
				}
				t.Logf("machine=8 node=23 base=error requested=%q readback=%+v", value, got)
				if err != nil || got.Level != want || s.level.effective != want || base.Kernel.LogLevel != "error" {
					t.Fatal(err, got, want)
				}
			}
		})
	}
}

func TestNodeLogMixed(t *testing.T) {
	for _, kind := range []string{"xray", "singbox"} {
		t.Run("F1-08/"+kind+"/invalid", func(t *testing.T) {
			p := newLogWire(t, kind, "REST", `"info"`, logUser+","+logOther)
			original := p.check("info")
			revoked := p.s.appliedState.Users[1].UUID
			const denied = "33333333-3333-4333-8333-333333333333"
			if err := p.accountStream(revoked)(); err != nil {
				t.Fatal("positive control before withdrawal", err)
			}
			echo := p.stream()
			echo()
			s := p.s
			for _, bad := range []string{"null", "0", "true", `"   "`, `"TRACE"`, `"fatal"`, `"panic"`, `"other"`, "[]", "{}"} {
				p.reply(bad, logUser+`,{"id":3,"uuid":"33333333-3333-4333-8333-333333333333"}`, 200)
				snap, err := s.source.Poll(t.Context())
				if !errors.Is(err, panel.ErrIncompatibleConfig) || !snap.ConfigPending || snap.CommitConfig != nil || snap.CommitUsers != nil || len(snap.Users) != 2 {
					t.Fatal(bad, err)
				}
				s.applyPullResult(t.Context(), pullResult{configRejected: true, users: snap.Users, userHash: computeUserHash(snap.Users), forced: true})
				if header := <-p.conditions; header != "version-1" {
					t.Fatal("bad ETag", header)
				}
				if !s.configPending || len(s.appliedState.Users) != 1 || s.appliedState.Users[0].ID != 1 || s.lastConfig.KernelLogLevel != "info" || p.check("info") != original {
					t.Fatal("bad grant or threshold", bad)
				}
				if bad == "null" {
					for _, id := range []string{revoked, denied} {
						if err := p.accountStream(id)(); err == nil {
							t.Fatal("restricted account reached echo")
						} else {
							t.Logf("denied fresh connection for user %c: %v", id[0], err)
						}
					}
				}
				t.Logf("invalid=%s rejected: ETag=version-1 user 1 retained, 2 revoked, 3 denied", bad)
				echo()
			}
		})
		t.Run("F1-10/"+kind+"/port-users-route", func(t *testing.T) {
			p := newLogWire(t, kind, "REST", "", logUser)
			old := p.check("warn")
			p.port = testutil.TCPPort(t)
			p.reply(`"info"`, logUser+","+logOther, 200)
			p.poll()
			actual := p.check("info")
			if actual.Generation == old.Generation || p.w.reloads != 1 || p.s.lastConfig.ServerPort != p.port || len(p.s.appliedState.Users) != 2 || p.w.sets != 0 {
				t.Fatal("port and users ignored")
			}
			echo := p.stream()
			echo()
			p.reply(`"error"`, logUser, 200)
			p.poll()
			p.check("error")
			if p.w.reloads != 2 || len(p.s.appliedState.Users) != 1 || p.w.sets != 0 {
				t.Fatal("mixed withdrawal")
			}
			next := *p.s.lastConfig
			next.KernelLogLevel = "info"
			if kind == "xray" {
				next.CustomRoutes = []map[string]any{{"type": "field", "domain": []string{"fixture.invalid"}, "outboundTag": "block"}}
			} else {
				next.CustomRoutes = []map[string]any{{"domain": []string{"fixture.invalid"}, "outbound": "block"}}
			}
			p.s.handleWSEvent(t.Context(), controlplane.Event{Type: controlplane.EventSyncConfig, Config: &next})
			p.check("info")
			if p.w.reloads != 3 || len(p.s.appliedState.Config.CustomRoutes) != 1 || p.w.sets != 0 {
				t.Fatal("route ignored")
			}
			p.s.usersNeedsReapply = true
			pending := *p.s.lastConfig
			pending.KernelLogLevel = "warn"
			p.s.handleWSEvent(t.Context(), controlplane.Event{Type: controlplane.EventSyncConfig, Config: &pending})
			p.check("warn")
			if p.w.reloads != 4 || p.w.sets != 0 {
				t.Fatal("pending roster bypassed")
			}
		})
		t.Run("F1-10/"+kind+"/limit-and-renewal", func(t *testing.T) {
			p := newLogWire(t, kind, "REST", "", logUser)
			p.reply(`"info"`, `{"id":1,"uuid":"11111111-1111-4111-8111-111111111111","speed_limit":7}`, 200)
			p.poll()
			p.check("info")
			if p.w.reloads != 1 || p.s.appliedState.Users[0].SpeedLimit != 7 || p.w.sets != 0 {
				t.Fatal("mixed speed limit bypassed")
			}
			p.s.cert.MarkRenewed()
			p.update(`"warn"`)
			p.check("warn")
			if p.w.reloads != 2 || p.w.sets != 0 {
				t.Fatal("pending certificate bypassed")
			}
		})
		t.Run("F1-10/"+kind+"/retry-across-renewal", func(t *testing.T) {
			p := newLogWire(t, kind, "REST", `"info"`, logUser)
			p.w.fault = "prepare"
			p.update(`"error"`)
			s := p.s
			commit := false
			s.applyPullResult(t.Context(), pullResult{certChanged: true, commitConfig: func() { commit = true }})
			if !s.retryLogLevel() || commit || p.w.reloads != 1 || s.level.effective != "info" {
				t.Fatal("unrelated renewal committed stale config or cleared pending retry")
			}
			p.reply("", "304", 304)
			p.poll()
			if !s.retryLogLevel() || p.commits != 0 {
				t.Fatal("304 committed a failed change")
			}
			p.update(`"warn"`)
			p.check("warn")
			if s.retryLogLevel() || p.w.reloads != 1 || p.commits != 1 {
				t.Fatal("latest full snapshot did not settle pending change")
			}
		})
		t.Run("F1-10/"+kind+"/cert-rollback", func(t *testing.T) {
			p := newLogWire(t, kind, "REST", `"info"`, logUser)
			ctx := t.Context()
			s := p.s
			issue := func(level string) *model.NodeSpec {
				cert, key := generateTestPEM(t, "fixture.invalid")
				n := *s.lastConfig
				n.TLS = 1
				n.CertConfig = &config.CertConfig{CertMode: "content", CertContent: string(cert), KeyContent: string(key)}
				n.KernelLogLevel = level
				return &n
			}
			apply := func(n *model.NodeSpec) bool {
				committed := false
				s.applyPullResult(ctx, pullResult{config: n, configHash: computeConfigHash(n), users: s.lastUsers, userHash: s.lastUserHash, forced: true, resyncGen: s.wsResyncWanted.Load(), commitConfig: func() { committed = true }})
				return committed
			}
			presented := func(n *model.NodeSpec) {
				t.Helper()
				block, _ := pem.Decode([]byte(n.CertConfig.CertContent))
				leaf, err := x509.ParseCertificate(block.Bytes)
				if err != nil {
					t.Fatal(err)
				}
				trust := x509.NewCertPool()
				trust.AddCert(leaf)
				dial := tls.Dialer{NetDialer: &net.Dialer{Timeout: 2 * time.Second}, Config: &tls.Config{RootCAs: trust, ServerName: "fixture.invalid"}}
				c, err := dial.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", n.ServerPort))
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				if !bytes.Equal(c.(*tls.Conn).ConnectionState().PeerCertificates[0].Raw, block.Bytes) {
					t.Fatal("unexpected certificate")
				}
				t.Logf("TLS listener=%d verified=%s level=%s", n.ServerPort, leaf.Subject.CommonName, s.level.effective)
			}
			a := issue("warn")
			if !apply(a) {
				t.Fatal("initial TLS failed")
			}
			presented(a)
			p.check("warn")
			busy, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer busy.Close()
			b := issue("debug")
			b.ServerPort = busy.Addr().(*net.TCPAddr).Port
			if apply(b) || !s.configPending || s.lastConfigHash != computeConfigHash(a) || !bytes.Equal(s.cert.TLSCert().CertPEM, []byte(a.CertConfig.CertContent)) {
				t.Fatal("failed candidate committed")
			}
			presented(a)
			p.check("warn")
			b.ServerPort = a.ServerPort
			if !apply(b) || s.configPending {
				t.Fatal("retry failed")
			}
			presented(b)
			p.check("debug")
			if p.w.sets != 0 || p.w.reloads != 3 {
				t.Fatal("wrong mixed path", p.w.logCalls)
			}
		})
	}
}
