//go:build linux && with_quic

package kernel_test

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	sb "github.com/cedar2025/xboard-node/internal/kernel/singbox"
	xr "github.com/cedar2025/xboard-node/internal/kernel/xray"
	"github.com/cedar2025/xboard-node/internal/logevent"
	"github.com/cedar2025/xboard-node/internal/logpolicy"
	"github.com/cedar2025/xboard-node/internal/logstore"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/testutil"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	J "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
)

// These native adapters have no in-place account replacement on these
// inbounds. Exercise their internal fallback, without a Service restart.
func TestNodeLogInternalRebuild(t *testing.T) {
	for _, kind := range []string{"singbox", "xray"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			h, _ := logpolicy.Defaults()
			h.Mode = "on"
			m := logstore.New(logstore.Options{Dir: filepath.Join(root, "e"), StateDir: filepath.Join(root, "s"), Policy: h})
			defer func() {
				m.Close()
				if err := m.Wait(context.Background()); err != nil {
					t.Error(err)
				}
			}()
			cfg := &config.Config{InstanceID: kind, Panel: config.PanelConfig{NodeID: 17}, Kernel: config.KernelConfig{Type: kind, LogLevel: "error", ConfigDir: t.TempDir()}}
			scope := m.Reconcile([]*config.Config{cfg})[0].Child(17)
			users := []model.UserSpec{{ID: 1, UUID: "11111111-1111-4111-8111-111111111111"}, {ID: 2, UUID: "22222222-2222-4222-8222-222222222222"}}
			var server kernel.Kernel
			spec := &model.NodeSpec{ListenIP: "127.0.0.1", ServerPort: testutil.TCPPort(t), Protocol: "socks"}
			cert := kernel.TLSCert{}
			if kind == "singbox" {
				l, e := net.ListenPacket("udp", "127.0.0.1:0")
				if e != nil {
					t.Fatal(e)
				}
				spec.ServerPort = l.LocalAddr().(*net.UDPAddr).Port
				l.Close()
				spec.Protocol = "hysteria"
				spec.Version = 1
				spec.UpMbps = 50
				spec.DownMbps = 50
				cert = hy2Cert(t)
				cfg.Kernel.CustomRoute = []map[string]any{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "direct"}}
				server = sb.New(cfg.Kernel)
			} else {
				cfg.Kernel.CustomRoute = []map[string]any{{"type": "field", "ip": []string{"127.0.0.1/32"}, "outboundTag": "direct"}}
				cfg.Kernel.CustomOutbound = []map[string]any{{"protocol": "freedom", "tag": "direct", "settings": map[string]any{"finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.1/32"}}}}}}
				server = xr.New(cfg.Kernel)
			}
			server.(logevent.Producer).SetLogOwner(scope)
			if err := server.Start(spec, users[:1], cert); err != nil {
				t.Fatal(err)
			}
			defer server.Stop()
			echo := func(index int) {
				t.Helper()
				echo, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer echo.Close()
				go func() {
					c, e := echo.Accept()
					if e == nil {
						defer c.Close()
						_, _ = io.Copy(c, c)
					}
				}()
				out := map[string]any{"type": spec.Protocol, "tag": "proxy", "server": spec.ListenIP, "server_port": spec.ServerPort}
				if kind == "singbox" {
					out["auth_str"] = users[index].UUID
					out["up_mbps"] = 50
					out["down_mbps"] = 50
					out["tls"] = map[string]any{"enabled": true, "insecure": true, "server_name": "localhost", "alpn": []string{"h3"}}
				} else {
					out["username"] = users[index].UUID
					out["password"] = users[index].UUID
				}
				raw, _ := json.Marshal(map[string]any{"log": map[string]any{"level": "error"}, "outbounds": []any{out}})
				ctx := include.Context(t.Context())
				opts, e := J.UnmarshalExtendedContext[option.Options](ctx, raw)
				if e != nil {
					t.Fatal(e)
				}
				client, e := box.New(box.Options{Context: ctx, Options: opts})
				if e != nil {
					t.Fatal(e)
				}
				defer client.Close()
				if e = client.Start(); e != nil {
					t.Fatal(e)
				}
				o, _ := client.Outbound().Outbound("proxy")
				ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				conn, e := o.DialContext(ctx, "tcp", M.ParseSocksaddr(echo.Addr().String()))
				if e != nil {
					t.Fatal(e)
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
				const data = "account-rebuild"
				_, e = io.WriteString(conn, data)
				if e != nil {
					t.Fatal(e)
				}
				got := make([]byte, len(data))
				if _, e = io.ReadFull(conn, got); e != nil || string(got) != data {
					t.Fatal("echo", e)
				}
			}
			before := scope.Identity()
			echo(0)
			if _, _, err := server.UpdateUsers(users); err != nil {
				t.Fatal(err)
			}
			after := scope.Identity()
			if before.BindingID != after.BindingID || before.Generation != 1 || after.Generation != 2 || after.Phase != "active" {
				t.Fatal(before, after)
			}
			echo(1)
			if _, _, err := server.UpdateUsers(users); err != nil || scope.Identity() != after {
				t.Fatal("identical roster restarted", err)
			}
			t.Logf("F3-08 %s %s generations=%d->%d identical_roster_stable=true echoes=2", kind, spec.Protocol, before.Generation, after.Generation)
		})
	}
}
