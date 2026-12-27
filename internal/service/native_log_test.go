package service

import (
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/logevent"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/cedar2025/xboard-node/internal/testutil"
)

func TestNodeLogPreflight(t *testing.T) {
	t.Run("F2-01/before-construction", func(t *testing.T) {
		o := testutil.NewLogOwner(17)
		s := New(&config.Config{Panel: config.PanelConfig{URL: "http://127.0.0.1", NodeID: 17, Token: "fixture"}, Kernel: config.KernelConfig{Type: "singbox", LogLevel: "warn", ConfigDir: t.TempDir()}})
		s.kernel.(logevent.Producer).SetLogOwner(o)
		s.appLog = nlog.Core().ForScope(o, func() logevent.Identity { return logevent.Identity{Scope: "node", NodeID: 17} })
		defer s.stopKernel()
		n := &model.NodeSpec{Protocol: "vless", ListenIP: "127.0.0.1", ServerPort: testutil.TCPPort(t), Routes: []model.RouteRule{{Action: "resolve", ActionValue: "invalid"}}}
		s.applyKernelWithTLS(n, []model.UserSpec{{ID: 1, UUID: "11111111-1111-4111-8111-111111111111"}}, false, kernel.TLSCert{})
		got := o.Take()
		t.Logf("preflight subscriptions=%d early=%+v", o.Objects, got)
		if o.Objects != 0 || len(got) != 1 || got[0].Source != "node-u" || got[0].Code != "kernel_start_failed" || got[0].Generation != 0 || got[0].NodeID != 17 {
			t.Fatal(got)
		}
	})
}
