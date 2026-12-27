package xray

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	app "github.com/xtls/xray-core/app/log"
	xe "github.com/xtls/xray-core/common/errors"
	xl "github.com/xtls/xray-core/common/log"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/testutil"
)

func TestNodeLogNativeClasses(t *testing.T) {
	if os.Getenv("NODE_LOG_UNMANAGED") == "1" {
		instance, err := app.New(context.Background(), &app.Config{ErrorLogLevel: xl.Severity_Warning, ErrorLogType: app.LogType_Console})
		if err != nil {
			t.Fatal(err)
		}
		if err := instance.Start(); err != nil {
			t.Fatal(err)
		}
		xe.LogInfo(context.Background(), "unmanaged-low")
		xe.LogWarning(context.Background(), "unmanaged-visible")
		time.Sleep(100 * time.Millisecond)
		if err := instance.Close(); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Run("F2-04/unmanaged", func(t *testing.T) {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestNodeLogNativeClasses$")
		cmd.Env = append(os.Environ(), "NODE_LOG_UNMANAGED=1")
		lines, err := cmd.CombinedOutput()
		t.Logf("Xray standalone=%q", lines)
		if err != nil || strings.Count(string(lines), "unmanaged-visible") != 1 || strings.Contains(string(lines), "unmanaged-low") {
			t.Fatal(err)
		}
	})
	t.Run("F2-04/classification", func(t *testing.T) {
		get := captureNativeLogs(t)
		o, p := testutil.NewLogOwner(7), testutil.NewLogOwner(0)
		x := New(config.KernelConfig{Type: "xray", LogLevel: "warn", ConfigDir: t.TempDir()})
		x.SetLogOwner(o)
		n := &model.NodeSpec{Protocol: "vless", Network: "tcp", ListenIP: "127.0.0.1", ServerPort: testutil.TCPPort(t)}
		if err := x.Start(n, testUsers[:1], kernel.TLSCert{}); err != nil {
			t.Fatal(err)
		}
		defer x.Stop()
		initial := o.Take()
		t.Logf("startup=%+v", initial)
		SetProcessSink(p)
		defer SetProcessSink(nil)
		ctx := xl.WithBinding(t.Context(), x.logs)
		b := x.logs
		xe.LogErrorInner(ctx, errors.New("connection refused 127.0.0.1"), "fixture-native")
		xl.RecordContext(ctx, &xl.AccessMessage{From: "private-from", To: "private-to", Email: "private-user"})
		xl.RecordContext(ctx, &xl.DNSLog{Domain: "private.invalid"})
		xe.LogInfo(ctx, "filtered")
		xe.LogWarning(context.Background(), "unassigned-timeout")
		xl.Record(&xl.GeneralMessage{Severity: xl.Severity_Error, Content: "direct: connection reset"})
		xl.Record(&xl.AccessMessage{From: "private-from", To: "private-to"})
		node, proc := o.Take(), p.Take()
		t.Logf("node=%+v process=%+v", node, proc)
		if len(node) != 1 || node[0].NodeID != 7 || node[0].Code != "connection_refused" || len(proc) != 2 || proc[0].Scope != "process" || proc[1].NodeID != 0 || proc[1].Code != "connection_reset" {
			t.Fatal(node, proc)
		}
		x.Stop()
		lines := strings.Join(get(b).messages(), "\n")
		if strings.Count(lines, "fixture-native") != 1 || !strings.Contains(lines, "private-from") || strings.Contains(lines, "filtered") {
			t.Fatal(lines)
		}
	})
}
