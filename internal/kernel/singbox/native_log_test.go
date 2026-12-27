package singbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/include"
	boxlog "github.com/sagernet/sing-box/log"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/logevent"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/testutil"
)

func TestNodeLogNativeLifetime(t *testing.T) {
	t.Run("F2-02/single-owner", func(t *testing.T) {
		dir := t.TempDir()
		s := New(config.KernelConfig{Type: "singbox", ConfigDir: dir, LogLevel: "warn"})
		o := testutil.NewLogOwner(17)
		s.SetLogOwner(o)
		n := &model.NodeSpec{Protocol: "vless", Network: "tcp", ListenIP: "127.0.0.1", ServerPort: testutil.TCPPort(t)}
		if _, err := s.effectiveOptions(include.Context(context.Background()), n, testUsers[:1], kernel.TLSCert{}); err != nil || o.Objects != 0 {
			t.Fatal("preflight", err, o.Objects)
		}
		if err := s.Start(n, testUsers[:1], kernel.TLSCert{}); err != nil {
			t.Fatal(err)
		}
		defer s.Stop()
		before := s.box
		original := s.box.LogFactory().NewLogger("inbound/vless[fixture]")
		send := func(marker int, gen uint64) {
			t.Helper()
			s.box.LogFactory().NewLogger("inbound/vless[private]").Warn("marker-", marker, " connection refused")
			events := o.Take()
			t.Logf("marker=%02d box=%p objects=%d events=%+v", marker, s.box, o.Objects, events)
			if len(events) != 1 || events[0].Generation != gen || events[0].Phase != "active" || events[0].NodeID != 17 || events[0].Level != "warn" || events[0].Module != "inbound/vless" || events[0].Code != "connection_refused" {
				t.Fatal(events)
			}
		}
		for _, e := range o.Take() {
			if e.Generation != 1 || e.NodeID != 17 {
				t.Fatal(e)
			}
			t.Logf("startup=%+v", e)
		}
		send(0, 1)
		for i := 1; i <= 50; i++ {
			next := *n
			next.CustomRoutes = []map[string]any{{"domain": []string{fmt.Sprintf("route-%d.invalid", i)}, "outbound": "direct"}}
			if err := s.Reload(&next, testUsers[:1], kernel.TLSCert{}); err != nil || before != s.box || o.Objects != 1 {
				t.Fatal("reload", err)
			}
			send(i, 1)
		}
		busy, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer busy.Close()
		next := *n
		next.ServerPort = busy.Addr().(*net.TCPAddr).Port
		var restored *kernel.RestoredError
		err = s.Reload(&next, testUsers[:1], kernel.TLSCert{})
		if err == nil || !errors.As(err, &restored) || s.box == before || o.Objects != 3 {
			t.Fatal(err, o.Phases)
		}
		for _, e := range o.Take() {
			if e.Generation != 2 && e.Generation != 3 {
				t.Fatal("unexpected owner", e)
			}
		}
		original.Warn("retired marker")
		send(51, 3)
		exp := s.activeOptions.Experimental
		if exp != nil && (exp.ClashAPI != nil || exp.CacheFile != nil && exp.CacheFile.Enabled) {
			t.Fatal("unexpected consumers")
		}
		s.Stop()
		files, err := os.ReadDir(dir)
		t.Logf("phases=%+v files=%v", o.Phases, files)
		if err != nil || len(files) != 0 || len(o.Ch) != 0 || o.Dropped.Load() != 0 {
			t.Fatal(err, files)
		}
	})
	t.Run("F2-08/private-copy", func(t *testing.T) {
		o := testutil.NewLogOwner(17)
		var out bytes.Buffer
		f := boxlog.NewDefaultFactory(boxlog.WithReceiver(context.Background(), nativeReceiver{o.Begin("singbox", "vless", 443)}), boxlog.Formatter{DisableColors: true}, &out, "", nil, false)
		if err := f.Start(); err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		f.SetLevel(boxlog.LevelTrace)
		l := f.NewLogger("inbound/vless[secret]")
		l.Trace("secret")
		l.Info("inbound connection from 127.0.0.1")
		l.Debug("user details secret")
		l.Info("dns query example.invalid")
		l.Error(fmt.Errorf("handshake failure: %w", fmt.Errorf("tls: secret 127.0.0.1")))
		got := o.Take()
		t.Logf("original=%q safe=%+v", out.String(), got)
		if len(got) != 1 || got[0].Code != "tls_handshake_failed" || strings.Contains(fmt.Sprint(got), "secret") || !strings.Contains(out.String(), "tls: secret 127.0.0.1") {
			t.Fatal(got)
		}
		var _ logevent.Producer = (*SingBox)(nil)
	})
}
