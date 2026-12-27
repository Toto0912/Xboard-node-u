package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/logevent"
	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/cedar2025/xboard-node/internal/testutil"
	"github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

type reloadEvent struct{ logevent.Event }

func (r *reloadEvent) Enabled() bool                 { return true }
func (r *reloadEvent) TryEmit(e logevent.Event) bool { r.Event = e; return true }

func TestNodeLogReloadRejections(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code string
	}{
		{nlog.ErrOwnership, "log_target_unowned"},
		{nlog.ErrConflict, "log_target_conflict"},
		{nlog.ErrBudget, "log_rotation_budget_rejected"},
		{errLogDestination, "log_target_unavailable"},
		{errReloadConfig, "config_validation_failed"},
		{&net.OpError{Op: "listen", Err: net.ErrClosed}, "config_validation_failed"},
	} {
		wrapped := fmt.Errorf("private path in error: %w", tc.err)
		var e reloadEvent
		logevent.EmitApp(&e, logevent.Identity{Scope: "process"}, time.Now(), "WARN", reloadRejection(wrapped))
		if e.Scope != "process" || e.Code != tc.code || e.Message == "" || strings.Contains(e.Message, "private path") || strings.Contains(e.Message, "reload complete") {
			t.Fatalf("wrong rejection for %s: %s %s", tc.code, e.Code, e.Message)
		}
	}
	t.Log("R08 wrapped errors produce fixed process events without error text")
}

// Run the real watcher, service manager, REST bootstrap and listener in
// a child. Changing YAML deliberately has different semantics from WS.
func TestNodeLogYAML(t *testing.T) {
	const child = "XB_TEST_NODE_LOG_CONFIG"
	if path := os.Getenv(child); path != "" {
		root, err := config.LoadRoot(path)
		if err != nil {
			t.Fatal(err)
		}
		config.InitLogger(root.Config.Log)
		runWithReload(root, path)
		return
	}
	for _, kind := range []string{"xray", "singbox"} {
		t.Run("F1-09/"+kind, func(t *testing.T) {
			const uuid = "11111111-1111-4111-8111-111111111111"
			dir := t.TempDir()
			listen := func() net.Listener {
				l, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				return l
			}
			echo := listen()
			defer echo.Close()
			go func() {
				for {
					c, e := echo.Accept()
					if e != nil {
						return
					}
					go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
				}
			}()
			port := testutil.TCPPort(t)
			var override atomic.Bool
			var starts atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/handshake"):
					starts.Add(1)
					fmt.Fprint(w, "{}")
				case strings.HasSuffix(r.URL.Path, "/config"):
					extra := ""
					if override.Load() {
						extra = `,"kernel_log_level":"info"`
					}
					fmt.Fprintf(w, `{"protocol":"vless","listen_ip":"127.0.0.1","server_port":%d,"network":"tcp"%s}`, port, extra)
				case strings.HasSuffix(r.URL.Path, "/user"):
					fmt.Fprintf(w, `{"users":[{"id":1,"uuid":%q}]}`, uuid)
				default:
					fmt.Fprint(w, "{}")
				}
			}))
			defer srv.Close()
			path := filepath.Join(dir, "node.yml")
			write := func(level string) {
				t.Helper()
				route := "  custom_route: [{ip_cidr: [127.0.0.1/32], outbound: direct}]\n"
				if kind == "xray" {
					route = "  custom_route: [{type: field, ip: [127.0.0.1/32], outboundTag: direct}]\n  custom_outbound: [{tag: direct, protocol: freedom, settings: {finalRules: [{action: allow, ip: [127.0.0.1/32]}]}}]\n"
				}
				data := fmt.Sprintf("panel: {url: %q, token: fixture, node_id: 17}\nlog: {level: debug}\nkernel:\n  type: %s\n  config_dir: %q\n  log_level: %s\n%s", srv.URL, kind, dir, level, route)
				if err := os.WriteFile(path+".next", []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(path+".next", path); err != nil {
					t.Fatal(err)
				}
			}
			write("warn")
			output := filepath.Join(dir, "child.log")
			file, err := os.Create(output)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNodeLogYAML$")
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), child+"="+path)
			cmd.Stdout = file
			cmd.Stderr = file
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait(); close(done) }()
			defer func() { cancel(); <-done }()
			read := func() string {
				data, err := os.ReadFile(output)
				if err != nil {
					t.Fatal(err)
				}
				return string(data)
			}
			wait := func(token string, n int) {
				t.Helper()
				until := time.Now().Add(10 * time.Second)
				for strings.Count(read(), token) < n {
					select {
					case err := <-done:
						t.Fatalf("early exit %v: %s", err, read())
					case <-time.After(20 * time.Millisecond):
					}
					if time.Now().After(until) {
						t.Fatalf("waiting for %s: %s", token, read())
					}
				}
			}
			connect := func() net.Conn {
				t.Helper()
				raw, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				client, err := vless.NewClient(uuid, "", nil)
				if err != nil {
					t.Fatal(err)
				}
				c, err := client.DialConn(raw, M.ParseSocksaddr(echo.Addr().String()))
				if err != nil {
					raw.Close()
					t.Fatal(err)
				}
				return c
			}
			ping := func(c net.Conn, seq byte) {
				t.Helper()
				c.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err := c.Write([]byte{seq}); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, 1)
				if _, err := io.ReadFull(c, buf); err != nil || buf[0] != seq {
					t.Fatalf("echo %d: %v", seq, err)
				}
			}
			stopped := func(c net.Conn) {
				t.Helper()
				c.SetReadDeadline(time.Now().Add(2 * time.Second))
				_, err := c.Read(make([]byte, 1))
				if err == nil || os.IsTimeout(err) {
					t.Fatal("old TCP stream was not released", err)
				}
				c.Close()
			}
			active := "started, 1 users"
			marker := "listening tcp on 127.0.0.1:"
			if kind == "singbox" {
				marker = "tcp server started at 127.0.0.1:"
			}
			wait(active, 1)
			c := connect()
			ping(c, 1)
			write("info")
			wait(active, 2)
			wait(marker, 1)
			stopped(c)
			c = connect()
			ping(c, 2)
			write("invalid")
			wait("invalid kernel.log_level", 1)
			ping(c, 3)
			if starts.Load() != 2 {
				t.Fatal("invalid file caused restart")
			}
			override.Store(true)
			write("error")
			wait(active, 3)
			wait(marker, 2)
			stopped(c)
			c = connect()
			ping(c, 4)
			c.Close()
			if err = cmd.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			if err = <-done; err != nil {
				t.Fatalf("child: %v / %s", err, read())
			}
			out := read()
			if starts.Load() != 3 || strings.Count(out, active) != 3 || strings.Count(out, marker) != 2 || strings.Count(out, "reload complete") != 2 || strings.Count(out, "kernel log threshold verified") != 3 {
				t.Fatal("wrong reload, listener or threshold count", out)
			}
			for idx, want := range []string{"warn", "info", "info"} {
				token := fmt.Sprintf("level=%s generation=%d version=1", want, idx+1)
				if !strings.Contains(out, token) {
					t.Fatalf("missing %s: %s", token, out)
				}
			}
			for _, line := range strings.Split(out, "\n") {
				if strings.Contains(line, "kernel log threshold") || strings.Contains(line, "invalid kernel.log_level") || strings.Contains(line, marker) {
					t.Log(line)
				}
			}
			t.Logf("port=%d starts=3 reloads=2, both valid edits closed old streams; invalid edit preserved echo 2 -> 3", port)
		})
	}
}
