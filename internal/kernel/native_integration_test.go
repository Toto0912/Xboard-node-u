//go:build with_utls

package kernel_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/kernel/singbox"
	"github.com/cedar2025/xboard-node/internal/kernel/xray"
	"github.com/cedar2025/xboard-node/internal/logevent"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/testutil"
)

const logTestID = "11111111-1111-4111-8111-111111111111"

type nativeNode struct {
	kernel.Kernel
	*testutil.LogOwner
	n *model.NodeSpec
}

func newNativeNode(t *testing.T, kind, level string, node int, tlsMode int, site *httptest.Server, dnsPort int) *nativeNode {
	t.Helper()
	dir := t.TempDir()
	cfg := config.KernelConfig{Type: kind, ConfigDir: dir, LogLevel: level}
	n := &model.NodeSpec{Protocol: "vless", Network: "tcp", ListenIP: "127.0.0.1", ServerPort: testutil.TCPPort(t), TLS: tlsMode}
	var tc kernel.TLSCert
	if tlsMode == 2 {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		n.TLSSettings = map[string]any{"server_name": "localhost", "dest": "127.0.0.1", "server_port": site.Listener.Addr().(*net.TCPAddr).Port, "private_key": base64.RawURLEncoding.EncodeToString(key.Bytes()), "short_id": "0123456789abcdef"}
	} else if tlsMode == 1 {
		pair := site.TLS.Certificates[0]
		der, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		tc.CertPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})
		tc.KeyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}
	var k kernel.Kernel
	var custom string
	if kind == "xray" {
		cfg.CustomRoute = []map[string]any{
			{"type": "field", "domain": []string{"full:route.invalid"}, "outboundTag": "missing-test-tag"},
			{"type": "field", "ip": []string{"127.0.0.1/32"}, "outboundTag": "direct"},
		}
		cfg.CustomOutbound = []map[string]any{{"tag": "direct", "protocol": "freedom", "settings": map[string]any{"domainStrategy": "ForceIPv4", "finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.1/32"}}}}}}
		custom = fmt.Sprintf(`{"dns":{"servers":[{"address":"127.0.0.1","port":%d}],"queryStrategy":"UseIPv4"}}`, dnsPort)
	} else {
		cfg.CustomRoute = []map[string]any{
			{"domain": []string{"route.invalid"}, "action": "reject"},
			{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "direct"},
		}
		custom = fmt.Sprintf(`{"dns":{"servers":[{"type":"udp","tag":"test-dns","server":"127.0.0.1","server_port":%d}],"strategy":"ipv4_only"},"route":{"default_domain_resolver":"test-dns"}}`, dnsPort)
	}
	if dnsPort > 0 {
		cfg.CustomConfig = filepath.Join(dir, "local.json")
		if err := os.WriteFile(cfg.CustomConfig, []byte(custom), 0600); err != nil {
			t.Fatal(err)
		}
	} else {
		cfg.CustomRoute = nil
		cfg.CustomOutbound = nil
	}
	if kind == "xray" {
		k = xray.New(cfg)
	} else {
		k = singbox.New(cfg)
	}
	owner := testutil.NewLogOwner(node)
	k.(logevent.Producer).SetLogOwner(owner)
	t.Cleanup(k.Stop)
	if err := k.Start(n, []model.UserSpec{{ID: 1, UUID: logTestID}}, tc); err != nil {
		t.Fatal(kind, err)
	}
	a := &nativeNode{k, owner, n}
	a.events(t, "startup")
	return a
}
func (a *nativeNode) events(t *testing.T, step string) []logevent.Event {
	t.Helper()
	events := a.Take()
	for _, e := range events {
		if e.Scope != "node" || e.NodeID != a.Node || e.ListenPort != a.n.ServerPort || e.Generation != 1 || e.Source != "kernel" || e.Kernel != strings.ReplaceAll(a.Name(), "-", "") || strings.ContainsAny(e.Message, "@\r\n") || strings.Contains(e.Message, "invalid.") || strings.Contains(e.Message, "127.0.0.") {
			t.Fatal("wrong copy", e)
		}
		t.Logf("copy step=%s %d:%d %s/%s %s %s %s", step, e.NodeID, e.ListenPort, e.Kernel, e.Phase, e.NativeLevel, e.Module, e.Code)
	}
	if a.Dropped.Load() != 0 {
		t.Fatal("unexpected drop")
	}
	t.Logf("node=%d port=%d step=%s copies=%d", a.Node, a.n.ServerPort, step, len(events))
	return events
}
func (a *nativeNode) dial(t *testing.T) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", a.n.ServerPort), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	return c
}
func (a *nativeNode) badHandshake(t *testing.T, site *httptest.Server) {
	c := a.dial(t)
	defer c.Close()
	if a.n.TLS == 2 {
		// An ordinary local TLS client cannot authenticate as a REALITY client.
		// The name is deliberately absent from this loopback fixture.
		roots := x509.NewCertPool()
		roots.AddCert(site.Certificate())
		// The local HTTPS fallback accepts this name. The node only accepts
		// localhost. Finish the fixture response and close both directions.
		name := site.Certificate().DNSNames[0]
		if name == "localhost" {
			t.Fatal("fixture SNI must differ")
		}
		l := tls.Client(c, &tls.Config{ServerName: name, RootCAs: roots, MinVersion: tls.VersionTLS13})
		if err := l.Handshake(); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(l, "GET / HTTP/1.0\r\nHost: "+name+"\r\nConnection: close\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		if b, err := io.ReadAll(l); err != nil || !bytes.HasPrefix(b, []byte("HTTP/")) {
			t.Fatal("fallback response", err)
		}
		_ = l.Close()
	} else {
		_, _ = c.Write([]byte("invalid TLS frame\r\n"))
		_, _ = c.Read(make([]byte, 1))
	}
}

// Wait for the receiver before retiring an object or changing its threshold.
// An absent log has no positive notification. Bound that negative check after
// the completed local response, and check again for late events at shutdown.
func (a *nativeNode) awaitHandshake(t *testing.T, expect bool) {
	t.Helper()
	budget := 4 * time.Second
	if !expect {
		budget = time.Second
	}
	start := time.Now()
	for len(a.Ch) == 0 && time.Since(start) < budget {
		time.Sleep(5 * time.Millisecond)
	}
	t.Logf("port=%d expected=%t ready=%d elapsed=%s", a.n.ServerPort, expect, len(a.Ch), time.Since(start))
	if (len(a.Ch) > 0) != expect {
		t.Fatal("unexpected receiver state")
	}
}

func (a *nativeNode) set(t *testing.T, level string) {
	k := a.Kernel.(kernel.LogLevelController)
	prev, err := k.ReadLogLevel()
	if err != nil {
		t.Fatal(err)
	}
	after, err := k.SetLogLevel(prev, level)
	if err != nil || after.Level != level || after.Generation != prev.Generation {
		t.Fatal(after, err)
	}
}

func TestNodeLogWireNative(t *testing.T) {
	if which := os.Getenv("NODE_LOG_WIRE_CASE"); which != "" {
		if which == "F2-05" {
			exerciseLoopback(t)
			return
		}
		site := httptest.NewTLSServer(nil)
		defer site.Close()
		if which == "F2-01" {
			for _, mode := range []int{2, 1} {
				a := newNativeNode(t, "singbox", "warn", 17, mode, site, 0)
				a.badHandshake(t, site)
				a.awaitHandshake(t, true)
				a.Stop()
				events := a.events(t, "invalid-handshake")
				count := 0
				for _, e := range events {
					if e.Module == "inbound/vless" && e.NativeLevel == "ERROR" && e.Code == "tls_handshake_failed" {
						count++
					}
				}
				if count != 1 {
					t.Fatal(mode, events)
				}
			}
			return
		}
		a, b := newNativeNode(t, "xray", "info", 7, 2, site, 0), newNativeNode(t, "xray", "warn", 8, 2, site, 0)
		for r := range 2 {
			if r == 1 {
				a.set(t, "warn")
				b.set(t, "info")
			}
			for i, k := range []*nativeNode{a, b} {
				k.badHandshake(t, site)
				k.awaitHandshake(t, r == i)
				got := k.events(t, "SNI-mismatch")
				count := 0
				for _, e := range got {
					if e.Code == "tls_handshake_failed" {
						count++
						if e.NativeLevel != "Info" || e.Module != "transport/internet/tcp" {
							t.Fatal(e)
						}
					}
				}
				if (r == i && count != 1) || (r != i && count != 0) {
					t.Errorf("round=%d index=%d count=%d", r, i, count)
				}
			}
		}
		a.Stop()
		b.Stop()
		if len(a.events(t, "shutdown")) != 0 || len(b.events(t, "shutdown")) != 0 {
			t.Fatal("late log")
		}
		return
	}
	for _, id := range []string{"F2-01", "F2-03", "F2-05"} {
		t.Run(id, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 50*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNodeLogWireNative$", "-test.v")
			cmd.Env = append(os.Environ(), "NODE_LOG_WIRE_CASE="+id)
			text, err := cmd.CombinedOutput()
			t.Logf("subprocess:\n%s", text)
			if err != nil {
				t.Fatal(err)
			}
			if id == "F2-01" && bytes.Count(text, []byte("inbound/vless[vless-in]: process connection from ")) != 2 {
				t.Fatal("expected two original TLS errors")
			}
			if id == "F2-03" && bytes.Count(text, []byte("processed invalid connection")) != 2 {
				t.Fatal("expected two original INFO lines")
			}
		})
	}
}

func exerciseLoopback(t *testing.T) {
	dnsConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var queries atomic.Uint64
	server := &dns.Server{PacketConn: dnsConn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		queries.Add(1)
		_ = w.WriteMsg(new(dns.Msg).SetRcode(r, dns.RcodeNameError))
	})}
	go server.ActivateAndServe()
	defer server.Shutdown()
	dnsPort := dnsConn.LocalAddr().(*net.UDPAddr).Port
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		var b [2048]byte
		for {
			n, from, err := udp.ReadFrom(b[:])
			if err != nil {
				return
			}
			_, _ = udp.WriteTo(b[:n], from)
		}
	}()
	a := newNativeNode(t, "singbox", "warn", 17, 0, nil, dnsPort)
	b := newNativeNode(t, "xray", "info", 18, 0, nil, dnsPort)
	client, err := vless.NewClient(logTestID, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []*nativeNode{a, b} {
		for _, step := range []string{"tcp", "udp", "inbound", "dns", "route", "outbound"} {
			before := queries.Load()
			c := k.dial(t)
			switch step {
			case "tcp", "udp":
				var stream net.Conn
				if step == "udp" {
					stream, err = client.DialPacketConn(c, M.ParseSocksaddr(udp.LocalAddr().String()))
				} else {
					stream, err = client.DialConn(c, M.ParseSocksaddr(tcp.Addr().String()))
				}
				if err != nil {
					t.Fatal(err)
				}
				msg := []byte(fmt.Sprintf("echo-%s-%d", step, k.Node))
				got := make([]byte, len(msg))
				if _, err = stream.Write(msg); err != nil {
					t.Fatal(err)
				}
				if _, err = io.ReadFull(stream, got); err != nil || !bytes.Equal(got, msg) {
					t.Fatal(err, string(got))
				}
				t.Logf("echo=%q", got)
			case "inbound":
				_, _ = c.Write(bytes.Repeat([]byte{0xff}, 128))
				_ = c.(*net.TCPConn).CloseWrite()
				_, _ = io.Copy(io.Discard, c)
			default:
				address := step + ".invalid:443"
				if step == "outbound" {
					address = fmt.Sprintf("127.0.0.1:%d", testutil.TCPPort(t))
				}
				stream, err := client.DialConn(c, M.ParseSocksaddr(address))
				if err != nil {
					t.Fatal(err)
				}
				_, _ = stream.Write([]byte("local-test"))
				_, _ = io.Copy(io.Discard, stream)
			}
			_ = c.Close()
			time.Sleep(100 * time.Millisecond)
			events := k.events(t, step)
			t.Logf("step=%s queries=%d", step, queries.Load()-before)
			if step == "dns" && queries.Load() == before {
				t.Error("local DNS was not used")
			}
			want := map[string]string{"outbound": "connection_refused", "dns": "dns_error", "inbound": "request_rejected", "route": "route_error"}[step]
			if step == "route" && k.Node == 17 {
				want = ""
			} // reject intentionally closes the socket without an ERROR
			hits := 0
			for _, e := range events {
				if e.Code == want {
					hits++
				}
			}
			if want == "" && len(events) != 0 || want != "" && hits == 0 {
				t.Errorf("step=%s expected=%q events=%+v", step, want, events)
			}
			if (step == "inbound" || step == "outbound" || step == "route") && hits > 1 {
				t.Errorf("duplicate %s", step)
			}
		}
	}
	for _, k := range []*nativeNode{a, b} {
		k.Stop()
		k.events(t, "shutdown")
	}
}
