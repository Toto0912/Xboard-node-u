package singbox

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	sbhttp "github.com/sagernet/sing-box/protocol/http"
	sbsocks "github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing/common/auth"
	N "github.com/sagernet/sing/common/network"
)

func TestUpgradeEmptySOCKSUsersRejectAnonymous(t *testing.T) {
	s := New(config.KernelConfig{LogLevel: "error"})
	defer s.Stop()
	n := &model.NodeSpec{Protocol: "socks", ListenIP: "127.0.0.1", ServerPort: freeTestPort(t)}
	if err := s.Start(n, testUsers[:1], kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RemoveUsers(testUsers[:1]); err != nil {
		t.Fatal(err)
	}
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", n.ServerPort), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatal(err)
	}
	if reply[1] != 255 {
		t.Fatalf("empty users enabled anonymous proxy: %v", reply)
	}
	if _, err := s.AddUsers(testUsers[:1]); err != nil {
		t.Fatal(err)
	}
}

// Run the update after HandleConnectionEx has selected its authenticator, but
// before it can hand the connection to the router. No timing or network needed.
type authHandshakeConn struct {
	net.Conn
	request *strings.Reader
	onRead  func()
}

func (c *authHandshakeConn) Read(b []byte) (int, error) {
	if c.onRead != nil {
		c.onRead()
		c.onRead = nil
	}
	return c.request.Read(b)
}

func (c *authHandshakeConn) Write(b []byte) (int, error) { return len(b), nil }

type authHandshakeRouter struct {
	adapter.Router
	users []string
}

func (r *authHandshakeRouter) RouteConnectionEx(_ context.Context, _ net.Conn, m adapter.InboundContext, _ N.CloseHandlerFunc) {
	r.users = append(r.users, m.User)
}

func TestUpgradeInboundAuthSnapshot(t *testing.T) {
	const connect = "CONNECT 127.0.0.1:80 HTTP/1.1\r\nHost: 127.0.0.1:80\r\n"
	const socksConnect = "\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x50"
	for _, proto := range []string{"http", "socks"} {
		t.Run(proto, func(t *testing.T) {
			ctx := auth.ContextWithUser(t.Context(), "inherited")
			logger := log.NewNOPFactory().Logger()
			router := new(authHandshakeRouter)
			var in adapter.Inbound
			var err error
			var anonymous, named string
			switch proto {
			case "http":
				in, err = sbhttp.NewInbound(ctx, router, logger, "test", option.HTTPMixedInboundOptions{})
				anonymous = connect + "\r\n"
				named = connect + "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("u:p")) + "\r\n\r\n"
			case "socks":
				in, err = sbsocks.NewInbound(ctx, router, logger, "test", option.SocksInboundOptions{})
				anonymous = "\x05\x01\x00" + socksConnect
				named = "\x05\x01\x02\x01\x01u\x01p" + socksConnect
			}
			if err != nil {
				t.Fatal(err)
			}
			update := func(users []auth.User) {
				t.Helper()
				if err := in.(adapter.UpdatableInbound[auth.User]).UpdateUsers(users); err != nil {
					t.Fatal(err)
				}
			}
			check := func(request string, onRead func(), want ...string) {
				t.Helper()
				router.users = nil
				server, client := net.Pipe()
				defer server.Close()
				defer client.Close()
				conn := &authHandshakeConn{Conn: server, request: strings.NewReader(request), onRead: onRead}
				in.(adapter.TCPInjectableInbound).NewConnection(ctx, conn, adapter.InboundContext{User: "original"}, nil)
				if !slices.Equal(router.users, want) {
					t.Fatalf("routed users = %q, want %q", router.users, want)
				}
			}
			users := []auth.User{{Username: "u", Password: "p"}}
			// A detour without local authentication preserves the incoming identity.
			check(anonymous, func() { update(users) }, "original")
			check(anonymous, nil)
			check(named, nil, "u")
			// An emptied managed user list must not enable anonymous access.
			update(nil)
			check(anonymous, nil)
			check(named, nil)
			update(users)
			check(named, nil, "u")
		})
	}
}
