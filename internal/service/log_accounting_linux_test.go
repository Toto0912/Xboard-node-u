package service

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/logstore"
	"github.com/cedar2025/xboard-node/internal/testutil"
	"github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

// Poll only to allow asynchronous native counters to catch up. An excess,
// including even one byte on an idle reader, fails on the first sample.
func assertLogAccounting(t *testing.T, p *logWire, want int64) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for {
		users, _, _, err := p.w.GetUserTraffic(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for uid, v := range users {
			if uid != 1 && v != [2]int64{} {
				t.Fatal("unexpected account", uid, v)
			}
		}
		v := users[1]
		if v[0] > want || v[1] > want {
			t.Fatalf("F4-17 excess bytes: expected %d got %v", want, v)
		}
		if v == [2]int64{want, want} {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("F4-17 did not converge: expected %d got %v", want, v)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestNodeLogCountedEcho(t *testing.T) {
	for _, kind := range []string{"singbox", "xray"} {
		for _, mode := range []string{"off", "on", "follow"} {
			t.Run("F4-17/"+kind+"/"+mode, func(t *testing.T) {
				h := startTestHistory(t)
				if mode == "off" {
					pol := h.opts.Policy
					pol.Mode = "off"
					h.m.Configure(pol)
				}
				p := newLogWireAt(t, kind, "REST", `"info"`, logUser+","+logOther, "127.0.0.1", testutil.TCPPort(t), h.bind)
				assertLogAccounting(t, p, 0)
				var readCount int
				read := func() {}
				if mode == "follow" {
					var r *logstore.Reader
					deadline := time.Now().Add(5 * time.Second)
					for {
						var err error
						r, err = logstore.OpenReader(h.opts.Dir, h.opts.StateDir)
						if err == nil {
							if _, err = r.Catalog(); err == nil {
								break
							}
							r.Close()
						}
						if time.Now().After(deadline) {
							t.Fatal(err)
						}
						time.Sleep(10 * time.Millisecond)
					}
					defer r.Close()
					f, err := (logstore.Selector{All: true}).Resolve(logstore.Catalog{})
					if err != nil {
						t.Fatal(err)
					}
					var cursor logstore.Cursor
					read = func() {
						rows, rep, err := r.Next(t.Context(), f, &cursor, 200)
						if err != nil || rep.Bad > 0 || rep.Gap || rep.Incomplete {
							t.Fatal(err, rep)
						}
						readCount += len(rows)
					}
				}
				read()
				assertLogAccounting(t, p, 0)
				tcp := p.stream()
				u, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer u.Close()
				go func() {
					var buf [2048]byte
					for {
						n, from, err := u.ReadFrom(buf[:])
						if err != nil {
							return
						}
						if _, err = u.WriteTo(buf[:n], from); err != nil {
							return
						}
					}
				}()
				client, err := vless.NewClient("11111111-1111-4111-8111-111111111111", "", nil)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := net.DialTimeout("tcp4", fmt.Sprintf("%s:%d", p.ip, p.port), 2*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer raw.Close()
				conn, err := client.DialPacketConn(raw, M.ParseSocksaddr(u.LocalAddr().String()))
				if err != nil {
					t.Fatal(err)
				}
				var want int64
				for i := 0; i < 6; i++ {
					if i == 2 {
						p.update(`"warn"`)
						p.check("warn")
					}
					if i == 4 {
						p.reply(`"warn"`, logUser, 200)
						p.poll()
						if len(p.s.appliedState.Users) != 1 {
							t.Fatal("revocation not applied")
						}
					}
					tcp()
					want += 12
					assertLogAccounting(t, p, want)
					msg := bytes.Repeat([]byte{byte(30 + i)}, 256)
					got := make([]byte, len(msg))
					raw.SetDeadline(time.Now().Add(4 * time.Second))
					if n, e := conn.Write(msg); e != nil || n != len(msg) {
						t.Fatal(n, e)
					}
					if _, e := io.ReadFull(conn, got); e != nil || !bytes.Equal(got, msg) {
						t.Fatal("datagram", i, e)
					}
					want += int64(len(msg))
					assertLogAccounting(t, p, want)
					read()
					if i == 2 {
						p.s.trackAndEnforce(t.Context())
						p.s.pushReportSync(3 * time.Second)
						if p.uploaded.Load() != want || p.downloaded.Load() != want {
							t.Fatal("first increment", want, p.uploaded.Load(), p.downloaded.Load())
						}
					}
				}
				for i := 0; i < 12; i++ {
					read()
					assertLogAccounting(t, p, want)
				}
				p.s.stopKernel()
				p.s.pushReportSync(3 * time.Second)
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				h.m.Close()
				if err = h.m.Wait(ctx); err != nil {
					t.Fatal(err)
				}
				read()
				if mode == "follow" && readCount == 0 || mode == "off" && h.m.Stats().Submitted != 0 {
					t.Fatal("unexpected history mode")
				}
				if p.uploaded.Load() != want || p.downloaded.Load() != want || p.reports.Load() != 2 {
					t.Fatal("final increment", want, p.uploaded.Load(), p.downloaded.Load(), p.reports.Load())
				}
				t.Logf("F4-17 %s %s tcp=6x12 udp=6x256 idle_delta=0 poll_limit_ms=4000 first=804 final_delta=804 up=%d down=%d reports=%d rows=%d", kind, mode, p.uploaded.Load(), p.downloaded.Load(), p.reports.Load(), readCount)
			})
		}
	}
}
