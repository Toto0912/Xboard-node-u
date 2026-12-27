package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/testutil"
)

const logUser = `{"id":1,"uuid":"11111111-1111-4111-8111-111111111111"}`
const logOther = `{"id":2,"uuid":"22222222-2222-4222-8222-222222222222"}`

type logCalls struct{ starts, reloads, stops int }
type watchKernel struct {
	kernel.Kernel
	live kernel.LogLevelController
	logCalls
	sets  int
	fault string
}

func (w *watchKernel) Start(n *model.NodeSpec, u []model.UserSpec, c kernel.TLSCert) error {
	w.starts++
	return w.Kernel.Start(n, u, c)
}
func (w *watchKernel) Reload(n *model.NodeSpec, u []model.UserSpec, c kernel.TLSCert) error {
	w.reloads++
	return w.Kernel.Reload(n, u, c)
}
func (w *watchKernel) Stop() { w.stops++; w.Kernel.Stop() }
func (w *watchKernel) ReadLogLevel() (kernel.LogLevelState, error) {
	state, err := w.live.ReadLogLevel()
	switch w.fault {
	case "prepare":
		w.fault = ""
		return kernel.LogLevelState{}, errors.New("injected preparation failure")
	case "wrong":
		w.fault = ""
		state.Level = "unexpected"
	}
	return state, err
}
func (w *watchKernel) SetLogLevel(before kernel.LogLevelState, requested string) (kernel.LogLevelState, error) {
	w.sets++
	if w.fault == "apply" || w.fault == "rollback" {
		w.fault = ""
		return before, errors.New("injected write failure")
	}
	if w.fault == "overtake" {
		w.fault = ""
		if _, err := w.live.SetLogLevel(before, "debug"); err != nil {
			return kernel.LogLevelState{}, err
		}
	}
	receipt, err := w.live.SetLogLevel(before, requested)
	switch w.fault {
	case "readback":
		w.fault = "wrong"
	case "partial":
		w.fault = ""
		err = errors.New("failure after write")
	case "unknown":
		w.fault = "rollback"
		err = errors.New("failure before rollback")
	}
	return receipt, err
}

type wireReply struct {
	body, users, etag string
	status            int
}
type logWire struct {
	t                    *testing.T
	s                    *Service
	w                    *watchKernel
	port                 int
	ip                   string
	state                atomic.Pointer[wireReply]
	client               *websocket.Conn
	seq, commits         int
	conditions           chan string
	reports              atomic.Int64
	uploaded, downloaded atomic.Int64
}

func (p *logWire) body(value string) string {
	body := fmt.Sprintf(`{"node_id":17,"protocol":"vless","listen_ip":%q,"server_port":%d,"network":"tcp"`, p.ip, p.port)
	if value != "" {
		body += `,"kernel_log_level":` + value
	}
	return body + "}"
}
func (p *logWire) reply(value, users string, status int) {
	p.seq++
	p.state.Store(&wireReply{p.body(value), users, fmt.Sprintf("version-%d", p.seq), status})
}

func newLogWire(t *testing.T, kind, source, value, users string) *logWire {
	t.Helper()
	return newLogWireAt(t, kind, source, value, users, "127.0.0.1", testutil.TCPPort(t))
}

func newLogWireAt(t *testing.T, kind, source, value, users, ip string, port int, beforeStart ...func(*Service)) *logWire {
	t.Helper()
	p := &logWire{t: t, ip: ip, port: port, conditions: make(chan string, 64)}
	p.reply(value, users, 200)
	connected := make(chan *websocket.Conn, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data := p.state.Load()
		switch {
		case strings.HasSuffix(r.URL.Path, "/handshake"):
			if source == "WS" {
				fmt.Fprintf(w, `{"websocket":{"enabled":true,"ws_url":"ws://%s/events"}}`, r.Host)
			} else {
				fmt.Fprint(w, "{}")
			}
		case strings.HasSuffix(r.URL.Path, "/config"):
			p.conditions <- r.Header.Get("If-None-Match")
			if data.status != 200 {
				w.WriteHeader(data.status)
				return
			}
			w.Header().Set("ETag", data.etag)
			fmt.Fprint(w, data.body)
		case strings.HasSuffix(r.URL.Path, "/user"):
			if data.users == "304" {
				w.WriteHeader(304)
				return
			}
			fmt.Fprintf(w, `{"users":[%s]}`, data.users)
		case strings.HasSuffix(r.URL.Path, "/report"):
			var payload struct {
				Traffic map[int][2]int64 `json:"traffic"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Error(err)
			}
			p.reports.Add(1)
			for _, v := range payload.Traffic {
				p.uploaded.Add(v[0])
				p.downloaded.Add(v[1])
			}
			fmt.Fprint(w, "{}")
		case r.URL.Path == "/events":
			upgrader := websocket.Upgrader{}
			c, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			if err = c.WriteMessage(websocket.TextMessage, []byte(`{"event":"auth.success"}`)); err != nil {
				t.Error(err)
				return
			}
			connected <- c
			for {
				if _, _, err := c.ReadMessage(); err != nil {
					return
				}
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	cfg := &config.Config{Panel: config.PanelConfig{URL: server.URL, NodeID: 17, Token: "fixture"}, Kernel: config.KernelConfig{Type: kind, ConfigDir: t.TempDir(), LogLevel: "warn"}}
	if kind == "xray" {
		cfg.Kernel.CustomRoute = []map[string]any{{"type": "field", "ip": []string{"127.0.0.1/32"}, "outboundTag": "direct"}}
		cfg.Kernel.CustomOutbound = []map[string]any{{"tag": "direct", "protocol": "freedom", "settings": map[string]any{"finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.1/32"}}}}}}
	} else {
		cfg.Kernel.CustomRoute = []map[string]any{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "direct"}}
	}
	s := New(cfg)
	for _, attach := range beforeStart {
		attach(s)
	}
	p.s = s
	p.w = &watchKernel{Kernel: s.kernel, live: s.kernel.(kernel.LogLevelController)}
	s.kernel = p.w
	t.Cleanup(s.stopKernel)
	t.Cleanup(s.source.(interface{ CloseIdleConnections() }).CloseIdleConnections)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	if err := s.initialSetup(ctx); err != nil {
		t.Fatal(err)
	}
	if source == "WS" {
		done := make(chan struct{})
		go func() { defer close(done); s.wsClient.Run(ctx) }()
		t.Cleanup(func() { cancel(); <-done })
		select {
		case p.client = <-connected:
		case <-time.After(3 * time.Second):
			t.Fatal("missing WS connection")
		}
		// Consume authentication separately so a reconnect poll cannot supply
		// the first config in this WS-only test.
		select {
		case <-s.wsStatus.NotifyCh():
			status, ok := s.wsStatus.Drain()
			if !ok || !status.Connected {
				t.Fatal("bad WS status")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("missing WS auth")
		}
		p.update(value)
		p.push("sync.users", `"users":[`+users+"]")
	} else {
		t.Logf("REST bootstrap if-none-match=%q body=%s", <-p.conditions, p.state.Load().body)
	}
	return p
}

func (p *logWire) push(event, payload string) {
	p.t.Helper()
	frame := fmt.Sprintf(`{"event":%q,"data":{"node_id":17,%s}}`, event, payload)
	if err := p.client.WriteMessage(websocket.TextMessage, []byte(frame)); err != nil {
		p.t.Fatal(err)
	}
	select {
	case ev := <-p.s.wsEvents:
		if string(ev.Type) != event {
			p.t.Fatalf("wrong event %v", ev.Type)
		}
		if ev.Config != nil {
			p.t.Logf("WS frame=%s decoded=%q", frame, ev.Config.KernelLogLevel)
		}
		p.s.handleWSEvent(p.t.Context(), ev)
	case <-time.After(3 * time.Second):
		p.t.Fatal("no WS event", event)
	}
}

func (p *logWire) poll() {
	p.t.Helper()
	s := p.s
	s.pullViaAPIAsync(p.t.Context())
	select {
	case result := <-s.pullResults:
		if result.commitConfig != nil {
			commit := result.commitConfig
			result.commitConfig = func() { p.commits++; commit() }
		}
		decoded := "<none>"
		if result.config != nil {
			decoded = result.config.KernelLogLevel
		}
		data := p.state.Load()
		p.t.Logf("REST if-none-match=%q status=%d tag=%s body=%s decoded=%q confirmed=%v", <-p.conditions, data.status, data.etag, data.body, decoded, result.configConfirmed)
		s.applyPullResult(p.t.Context(), result)
	case <-time.After(4 * time.Second):
		p.t.Fatal("missing REST result")
	}
}

func (p *logWire) update(value string) {
	p.t.Helper()
	if p.client != nil {
		p.push("sync.config", `"config":`+p.body(value))
		return
	}
	p.reply(value, "304", 200)
	p.poll()
}

func (p *logWire) check(want string) kernel.LogLevelState {
	p.t.Helper()
	state, err := p.w.live.ReadLogLevel()
	l := p.s.level
	p.t.Logf("listener=%d state=%+v calls=%+v sets=%d WS version=%d applied=%+v pending=%+v unknown=%v ETag callbacks=%d", p.port, state, p.w.logCalls, p.w.sets, p.s.configMutSeq, l.applied, l.pending, l.unknown, p.commits)
	if err != nil || state.Level != want || l.effective != want || l.pending != nil || l.unknown || p.s.cfg.Kernel.LogLevel != "warn" || p.s.appliedState.Config.KernelLogLevel != l.applied.requested || p.s.lastConfigHash != computeConfigHash(p.s.appliedState.Config) {
		p.t.Fatalf("want %s err=%v status=%+v", want, err, l)
	}
	return state
}

// Keep one native VLESS connection to a private TCP echo target. Neither
// endpoint retries, so a listener replacement cannot hide a lost stream.
func (p *logWire) stream() func() {
	p.t.Helper()
	check := p.accountStream(p.s.appliedState.Users[0].UUID)
	return func() {
		p.t.Helper()
		if err := check(); err != nil {
			p.t.Fatal(err)
		}
	}
}

func (p *logWire) accountStream(uuid string) func() error {
	t := p.t
	t.Helper()
	echo, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		c, e := echo.Accept()
		if e == nil {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}
	}()
	raw, err := net.DialTimeout("tcp4", fmt.Sprintf("%s:%d", p.ip, p.port), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	client, err := vless.NewClient(uuid, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := client.DialConn(raw, M.ParseSocksaddr(echo.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	seq := 0
	return func() error {
		t.Helper()
		seq++
		msg := fmt.Sprintf("tcp-seq-%04d", seq)
		raw.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.WriteString(conn, msg); err != nil {
			return err
		}
		data := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, data); err != nil || string(data) != msg {
			return fmt.Errorf("echo %q != %q: %v", data, msg, err)
		}
		t.Logf("connection=%s->%s echo=%s", raw.LocalAddr(), raw.RemoteAddr(), msg)
		return nil
	}
}

func TestNodeLogSameID(t *testing.T) {
	for _, pair := range [][2]string{{"xray", "xray"}, {"singbox", "singbox"}, {"singbox", "xray"}} {
		t.Run("F1-06/"+pair[0]+"-"+pair[1], func(t *testing.T) {
			a := newLogWire(t, pair[0], "REST", `"info"`, logUser)
			b := newLogWireAt(t, pair[1], "WS", `"error"`, logUser, "127.0.0.2", a.port)
			t.Logf("node=17 A=%s %s:%d B=%s %s:%d", a.s.cfg.Panel.URL, a.ip, a.port, b.s.cfg.Panel.URL, b.ip, b.port)
			echoA, echoB := a.stream(), b.stream()
			echoA()
			echoB()
			a0, b0 := a.check("info"), b.check("error")
			a.update(`"debug"`)
			a1 := a.check("debug")
			if b.check("error") != b0 || a1.Generation != a0.Generation {
				t.Fatal("A affected B or replaced listener")
			}
			echoA()
			echoB()
			b.update(`"info"`)
			if b.check("info").Generation != b0.Generation || a.check("debug") != a1 {
				t.Fatal("B affected A or replaced listener")
			}
			echoA()
			echoB()
			b.s.stopKernel()
			if a.check("debug") != a1 {
				t.Fatal("closing B affected A")
			}
			echoA()
		})
	}
}

func TestNodeLogLevelApply(t *testing.T) {
	for _, kind := range []string{"xray", "singbox"} {
		for _, source := range []string{"REST", "WS"} {
			t.Run("F1-07/"+kind+"/"+source, func(t *testing.T) {
				p := newLogWire(t, kind, source, `"info"`, logUser)
				before := p.check("info")
				echo := p.stream()
				echo()
				for round := 1; round <= 3; round++ {
					for _, level := range []string{"warn", "info"} {
						p.update(fmt.Sprintf("%q", level))
						state := p.check(level)
						echo()
						if state.Generation != before.Generation || state.Version != before.Version+1 || p.w.logCalls != (logCalls{starts: 1}) {
							t.Fatal("replaced listener or incorrect version")
						}
						before = state
					}
				}
				if p.w.sets != 6 || source == "REST" && p.commits != 6 {
					t.Fatal("unexpected calls")
				}
			})
			t.Run("F1-10/"+kind+"/"+source, func(t *testing.T) {
				p := newLogWire(t, kind, source, `"info"`, logUser)
				before := p.check("info")
				echo := p.stream()
				echo()
				for _, fault := range []string{"prepare", "apply", "partial", "readback", "unknown"} {
					hash, commits, applied := p.s.lastConfigHash, p.commits, p.s.level.applied
					p.w.fault = fault
					p.update(`"warn"`)
					actual, err := p.w.live.ReadLogLevel()
					unknown := fault == "unknown"
					t.Logf("fault=%s actual=%+v unknown=%v pending=%+v calls=%+v ETag before=%d after=%d", fault, actual, p.s.level.unknown, p.s.level.pending, p.w.logCalls, commits, p.commits)
					if err != nil || actual.Generation != before.Generation || p.s.level.pending == nil || p.s.level.unknown != unknown || !unknown && actual.Level != "info" || unknown && actual.Level != "warn" || p.commits != commits || p.s.lastConfigHash != hash || p.s.level.applied != applied || p.s.appliedState.Config.KernelLogLevel != "info" || p.w.logCalls != (logCalls{starts: 1}) {
						t.Fatal("unconfirmed write committed or rollback lost", fault, err)
					}
					echo()
					p.update(`"warn"`)
					p.check("warn")
					echo()
					p.update(`"info"`)
					state := p.check("info")
					echo()
					if p.w.logCalls != (logCalls{starts: 1}) || state.Generation != before.Generation {
						t.Fatal("failure caused restart")
					}
				}
			})
		}
	}
}
func TestNodeLogLevelOrdering(t *testing.T) {
	for _, kind := range []string{"xray", "singbox"} {
		t.Run("F1-11/"+kind+"/ABA", func(t *testing.T) {
			p := newLogWire(t, kind, "WS", `"info"`, logUser)
			s := p.s
			echo := p.stream()
			echo()
			first := p.check("info")
			stale := *s.lastConfig
			stale.KernelLogLevel = "error"
			committed := false
			result := pullResult{config: &stale, configHash: computeConfigHash(&stale), configMutSeq: s.configMutSeq, userMutSeq: s.userMutSeq, commitConfig: func() { committed = true }}
			for _, value := range []string{`"info"`, `"warn"`, `" Warning "`, `"info"`} {
				p.update(value)
				echo()
			}
			if s.configMutSeq != result.configMutSeq+4 || p.w.sets != 2 {
				t.Fatal("lost equivalent WS or ABA event")
			}
			source := s.source
			s.source = nil
			s.applyPullResult(t.Context(), result)
			s.source = source
			state := p.check("info")
			if committed || state.Generation != first.Generation || p.w.sets != 2 || s.level.pending != nil {
				t.Fatal("late ETag or stale level")
			}
			if _, err := p.w.live.SetLogLevel(first, "error"); err == nil {
				t.Fatal("accepted stale rollback")
			}
			echo()
			p.w.fault = "unknown"
			p.update(`"error"`)
			if !s.level.unknown {
				t.Fatal("expected rollback failure")
			}
			// A newer complete snapshot equal to the last successful hash must
			// repair the actual object, rather than skipping it on hash equality.
			p.update(`"info"`)
			p.check("info")
			echo()
			if p.w.logCalls != (logCalls{starts: 1}) {
				t.Fatal("unexpected restart")
			}
			p.w.fault = "overtake"
			p.update(`"warn"`)
			current, err := p.w.live.ReadLogLevel()
			if err != nil || current.Level != "debug" || !s.level.unknown || s.level.effective != "" {
				t.Fatal("stale rollback overwrote another write", current, err)
			}
			p.update(`"info"`)
			p.check("info")
			echo()
			s.handleWSEvent(t.Context(), controlplane.Event{Type: controlplane.EventSyncConfig, Config: nil})
			p.check("info")
		})
		t.Run("F1-08/"+kind+"/withdraw", func(t *testing.T) {
			p := newLogWire(t, kind, "WS", `"info"`, logUser)
			before := p.check("info")
			p.reply("", "304", 304)
			p.poll()
			p.reply("", "304", 204)
			p.poll()
			p.s.applyPullResult(t.Context(), pullResult{configMutSeq: p.s.configMutSeq, userMutSeq: p.s.userMutSeq})
			p.push("sync.user.delta", `"action":"add","users":[`+logOther+"]")
			p.push("sync.user.delta", `"action":"remove","users":[`+logOther+"]")
			p.update(`"info"`)
			if p.check("info") != before || p.w.sets != 0 {
				t.Fatal("incremental event changed threshold")
			}
			p.update("")
			p.check("warn")
			p.update(`"info"`)
			p.check("info")
			p.update(`""`)
			p.check("warn")
			if p.s.level.applied.requested != "" || p.w.logCalls != (logCalls{starts: 1}) {
				t.Fatal("withdrawal")
			}
		})
		for _, source := range []string{"REST", "WS"} {
			t.Run("F1-08/"+kind+"/"+source+"/idle", func(t *testing.T) {
				p := newLogWire(t, kind, source, `"info"`, "")
				for _, input := range []string{`"error"`, `""`, `"info"`} {
					p.update(input)
					if p.w.logCalls != (logCalls{}) || p.s.level.pending == nil || p.s.level.effective != "" || p.w.IsRunning() {
						t.Fatal("activated idle listener", p.w.logCalls)
					}
					t.Logf("idle pending=%+v calls=%+v", p.s.level.pending, p.w.logCalls)
				}
				if source == "REST" {
					p.reply("", logUser, 304)
					p.poll()
				} else {
					p.push("sync.user.delta", `"action":"add","users":[`+logUser+"]")
				}
				p.check("info")
				if p.w.logCalls != (logCalls{starts: 1}) {
					t.Fatal("first user did not activate once")
				}
				p.stream()()
			})
		}
	}
}
