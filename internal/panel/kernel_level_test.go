package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/gorilla/websocket"
)

func TestNodeLogLevelWire(t *testing.T) {
	for _, tc := range []struct{ name, value, want string }{
		{"omitted", "", ""}, {"empty", `""`, ""}, {"debug", `" DEBUG "`, "debug"}, {"info", `"info"`, "info"},
		{"warn", `"warn"`, "warn"}, {"alias", `" Warning "`, "warn"}, {"error", `"error"`, "error"},
		{"trace", `"TRACE"`, "!"}, {"fatal", `"fatal"`, "!"}, {"panic", `"panic"`, "!"}, {"unknown", `"quiet"`, "!"},
		{"blank", `"   "`, "!"}, {"null", "null", "!"}, {"bool", "true", "!"}, {"int", "0", "!"}, {"list", "[]", "!"}, {"map", "{}", "!"},
		{"duplicate", `null,"kernel_log_level":"info"`, "!"}, {"case-collision", `"warn","Kernel_Log_Level":false`, "!"},
	} {
		t.Run("F1-06/"+tc.name, func(t *testing.T) {
			body := `{"protocol":"vless","server_port":"10983","node_id":17`
			if tc.value != "" {
				body += `,"kernel_log_level":` + tc.value
			}
			body += "}"
			msg := wsMessage{Event: WSEventSyncConfig, Data: json.RawMessage(`{"node_id":17,"config":` + body + "}")}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/ws":
					u := websocket.Upgrader{}
					c, err := u.Upgrade(w, r, nil)
					if err != nil {
						t.Error(err)
						return
					}
					defer c.Close()
					if err := c.WriteJSON(msg); err != nil {
						t.Error(err)
					}
				case "/api/v2/server/config", "/api/v1/server/UniProxy/config":
					w.Header().Set("ETag", "demo")
					fmt.Fprint(w, body)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			check := func(path string, cfg *NodeConfig) {
				if tc.want == "!" {
					if cfg != nil {
						t.Errorf("%s accepted invalid %q", path, cfg.KernelLogLevel)
					}
					return
				}
				if cfg == nil || cfg.Protocol != "vless" || cfg.ServerPort != 10983 || cfg.KernelLogLevel != tc.want {
					t.Fatalf("%s incorrect decoding: %+v", path, cfg)
				}
			}
			for _, mid := range []int{0, 8} {
				client := NewClient(config.PanelConfig{URL: srv.URL, NodeID: 17, MachineID: mid})
				cfg, etag, err := client.GetConfigContext(ctx)
				client.CloseIdleConnections()
				if tc.want == "!" {
					if !errors.Is(err, ErrIncompatibleConfig) || etag != "" || !strings.Contains(err.Error(), "kernel_log_level") {
						t.Errorf("unsafe rejection: err=%v etag=%q", err, etag)
					}
				} else if err != nil || etag != "demo" {
					t.Fatal(err, etag)
				}
				check("REST", cfg)
			}
			c, _, err := websocket.DefaultDialer.DialContext(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+"/ws", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetReadDeadline(time.Now().Add(2 * time.Second))
			var m wsMessage
			if err = c.ReadJSON(&m); err != nil {
				t.Fatal(err)
			}
			var event WSEvent
			w := &WSClient{cfg: WSClientConfig{MachineID: 8}, onEvent: func(ev WSEvent) { event = ev }}
			w.handleMessage(m)
			if event.NodeID != 17 || (tc.want == "!" && event.Type != WSEventConfigPending) || (tc.want != "!" && event.Type != WSEventSyncConfig) {
				t.Fatal("wrong delivery", event.Type)
			}
			check("WS", event.Config)
			t.Logf("body=%s REST-v1 / REST-v2 / WS expected=%q event=%s", body, tc.want, event.Type)
		})
	}
}
