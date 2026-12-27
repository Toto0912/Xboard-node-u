package panel

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
)

func TestAgentVersionFollowsDeployment(t *testing.T) {
	previous := agentVersion
	t.Cleanup(func() { SetAgentVersion(previous) })
	const build = "v2.5.1-test"
	SetAgentVersion(build)

	type report struct {
		path string
		body map[string]any
	}
	reports := make(chan report, 3)
	server, standalone := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		reports <- report{r.URL.Path, body}
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	machine := NewClient(config.PanelConfig{URL: server.URL, Token: "machine", MachineID: 3})
	defer machine.CloseIdleConnections()
	var empty [2]uint64
	mem := [2]uint64{100, 32}
	if err := machine.ReportMachineStatusContext(t.Context(), 12, mem, empty, empty, 1, 2); err != nil {
		t.Fatal(err)
	}
	got := <-reports
	if got.path != "/api/v2/server/machine/status" || got.body["agent_version"] != build ||
		got.body["machine_id"] != float64(3) || got.body["net"] == nil {
		t.Fatalf("unexpected machine status: %+v", got)
	}

	for _, client := range []*Client{standalone, machine.ForNode(7)} {
		if err := client.Report(map[int][2]int64{1: {11, 17}}, map[int][]string{}, nil, 0, mem, empty, empty, nil); err != nil {
			t.Fatal(err)
		}
		got := <-reports
		status, ok := got.body["status"].(map[string]any)
		if got.path != "/api/v2/server/report" || !ok || got.body["traffic"] == nil ||
			got.body["alive"] == nil || status["mem"] == nil || status["cpu"] != float64(0) {
			t.Fatalf("incomplete node report: %+v", got)
		}
		if _, atRoot := got.body["agent_version"]; atRoot {
			t.Error("unexpected top-level version on node report")
		}
		v, present := status["agent_version"]
		if client == standalone && (!present || v != build) || client != standalone && present {
			t.Fatalf("unexpected version on node report: %+v", got)
		}
	}
}
