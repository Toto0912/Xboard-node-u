package config

import (
	"strings"
	"testing"
)

func TestNodeLogConfig(t *testing.T) {
	const panel = `panel: {url: "https://fixture.invalid", token: local, node_id: 17}
`
	t.Run("F1-05/legacy", func(t *testing.T) {
		path := writeTemp(t, panel)
		single, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		root, err := LoadRoot(path)
		if err != nil {
			t.Fatal(err)
		}
		if single.Kernel.LogLevel != "warn" || root.Kernel.LogLevel != "warn" {
			t.Fatal("default changed")
		}
	})
	t.Run("F1-05/inheritance", func(t *testing.T) {
		root, err := LoadRoot(writeTemp(t, `kernel: {type: xray, log_level: " Warning "}
log: {level: error}
instances:
 - id: a
   panel: {url: "https://a.invalid", token: fixture, node_id: 17}
 - id: b
   panel: {url: "https://b.invalid", token: fixture}
   kernel: {log_level: info}
   nodes:
    - node_id: 17
    - node_id: 23
      kernel: {log_level: " DEBUG "}
 - id: machine
   panel: {url: "https://a.invalid"}
   machine: {machine_id: 8, token: fixture}
   kernel: {type: singbox, log_level: error}
`))
		if err != nil {
			t.Fatal(err)
		}
		nodes, err := root.NormalizeInstances()
		if err != nil {
			t.Fatal(err)
		}
		static := nodes[1].ExpandNodes()
		cases := []*Config{nodes[0], static[0], static[1], nodes[2].ExpandMachineNode(23, "vless")}
		for i, want := range []string{"warn", "info", "debug", "error"} {
			c := cases[i]
			t.Logf("instance=%s node=%d kernel=%q app=%q", c.InstanceID, c.Panel.NodeID, c.Kernel.LogLevel, c.Log.Level)
			if c.Kernel.LogLevel != want || c.Log.Level != "error" {
				t.Fatalf("wrong inherited level, want %s", want)
			}
		}
	})
	t.Run("F1-05/invalid", func(t *testing.T) {
		for _, suffix := range []string{"kernel: {log_level: unknown}", "kernel: {log_level: '   '}", "nodes: [{node_id: 23, kernel: {log_level: verbose}}]"} {
			if _, err := LoadRoot(writeTemp(t, panel+suffix)); err == nil || !strings.Contains(err.Error(), "kernel.log_level") {
				t.Fatal(suffix, err)
			}
		}
	})
}
