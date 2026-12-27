package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/cedar2025/xboard-node/internal/logpolicy"
	"gopkg.in/yaml.v3"
)

func TestNodeLogRootPolicyMatrix(t *testing.T) {
	cases := map[string]string{
		"single":     "panel: {url: https://demo.invalid, node_id: 17, token: local}\n",
		"multi":      "instances:\n  - panel: {url: https://a.invalid, node_id: 17, token: local}\n  - panel: {url: https://b.invalid, node_id: 17, token: local}\n",
		"machine":    "panel: {url: https://a.invalid}\nmachine: {machine_id: 8, token: local}\n",
		"standalone": "standalone:\n  enabled: true\n  node: {protocol: vless, server_port: 21000}\n  users: [{id: 1, uuid: '11111111-1111-1111-1111-111111111111'}]\n",
	}
	def, rot := logpolicy.Defaults()
	for name, body := range cases {
		for _, policy := range []string{"", "auto", "on", "off"} {
			for _, mode := range []string{"", "auto", "internal", "external"} {
				h, r := def, rot
				b := body + "kernel: {log_level: error}\nlog: {output: stderr, level: info}\n"
				if policy != "" {
					b += "log_history: {mode: \"" + policy + "\"}\n"
					h.Mode = policy
				}
				if mode != "" {
					b += "log_file_rotation: {mode: " + mode + "}\n"
					r.Mode = mode
				}
				root, err := LoadRoot(writeTemp(t, b))
				if err != nil {
					t.Fatalf("%s %s/%s %v", name, policy, mode, err)
				}
				if root.LogHistory != h || root.LogFileRotation != r {
					t.Fatal(name, policy, mode)
				}
				ins, err := root.NormalizeInstances()
				if err != nil || len(ins) == 0 {
					t.Fatal(name, err)
				}
				for _, i := range ins {
					if i.Kernel.LogLevel != "error" || i.Log.Level != "info" || i.Log.Output != "stderr" {
						t.Fatal(name, i.Kernel.LogLevel, i.Log)
					}
				}
				data, err := yaml.Marshal(root)
				if err != nil {
					t.Fatal(err)
				}
				var round RootConfig
				if err = yaml.Unmarshal(data, &round); err != nil || round.LogHistory != h || round.LogFileRotation != r {
					t.Fatal(err)
				}
			}
		}
		t.Logf("F3-02/25 shape=%s history=default,auto,on,off rotation=default,auto,internal,external combinations=16 output=stderr app=info kernel=error", name)
	}
	t.Setenv("apiHost", "https://legacy.invalid")
	t.Setenv("apiKey", "value")
	t.Setenv("nodeID", "17")
	t.Setenv("logLevel", "warn")
	cfg, err := LoadRoot(writeTemp(t, "kernel: {log_level: error}\nlog: {output: custom.log}\n"))
	if err != nil || cfg.Panel.NodeID != 17 || cfg.Log.Output != "custom.log" || cfg.Log.Level != "warn" || cfg.Kernel.LogLevel != "error" || cfg.LogHistory != def || cfg.LogFileRotation != rot {
		t.Fatal("legacy", err)
	}
	t.Log("F3-01/02 legacy_env node=17 app=warn kernel=error output=custom.log policies=defaults")
}

func TestNodeLogInvalidPolicyRejected(t *testing.T) {
	check := func(input, key string) {
		t.Helper()
		var cfg RootConfig
		err := yaml.Unmarshal([]byte(input), &cfg)
		if err == nil || !strings.Contains(err.Error(), key) {
			t.Fatal(input, key, err)
		}
	}
	for _, p := range []struct{ name, size, count string }{{"log_history", "segment_mib", "segments"}, {"log_file_rotation", "file_mib", "files"}} {
		for _, v := range []string{"0", "-1", "65", "9223372036854775808", "1.5", "true", "\"8\"", "null", "[2]"} {
			check(fmt.Sprintf("%s: {%s: %s}", p.name, p.size, v), p.name+"."+p.size)
		}
		for _, v := range []string{"0", "1", "17", "-1", "9223372036854775808", "false"} {
			check(fmt.Sprintf("%s: {%s: %s}", p.name, p.count, v), p.name+"."+p.count)
		}
		for _, prefix := range []string{"instances:\n  - ", "panel:\n  ", "instances:\n  - nodes:\n      - ", "log:\n  "} {
			check(prefix+p.name+": {mode: auto}", p.name)
		}
		for _, suffix := range []string{"{mode: wrong}", "{mode: true}", "0", "[]", "null", "{typo: 1}"} {
			check(p.name+": "+suffix, p.name)
		}
		check(fmt.Sprintf("%s: {%s: 64, %s: 5}", p.name, p.size, p.count), p.name)
		var cfg RootConfig
		if err := yaml.Unmarshal([]byte(fmt.Sprintf("%s: {%s: 64, %s: 4}", p.name, p.size, p.count)), &cfg); err != nil {
			t.Fatal(err)
		}
		t.Logf("F3-02/25 field=%s 64x4=ok 64x5=refused levels=4 types_and_ranges=21", p.name)
	}
	for _, d := range []string{"0", "31", "-1", "1.2"} {
		check("log_history: {retention_days: "+d+"}", "log_history.retention_days")
	}
}
