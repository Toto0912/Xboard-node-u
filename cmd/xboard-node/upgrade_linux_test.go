//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
)

func TestUpgradeSafeFieldLocation(t *testing.T) {
	for _, field := range []string{"outbound", "secret-marker"} {
		rule := map[string]any{"action": "reject", "domain_suffix": []string{"private.example.org"}, field: "secret-value"}
		data, err := json.Marshal([]config.LocalFileSettings{{Instance: "demo", NodeID: 41, Kernel: config.KernelConfig{Type: "singbox", LogLevel: "info", CustomRoute: []map[string]any{rule}}}})
		if err != nil {
			t.Fatal(err)
		}
		err = checkUpgradeInputs(bytes.NewReader(data))
		if err == nil || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "private") || !strings.Contains(err.Error(), "node 41") || !strings.Contains(err.Error(), "route.rules[0]") {
			t.Fatal(err)
		}
		if field == "outbound" && !strings.Contains(err.Error(), ".outbound") {
			t.Fatal(err)
		}
	}
}

func TestUpgradeMergedRuleSources(t *testing.T) {
	type obj = map[string]any
	good := obj{"action": "reject", "domain_suffix": []string{"private.example"}}
	bad := obj{"action": "reject", "domain_suffix": []string{"private.example"}, "outbound": "secret-value"}
	nested := obj{"type": "logical", "mode": "or", "rules": []obj{{"domain": "example.org"}, {"domain": "private.example", "outbound": "secret-value"}}, "action": "reject"}
	for _, tc := range []struct {
		name          string
		file          obj
		inline        []obj
		want, exclude string
	}{
		{"valid", obj{"route": obj{"rules": []obj{good}}}, []obj{good}, "", ""},
		{"file", obj{"route": obj{"rules": []obj{good, bad}}}, []obj{good}, "kernel.custom_config.route.rules[1].outbound (merged route.rules[1].outbound)", "inline"},
		{"inline", obj{"route": obj{"rules": []obj{good, good}}}, []obj{good, bad}, "kernel.custom_route[1].outbound (merged route.rules[3].outbound)", "kernel.custom_config"},
		{"nested", obj{"route": obj{"rules": []obj{good}}}, []obj{nested}, "kernel.custom_route[0].rules[1] (merged route.rules[1].rules[1])", "kernel.custom_config"},
		{"dns", obj{"dns": obj{"rules": []obj{{"action": "reject", "domain": "private.example", "server": "secret-value"}}}}, []obj{good}, "kernel.custom_config.dns.rules[0].server (merged dns.rules[0].server)", "inline"},
		{"ambiguous", obj{"outbounds": []obj{{"type": "secret-value"}}}, []obj{good}, "kernel.custom_config or inline kernel configuration (kernel.custom_route)", "merged"},
		{"read", obj{"route": obj{"rules": "secret-value"}}, []obj{good}, "kernel.custom_config", "inline"},
		{"fileOnly", obj{"route": obj{"rules": []obj{bad}}}, nil, "kernel.custom_config.route.rules[0].outbound", "inline"},
		{"inlineOnly", nil, []obj{bad}, "kernel.custom_route[0].outbound", "kernel.custom_config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.KernelConfig{Type: "singbox", LogLevel: "info", CustomRoute: tc.inline}
			if tc.file != nil {
				cfg.CustomConfig = filepath.Join(t.TempDir(), "private certificate: route.rules[8].json")
				data, err := json.Marshal(tc.file)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(cfg.CustomConfig, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			err := checkUpgradeSettings([]config.LocalFileSettings{{Instance: "demo", NodeID: 42, Kernel: cfg}})
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q, got %v", tc.want, err)
			}
			for _, untrusted := range []string{"secret", "private", "certificate", "rules[8]", tc.exclude} {
				if strings.Contains(err.Error(), untrusted) {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestUpgradeOfflineConfig(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	file := filepath.Join(dir, "candidate.yml")
	write := func(path, src string) {
		if err := os.WriteFile(path, []byte(src), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(file, "panel: {url: 'http://127.0.0.1', node_id: 41, token: private-marker}\nkernel: {type: singbox, custom_config: rules.json}\n")
	write("rules.json", `{"route":{"rules":[{"action":"reject","domain_suffix":["private.domain"],"outbound":"block"}]}}`)
	if err := checkConfig(file); err == nil || !strings.Contains(err.Error(), "route.rules[0].outbound") || strings.Contains(err.Error(), "private") {
		t.Fatal(err)
	}
	write("rules.json", `{"route":{"rules":[{"action":"reject","domain_suffix":["private.domain"]}]}}`)
	if err := checkConfig(file); err != nil {
		t.Fatal(err)
	}
	if list, err := os.ReadDir(dir); err != nil || len(list) != 2 {
		t.Fatal("side effects", list, err)
	}
}
