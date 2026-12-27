package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"gopkg.in/yaml.v3"
)

func TestNodeLogMigrationAndRollback(t *testing.T) {
	dir := t.TempDir()
	cfg, creds, meta := filepath.Join(dir, "config.yml"), filepath.Join(dir, "credentials.env"), filepath.Join(dir, "install-meta.json")
	data := []byte(`panel: {url: https://initial.invalid, node_id: 17, token_env: INITIAL}
kernel: {type: xray, log_level: warn, user_field: keep}
log: {output: /custom/application.log, level: info}
log_history: {mode: "on", segment_mib: 3, segments: 5, retention_days: 4}
log_file_rotation: {mode: external, file_mib: 8, files: 4}
health_port: 0
`)
	if err := os.WriteFile(cfg, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(creds, []byte("INITIAL=fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--config", cfg, "--output", cfg, "--credentials-in", creds, "--credentials-out", creds, "--meta", meta, "--mode", "node", "--panel-url", "https://second.invalid", "--node-id", "17", "--kernel", "singbox", "--token", "unit"}
	check := func(count int) *config.RootConfig {
		t.Helper()
		b, err := os.ReadFile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		var r config.RootConfig
		if err = yaml.Unmarshal(b, &r); err != nil {
			t.Fatal(err)
		}
		if len(r.Instances) != count || strings.Count(string(b), "log_history:") != 1 || strings.Count(string(b), "log_file_rotation:") != 1 ||
			r.LogHistory.Mode != "on" || r.LogHistory.SegmentMiB != 3 || r.LogHistory.Segments != 5 || r.LogHistory.RetentionDays != 4 ||
			r.LogFileRotation.Mode != "external" || r.LogFileRotation.FileMiB != 8 || r.LogFileRotation.Files != 4 ||
			!bytes.Contains(b, []byte("user_field: keep")) || r.Instances[0].Log.Output != "/custom/application.log" || r.Instances[0].Kernel.LogLevel != "warn" {
			t.Fatal("policy or user fields changed")
		}
		t.Logf("F3-01/25 instances=%d history=%+v rotation=%+v kernel=warn app=info custom_output_preserved=true", count, r.LogHistory, r.LogFileRotation)
		return &r
	}
	if err := runConfigInit(args); err != nil {
		t.Fatal(err)
	}
	root := check(2)
	first := root.Instances[1].BindingRevision
	if first == "" {
		t.Fatal("new binding has no revision")
	}
	before := map[string][]byte{}
	for _, p := range []string{cfg, creds, meta} {
		before[p], _ = os.ReadFile(p)
	}
	sentinel := errors.New("service validation failed")
	err := transactBindingFiles([]bindingFile{{cfg, data, 0600}, {creds, []byte("OTHER=local\n"), 0600}}, nil, func() error { return sentinel })
	if !errors.Is(err, sentinel) {
		t.Fatal(err)
	}
	for path, expect := range before {
		if b, _ := os.ReadFile(path); !bytes.Equal(b, expect) {
			t.Fatal("failed activation changed files")
		}
	}
	root, err = loadWritableRootConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	rm := root.Instances[1:]
	root.Instances = root.Instances[:1]
	if err = saveBindingRemoval(cfg, creds, meta, root, rm, commitBindingFiles); err != nil {
		t.Fatal(err)
	}
	check(1)
	if err = runConfigInit(args); err != nil {
		t.Fatal(err)
	}
	if v := check(2).Instances[1].BindingRevision; v == "" || v == first {
		t.Fatal("old revision reused after rebind")
	}
	t.Log("F3-01/09 single->multi->failed activation (byte-identical rollback)->remove->re-add distinct revision")
}
