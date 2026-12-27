//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUpgradeTimeout(t *testing.T) {
	for k, secs := range map[string]int{"": 180, "1": 1, "900": 900, "0": 0, "-1": 0, "901": 0, "NaN": 0} {
		t.Setenv("XBOARD_NODE_UPGRADE_TIMEOUT", k)
		got, err := startupTimeout()
		if (err != nil) != (secs == 0) || got != time.Duration(secs)*time.Second {
			t.Fatal(k, got, err)
		}
	}
}

func TestUpgradePreflightUsesStagedBinaryAndWorkingDir(t *testing.T) {
	dir := t.TempDir()
	node := filepath.Join(dir, "candidate")
	conf := filepath.Join(dir, "staged.yml")
	installed := filepath.Join(dir, "config.yml")
	creds := filepath.Join(dir, "credentials")
	write := func(path, text string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(conf, "panel: {url: 'http://127.0.0.1', node_id: 42, token_env: NODE_TEST_VALUE}\nkernel: {type: singbox, custom_config: rules.json}\n", 0600)
	write(installed, "instances: []\n", 0600)
	write(creds, "NODE_TEST_VALUE=private-marker\n", 0600)
	write(filepath.Join(dir, "rules.json"), "{}", 0600)
	write(node, `#!/bin/sh
test "$1" = -check-local-files && test "$2" = -upgrade-summary && test -f rules.json || exit 2
read -r settings
case "$settings" in *private-marker*|*http://*) exit 3 ;; *rules.json*) : ;; *) exit 4 ;; esac
printf '%s\n' 'private-marker' 'local preflight failed: field location' >&2
exit 1
`, 0700)
	if err := preflightUpgrade(t.Context(), conf, creds, installed, dir, node, systemd); err == nil || err.Error() != "local preflight failed: field location" {
		t.Fatal(err)
	}
	if err := preflightUpgrade(t.Context(), installed, creds, installed, dir, node, systemd); err != nil {
		t.Fatal("empty list", err)
	}
	var b boundedDiagnostic
	if count, err := b.Write([]byte(strings.Repeat("x", 9000))); err != nil || count != 9000 || b.Len() != 8192 {
		t.Fatal(count, err)
	}
}

func TestUpgradeRequiresRestartCounter(t *testing.T) {
	d := t.TempDir()
	t.Setenv("PATH", d)
	for _, v := range []string{"", "abc", "0", "42"} {
		text := "#!/bin/sh\nprintf '%s\\n' ActiveState=active MainPID=123 NRestarts=" + v + "\n"
		if err := os.WriteFile(filepath.Join(d, "systemctl"), []byte(text), 0700); err != nil {
			t.Fatal(err)
		}
		id, err := serviceStartIdentity()
		valid := v == "0" || v == "42"
		if (err == nil) != valid || valid && id != "123:"+v {
			t.Fatal(v, id, err)
		}
	}
}
