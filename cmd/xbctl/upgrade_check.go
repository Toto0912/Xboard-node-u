package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/logstore"
	"github.com/cedar2025/xboard-node/internal/upgradecheck"
)

const startupProtocol = "startup-v1"

func startupTimeout() (time.Duration, error) {
	raw := os.Getenv("XBOARD_NODE_UPGRADE_TIMEOUT")
	if raw == "" {
		return upgradecheck.DefaultWait, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 900 {
		return 0, errors.New("XBOARD_NODE_UPGRADE_TIMEOUT must be 1 to 900 seconds")
	}
	return time.Duration(n) * time.Second, nil
}

// This internal command is run by the verified CLI paired with the node.
// It deliberately takes no credential values, panel URLs, or user data.
func runUpgradeCheck(args []string) error {
	if len(args) == 0 {
		return errors.New("missing upgrade-check operation")
	}
	fs := flag.NewFlagSet("upgrade-check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	configPath := fs.String("config", defaultConfigPath, "")
	installed := fs.String("installed-config", defaultConfigPath, "")
	credentials := fs.String("credentials", defaultCredentialsPath, "")
	dir := fs.String("working-dir", defaultInstallRoot, "")
	node := fs.String("node", defaultBinaryPath, "")
	id := fs.String("id", "", "")
	identity := fs.String("identity", "", "")
	manager := fs.String("manager", "", "")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return errors.New("invalid upgrade-check arguments")
	}
	s := upgradecheck.Store{Dir: upgradecheck.Directory}
	ctx := context.Background()
	switch args[0] {
	case "capability":
		fmt.Println(startupProtocol)
	case "preflight":
		if _, err := startupTimeout(); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		return preflightUpgrade(ctx, *configPath, *credentials, *installed, *dir, *node, serviceManager(*manager))
	case "begin":
		timeout, err := startupTimeout()
		if err != nil {
			return err
		}
		request, err := s.Begin(*configPath, version, timeout)
		if err != nil {
			return err
		}
		fmt.Println(request)
	case "cancel":
		return s.Cancel(*id)
	case "failure":
		return s.Failure(*id, version)
	case "wait":
		pidText, _, _ := strings.Cut(*identity, ":")
		pid, err := strconv.Atoi(pidText)
		if err != nil || pid <= 0 {
			return errors.New("invalid managed startup PID")
		}
		process := logstore.ProcessAt(pid)
		verify := func(ctx context.Context) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			expected, err := os.Stat(defaultBinaryPath)
			actual, procErr := os.Stat(filepath.Join("/proc", pidText, "exe"))
			if err != nil || procErr != nil || !os.SameFile(expected, actual) {
				return errors.New("managed executable changed during startup")
			}
			var observed string
			switch serviceManager(*manager) {
			case systemd:
				observed, err = serviceStartIdentity()
			case openRC:
				observed = supervisedNodePID("/proc", "/run/xboard-node.pid", defaultBinaryPath)
			default:
				return errors.New("unknown startup manager")
			}
			if err != nil || observed != *identity {
				return errors.New("managed process changed during startup")
			}
			return nil
		}
		msg, err := s.Wait(ctx, *id, version, process, verify)
		if err != nil {
			return err
		}
		fmt.Println(msg)
	default:
		return errors.New("unknown upgrade-check operation")
	}
	return nil
}

func preflightUpgrade(ctx context.Context, path, credentials, installed, dir, node string, manager serviceManager) error {
	if !filepath.IsAbs(dir) || !filepath.IsAbs(node) {
		return errors.New("candidate path and service directory must be absolute")
	}
	root, err := readDeployment(path, credentials, installed)
	if err != nil {
		return errors.New("cannot read candidate deployment; check configuration and credential files")
	}
	instances, err := root.NormalizeInstances()
	if err != nil {
		return errors.New("cannot normalize candidate configuration")
	}
	var inventory map[string]config.MachineRuntime
	for _, inst := range instances {
		if !inst.IsMachineMode() || !config.NeedsMachineRuntime(inst) {
			continue
		}
		// Missing inventory is not a successful native check. In particular an
		// XHTTP child may be running Xray even with sing-box as the default.
		if manager == systemd || manager == openRC {
			if _, pid, e := bindingServiceLocation(manager, "active"); e == nil && pid > 0 {
				old, e := readDeployment(installed, filepath.Join(filepath.Dir(installed), "credentials.env"), installed)
				if e == nil && configuredDeploymentPort(old) > 0 {
					var current map[string]config.MachineRuntime
					if checkNodeHealth(ctx, pid, configuredDeploymentPort(old), &current) == nil {
						inventory = current
					}
				}
			}
		}
		break
	}
	if err := validateWithNode(ctx, root, dir, inventory, node, true); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Local input checks complete. Panel rules and effective node states require startup verification.")
	return nil
}

// The caller owns the installation lock. Run the staged/restored CLI, never
// the already-running upgrader, for version-specific parsing and handshakes.
func upgradeCommand(cli string, args ...string) (string, error) {
	limit := 40 * time.Second
	if len(args) > 0 && args[0] == "wait" {
		limit = 16 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, cli, append([]string{"upgrade-check"}, args...)...)
	var out boundedDiagnostic
	cmd.Stdout = &out
	if len(args) > 0 && args[0] != "capability" {
		cmd.Stderr = os.Stderr
	}
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("upgrade check %s: %w", args[0], err)
	}
	return strings.TrimSpace(out.String()), nil
}

func verifyStagedUpgrade(node, cli, dir string) error {
	if value, err := upgradeCommand(cli, "capability"); err != nil || value != startupProtocol {
		return errors.New("candidate lacks managed startup checks; not replacing the installed release")
	}
	_, err := upgradeCommand(cli, "preflight", "--manager", "systemd", "--working-dir", dir, "--node", node)
	return err
}

func restartForUpgrade(rollback bool, port int, previousState string) (retErr error) {
	if rollback && previousState != "active" {
		if err := restoreStoppedService(previousState); err != nil {
			return err
		}
		fmt.Println("Previous files restored. Service remains stopped.")
		return nil
	}
	if !rollback && port < 0 {
		if previousState == "active" {
			return runCommand("systemctl", "stop", serviceName)
		}
		return nil
	}
	if err := runCommand("systemctl", "daemon-reload"); err != nil {
		return err
	}
	supports, err := upgradeCommand(defaultCLIPath, "capability")
	var id string
	if err == nil && supports == startupProtocol {
		id, err = upgradeCommand(defaultCLIPath, "begin")
	}
	if id == "" && !rollback {
		return fmt.Errorf("could not arm startup verification: %v", err)
	}
	if id != "" {
		defer func() {
			if _, err := upgradeCommand(defaultCLIPath, "cancel", "--id", id); err != nil {
				retErr = errors.Join(retErr, err)
			}
		}()
	}
	if err := runCommand("systemctl", "restart", serviceName); err != nil {
		return err
	}
	identity, err := serviceStartIdentity()
	if err == nil {
		err = observeNodeStart(port, func() (string, error) {
			current, err := serviceStartIdentity()
			if err == nil && identity != current {
				return "", errors.New("service restarted during startup")
			}
			return current, err
		})
	}
	if err != nil {
		if id != "" {
			_, _ = upgradeCommand(defaultCLIPath, "failure", "--id", id)
		}
		return err
	}
	if id == "" {
		fmt.Fprintln(os.Stderr, "Previous files restored and service stable. Node readiness unverified; check each binding.")
		return nil
	}
	summary, err := upgradeCommand(defaultCLIPath, "wait", "--id", id, "--manager", "systemd", "--identity", identity)
	if err != nil {
		if rollback {
			return fmt.Errorf("service stable but node readiness unconfirmed: %w", err)
		}
		return err
	}
	if rollback {
		fmt.Println("Previous service restored.", summary)
	} else {
		fmt.Println(summary)
	}
	return nil
}
