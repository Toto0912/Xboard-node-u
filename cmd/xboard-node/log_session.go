package main

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel/xray"
	"github.com/cedar2025/xboard-node/internal/logqueue"
	"github.com/cedar2025/xboard-node/internal/logstore"
	"github.com/cedar2025/xboard-node/internal/nlog"
)

// There is a single pair of consumers for the whole process. Reloading
// services, reordering instances and restarting adapters don't create more.
type logSession struct {
	alerts  *logqueue.Alerts
	outputs nlog.Outputs
	history *logstore.Manager
	managed bool
	path    string
}

func startLogs(root *config.RootConfig, instances []*config.Config, path string) (*logSession, error) {
	l := &logSession{path: path, managed: logstore.Managed(path)}
	l.alerts = logqueue.NewAlerts(os.Stderr)
	l.outputs.Alerts = l.alerts
	if err := l.configure(root, instances); err != nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = l.alerts.Close(ctx)
		return nil, err
	}
	l.outputs.Publish()
	l.history = logstore.New(logstore.Options{Policy: root.LogHistory, Managed: l.managed, ConfigPath: path, Alerts: l.alerts, Application: l.outputs.Stats})
	nlog.SetProcessSink(l.history)
	xray.SetProcessSink(l.history)
	return l, nil
}

var errLogDestination = errors.New("application log destination unavailable or unsafe")
var errReloadConfig = errors.New("unable to normalize runtime configuration")

// switchHealth returns either a listener error or the exact failure from
// its validation callback. Only fixed templates are eligible for history.
func reloadRejection(err error) string {
	switch {
	case errors.Is(err, nlog.ErrOwnership):
		return "log file ownership unverified, runtime config rejected"
	case errors.Is(err, nlog.ErrConflict):
		return "log output path conflict, runtime config rejected"
	case errors.Is(err, nlog.ErrBudget):
		return "log rotation budget too small, runtime config rejected"
	case errors.Is(err, errLogDestination):
		return "log destination unavailable or unsafe, runtime config rejected"
	case errors.Is(err, errReloadConfig):
		return "runtime config rejected during validation"
	default:
		return "invalid reload health listener, runtime config rejected"
	}
}

func (l *logSession) configure(root *config.RootConfig, instances []*config.Config) error {
	if len(instances) == 0 {
		return nil
	}
	protected := []string{l.path}
	for _, i := range instances {
		protected = append(protected, i.Kernel.CustomConfig, i.Cert.CertFile, i.Cert.KeyFile, i.Cert.CertDir, i.Cert.LegacyCertDir)
	}
	cfg := instances[0].Log
	for _, other := range instances[1:] {
		if other.Log.Output != cfg.Output {
			l.alerts.Notice("WARNING: log.output is process-wide; using only the first instance destination")
			break
		}
	}
	notice, err := l.outputs.Stage(cfg.Output, config.LogLevel(cfg), root.LogFileRotation, protected)
	if err != nil {
		// No OS path, configuration ID or credential from an error may
		// travel to a new operational notice.
		switch {
		case errors.Is(err, nlog.ErrConflict):
			return nlog.ErrConflict
		case errors.Is(err, nlog.ErrBudget):
			return nlog.ErrBudget
		case errors.Is(err, nlog.ErrOwnership):
			return nlog.ErrOwnership
		}
		return errLogDestination
	}
	if notice != nil {
		l.alerts.Notice("WARNING: " + notice.Error())
	}
	if !l.managed && (root.LogHistory.Mode == "" || root.LogHistory.Mode == "auto") {
		l.alerts.Notice("log_history auto: managed installation unconfirmed; history disabled")
	}
	return nil
}

func (l *logSession) close() {
	// One shared deadline, even if an emergency write to stderr stalls.
	ctx, cancel := context.WithTimeout(context.Background(), 1900*time.Millisecond)
	defer cancel()
	nlog.SetProcessSink(nil)
	xray.SetProcessSink(nil)
	l.history.Close()
	l.outputs.Close()
	pending, timeout := l.outputs.WaitStatus(ctx)
	if l.history.Wait(ctx) != nil {
		pending += l.history.Stats().Pending()
		timeout = true
	}
	if timeout {
		l.alerts.Incomplete(pending)
	}
	_ = l.alerts.Close(ctx)
}
