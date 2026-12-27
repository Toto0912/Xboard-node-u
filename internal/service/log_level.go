package service

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
)

// Owned by the service loop. cfg.Kernel.LogLevel is the immutable base.
// The native generation/version is always read from the active kernel:
// user-only rebuilds may replace it independently of the panel revision.
type levelRequest struct {
	requested string
	version   uint64
}

type levelStatus struct {
	applied   levelRequest
	effective string
	pending   *levelRequest
	unknown   bool
	sequence  uint64
	// A successful user rebuild or certificate renewal can confirm the
	// old level, but only a fresh config can settle a failed panel change.
	refresh bool
}

func (l *levelStatus) markUnknown() {
	l.unknown = true
	l.effective = ""
}

func (l *levelStatus) stage(requested string) {
	l.sequence++
	l.pending = &levelRequest{requested, l.sequence}
}

func (l *levelStatus) confirm(requested, actual string) {
	if l.pending == nil || l.pending.requested != requested {
		l.stage(requested)
	}
	l.applied = *l.pending
	l.effective = actual
	l.pending = nil
	l.unknown = false
}

func (s *Service) normalizeLevel(n *model.NodeSpec) (*model.NodeSpec, error) {
	if n == nil || s.cfg.IsStandalone() {
		return n, nil
	}
	level, err := config.PanelLogLevel(n.KernelLogLevel)
	if err != nil {
		return nil, err
	}
	if n.KernelLogLevel == level {
		return n, nil
	}
	clone := *n
	clone.KernelLogLevel = level
	return &clone, nil
}

// Failures request a fresh complete snapshot at the next poll, including
// while WS is connected. Never replay a saved stale configuration.
func (s *Service) retryLogLevel() bool {
	return s.level.refresh || s.kernel.IsRunning() && (s.level.pending != nil || s.level.unknown)
}

func (s *Service) expectedLevel(n *model.NodeSpec) (string, error) {
	return kernel.ResolveLogLevel(s.kernel.Name(), s.cfg.Kernel.LogLevel, n.KernelLogLevel)
}

// A hot change must be proven against the last successful configuration,
// after stale-result rejection. An equal-value retry still has to reconcile
// an unknown native state. Unconfirmed permissions take the normal path.
func (s *Service) levelOnly(n *model.NodeSpec, usersChanged bool) bool {
	prev := s.appliedState.Config
	if prev == nil || s.lastConfig == nil || !s.kernel.IsRunning() || s.configPending || s.usersNeedsReapply || s.invalidRosterPending || usersChanged || s.cert.HasPendingRenewal() {
		return false
	}
	if len(s.appliedState.Users) == 0 || s.lastUserHash != computeUserHash(s.appliedState.Users) {
		return false
	}
	if prev.KernelLogLevel == n.KernelLogLevel && !s.retryLogLevel() {
		return false
	}
	candidate := *n
	candidate.KernelLogLevel = prev.KernelLogLevel
	if !reflect.DeepEqual(prev, &candidate) || !reflect.DeepEqual(s.lastConfig, prev) {
		return false
	}
	tls := s.cert.TLSCert()
	return bytes.Equal(tls.CertPEM, s.appliedState.TLSCert.CertPEM) && bytes.Equal(tls.KeyPEM, s.appliedState.TLSCert.KeyPEM)
}

func (s *Service) changeLevel(n *model.NodeSpec, hash string) error {
	s.level.refresh = true
	s.level.stage(n.KernelLogLevel)
	ctl, ok := s.kernel.(kernel.LogLevelController)
	if !ok {
		return fmt.Errorf("%s does not support live kernel_log_level", s.kernel.Name())
	}
	want, err := s.expectedLevel(n)
	if err != nil {
		return err
	}
	before, err := ctl.ReadLogLevel()
	if err != nil {
		return fmt.Errorf("prepare kernel_log_level: %w", err)
	}
	actual := before
	if before.Level != want {
		receipt, setErr := ctl.SetLogLevel(before, n.KernelLogLevel)
		actual, err = ctl.ReadLogLevel()
		if setErr != nil || err != nil || actual != receipt || actual.Level != want || actual.Generation != before.Generation || actual.Version != before.Version+1 {
			// Roll back only our acknowledged write. Never guess that a different
			// version (or a replacement instance) belongs to this transaction.
			if receipt.Generation == before.Generation && receipt.Version == before.Version+1 {
				restored, restoreErr := ctl.SetLogLevel(receipt, s.appliedState.Config.KernelLogLevel)
				current, checkErr := ctl.ReadLogLevel()
				if restoreErr != nil || checkErr != nil || current != restored || current.Generation != before.Generation || current.Level != before.Level || current.Version != receipt.Version+1 {
					s.level.markUnknown()
					s.scope.Level("")
					return errors.Join(errors.New("kernel_log_level rollback unconfirmed; actual threshold unknown"), setErr, err, restoreErr, checkErr)
				}
			} else if err != nil || actual != before {
				s.level.markUnknown()
				s.scope.Level("")
				return errors.Join(errors.New("kernel_log_level change unconfirmed; actual threshold unknown"), setErr, err)
			}
			return errors.Join(errors.New("kernel_log_level change rejected or readback mismatch"), setErr, err)
		}
	}
	s.level.refresh = false
	s.level.confirm(n.KernelLogLevel, actual.Level)
	s.scope.Level(actual.Level)
	s.metricsMu.Lock()
	s.lastConfig = n
	s.metricsMu.Unlock()
	s.lastConfigHash = hash
	s.appliedState.Config = n
	s.logger().Info("kernel log level applied", "kernel", s.kernel.Name(), "level", actual.Level, "generation", actual.Generation, "version", actual.Version)
	return nil
}

// Start/Reload candidates are responsible for setting their own threshold.
// Read back the installed instance before publishing any successful state.
func (s *Service) verifyStartedLevel(n *model.NodeSpec) (string, error) {
	ctl, ok := s.kernel.(kernel.LogLevelController)
	if !ok {
		return "", nil
	}
	want, err := s.expectedLevel(n)
	if err != nil {
		return "", err
	}
	state, err := ctl.ReadLogLevel()
	if err != nil {
		return "", err
	}
	if state.Level != want {
		return "", fmt.Errorf("kernel_log_level readback %q, expected %q", state.Level, want)
	}
	s.logger().Debug("kernel log threshold verified", "kernel", s.kernel.Name(), "level", state.Level, "generation", state.Generation, "version", state.Version)
	return state.Level, nil
}
