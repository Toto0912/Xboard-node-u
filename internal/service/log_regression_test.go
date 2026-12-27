package service

import (
	"context"
	"errors"
	"testing"

	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
)

// An active backend without a live-level API must never be restarted to
// emulate a successful log-level change.
func TestNodeLogNoRestartFallback(t *testing.T) {
	for _, source := range []string{"REST", "WS"} {
		for _, failure := range []error{errors.New("ordinary"), kernel.ErrResourcePreparation} {
			t.Run("F1-10/"+source+"/"+failure.Error(), func(t *testing.T) {
				k := &fakeKernel{running: true, reloadErr: failure}
				s := newTestService(k)
				old := &model.NodeSpec{Protocol: "vless", ServerPort: 18088, Network: "tcp", KernelLogLevel: "info"}
				s.cfg.Kernel.LogLevel = "warn"
				s.lastConfig = old
				s.lastConfigHash = computeConfigHash(old)
				s.appliedState.Config = old
				s.appliedState.Users = []model.UserSpec{{ID: 1, UUID: "fixture-user"}}
				s.updateUserState(s.appliedState.Users)
				next := *old
				next.KernelLogLevel = "warn"
				committed := false
				if source == "REST" {
					s.applyPullResult(context.Background(), pullResult{config: &next, configHash: computeConfigHash(&next), commitConfig: func() { committed = true }})
				} else {
					s.handleWSEvent(context.Background(), controlplane.Event{Type: controlplane.EventSyncConfig, Config: &next})
				}
				t.Logf("unsupported backend: reload=%d start=%d stop=%d committed=%v", k.reloadCalls, k.startCalls, k.stopCalls, committed)
				if k.reloadCalls+k.startCalls+k.stopCalls != 0 || committed || s.lastConfigHash != computeConfigHash(old) || s.appliedState.Config != old || !k.running {
					t.Fatal("level-only change reached restart fallback or was committed")
				}
			})
		}
	}
}
