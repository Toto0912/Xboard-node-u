package machine

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/logpolicy"
	"github.com/cedar2025/xboard-node/internal/logstore"
)

// Existing live switch tests verify real listeners and traffic. Give the
// same operations a catalog so their handoffs can be checked at source.
func attachMachineHistory(t *testing.T, o *Orchestrator) {
	h, _ := logpolicy.Defaults()
	h.Mode = "on"
	root := t.TempDir()
	m := logstore.New(logstore.Options{Dir: filepath.Join(root, "events"), StateDir: filepath.Join(root, "bindings"), Policy: h})
	o.SetLogScope(m.Reconcile([]*config.Config{o.cfg})[0])
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		m.Close()
		if err := m.Wait(ctx); err != nil {
			t.Error(err)
		}
	})
}

func TestNodeLogMachineRemovalIdentity(t *testing.T) {
	f := newSwitchBoundaryNode(t, false, 3600, func(o *Orchestrator) { attachMachineHistory(t, o) })
	old := f.first.scope.Identity()
	if old.NodeID != 7 || old.MachineID != 1 || old.Kernel != "singbox" || old.Generation != 1 {
		t.Fatal(old)
	}
	f.bound.Store(false)
	f.rediscover(f.ctx)
	if switchListenerOpen(f.addr) {
		t.Fatal("confirmed deletion left listener")
	}
	f.bound.Store(true)
	f.rediscover(f.ctx)
	next := f.nodes[7]
	f.waitReady(t, next)
	fresh := next.scope.Identity()
	if fresh.BindingID == old.BindingID || fresh.InstanceRef != old.InstanceRef || fresh.Generation != 1 || !switchListenerOpen(f.addr) {
		t.Fatal(old, fresh)
	}
	f.first.scope.End()
	if next.scope.Identity() != fresh {
		t.Fatal("stale producer changed the new owner")
	}
	t.Logf("F3-09 machine delete/reassign real_listener=true prior=%s current=%s machine=%d", old.BindingID, fresh.BindingID, fresh.MachineID)
}
