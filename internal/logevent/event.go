// Package logevent is the boundary between log producers and local consumers.
// It has no dependency on the node service, either kernel or the output logger.
package logevent

import (
	"sync/atomic"
	"time"
)

// Identity contains only values safe for a local operator to display. A producer
// copies it at emission. It never looks up a node by a port, a name or a log line.
type Identity struct {
	Scope       string `json:"scope"`
	InstanceRef string `json:"instance_ref,omitempty"`
	Mode        string `json:"mode,omitempty"`
	MachineID   int    `json:"machine_id,omitempty"`
	NodeID      int    `json:"node_id,omitempty"`
	BindingID   string `json:"binding_id,omitempty"`
	Generation  uint64 `json:"generation,omitempty"`
	Phase       string `json:"phase,omitempty"`
	Protocol    string `json:"protocol,omitempty"`
	ListenPort  int    `json:"listen_port,omitempty"`
	Kernel      string `json:"kernel,omitempty"`
}

type Event struct {
	Identity
	Time        time.Time `json:"time"`
	Source      string    `json:"source"`
	Level       string    `json:"level"`
	NativeLevel string    `json:"native_level"`
	Module      string    `json:"module,omitempty"`
	Code        string    `json:"code"`
	Message     string    `json:"message"`
	Truncated   bool      `json:"truncated,omitempty"`
}

// Sink methods must be bounded and nonblocking. They may not call a producer.
type Sink interface {
	Enabled() bool
	TryEmit(Event) bool
}

// Owner is installed on an adapter before use. The callback is invoked for
// actual object construction only, never routing validation or a hot update.
type Owner interface {
	Begin(kernel, protocol string, port int) *Runtime
}

type Producer interface{ SetLogOwner(Owner) }

type Runtime struct {
	sink     Sink
	identity atomic.Pointer[Identity]
	changed  func(Identity)
}

func Begin(o Owner, kernel, protocol string, port int) *Runtime {
	if o == nil {
		return nil
	}
	return o.Begin(kernel, protocol, port)
}

// The original identity is never reused for a new object. Retiring producers
// retain their old port and generation, including callbacks already admitted.
func NewRuntime(id Identity, sink Sink, changed func(Identity)) *Runtime {
	r := &Runtime{sink: sink, changed: changed}
	r.identity.Store(&id)
	r.Phase("starting")
	return r
}

func (r *Runtime) Phase(phase string) {
	if r == nil {
		return
	}
	next := *r.identity.Load()
	next.Phase = phase
	r.identity.Store(&next)
	if r.changed != nil {
		r.changed(next)
	}
}
func (r *Runtime) Enabled() bool {
	return r != nil && r.sink != nil && r.sink.Enabled()
}
func (r *Runtime) Native(level, native, module, message string) {
	if r == nil || r.sink == nil {
		return
	}
	EmitNative(r.sink, *r.identity.Load(), level, native, module, message)
}

// Buffer is an in-memory receiver. Delivery is by value, never by sharing a
// mutable kernel object or retaining the original error and its context.
type Buffer struct {
	Ch      chan Event
	Dropped atomic.Uint64
}

func (b *Buffer) Enabled() bool { return b != nil && b.Ch != nil }
func (b *Buffer) TryEmit(e Event) bool {
	select {
	case b.Ch <- e:
		return true
	default:
		b.Dropped.Add(1)
		return false
	}
}

// Identity is bound to this object, independent of subsequent replacements.
func (r *Runtime) Identity() Identity { return *r.identity.Load() }
