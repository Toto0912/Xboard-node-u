package testutil

import (
	"sync"

	"github.com/cedar2025/xboard-node/internal/logevent"
)

// LogOwner captures only the same safe values the production sink receives.
type LogOwner struct {
	*logevent.Buffer
	Node    int
	mu      sync.Mutex
	Phases  []logevent.Identity
	Objects int
}

func NewLogOwner(node int) *LogOwner {
	return &LogOwner{Buffer: &logevent.Buffer{Ch: make(chan logevent.Event, 4096)}, Node: node}
}
func (o *LogOwner) Begin(kernel, protocol string, port int) *logevent.Runtime {
	o.mu.Lock()
	o.Objects++
	gen := o.Objects
	o.mu.Unlock()
	id := logevent.Identity{Scope: "node", Kernel: kernel, Protocol: protocol, ListenPort: port, NodeID: o.Node, Generation: uint64(gen)}
	return logevent.NewRuntime(id, o.Buffer, func(id logevent.Identity) {
		o.mu.Lock()
		defer o.mu.Unlock()
		o.Phases = append(o.Phases, id)
	})
}

func (o *LogOwner) Take() []logevent.Event {
	var got []logevent.Event
	for {
		select {
		case e := <-o.Ch:
			got = append(got, e)
		default:
			return got
		}
	}
}
