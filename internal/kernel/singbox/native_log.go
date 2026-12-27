package singbox

import (
	"strings"

	boxlog "github.com/sagernet/sing-box/log"

	"github.com/cedar2025/xboard-node/internal/logevent"
)

func (s *SingBox) SetLogOwner(o logevent.Owner) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logOwner = o
}

type nativeReceiver struct{ *logevent.Runtime }

func (r nativeReceiver) TryLog(level boxlog.Level, tag, message string) {
	name := boxlog.FormatLevel(level)
	r.Native(name, strings.ToUpper(name), tag, message)
}
