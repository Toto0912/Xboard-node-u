package singbox

import (
	"encoding/json"
	"errors"
	"sync/atomic"

	boxlog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"

	"github.com/cedar2025/xboard-node/internal/kernel"
)

var _ kernel.LogLevelController = (*SingBox)(nil)
var nextLogGeneration atomic.Uint64

func (s *SingBox) ReadLogLevel() (kernel.LogLevelState, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.readLogLevel()
}

func (s *SingBox) readLogLevel() (kernel.LogLevelState, error) {
	if s.box == nil || s.activeOptions.Log == nil || s.activeOptions.Log.Disabled {
		return kernel.LogLevelState{}, errors.New("sing-box logging inactive")
	}
	return kernel.LogLevelState{Generation: s.logGeneration, Version: s.logVersion, Level: boxlog.FormatLevel(s.box.LogFactory().Level())}, nil
}

// Keep raw and typed options synchronized. Copy only the log section, so
// unrelated custom settings and integer literals survive the round trip.
func withLogLevel(opts option.Options, level string) (option.Options, error) {
	var root, fields map[string]json.RawMessage
	if opts.Log == nil || json.Unmarshal(opts.RawMessage, &root) != nil || json.Unmarshal(root["log"], &fields) != nil || fields == nil {
		return opts, errors.New("missing sing-box log options")
	}
	fields["level"], _ = json.Marshal(level)
	var err error
	if root["log"], err = json.Marshal(fields); err != nil {
		return opts, err
	}
	if opts.RawMessage, err = json.Marshal(root); err != nil {
		return opts, err
	}
	updated := *opts.Log
	updated.Level = level
	opts.Log = &updated
	return opts, nil
}

func (s *SingBox) SetLogLevel(from kernel.LogLevelState, requested string) (kernel.LogLevelState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, err := s.readLogLevel()
	if err != nil {
		return old, err
	}
	if from != old {
		return kernel.LogLevelState{}, errors.New("sing-box log generation or version changed")
	}
	level, err := kernel.ResolveLogLevel(s.Name(), s.cfg.LogLevel, requested)
	if err != nil {
		return old, err
	}
	native, err := boxlog.ParseLevel(level)
	if err != nil {
		return old, err
	}
	opts, err := withLogLevel(s.activeOptions, level)
	if err != nil {
		return old, err
	}
	if old.Level != level {
		f := s.box.LogFactory()
		f.SetLevel(native)
		s.logVersion++
		if f.Level() != native {
			actual, _ := s.readLogLevel()
			return actual, errors.New("sing-box log threshold readback failed")
		}
	}
	next := *s.nodeConfig
	next.KernelLogLevel = requested
	s.nodeConfig = &next
	s.activeOptions = opts
	return s.readLogLevel()
}
