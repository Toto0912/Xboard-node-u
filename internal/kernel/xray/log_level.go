package xray

import (
	"errors"

	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/xtls/xray-core/common/log"
)

var _ kernel.LogLevelController = (*Xray)(nil)

func rebuildHash(spec *model.NodeSpec, users []model.UserSpec) string {
	clone := *spec
	clone.KernelLogLevel = ""
	return kernel.ComputeHash(&clone, users)
}

func nativeSeverity(level string) log.Severity {
	switch level {
	case "debug":
		return log.Severity_Debug
	case "info":
		return log.Severity_Info
	case "warn":
		return log.Severity_Warning
	case "error":
		return log.Severity_Error
	default:
		return log.Severity_Unknown
	}
}

func levelState(snapshot log.Snapshot) kernel.LogLevelState {
	state := kernel.LogLevelState{Generation: snapshot.Generation, Version: snapshot.Version}
	switch snapshot.Level {
	case log.Severity_Debug:
		state.Level = "debug"
	case log.Severity_Info:
		state.Level = "info"
	case log.Severity_Warning:
		state.Level = "warn"
	case log.Severity_Error:
		state.Level = "error"
	}
	return state
}

func (x *Xray) ReadLogLevel() (kernel.LogLevelState, error) {
	x.lifecycleMu.Lock()
	defer x.lifecycleMu.Unlock()
	if x.logs != nil {
		if current, ok := x.logs.Current(); ok {
			return levelState(current), nil
		}
	}
	return kernel.LogLevelState{}, errors.New("xray logging inactive")
}

func (x *Xray) SetLogLevel(from kernel.LogLevelState, requested string) (kernel.LogLevelState, error) {
	x.lifecycleMu.Lock()
	defer x.lifecycleMu.Unlock()
	return x.setLogLevelLocked(&from, requested)
}

func (x *Xray) setLogLevelLocked(from *kernel.LogLevelState, requested string) (kernel.LogLevelState, error) {
	if x.logs == nil || x.nativeUsersDirty {
		return kernel.LogLevelState{}, errors.New("xray logging inactive or roster not confirmed")
	}
	current, ok := x.logs.Current()
	old := levelState(current)
	if !ok || (from != nil && old != *from) {
		return kernel.LogLevelState{}, errors.New("xray log generation or version changed")
	}
	level, err := kernel.ResolveLogLevel(x.Name(), x.cfg.LogLevel, requested)
	if err != nil {
		return old, err
	}
	if old.Level != level {
		current, err = x.logs.SetLevel(current, nativeSeverity(level))
		if err != nil {
			return old, err
		}
		if got, ok := x.logs.Current(); !ok || got != current || levelState(got).Level != level {
			return levelState(current), errors.New("xray log threshold readback failed")
		}
	}
	if x.nodeConfig.KernelLogLevel != requested {
		x.mu.Lock()
		next := *x.nodeConfig
		next.KernelLogLevel = requested
		x.nodeConfig = &next
		x.mu.Unlock()
	}
	return levelState(current), nil
}
