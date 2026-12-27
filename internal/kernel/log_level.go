package kernel

import "github.com/cedar2025/xboard-node/internal/config"

// LogLevelState describes the native threshold, not the last panel request.
// The generation changes on replacement. A stale rollback cannot overwrite a
// newer version, even after the threshold has returned to its previous value.
type LogLevelState struct {
	Generation, Version uint64
	Level               string
}

type LogLevelController interface {
	ReadLogLevel() (LogLevelState, error)
	// Compare against the exact live state. On partial failure return the
	// resulting state if known, so a caller can safely attempt restoration.
	// A stale compare must not return another caller's write as a receipt.
	SetLogLevel(from LogLevelState, requested string) (LogLevelState, error)
}

// ResolveLogLevel uses the immutable local baseline. Standalone NodeSpec
// values are local, so remote restrictions belong at the control-plane edge.
func ResolveLogLevel(kind, base, requested string) (string, error) {
	if requested == "" {
		requested = base
	}
	level, err := config.LocalLogLevel(requested)
	if err != nil {
		return "", err
	}
	if kind == "xray" {
		switch level {
		case "trace":
			return "debug", nil
		case "fatal", "panic":
			return "error", nil
		}
	}
	return level, nil
}
