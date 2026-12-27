package config

import (
	"fmt"
	"strings"
)

func normalizedLogLevel(value string) string {
	level := strings.ToLower(strings.TrimSpace(value))
	if level == "warning" {
		return "warn"
	}
	return level
}

// LocalLogLevel also accepts the native levels used by standalone configs.
func LocalLogLevel(value string) (string, error) {
	if value == "" {
		return "warn", nil
	}
	switch level := normalizedLogLevel(value); level {
	case "trace", "debug", "info", "warn", "error", "fatal", "panic":
		return level, nil
	default:
		return "", fmt.Errorf("invalid kernel.log_level (expected trace, debug, info, warn, warning, error, fatal or panic)")
	}
}

// PanelLogLevel is for complete panel snapshots. Only exact "" (including
// an omitted field) withdraws an override. Never reflect the raw wire value.
func PanelLogLevel(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	switch level := normalizedLogLevel(value); level {
	case "debug", "info", "warn", "error":
		return level, nil
	default:
		return "", fmt.Errorf("invalid kernel_log_level (expected debug, info, warn, warning, error or empty string)")
	}
}
