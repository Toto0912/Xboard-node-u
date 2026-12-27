package nlog

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cedar2025/xboard-node/internal/logevent"
)

// ANSI color codes
const (
	ColorReset  = "\033[0m"
	ColorGray   = "\033[90m" // 时间戳
	ColorWhite  = "\033[37m" // INFO
	ColorYellow = "\033[33m" // WARN
	ColorRed    = "\033[31m" // ERROR
	ColorCyan   = "\033[36m" // 节点前缀
	ColorGreen  = "\033[32m" // 调试信息
	ColorBlue   = "\033[34m" // core 前缀
)

// NodeLog provides structured logging with node context.
// Format: LEVEL [protocol:port] message
type NodeLog struct {
	sink     logevent.Sink
	identity func() logevent.Identity
	prefix   string // e.g., "shadowsocks:10005" or "trojan:10033"
}

// Global logger state
var (
	mu          sync.RWMutex
	coreLogger  = &NodeLog{prefix: "core"}
	nodeLoggers = make(map[string]*NodeLog)

	logMu       sync.RWMutex
	target      = &output{writer: os.Stdout}
	defaultSink atomic.Pointer[logevent.Sink]
	logMin      = slog.LevelInfo
	logColor    = true
)

// Init configures process-wide log output (called from config.InitLogger).
// w must be non-nil. minLevel drops messages below that severity.
// color enables ANSI coloring when true (typically TTY + stdout/stderr).
func Init(w io.Writer, minLevel slog.Level, color bool) {
	setOutput(w, minLevel, color, nil)
}

// InitFile takes ownership of a log file opened by the configuration loader.
func InitFile(f *os.File, minLevel slog.Level) { setOutput(f, minLevel, false, f) }

type output struct {
	writer io.Writer
	owner  io.Closer
	uses   sync.WaitGroup
}

// SetProcessSink is the fallback for loggers with no private scope.
func SetProcessSink(s logevent.Sink) {
	if s == nil {
		defaultSink.Store(nil)
		return
	}
	defaultSink.Store(&s)
}

func setOutput(w io.Writer, minLevel slog.Level, color bool, owned io.Closer) {
	if w == nil {
		w = os.Stdout
	}
	logMu.Lock()
	old := target
	if owned == nil || old.owner != owned {
		target = &output{writer: w, owner: owned}
	}
	logMin, logColor = minLevel, color
	logMu.Unlock()
	if old.owner != nil && old.owner != owned {
		old.uses.Wait()
		_ = old.owner.Close()
	}
}

// formatMsg appends alternating key-value pairs like slog: ("k", v, "k2", v2).
func formatMsg(msg string, args []any) string {
	if len(args) == 0 {
		return msg
	}
	var b strings.Builder
	b.WriteString(msg)
	for i := 0; i < len(args); i += 2 {
		if i+1 < len(args) {
			fmt.Fprintf(&b, " %v=%v", args[i], args[i+1])
		} else {
			fmt.Fprintf(&b, " %v", args[i])
		}
	}
	return b.String()
}

// ForNode returns a NodeLog for the given protocol and port.
func ForNode(protocol string, port int) *NodeLog {
	key := fmt.Sprintf("%s:%d", normalizeProto(protocol), port)
	mu.RLock()
	if nl, ok := nodeLoggers[key]; ok {
		mu.RUnlock()
		return nl
	}
	mu.RUnlock()

	mu.Lock()
	defer mu.Unlock()
	// Double check
	if nl, ok := nodeLoggers[key]; ok {
		return nl
	}
	nl := &NodeLog{prefix: key}
	nodeLoggers[key] = nl
	return nl
}

// ForScope returns a private logger. ForNode's shared prefix cache remains
// independent of ownership even if two nodes listen on the same port.
func (nl *NodeLog) ForScope(sink logevent.Sink, identity func() logevent.Identity) *NodeLog {
	return &NodeLog{prefix: nl.prefix, sink: sink, identity: identity}
}

// Core returns a NodeLog for core/system messages.
func Core() *NodeLog { return coreLogger }

// normalizeProto returns the full protocol name for display.
func normalizeProto(p string) string {
	switch strings.ToLower(p) {
	case "shadowsocks", "ss":
		return "shadowsocks"
	case "vmess":
		return "vmess"
	case "vless":
		return "vless"
	case "trojan":
		return "trojan"
	case "hysteria2", "hysteria":
		return "hysteria2"
	case "tuic":
		return "tuic"
	case "anytls":
		return "anytls"
	case "naive":
		return "naive"
	case "http":
		return "http"
	case "socks":
		return "socks"
	default:
		return p
	}
}

// ─── Logging Methods ────────────────────────────────────────────────────────

func (nl *NodeLog) Debug(msg string, args ...any) {
	nl.logWithColor(slog.LevelDebug, msg, args...)
}

func (nl *NodeLog) Info(msg string, args ...any) {
	nl.logWithColor(slog.LevelInfo, msg, args...)
}

func (nl *NodeLog) Warn(msg string, args ...any) {
	nl.logWithColor(slog.LevelWarn, msg, args...)
}

func (nl *NodeLog) Error(msg string, args ...any) {
	nl.logWithColor(slog.LevelError, msg, args...)
}

// logWithColor writes one line to the configured writer (see Init).
// Format: HH:MM:SS.mmm LEVEL [prefix] message [key=value ...]
func (nl *NodeLog) logWithColor(level slog.Level, msg string, args ...any) {
	prefix := nl.prefix
	logMu.RLock()
	min := logMin
	logMu.RUnlock()

	if level < min {
		return
	}

	at := time.Now()
	var identity logevent.Identity
	sink := nl.sink
	if sink == nil {
		if global := defaultSink.Load(); global != nil {
			sink = *global
		}
	}
	emit := sink != nil && sink.Enabled()
	if emit {
		if nl.identity != nil {
			identity = nl.identity()
		} else {
			identity.Scope = "process"
		}
	}
	now := at.Format("15:04:05.000")
	fullMsg := formatMsg(msg, args)
	logMu.RLock()
	if level < logMin {
		logMu.RUnlock()
		return
	}
	lease, color := target, logColor
	lease.uses.Add(1)
	logMu.RUnlock()
	defer lease.uses.Done()
	out := lease.writer

	var levelStr string
	switch level {
	case slog.LevelDebug:
		levelStr = "DEBUG"
	case slog.LevelInfo:
		levelStr = "INFO "
	case slog.LevelWarn:
		levelStr = "WARN "
	case slog.LevelError:
		levelStr = "ERROR"
	default:
		levelStr = "?????"
	}

	if emit {
		logevent.EmitApp(sink, identity, at, strings.TrimSpace(levelStr), msg)
	}
	if managed, ok := out.(*Rotator); ok {
		line := fmt.Appendf(nil, "%s %s [%s] %s\n", now, strings.TrimSpace(levelStr), prefix, fullMsg)
		managed.submitOwned(line, level >= slog.LevelWarn)
		return
	}
	if !color {
		fmt.Fprintf(out, "%s %s [%s] %s\n", now, strings.TrimSpace(levelStr), prefix, fullMsg)
		return
	}

	var levelColor string
	switch level {
	case slog.LevelDebug:
		levelColor = ColorGreen
	case slog.LevelInfo:
		levelColor = ColorWhite
	case slog.LevelWarn:
		levelColor = ColorYellow
	case slog.LevelError:
		levelColor = ColorRed
	default:
		levelColor = ColorWhite
	}

	prefixColor := ColorCyan
	if prefix == "core" {
		prefixColor = ColorBlue
	}

	fmt.Fprintf(out, "%s%s%s %s%s%s %s[%s]%s %s\n",
		ColorGray, now, ColorReset,
		levelColor, levelStr, ColorReset,
		prefixColor, prefix, ColorReset,
		fullMsg,
	)
}

// ─── Helpers ────────────────────────────────────────────────────────────────

// ReportPushed logs a report push event.
func ReportPushed(users, online int) {
	Core().Info(fmt.Sprintf("report pushed: %d users, %d online", users, online))
}

// TrackerStats logs tracker statistics.
func TrackerStats(conns, users int) {
	Core().Debug(fmt.Sprintf("tracker: %d conns, %d users online", conns, users))
}

// Use is for components that can also be constructed outside a node.
func Use(n *NodeLog) *NodeLog {
	if n == nil {
		return Core()
	}
	return n
}

// Snapshot pins application events scheduled on a background goroutine.
func (n *NodeLog) Snapshot() *NodeLog {
	if n == nil || n.identity == nil {
		return Use(n)
	}
	id := n.identity()
	return n.ForScope(n.sink, func() logevent.Identity { return id })
}

func (n *NodeLog) WithRuntime(r *logevent.Runtime) *NodeLog {
	if r == nil {
		return Use(n)
	}
	return Use(n).ForScope(Use(n).sink, r.Identity)
}

type logContextKey struct{}

func WithLogger(ctx context.Context, logger *NodeLog) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, logContextKey{}, Use(logger))
}
func FromContext(ctx context.Context) *NodeLog {
	if ctx != nil {
		if l, ok := ctx.Value(logContextKey{}).(*NodeLog); ok {
			return l
		}
	}
	return Core()
}
