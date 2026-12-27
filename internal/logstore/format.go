package logstore

import (
	"encoding/json"
	"errors"
	"math"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cedar2025/xboard-node/internal/logevent"
	"github.com/cedar2025/xboard-node/internal/logfs"
)

const maxLine = 8192

var ErrSchema = errors.New("unsupported history schema")
var ErrRecord = errors.New("invalid history event")

type Event struct {
	Schema int    `json:"schema"`
	RunID  string `json:"run_id"`
	Seq    uint64 `json:"seq"`
	logevent.Event
}
type record struct {
	event    logevent.Event
	line     []byte
	offset   int
	segment  uint64
	position int64
}

func (r *record) Incomplete() bool { return r.offset != 0 }
func rank(level string) int {
	switch level {
	case "debug":
		return 1
	case "info":
		return 2
	case "warn":
		return 3
	case "error":
		return 4
	case "fatal":
		return 5
	case "panic":
		return 6
	}
	return 0
}
func SafeText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return '�'
		}
		return r
	}, s)
}
func validID(i logevent.Identity) bool {
	if i.MachineID < 0 || i.NodeID < 0 || i.ListenPort < 0 || i.ListenPort > 65535 {
		return false
	}
	if i.Kernel != "" && i.Kernel != "xray" && i.Kernel != "singbox" {
		return false
	}
	if safeProtocol(i.Protocol) != i.Protocol {
		return false
	}
	switch i.Phase {
	case "", "active", "starting", "retiring", "failed":
	default:
		return false
	}
	switch i.Scope {
	case "process":
		return i.InstanceRef == "" && i.BindingID == "" && i.MachineID == 0 && i.NodeID == 0 && i.Mode == ""
	case "instance", "node":
		if !logfs.ValidToken(i.InstanceRef, "inst-") || !logfs.ValidToken(i.BindingID, "bind-") {
			return false
		}
		if i.Mode != "static" && i.Mode != "standalone" && i.Mode != "machine" {
			return false
		}
		if (i.Mode == "machine") != (i.MachineID > 0) {
			return false
		}
		if i.Scope == "instance" {
			return i.NodeID == 0
		}
		return (i.NodeID == 0) == (i.Mode == "standalone")
	}
	return false
}
func word(s string) bool {
	if len(s) > 64 {
		return false
	}
	for _, v := range s {
		if v >= 'a' && v <= 'z' || v >= 'A' && v <= 'Z' || v >= '0' && v <= '9' || v == '/' || v == '_' || v == '-' {
			continue
		}
		return false
	}
	return true
}
func safe(e *logevent.Event) bool {
	if !validID(e.Identity) || e.Time.IsZero() || rank(e.Level) == 0 || e.Source != "node-u" && e.Source != "kernel" || !word(e.Module) || !word(e.Code) || e.Code == "" || !word(e.NativeLevel) {
		return false
	}
	native := strings.ToLower(e.NativeLevel)
	if native == "warning" {
		native = "warn"
	}
	if native != e.Level {
		return false
	}
	if len(e.Message) > maxLine {
		e.Message = e.Message[:maxLine]
		e.Truncated = true
	}
	e.Message = SafeText(e.Message)
	return true
}
func encode(e logevent.Event, run string, seq uint64) ([]byte, error) {
	packet := Event{1, run, seq, e}
	b, err := json.Marshal(packet)
	if err != nil {
		return nil, err
	}
	if len(b)+1 <= maxLine {
		return append(b, '\n'), nil
	}
	packet.Truncated = true
	runes := []rune(packet.Message)
	lo, hi := 0, len(runes)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		packet.Message = string(runes[:mid])
		b, err = json.Marshal(packet)
		if err != nil {
			return nil, err
		}
		if len(b) < maxLine {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	packet.Message = string(runes[:lo])
	b, err = json.Marshal(packet)
	if err != nil || len(b) >= maxLine {
		return nil, ErrRecord
	}
	return append(b, '\n'), nil
}
func sizeForQueue(r *record, run string) (int, error) {
	b, err := encode(r.event, run, math.MaxUint64)
	if err != nil {
		return 0, err
	}
	if len(r.event.Message) > 3072 {
		var clean Event
		if err = json.Unmarshal(b, &clean); err != nil {
			return 0, err
		}
		r.event = clean.Event
	}
	return len(b), nil
}
func decode(b []byte) (Event, error) {
	var e Event
	if len(b) > maxLine || !utf8.Valid(b) || json.Unmarshal(b, &e) != nil {
		return e, ErrRecord
	}
	if e.Schema != 1 {
		return e, ErrSchema
	}
	if !logfs.ValidToken(e.RunID, "run-") || e.Seq == 0 || !safe(&e.Event) {
		return e, ErrRecord
	}
	return e, nil
}
