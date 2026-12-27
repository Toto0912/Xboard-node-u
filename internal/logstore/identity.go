// Package logstore owns the local history, runtime catalog and read-only
// queries. The restricted binding map is never part of a serialized catalog.
package logstore

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/logevent"
	"github.com/cedar2025/xboard-node/internal/logfs"
	"github.com/cedar2025/xboard-node/internal/logpolicy"
	"github.com/cedar2025/xboard-node/internal/logqueue"
)

const (
	catalogName = "catalog.json"
	mappingName = "bindings.json"
)

type Process struct {
	PID     int    `json:"pid"`
	Started string `json:"started"`
	Boot    string `json:"boot"`
}

func ProcessAt(pid int) Process {
	if pid <= 0 {
		return Process{}
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return Process{}
	}
	idx := strings.LastIndexByte(string(b), ')')
	fields := strings.Fields(string(b[idx+1:]))
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || idx < 0 || len(fields) < 20 || fields[0] == "Z" {
		return Process{}
	}
	return Process{pid, fields[19], strings.TrimSpace(string(boot))}
}
func (p Process) Live() bool { return p.PID > 0 && p.Started != "" && p == ProcessAt(p.PID) }

type Entry struct {
	logevent.Identity
	Status         string             `json:"status"`
	Level          string             `json:"level,omitempty"`
	Updated        time.Time          `json:"updated"`
	LastGeneration uint64             `json:"last_generation,omitempty"`
	Candidate      *logevent.Identity `json:"candidate,omitempty"`
}

type Catalog struct {
	// A read-only observer can verify the actual writer through /proc,
	// without acquiring even a shared lock during a service restart.
	WriterFD         int             `json:"writer_fd,omitempty"`
	Schema           int             `json:"schema"`
	RunID            string          `json:"run_id"`
	Process          Process         `json:"process"`
	Version          string          `json:"version,omitempty"`
	Enabled          bool            `json:"enabled"`
	DisabledByConfig bool            `json:"disabled_by_config,omitempty"`
	Stopped          bool            `json:"stopped"`
	Updated          time.Time       `json:"updated"`
	RetentionDays    int             `json:"retention_days"`
	Budget           HistoryBudget   `json:"history_budget,omitzero"`
	Earliest         time.Time       `json:"earliest,omitempty"` // Physical minimum. A mixed segment may include expired events.
	Entries          []Entry         `json:"entries"`
	History          logqueue.Stats  `json:"history"`
	Application      *logqueue.Stats `json:"application,omitempty"`
	Evicted          uint64          `json:"evicted"`
	Expired          uint64          `json:"expired"`
	Unassigned       uint64          `json:"unassigned"`
	UnassignedReason string          `json:"unassigned_reason,omitempty"`
}

type mapping struct {
	Schema  int             `json:"schema"`
	Version string          `json:"version,omitempty"`
	Origin  string          `json:"origin,omitempty"`
	Items   map[string]link `json:"items"`
}
type link struct {
	Raw         string `json:"config_id"`
	InstanceRef string `json:"instance_ref"`
	BindingID   string `json:"binding_id"`
	Last        uint64 `json:"last_generation"`
}

func (m mapping) valid() bool {
	if m.Schema != 1 || m.Items == nil {
		return false
	}
	seen := map[string]bool{}
	for key, l := range m.Items {
		if key == "" || !logfs.ValidToken(l.InstanceRef, "inst-") || !logfs.ValidToken(l.BindingID, "bind-") || seen[l.BindingID] {
			return false
		}
		seen[l.BindingID] = true
	}
	return true
}

// Do not infer ownership from the actual port, the display name or slice
// index. The operator id is resolved only in the protected mapping directory.
func instanceKey(inst *config.Config) (key, raw, mode string, machine int) {
	raw = inst.InstanceID
	if raw == "" {
		raw, _ = inst.EffectiveInstanceID()
	}
	mode = "static"
	if inst.IsMachineMode() {
		mode = "machine"
		machine = inst.Machine.MachineID
	} else if inst.IsStandalone() {
		mode = "standalone"
	}
	data, _ := json.Marshal([]any{raw, config.PanelIdentity(inst.Panel.URL), mode, machine, inst.BindingRevision})
	key = fmt.Sprintf("%x", sha256.Sum256(data))
	return
}
func identityKey(key string, node int) string { return key + "/" + strconv.Itoa(node) }

// Scope is an object-specific producer. Stale producers retain their last
// safe identity, but cannot update a replacement's row.
type Scope struct {
	m        *Manager
	key, raw string
	snapshot atomic.Pointer[logevent.Identity]
	entry    Entry // protected by m.mu
}

func (s *Scope) Enabled() bool                 { return s != nil && s.m.Enabled() }
func (s *Scope) TryEmit(e logevent.Event) bool { return s != nil && s.m.TryEmit(e) }
func (s *Scope) Identity() logevent.Identity {
	if s == nil {
		return logevent.Identity{Scope: "process"}
	}
	return *s.snapshot.Load()
}
func (s *Scope) publish() {
	s.entry.Updated = s.m.now().UTC()
	next := s.entry.Identity
	s.snapshot.Store(&next)
	s.m.changed()
}
func (s *Scope) current() bool { return s.m.scopes[s.entry.BindingID] == s }

func (m *Manager) attach(key, raw string, base logevent.Identity) *Scope {
	l, known := m.links[key]
	if !known || base.InstanceRef != "" && base.InstanceRef != l.InstanceRef {
		l = link{Raw: raw, BindingID: logfs.Token("bind-"), InstanceRef: base.InstanceRef}
		if l.InstanceRef == "" {
			l.InstanceRef = logfs.Token("inst-")
		}
		m.links[key] = l
	}
	base.InstanceRef, base.BindingID = l.InstanceRef, l.BindingID
	// A new binding has not received a user snapshot yet.
	s := &Scope{m: m, key: key, raw: raw, entry: Entry{Identity: base, Status: "starting", LastGeneration: l.Last}}
	if base.Scope == "instance" {
		s.entry.Status = "discovering"
	}
	m.scopes[l.BindingID] = s
	s.publish()
	return s
}

// Reconcile is called once per validated YAML version, after services from
// the previous version have stopped. Existing machine children are retained
// until the first successful inventory confirms their removal.
func (m *Manager) Reconcile(instances []*config.Config) []*Scope {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.initialized.Store(true)
	m.scopes = make(map[string]*Scope)
	keep := map[string]bool{}
	var parents []*Scope
	for _, cfg := range instances {
		key, raw, mode, machine := instanceKey(cfg)
		parentKey := identityKey(key, -1)
		p := m.attach(parentKey, raw, logevent.Identity{Scope: "instance", Mode: mode, MachineID: machine})
		keep[parentKey] = true
		parents = append(parents, p)
		if mode == "machine" {
			for k, l := range m.links {
				if !strings.HasPrefix(k, key+"/") || k == parentKey || l.InstanceRef != p.entry.InstanceRef {
					continue
				}
				node, err := strconv.Atoi(strings.TrimPrefix(k, key+"/"))
				if err != nil || node <= 0 {
					continue
				}
				keep[k] = true
				child := p.child(node)
				child.entry.Status = "unknown"
			}
		} else {
			for _, node := range cfg.ExpandNodes() {
				id := node.Panel.NodeID
				if mode == "standalone" {
					id = 0
				}
				keep[identityKey(key, id)] = true
				p.child(id)
			}
			p.entry.Status = "configured"
		}
	}
	for k := range m.links {
		if !keep[k] {
			delete(m.links, k)
		}
	}
	m.changed()
	return parents
}
func (p *Scope) child(id int) *Scope {
	i := p.entry.Identity
	i.Scope = "node"
	i.NodeID = id
	key, _, _ := strings.Cut(p.key, "/")
	return p.m.attach(identityKey(key, id), p.raw, i)
}
func (p *Scope) Child(id int) *Scope {
	if p == nil {
		return nil
	}
	p.m.mu.Lock()
	defer p.m.mu.Unlock()
	if !p.current() {
		return nil
	}
	if p.entry.Mode == "standalone" {
		id = 0
	}
	return p.child(id)
}
func (p *Scope) Discovery(nodes []int, confirmed bool) {
	if p == nil {
		return
	}
	p.m.mu.Lock()
	defer p.m.mu.Unlock()
	if !p.current() {
		return
	}
	p.entry.Status = "unknown"
	if confirmed {
		p.entry.Status = "configured"
	}
	p.publish()
	for bid, s := range p.m.scopes {
		if s == p || s.entry.InstanceRef != p.entry.InstanceRef {
			continue
		}
		if confirmed && !slices.Contains(nodes, s.entry.NodeID) {
			delete(p.m.links, s.key)
			delete(p.m.scopes, bid)
			continue
		}
		if !confirmed {
			s.entry.Status = "unknown"
		} else if s.entry.Phase == "active" {
			s.entry.Status = "running"
		}
		s.publish()
	}
}
func (s *Scope) End() {
	if s == nil {
		return
	}
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	if !s.current() {
		return
	}
	delete(s.m.links, s.key)
	delete(s.m.scopes, s.entry.BindingID)
	s.m.changed()
}
func (s *Scope) Status(status string) {
	if s == nil {
		return
	}
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	if !s.current() {
		return
	}
	before := s.entry
	s.entry.Status = status
	if status == "starting" || status == "waiting" || status == "stopped" || status == "failed" {
		s.entry.Phase = ""
		if status != "failed" {
			s.entry.Candidate = nil
		}
		s.entry.Kernel = ""
		s.entry.Protocol = ""
		s.entry.ListenPort = 0
		s.entry.Level = ""
		s.entry.Generation = 0
		if status == "failed" {
			s.entry.Phase = "failed"
		}
	}
	// A phase callback can already have set the status without clearing
	// the previous listener. Suppress only a fully unchanged entry.
	if s.entry != before {
		s.publish()
	}
}
func (s *Scope) Level(level string) {
	if s == nil {
		return
	}
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	if !s.current() {
		return
	}
	s.entry.Level = level
	s.publish()
}
func (s *Scope) Begin(kernel, protocol string, port int) *logevent.Runtime {
	if s == nil {
		return nil
	}
	s.m.mu.Lock()
	if !s.current() {
		s.m.mu.Unlock()
		return nil
	}
	e := &s.entry
	e.LastGeneration++
	l := s.m.links[s.key]
	l.Last = e.LastGeneration
	s.m.links[s.key] = l
	id := e.Identity
	id.Generation = e.LastGeneration
	id.Kernel, id.Protocol, id.ListenPort = kernel, safeProtocol(protocol), port
	s.m.mu.Unlock()
	return logevent.NewRuntime(id, s, s.phase)
}
func (s *Scope) phase(id logevent.Identity) {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	if !s.current() {
		return
	}
	e := &s.entry
	switch id.Phase {
	case "starting":
		if id.Generation != e.LastGeneration {
			return
		}
		e.Candidate = &id
		if e.Phase != "active" {
			e.Status = "starting"
		}
	case "active":
		if id.Generation != e.LastGeneration {
			return
		}
		e.Identity = id
		e.Candidate = nil
		e.Status = "running"
	case "failed":
		if id.Generation != e.LastGeneration {
			return
		}
		e.Candidate = &id
		if e.Phase != "active" {
			e.Status = "failed"
			e.Phase = "failed"
		}
	case "retiring", "stopped":
		if e.Generation != id.Generation {
			return
		}
		if id.Phase == "retiring" {
			e.Phase = id.Phase
			e.Status = "stopping"
		} else {
			e.Status = "stopped"
			e.Phase = ""
			e.Level = ""
			e.Candidate = nil
		}
	default:
		return
	}
	s.publish()
}
func safeProtocol(protocol string) string {
	switch strings.ToLower(protocol) {
	case "vless", "vmess", "trojan", "shadowsocks", "ss", "hysteria", "hysteria2", "tuic", "naive", "mieru", "http", "socks", "anytls", "shadowsocks-2022":
		return strings.ToLower(protocol)
	}
	return ""
}

// An arbitrary config file (including one in a Docker container) is not
// proof that the local service manager owns the process.
func Managed(configPath string) bool {
	path, err := filepath.Abs(configPath)
	if err != nil || path != logpolicy.DefaultConfig {
		return false
	}
	exe, err := os.Executable()
	if err != nil || exe != "/usr/local/bin/xboard-node" {
		return false
	}
	var meta struct {
		Version string `json:"version"`
		Mode    string `json:"config_mode"`
		Count   int    `json:"instance_count"`
	}
	p := "/etc/xboard-node/install-meta.json"
	if info, e := os.Lstat(p); e == nil && info.Mode().IsRegular() && info.Mode().Perm()&0022 == 0 && info.Size() < 1<<20 {
		b, err := os.ReadFile(p)
		if err == nil && json.Unmarshal(b, &meta) == nil && meta.Version != "" && meta.Mode != "" && meta.Count > 0 {
			return true
		}
	}
	b, _ := os.ReadFile("/proc/1/comm")
	for _, unit := range []string{"/etc/systemd/system/xboard-node.service", "/etc/init.d/xboard-node"} {
		data, e := os.ReadFile(unit)
		if e != nil || !strings.Contains(string(data), "xboard-node") {
			continue
		}
		if strings.HasSuffix(unit, ".service") && strings.TrimSpace(string(b)) == "systemd" && os.Getenv("INVOCATION_ID") != "" {
			return true
		}
		if !strings.HasSuffix(unit, ".service") && os.Getenv("RC_SVCNAME") == "xboard-node" {
			return true
		}
	}
	return false
}
