package logstore

import (
	"crypto/sha256"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/logfs"
)

// Writing proves that the process recorded by this run still owns the
// open file for this particular directory. No lock is taken by a reader.
// A legacy snapshot without this receipt is still usable for replay.
func (r *Reader) Writing(c Catalog) bool {
	if !c.Enabled || c.Stopped || c.WriterFD <= 0 || !c.Process.Live() {
		return false
	}
	f, _, err := r.dir.Open(".writer.lock", os.O_RDONLY)
	if err != nil {
		return false
	}
	defer f.Close()
	want, err := f.Stat()
	if err != nil {
		return false
	}
	have, err := os.Stat(fmt.Sprintf("/proc/%d/fd/%d", c.Process.PID, c.WriterFD))
	return err == nil && os.SameFile(have, want) && c.Process.Live()
}

// CheckedLinks deliberately exports no deployment names. An empty receipt
// cannot be used to infer a reference from the order of a YAML list.
type CheckedLinks struct {
	links  map[string]link
	origin string
}

func (r *Reader) CheckLinks(c Catalog) (CheckedLinks, error) {
	m, err := r.mapping()
	if err != nil {
		return CheckedLinks{}, err
	}
	if c.Version != m.Version || len(c.Entries) != len(m.Items) {
		return CheckedLinks{}, ErrUnavailable
	}
	byID := make(map[string]string, len(m.Items))
	for key, l := range m.Items {
		byID[l.BindingID] = key
	}
	for _, e := range c.Entries {
		key, ok := byID[e.BindingID]
		if !ok || m.Items[key].InstanceRef != e.InstanceRef {
			return CheckedLinks{}, ErrUnavailable
		}
		if e.Mode == "machine" {
			group, _, _ := strings.Cut(key, "/")
			parent, found := m.Items[identityKey(group, -1)]
			node := e.NodeID
			if e.Scope == "instance" {
				node = -1
			}
			if !found || parent.InstanceRef != e.InstanceRef || identityKey(group, node) != key {
				return CheckedLinks{}, ErrUnavailable
			}
		}
		delete(byID, e.BindingID)
	}
	return CheckedLinks{m.Items, m.Origin}, nil
}

// ConfigRef checks both the installation path and the canonical node set.
// Standalone, static and dynamic instances are kept separate.
func (b CheckedLinks) ConfigRef(path string, inst *config.Config) string {
	if inst == nil || b.origin != fmt.Sprintf("%x", sha256.Sum256([]byte(path))) {
		return ""
	}
	key, raw, mode, _ := instanceKey(inst)
	owner, ok := b.links[identityKey(key, -1)]
	if !ok || owner.Raw != raw {
		return ""
	}
	if mode != "machine" {
		want := make(map[string]bool)
		for _, node := range inst.ExpandNodes() {
			id := node.Panel.NodeID
			if mode == "standalone" {
				id = 0
			}
			want[identityKey(key, id)] = true
		}
		for k, l := range b.links {
			if l.InstanceRef != owner.InstanceRef || k == identityKey(key, -1) {
				continue
			}
			if !want[k] {
				return ""
			}
			delete(want, k)
		}
		if len(want) != 0 {
			return ""
		}
	}
	return owner.InstanceRef
}

// Candidates returns only opaque references. Even an ambiguous protected
// alias must never be copied to a diagnostic or expanded as a path.
func (r *Reader) Candidates(c Catalog, raw string, node int) []string {
	names := map[string]bool{}
	if raw != "" {
		b, err := r.CheckLinks(c)
		if err != nil {
			return nil
		}
		for _, l := range b.links {
			if l.Raw == raw {
				names[l.InstanceRef] = true
			}
		}
	}
	var refs []string
	for _, e := range c.Entries {
		if raw != "" && !names[e.InstanceRef] || node != 0 && (e.Scope != "node" || e.NodeID != node) {
			continue
		}
		if logfs.ValidToken(e.InstanceRef, "inst-") {
			refs = append(refs, e.InstanceRef)
		}
	}
	sort.Strings(refs)
	return slices.Compact(refs)
}

// BindingChanges permits growth only within a verified machine instance.
// It never admits new members itself. A caller must check the current writer
// and the matching protected mapping before resolving an expanded filter.
func (f Filter) BindingChanges(c Catalog) (added, continuous bool) {
	if !f.valid {
		return false, false
	}
	if f.All || f.Process {
		return false, true
	}
	if f.Binding != "" {
		_, ok := c.Find(f.Binding)
		return false, ok
	}
	count := 0
	for _, e := range c.Entries {
		if f.Includes(e.BindingID) {
			if !f.matchesMember(e.Identity) {
				return false, false
			}
			count++
		} else if f.MachineInstance() && e.InstanceRef == f.Instance {
			if e.Scope != "node" || e.Mode != "machine" || e.MachineID != f.machineID {
				return false, false
			}
			added = true
		}
	}
	return added, count == len(f.bindings)
}

func (f Filter) SameBindings(c Catalog) bool {
	added, continuous := f.BindingChanges(c)
	return continuous && !added
}

// CheckCursor detects a retention gap even when an unbind and rotation
// become visible in the same poll. Never read events past a lost binding.
func (r *Reader) CheckCursor(c Cursor) (Report, error) {
	_, _, rep, err := r.limits()
	if err != nil || c.Segment == 0 {
		return rep, err
	}
	files, err := listSegments(r.dir)
	if err != nil {
		return rep, ReadError(err)
	}
	for _, f := range files {
		if f.number != c.Segment {
			continue
		}
		if f.id != c.File {
			return rep, ErrPermission
		}
		rep.Gap = c.Offset > f.size
		return rep, nil
	}
	rep.Gap = true
	return rep, nil
}

func (c Catalog) Find(binding string) (Entry, bool) {
	for _, e := range c.Entries {
		if e.BindingID == binding && binding != "" {
			return e, true
		}
	}
	return Entry{}, false
}

// HasHistory distinguishes missing data from a damaged catalog. It
// checks the directory without opening events outside the selected scope.
func (r *Reader) HasHistory() error {
	files, err := listSegments(r.dir)
	if err != nil {
		return ReadError(err)
	}
	if len(files) == 0 {
		return ErrUnavailable
	}
	return nil
}
