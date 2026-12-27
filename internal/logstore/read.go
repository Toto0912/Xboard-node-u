package logstore

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/cedar2025/xboard-node/internal/logevent"
	"github.com/cedar2025/xboard-node/internal/logfs"
)

var (
	ErrTarget      = errors.New("no unique log target")
	ErrAmbiguous   = errors.New("ambiguous log selector")
	ErrSelector    = errors.New("invalid log selector")
	ErrUnavailable = errors.New("history unavailable")
	ErrGap         = errors.New("history no longer retained")
	ErrPermission  = errors.New("history access denied")
)

func ReadError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, os.ErrPermission), errors.Is(err, logfs.ErrUnsafe):
		return ErrPermission
	case errors.Is(err, ErrSchema):
		return ErrSchema
	case errors.Is(err, ErrGap):
		return ErrGap
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	default:
		return ErrUnavailable
	}
}

type Reader struct {
	dir   *logfs.Dir
	state string
	now   func() time.Time
}

func OpenReader(path, state string) (*Reader, error) {
	d, err := logfs.OpenDir(path, false)
	if err != nil {
		return nil, ReadError(err)
	}
	return &Reader{d, state, time.Now}, nil
}
func (r *Reader) Close() error { return r.dir.Close() }

func (r *Reader) Catalog() (Catalog, error) {
	var c Catalog
	if err := r.dir.ReadJSON(catalogName, &c); err != nil {
		return Catalog{}, ReadError(err)
	}
	if c.Schema != 1 {
		return Catalog{}, ErrSchema
	}
	if !logfs.ValidToken(c.RunID, "run-") || c.RetentionDays < 1 || c.RetentionDays > 30 || len(c.Entries) > 65536 {
		return Catalog{}, ErrUnavailable
	}
	for _, e := range c.Entries {
		if !validID(e.Identity) || e.Candidate != nil && !validID(*e.Candidate) {
			return Catalog{}, ErrUnavailable
		}
		switch e.Status {
		case "configured", "discovering", "waiting", "starting", "running", "stopping", "stopped", "unknown", "failed":
		default:
			return Catalog{}, ErrUnavailable
		}
		if e.Level != "" && rank(e.Level) == 0 && e.Level != "trace" && e.Level != "none" {
			return Catalog{}, ErrUnavailable
		}
	}
	return c, nil
}
func (r *Reader) mapping() (mapping, error) {
	var m mapping
	d, err := logfs.OpenDir(r.state, false)
	if err != nil {
		return m, ReadError(err)
	}
	defer d.Close()
	if err = d.ReadJSON(mappingName, &m); err != nil {
		return m, ReadError(err)
	}
	if !m.valid() {
		return mapping{}, ErrUnavailable
	}
	return m, nil
}

// ResolveName does not accept prefixes, display aliases or filesystem paths.
func (r *Reader) ResolveName(raw string, c Catalog) (string, error) {
	if logfs.ValidToken(raw, "inst-") {
		return raw, nil
	}
	if len(raw) == 0 || len(raw) > 256 || SafeText(raw) != raw || strings.ContainsAny(raw, "/\\") || raw == "." || raw == ".." {
		return "", ErrSelector
	}
	m, err := r.mapping()
	if err != nil {
		return "", err
	}
	if c.Version != m.Version {
		return "", ErrUnavailable
	}
	found := ""
	for _, l := range m.Items {
		if l.Raw != raw {
			continue
		}
		if found != "" && l.InstanceRef != found {
			return "", ErrAmbiguous
		}
		found = l.InstanceRef
	}
	if found == "" {
		return "", ErrTarget
	}
	return found, nil
}

type Selector struct {
	All, Process      bool
	Instance, Binding string
	Node              int
	Source, Level     string
}
type Filter struct {
	Selector
	bindings  map[string]int // exact node ID, -1 for an instance
	machineID int
	parent    string
	valid     bool
}

func (s Selector) Validate() error {
	groups := 0
	for _, on := range []bool{s.All, s.Process, s.Binding != "", s.Instance != "" || s.Node > 0} {
		if on {
			groups++
		}
	}
	if groups != 1 || s.Node < 0 || s.Binding != "" && !logfs.ValidToken(s.Binding, "bind-") || s.Source != "" && s.Source != "node-u" && s.Source != "kernel" || s.Level != "" && rank(s.Level) == 0 {
		return ErrSelector
	}
	return nil
}
func (s Selector) Resolve(c Catalog) (Filter, error) {
	if err := s.Validate(); err != nil {
		return Filter{}, err
	}
	f := Filter{Selector: s, valid: true}
	if s.All || s.Process || s.Binding != "" {
		return f, nil
	}
	if s.Instance != "" && !logfs.ValidToken(s.Instance, "inst-") {
		return Filter{}, ErrSelector
	}
	f.bindings = map[string]int{}
	for _, e := range c.Entries {
		if s.Instance != "" && s.Instance != e.InstanceRef {
			continue
		}
		if s.Node > 0 && (e.Scope != "node" || e.NodeID != s.Node) {
			continue
		}
		node := e.NodeID
		if e.Scope == "instance" {
			node = -1
			if s.Instance != "" && s.Node == 0 && e.Mode == "machine" {
				if f.parent != "" {
					return Filter{}, ErrUnavailable
				}
				f.parent = e.BindingID
				f.machineID = e.MachineID
			}
		}
		f.bindings[e.BindingID] = node
	}
	if len(f.bindings) == 0 {
		return Filter{}, ErrTarget
	}
	if s.Node != 0 && len(f.bindings) != 1 {
		return Filter{}, ErrAmbiguous
	}
	return f, nil
}
func (f Filter) Includes(id string) bool { _, ok := f.bindings[id]; return ok }
func (f Filter) MachineInstance() bool   { return f.parent != "" }

func (f Filter) matchesMember(e logevent.Identity) bool {
	node, ok := f.bindings[e.BindingID]
	if !ok || f.Instance != "" && e.InstanceRef != f.Instance || f.MachineInstance() && (e.Mode != "machine" || e.MachineID != f.machineID) {
		return false
	}
	if e.Scope == "instance" {
		return node == -1
	}
	return e.Scope == "node" && e.NodeID == node
}
func (f Filter) unknownChild(id logevent.Identity) bool {
	return id.Scope == "node" && id.InstanceRef == f.Instance && !f.matchesMember(id)
}
func (f Filter) Match(e Event) bool {
	if !f.valid || f.Source != "" && e.Source != f.Source || rank(e.Level) < rank(f.Level) {
		return false
	}
	switch {
	case f.All:
		return true
	case f.Process:
		return e.Scope == "process"
	case f.Binding != "":
		return e.BindingID == f.Binding
	default:
		return f.matchesMember(e.Identity)
	}
}

type Cursor struct {
	Segment uint64
	File    logfs.ID
	Offset  int64
	RunID   string
	Seq     uint64
}
type Report struct {
	Bad, Expired    int
	Gap, Incomplete bool
	AwaitBinding    bool      // stop before this record until the parent confirms its child
	Earliest        time.Time // Earliest readable event across all selections, if known.
	NotBefore       time.Time // Retention cutoff when the exact start is unknown.
	files           []segment // Captured byte limits for an optional start lookup.
}

func (r *Reader) limits() (time.Time, bool, Report, error) {
	c, err := r.Catalog()
	if errors.Is(err, ErrSchema) || errors.Is(err, ErrPermission) {
		return time.Time{}, false, Report{}, err
	}
	if err != nil {
		return r.now().Add(-7 * 24 * time.Hour), false, Report{Incomplete: true}, nil
	}
	// Policy-suppressed records, like mode off, have no sequence numbers.
	// Only reported loss or damage makes a verified replay incomplete.
	cutoff := r.now().Add(-time.Duration(c.RetentionDays) * 24 * time.Hour)
	rep := Report{Earliest: c.Earliest, Incomplete: c.History.Dropped+c.History.Partial > 0 || c.History.Fault != ""}
	if !c.Earliest.IsZero() && c.Earliest.Before(cutoff) {
		// A mixed segment outlives its first event. This also happens
		// without any catalog updates while the writer is stopped.
		rep.Earliest, rep.NotBefore = time.Time{}, cutoff
	}
	return cutoff, c.Enabled && !c.Stopped && c.Process.Live(), rep, nil
}

// ResolveEarliest is only for a displayed window or a new gap notice. Use
// the same files, byte limits and cutoff as the read, independent of the
// selector and tail count. A failed or slow lookup leaves just the lower
// bound. It must never change the result, gap counters or follow cursor.
func (r *Reader) ResolveEarliest(ctx context.Context, rep *Report) {
	if rep.NotBefore.IsZero() || rep.AwaitBinding || len(rep.files) == 0 {
		return
	}
	files := rep.files
	rep.files = nil
	ctx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	var earliest time.Time
	for _, seg := range files {
		if ctx.Err() != nil {
			return
		}
		f, err := r.open(seg)
		if err != nil {
			return
		}
		var invalidSchema bool
		err = reverse(ctx, f, seg.size, func(line []byte) bool {
			if len(line) == 0 || line[len(line)-1] != '\n' {
				return true
			}
			e, err := decode(line)
			if errors.Is(err, ErrSchema) {
				invalidSchema = true
				return false
			}
			if err == nil && !e.Time.Before(rep.NotBefore) && (earliest.IsZero() || e.Time.Before(earliest)) {
				earliest = e.Time
			}
			return true
		})
		f.Close()
		if err != nil || invalidSchema || ctx.Err() != nil {
			return
		}
	}
	rep.Earliest, rep.NotBefore = earliest, time.Time{}
}

func (r *Reader) open(seg segment) (*os.File, error) {
	name := segmentName(seg.number)
	f, id, err := r.dir.Open(name, os.O_RDONLY)
	if errors.Is(err, logfs.ErrUnsafe) && r.dir.Verify() == nil {
		// Retention may have unlinked the descriptor while it was being
		// verified. Only a confirmed disappearance is a retention gap.
		// A replacement, even a valid regular file, must still be refused.
		if _, _, statErr := r.dir.Stat(name); errors.Is(statErr, os.ErrNotExist) {
			return nil, ErrGap
		}
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrGap
	}
	if err != nil {
		return nil, ReadError(err)
	}
	if id != seg.id {
		f.Close()
		return nil, ErrPermission
	}
	return f, nil
}

// reverse reads chunks from the captured size; it never loads an entire
// segment. Carry at most one bounded record between adjacent chunks.
func reverse(ctx context.Context, f *os.File, size int64, visit func([]byte) bool) error {
	var buf [64 << 10]byte
	var carry []byte
	overflow := false
	for size > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		n := min(size, int64(len(buf)))
		size -= n
		if _, err := f.ReadAt(buf[:n], size); err != nil {
			return ErrGap
		}
		b := buf[:n]
		for len(b) > 0 {
			// First byte of the suffix right of the preceding newline.
			end := len(b)
			if len(carry) == 0 && !overflow && b[end-1] == '\n' {
				end--
			}
			from := bytes.LastIndexByte(b[:end], '\n') + 1
			if len(b)-from+len(carry) > maxLine {
				overflow = true
				carry = nil
			} else if !overflow {
				p := append([]byte(nil), b[from:]...)
				carry = append(p, carry...)
			}
			if from == 0 && size > 0 {
				break
			}
			if !visit(carry) {
				return nil
			}
			b = b[:from]
			carry = nil
			overflow = false
		}
	}
	return nil
}

// Capture the byte limits before reading the catalog. Events appended
// during verification belong to follow, even for -n 0. A complete event
// already on disk can also be newer than the catalog's last write count.
type ReplayWindow struct {
	files     []segment
	run       string
	published uint64
}

func (r *Reader) CaptureReplay() (*ReplayWindow, Catalog, error) {
	files, err := listSegments(r.dir)
	if err != nil {
		return nil, Catalog{}, ReadError(err)
	}
	c, err := r.Catalog()
	if err != nil {
		return nil, Catalog{}, err
	}
	return &ReplayWindow{files: files, run: c.RunID, published: c.History.Written + c.History.Partial}, c, nil
}

func (r *Reader) Replay(ctx context.Context, filter Filter, n int) ([]Event, Cursor, Report, error) {
	return r.ReplayWindow(ctx, filter, n, nil)
}
func (r *Reader) ReplayWindow(ctx context.Context, filter Filter, n int, window *ReplayWindow) ([]Event, Cursor, Report, error) {
	var cursor Cursor
	if !filter.valid || n < 0 || n > 10000 {
		return nil, cursor, Report{}, ErrSelector
	}
	cutoff, live, report, err := r.limits()
	if err != nil {
		return nil, cursor, report, err
	}
	var files []segment
	if window != nil {
		files = window.files
	} else {
		files, err = listSegments(r.dir)
		if err != nil {
			return nil, cursor, report, ReadError(err)
		}
	}
	var earliest time.Time
	result := make([]Event, 0, min(n, 256))
	var newerRun string
	var newerSeq uint64
	for i := len(files) - 1; i >= 0; i-- {
		seg := files[i]
		f, err := r.open(seg)
		if err != nil {
			return nil, cursor, report, err
		}
		end := seg.size
		if i == len(files)-1 {
			// Capture the upper complete line before applying any filter.
			cursor = Cursor{Segment: seg.number, File: seg.id, Offset: end}
			if end > 0 {
				b := make([]byte, min(end, int64(maxLine)))
				if _, err = f.ReadAt(b, end-int64(len(b))); err != nil {
					f.Close()
					return nil, cursor, report, ErrGap
				}
				if tail := len(b) - 1 - bytes.LastIndexByte(b, '\n'); tail != 0 {
					if !live {
						report.Bad++
					}
					end -= int64(tail)
					cursor.Offset = end
				}
			}
		}
		var invalid error
		err = reverse(ctx, f, end, func(line []byte) bool {
			e, err := decode(line)
			if errors.Is(err, ErrSchema) {
				invalid = err
				return false
			}
			if err != nil {
				report.Bad++
				return true
			}
			if cursor.RunID == "" {
				cursor.RunID = e.RunID
				cursor.Seq = e.Seq
			}
			// A tail-only reader still needs the preceding complete key.
			// Otherwise a loss on its very first poll is undetectable.
			if n == 0 {
				return false
			}
			if newerRun == e.RunID && newerSeq != e.Seq+1 {
				report.Gap = true
			}
			newerRun, newerSeq = e.RunID, e.Seq
			if e.Time.Before(cutoff) {
				report.Expired++
				return true
			}
			if !report.NotBefore.IsZero() && (earliest.IsZero() || e.Time.Before(earliest)) {
				earliest = e.Time
			}
			// A retired binding from earlier history remains excluded. Only the
			// unpublished tail of this run can delay the first live replay. Redo
			// the bounded replay after verification so -n still counts matches.
			if window != nil && filter.MachineInstance() && e.RunID == window.run && e.Seq > window.published && filter.unknownChild(e.Identity) {
				report.AwaitBinding = true
				return false
			}
			if filter.Match(e) {
				result = append(result, e)
			}
			return len(result) < n
		})
		f.Close()
		if err != nil {
			return nil, cursor, report, ReadError(err)
		}
		if invalid != nil {
			return nil, cursor, report, invalid
		}
		if report.AwaitBinding {
			return nil, Cursor{}, report, nil
		}
		if len(result) == n && (n > 0 || cursor.RunID != "") {
			break
		}
	}
	// A complete traversal already saw every unexpired event, including
	// those outside the selected node, level or source.
	if !report.NotBefore.IsZero() {
		if len(result) < n {
			report.Earliest, report.NotBefore = earliest, time.Time{}
		} else {
			report.files = files
		}
	}
	slices.Reverse(result)
	return result, cursor, report, nil
}

// Next advances over at most limit matching records. Files are only open
// for this call. An overwritten cursor reports a gap and resumes at the
// oldest retained segment rather than silently changing the selection.
func (r *Reader) Next(ctx context.Context, filter Filter, c *Cursor, limit int) ([]Event, Report, error) {
	return r.next(ctx, filter, c, limit, false)
}

// ScanFollow scans a copy of the last acknowledged cursor. The caller
// commits the returned position only after successfully delivering the batch.
func (r *Reader) ScanFollow(ctx context.Context, filter Filter, confirmed Cursor, limit int) ([]Event, Cursor, Report, error) {
	rows, rep, err := r.next(ctx, filter, &confirmed, limit, filter.MachineInstance())
	return rows, confirmed, rep, err
}

func (r *Reader) next(ctx context.Context, filter Filter, c *Cursor, limit int, watchChildren bool) ([]Event, Report, error) {
	if !filter.valid || limit < 1 || limit > 10000 || c == nil {
		return nil, Report{}, ErrSelector
	}
	cutoff, live, report, err := r.limits()
	if err != nil {
		return nil, report, err
	}
	files, err := listSegments(r.dir)
	if err != nil {
		return nil, report, ReadError(err)
	}
	if c.Segment != 0 && (len(files) == 0 || files[0].number > c.Segment) {
		report.Gap = true
		*c = Cursor{}
	}
	var rows []Event
	for i, seg := range files {
		if seg.number < c.Segment {
			continue
		}
		if seg.number == c.Segment {
			if seg.id != c.File {
				return nil, report, ErrPermission
			}
			if c.Offset > seg.size {
				report.Gap = true
				c.Offset = 0
			}
		} else {
			c.Segment = seg.number
			c.File = seg.id
			c.Offset = 0
		}
		if seg.size == c.Offset {
			continue
		}
		f, err := r.open(seg)
		if errors.Is(err, ErrGap) {
			report.Gap = true
			continue
		}
		if err != nil {
			return nil, report, err
		}
		rd := bufio.NewReaderSize(io.NewSectionReader(f, c.Offset, seg.size-c.Offset), maxLine)
		for c.Offset < seg.size {
			if err = ctx.Err(); err != nil {
				f.Close()
				return nil, report, err
			}
			line, n, e := readLine(rd)
			if errors.Is(e, io.EOF) {
				if !live || i != len(files)-1 {
					report.Bad++
					c.Offset = seg.size
				}
				break
			}
			if e != nil {
				f.Close()
				return rows, report, ReadError(e)
			}
			c.Offset += n
			msg, e := decode(line)
			if errors.Is(e, ErrSchema) {
				f.Close()
				return nil, report, e
			}
			if e != nil {
				report.Bad++
				continue
			}
			if c.RunID == msg.RunID && msg.Seq > c.Seq+1 {
				report.Gap = true
			}
			if c.RunID == msg.RunID && msg.Seq <= c.Seq {
				report.Gap = true
				continue
			}
			if watchChildren && !msg.Time.Before(cutoff) && filter.unknownChild(msg.Identity) {
				// Offset, RunID and Seq must all describe the same prefix. Leave
				// this line and everything following it for the next verified read.
				c.Offset -= n
				report.AwaitBinding = true
				f.Close()
				return rows, report, nil
			}
			c.RunID, c.Seq = msg.RunID, msg.Seq
			if msg.Time.Before(cutoff) {
				report.Expired++
				continue
			}
			if filter.Match(msg) {
				rows = append(rows, msg)
				if len(rows) == limit {
					f.Close()
					return rows, report, nil
				}
			}
		}
		f.Close()
	}
	// No supplementary scan across an unverified binding or beyond
	// the end of a partially consumed follow batch.
	if !report.NotBefore.IsZero() {
		report.files = files
	}
	return rows, report, nil
}

// Historical entries are reconstructed from retained events only. Never
// infer liveness or recover a raw panel id from a damaged catalog.
func (r *Reader) Historical(ctx context.Context) ([]Entry, Report, error) {
	filter, _ := (Selector{All: true}).Resolve(Catalog{})
	var c Cursor
	var report Report
	bindings := map[string]Entry{}
	for {
		batch, rep, err := r.Next(ctx, filter, &c, 512)
		if err != nil {
			return nil, report, err
		}
		report.Gap = report.Gap || rep.Gap
		report.Bad += rep.Bad
		report.Incomplete = report.Incomplete || rep.Incomplete
		for _, e := range batch {
			if e.BindingID == "" {
				continue
			}
			bindings[e.BindingID] = Entry{Identity: e.Identity, Status: "historical", Updated: e.Time}
		}
		if len(batch) < 512 {
			break
		}
	}
	var out []Entry
	for _, e := range bindings {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b Entry) int { return strings.Compare(a.BindingID, b.BindingID) })
	return out, report, nil
}
