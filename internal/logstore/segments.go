package logstore

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cedar2025/xboard-node/internal/logfs"
	"github.com/cedar2025/xboard-node/internal/logqueue"
)

type segment struct {
	number      uint64
	id          logfs.ID
	first, last time.Time
	count       uint64
	size        int64
}

func segmentName(n uint64) string { return fmt.Sprintf("events-%020d.jsonl", n) }
func listSegments(dir *logfs.Dir) ([]segment, error) {
	names, err := dir.List()
	if err != nil {
		return nil, err
	}
	var files []segment
	for _, name := range names {
		if len(name) != len("events-")+20+len(".jsonl") || !strings.HasPrefix(name, "events-") || !strings.HasSuffix(name, ".jsonl") {
			continue
		}
		n, e := strconv.ParseUint(name[7:27], 10, 64)
		if e != nil || n == 0 || name != segmentName(n) {
			continue
		}
		id, size, e := dir.Stat(name)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return nil, e
		}
		files = append(files, segment{number: n, id: id, size: size})
	}
	slices.SortFunc(files, func(a, b segment) int {
		if a.number < b.number {
			return -1
		}
		if a.number == b.number {
			return 0
		}
		return 1
	})
	return files, nil
}
func (s *segment) add(t time.Time) {
	if s.first.IsZero() || t.Before(s.first) {
		s.first = t
	}
	if t.After(s.last) {
		s.last = t
	}
	s.count++
}

type segments struct {
	dir              *logfs.Dir
	lock             *os.File
	now              func() time.Time
	files            []segment
	file             *os.File
	next             uint64
	expired, evicted uint64
	initialHigh      uint64
	legacyDays       int
	budget           HistoryBudget
	run              string
}
type index struct {
	Schema int                 `json:"schema"`
	High   uint64              `json:"high"`
	Files  map[uint64]logfs.ID `json:"files"`
	Budget HistoryBudget       `json:"budget,omitzero"`
}

// A new run never appends to a previous run's last file. No segment is
// reserved until a first complete record is ready to write.
func openSegments(path string, now func() time.Time, run string) (*segments, error) {
	d, err := logfs.OpenDir(path, true)
	if err != nil {
		return nil, err
	}
	lock, err := d.Lock(".writer.lock")
	if err != nil {
		d.Close()
		return nil, err
	}
	s := &segments{dir: d, lock: lock, now: now, run: run}
	if err = s.load(); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}
func (s *segments) load() error {
	files, err := listSegments(s.dir)
	if err != nil {
		return err
	}
	var idx index
	err = s.dir.ReadJSON("segments.json", &idx)
	if err != nil && (!errors.Is(err, os.ErrNotExist) || len(files) > 0) {
		return err
	}
	if err == nil && idx.Schema != 1 {
		return logfs.ErrInvalid
	}
	s.next = idx.High
	for i := range files {
		seg := &files[i]
		if idx.Files[seg.number] != seg.id || seg.number > s.next {
			return logfs.ErrUnsafe
		}
		f, id, e := s.dir.Open(segmentName(seg.number), os.O_RDONLY)
		if e != nil {
			return e
		}
		if id != seg.id {
			f.Close()
			return logfs.ErrUnsafe
		}
		rd := bufio.NewReaderSize(f, maxLine)
		for {
			b, _, e := readLine(rd)
			if errors.Is(e, io.EOF) {
				break
			}
			if e != nil {
				f.Close()
				return e
			}
			event, e := decode(b)
			if e == nil {
				seg.add(event.Time)
			}
		}
		if seg.count == 0 {
			if info, e := f.Stat(); e == nil {
				seg.last = info.ModTime()
			}
		}
		_ = f.Close()
	}
	s.files = files
	s.initialHigh = idx.High
	s.legacyDays = 7
	if idx.Budget.valid(idx.High) && (idx.Budget.paused() || s.fits(idx.Budget.Effective)) {
		s.budget = idx.Budget
	}
	if !s.budget.Effective.valid() {
		var cat Catalog
		if s.dir.ReadJSON(catalogName, &cat) == nil && cat.Schema == 1 && cat.RetentionDays >= 1 && cat.RetentionDays <= 30 {
			s.legacyDays = cat.RetentionDays
		}
	}
	return nil
}
func (s *segments) persist() error {
	idx := index{Schema: 1, High: s.next, Files: make(map[uint64]logfs.ID), Budget: s.budget}
	for _, f := range s.files {
		idx.Files[f.number] = f.id
	}
	return s.dir.Atomic("segments.json", idx)
}
func (s *segments) earliest() time.Time {
	var first time.Time
	for _, f := range s.files {
		if !f.first.IsZero() && (first.IsZero() || f.first.Before(first)) {
			first = f.first
		}
	}
	return first
}
func (s *segments) seal() error {
	if s.file == nil {
		return nil
	}
	f := s.file
	s.file = nil
	return errors.Join(f.Sync(), f.Close())
}
func (s *segments) close() error {
	return errors.Join(s.seal(), s.lock.Close(), s.dir.Close())
}
func (s *segments) remove(i int, age bool) error {
	f := s.files[i]
	if s.file != nil && i == len(s.files)-1 {
		return logfs.ErrUnsafe
	}
	if err := s.dir.Remove(segmentName(f.number), f.id); err != nil {
		return err
	}
	if age {
		s.expired += f.count
	} else {
		s.evicted += f.count
	}
	s.files = slices.Delete(s.files, i, i+1)
	return s.persist()
}
func (s *segments) create(policy HistoryLimits, provisional bool) error {
	if s.next == ^uint64(0) {
		return logfs.ErrInvalid
	}
	plan := s.plan(policy, s.now(), true)
	// An uncommitted activation may retain candidate events if there is
	// room, but must never evict records of the last committed deployment.
	if provisional && len(plan) != 0 {
		return logqueue.ErrSuppressed
	}
	if err := s.seal(); err != nil {
		return err
	}
	if err := s.reclaim(plan); err != nil {
		return err
	}
	s.next++
	name := segmentName(s.next)
	// A crash must not leave an unowned segment blocking the next start.
	// Publish the file identity before exposing its final segment name.
	temp := logfs.Token(".event-stage-")
	f, id, err := s.dir.Open(temp, os.O_CREATE|os.O_WRONLY|os.O_EXCL|os.O_APPEND)
	if err != nil {
		return err
	}
	s.files = append(s.files, segment{number: s.next, id: id})
	if err = s.persist(); err == nil {
		err = s.dir.Rename(temp, name, id)
		if err != nil && s.dir.Same(name, id) == nil {
			// The rename completed but the directory sync failed. Keep
			// the verified handle and let the normal retry append once.
			s.file = f
			return err
		}
	}
	if err != nil {
		f.Close()
		s.files = s.files[:len(s.files)-1]
		if s.dir.Same(temp, id) == nil {
			if e := s.dir.Remove(temp, id); e != nil {
				return errors.Join(err, e)
			}
		}
		return err
	}
	s.file = f
	return nil
}
func (s *segments) write(r *record, policy HistoryLimits, provisional bool) error {
	if r.offset == 0 {
		if s.file == nil || s.files[len(s.files)-1].size+int64(len(r.line)) > policy.bytes() {
			if err := s.create(policy, provisional); err != nil {
				return err
			}
		}
		r.segment = s.next
		r.position = s.files[len(s.files)-1].size
	}
	if s.file == nil || r.segment != s.next {
		return logqueue.ErrPartial
	}
	seg := &s.files[len(s.files)-1]
	id, size, err := s.dir.Stat(segmentName(s.next))
	if err != nil || id != seg.id || size != r.position+int64(r.offset) {
		if r.offset > 0 {
			return logqueue.ErrPartial
		}
		return logfs.ErrUnsafe
	}
	err = writeRemaining(s.file, r.line, &r.offset)
	seg.size = r.position + int64(r.offset)
	if err == nil {
		seg.add(r.event.Time)
	}
	return err
}

// An incomplete tail returns io.EOF and a nonzero consumed length. The
// caller decides whether it is still active or a sealed crash remnant.
func readLine(rd *bufio.Reader) ([]byte, int64, error) {
	var consumed int64
	for {
		b, err := rd.ReadSlice('\n')
		consumed += int64(len(b))
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if consumed > maxLine {
			return nil, consumed, err
		}
		return b, consumed, err
	}
}
