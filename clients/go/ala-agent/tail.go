package main

import (
	"ala-agent/redact"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	rotateGrace  = 5 * time.Second // keep reading a rotated file this long: the writer may not have reopened yet
	forgetAfter  = time.Minute     // a glob match that disappeared is dropped after this
	maxReadChunk = 256 << 10
	maxStepBytes = 16 << 20 // per poll, so one busy file cannot starve the others
)

// rescanEvery is how often globs are expanded again to find new files (a variable for the tests).
var rescanEvery = 10 * time.Second

// reader reads complete lines from one open file and remembers where the last complete line ended.
type reader struct {
	f        *os.File
	id       string
	pos      int64 // offset just after the last complete line
	pending  int64 // bytes read after pos (part of a line still being written)
	carry    []byte
	skipping bool // discarding the rest of an over-long line
}

// read emits every complete line available now. emit gets the line and the offset just after it, and returns
// false to stop (shutdown). It returns io.EOF when it reached the end of the file.
func (r *reader) read(buf []byte, maxLine int, emit func(line []byte, end int64) bool) error {
	total := 0
	for total < maxStepBytes {
		n, err := r.f.Read(buf)
		if n > 0 {
			total += n
			if !r.feed(buf[:n], maxLine, emit) {
				return context.Canceled
			}
		}
		if err == io.EOF || n == 0 {
			return io.EOF
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (r *reader) feed(chunk []byte, maxLine int, emit func([]byte, int64) bool) bool {
	for len(chunk) > 0 {
		i := bytes.IndexByte(chunk, '\n')
		if i < 0 {
			r.pending += int64(len(chunk))
			if !r.skipping {
				r.carry = append(r.carry, chunk...)
				if len(r.carry) > maxLine { // a line with no end in sight: send the start, drop the rest
					line := r.carry[:maxLine]
					r.carry, r.skipping = r.carry[:0], true
					if !emit(line, -1) {
						return false
					}
				}
			}
			return true
		}
		r.pending += int64(i + 1)
		end := r.pos + r.pending
		if r.skipping {
			r.skipping = false
		} else {
			line := chunk[:i]
			if len(r.carry) > 0 {
				r.carry = append(r.carry, line...)
				line = r.carry
			}
			if len(line) > maxLine {
				line = line[:maxLine]
			}
			if !emit(line, end) {
				return false
			}
			r.carry = r.carry[:0]
		}
		r.pos, r.pending = end, 0
		chunk = chunk[i+1:]
	}
	return true
}

// tailer follows one path across rotation and truncation.
type tailer struct {
	a        *Agent
	in       FileInput
	path     string
	initial  bool // the file existed when the agent started: begin at its end unless from_start
	cur      *reader
	old      *reader // a rotated file, read for rotateGrace more
	oldUntil time.Time
	seen     map[string]int64 // file identity -> position, shared by one glob (catches a rename onto the glob)
	lastErr  string
	missing  time.Time
	eof      bool // the last step reached the end of the current file
	secrets  redact.Stream
	buf      []byte
}

func (t *tailer) key() batchKey { return batchKey{t.in.Type, t.in.Source} }

func (t *tailer) emitter(ctx context.Context, withCommit bool, id string) func([]byte, int64) bool {
	return func(line []byte, end int64) bool {
		line = bytes.TrimRight(line, "\r")
		var c *commit
		if withCommit && end >= 0 {
			c = &commit{Path: t.path, ID: id, Offset: end}
		}
		if len(bytes.TrimSpace(line)) == 0 {
			if c == nil {
				return true
			}
			return t.a.send(ctx, item{key: t.key(), commit: c, blank: true})
		}
		s := string(line)
		if t.a.cfg.Redact {
			s = t.secrets.Line(s)
		}
		t.a.stats.ReadLines.Add(1)
		return t.a.send(ctx, item{key: t.key(), line: s, commit: c})
	}
}

func (t *tailer) open(ctx context.Context) error {
	f, err := openShared(t.path)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		if err == nil {
			err = errors.New("not a regular file")
		}
		return err
	}
	id, err := fileID(f)
	if err != nil {
		f.Close()
		return err
	}
	size, start := fi.Size(), int64(0)
	st, haveState := t.a.state.Get(t.path)
	switch {
	case haveState && st.ID == id && st.Offset <= size:
		start = st.Offset // resume
	case haveState:
		start = 0 // rotated or truncated while the agent was stopped
	case t.seen != nil && t.seen[id] > 0 && t.seen[id] <= size:
		start = t.seen[id] // a file we were already reading, renamed onto this glob
	case t.initial && !t.in.FromStart:
		start = size // first run: begin with new lines only
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		f.Close()
		return err
	}
	t.initial = false // anything opened later under this name is a new file: read it whole
	t.cur = &reader{f: f, id: id, pos: start}
	if haveState && st.ID == id && st.Offset == start {
		return nil
	}
	// remember where we start (through the batching loop, so it stays in order with the lines), so a restart
	// before the first new line does not jump to the end of a file that grew meanwhile
	t.a.send(ctx, item{key: t.key(), commit: &commit{Path: t.path, ID: id, Offset: start}, blank: true})
	return nil
}

// step reads what is available. once: read to the end and stop (no rotation handling).
func (t *tailer) step(ctx context.Context, once bool) bool {
	if t.buf == nil {
		t.buf = make([]byte, maxReadChunk)
	}
	t.eof = false
	if t.old != nil {
		err := t.old.read(t.buf, t.a.cfg.MaxLineBytes, t.emitter(ctx, false, t.old.id))
		if errors.Is(err, context.Canceled) {
			return false
		}
		if time.Now().After(t.oldUntil) {
			if len(t.old.carry) > 0 && !t.old.skipping { // the writer will never finish this line
				if !t.emitter(ctx, false, t.old.id)(t.old.carry, -1) {
					return false
				}
			}
			t.old.f.Close()
			t.old = nil
		}
	}
	if t.cur == nil {
		if err := t.open(ctx); err != nil {
			t.eof = true
			if errors.Is(err, os.ErrNotExist) {
				if t.missing.IsZero() {
					t.missing = time.Now()
				}
				t.setStatus("waiting for the file to appear")
			} else {
				t.setStatus(err.Error())
			}
			return true
		}
		t.missing = time.Time{}
	}
	err := t.cur.read(t.buf, t.a.cfg.MaxLineBytes, t.emitter(ctx, true, t.cur.id))
	if errors.Is(err, context.Canceled) {
		return false
	}
	if err != nil && err != io.EOF {
		t.setStatus(err.Error())
		t.cur.f.Close()
		t.cur, t.eof = nil, true
		return true
	}
	if t.seen != nil {
		t.seen[t.cur.id] = t.cur.pos
	}
	t.eof = err == io.EOF
	if once || err == nil { // err == nil: more to read, come back next poll
		t.setStatus("")
		return true
	}
	// at the end: has the path been rotated (renamed or replaced) or truncated?
	id, perr := pathID(t.path)
	switch {
	case perr != nil || id != t.cur.id:
		if t.old != nil {
			t.old.f.Close()
		}
		t.old, t.oldUntil, t.cur = t.cur, time.Now().Add(rotateGrace), nil
		if perr == nil {
			return t.step(ctx, once) // the new file is there already
		}
	default:
		if fi, err := t.cur.f.Stat(); err == nil && fi.Size() < t.cur.pos+t.cur.pending {
			if _, err := t.cur.f.Seek(0, io.SeekStart); err == nil { // truncated (copytruncate): start over
				t.cur = &reader{f: t.cur.f, id: t.cur.id}
				t.a.log.Info("file truncated; reading from the start", "path", t.path)
			}
		}
	}
	t.setStatus("")
	return true
}

func (t *tailer) setStatus(e string) {
	if e != t.lastErr && e != "" {
		t.a.log.Warn("file input", "path", t.path, "error", e)
	}
	t.lastErr = e
	var off int64
	if t.cur != nil {
		off = t.cur.pos
	}
	t.a.files.Store(t.path, AgentFile{Path: t.path, SourceType: t.in.Type, Offset: off, Error: e})
}

func (t *tailer) close() {
	for _, r := range []*reader{t.cur, t.old} {
		if r != nil {
			r.f.Close()
		}
	}
	t.cur, t.old = nil, nil
}

func hasGlob(p string) bool { return strings.ContainsAny(filepath.Base(p), "*?[") }

// runFiles follows one configured input (a file or a glob) until ctx ends; with once, reads to the end once.
func (a *Agent) runFiles(ctx context.Context, in FileInput, once bool) {
	tailers := map[string]*tailer{}
	seen := map[string]int64{}
	glob := hasGlob(in.Path)
	scan := func(first bool) {
		paths := []string{in.Path}
		if glob {
			paths, _ = filepath.Glob(in.Path)
		}
		for _, p := range paths {
			if _, ok := tailers[p]; ok {
				continue
			}
			_, err := os.Stat(p)
			t := &tailer{a: a, in: in, path: p, initial: first && err == nil}
			if glob {
				t.seen = seen
			}
			tailers[p] = t
		}
	}
	scan(true)
	defer func() {
		for _, t := range tailers {
			t.close()
		}
	}()
	poll := time.Duration(a.cfg.PollMS) * time.Millisecond
	lastScan := time.Now()
	var passed sync.Once
	defer passed.Do(a.firstPass.Done)
	for {
		for p, t := range tailers {
			if !t.step(ctx, once) {
				return
			}
			for once && !t.eof { // read big files to the end
				if !t.step(ctx, once) {
					return
				}
			}
			if glob && t.cur == nil && t.old == nil && !t.missing.IsZero() && time.Since(t.missing) > forgetAfter {
				delete(tailers, p)
				a.files.Delete(p)
			}
		}
		passed.Do(a.firstPass.Done)
		if once {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(poll):
		}
		if glob && time.Since(lastScan) >= rescanEvery {
			scan(false)
			lastScan = time.Now()
		}
	}
}
