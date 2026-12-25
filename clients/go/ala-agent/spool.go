package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Batch is one request body: a gzip-compressed JSON array of raw log lines of one type and source.
type Batch struct {
	Type   string
	Source string
	Lines  int
	Body   []byte
}

type spoolHeader struct {
	Type   string `json:"type"`
	Source string `json:"source"`
	Lines  int    `json:"lines"`
}

// ErrSpoolFull means the spool reached spool_max_mb. The agent then stops reading files (they stay on disk,
// so nothing is lost) and drops only syslog messages it cannot hold.
var ErrSpoolFull = errors.New("spool full")

// Spool keeps batches that could not be delivered, on disk and in order, until ALA accepts them.
// Files: <20-digit sequence>.spool = one JSON header line + the gzip body. Written to a .tmp file, synced and
// renamed, so a crash never leaves a half-written batch. Batches ALA refuses (bad request) move to rejected/
// for inspection; the newest 100 are kept.
type Spool struct {
	dir, rejected string
	max           int64
	mu            sync.Mutex
	seq           uint64
	names         []string
	sizes         map[string]int64
	bytes         int64
}

const keepRejected = 100

// OpenSpool opens (creating if needed) a spool directory, readable only by the agent's user.
func OpenSpool(dir string, max int64) (*Spool, error) {
	s := &Spool{dir: dir, rejected: filepath.Join(dir, "rejected"), max: max, sizes: map[string]int64{}}
	for _, d := range []string{dir, s.rejected} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		name := e.Name()
		switch {
		case e.IsDir():
		case strings.HasSuffix(name, ".tmp"):
			_ = os.Remove(filepath.Join(dir, name)) // an interrupted write: its lines were never committed
		case strings.HasSuffix(name, ".spool"):
			info, err := e.Info()
			if err != nil {
				continue
			}
			if n, err := strconv.ParseUint(strings.TrimSuffix(name, ".spool"), 10, 64); err == nil && n > s.seq {
				s.seq = n
			}
			s.names = append(s.names, name)
			s.sizes[name] = info.Size()
			s.bytes += info.Size()
		}
	}
	sort.Strings(s.names)
	return s, nil
}

// Put appends a batch. It refuses (ErrSpoolFull) when the spool would exceed its limit, except into an empty
// spool, so one large batch can always be kept.
func (s *Spool) Put(b *Batch) error {
	hdr, err := json.Marshal(spoolHeader{b.Type, b.Source, b.Lines})
	if err != nil {
		return err
	}
	size := int64(len(hdr) + 1 + len(b.Body))
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.names) > 0 && s.bytes+size > s.max {
		return ErrSpoolFull
	}
	s.seq++
	name := fmt.Sprintf("%020d.spool", s.seq)
	final := filepath.Join(s.dir, name)
	tmp := final + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(append(hdr, '\n'), b.Body...))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, final)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	s.names = append(s.names, name)
	s.sizes[name] = size
	s.bytes += size
	return nil
}

// Oldest returns the oldest batch, or nil when the spool is empty. A batch that cannot be read is returned
// with its name and an error, so the caller can move it aside.
func (s *Spool) Oldest() (*Batch, string, error) {
	s.mu.Lock()
	if len(s.names) == 0 {
		s.mu.Unlock()
		return nil, "", nil
	}
	name := s.names[0]
	s.mu.Unlock()
	raw, err := os.ReadFile(filepath.Join(s.dir, name))
	if err != nil {
		return nil, name, err
	}
	i := bytes.IndexByte(raw, '\n')
	if i < 0 {
		return nil, name, errors.New("spool file has no header")
	}
	var h spoolHeader
	if err := json.Unmarshal(raw[:i], &h); err != nil || h.Type == "" {
		return nil, name, fmt.Errorf("bad spool header: %v", err)
	}
	return &Batch{Type: h.Type, Source: h.Source, Lines: h.Lines, Body: raw[i+1:]}, name, nil
}

// Remove deletes a delivered batch.
func (s *Spool) Remove(name string) error {
	err := os.Remove(filepath.Join(s.dir, name))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	s.forget(name)
	return nil
}

// KeepRejected stores a batch ALA refused when it was sent directly (never spooled), for inspection.
func (s *Spool) KeepRejected(b *Batch) error {
	hdr, err := json.Marshal(spoolHeader{b.Type, b.Source, b.Lines})
	if err != nil {
		return err
	}
	name := time.Now().UTC().Format("20060102T150405.000000000Z") + "-direct.spool"
	err = os.WriteFile(filepath.Join(s.rejected, name), append(append(hdr, '\n'), b.Body...), 0o600)
	s.pruneRejected()
	return err
}

func (s *Spool) pruneRejected() {
	if entries, err := os.ReadDir(s.rejected); err == nil && len(entries) > keepRejected {
		for _, e := range entries[:len(entries)-keepRejected] { // names sort by time
			_ = os.Remove(filepath.Join(s.rejected, e.Name()))
		}
	}
}

// Reject moves a batch ALA refused (or that cannot be read) to rejected/, keeping the newest 100.
func (s *Spool) Reject(name string) error {
	dst := filepath.Join(s.rejected, time.Now().UTC().Format("20060102T150405.000000000Z")+"-"+name)
	err := os.Rename(filepath.Join(s.dir, name), dst)
	s.forget(name)
	s.pruneRejected()
	return err
}

func (s *Spool) forget(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, n := range s.names {
		if n == name {
			s.names = append(s.names[:i], s.names[i+1:]...)
			s.bytes -= s.sizes[name]
			delete(s.sizes, name)
			return
		}
	}
}

// Len returns the number of spooled batches and their size in bytes.
func (s *Spool) Len() (int, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.names), s.bytes
}
