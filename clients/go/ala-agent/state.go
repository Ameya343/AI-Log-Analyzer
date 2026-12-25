package main

import (
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"
)

type fileState struct {
	ID     string `json:"id"`
	Offset int64  `json:"offset"`
}

// State is the checkpoint file: for each followed path, which file (identity) and how far it has been
// delivered or spooled. It is only advanced after the lines are safe, so a crash re-sends, never skips.
type State struct {
	mu    sync.Mutex
	path  string
	Files map[string]fileState `json:"files"`
}

// LoadState reads the checkpoint file. A corrupt file is kept aside and the agent starts fresh.
func LoadState(path string) (*State, error) {
	s := &State{path: path, Files: map[string]fileState{}}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, s); err != nil || s.Files == nil {
		_ = os.Rename(path, path+".corrupt-"+time.Now().UTC().Format("20060102T150405Z"))
		s.Files = map[string]fileState{}
	}
	return s, nil
}

// Get returns the checkpoint for a path.
func (s *State) Get(path string) (fileState, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.Files[path]
	return st, ok
}

// Apply records new positions and writes the file atomically (temp file, sync, rename).
func (s *State) Apply(m map[string]fileState) error {
	if len(m) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range m {
		s.Files[k] = v
	}
	raw, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
