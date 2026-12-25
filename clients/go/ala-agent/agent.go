package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type batchKey struct{ Type, Source string }

type commit struct {
	Path   string
	ID     string
	Offset int64
}

type item struct {
	key    batchKey
	line   string
	commit *commit // where this line ends in its file; nil for syslog
	blank  bool    // only a checkpoint, no line
}

// AgentFile is one followed file in the heartbeat.
type AgentFile struct {
	Path       string `json:"path"`
	SourceType string `json:"source_type"`
	Offset     int64  `json:"offset"`
	Error      string `json:"error,omitempty"`
}

// Stats are the agent counters (also sent in the heartbeat).
type Stats struct {
	ReadLines, SyslogMessages, ShippedLines, ShippedBatches, RejectedBatches atomic.Int64
	SendErrors, DroppedLines, RefusedPeers, HeartbeatErrors                  atomic.Int64
	Accepted, Events, Failed, Detections                                     atomic.Int64
}

// Agent collects lines from files and syslog and delivers them to ALA.
type Agent struct {
	cfg     *Config
	log     *slog.Logger
	in      chan item
	state   *State
	spool   *Spool
	sender  *Sender
	stats   Stats
	started time.Time
	files   sync.Map // path -> AgentFile

	mu        sync.Mutex
	listeners []string // bound syslog addresses (for the heartbeat and tests)
	ready     chan struct{}
	firstPass sync.WaitGroup // each file input has looked at its files once (so the first heartbeat lists them)
}

// NewAgent prepares the state directory, checkpoint file, spool and HTTP client.
func NewAgent(cfg *Config, log *slog.Logger) (*Agent, error) {
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	st, err := LoadState(filepath.Join(cfg.StateDir, "state.json"))
	if err != nil {
		return nil, err
	}
	sp, err := OpenSpool(filepath.Join(cfg.StateDir, "spool"), int64(cfg.SpoolMaxMB)<<20)
	if err != nil {
		return nil, err
	}
	snd, err := NewSender(cfg)
	if err != nil {
		return nil, err
	}
	return &Agent{cfg: cfg, log: log, in: make(chan item, 8192), state: st, spool: sp, sender: snd,
		started: time.Now().UTC(), ready: make(chan struct{})}, nil
}

// ErrSpoolNotEmpty is returned by a -once run that could not deliver everything (it is kept for next time).
var ErrSpoolNotEmpty = errors.New("some batches are still in the spool")

func (a *Agent) send(ctx context.Context, it item) bool {
	select {
	case a.in <- it:
		return true
	case <-ctx.Done():
		return false
	}
}

// offer never blocks (syslog cannot be paused): a full queue drops the message and counts it.
func (a *Agent) offer(it item) {
	select {
	case a.in <- it:
	default:
		a.stats.DroppedLines.Add(1)
	}
}

// Run collects until ctx ends. once: read the files to their end, deliver, and return.
func (a *Agent) Run(parent context.Context, once bool) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	shipDone := make(chan error, 1)
	go func() { shipDone <- a.shipLoop(ctx, once) }()
	var producers sync.WaitGroup
	a.firstPass.Add(len(a.cfg.Files))
	for _, in := range a.cfg.Files {
		producers.Add(1)
		go func(in FileInput) {
			defer producers.Done()
			a.runFiles(ctx, in, once)
		}(in)
	}
	var startErr error
	if a.cfg.Syslog != nil && !once {
		if err := a.startSyslog(ctx, &producers); err != nil {
			startErr = err
			cancel()
		}
	}
	close(a.ready)
	if !once && startErr == nil {
		go a.heartbeatLoop(ctx)
	}
	producers.Wait()
	close(a.in)
	return errors.Join(startErr, <-shipDone)
}

// Listeners returns the bound syslog addresses once Run has started them.
func (a *Agent) Listeners() []string {
	<-a.ready
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.listeners...)
}

// ------------------------------------------------------------------- shipping

// initialBackoff is the first retry delay after a failed delivery; it doubles up to a minute.
var initialBackoff = time.Second

type shipper struct {
	a           *Agent
	pend        map[batchKey]*pendingBatch
	order       []batchKey
	lines, size int
	firstAt     time.Time
	commits     map[string]fileState // checkpoints of lines not yet safe
	held        []*Batch             // batches neither delivered nor spooled (spool full)
	heldCommits map[string]fileState
	nextTry     time.Time
	backoff     time.Duration
}

// shipLoop batches lines, delivers them, and spools what cannot be delivered. Checkpoints advance only when
// the lines are delivered or safely spooled. When the spool is full it stops reading (files wait on disk).
func (a *Agent) shipLoop(ctx context.Context, once bool) error {
	s := &shipper{a: a, pend: map[batchKey]*pendingBatch{}, commits: map[string]fileState{},
		heldCommits: map[string]fileState{}, backoff: initialBackoff}
	linger := time.Duration(a.cfg.LingerMS) * time.Millisecond
	tick := time.NewTicker(min(max(linger/4, 10*time.Millisecond), 250*time.Millisecond))
	defer tick.Stop()
	in := a.in
	for {
		if len(s.held) > 0 {
			in = nil // backpressure
		} else {
			in = a.in
		}
		select {
		case it, ok := <-in:
			if !ok {
				return s.finish(ctx, once)
			}
			s.add(it)
			if s.lines >= a.cfg.BatchLines || s.size >= a.cfg.BatchBytes {
				s.flush(ctx)
			}
		case <-tick.C:
			if (s.lines > 0 && time.Since(s.firstAt) >= linger) || (s.lines == 0 && len(s.commits) > 0) {
				s.flush(ctx)
			}
			s.drain(ctx, 64)
			s.unhold()
		case <-ctx.Done():
			// keep consuming until the producers have stopped and closed the queue
			if len(s.held) > 0 {
				s.dropHeld()
			}
			in = a.in
			for it := range in {
				s.add(it)
			}
			return s.finish(ctx, once)
		}
	}
}

func (s *shipper) add(it item) {
	if it.commit != nil {
		s.commits[it.commit.Path] = fileState{ID: it.commit.ID, Offset: it.commit.Offset}
	}
	if it.blank {
		return
	}
	p := s.pend[it.key]
	if p == nil {
		p = newPendingBatch(it.key)
		s.pend[it.key] = p
		s.order = append(s.order, it.key)
	}
	if s.lines == 0 {
		s.firstAt = time.Now()
	}
	before := p.raw
	p.add(it.line)
	s.lines++
	s.size += p.raw - before
}

// flush turns the pending lines into batches: delivered now if nothing is queued before them, else spooled.
func (s *shipper) flush(ctx context.Context) {
	batches := make([]*Batch, 0, len(s.order))
	for _, k := range s.order {
		batches = append(batches, s.pend[k].finish())
	}
	s.pend, s.order, s.lines, s.size = map[batchKey]*pendingBatch{}, nil, 0, 0
	for _, b := range batches {
		if len(s.held) == 0 {
			if n, _ := s.a.spool.Len(); n == 0 && !time.Now().Before(s.nextTry) && s.deliver(ctx, b) {
				continue
			}
			err := s.a.spool.Put(b)
			if err == nil {
				continue
			}
			if !errors.Is(err, ErrSpoolFull) {
				s.a.log.Error("cannot write to the spool", "error", err)
			} else {
				s.a.log.Warn("spool full: pausing file reading until ALA accepts data again")
			}
		}
		s.held = append(s.held, b)
	}
	if len(s.held) == 0 {
		s.commit(s.commits)
	} else {
		for k, v := range s.commits {
			s.heldCommits[k] = v
		}
	}
	s.commits = map[string]fileState{}
}

func (s *shipper) commit(m map[string]fileState) {
	if err := s.a.state.Apply(m); err != nil {
		s.a.log.Error("cannot save checkpoints", "error", err)
	}
}

// deliver sends one batch directly. It returns true when the batch is finished with (delivered, or refused by
// ALA and kept in spool/rejected), false when it should be spooled for a later try.
func (s *shipper) deliver(ctx context.Context, b *Batch) bool {
	out, wait, totals, err := s.a.sender.Send(ctx, b)
	switch out {
	case delivered:
		s.delivered(b, totals)
		return true
	case rejected:
		s.a.stats.RejectedBatches.Add(1)
		s.a.log.Error("batch refused by ALA; kept in spool/rejected for inspection", "type", b.Type,
			"source", b.Source, "lines", b.Lines, "error", err)
		if kerr := s.a.spool.KeepRejected(b); kerr != nil {
			s.a.log.Error("cannot keep the refused batch", "error", kerr)
		}
		return true
	default:
		s.failed(wait, err)
		return false
	}
}

func (s *shipper) delivered(b *Batch, t *ingestTotals) {
	s.a.stats.ShippedLines.Add(int64(b.Lines))
	s.a.stats.ShippedBatches.Add(1)
	if t != nil {
		s.a.stats.Accepted.Add(t.Accepted)
		s.a.stats.Events.Add(t.Events)
		s.a.stats.Failed.Add(t.Failed)
		s.a.stats.Detections.Add(t.Detections)
	}
	s.backoff = initialBackoff
}

func (s *shipper) failed(wait time.Duration, err error) {
	s.a.stats.SendErrors.Add(1)
	delay := max(wait, s.backoff)
	s.nextTry = time.Now().Add(delay)
	s.a.log.Warn("cannot deliver; will retry", "error", err, "retry_in", delay.String())
	s.backoff = min(s.backoff*2, time.Minute)
}

// drain sends spooled batches, oldest first, while ALA accepts them.
func (s *shipper) drain(ctx context.Context, maxN int) {
	for i := 0; i < maxN && !time.Now().Before(s.nextTry); i++ {
		b, name, err := s.a.spool.Oldest()
		if name == "" {
			return
		}
		if err != nil {
			s.a.log.Error("unreadable spool file moved to spool/rejected", "file", name, "error", err)
			_ = s.a.spool.Reject(name)
			continue
		}
		out, wait, totals, err := s.a.sender.Send(ctx, b)
		switch out {
		case delivered:
			s.delivered(b, totals)
			if rerr := s.a.spool.Remove(name); rerr != nil {
				s.a.log.Error("cannot remove a delivered spool file", "file", name, "error", rerr)
				return
			}
		case rejected:
			s.a.stats.RejectedBatches.Add(1)
			s.a.log.Error("spooled batch refused by ALA; moved to spool/rejected", "file", name, "error", err)
			_ = s.a.spool.Reject(name)
		default:
			s.failed(wait, err)
			return
		}
	}
}

// unhold moves held batches into the spool once there is room, then releases their checkpoints.
func (s *shipper) unhold() {
	for len(s.held) > 0 {
		if err := s.a.spool.Put(s.held[0]); err != nil {
			return
		}
		s.held = s.held[1:]
	}
	if len(s.heldCommits) > 0 {
		s.commit(s.heldCommits)
		s.heldCommits = map[string]fileState{}
	}
}

func (s *shipper) dropHeld() {
	for _, b := range s.held {
		s.a.stats.DroppedLines.Add(int64(b.Lines)) // file lines are re-read next start (not committed)
	}
	s.held, s.heldCommits = nil, map[string]fileState{}
}

// finish delivers or spools what is left. In -once mode it also tries to empty the spool.
func (s *shipper) finish(ctx context.Context, once bool) error {
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	s.unhold()
	if len(s.held) > 0 {
		s.dropHeld()
	}
	if s.lines > 0 || len(s.commits) > 0 {
		s.flush(fctx)
	}
	if len(s.held) > 0 {
		s.dropHeld()
	}
	if once {
		for attempt := 0; attempt < 3; attempt++ {
			s.nextTry = time.Time{}
			s.drain(fctx, 1<<30)
			if n, _ := s.a.spool.Len(); n == 0 {
				return nil
			}
			select {
			case <-fctx.Done():
				return ErrSpoolNotEmpty
			case <-time.After(s.backoff):
			}
		}
		return ErrSpoolNotEmpty
	}
	return nil
}

// ------------------------------------------------------------------ heartbeat

func (a *Agent) heartbeatDoc() map[string]any {
	host, _ := os.Hostname()
	files := []AgentFile{}
	a.files.Range(func(_, v any) bool {
		files = append(files, v.(AgentFile))
		return true
	})
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	if len(files) > 128 {
		files = files[:128]
	}
	n, size := a.spool.Len()
	a.mu.Lock()
	ls := append([]string(nil), a.listeners...)
	a.mu.Unlock()
	return map[string]any{
		"agent": a.cfg.Agent, "hostname": host, "os": runtime.GOOS, "arch": runtime.GOARCH, "version": Version,
		"interval_s": a.cfg.HeartbeatS, "started_at": a.started.Format(time.RFC3339),
		"shipped_lines": a.stats.ShippedLines.Load(), "shipped_batches": a.stats.ShippedBatches.Load(),
		"rejected_batches": a.stats.RejectedBatches.Load(), "send_errors": a.stats.SendErrors.Load(),
		"spool_files": n, "spool_bytes": size, "dropped_lines": a.stats.DroppedLines.Load(),
		"files": files, "listeners": ls,
	}
}

func (a *Agent) heartbeatLoop(ctx context.Context) {
	every := time.Duration(a.cfg.HeartbeatS) * time.Second
	passed := make(chan struct{})
	go func() {
		a.firstPass.Wait()
		close(passed)
	}()
	select { // the first heartbeat lists the files, unless that takes long
	case <-passed:
	case <-time.After(5 * time.Second):
	case <-ctx.Done():
		return
	}
	for {
		hctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		if err := a.sender.Heartbeat(hctx, a.heartbeatDoc()); err != nil && ctx.Err() == nil {
			a.stats.HeartbeatErrors.Add(1)
			a.log.Warn("heartbeat failed", "error", err)
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}
