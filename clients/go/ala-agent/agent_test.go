package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testToken = "ala_test-token-0123456789abcdefghij"

// fakeALA records what an ALA server would receive.
type fakeALA struct {
	t          *testing.T
	mu         sync.Mutex
	lines      []string
	types      []string
	sources    []string
	heartbeats []map[string]any
	fail       atomic.Int32 // answer this many ingest requests with `status`
	status     int
	requests   atomic.Int32
	srv        *httptest.Server
}

func newFakeALA(t *testing.T) *fakeALA {
	f := &fakeALA{t: t, status: http.StatusServiceUnavailable}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeALA) serve(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+testToken {
		http.Error(w, `{"detail":"bad token"}`, http.StatusUnauthorized)
		return
	}
	if r.URL.Path == "/api/v1/agents/heartbeat" {
		var doc map[string]any
		if err := json.NewDecoder(r.Body).Decode(&doc); err != nil {
			http.Error(w, "bad json", 400)
			return
		}
		f.mu.Lock()
		f.heartbeats = append(f.heartbeats, doc)
		f.mu.Unlock()
		_, _ = w.Write([]byte(`{"ok":true}`))
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/v1/ingest/") || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	f.requests.Add(1)
	if f.fail.Load() > 0 {
		f.fail.Add(-1)
		w.Header().Set("Retry-After", "0")
		http.Error(w, `{"detail":"try later"}`, f.status)
		return
	}
	if r.Header.Get("Content-Encoding") != "gzip" || r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "want gzip json", 415)
		return
	}
	zr, err := gzip.NewReader(r.Body)
	if err != nil {
		http.Error(w, "bad gzip", 400)
		return
	}
	raw, _ := io.ReadAll(zr)
	var lines []string
	if err := json.Unmarshal(raw, &lines); err != nil {
		http.Error(w, "want a JSON array of strings: "+err.Error(), 400)
		return
	}
	f.mu.Lock()
	f.lines = append(f.lines, lines...)
	for range lines {
		f.types = append(f.types, strings.TrimPrefix(r.URL.Path, "/api/v1/ingest/"))
		f.sources = append(f.sources, r.URL.Query().Get("source"))
	}
	f.mu.Unlock()
	fmt.Fprintf(w, `{"accepted":%d,"events":%d,"failed":0,"detections":0}`, len(lines), len(lines))
}

func (f *fakeALA) got() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.lines...)
}

func (f *fakeALA) waitFor(t *testing.T, n int) []string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if g := f.got(); len(g) >= n {
			return g
		}
		time.Sleep(20 * time.Millisecond)
	}
	g := f.got()
	t.Fatalf("waited for %d lines, got %d: %q", n, len(g), g)
	return nil
}

func testConfig(t *testing.T, url string, extra map[string]any) *Config {
	t.Helper()
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte(testToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{"url": url, "token_file": tok, "agent": "test-agent", "state_dir": filepath.Join(dir, "state"),
		"linger_ms": 20, "poll_ms": 20, "files": []any{}}
	for k, v := range extra {
		doc[k] = v
	}
	raw, _ := json.Marshal(doc)
	c, err := ParseConfig(raw, dir)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newTestAgent(t *testing.T, c *Config) *Agent {
	t.Helper()
	var w io.Writer = io.Discard
	if testing.Verbose() {
		w = os.Stderr
	}
	a, err := NewAgent(c, slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func runOnce(t *testing.T, c *Config) (*Agent, error) {
	t.Helper()
	a := newTestAgent(t, c)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return a, a.Run(ctx, true)
}

// runBackground starts a continuous agent and returns a stop function that waits for it to finish.
func runBackground(t *testing.T, c *Config) (*Agent, func()) {
	t.Helper()
	a := newTestAgent(t, c)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx, false) }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("agent: %v", err)
				}
			case <-time.After(15 * time.Second):
				t.Error("agent did not stop")
			}
		})
	}
	t.Cleanup(stop)
	return a, stop
}

func appendLines(t *testing.T, path string, lines ...string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, l := range lines {
		if _, err := f.WriteString(l + "\n"); err != nil {
			t.Fatal(err)
		}
	}
}

func seq(prefix string, from, to int) []string {
	var out []string
	for i := from; i < to; i++ {
		out = append(out, fmt.Sprintf("%s %04d", prefix, i))
	}
	return out
}

func equal(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("lines differ\n got: %q\nwant: %q", got, want)
	}
}

// ---------------------------------------------------------------- config

func TestConfigRefusesUnsafeSettings(t *testing.T) {
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	_ = os.WriteFile(tok, []byte(testToken), 0o600)
	base := func(extra string) string {
		return `{"token_file":"token","state_dir":"s","files":[{"path":"a.log"}]` + extra + `}`
	}
	bad := map[string]string{
		"plain http to another host":  base(`,"url":"http://10.0.0.5:8000"`),
		"credentials in the URL":      base(`,"url":"https://user:pw@ala.example"`),
		"query string":                base(`,"url":"https://ala.example/?x=1"`),
		"other scheme":                base(`,"url":"ftp://ala.example"`),
		"unknown field (typo)":        base(`,"url":"https://ala.example","batch_line":5`),
		"bad agent name":              base(`,"url":"https://ala.example","agent":"a b/c"`),
		"bad source type":             `{"url":"https://ala.example","token_file":"token","state_dir":"s","files":[{"path":"a","type":"Bad Type"}]}`,
		"syslog on all interfaces":    base(`,"url":"https://ala.example","syslog":{"udp":"0.0.0.0:514"}`),
		"remote syslog without peers": base(`,"url":"https://ala.example","syslog":{"udp":"0.0.0.0:514","allow_remote":true}`),
		"batch too large for ALA":     base(`,"url":"https://ala.example","batch_bytes":104857600`),
		"nothing to collect":          `{"url":"https://ala.example","token_file":"token","state_dir":"s"}`,
		"no state dir":                `{"url":"https://ala.example","token_file":"token","files":[{"path":"a"}]}`,
	}
	for name, raw := range bad {
		if _, err := ParseConfig([]byte(raw), dir); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	good := []string{
		base(`,"url":"https://ala.example:8443/prefix/"`),
		base(`,"url":"http://127.0.0.1:8000"`),
		base(`,"url":"http://[::1]:8000"`),
		base(`,"url":"http://localhost:8000"`),
		base(`,"url":"https://ala.example","syslog":{"udp":"0.0.0.0:514","allow_remote":true,"allowed_peers":["10.0.0.0/8","192.0.2.7"]}`),
	}
	for _, raw := range good {
		c, err := ParseConfig([]byte(raw), dir)
		if err != nil {
			t.Errorf("refused %s: %v", raw, err)
			continue
		}
		if c.token != testToken || strings.HasSuffix(c.baseURL, "/") {
			t.Errorf("token or base URL wrong: %q", c.baseURL)
		}
	}
	c, _ := ParseConfig([]byte(good[4]), dir)
	for ip, want := range map[string]bool{"10.1.2.3": true, "192.0.2.7": true, "192.0.2.8": false, "127.0.0.1": true, "8.8.8.8": false} {
		if c.PeerAllowed(net.ParseIP(ip)) != want {
			t.Errorf("peer %s: want %v", ip, want)
		}
	}
}

func TestTokenFromEnvironmentAndNeverPrinted(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ALA_TOKEN", testToken)
	cfgPath := filepath.Join(dir, "agent.json")
	_ = os.WriteFile(cfgPath, []byte(`{"url":"https://ala.example","state_dir":"s","files":[{"path":"a.log"}]}`), 0o600)
	var out, errb bytes.Buffer
	if code := run([]string{"-config", cfgPath, "-check"}, &out, &errb); code != 0 {
		t.Fatalf("check failed: %s", errb.String())
	}
	if strings.Contains(out.String(), testToken) || !strings.Contains(out.String(), `"agent"`) {
		t.Fatalf("check output: %s", out.String())
	}
	t.Setenv("ALA_TOKEN", "")
	if code := run([]string{"-config", cfgPath, "-check"}, &out, &errb); code != 2 {
		t.Fatal("missing token accepted")
	}
}

// ---------------------------------------------------------------- files

func TestOnceShipsAndResumesFromCheckpoint(t *testing.T) {
	ala := newFakeALA(t)
	dir := t.TempDir()
	log := filepath.Join(dir, "auth.log")
	first := append(seq("first", 0, 50), "[Tue Dec 22 10:00:00 2026] [error] starts with a bracket", `quote " back\slash	tab`)
	appendLines(t, log, first...)
	c := testConfig(t, ala.srv.URL, map[string]any{"files": []any{map[string]any{"path": log, "type": "auth.log", "from_start": true}}})
	if _, err := runOnce(t, c); err != nil {
		t.Fatal(err)
	}
	equal(t, ala.got(), first)
	if ala.types[0] != "auth.log" || ala.sources[0] != "test-agent" {
		t.Fatalf("type/source: %s %s", ala.types[0], ala.sources[0])
	}
	appendLines(t, log, "", "  ", "second 1\r", "second 2") // blank lines are skipped; CRLF trimmed
	if _, err := runOnce(t, c); err != nil {
		t.Fatal(err)
	}
	equal(t, ala.got(), append(first, "second 1", "second 2"))
	if _, err := runOnce(t, c); err != nil { // nothing new: nothing sent
		t.Fatal(err)
	}
	if n := len(ala.got()); n != len(first)+2 {
		t.Fatalf("re-sent lines: %d", n)
	}
}

func TestFirstRunStartsAtTheEndUnlessFromStart(t *testing.T) {
	ala := newFakeALA(t)
	log := filepath.Join(t.TempDir(), "app.log")
	appendLines(t, log, seq("old", 0, 5)...)
	c := testConfig(t, ala.srv.URL, map[string]any{"files": []any{map[string]any{"path": log}}})
	if _, err := runOnce(t, c); err != nil {
		t.Fatal(err)
	}
	if n := len(ala.got()); n != 0 {
		t.Fatalf("old lines sent: %d", n)
	}
	appendLines(t, log, "new 1") // the start position was checkpointed, so the next run sends only this
	if _, err := runOnce(t, c); err != nil {
		t.Fatal(err)
	}
	equal(t, ala.got(), []string{"new 1"})
}

func TestFollowRotationTruncationAndGlob(t *testing.T) {
	ala := newFakeALA(t)
	dir := t.TempDir()
	log := filepath.Join(dir, "svc.log")
	appendLines(t, log, "before start")
	c := testConfig(t, ala.srv.URL, map[string]any{"files": []any{
		map[string]any{"path": log},
		map[string]any{"path": filepath.Join(dir, "web-*.log"), "type": "syslog", "source": "web"},
	}})
	a, stop := runBackground(t, c)
	waitOpened(t, a, log)
	want := seq("a", 0, 20)
	appendLines(t, log, want...)
	ala.waitFor(t, len(want))

	// rotation: rename, keep writing to the old file briefly, then create a new one
	if err := os.Rename(log, log+".1"); err != nil {
		t.Fatal(err)
	}
	appendLines(t, log+".1", "late write to the rotated file")
	appendLines(t, log, seq("b", 0, 10)...)
	want = append(want, "late write to the rotated file")
	want = append(want, seq("b", 0, 10)...)
	got := ala.waitFor(t, len(want))
	if len(got) != len(want) || !sameSet(got, want) {
		t.Fatalf("after rotation\n got: %q\nwant: %q", got, want)
	}

	// truncation (copytruncate)
	time.Sleep(100 * time.Millisecond)
	if err := os.WriteFile(log, []byte("t 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	want = append(want, "t 1")
	ala.waitFor(t, len(want))

	// a new file matching the glob, created after the start, is read from its beginning (next rescan)
	appendLines(t, filepath.Join(dir, "web-1.log"), "w 1", "w 2")
	deadline := time.Now().Add(rescanEvery + 5*time.Second)
	for time.Now().Before(deadline) && len(ala.got()) < len(want)+2 {
		time.Sleep(50 * time.Millisecond)
	}
	stop()
	got = ala.got()
	if len(got) != len(want)+2 || got[len(got)-2] != "w 1" {
		t.Fatalf("glob file: %q", got[len(want):])
	}
	if ala.sources[len(got)-1] != "web" {
		t.Fatalf("glob source: %s", ala.sources[len(got)-1])
	}
}

// waitOpened waits until the agent has opened a file (a first run starts at the end of existing files).
func waitOpened(t *testing.T, a *Agent, path string) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if v, ok := a.files.Load(path); ok && v.(AgentFile).Error == "" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("agent never opened %s", path)
}

func sameSet(a, b []string) bool {
	m := map[string]int{}
	for _, x := range a {
		m[x]++
	}
	for _, x := range b {
		m[x]--
	}
	for _, v := range m {
		if v != 0 {
			return false
		}
	}
	return true
}

func TestLongLinesAreCut(t *testing.T) {
	ala := newFakeALA(t)
	log := filepath.Join(t.TempDir(), "big.log")
	long := strings.Repeat("x", 5000)
	appendLines(t, log, "short", long, "after")
	c := testConfig(t, ala.srv.URL, map[string]any{"max_line_bytes": 1000,
		"files": []any{map[string]any{"path": log, "from_start": true}}})
	if _, err := runOnce(t, c); err != nil {
		t.Fatal(err)
	}
	equal(t, ala.got(), []string{"short", strings.Repeat("x", 1000), "after"})
}

func TestRedaction(t *testing.T) {
	ala := newFakeALA(t)
	log := filepath.Join(t.TempDir(), "app.log")
	appendLines(t, log, "login password=hunter2 for alice", "curl -H 'Authorization: Bearer abc.def'",
		"key AKIAABCDEFGHIJKLMNOP used", "token "+testToken, "sudo: alice : COMMAND=/usr/bin/mysql -uroot -pZebra7 shop",
		"-----BEGIN PRIVATE KEY-----", keyLine, "-----END PRIVATE KEY-----",
		"sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/id")
	c := testConfig(t, ala.srv.URL, map[string]any{"redact": true, "files": []any{map[string]any{"path": log, "from_start": true}}})
	if _, err := runOnce(t, c); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(ala.got(), "\n")
	for _, secret := range []string{"hunter2", "abc.def", "AKIAABCDEFGHIJKLMNOP", testToken, "Zebra7", keyLine} {
		if strings.Contains(got, secret) {
			t.Fatalf("secret %q leaked: %s", secret, got)
		}
	}
	if !strings.Contains(got, "PWD=/home/alice") {
		t.Fatal("sudo PWD was masked")
	}
}

const keyLine = "MIIEowIBAAKCAQEAzebraKite0123456789abcdefghijklmnopqrstuvwxyzABCD"

// ---------------------------------------------------------------- delivery

func TestSpoolKeepsOrderWhileALAIsDown(t *testing.T) {
	ala := newFakeALA(t)
	ala.fail.Store(1 << 20) // down
	log := filepath.Join(t.TempDir(), "a.log")
	appendLines(t, log, seq("x", 0, 30)...)
	c := testConfig(t, ala.srv.URL, map[string]any{"batch_lines": 10, "files": []any{map[string]any{"path": log, "from_start": true}}})
	a, err := runOnce(t, c)
	if !errors.Is(err, ErrSpoolNotEmpty) {
		t.Fatalf("want ErrSpoolNotEmpty, got %v", err)
	}
	if n, _ := a.spool.Len(); n != 3 {
		t.Fatalf("spooled batches: %d", n)
	}
	appendLines(t, log, seq("y", 0, 5)...)
	ala.fail.Store(0) // back
	a, err = runOnce(t, c)
	if err != nil {
		t.Fatal(err)
	}
	equal(t, ala.got(), append(seq("x", 0, 30), seq("y", 0, 5)...)) // spool first, in order, nothing twice
	if n, _ := a.spool.Len(); n != 0 {
		t.Fatalf("spool not empty: %d", n)
	}
}

func TestTransientErrorsAreRetried(t *testing.T) {
	for _, status := range []int{429, 500, 502, 503, 401} {
		ala := newFakeALA(t)
		ala.status = status
		ala.fail.Store(2)
		log := filepath.Join(t.TempDir(), "a.log")
		appendLines(t, log, "one", "two")
		c := testConfig(t, ala.srv.URL, map[string]any{"files": []any{map[string]any{"path": log, "from_start": true}}})
		_, stop := runBackground(t, c)
		ala.waitFor(t, 2)
		stop()
		equal(t, ala.got(), []string{"one", "two"})
	}
}

func TestRefusedBatchIsKeptAsideNotRetried(t *testing.T) {
	ala := newFakeALA(t)
	ala.status = 400
	ala.fail.Store(1)
	log := filepath.Join(t.TempDir(), "a.log")
	appendLines(t, log, "bad batch")
	c := testConfig(t, ala.srv.URL, map[string]any{"files": []any{map[string]any{"path": log, "from_start": true}}})
	a, err := runOnce(t, c)
	if err != nil {
		t.Fatal(err)
	}
	if a.stats.RejectedBatches.Load() != 1 || len(ala.got()) != 0 || ala.requests.Load() != 1 {
		t.Fatalf("rejected=%d got=%d requests=%d", a.stats.RejectedBatches.Load(), len(ala.got()), ala.requests.Load())
	}
	entries, _ := os.ReadDir(filepath.Join(c.StateDir, "spool", "rejected"))
	if len(entries) != 1 {
		t.Fatalf("rejected dir: %d files", len(entries))
	}
	appendLines(t, log, "good")
	if _, err := runOnce(t, c); err != nil {
		t.Fatal(err)
	}
	equal(t, ala.got(), []string{"good"}) // the refused one is not sent again
}

func TestSpoolFullPausesReadingWithoutLoss(t *testing.T) {
	ala := newFakeALA(t)
	ala.fail.Store(1 << 20)
	log := filepath.Join(t.TempDir(), "a.log")
	// ~400 KB of lines, spool limit 1 MB but each batch ~ (gzip of 1000 random-ish lines)
	var lines []string
	for i := 0; i < 3000; i++ {
		lines = append(lines, fmt.Sprintf("line %05d %x", i, uint64(i)*0x9E3779B97F4A7C15))
	}
	appendLines(t, log, lines...)
	c := testConfig(t, ala.srv.URL, map[string]any{"spool_max_mb": 1, "batch_lines": 500,
		"files": []any{map[string]any{"path": log, "from_start": true}}})
	a := newTestAgent(t, c)
	// fill the spool by hand so it is full
	big := &Batch{Type: "syslog", Source: "x", Lines: 1, Body: bytes.Repeat([]byte{1}, 1<<20)}
	if err := a.spool.Put(big); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx, false) }()
	time.Sleep(500 * time.Millisecond)
	st, _ := a.state.Get(log)
	if st.Offset != 0 {
		t.Fatalf("checkpoint advanced while nothing was safe: %d", st.Offset)
	}
	cancel()
	<-done
	// the server comes back; the bogus batch is refused (not JSON), the real lines arrive exactly once
	ala.fail.Store(0)
	if _, err := runOnce(t, c); err != nil {
		t.Fatal(err)
	}
	equal(t, ala.got(), lines)
}

func TestNoRedirectSoTheTokenStaysHome(t *testing.T) {
	var leaked atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked.Store(true)
		}
	}))
	defer other.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	log := filepath.Join(t.TempDir(), "a.log")
	appendLines(t, log, "x")
	c := testConfig(t, redir.URL, map[string]any{"files": []any{map[string]any{"path": log, "from_start": true}}})
	_, err := runOnce(t, c)
	if !errors.Is(err, ErrSpoolNotEmpty) || leaked.Load() {
		t.Fatalf("err=%v leaked=%v", err, leaked.Load())
	}
}

func TestPinnedCARefusesOtherServers(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("request reached a server whose certificate is not signed by the pinned CA")
	}))
	defer tlsSrv.Close()
	dir := t.TempDir()
	// a self-made CA that did not sign the test server's certificate
	ca := filepath.Join(dir, "ca.pem")
	writeTestCA(t, ca)
	log := filepath.Join(dir, "a.log")
	appendLines(t, log, "x")
	c := testConfig(t, tlsSrv.URL, map[string]any{"ca_file": ca, "files": []any{map[string]any{"path": log, "from_start": true}}})
	if _, err := runOnce(t, c); !errors.Is(err, ErrSpoolNotEmpty) {
		t.Fatalf("want delivery to fail, got %v", err)
	}
}

// ---------------------------------------------------------------- syslog and heartbeat

func TestSyslogUDPAndTCPFraming(t *testing.T) {
	ala := newFakeALA(t)
	c := testConfig(t, ala.srv.URL, map[string]any{"syslog": map[string]any{"udp": "127.0.0.1:0", "tcp": "127.0.0.1:0"},
		"heartbeat_s": 5})
	a, stop := runBackground(t, c)
	var udpAddr, tcpAddr string
	for _, l := range a.Listeners() {
		if strings.HasPrefix(l, "udp://") {
			udpAddr = strings.TrimPrefix(l, "udp://")
		} else {
			tcpAddr = strings.TrimPrefix(l, "tcp://")
		}
	}
	u, err := net.Dial("udp", udpAddr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = u.Write([]byte("<34>Dec 22 10:00:00 h app: udp one\n"))
	u.Close()
	ala.waitFor(t, 1)
	tc, err := net.Dial("tcp", tcpAddr)
	if err != nil {
		t.Fatal(err)
	}
	m1 := "<34>Dec 22 10:00:01 h app: octet counted, with a\nnewline inside"
	_, _ = fmt.Fprintf(tc, "%d %s", len(m1), m1)
	_, _ = tc.Write([]byte("<34>Dec 22 10:00:02 h app: newline framed\n"))
	_, _ = tc.Write([]byte("12345 is not a frame length here\n"))
	tc.Close()
	got := ala.waitFor(t, 4)
	stop()
	equal(t, got, []string{"<34>Dec 22 10:00:00 h app: udp one", m1, "<34>Dec 22 10:00:02 h app: newline framed",
		"12345 is not a frame length here"})
	if ala.sources[0] != "test-agent-syslog" {
		t.Fatalf("source %s", ala.sources[0])
	}
	ala.mu.Lock()
	defer ala.mu.Unlock()
	if len(ala.heartbeats) == 0 {
		t.Fatal("no heartbeat")
	}
	hb := ala.heartbeats[0]
	for _, k := range []string{"agent", "hostname", "os", "version", "interval_s", "started_at", "shipped_lines",
		"spool_files", "listeners"} {
		if _, ok := hb[k]; !ok {
			t.Errorf("heartbeat lacks %s", k)
		}
	}
	if hb["agent"] != "test-agent" || hb["interval_s"].(float64) != 5 {
		t.Errorf("heartbeat: %v", hb)
	}
}

func TestJSONStringEncoding(t *testing.T) {
	cases := []string{"plain", `q"b\s`, "ctl\x01\x1f\x7f", "tab\tcr\rnl\n", "ünïcødé ✓", "bad \xff\xfe utf8"}
	for _, c := range cases {
		var back string
		if err := json.Unmarshal(appendJSONString(nil, c), &back); err != nil {
			t.Fatalf("%q: %v", c, err)
		}
		if string([]rune(c)) != back { // each invalid byte becomes U+FFFD, like encoding/json
			t.Fatalf("%q -> %q", c, back)
		}
	}
}

func TestSpoolSurvivesRestartAndSkipsTempFiles(t *testing.T) {
	dir := t.TempDir()
	s, _ := OpenSpool(dir, 1<<20)
	for i := 0; i < 3; i++ {
		if err := s.Put(&Batch{Type: "syslog", Source: "s", Lines: i + 1, Body: []byte{byte(i)}}); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(dir, "00000000000000000009.spool.tmp"), []byte("half"), 0o600)
	s2, _ := OpenSpool(dir, 1<<20)
	if n, _ := s2.Len(); n != 3 {
		t.Fatalf("reopened spool has %d", n)
	}
	b, name, err := s2.Oldest()
	if err != nil || b.Lines != 1 {
		t.Fatalf("oldest: %v %v", b, err)
	}
	_ = s2.Remove(name)
	if err := s2.Put(&Batch{Type: "syslog", Source: "s", Lines: 9, Body: []byte{9}}); err != nil {
		t.Fatal(err)
	}
	var order []int
	for {
		b, name, _ := s2.Oldest()
		if b == nil {
			break
		}
		order = append(order, b.Lines)
		_ = s2.Remove(name)
	}
	if fmt.Sprint(order) != "[2 3 9]" {
		t.Fatalf("order %v", order)
	}
	if _, err := os.Stat(filepath.Join(dir, "00000000000000000009.spool.tmp")); !os.IsNotExist(err) {
		t.Fatal("temp file left behind")
	}
}

// writeTestCA writes a freshly generated self-signed CA (that signed nothing) as PEM.
func writeTestCA(t *testing.T, path string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ala-agent test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestMain(m *testing.M) {
	initialBackoff = 50 * time.Millisecond
	rescanEvery = 200 * time.Millisecond
	os.Exit(m.Run())
}
