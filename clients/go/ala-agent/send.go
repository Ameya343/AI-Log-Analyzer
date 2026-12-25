package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type outcome int

const (
	delivered outcome = iota
	transient         // try again later (network, 5xx, 429, 401/403 until the token is fixed)
	rejected          // ALA refused the content itself (400/413/415/422): retrying cannot help
)

// Sender posts batches and heartbeats to ALA.
type Sender struct {
	base   string
	token  string
	client *http.Client
	ua     string
}

// NewSender builds the HTTP client: TLS 1.2 or newer, optional pinned CA, no redirects (a redirect would
// carry the bearer token to another URL), bounded timeouts.
func NewSender(c *Config) (*Sender, error) {
	tlsConf := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, fmt.Errorf("ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("ca_file: no PEM certificates found")
		}
		tlsConf.RootCAs = pool
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSClientConfig:       tlsConf,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 120 * time.Second, // ALA parses and detects before it answers
	}
	return &Sender{
		base:  c.baseURL,
		token: c.token,
		ua:    "ala-agent/" + Version,
		client: &http.Client{Transport: tr, Timeout: 180 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

type ingestTotals struct {
	Accepted   int64 `json:"accepted"`
	Events     int64 `json:"events"`
	Failed     int64 `json:"failed"`
	Detections int64 `json:"detections"`
}

// Send posts one batch to /api/v1/ingest/<type>?source=<source>.
func (s *Sender) Send(ctx context.Context, b *Batch) (outcome, time.Duration, *ingestTotals, error) {
	u := s.base + "/api/v1/ingest/" + url.PathEscape(b.Type) + "?source=" + url.QueryEscape(b.Source)
	status, wait, body, err := s.post(ctx, u, b.Body, true)
	if err != nil {
		return transient, 0, nil, err
	}
	switch {
	case status >= 200 && status < 300:
		t := &ingestTotals{}
		_ = json.Unmarshal(body, t)
		return delivered, 0, t, nil
	case status == 400 || status == 413 || status == 415 || status == 422:
		return rejected, 0, nil, fmt.Errorf("ALA refused the batch: HTTP %d %s", status, snippet(body))
	default:
		return transient, wait, nil, fmt.Errorf("HTTP %d %s", status, snippet(body))
	}
}

// Heartbeat posts the agent status.
func (s *Sender) Heartbeat(ctx context.Context, doc any) error {
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	status, _, body, err := s.post(ctx, s.base+"/api/v1/agents/heartbeat", raw, false)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("heartbeat: HTTP %d %s", status, snippet(body))
	}
	return nil
}

func (s *Sender) post(ctx context.Context, u string, body []byte, gz bool) (int, time.Duration, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return 0, 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", s.ua)
	if gz {
		req.Header.Set("Content-Encoding", "gzip")
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, 0, nil, scrubErr(err, u)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var wait time.Duration
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		if n, err := strconv.Atoi(ra); err == nil && n > 0 {
			wait = min(time.Duration(n)*time.Second, 5*time.Minute)
		}
	}
	return resp.StatusCode, wait, out, nil
}

// scrubErr keeps the error readable without the query string.
func scrubErr(err error, u string) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s %s: %v", ue.Op, strings.SplitN(u, "?", 2)[0], ue.Err)
	}
	return err
}

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}

// pendingBatch builds one request body as lines arrive: gzip of ["line", "line", ...]. A JSON array, not
// newline-delimited text: ALA reads a body starting with "[" as an array, so a raw line such as
// "[Tue Dec 22 ...] error" must never start a text body.
type pendingBatch struct {
	key   batchKey
	buf   bytes.Buffer
	gz    *gzip.Writer
	lines int
	raw   int
	tmp   []byte
}

func newPendingBatch(k batchKey) *pendingBatch {
	p := &pendingBatch{key: k}
	p.gz, _ = gzip.NewWriterLevel(&p.buf, gzip.BestSpeed)
	return p
}

func (p *pendingBatch) add(line string) {
	p.tmp = p.tmp[:0]
	if p.lines == 0 {
		p.tmp = append(p.tmp, '[')
	} else {
		p.tmp = append(p.tmp, ',')
	}
	p.tmp = appendJSONString(p.tmp, line)
	_, _ = p.gz.Write(p.tmp)
	p.lines++
	p.raw += len(p.tmp)
}

func (p *pendingBatch) finish() *Batch {
	_, _ = p.gz.Write([]byte("]"))
	_ = p.gz.Close()
	return &Batch{Type: p.key.Type, Source: p.key.Source, Lines: p.lines, Body: p.buf.Bytes()}
}

// appendJSONString writes s as a JSON string; invalid UTF-8 becomes U+FFFD.
func appendJSONString(dst []byte, s string) []byte {
	const hex = "0123456789abcdef"
	dst = append(dst, '"')
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '"' || c == '\\':
				dst = append(dst, '\\', c)
			case c == '\n':
				dst = append(dst, '\\', 'n')
			case c == '\r':
				dst = append(dst, '\\', 'r')
			case c == '\t':
				dst = append(dst, '\\', 't')
			case c < 0x20 || c == 0x7f:
				dst = append(dst, '\\', 'u', '0', '0', hex[c>>4], hex[c&0xf])
			default:
				dst = append(dst, c)
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			dst = append(dst, `\ufffd`...)
		} else {
			dst = append(dst, s[i:i+size]...)
		}
		i += size
	}
	return append(dst, '"')
}
