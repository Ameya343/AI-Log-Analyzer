package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// FileInput is one log file, or a glob of files, to follow.
type FileInput struct {
	Path      string `json:"path"`       // a file or a glob such as /var/log/nginx/*.log
	Type      string `json:"type"`       // ALA source type (syslog, auth.log, suricata_eve, ...); default syslog
	Source    string `json:"source"`     // ALA source name (?source=); default the agent name
	FromStart bool   `json:"from_start"` // a file seen for the first time is read from the start, not the end
}

// SyslogInput receives syslog over UDP and/or TCP. It binds to loopback unless AllowRemote is set.
type SyslogInput struct {
	UDP          string   `json:"udp"`           // e.g. 127.0.0.1:5514
	TCP          string   `json:"tcp"`           // e.g. 127.0.0.1:5514 (newline or RFC 6587 octet-counted framing)
	Type         string   `json:"type"`          // default syslog
	Source       string   `json:"source"`        // default "<agent>-syslog"
	AllowRemote  bool     `json:"allow_remote"`  // required to bind a non-loopback address
	AllowedPeers []string `json:"allowed_peers"` // CIDRs allowed to send; required with allow_remote
	MaxConns     int      `json:"max_conns"`     // TCP connections at once; default 64
}

// Config is the agent configuration (JSON). Unknown fields are refused so a typo is not silently ignored.
type Config struct {
	URL          string       `json:"url"`
	TokenFile    string       `json:"token_file"` // or the ALA_TOKEN environment variable
	CAFile       string       `json:"ca_file"`    // PEM CA that signed the ALA server certificate (pins to it)
	Agent        string       `json:"agent"`      // default: the host name
	StateDir     string       `json:"state_dir"`  // checkpoints and the disk spool
	BatchLines   int          `json:"batch_lines"`
	BatchBytes   int          `json:"batch_bytes"`
	LingerMS     int          `json:"linger_ms"`
	PollMS       int          `json:"poll_ms"`
	HeartbeatS   int          `json:"heartbeat_s"`
	SpoolMaxMB   int          `json:"spool_max_mb"`
	MaxLineBytes int          `json:"max_line_bytes"`
	Redact       bool         `json:"redact"`
	Files        []FileInput  `json:"files"`
	Syslog       *SyslogInput `json:"syslog"`

	token   string
	peers   []*net.IPNet
	baseURL string
}

var (
	nameRx = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	typeRx = regexp.MustCompile(`^[a-z0-9][a-z0-9_:.]{0,39}$`)
)

// LoadConfig reads and validates a JSON configuration file.
func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseConfig(raw, filepath.Dir(path))
}

// ParseConfig validates a configuration. Relative paths are resolved against baseDir.
func ParseConfig(raw []byte, baseDir string) (*Config, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	c := &Config{}
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := c.validate(baseDir); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return c, nil
}

func (c *Config) validate(baseDir string) error {
	base, err := CheckURL(c.URL)
	if err != nil {
		return err
	}
	c.baseURL = base
	if c.Agent == "" {
		h, _ := os.Hostname()
		c.Agent = sanitizeName(h)
	}
	if !nameRx.MatchString(c.Agent) {
		return fmt.Errorf("agent %q: use 1-64 letters, digits, '.', '_' or '-'", c.Agent)
	}
	if c.StateDir == "" {
		return errors.New("state_dir is required (checkpoints and the disk spool live there)")
	}
	c.StateDir = abs(baseDir, c.StateDir)
	if c.CAFile != "" {
		c.CAFile = abs(baseDir, c.CAFile)
	}
	def := func(v *int, d, lo, hi int, name string) error {
		if *v == 0 {
			*v = d
		}
		if *v < lo || *v > hi {
			return fmt.Errorf("%s must be between %d and %d", name, lo, hi)
		}
		return nil
	}
	for _, chk := range []error{
		def(&c.BatchLines, 2000, 1, 100000, "batch_lines"),
		def(&c.BatchBytes, 1<<20, 1024, 8<<20, "batch_bytes"), // ALA refuses requests over 10 MB
		def(&c.LingerMS, 1000, 10, 60000, "linger_ms"),
		def(&c.PollMS, 500, 10, 60000, "poll_ms"),
		def(&c.HeartbeatS, 60, 5, 86400, "heartbeat_s"),
		def(&c.SpoolMaxMB, 256, 1, 1<<20, "spool_max_mb"),
		def(&c.MaxLineBytes, 64*1024, 256, 1<<20, "max_line_bytes"),
	} {
		if chk != nil {
			return chk
		}
	}
	if len(c.Files) == 0 && c.Syslog == nil {
		return errors.New("nothing to collect: add files and/or syslog")
	}
	for i := range c.Files {
		f := &c.Files[i]
		if strings.TrimSpace(f.Path) == "" {
			return fmt.Errorf("files[%d]: path is required", i)
		}
		f.Path = abs(baseDir, f.Path)
		if f.Type == "" {
			f.Type = "syslog"
		}
		if f.Source == "" {
			f.Source = c.Agent
		}
		if !typeRx.MatchString(f.Type) {
			return fmt.Errorf("files[%d]: bad type %q", i, f.Type)
		}
		if !nameRx.MatchString(f.Source) {
			return fmt.Errorf("files[%d]: bad source %q", i, f.Source)
		}
		if _, err := filepath.Match(filepath.Base(f.Path), "x"); err != nil {
			return fmt.Errorf("files[%d]: bad glob %q", i, f.Path)
		}
	}
	if s := c.Syslog; s != nil {
		if s.UDP == "" && s.TCP == "" {
			return errors.New("syslog: set udp and/or tcp")
		}
		if s.Type == "" {
			s.Type = "syslog"
		}
		if s.Source == "" {
			s.Source = c.Agent + "-syslog"
		}
		if s.MaxConns == 0 {
			s.MaxConns = 64
		}
		if !typeRx.MatchString(s.Type) || !nameRx.MatchString(s.Source) || s.MaxConns < 1 || s.MaxConns > 4096 {
			return errors.New("syslog: bad type, source or max_conns")
		}
		for _, addr := range []string{s.UDP, s.TCP} {
			if addr == "" {
				continue
			}
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return fmt.Errorf("syslog: bad address %q: %v", addr, err)
			}
			if !isLoopbackHost(host) && !s.AllowRemote {
				return fmt.Errorf("syslog: %q is not a loopback address; set allow_remote and allowed_peers to "+
					"receive from other machines", addr)
			}
		}
		if s.AllowRemote && len(s.AllowedPeers) == 0 {
			return errors.New("syslog: allow_remote needs allowed_peers (the CIDRs that may send)")
		}
		for _, cidr := range s.AllowedPeers {
			if !strings.Contains(cidr, "/") {
				if ip := net.ParseIP(cidr); ip != nil && ip.To4() != nil {
					cidr += "/32"
				} else {
					cidr += "/128"
				}
			}
			_, n, err := net.ParseCIDR(cidr)
			if err != nil {
				return fmt.Errorf("syslog: bad allowed_peers entry %q", cidr)
			}
			c.peers = append(c.peers, n)
		}
	}
	tok, err := loadToken(abs(baseDir, c.TokenFile), c.TokenFile != "")
	if err != nil {
		return err
	}
	c.token = tok
	return nil
}

// CheckURL accepts https, or plain http only to this machine, and never credentials, a query or a fragment.
// It returns the base URL without a trailing slash.
func CheckURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("url %q is not an absolute URL", raw)
	}
	if u.User != nil {
		return "", errors.New("url must not contain credentials; use token_file or ALA_TOKEN")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("url must not contain a query or fragment")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopbackHost(u.Hostname()) {
			return "", errors.New("url must use https (plain http is allowed only to this machine)")
		}
	default:
		return "", fmt.Errorf("url scheme %q is not supported; use https", u.Scheme)
	}
	return strings.TrimRight(u.Scheme+"://"+u.Host+u.EscapedPath(), "/"), nil
}

func isLoopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(h, "[]"))
	return ip != nil && ip.IsLoopback()
}

func loadToken(path string, fromFile bool) (string, error) {
	if !fromFile {
		t := strings.TrimSpace(os.Getenv("ALA_TOKEN"))
		if t == "" {
			return "", errors.New("no API token: set token_file or the ALA_TOKEN environment variable")
		}
		return t, nil
	}
	fi, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("token_file: %w", err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("token_file %s is readable by other users (mode %v); chmod 600 it", path, fi.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("token_file: %w", err)
	}
	t := strings.TrimSpace(string(raw))
	if t == "" || strings.ContainsAny(t, " \r\n\t") {
		return "", errors.New("token_file must hold exactly one token")
	}
	return t, nil
}

func sanitizeName(h string) string {
	var b strings.Builder
	for _, r := range h {
		if r < 128 && (r == '.' || r == '_' || r == '-' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			b.WriteRune(r)
		}
	}
	s := strings.TrimLeft(b.String(), "._-")
	if len(s) > 64 {
		s = s[:64]
	}
	if s == "" {
		s = "agent"
	}
	return s
}

func abs(base, p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(base, p)
}

// PeerAllowed reports whether a syslog sender may send.
func (c *Config) PeerAllowed(ip net.IP) bool {
	if c.Syslog == nil || !c.Syslog.AllowRemote {
		return ip.IsLoopback()
	}
	if ip.IsLoopback() {
		return true
	}
	for _, n := range c.peers {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}
