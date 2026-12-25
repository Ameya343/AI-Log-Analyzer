package main

import (
	"ala-agent/redact"
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

const tcpIdle = 5 * time.Minute

// startSyslog binds the configured UDP/TCP listeners. Senders outside allowed_peers (or, by default, anyone
// not on this machine) are refused. Messages are capped at max_line_bytes.
func (a *Agent) startSyslog(ctx context.Context, wg *sync.WaitGroup) error {
	s := a.cfg.Syslog
	key := batchKey{s.Type, s.Source}
	if s.UDP != "" {
		pc, err := net.ListenPacket("udp", s.UDP)
		if err != nil {
			return err
		}
		a.addListener("udp://" + pc.LocalAddr().String())
		wg.Add(1)
		go func() {
			defer wg.Done()
			a.serveUDP(ctx, pc, key)
		}()
	}
	if s.TCP != "" {
		ln, err := net.Listen("tcp", s.TCP)
		if err != nil {
			return err
		}
		a.addListener("tcp://" + ln.Addr().String())
		wg.Add(1)
		go func() {
			defer wg.Done()
			a.serveTCP(ctx, ln, key)
		}()
	}
	return nil
}

func (a *Agent) addListener(s string) {
	a.mu.Lock()
	a.listeners = append(a.listeners, s)
	a.mu.Unlock()
	a.log.Info("syslog listening", "address", s)
}

func (a *Agent) message(key batchKey, raw []byte, secrets *redact.Stream) {
	raw = bytes.TrimRight(raw, "\r\n\x00")
	if len(bytes.TrimSpace(raw)) == 0 {
		return
	}
	if len(raw) > a.cfg.MaxLineBytes {
		raw = raw[:a.cfg.MaxLineBytes]
	}
	s := string(raw)
	if a.cfg.Redact {
		s = secrets.Line(s)
	}
	a.stats.SyslogMessages.Add(1)
	a.offer(item{key: key, line: s})
}

func (a *Agent) serveUDP(ctx context.Context, pc net.PacketConn, key batchKey) {
	go func() {
		<-ctx.Done()
		pc.Close()
	}()
	buf := make([]byte, 65535)
	var secrets redact.Stream
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if ua, ok := from.(*net.UDPAddr); !ok || !a.cfg.PeerAllowed(ua.IP) {
			a.stats.RefusedPeers.Add(1)
			continue
		}
		for _, m := range bytes.Split(buf[:n], []byte{'\n'}) { // some senders pack several messages
			a.message(key, m, &secrets)
		}
	}
}

func (a *Agent) serveTCP(ctx context.Context, ln net.Listener, key batchKey) {
	var conns sync.WaitGroup
	sem := make(chan struct{}, a.cfg.Syslog.MaxConns)
	var mu sync.Mutex
	open := map[net.Conn]struct{}{}
	go func() {
		<-ctx.Done()
		ln.Close()
		mu.Lock()
		for c := range open {
			c.Close()
		}
		mu.Unlock()
	}()
	defer conns.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		ta, ok := c.RemoteAddr().(*net.TCPAddr)
		if !ok || !a.cfg.PeerAllowed(ta.IP) {
			a.stats.RefusedPeers.Add(1)
			c.Close()
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			a.log.Warn("too many syslog connections; refusing one", "peer", c.RemoteAddr().String())
			c.Close()
			continue
		}
		mu.Lock()
		open[c] = struct{}{}
		mu.Unlock()
		conns.Add(1)
		go func() {
			defer func() {
				mu.Lock()
				delete(open, c)
				mu.Unlock()
				c.Close()
				<-sem
				conns.Done()
			}()
			a.readTCP(c, key)
		}()
	}
}

// readTCP reads RFC 6587 framing: octet counting ("LEN SP MSG") or newline-terminated messages.
func (a *Agent) readTCP(c net.Conn, key batchKey) {
	max := a.cfg.MaxLineBytes
	br := bufio.NewReaderSize(c, 64<<10)
	var secrets redact.Stream
	for {
		_ = c.SetReadDeadline(time.Now().Add(tcpIdle))
		first, err := br.Peek(1)
		if err != nil {
			return
		}
		if first[0] >= '1' && first[0] <= '9' {
			if n, ok := octetCount(br); ok {
				if n > max {
					msg := make([]byte, max)
					if _, err := io.ReadFull(br, msg); err != nil {
						return
					}
					if _, err := br.Discard(n - max); err != nil {
						return
					}
					a.message(key, msg, &secrets)
					continue
				}
				msg := make([]byte, n)
				if _, err := io.ReadFull(br, msg); err != nil {
					return
				}
				a.message(key, msg, &secrets)
				continue
			}
		}
		line, err := readLine(br, max)
		if len(line) > 0 {
			a.message(key, line, &secrets)
		}
		if err != nil {
			return
		}
	}
}

// octetCount reads "LEN " if the next bytes start an RFC 6587 octet-counted frame ("LEN <PRI>..."). It looks
// only as far as needed to decide, and consumes input only for a frame, so "12345 is ...\n" stays a line.
func octetCount(br *bufio.Reader) (int, bool) {
	for k := 1; k <= 9; k++ {
		p, err := br.Peek(k + 1)
		if err != nil {
			return 0, false
		}
		if c := p[k]; c >= '0' && c <= '9' {
			continue
		} else if c != ' ' {
			return 0, false
		}
		q, err := br.Peek(k + 2)
		if err != nil || q[k+1] != '<' { // every syslog message starts with <PRI>
			return 0, false
		}
		n, err := strconv.Atoi(string(p[:k]))
		if err != nil || n <= 0 || n > 1<<24 {
			return 0, false
		}
		_, _ = br.Discard(k + 1)
		return n, true
	}
	return 0, false
}

// readLine reads up to '\n'. A longer line is cut at max and the rest of it discarded.
func readLine(br *bufio.Reader, max int) ([]byte, error) {
	var out []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(out) < max {
			room := max - len(out)
			if len(frag) > room {
				frag = frag[:room]
			}
			out = append(out, frag...)
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		return out, err
	}
}
