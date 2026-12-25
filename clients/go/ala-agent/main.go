// Command ala-agent is a small endpoint agent for the AI Log Analyzer (ALA). It follows log files (across
// rotation and truncation, with checkpoints), receives syslog over UDP/TCP, and delivers raw lines in gzip
// batches to ALA's ingest API. Undeliverable batches wait in a disk spool; ALA hears a heartbeat so a dead
// agent is reported like a silent log source. Standard library only.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

// Version of the agent (sent in the User-Agent header and the heartbeat).
const Version = "0.1.0"

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ala-agent", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to the JSON configuration file (required)")
	once := fs.Bool("once", false, "read the files to their end, deliver, and exit (no syslog, no heartbeat)")
	check := fs.Bool("check", false, "validate the configuration, print it (without the token) and exit")
	logJSON := fs.Bool("log-json", false, "log as JSON lines")
	verbose := fs.Bool("v", false, "debug logging")
	version := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *version {
		fmt.Fprintln(stdout, "ala-agent", Version)
		return 0
	}
	if *cfgPath == "" {
		fmt.Fprintln(stderr, "ala-agent: -config is required")
		fs.Usage()
		return 2
	}
	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	var h slog.Handler = slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level})
	if *logJSON {
		h = slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: level})
	}
	log := slog.New(h)
	cfg, err := LoadConfig(*cfgPath)
	if err != nil {
		log.Error("invalid configuration", "error", err)
		return 2
	}
	if *check {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(cfg) // the token is unexported and never printed
		return 0
	}
	agent, err := NewAgent(cfg, log)
	if err != nil {
		log.Error("cannot start", "error", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Info("ala-agent starting", "version", Version, "agent", cfg.Agent, "url", cfg.baseURL,
		"files", len(cfg.Files), "syslog", cfg.Syslog != nil, "once", *once)
	err = agent.Run(ctx, *once)
	st := &agent.stats
	log.Info("ala-agent stopped", "read_lines", st.ReadLines.Load(), "syslog_messages", st.SyslogMessages.Load(),
		"shipped_lines", st.ShippedLines.Load(), "rejected_batches", st.RejectedBatches.Load(),
		"send_errors", st.SendErrors.Load(), "dropped_lines", st.DroppedLines.Load(),
		"detections", st.Detections.Load())
	switch {
	case err == nil:
		return 0
	case errors.Is(err, ErrSpoolNotEmpty):
		log.Warn("not everything was delivered; it is kept in the spool for the next run")
		return 3
	default:
		log.Error("agent error", "error", err)
		return 1
	}
}
