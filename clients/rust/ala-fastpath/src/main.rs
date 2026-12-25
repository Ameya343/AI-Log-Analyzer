//! ala-fastpath: parses Linux auth/syslog lines into ECS at native speed and ships them to ALA.
//!
//!   ala-fastpath ship --url https://ala:8443 --file /var/log/auth.log --follow --state /var/lib/ala/auth.state
//!   journalctl -f -o short | ala-fastpath ship --url https://ala:8443 --stdin
//!   ala-fastpath parse < auth.log            (JSON per line: {"ecs": ...} | {"forward": "..."} | {"skip": true})
//!   ala-fastpath bench --lines 1000000
//!
//! The token comes from ALA_TOKEN or --token-file (an ALA API token with the `ingest` role).

mod asciirx;
mod ip;
mod json;
mod linux;
mod redact;
mod ship;
mod syslog;

use linux::{parse_line, Outcome};
use redact::Redactor;
use std::borrow::Cow;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

const USAGE: &str = "ala-fastpath - fast Linux syslog/auth.log parser and shipper for ALA

USAGE:
  ala-fastpath ship  --url URL (--file PATH | --stdin) [options]
  ala-fastpath parse [--redact]           read lines on stdin, print one JSON result per line
  ala-fastpath bench [--lines N] [--write PATH]   measure parsing speed on synthetic lines (or save them)
  ala-fastpath --version

SHIP OPTIONS:
  --url URL           ALA base URL (https://; http only to localhost). Or ALA_URL.
  --token-file PATH   file holding the API token (default: ALA_TOKEN environment variable)
  --file PATH         log file to read          --stdin   read lines from standard input
  --follow            keep reading as the file grows; handles truncation and rotation
  --from-start        with --follow and no saved state, start at the beginning (default: the end)
  --state PATH        remember the read position here (resumes after a restart)
  --source NAME       source name shown in ALA (default: fastpath)
  --batch N           lines per request (default 1000)   --linger-ms N  max wait before sending (default 1000)
  --redact            mask passwords, tokens and keys before sending
  --ca-file PATH      extra CA certificate (PEM) for a private ALA certificate
  --max-retries N     give up after N retries of a failed request (default: retry for ever with --follow, else 8)
  --dry-run           parse and count, send nothing
";

struct Opts {
    args: Vec<String>,
}

impl Opts {
    fn flag(&mut self, name: &str) -> bool {
        if let Some(i) = self.args.iter().position(|a| a == name) {
            self.args.remove(i);
            true
        } else {
            false
        }
    }
    fn value(&mut self, name: &str) -> Result<Option<String>, String> {
        if let Some(i) = self.args.iter().position(|a| a == name) {
            if i + 1 >= self.args.len() {
                return Err(format!("{name} needs a value"));
            }
            let v = self.args.remove(i + 1);
            self.args.remove(i);
            Ok(Some(v))
        } else {
            Ok(None)
        }
    }
    fn number(&mut self, name: &str, default: u64) -> Result<u64, String> {
        match self.value(name)? {
            Some(v) => v.parse::<u64>().map_err(|_| format!("{name} must be a whole number")),
            None => Ok(default),
        }
    }
    fn done(&self) -> Result<(), String> {
        if self.args.is_empty() {
            Ok(())
        } else {
            Err(format!("unknown arguments: {}", self.args.join(" ")))
        }
    }
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if args[0] == "--version" || args[0] == "-V" {
        println!("ala-fastpath {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let cmd = args.remove(0);
    let opts = Opts { args };
    let res = match cmd.as_str() {
        "parse" => cmd_parse(opts),
        "bench" => cmd_bench(opts),
        "ship" => cmd_ship(opts),
        other => Err(format!("unknown command {other}\n\n{USAGE}")),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ala-fastpath: {e}");
            ExitCode::from(2)
        }
    }
}

/// The line without its ending, and with its secrets masked if that is switched on.
fn prepare<'l>(line: &'l str, secrets: &mut Option<Redactor>) -> Cow<'l, str> {
    let line = line.trim_end_matches(['\r', '\n']);
    match secrets {
        Some(r) => r.line(line),
        None => Cow::Borrowed(line),
    }
}

// ------------------------------------------------------------------ parse
fn cmd_parse(mut o: Opts) -> Result<(), String> {
    let mut secrets = o.flag("--redact").then(Redactor::default);
    o.done()?;
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut out = BufWriter::new(io::stdout().lock());
    let mut buf = Vec::new();
    loop {
        buf.clear();
        if reader.read_until(b'\n', &mut buf).map_err(|e| e.to_string())? == 0 {
            break;
        }
        let line = String::from_utf8_lossy(&buf);
        let line = prepare(&line, &mut secrets);
        let mut text = String::with_capacity(line.len() * 2 + 600);
        match parse_line(&line) {
            Outcome::Ecs(doc) => {
                text.push_str("{\"ecs\":");
                text.push_str(&doc);
            }
            Outcome::Forward => {
                text.push_str("{\"forward\":");
                json::esc(&mut text, &line);
            }
            Outcome::Skip => text.push_str("{\"skip\":true"),
        }
        text.push_str("}\n");
        out.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    }
    out.flush().map_err(|e| e.to_string())
}

// ------------------------------------------------------------------ bench
fn synthetic(n: usize) -> Vec<String> {
    let users = ["root", "alice", "bob", "svc-backup", "admin", "deploy"];
    let hosts = ["web-01", "web-02", "srv-db", "bastion", "ci-runner"];
    let mut x: u64 = 0x2545F4914F6CDD1D;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    (0..n)
        .map(|i| {
            let r = next();
            let u = users[(r % 6) as usize];
            let h = hosts[((r >> 8) % 5) as usize];
            let ip = format!("{}.{}.{}.{}", 10 + (r >> 16) % 200, (r >> 24) % 256, (r >> 32) % 256, 1 + (r >> 40) % 250);
            let ts = format!("Nov {:2} {:02}:{:02}:{:02}", 1 + (i / 86400) % 28, (i / 3600) % 24, (i / 60) % 60, i % 60);
            match r % 10 {
                0..=3 => format!("{ts} {h} sshd[{}]: Failed password for {u} from {ip} port {} ssh2", r % 30000, 1024 + r % 60000),
                4 => format!("{ts} {h} sshd[{}]: Accepted publickey for {u} from {ip} port {} ssh2: RSA SHA256:abc", r % 30000, 1024 + r % 60000),
                5 => format!("{ts} {h} sudo:    {u} : TTY=pts/{} ; PWD=/home/{u} ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx", r % 9),
                6 => format!("{ts} {h} CRON[{}]: ({u}) CMD (/usr/local/bin/backup.sh --quick)", r % 30000),
                7 => format!("{ts} {h} sshd[{}]: pam_unix(sshd:session): session opened for user {u}(uid=1000) by (uid=0)", r % 30000),
                8 => format!("{ts} {h} systemd[1]: Started Session {} of User {u}.", r % 5000),
                _ => format!("{ts} {h} kernel: [12345.678] eth0: link up, 1000Mbps, full-duplex"),
            }
        })
        .collect()
}

fn cmd_bench(mut o: Opts) -> Result<(), String> {
    let n = o.number("--lines", 1_000_000)? as usize;
    let dump = o.value("--write")?;
    o.done()?;
    let lines = synthetic(n);
    if let Some(path) = dump {
        // the generated lines, e.g. to compare with another parser on identical input
        let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
        return fs::write(&path, text).map_err(|e| format!("cannot write {path}: {e}"));
    }
    let bytes: usize = lines.iter().map(|l| l.len() + 1).sum();
    for l in lines.iter().take(1000) {
        let _ = parse_line(l); // warm up regex caches
    }
    let t0 = Instant::now();
    let (mut ecs_n, mut fwd_n, mut json_bytes) = (0usize, 0usize, 0usize);
    for l in &lines {
        match parse_line(l) {
            Outcome::Ecs(doc) => {
                ecs_n += 1;
                json_bytes += doc.len();
            }
            Outcome::Forward => fwd_n += 1,
            Outcome::Skip => {}
        }
    }
    let secs = t0.elapsed().as_secs_f64();
    println!(
        "{{\"lines\": {n}, \"seconds\": {secs:.3}, \"lines_per_second\": {:.0}, \"mb_per_second\": {:.1}, \"ecs\": {ecs_n}, \"forwarded\": {fwd_n}, \"json_mb\": {:.1}}}",
        n as f64 / secs,
        bytes as f64 / secs / 1e6,
        json_bytes as f64 / 1e6
    );
    Ok(())
}

// ------------------------------------------------------------------- ship
#[derive(PartialEq, Clone, Debug)]
struct FileId(String);

fn file_id(meta: &fs::Metadata) -> FileId {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        FileId(format!("ino:{}:{}", meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        // Windows: creation time. "File tunnelling" can give a new file the old creation time, so rotation is
        // also detected by the file becoming shorter than the read position (see ship_file).
        let created = meta.created().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_nanos()).unwrap_or(0);
        FileId(format!("created:{created}"))
    }
}

/// Open for reading without stopping the log writer from rotating (renaming or deleting) the file.
fn open_shared(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
        fs::OpenOptions::new().read(true).share_mode(0x1 | 0x2 | 0x4).open(path)
    }
    #[cfg(not(windows))]
    {
        File::open(path)
    }
}

fn load_state(path: &Path) -> Option<(u64, FileId)> {
    let text = fs::read_to_string(path).ok()?;
    let mut it = text.split_whitespace();
    let off = it.next()?.parse().ok()?;
    Some((off, FileId(it.next()?.to_string())))
}

fn save_state(path: &Path, offset: u64, id: &FileId) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, format!("{offset} {}\n", id.0))?;
    fs::rename(&tmp, path)
}

struct Batch {
    ecs: Vec<String>,
    raw: Vec<String>,
    bytes: usize,
    since: Option<Instant>,
}

impl Batch {
    fn new() -> Self {
        Batch { ecs: Vec::new(), raw: Vec::new(), bytes: 0, since: None }
    }
    fn len(&self) -> usize {
        self.ecs.len() + self.raw.len()
    }
}

struct Pipeline {
    shipper: Option<ship::Shipper>,
    batch: Batch,
    batch_lines: usize,
    linger: Duration,
    secrets: Option<Redactor>,
    lines: u64,
    ecs: u64,
    forwarded: u64,
}

impl Pipeline {
    fn add(&mut self, raw_line: &str) {
        let line = prepare(raw_line, &mut self.secrets);
        self.lines += 1;
        match parse_line(&line) {
            Outcome::Skip => return,
            Outcome::Ecs(doc) => {
                self.ecs += 1;
                self.batch.bytes += doc.len();
                self.batch.ecs.push(doc);
            }
            Outcome::Forward => {
                self.forwarded += 1;
                self.batch.bytes += line.len();
                self.batch.raw.push(line.into_owned());
            }
        }
        self.batch.since.get_or_insert_with(Instant::now);
    }

    fn due(&self) -> bool {
        self.batch.len() >= self.batch_lines
            || self.batch.bytes >= 4 * 1024 * 1024
            || self.batch.since.is_some_and(|t| t.elapsed() >= self.linger)
    }

    fn flush(&mut self) -> Result<(), String> {
        if self.batch.len() == 0 {
            return Ok(());
        }
        if let Some(s) = self.shipper.as_mut() {
            s.send("ecs", &self.batch.ecs, false).map_err(|e| e.to_string())?;
            s.send("syslog", &self.batch.raw, true).map_err(|e| e.to_string())?;
        }
        self.batch = Batch::new();
        Ok(())
    }

    fn report(&self, seconds: f64) {
        let t = self.shipper.as_ref().map(|s| &s.totals);
        eprintln!(
            "{{\"lines\": {}, \"ecs\": {}, \"forwarded\": {}, \"seconds\": {:.2}, \"requests\": {}, \"accepted\": {}, \"events\": {}, \"failed\": {}, \"detections\": {}, \"bytes_sent\": {}}}",
            self.lines, self.ecs, self.forwarded, seconds,
            t.map_or(0, |t| t.requests), t.map_or(0, |t| t.accepted), t.map_or(0, |t| t.events),
            t.map_or(0, |t| t.failed), t.map_or(0, |t| t.detections), t.map_or(0, |t| t.bytes_sent)
        );
    }
}

fn read_token(path: Option<String>) -> Result<String, String> {
    match path {
        Some(p) => fs::read_to_string(&p).map(|s| s.trim().to_string()).map_err(|e| format!("cannot read --token-file {p}: {e}")),
        None => std::env::var("ALA_TOKEN").map_err(|_| "no token: set ALA_TOKEN or use --token-file".to_string()),
    }
}

fn cmd_ship(mut o: Opts) -> Result<(), String> {
    let url = o.value("--url")?.or_else(|| std::env::var("ALA_URL").ok());
    let token_file = o.value("--token-file")?;
    let file = o.value("--file")?.map(PathBuf::from);
    let use_stdin = o.flag("--stdin");
    let follow = o.flag("--follow");
    let from_start = o.flag("--from-start");
    let state = o.value("--state")?.map(PathBuf::from);
    let source = o.value("--source")?.unwrap_or_else(|| "fastpath".into());
    let batch_lines = o.number("--batch", 1000)?.clamp(1, 50_000) as usize;
    let linger = Duration::from_millis(o.number("--linger-ms", 1000)?);
    let secrets = o.flag("--redact").then(Redactor::default);
    let ca_file = o.value("--ca-file")?;
    let max_retries = o.value("--max-retries")?.map(|v| v.parse::<u32>()).transpose().map_err(|_| "--max-retries must be a number")?;
    let dry_run = o.flag("--dry-run");
    o.done()?;
    if file.is_some() == use_stdin {
        return Err("give exactly one of --file PATH or --stdin".into());
    }
    let shipper = if dry_run {
        None
    } else {
        let url = url.ok_or("--url (or ALA_URL) is required unless --dry-run")?;
        let token = read_token(token_file)?;
        let retries = max_retries.or(if follow { None } else { Some(8) });
        Some(ship::Shipper::new(ship::Config { url, token, source, ca_file, max_retries: retries, timeout_s: 60 }).map_err(|e| e.to_string())?)
    };
    let mut p = Pipeline { shipper, batch: Batch::new(), batch_lines, linger, secrets, lines: 0, ecs: 0, forwarded: 0 };
    let t0 = Instant::now();
    let res = match file {
        None => ship_stdin(&mut p),
        Some(path) => ship_file(&mut p, &path, follow, from_start, state.as_deref()),
    };
    p.report(t0.elapsed().as_secs_f64());
    res
}

fn ship_stdin(p: &mut Pipeline) -> Result<(), String> {
    // a reader thread lets batches go out on time even when input is slow (e.g. journalctl -f)
    let (tx, rx) = std::sync::mpsc::sync_channel::<String>(10_000);
    std::thread::spawn(move || {
        let stdin = io::stdin();
        let mut r = stdin.lock();
        let mut buf = Vec::new();
        loop {
            buf.clear();
            match r.read_until(b'\n', &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if tx.send(String::from_utf8_lossy(&buf).into_owned()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    loop {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(line) => p.add(&line),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
        if p.due() {
            p.flush()?;
        }
    }
    p.flush()
}

fn ship_file(p: &mut Pipeline, path: &Path, follow: bool, from_start: bool, state: Option<&Path>) -> Result<(), String> {
    let open = |path: &Path| -> Result<(File, FileId, u64), String> {
        let f = open_shared(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        let meta = f.metadata().map_err(|e| e.to_string())?;
        Ok((f, file_id(&meta), meta.len()))
    };
    let (mut file, mut id, len) = open(path)?;
    let mut offset = match state.and_then(load_state) {
        Some((off, sid)) if sid == id && off <= len => off, // same file, resume
        Some(_) => 0,                                       // rotated while we were stopped
        None if follow && !from_start => len,               // tail -f semantics
        None => 0,
    };
    file.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
    let mut reader = BufReader::with_capacity(1 << 20, file);
    let mut carry: Vec<u8> = Vec::new();
    let mut pending_offset = offset; // end of the last complete line handed to the pipeline
    let commit = |p: &mut Pipeline, off: u64, id: &FileId| -> Result<(), String> {
        p.flush()?;
        if let Some(s) = state {
            save_state(s, off, id).map_err(|e| format!("cannot write state {}: {e}", s.display()))?;
        }
        Ok(())
    };
    loop {
        let mut buf = Vec::new();
        let n = reader.read_until(b'\n', &mut buf).map_err(|e| e.to_string())?;
        if n > 0 {
            offset += n as u64;
            carry.extend_from_slice(&buf);
            if carry.last() == Some(&b'\n') {
                p.add(&String::from_utf8_lossy(&carry));
                carry.clear();
                pending_offset = offset;
                if p.due() {
                    commit(p, pending_offset, &id)?;
                }
            }
            continue;
        }
        // end of file for now
        if !follow {
            if !carry.is_empty() {
                p.add(&String::from_utf8_lossy(&carry));
                pending_offset = offset;
            }
            return commit(p, pending_offset, &id);
        }
        if p.batch.len() > 0 && p.due() {
            commit(p, pending_offset, &id)?;
        }
        std::thread::sleep(Duration::from_millis(250));
        if let Ok(meta) = fs::metadata(path) {
            let rotated = file_id(&meta) != id;
            if rotated || meta.len() < offset {
                // drain what the old handle still has, then start the new (or truncated) file from 0
                let mut rest = Vec::new();
                reader.read_to_end(&mut rest).map_err(|e| e.to_string())?;
                carry.extend_from_slice(&rest);
                if !carry.is_empty() && rotated {
                    for l in String::from_utf8_lossy(&carry).split_inclusive('\n') {
                        p.add(l);
                    }
                }
                carry.clear();
                let (f, nid, _) = open(path)?;
                eprintln!("ala-fastpath: {} {}; reading it from the start", path.display(), if rotated { "was rotated" } else { "was truncated" });
                id = nid;
                offset = 0;
                pending_offset = 0;
                reader = BufReader::with_capacity(1 << 20, f);
                commit(p, 0, &id)?;
            }
        }
        if p.due() {
            commit(p, pending_offset, &id)?;
        }
    }
}
