//! Batching HTTPS shipper: parsed ECS documents go to `/api/v1/ingest/ecs`, lines the fast path does not
//! handle go unchanged to `/api/v1/ingest/syslog`. Bodies are gzip-compressed NDJSON; the token is sent only
//! over TLS (plain http is accepted for loopback addresses only) and is never logged.

use crate::json::esc;
use flate2::write::GzEncoder;
use flate2::Compression;
use std::io::Write;
use std::sync::Arc;
use std::thread::sleep;
use std::time::Duration;

pub struct Config {
    pub url: String,
    pub token: String,
    pub source: String,
    pub ca_file: Option<String>,
    pub max_retries: Option<u32>,
    pub timeout_s: u64,
}

#[derive(Default, Debug)]
pub struct Totals {
    pub requests: u64,
    pub accepted: u64,
    pub events: u64,
    pub failed: u64,
    pub detections: u64,
    pub bytes_sent: u64,
}

pub struct Shipper {
    agent: ureq::Agent,
    base: String,
    token: String,
    source: String,
    max_retries: Option<u32>,
    pub totals: Totals,
}

#[derive(Debug)]
pub enum ShipError {
    Config(String),
    /// The server refused the batch (bad token, permission, bad request): retrying cannot help.
    Rejected(u16, String),
    GaveUp(String),
}

impl std::fmt::Display for ShipError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ShipError::Config(m) => write!(f, "configuration: {m}"),
            ShipError::Rejected(c, m) => write!(f, "ALA rejected the batch (HTTP {c}): {m}"),
            ShipError::GaveUp(m) => write!(f, "giving up after retries: {m}"),
        }
    }
}

fn check_url(raw: &str) -> Result<String, ShipError> {
    let u = url::Url::parse(raw).map_err(|e| ShipError::Config(format!("bad --url: {e}")))?;
    if !u.username().is_empty() || u.password().is_some() {
        return Err(ShipError::Config("do not put credentials in the URL; use ALA_TOKEN".into()));
    }
    match u.scheme() {
        "https" => {}
        "http" => {
            let loopback = match u.host() {
                Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
                None => false,
            };
            if !loopback {
                return Err(ShipError::Config("use https:// (plain http only to 127.0.0.1/localhost): the token must not cross a network in clear text".into()));
            }
        }
        other => return Err(ShipError::Config(format!("unsupported scheme {other}"))),
    }
    Ok(raw.trim_end_matches('/').to_string())
}

impl Shipper {
    pub fn new(cfg: Config) -> Result<Self, ShipError> {
        let base = check_url(&cfg.url)?;
        if cfg.token.trim().is_empty() {
            return Err(ShipError::Config("no token: set ALA_TOKEN or use --token-file".into()));
        }
        let mut tls = native_tls::TlsConnector::builder();
        tls.min_protocol_version(Some(native_tls::Protocol::Tlsv12));
        if let Some(path) = &cfg.ca_file {
            let pem = std::fs::read(path).map_err(|e| ShipError::Config(format!("cannot read --ca-file {path}: {e}")))?;
            let cert = native_tls::Certificate::from_pem(&pem).map_err(|e| ShipError::Config(format!("bad CA certificate: {e}")))?;
            tls.add_root_certificate(cert);
        }
        let tls = tls.build().map_err(|e| ShipError::Config(format!("TLS setup: {e}")))?;
        let agent = ureq::AgentBuilder::new()
            .tls_connector(Arc::new(tls))
            .timeout(Duration::from_secs(cfg.timeout_s))
            .redirects(0) // a redirect could carry the bearer token somewhere else
            .user_agent(concat!("ala-fastpath/", env!("CARGO_PKG_VERSION")))
            .build();
        Ok(Shipper { agent, base, token: cfg.token.trim().to_string(), source: cfg.source, max_retries: cfg.max_retries, totals: Totals::default() })
    }

    /// Send one batch to `/api/v1/ingest/<kind>` as a JSON array, retrying transient failures with backoff.
    /// `quote`: the items are raw log lines (sent as JSON strings); otherwise each item is already a JSON object.
    /// A JSON array, not newline-delimited text: ALA reads a body starting with `[` as an array, so a raw line
    /// such as `[Tue Dec 22 ...] error` must never be the first line of a text body.
    pub fn send(&mut self, kind: &str, lines: &[String], quote: bool) -> Result<(), ShipError> {
        if lines.is_empty() {
            return Ok(());
        }
        let mut gz = GzEncoder::new(Vec::with_capacity(lines.len() * 128), Compression::fast());
        let mut item = String::with_capacity(512);
        for (i, l) in lines.iter().enumerate() {
            item.clear();
            item.push(if i == 0 { '[' } else { ',' });
            if quote {
                esc(&mut item, l);
            } else {
                item.push_str(l);
            }
            gz.write_all(item.as_bytes()).expect("in-memory write");
        }
        gz.write_all(b"]").expect("in-memory write");
        let body = gz.finish().expect("in-memory gzip");
        let url = format!("{}/api/v1/ingest/{}?source={}", self.base, kind, urlencode(&self.source));
        let mut attempt: u32 = 0;
        loop {
            attempt += 1;
            let res = self
                .agent
                .post(&url)
                .set("Authorization", &format!("Bearer {}", self.token))
                .set("Content-Type", "application/json")
                .set("Content-Encoding", "gzip")
                .send_bytes(&body);
            let transient = match res {
                Ok(resp) => {
                    self.totals.requests += 1;
                    self.totals.bytes_sent += body.len() as u64;
                    if let Ok(v) = resp.into_string().map_err(|_| ()).and_then(|t| serde_json::from_str::<serde_json::Value>(&t).map_err(|_| ())) {
                        let n = |k: &str| v.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
                        self.totals.accepted += n("accepted");
                        self.totals.events += n("events");
                        self.totals.failed += n("failed");
                        self.totals.detections += n("detections");
                    }
                    return Ok(());
                }
                Err(ureq::Error::Status(code, resp)) => {
                    let detail: String = resp.into_string().unwrap_or_default().chars().take(300).collect();
                    if code == 429 || code == 408 || code >= 500 {
                        format!("HTTP {code}")
                    } else {
                        return Err(ShipError::Rejected(code, detail));
                    }
                }
                Err(ureq::Error::Transport(t)) => format!("{}", t.kind()),
            };
            if self.max_retries.is_some_and(|m| attempt > m) {
                return Err(ShipError::GaveUp(transient));
            }
            let wait = Duration::from_secs((1u64 << attempt.min(6)).min(60));
            eprintln!("ala-fastpath: {transient}; retrying in {}s (attempt {attempt})", wait.as_secs());
            sleep(wait);
        }
    }
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_rules() {
        assert!(check_url("https://ala.example:8443/").is_ok());
        assert!(check_url("http://127.0.0.1:8765").is_ok());
        assert!(check_url("http://localhost:8765").is_ok());
        assert!(check_url("http://10.0.0.5:8765").is_err());
        assert!(check_url("https://user:pw@ala.example").is_err());
        assert!(check_url("ftp://ala.example").is_err());
        assert_eq!(urlencode("web 01/auth"), "web%2001%2Fauth");
    }
}
