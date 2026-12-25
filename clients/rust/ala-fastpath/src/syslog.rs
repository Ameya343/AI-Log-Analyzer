//! RFC 3164 / RFC 5424 syslog headers: a line-for-line port of `ala/parsers/syslog_header.py`.

use regex::Regex;
use std::sync::OnceLock;

pub const FACILITIES: [&str; 24] = [
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp", "ntp",
    "security", "console", "solaris-cron", "local0", "local1", "local2", "local3", "local4", "local5", "local6",
    "local7",
];
pub const SEVERITIES: [&str; 8] = ["emergency", "alert", "critical", "error", "warning", "notice", "informational", "debug"];

#[derive(Debug, Clone, PartialEq)]
pub struct Header<'a> {
    pub ts: &'a str,
    pub host: Option<&'a str>,
    pub program: &'a str,
    pub pid: Option<i64>,
    pub msg: &'a str,
    pub facility: Option<String>,
    pub severity: Option<&'static str>,
}

/// Why a line cannot take the fast path (it is then forwarded unparsed for ALA to handle).
#[derive(Debug, PartialEq)]
pub enum NoHeader {
    NotSyslog,
    Unsupported,
}

fn rfc5424() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        crate::asciirx::rx(
            r"(?s)^<(?P<pri>\d{1,3})>(?P<ver>\d{1,2})\s(?P<ts>\S+)\s(?P<host>\S+)\s(?P<app>\S+)\s(?P<procid>\S+)\s(?P<msgid>\S+)\s(?P<sd>-|(?:\[(?:[^\]\\]|\\.)*\])+)\s?(?P<msg>.*)$",
        )
    })
}

fn rfc3164() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        crate::asciirx::rx(
            r"(?s)^(?:<(?P<pri>\d{1,3})>)?(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}(?:\.\d+)?|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<host>\S+)\s+(?P<prog>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$",
        )
    })
}

fn nohost() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        crate::asciirx::rx(
            r"(?s)^(?:<(?P<pri>\d{1,3})>)?(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<prog>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$",
        )
    })
}

fn pri(value: Option<&str>) -> (Option<String>, Option<&'static str>) {
    match value.and_then(|v| v.parse::<usize>().ok()) {
        None => (None, None),
        Some(p) => {
            let (fac, sev) = (p / 8, p % 8);
            let f = if fac < FACILITIES.len() { FACILITIES[fac].to_string() } else { fac.to_string() };
            (Some(f), Some(SEVERITIES[sev]))
        }
    }
}

/// ASCII digits that fit an i64; anything else (too long, odd digits) is left to ALA's own parser.
fn pid_of(s: &str) -> Result<Option<i64>, NoHeader> {
    if s.bytes().all(|b| b.is_ascii_digit()) && !s.is_empty() {
        s.parse::<i64>().map(Some).map_err(|_| NoHeader::Unsupported)
    } else {
        Ok(None)
    }
}

pub fn parse_header(line: &str) -> Result<Header<'_>, NoHeader> {
    if let Some(m) = rfc5424().captures(line) {
        let (facility, severity) = pri(m.name("pri").map(|x| x.as_str()));
        let app = m.name("app").unwrap().as_str();
        let host = m.name("host").unwrap().as_str();
        let procid = m.name("procid").unwrap().as_str();
        return Ok(Header {
            ts: m.name("ts").unwrap().as_str(),
            host: if host == "-" { None } else { Some(host) },
            program: if app == "-" { "" } else { app },
            pid: pid_of(procid)?,
            msg: m.name("msg").unwrap().as_str(),
            facility,
            severity,
        });
    }
    for (rx, has_host) in [(rfc3164(), true), (nohost(), false)] {
        if let Some(m) = rx.captures(line) {
            let (facility, severity) = pri(m.name("pri").map(|x| x.as_str()));
            let pid = match m.name("pid") {
                Some(p) => pid_of(p.as_str())?,
                None => None,
            };
            return Ok(Header {
                ts: m.name("ts").unwrap().as_str(),
                host: if has_host { Some(m.name("host").unwrap().as_str()) } else { None },
                program: m.name("prog").unwrap().as_str(),
                pid,
                msg: m.name("msg").unwrap().as_str(),
                facility,
                severity,
            });
        }
    }
    Err(NoHeader::NotSyslog)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3164_with_pid() {
        let h = parse_header("<38>Nov 26 11:00:00 web-01 sshd[123]: Failed password for root from 1.2.3.4 port 22 ssh2").unwrap();
        assert_eq!(h.ts, "Nov 26 11:00:00");
        assert_eq!(h.host, Some("web-01"));
        assert_eq!(h.program, "sshd");
        assert_eq!(h.pid, Some(123));
        assert_eq!(h.facility.as_deref(), Some("auth"));
        assert_eq!(h.severity, Some("informational"));
        assert!(h.msg.starts_with("Failed password"));
    }

    #[test]
    fn rfc5424_nil_values() {
        let h = parse_header("<165>1 2026-11-26T11:00:00Z host1 - - ID47 - hello there").unwrap();
        assert_eq!(h.host, Some("host1"));
        assert_eq!(h.program, "");
        assert_eq!(h.pid, None);
        assert_eq!(h.msg, "hello there");
        assert_eq!(h.facility.as_deref(), Some("local4"));
    }

    #[test]
    fn rfc5424_structured_data_and_iso_3164() {
        let h = parse_header(r#"<34>1 2026-11-26T11:00:00.123+01:00 h app 42 - [ex@1 a="x\]y"][b@2 c="d"] msg"#).unwrap();
        assert_eq!(h.pid, Some(42));
        assert_eq!(h.msg, "msg");
        let h = parse_header("2026-11-26T11:00:00+0100 h cron[9]: (root) CMD (true)").unwrap();
        assert_eq!(h.program, "cron");
    }

    #[test]
    fn no_host_and_rejects() {
        let h = parse_header("Nov  6 01:02:03 sudo: alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/id").unwrap();
        assert_eq!(h.host, None);
        assert_eq!(h.program, "sudo");
        assert_eq!(parse_header("just text"), Err(NoHeader::NotSyslog));
        assert_eq!(parse_header("Nov 26 11:00:00 h p[99999999999999999999]: x"), Err(NoHeader::Unsupported));
        let big = parse_header("<999>Nov 26 11:00:00 h p: x").unwrap();
        assert_eq!(big.facility.as_deref(), Some("124"));
    }
}
