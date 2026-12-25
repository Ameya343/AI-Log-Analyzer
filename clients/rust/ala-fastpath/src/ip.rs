//! `ala.util.net.norm_ip`: brackets, zone ids, `ip:port`, IPv4-mapped IPv6, placeholders.

use std::net::IpAddr;

const EMPTY: [&str; 9] = ["", "-", "::", "0.0.0.0", "none", "null", "n/a", "unknown", "localhost"];

pub fn norm_ip(value: Option<&str>) -> Option<String> {
    let s = value?.trim();
    if EMPTY.contains(&s.to_ascii_lowercase().as_str()) {
        return None;
    }
    let mut s = s;
    if s.starts_with('[') {
        if let Some(i) = s.find(']') {
            s = &s[1..i];
        }
    }
    let s = s.split('%').next().unwrap_or("");
    let s = if s.matches(':').count() == 1 && s.contains('.') { s.split(':').next().unwrap_or("") } else { s };
    match s.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => Some(v4.to_string()),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => Some(v4.to_string()),
            None => Some(v6.to_string()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::norm_ip;

    #[test]
    fn forms() {
        assert_eq!(norm_ip(Some("10.0.0.5")).as_deref(), Some("10.0.0.5"));
        assert_eq!(norm_ip(Some(" 10.0.0.5:22 ")).as_deref(), Some("10.0.0.5"));
        assert_eq!(norm_ip(Some("[2001:db8::1]:22")).as_deref(), Some("2001:db8::1"));
        assert_eq!(norm_ip(Some("fe80::1%eth0")).as_deref(), Some("fe80::1"));
        assert_eq!(norm_ip(Some("::ffff:192.0.2.7")).as_deref(), Some("192.0.2.7"));
        assert_eq!(norm_ip(Some("2001:DB8:0:0:0:0:0:1")).as_deref(), Some("2001:db8::1"));
        for bad in ["-", "unknown", "0.0.0.0", "::", "01.2.3.4", "1.2.3", "host.example", "LOCALHOST"] {
            assert_eq!(norm_ip(Some(bad)), None, "{bad}");
        }
        assert_eq!(norm_ip(None), None);
    }
}
