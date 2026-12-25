//! The fast path only sees printable ASCII lines (see `linux::plain_ascii`), and for those Python's `\s`,
//! `\S`, `\d` and `\w` mean exactly these ASCII sets. Rust's Unicode classes would give the same matches
//! but build far bigger automata, so patterns are rewritten to the ASCII sets before compiling.

use regex::Regex;

const WS: &str = r"\t\n\x0B\x0C\r ";

pub fn ascii_pattern(p: &str) -> String {
    let mut out = String::with_capacity(p.len() * 2);
    let mut in_class = false;
    let mut chars = p.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let n = chars.next().expect("pattern ends with a backslash");
            match (n, in_class) {
                ('s', false) => out.push_str(&format!("[{WS}]")),
                ('s', true) => out.push_str(WS),
                ('S', false) => out.push_str(&format!("[^{WS}]")),
                ('d', false) => out.push_str("[0-9]"),
                ('d', true) => out.push_str("0-9"),
                ('w', false) => out.push_str("[0-9A-Za-z_]"),
                ('w', true) => out.push_str("0-9A-Za-z_"),
                ('S', true) | ('D', _) | ('W', _) => panic!("unsupported class \\{n} in {p}"),
                _ => {
                    out.push('\\');
                    out.push(n);
                }
            }
            continue;
        }
        if c == '[' && !in_class {
            in_class = true;
            out.push(c);
            if chars.peek() == Some(&'^') {
                out.push(chars.next().unwrap());
            }
            if chars.peek() == Some(&']') {
                out.push(chars.next().unwrap());
            }
            continue;
        }
        if c == ']' && in_class {
            in_class = false;
        }
        out.push(c);
    }
    out
}

pub fn rx(p: &str) -> Regex {
    Regex::new(&ascii_pattern(p)).expect("valid regex")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_classes_inside_and_outside_sets() {
        assert_eq!(ascii_pattern(r"a\sb"), r"a[\t\n\x0B\x0C\r ]b");
        assert_eq!(ascii_pattern(r"[^\s:\[]+"), r"[^\t\n\x0B\x0C\r :\[]+");
        assert_eq!(ascii_pattern(r"(\w+)=(\S*)\d"), r"([0-9A-Za-z_]+)=([^\t\n\x0B\x0C\r ]*)[0-9]");
        assert_eq!(ascii_pattern(r"[^\]\\]|\\."), r"[^\]\\]|\\.");
        let r = rx(r"^(?P<a>\S+)\s+(?P<b>\d+)$");
        assert!(r.is_match("abc   123"));
        assert!(!r.is_match("abc 12x"));
    }
}
