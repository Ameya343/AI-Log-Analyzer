//! A minimal JSON writer for the event shape below: no intermediate tree, so a line costs a handful of
//! allocations instead of ~100.

use std::fmt::Write;

pub fn esc(out: &mut String, v: &str) {
    out.push('"');
    if v.bytes().all(|b| b >= 0x20 && b != b'"' && b != b'\\') {
        out.push_str(v);
    } else {
        for c in v.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(out, "\\u{:04x}", c as u32);
                }
                c => out.push(c),
            }
        }
    }
    out.push('"');
}

/// Writes one JSON object; nested objects are opened with `obj` and closed with `end`.
pub struct Obj<'w> {
    out: &'w mut String,
    first: Vec<bool>,
}

impl<'w> Obj<'w> {
    pub fn new(out: &'w mut String) -> Self {
        out.push('{');
        Obj { out, first: vec![true] }
    }
    fn key(&mut self, k: &str) {
        let f = self.first.last_mut().expect("open object");
        if !*f {
            self.out.push(',');
        }
        *f = false;
        esc(self.out, k);
        self.out.push(':');
    }
    pub fn str(&mut self, k: &str, v: &str) -> &mut Self {
        self.key(k);
        esc(self.out, v);
        self
    }
    pub fn opt(&mut self, k: &str, v: Option<&str>) -> &mut Self {
        if let Some(v) = v {
            self.str(k, v);
        }
        self
    }
    pub fn int(&mut self, k: &str, v: i64) -> &mut Self {
        self.key(k);
        let _ = write!(self.out, "{v}");
        self
    }
    pub fn raw(&mut self, k: &str, v: &str) -> &mut Self {
        self.key(k);
        self.out.push_str(v);
        self
    }
    pub fn list(&mut self, k: &str, v: &[&str]) -> &mut Self {
        self.key(k);
        self.out.push('[');
        for (i, s) in v.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            esc(self.out, s);
        }
        self.out.push(']');
        self
    }
    pub fn obj(&mut self, k: &str) -> &mut Self {
        self.key(k);
        self.out.push('{');
        self.first.push(true);
        self
    }
    pub fn end(&mut self) -> &mut Self {
        self.first.pop();
        self.out.push('}');
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_valid_json() {
        let mut s = String::new();
        let mut o = Obj::new(&mut s);
        o.str("a", "x\"y\\z\t\u{1}").int("n", -5).list("l", &["p", "q"]).obj("o").opt("m", None).str("k", "v").end().raw("z", "null").end();
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["a"], "x\"y\\z\t\u{1}");
        assert_eq!(v["o"]["k"], "v");
        assert!(v["z"].is_null());
        assert_eq!(v["l"][1], "q");
    }
}
