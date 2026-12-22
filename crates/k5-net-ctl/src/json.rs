//! A small JSON writer: what `--json` prints. Objects, arrays, strings (escaped as RFC
//! 8259 says), whole numbers, decimals, booleans and null. It writes; nothing here reads
//! JSON.

use std::fmt::Write;

/// A JSON text being written, value by value.
#[derive(Default)]
pub struct Json {
    out: String,
    /// For each open object or array: whether it has a member yet.
    open: Vec<bool>,
    /// A key was just written: the next value is its value.
    after_key: bool,
}

/// `s` as a JSON string, quoted and escaped.
pub fn string(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

impl Json {
    /// An empty text.
    pub fn new() -> Json {
        Json::default()
    }

    fn sep(&mut self) {
        if self.after_key {
            self.after_key = false;
            return;
        }
        if let Some(has) = self.open.last_mut() {
            if *has {
                self.out.push(',');
            }
            *has = true;
        }
    }

    /// Opens an object.
    pub fn begin_object(&mut self) -> &mut Self {
        self.sep();
        self.out.push('{');
        self.open.push(false);
        self
    }

    /// Closes the innermost object.
    pub fn end_object(&mut self) -> &mut Self {
        self.open.pop();
        self.out.push('}');
        self
    }

    /// Opens an array.
    pub fn begin_array(&mut self) -> &mut Self {
        self.sep();
        self.out.push('[');
        self.open.push(false);
        self
    }

    /// Closes the innermost array.
    pub fn end_array(&mut self) -> &mut Self {
        self.open.pop();
        self.out.push(']');
        self
    }

    /// A member's key; its value is the next thing written.
    pub fn key(&mut self, k: &str) -> &mut Self {
        self.sep();
        self.out.push_str(&string(k));
        self.out.push(':');
        self.after_key = true;
        self
    }

    /// A string.
    pub fn str(&mut self, v: &str) -> &mut Self {
        self.sep();
        self.out.push_str(&string(v));
        self
    }

    /// A whole number.
    pub fn num(&mut self, v: u64) -> &mut Self {
        self.sep();
        let _ = write!(self.out, "{v}");
        self
    }

    /// A signed whole number.
    pub fn int(&mut self, v: i64) -> &mut Self {
        self.sep();
        let _ = write!(self.out, "{v}");
        self
    }

    /// A decimal, with three places; null if it is not finite.
    pub fn float(&mut self, v: f64) -> &mut Self {
        self.sep();
        if v.is_finite() {
            let _ = write!(self.out, "{v:.3}");
        } else {
            self.out.push_str("null");
        }
        self
    }

    /// A boolean.
    pub fn bool(&mut self, v: bool) -> &mut Self {
        self.sep();
        self.out.push_str(if v { "true" } else { "false" });
        self
    }

    /// Null.
    pub fn null(&mut self) -> &mut Self {
        self.sep();
        self.out.push_str("null");
        self
    }

    /// A string, or null.
    pub fn opt_str(&mut self, v: Option<&str>) -> &mut Self {
        match v {
            Some(s) => self.str(s),
            None => self.null(),
        }
    }

    /// A whole number, or null.
    pub fn opt_num(&mut self, v: Option<u64>) -> &mut Self {
        match v {
            Some(n) => self.num(n),
            None => self.null(),
        }
    }

    /// The text written.
    pub fn finish(self) -> String {
        self.out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_values_with_commas_in_their_places() {
        let mut j = Json::new();
        j.begin_object()
            .key("ok")
            .bool(true)
            .key("peers")
            .begin_array()
            .begin_object()
            .key("id")
            .str("ab")
            .key("rtt")
            .float(1.5)
            .key("x")
            .null()
            .end_object()
            .num(7)
            .end_array()
            .key("n")
            .int(-2)
            .key("inf")
            .float(f64::INFINITY)
            .end_object();
        assert_eq!(
            j.finish(),
            r#"{"ok":true,"peers":[{"id":"ab","rtt":1.500,"x":null},7],"n":-2,"inf":null}"#
        );
    }

    #[test]
    fn strings_are_escaped() {
        assert_eq!(string("a\"b\\c\nd\u{1}é"), r#""a\"b\\c\nd\u0001é""#);
        assert_eq!(string("\u{7f}\t\r"), r#""\u007f\t\r""#);
    }
}
