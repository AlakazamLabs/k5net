//! Reading the control vectors (`vectors/control/`): the case files and, under `ref/`,
//! the reference's bytes: a small JSON reader, so that
//! the tests need no crate for it. It fails loudly on anything it does not understand.

#![allow(dead_code)]

/// A JSON value. Numbers are kept as their text.
#[derive(Clone, Debug)]
pub enum Json {
    Null,
    Bool(bool),
    Number(String),
    Text(String),
    List(Vec<Json>),
    Object(Vec<(String, Json)>),
}

struct Reader<'a> {
    s: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn space(&mut self) {
        while self.at < self.s.len() && self.s[self.at].is_ascii_whitespace() {
            self.at += 1;
        }
    }

    fn peek(&mut self) -> u8 {
        self.space();
        *self.s.get(self.at).expect("the JSON ends early")
    }

    fn expect(&mut self, c: u8) {
        let got = self.peek();
        assert_eq!(got as char, c as char, "at byte {}", self.at);
        self.at += 1;
    }

    fn word(&mut self, w: &str, v: Json) -> Json {
        assert!(
            self.s[self.at..].starts_with(w.as_bytes()),
            "at byte {}",
            self.at
        );
        self.at += w.len();
        v
    }

    fn string(&mut self) -> String {
        self.expect(b'"');
        let mut out: Vec<u8> = Vec::new();
        loop {
            let c = *self.s.get(self.at).expect("an unterminated string");
            self.at += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let e = self.s[self.at];
                    self.at += 1;
                    match e {
                        b'"' | b'\\' | b'/' => out.push(e),
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'u' => {
                            let hex =
                                std::str::from_utf8(&self.s[self.at..self.at + 4]).expect("hex");
                            self.at += 4;
                            let code = u32::from_str_radix(hex, 16).expect("a \\u escape");
                            let ch =
                                char::from_u32(code).expect("a \\u escape outside the surrogates");
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        other => panic!("an unknown escape \\{}", other as char),
                    }
                }
                other => out.push(other),
            }
        }
        String::from_utf8(out).expect("UTF-8")
    }

    fn value(&mut self) -> Json {
        match self.peek() {
            b'{' => {
                self.at += 1;
                let mut pairs = Vec::new();
                if self.peek() == b'}' {
                    self.at += 1;
                    return Json::Object(pairs);
                }
                loop {
                    self.space();
                    let k = self.string();
                    self.expect(b':');
                    let v = self.value();
                    pairs.push((k, v));
                    match self.peek() {
                        b',' => self.at += 1,
                        b'}' => {
                            self.at += 1;
                            return Json::Object(pairs);
                        }
                        other => panic!("unexpected {:?} at byte {}", other as char, self.at),
                    }
                }
            }
            b'[' => {
                self.at += 1;
                let mut items = Vec::new();
                if self.peek() == b']' {
                    self.at += 1;
                    return Json::List(items);
                }
                loop {
                    items.push(self.value());
                    match self.peek() {
                        b',' => self.at += 1,
                        b']' => {
                            self.at += 1;
                            return Json::List(items);
                        }
                        other => panic!("unexpected {:?} at byte {}", other as char, self.at),
                    }
                }
            }
            b'"' => Json::Text(self.string()),
            b't' => self.word("true", Json::Bool(true)),
            b'f' => self.word("false", Json::Bool(false)),
            b'n' => self.word("null", Json::Null),
            _ => {
                let start = self.at;
                while self.at < self.s.len()
                    && matches!(
                        self.s[self.at],
                        b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'
                    )
                {
                    self.at += 1;
                }
                assert!(self.at > start, "unexpected byte at {start}");
                Json::Number(String::from_utf8(self.s[start..self.at].to_vec()).expect("ASCII"))
            }
        }
    }
}

impl Json {
    /// Parses a whole document.
    pub fn parse(text: &str) -> Json {
        let mut r = Reader {
            s: text.as_bytes(),
            at: 0,
        };
        let v = r.value();
        r.space();
        assert_eq!(r.at, r.s.len(), "bytes after the JSON value");
        v
    }

    /// The member `key` of an object. Panics if it is absent.
    pub fn get(&self, key: &str) -> &Json {
        let Json::Object(pairs) = self else {
            panic!("not an object, looking for {key:?}");
        };
        pairs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
            .unwrap_or_else(|| {
                panic!(
                    "no member {key:?}; there are {:?}",
                    pairs.iter().map(|(k, _)| k).collect::<Vec<_>>()
                )
            })
    }

    /// The member `key` of an object, if it has one.
    pub fn opt(&self, key: &str) -> Option<&Json> {
        let Json::Object(pairs) = self else {
            panic!("not an object, looking for {key:?}");
        };
        pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// The items of a list.
    pub fn list(&self) -> &[Json] {
        let Json::List(items) = self else {
            panic!("not a list: {self:?}");
        };
        items
    }

    /// A string, or a number's text.
    pub fn text(&self) -> &str {
        match self {
            Json::Text(s) | Json::Number(s) => s,
            other => panic!("not a string or a number: {other:?}"),
        }
    }

    /// A number (given as a number or as a string of digits).
    pub fn number(&self) -> u64 {
        self.text()
            .parse()
            .unwrap_or_else(|_| panic!("not a number: {self:?}"))
    }

    /// A hex string's bytes.
    pub fn bytes(&self) -> Vec<u8> {
        unhex(self.text())
    }

    /// A hex string of exactly `N` bytes.
    pub fn array<const N: usize>(&self) -> [u8; N] {
        let b = self.bytes();
        b.as_slice()
            .try_into()
            .unwrap_or_else(|_| panic!("{} bytes where {N} were expected", b.len()))
    }
}

/// Decodes hex. Panics on anything else.
pub fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "hex of odd length");
    (0..s.len() / 2)
        .map(|i| {
            u8::from_str_radix(&s[2 * i..2 * i + 2], 16)
                .unwrap_or_else(|_| panic!("not hex: {s:?}"))
        })
        .collect()
}

/// Encodes hex, for failure messages.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Reads one file of the reference's bytes: `vectors/control/ref/<name>.json`.
pub fn vector(name: &str) -> Json {
    let path = format!(
        "{}/../../vectors/control/ref/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    Json::parse(&text)
}

/// Compares bytes with a vector's hex, naming what differs.
#[track_caller]
pub fn same(what: &str, got: &[u8], want: &Json) {
    assert_eq!(hex(got), want.text(), "{what} differs from the vector");
}

/// Reads one case file: `vectors/control/<name>.json` (for example `tier2/t2-ka-01`).
pub fn case(name: &str) -> Json {
    let path = format!(
        "{}/../../vectors/control/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    Json::parse(&text)
}
