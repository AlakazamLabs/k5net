//! Reading the reference vectors (`spec/vectors/*.json`): a small JSON reader, so that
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

/// Reads one vector file from `spec/vectors/`.
pub fn vector(name: &str) -> Json {
    let path = format!(
        "{}/../../spec/vectors/{name}.json",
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

/// What the reference observed for one case of `n-negatives`, by the case's id.
pub fn observed_negative(id: &str) -> Json {
    vector("n-negatives")
        .get("vectors")
        .list()
        .iter()
        .find(|v| v.get("id").text() == id)
        .unwrap_or_else(|| panic!("no vector {id}"))
        .get("observed")
        .clone()
}

/// What kind of check a numbered step of the spec is, as far as a drop can show it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepKind {
    /// A length, a type, a version, a reserved field.
    Format,
    /// A MAC, a tag, a sealed field that must open.
    Proof,
    /// The message is well formed and authentic and breaks a rule.
    Rule,
}

/// The kinds of drop a verdict the reference recorded allows. The reference names the
/// STEP of the spec at which it dropped ("4.1/6", "4.5/2: ..."); this crate reports a
/// KIND of drop and never a step. So what the two can be compared on is: the kind of
/// drop this crate gives must be the kind of check that step of the spec is. The table
/// is read off the spec's step lists (§4, §4.1, §4.3, §4.5, §4.8). Where one step holds
/// checks of two kinds, both are allowed and the comment says which is which.
pub fn step_kinds(verdict: &str) -> &'static [StepKind] {
    use StepKind::{Format, Proof, Rule};
    let step = verdict
        .split([' ', ':', ',', ';'])
        .next()
        .expect("a verdict begins with its step");
    match step {
        // §4: a datagram's length and type. §4.1 step 1, §4.3 step 1, §4.5 step 1,
        // §4.8 step 1: the exact length and the header.
        "4/len" | "4/type" | "4.1/1" | "4.3/1" | "4.5/1" | "4.8/1" => &[Format],
        // mac1 (§4.1 step 2, §4.3 step 3); the sealed fields of a RESP (§4.3 step 5);
        // the tag of a CONF (§4.5 step 3); a fragment's fmac (§4.8 step 2); a joined
        // INIT's mac2 (§4.8 step 6).
        "4.1/2" | "4.3/3" | "4.3/5" | "4.5/3" | "4.8/2" | "4.8/6" => &[Proof],
        // §4.3 step 7: payload 2 must open (a proof), and its lanes be in range (a rule).
        // §4.5 step 2: the biscuit's number must select a key (a rule: none is tried),
        // the biscuit must open under it (a proof), its suite equal the header's (a rule).
        "4.3/7" | "4.5/2" => &[Proof, Rule],
        // Who it is (§4.1 step 6); the handshake named, the join's flag, the pair key
        // (§4.3 steps 2, 4, 6); admit and the static key (§4.5 step 4); used already
        // (§4.5 step 5); the seen-set (§4.8 step 3).
        "4.1/6" | "4.3/2" | "4.3/4" | "4.3/6" | "4.5/4" | "4.5/5" | "4.8/3" => &[Rule],
        other => panic!("no kind is written down for the step {other:?} (from {verdict:?})"),
    }
}

/// A handshake drop of this crate, against the step the reference recorded for the case.
pub fn at_step(what: &str, recorded: &Json, got: Option<k5p::handshake::Dropped>) {
    at_step_named(what, recorded.text(), got);
}

/// The same, for a verdict that stands inside a longer sentence of the record.
pub fn at_step_named(what: &str, recorded: &str, got: Option<k5p::handshake::Dropped>) {
    use k5p::handshake::Dropped;
    let kind = match got {
        Some(Dropped::Wire(_)) => StepKind::Format,
        Some(Dropped::Crypto) => StepKind::Proof,
        Some(Dropped::Rule) => StepKind::Rule,
        None => {
            panic!("{what}: the reference dropped it at {recorded:?}; this crate did not drop it")
        }
    };
    assert!(
        step_kinds(recorded).contains(&kind),
        "{what}: the reference dropped it at {recorded:?}; this crate's drop is {got:?}"
    );
}
