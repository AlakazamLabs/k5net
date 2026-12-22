//! The frame between the approver and its Enclave helper ([`crate::asuser`]): one
//! request on the helper's standard input, one answer on its standard output. Plain
//! Rust, on every system, with its vectors in the tests below and a fuzz target
//! (`enclave_frame`, fuzz/src/targets/enclave.rs).
//!
//! ```text
//! frame   = length[4, big-endian] ‖ body[length]      1 ≤ length ≤ MAX_BODY
//! body    = version[1] = 1 ‖ kind[1] ‖ fields          nothing after the fields
//! bytes   = n[2, big-endian] ‖ n bytes
//! text    = bytes, UTF-8
//! code    = 8 bytes, big-endian, two's complement
//! flag    = 1 byte, 0 or 1
//!
//! requests                                                   answers
//! 0x01 make     access[1]                                    0x81 made      public[65] ‖ blob:bytes
//! 0x02 load     access[1] ‖ expected[65] ‖ blob:bytes         0x82 loaded    (nothing)
//! 0x03 sign     access[1] ‖ expected[65] ‖ digest[32]         0x83 signed    signature[64]
//!               ‖ blob:bytes ‖ reason:text                   0x84 decrypted plaintext:bytes
//! 0x04 decrypt  access[1] ‖ expected[65] ‖ blob:bytes         0x85 whoami    uid[4, big-endian]
//!               ‖ reason:text ‖ ciphertext:bytes             0xFF failed    error
//! 0x05 whoami   (nothing)
//!
//! error   = tag[1] ‖ fields
//!   1 Unsupported        2 Create   domain:text ‖ code     3 NoBlob
//!   4 Load   domain:text ‖ code     5 NotThisKey           6 NoPublicKey
//!   7 NoAccessControl    8 AccessControl                   9 NoContext
//!  10 Refused  touch_id:flag ‖ domain:text ‖ code         11 Encrypt  domain:text ‖ code
//!  12 Decrypt  touch_id:flag ‖ domain:text ‖ code         13 Der  which[1]: 1 Der, 2 Range, 3 Point
//!  14 Memory            15 AsUser  why:text                16 Child  why:text
//!  17 UnknownAccess  byte[1]
//! ```
//!
//! `access` is an [`Access`](crate::Access)'s byte ([`Access::byte`](crate::Access::byte)):
//! the helper maps it back, and a build without the test feature knows Touch ID alone.
//! The prompt's text (`reason`) is the parent's, carried unchanged. Decoding is strict:
//! a short or long frame, another version, an unknown kind or tag, a flag that is not 0
//! or 1, text that is not UTF-8, or anything after the last field is refused.

use crate::{Error, der};

/// The frame's version.
pub const VERSION: u8 = 1;
/// The longest body a frame may have (a blob is at most 2,048 bytes and a prompt at most
/// 1,024 characters; this leaves room and bounds what is read).
pub const MAX_BODY: usize = 16 * 1024;

const MAKE: u8 = 0x01;
const LOAD: u8 = 0x02;
const SIGN: u8 = 0x03;
const DECRYPT: u8 = 0x04;
const WHOAMI: u8 = 0x05;
const MADE: u8 = 0x81;
const LOADED: u8 = 0x82;
const SIGNED: u8 = 0x83;
const DECRYPTED: u8 = 0x84;
const WHOAMI_ANSWER: u8 = 0x85;
const FAILED: u8 = 0xFF;

/// One Enclave operation the helper is asked to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// Make a key with this access (`enroll`).
    Make {
        /// The access's byte.
        access: u8,
    },
    /// Restore the key of `blob` and judge it (`load`).
    Load {
        /// The access's byte.
        access: u8,
        /// The public key it must have, X9.63.
        expected: [u8; 65],
        /// The wrapped key.
        blob: Vec<u8>,
    },
    /// Sign `digest` with the key of `blob`, after its access control (`sign`).
    Sign {
        /// The access's byte.
        access: u8,
        /// The public key it must have, X9.63.
        expected: [u8; 65],
        /// The digest, signed as the message hash.
        digest: [u8; 32],
        /// The wrapped key.
        blob: Vec<u8>,
        /// The prompt's text, built by the parent.
        reason: String,
    },
    /// Open `ciphertext` with the key of `blob`, after its access control (`decrypt`).
    Decrypt {
        /// The access's byte.
        access: u8,
        /// The public key it must have, X9.63.
        expected: [u8; 65],
        /// The wrapped key.
        blob: Vec<u8>,
        /// The prompt's text, built by the parent.
        reason: String,
        /// What `encrypt` sealed.
        ciphertext: Vec<u8>,
    },
    /// The helper's effective user id (no Enclave): the tests' and a check's proof of
    /// whom it runs as.
    Whoami,
}

/// What the helper answers.
#[derive(Clone, PartialEq, Eq)]
pub enum Answer {
    /// The key made: its public key and blob.
    Made {
        /// X9.63.
        public: [u8; 65],
        /// The wrapped key.
        blob: Vec<u8>,
    },
    /// The key restored and judged.
    Loaded,
    /// The signature, `r ‖ s` with `s` in the lower half.
    Signed([u8; 64]),
    /// The plaintext.
    Decrypted(Vec<u8>),
    /// The helper's effective user id.
    Whoami {
        /// Its uid.
        uid: u32,
    },
    /// The operation's error, as the in-process call would have returned it.
    Failed(Error),
}

impl std::fmt::Debug for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Answer::Made { blob, .. } => f
                .debug_struct("Made")
                .field("blob_len", &blob.len())
                .finish_non_exhaustive(),
            Answer::Loaded => write!(f, "Loaded"),
            Answer::Signed(_) => write!(f, "Signed(..)"),
            // A plaintext (the standby's seed) is never printed: its length only.
            Answer::Decrypted(p) => write!(f, "Decrypted({} bytes)", p.len()),
            Answer::Whoami { uid } => write!(f, "Whoami {{ uid: {uid} }}"),
            Answer::Failed(e) => f.debug_tuple("Failed").field(e).finish(),
        }
    }
}

/// Why a frame was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Fewer bytes than the frame or a field says.
    Short,
    /// The length is 0 or more than [`MAX_BODY`], or a field is longer than 65,535.
    Length,
    /// Another version.
    Version(u8),
    /// A kind this version has not, or one of the other direction.
    Kind(u8),
    /// An error tag this version has not.
    Tag(u8),
    /// A flag that is not 0 or 1, or a `Der` reason that is not 1 to 3.
    Value,
    /// Text that is not UTF-8.
    Utf8,
    /// Bytes after the last field, or after the frame.
    Trailing,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::Short => write!(f, "the frame is cut short"),
            Refused::Length => write!(f, "the frame's length is out of bounds"),
            Refused::Version(v) => write!(f, "frame version {v}, not {VERSION}"),
            Refused::Kind(k) => write!(f, "no frame of kind {k:#04x} here"),
            Refused::Tag(t) => write!(f, "no error of tag {t}"),
            Refused::Value => write!(f, "a field's value is out of bounds"),
            Refused::Utf8 => write!(f, "text that is not UTF-8"),
            Refused::Trailing => write!(f, "bytes after the frame's last field"),
        }
    }
}

// ---------------------------------------------------------------------------------------
// Writing.

struct Out(Vec<u8>);

impl Out {
    fn new(kind: u8) -> Out {
        // The length is filled in by `done`.
        Out(vec![0, 0, 0, 0, VERSION, kind])
    }
    fn byte(&mut self, b: u8) {
        self.0.push(b);
    }
    fn raw(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
    }
    fn bytes(&mut self, b: &[u8]) -> Result<(), Refused> {
        let n = u16::try_from(b.len()).map_err(|_| Refused::Length)?;
        self.raw(&n.to_be_bytes());
        self.raw(b);
        Ok(())
    }
    fn code(&mut self, c: i64) {
        self.raw(&c.to_be_bytes());
    }
    fn done(mut self) -> Result<Vec<u8>, Refused> {
        let body = self.0.len() - 4;
        if body > MAX_BODY {
            return Err(Refused::Length);
        }
        self.0[..4].copy_from_slice(&(body as u32).to_be_bytes());
        Ok(self.0)
    }
}

impl Request {
    /// The whole frame, its length first. Refused only if a field or the body is longer
    /// than the frame allows.
    pub fn encode(&self) -> Result<Vec<u8>, Refused> {
        let o = match self {
            Request::Make { access } => {
                let mut o = Out::new(MAKE);
                o.byte(*access);
                o
            }
            Request::Load {
                access,
                expected,
                blob,
            } => {
                let mut o = Out::new(LOAD);
                o.byte(*access);
                o.raw(expected);
                o.bytes(blob)?;
                o
            }
            Request::Sign {
                access,
                expected,
                digest,
                blob,
                reason,
            } => {
                let mut o = Out::new(SIGN);
                o.byte(*access);
                o.raw(expected);
                o.raw(digest);
                o.bytes(blob)?;
                o.bytes(reason.as_bytes())?;
                o
            }
            Request::Decrypt {
                access,
                expected,
                blob,
                reason,
                ciphertext,
            } => {
                let mut o = Out::new(DECRYPT);
                o.byte(*access);
                o.raw(expected);
                o.bytes(blob)?;
                o.bytes(reason.as_bytes())?;
                o.bytes(ciphertext)?;
                o
            }
            Request::Whoami => Out::new(WHOAMI),
        };
        o.done()
    }

    /// A whole frame read back. Strict (the module's header).
    pub fn decode(frame: &[u8]) -> Result<Request, Refused> {
        let (kind, mut r) = open(frame)?;
        let req = match kind {
            MAKE => Request::Make { access: r.byte()? },
            LOAD => Request::Load {
                access: r.byte()?,
                expected: r.array()?,
                blob: r.bytes()?.to_vec(),
            },
            SIGN => Request::Sign {
                access: r.byte()?,
                expected: r.array()?,
                digest: r.array()?,
                blob: r.bytes()?.to_vec(),
                reason: r.text()?,
            },
            DECRYPT => Request::Decrypt {
                access: r.byte()?,
                expected: r.array()?,
                blob: r.bytes()?.to_vec(),
                reason: r.text()?,
                ciphertext: r.bytes()?.to_vec(),
            },
            WHOAMI => Request::Whoami,
            other => return Err(Refused::Kind(other)),
        };
        r.end()?;
        Ok(req)
    }
}

impl Answer {
    /// The whole frame, its length first. Refused only if a field or the body is longer
    /// than the frame allows.
    pub fn encode(&self) -> Result<Vec<u8>, Refused> {
        let o = match self {
            Answer::Made { public, blob } => {
                let mut o = Out::new(MADE);
                o.raw(public);
                o.bytes(blob)?;
                o
            }
            Answer::Loaded => Out::new(LOADED),
            Answer::Signed(sig) => {
                let mut o = Out::new(SIGNED);
                o.raw(sig);
                o
            }
            Answer::Decrypted(plain) => {
                let mut o = Out::new(DECRYPTED);
                o.bytes(plain)?;
                o
            }
            Answer::Whoami { uid } => {
                let mut o = Out::new(WHOAMI_ANSWER);
                o.raw(&uid.to_be_bytes());
                o
            }
            Answer::Failed(e) => {
                let mut o = Out::new(FAILED);
                error_out(&mut o, e)?;
                o
            }
        };
        o.done()
    }

    /// A whole frame read back. Strict (the module's header).
    pub fn decode(frame: &[u8]) -> Result<Answer, Refused> {
        let (kind, mut r) = open(frame)?;
        let answer = match kind {
            MADE => Answer::Made {
                public: r.array()?,
                blob: r.bytes()?.to_vec(),
            },
            LOADED => Answer::Loaded,
            SIGNED => Answer::Signed(r.array()?),
            DECRYPTED => Answer::Decrypted(r.bytes()?.to_vec()),
            WHOAMI_ANSWER => Answer::Whoami {
                uid: u32::from_be_bytes(r.array()?),
            },
            FAILED => Answer::Failed(error_in(&mut r)?),
            other => return Err(Refused::Kind(other)),
        };
        r.end()?;
        Ok(answer)
    }
}

fn error_out(o: &mut Out, e: &Error) -> Result<(), Refused> {
    match e {
        Error::Unsupported => o.byte(1),
        Error::Create { domain, code } => {
            o.byte(2);
            o.bytes(domain.as_bytes())?;
            o.code(*code);
        }
        Error::NoBlob => o.byte(3),
        Error::Load { domain, code } => {
            o.byte(4);
            o.bytes(domain.as_bytes())?;
            o.code(*code);
        }
        Error::NotThisKey => o.byte(5),
        Error::NoPublicKey => o.byte(6),
        Error::NoAccessControl => o.byte(7),
        Error::AccessControl => o.byte(8),
        Error::NoContext => o.byte(9),
        Error::Refused {
            touch_id,
            domain,
            code,
        } => {
            o.byte(10);
            o.byte(u8::from(*touch_id));
            o.bytes(domain.as_bytes())?;
            o.code(*code);
        }
        Error::Encrypt { domain, code } => {
            o.byte(11);
            o.bytes(domain.as_bytes())?;
            o.code(*code);
        }
        Error::Decrypt {
            touch_id,
            domain,
            code,
        } => {
            o.byte(12);
            o.byte(u8::from(*touch_id));
            o.bytes(domain.as_bytes())?;
            o.code(*code);
        }
        Error::Der(which) => {
            o.byte(13);
            o.byte(match which {
                der::Refused::Der => 1,
                der::Refused::Range => 2,
                der::Refused::Point => 3,
            });
        }
        Error::Memory => o.byte(14),
        Error::AsUser(why) => {
            o.byte(15);
            o.bytes(why.as_bytes())?;
        }
        Error::Child(why) => {
            o.byte(16);
            o.bytes(why.as_bytes())?;
        }
        Error::UnknownAccess(b) => {
            o.byte(17);
            o.byte(*b);
        }
    }
    Ok(())
}

fn error_in(r: &mut In<'_>) -> Result<Error, Refused> {
    Ok(match r.byte()? {
        1 => Error::Unsupported,
        2 => Error::Create {
            domain: r.text()?,
            code: r.code()?,
        },
        3 => Error::NoBlob,
        4 => Error::Load {
            domain: r.text()?,
            code: r.code()?,
        },
        5 => Error::NotThisKey,
        6 => Error::NoPublicKey,
        7 => Error::NoAccessControl,
        8 => Error::AccessControl,
        9 => Error::NoContext,
        10 => Error::Refused {
            touch_id: r.flag()?,
            domain: r.text()?,
            code: r.code()?,
        },
        11 => Error::Encrypt {
            domain: r.text()?,
            code: r.code()?,
        },
        12 => Error::Decrypt {
            touch_id: r.flag()?,
            domain: r.text()?,
            code: r.code()?,
        },
        13 => Error::Der(match r.byte()? {
            1 => der::Refused::Der,
            2 => der::Refused::Range,
            3 => der::Refused::Point,
            _ => return Err(Refused::Value),
        }),
        14 => Error::Memory,
        15 => Error::AsUser(r.text()?),
        16 => Error::Child(r.text()?),
        17 => Error::UnknownAccess(r.byte()?),
        other => return Err(Refused::Tag(other)),
    })
}

// ---------------------------------------------------------------------------------------
// Reading.

struct In<'a>(&'a [u8]);

impl<'a> In<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Refused> {
        if self.0.len() < n {
            return Err(Refused::Short);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }
    fn byte(&mut self) -> Result<u8, Refused> {
        Ok(self.take(1)?[0])
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Refused> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }
    fn bytes(&mut self) -> Result<&'a [u8], Refused> {
        let n = u16::from_be_bytes(self.array()?);
        self.take(usize::from(n))
    }
    fn text(&mut self) -> Result<String, Refused> {
        std::str::from_utf8(self.bytes()?)
            .map(str::to_string)
            .map_err(|_| Refused::Utf8)
    }
    fn code(&mut self) -> Result<i64, Refused> {
        Ok(i64::from_be_bytes(self.array()?))
    }
    fn flag(&mut self) -> Result<bool, Refused> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Refused::Value),
        }
    }
    fn end(&self) -> Result<(), Refused> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Refused::Trailing)
        }
    }
}

/// The frame's length checked against what follows it (exactly), its version, and its
/// kind: the kind and a reader of the fields.
fn open(frame: &[u8]) -> Result<(u8, In<'_>), Refused> {
    let mut r = In(frame);
    let len = u32::from_be_bytes(r.array()?) as usize;
    if len == 0 || len > MAX_BODY {
        return Err(Refused::Length);
    }
    match r.0.len() {
        n if n < len => return Err(Refused::Short),
        n if n > len => return Err(Refused::Trailing),
        _ => {}
    }
    let version = r.byte()?;
    if version != VERSION {
        return Err(Refused::Version(version));
    }
    let kind = r.byte()?;
    Ok((kind, r))
}

/// Reads one whole frame from `from`: its length, checked (1 to [`MAX_BODY`]), then
/// exactly that many bytes. Nothing more is read.
pub fn read_frame(from: &mut dyn std::io::Read) -> Result<Vec<u8>, String> {
    let mut len = [0u8; 4];
    from.read_exact(&mut len)
        .map_err(|e| format!("no frame's length: {e}"))?;
    let n = u32::from_be_bytes(len) as usize;
    if n == 0 || n > MAX_BODY {
        return Err(format!("a frame of {n} bytes: {}", Refused::Length));
    }
    let mut frame = vec![0u8; 4 + n];
    frame[..4].copy_from_slice(&len);
    from.read_exact(&mut frame[4..])
        .map_err(|e| format!("a frame cut short: {e}"))?;
    Ok(frame)
}

/// Overwrites `bytes` with zeros, through `black_box` so the write is not dropped as
/// dead: a plaintext's or a frame's buffer once it is no longer needed.
pub fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let t: String = text.split_whitespace().collect();
        (0..t.len() / 2)
            .map(|i| u8::from_str_radix(&t[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    fn public() -> [u8; 65] {
        let mut p = [0x11u8; 65];
        p[0] = 4;
        p
    }

    /// Each kind's bytes, written out by hand from the module's header: the encoding
    /// gives exactly these, and they decode to the same value.
    #[test]
    fn the_vectors_encode_and_decode_exactly() {
        let p = format!("04{}", "11".repeat(64));
        let cases: Vec<(Request, String)> = vec![
            (Request::Make { access: 0 }, "00000003 01 01 00".into()),
            (Request::Whoami, "00000002 01 05".into()),
            (
                Request::Load {
                    access: 1,
                    expected: public(),
                    blob: vec![0xaa, 0xbb],
                },
                format!("00000048 01 02 01 {p} 0002 aabb"),
            ),
            (
                Request::Sign {
                    access: 0,
                    expected: public(),
                    digest: [0x5a; 32],
                    blob: vec![0xcc],
                    reason: "ok?".into(),
                },
                format!(
                    "0000006c 01 03 00 {p} {} 0001 cc 0003 6f6b3f",
                    "5a".repeat(32)
                ),
            ),
            (
                Request::Decrypt {
                    access: 2,
                    expected: public(),
                    blob: vec![],
                    reason: "é".into(),
                    ciphertext: vec![1, 2, 3],
                },
                format!("0000004f 01 04 02 {p} 0000 0002 c3a9 0003 010203"),
            ),
        ];
        for (req, want) in cases {
            let want = hex(&want);
            assert_eq!(req.encode().unwrap(), want, "{req:?}");
            assert_eq!(Request::decode(&want).unwrap(), req);
        }
        let answers: Vec<(Answer, String)> = vec![
            (
                Answer::Made {
                    public: public(),
                    blob: vec![0xde, 0xad],
                },
                format!("00000047 01 81 {p} 0002 dead"),
            ),
            (Answer::Loaded, "00000002 01 82".into()),
            (
                Answer::Signed([0x07; 64]),
                format!("00000042 01 83 {}", "07".repeat(64)),
            ),
            (
                Answer::Decrypted(vec![9; 3]),
                "00000007 01 84 0003 090909".into(),
            ),
            (
                Answer::Whoami { uid: 501 },
                "00000006 01 85 000001f5".into(),
            ),
            (
                Answer::Failed(Error::Unsupported),
                "00000003 01 ff 01".into(),
            ),
            (
                Answer::Failed(Error::Create {
                    domain: "NSOSStatusErrorDomain".into(),
                    code: -25293,
                }),
                format!(
                    "00000022 01 ff 02 0015 {} ffffffffffff9d33",
                    concat!("4e534f53537461747573", "4572726f72446f6d61696e")
                ),
            ),
            (
                Answer::Failed(Error::Refused {
                    touch_id: true,
                    domain: "LA".into(),
                    code: -1004,
                }),
                "00000010 01 ff 0a 01 0002 4c41 fffffffffffffc14".into(),
            ),
            (
                Answer::Failed(Error::Der(der::Refused::Range)),
                "00000004 01 ff 0d 02".into(),
            ),
            (
                Answer::Failed(Error::UnknownAccess(7)),
                "00000004 01 ff 11 07".into(),
            ),
            (
                Answer::Failed(Error::AsUser("no".into())),
                "00000007 01 ff 0f 0002 6e6f".into(),
            ),
        ];
        for (answer, want) in answers {
            let want = hex(&want);
            assert_eq!(answer.encode().unwrap(), want, "{answer:?}");
            assert_eq!(Answer::decode(&want).unwrap(), answer);
        }
    }

    /// Every error the in-process calls give comes back as itself.
    #[test]
    fn every_error_round_trips() {
        let all = vec![
            Error::Unsupported,
            Error::Create {
                domain: "d".into(),
                code: i64::MIN,
            },
            Error::NoBlob,
            Error::Load {
                domain: "d".into(),
                code: i64::MAX,
            },
            Error::NotThisKey,
            Error::NoPublicKey,
            Error::NoAccessControl,
            Error::AccessControl,
            Error::NoContext,
            Error::Refused {
                touch_id: false,
                domain: String::new(),
                code: 0,
            },
            Error::Encrypt {
                domain: "e".into(),
                code: -1,
            },
            Error::Decrypt {
                touch_id: true,
                domain: "com.apple.LocalAuthentication".into(),
                code: -1004,
            },
            Error::Der(der::Refused::Der),
            Error::Der(der::Refused::Range),
            Error::Der(der::Refused::Point),
            Error::Memory,
            Error::AsUser("why".into()),
            Error::Child("how".into()),
            Error::UnknownAccess(255),
        ];
        for e in all {
            let a = Answer::Failed(e);
            assert_eq!(Answer::decode(&a.encode().unwrap()).unwrap(), a);
        }
    }

    /// What is refused, and why.
    #[test]
    fn a_bad_frame_is_refused() {
        let good = Request::Make { access: 0 }.encode().unwrap();
        assert_eq!(Request::decode(&good[..6]), Err(Refused::Short));
        assert_eq!(Request::decode(&[0, 0, 0]), Err(Refused::Short));
        let mut long = good.clone();
        long.push(0);
        assert_eq!(Request::decode(&long), Err(Refused::Trailing));
        // A field after the last: the length counts it, the kind has no room for it.
        assert_eq!(
            Request::decode(&hex("00000004 01 01 00 00")),
            Err(Refused::Trailing)
        );
        assert_eq!(Request::decode(&hex("00000000")), Err(Refused::Length));
        let over = (MAX_BODY as u32 + 1).to_be_bytes();
        assert_eq!(Request::decode(&over), Err(Refused::Length));
        assert_eq!(
            Request::decode(&hex("00000003 02 01 00")),
            Err(Refused::Version(2))
        );
        assert_eq!(
            Request::decode(&hex("00000002 01 06")),
            Err(Refused::Kind(6))
        );
        // A request is no answer, and an answer no request.
        assert_eq!(
            Request::decode(&hex("00000002 01 82")),
            Err(Refused::Kind(0x82))
        );
        assert_eq!(Answer::decode(&good), Err(Refused::Kind(0x01)));
        assert_eq!(
            Answer::decode(&hex("00000003 01 ff 12")),
            Err(Refused::Tag(18))
        );
        assert_eq!(
            Answer::decode(&hex("00000003 01 ff 00")),
            Err(Refused::Tag(0))
        );
        assert_eq!(
            Answer::decode(&hex("00000010 01 ff 0a 02 0002 4c41 fffffffffffffc14")),
            Err(Refused::Value)
        );
        assert_eq!(
            Answer::decode(&hex("00000004 01 ff 0d 04")),
            Err(Refused::Value)
        );
        assert_eq!(
            Answer::decode(&hex("00000007 01 ff 0f 0002 c328")),
            Err(Refused::Utf8)
        );
        // A field's length past the end.
        assert_eq!(
            Answer::decode(&hex("00000006 01 84 0003 0909")),
            Err(Refused::Short)
        );
    }

    /// Encoding refuses a field longer than 65,535 bytes, and a body longer than
    /// MAX_BODY, rather than write a frame that would not read back.
    #[test]
    fn an_oversized_field_or_body_is_not_written() {
        let r = Request::Load {
            access: 0,
            expected: public(),
            blob: vec![0; 65_536],
        };
        assert_eq!(r.encode(), Err(Refused::Length));
        let r = Request::Load {
            access: 0,
            expected: public(),
            blob: vec![0; MAX_BODY],
        };
        assert_eq!(r.encode(), Err(Refused::Length));
        let r = Request::Load {
            access: 0,
            expected: public(),
            blob: vec![0; MAX_BODY - 2 - 1 - 65 - 2],
        };
        let f = r.encode().unwrap();
        assert_eq!(f.len(), 4 + MAX_BODY);
        assert_eq!(Request::decode(&f).unwrap(), r);
    }

    /// `read_frame` reads exactly one frame and nothing after it, and refuses a length
    /// out of bounds before reading the body.
    #[test]
    fn read_frame_reads_one_frame_and_no_more() {
        let a = Answer::Loaded.encode().unwrap();
        let mut stream = a.clone();
        stream.extend_from_slice(b"rest");
        let mut r = &stream[..];
        assert_eq!(read_frame(&mut r).unwrap(), a);
        assert_eq!(r, b"rest");
        let mut r = &hex("00000000")[..];
        assert!(read_frame(&mut r).unwrap_err().contains("out of bounds"));
        let mut r = &(MAX_BODY as u32 + 1).to_be_bytes()[..];
        assert!(read_frame(&mut r).unwrap_err().contains("out of bounds"));
        let mut r = &hex("00000005 0182")[..];
        assert!(read_frame(&mut r).unwrap_err().contains("cut short"));
        let mut r: &[u8] = &[];
        assert!(
            read_frame(&mut r)
                .unwrap_err()
                .contains("no frame's length")
        );
    }

    /// A decrypted plaintext is never printed by Debug.
    #[test]
    fn a_plaintext_is_not_printed() {
        let shown = format!("{:?}", Answer::Decrypted(vec![0x42; 32]));
        assert_eq!(shown, "Decrypted(32 bytes)");
    }
}
