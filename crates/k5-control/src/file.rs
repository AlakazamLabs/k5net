//! Control messages in a file (§5.1): the container of K5P §8.1, unpadded and unsealed.
//!
//! A file is one or more messages. Each message is cut into segments, and each segment
//! is a 14-byte header and its part of the body:
//! marker `00 4B 35 43`, `ctype[1]`, `reserved[1]` = 0, `msg_no[2]`, `seg_index[2]`,
//! `seg_total[2]`, `len[2]`, then `len` bytes. An exporter cuts at 32,768 bytes of body;
//! an importer takes any valid cut.
//!
//! An entry of more than 196,608 bytes is in a file as on a session (§8.1): its
//! `ENTRY_BIG` message, then its `ENTRY_PART` messages in order. [`import`] puts it
//! back together and checks it against the id it was announced with.

use k5p_crypto::Provider;

use crate::entry::SignedEntry;
use crate::state::{Cursor, Malformed};

/// The container's marker.
pub const MARKER: [u8; 4] = [0x00, 0x4B, 0x35, 0x43];
/// The bytes of body in each segment an exporter writes, but the last.
pub const SEGMENT: usize = 32_768;
/// The most segments one message has (K5P §8.1).
pub const MAX_SEGMENTS: usize = 256;
/// The most bytes one control message holds (K5P §8.1: 256 KB).
pub const MAX_MESSAGE: usize = 262_144;
/// The largest signed entry that travels as one `ENTRY` (§8.1).
pub const MAX_ENTRY: usize = 196_608;
/// The largest signed entry there is (§8.1).
pub const MAX_BIG_ENTRY: usize = 16_777_216;

/// `ctype` of `ENTRY`.
pub const ENTRY: u8 = 0x12;
/// `ctype` of `ENTRY_BIG`.
pub const ENTRY_BIG: u8 = 0x26;
/// `ctype` of `GET_PART` / `ENTRY_PART`.
pub const ENTRY_PART: u8 = 0x27;

/// One control message: its `ctype` and its body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// What kind of frame (§8.1).
    pub ctype: u8,
    /// The frame's body.
    pub body: Vec<u8>,
}

/// Why a file was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileError {
    /// The container is not well formed: the reason is the codec's.
    Container(Malformed),
    /// A large entry's messages are not `ENTRY_BIG` and then every part, in order, of
    /// the right sizes.
    Parts,
    /// A large entry's bytes are not a signed entry with the id it was announced with.
    Mismatch,
}

impl From<Malformed> for FileError {
    fn from(m: Malformed) -> Self {
        FileError::Container(m)
    }
}

/// Writes messages as a file: `msg_no` from 0, segments of 32,768 bytes of body.
///
/// A body of more than [`MAX_MESSAGE`] bytes does not fit a control message and is
/// refused: a large entry goes through [`export_entry`] first.
pub fn write(messages: &[Message]) -> Result<Vec<u8>, Malformed> {
    let mut out = Vec::new();
    for (msg_no, message) in messages.iter().enumerate() {
        if message.body.len() > MAX_MESSAGE || msg_no > usize::from(u16::MAX) {
            return Err(Malformed::Count);
        }
        let seg_total = message.body.len().div_ceil(SEGMENT).max(1);
        for seg_index in 0..seg_total {
            let from = seg_index * SEGMENT;
            let part = &message.body[from..message.body.len().min(from + SEGMENT)];
            out.extend_from_slice(&MARKER);
            out.push(message.ctype);
            out.push(0);
            out.extend_from_slice(&(msg_no as u16).to_le_bytes());
            out.extend_from_slice(&(seg_index as u16).to_le_bytes());
            out.extend_from_slice(&(seg_total as u16).to_le_bytes());
            out.extend_from_slice(&(part.len() as u16).to_le_bytes());
            out.extend_from_slice(part);
        }
    }
    Ok(out)
}

/// Reads a file's messages, joining the segments as a receiver does (K5P §8.1): the
/// messages numbered from 0 in order, each message's segments in order, every segment
/// but the last of one length and the last no longer. Any valid cut is taken.
pub fn read(bytes: &[u8]) -> Result<Vec<Message>, Malformed> {
    let mut c = Cursor::new(bytes);
    let mut messages = Vec::new();
    while c.end().is_err() {
        let mut body = Vec::new();
        let mut first: Option<(u8, usize, usize)> = None;
        let mut seg_index = 0;
        loop {
            if c.array::<4>()? != MARKER {
                return Err(Malformed::Type);
            }
            let ctype = c.u8()?;
            c.zeros(1)?;
            let msg_no = usize::from(c.u16()?);
            let index = usize::from(c.u16()?);
            let total = usize::from(c.u16()?);
            let len = usize::from(c.u16()?);
            if !(1..=MAX_SEGMENTS).contains(&total) {
                return Err(Malformed::Count);
            }
            let (ctype0, total0, len0) = *first.get_or_insert((ctype, total, len));
            if msg_no != messages.len() || index != seg_index {
                return Err(Malformed::Order);
            }
            if ctype != ctype0 || total != total0 {
                return Err(Malformed::Type);
            }
            let last = index + 1 == total;
            if (last && len > len0) || (!last && len != len0) {
                return Err(Malformed::Count);
            }
            body.extend_from_slice(c.take(len)?);
            if body.len() > MAX_MESSAGE {
                return Err(Malformed::Count);
            }
            seg_index += 1;
            if last {
                messages.push(Message {
                    ctype: ctype0,
                    body,
                });
                break;
            }
        }
    }
    if messages.is_empty() {
        return Err(Malformed::Short);
    }
    Ok(messages)
}

/// The messages that carry one signed entry (§8.1): one `ENTRY`, or for an entry of more
/// than 196,608 bytes its `ENTRY_BIG` and then its parts in order.
pub fn export_entry<P: Provider>(p: &P, signed_entry: &[u8]) -> Result<Vec<Message>, FileError> {
    if signed_entry.len() <= MAX_ENTRY {
        return Ok(vec![Message {
            ctype: ENTRY,
            body: signed_entry.to_vec(),
        }]);
    }
    if signed_entry.len() > MAX_BIG_ENTRY {
        return Err(FileError::Parts);
    }
    let entry_id = SignedEntry::decode(signed_entry)?.body.entry_id(p);
    let mut big = entry_id.to_vec();
    big.extend_from_slice(&(signed_entry.len() as u32).to_le_bytes());
    let mut messages = vec![Message {
        ctype: ENTRY_BIG,
        body: big,
    }];
    for (n, data) in signed_entry.chunks(SEGMENT).enumerate() {
        let mut body = vec![1];
        body.extend_from_slice(&entry_id);
        body.extend_from_slice(&((n * SEGMENT) as u32).to_le_bytes());
        body.extend_from_slice(data);
        messages.push(Message {
            ctype: ENTRY_PART,
            body,
        });
    }
    Ok(messages)
}

/// Puts large entries back together: each `ENTRY_BIG` with the parts that follow it
/// becomes the `ENTRY` it stands for, once the whole is a signed entry whose body hashes
/// to the announced id. Every other message is passed through as it is.
pub fn import<P: Provider>(p: &P, messages: Vec<Message>) -> Result<Vec<Message>, FileError> {
    let mut out = Vec::with_capacity(messages.len());
    let mut messages = messages.into_iter();
    while let Some(message) = messages.next() {
        match message.ctype {
            ENTRY_BIG => {
                let mut c = Cursor::new(&message.body);
                let entry_id: [u8; 32] = c.array()?;
                let length = c.u32()? as usize;
                c.end()?;
                if length <= MAX_ENTRY || length > MAX_BIG_ENTRY {
                    return Err(FileError::Parts);
                }
                let mut whole = Vec::with_capacity(length);
                while whole.len() < length {
                    let part = messages.next().ok_or(FileError::Parts)?;
                    let mut c = Cursor::new(&part.body);
                    if part.ctype != ENTRY_PART
                        || c.u8()? != 1
                        || c.array::<32>()? != entry_id
                        || c.u32()? as usize != whole.len()
                    {
                        return Err(FileError::Parts);
                    }
                    // Exactly 32,768 bytes, or what is left in the last.
                    let want = (length - whole.len()).min(SEGMENT);
                    whole.extend_from_slice(c.take(want).map_err(|_| FileError::Parts)?);
                    c.end().map_err(|_| FileError::Parts)?;
                }
                let entry = SignedEntry::decode(&whole).map_err(|_| FileError::Mismatch)?;
                if entry.body.entry_id(p) != entry_id {
                    return Err(FileError::Mismatch);
                }
                out.push(Message {
                    ctype: ENTRY,
                    body: whole,
                });
            }
            // A part with no announcement before it: nothing large is taken unasked.
            ENTRY_PART => return Err(FileError::Parts),
            ENTRY if message.body.len() > MAX_ENTRY => return Err(FileError::Parts),
            _ => out.push(message),
        }
    }
    Ok(out)
}
