//! The node's files (interface §6, v2.4): what is in each, byte for byte.
//!
//! Every file is one version byte, a body, and the 32-byte `HASH` of both. A file with
//! another version, a hash that does not match, or a body that does not decode is
//! [`Corrupt`]: the node's finding, never the daemon's.
//!
//! - **`State`**: everything `k5-roster`'s machine saves except its time: the chain,
//!   the entries kept beside it, the freeze, held re-roots, vetoes, objections, notices
//!   and the lists that go with them.
//! - **`Top`**: `top`, whether it is an accepted heartbeat's, and then that heartbeat's
//!   bytes (control draft 55: the newest heartbeat is saved and handed on after a
//!   restart).
//! - **`Est`**: `est`.
//! - **`SignerTime`** (the signer only): signer time, a count of seconds (control §5.2).
//! - **`SignerRecord`** (the signer only): what `k5-signer` writes BEFORE it signs: the
//!   positions it has saved a body for (and the co-signed entry once signed), each
//!   one-token removal and binding it co-signed with its signer time. No key.
//! - **`Binding`** (interface v2.19): this machine's own pending binding (control §3.4,
//!   draft 133): the `counter`, `S`, `ekS` and `suites` the body says, the signed body
//!   last built, the last `SUBMIT_RESULT` code, the wait it set with what is left of
//!   it, the head a body was last sent on, and the withdrawn mark (draft 134). Public
//!   keys only: the new private keys are the daemon's.

use k5control::entry::CarriedVeto;
use k5control::objects::{HEARTBEAT_LEN, Notice, Objection, Veto};
use k5control::state::{HybridPublic, KEY_RECORD_LEN, MLDSA_PK_LEN};
use k5p_crypto::{KEM_EK_LEN, KEY_LEN, Provider};
use k5roster::log;
use k5roster::reroot::{OwnPass, Saved, SavedHeld};
use k5signer::{Position, Records};

/// The version of every file this crate writes.
pub const VERSION: u8 = 1;

/// A file that is there and is not one of ours: another version, a wrong hash, or a
/// body that does not decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Corrupt;

/// The `Top` file's contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Top {
    /// `top`.
    pub top: u64,
    /// The accepted heartbeat `top` is the `issued` of; `None` when a re-root set `top`.
    pub heartbeat: Option<Vec<u8>>,
}

/// `version ‖ body ‖ HASH(version ‖ body)`.
fn seal<P: Provider>(p: &P, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + body.len() + KEY_LEN);
    out.push(VERSION);
    out.extend_from_slice(body);
    let hash = p.hash(&[&out]);
    out.extend_from_slice(&hash);
    out
}

/// The body of a sealed file.
fn open<'a, P: Provider>(p: &P, bytes: &'a [u8]) -> Result<&'a [u8], Corrupt> {
    if bytes.len() < 1 + KEY_LEN || bytes[0] != VERSION {
        return Err(Corrupt);
    }
    let (front, hash) = bytes.split_at(bytes.len() - KEY_LEN);
    if p.hash(&[front])[..] != *hash {
        return Err(Corrupt);
    }
    Ok(&front[1..])
}

/// A reader over a body: every read fails as [`Corrupt`] past the end.
struct In<'a>(&'a [u8]);

impl<'a> In<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Corrupt> {
        if self.0.len() < n {
            return Err(Corrupt);
        }
        let (front, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(front)
    }

    fn u8(&mut self) -> Result<u8, Corrupt> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, Corrupt> {
        let mut b = [0u8; 4];
        b.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(b))
    }

    fn u64(&mut self) -> Result<u64, Corrupt> {
        let mut b = [0u8; 8];
        b.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(b))
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Corrupt> {
        let mut b = [0u8; N];
        b.copy_from_slice(self.take(N)?);
        Ok(b)
    }

    /// A length and that many bytes.
    fn bytes(&mut self) -> Result<Vec<u8>, Corrupt> {
        let n = self.u32()? as usize;
        Ok(self.take(n)?.to_vec())
    }

    /// A count and that many items.
    fn list<T>(
        &mut self,
        mut item: impl FnMut(&mut In<'a>) -> Result<T, Corrupt>,
    ) -> Result<Vec<T>, Corrupt> {
        let n = self.u32()? as usize;
        // A count is never trusted for an allocation: an item is at least one byte.
        if n > self.0.len() {
            return Err(Corrupt);
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(item(self)?);
        }
        Ok(out)
    }

    fn end(self) -> Result<(), Corrupt> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Corrupt)
        }
    }
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn put_list<T>(out: &mut Vec<u8>, items: &[T], mut item: impl FnMut(&mut Vec<u8>, &T)) {
    out.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for i in items {
        item(out, i);
    }
}

/// The `State` file for what the machine saves. Its `top`, `top_heartbeat` and `est`
/// are not in it: they are the `Top` and `Est` files.
pub fn state<P: Provider>(p: &P, saved: &Saved) -> Vec<u8> {
    let mut b = Vec::new();
    put_list(&mut b, &saved.log.chain, |b, e| put_bytes(b, e));
    put_list(&mut b, &saved.log.kept, |b, e| put_bytes(b, e));
    match &saved.log.frozen {
        Some(id) => {
            b.push(1);
            b.extend_from_slice(id);
        }
        None => b.push(0),
    }
    put_list(&mut b, &saved.log.carried, |b, id| b.extend_from_slice(id));
    put_list(&mut b, &saved.held, |b, h| {
        put_bytes(b, &h.bytes);
        b.extend_from_slice(&h.hold.to_le_bytes());
        b.extend_from_slice(&h.ran.to_le_bytes());
        b.push(u8::from(h.new_signer));
    });
    put_list(&mut b, &saved.vetoes, |b, v| put_bytes(b, &v.encode()));
    put_list(&mut b, &saved.carried, |b, c| {
        b.extend_from_slice(&c.vetoed);
        b.extend_from_slice(&c.by);
    });
    put_list(&mut b, &saved.objections, |b, o| put_bytes(b, &o.encode()));
    for ids in [&saved.dropped, &saved.was_last, &saved.alarmed, &saved.seen] {
        put_list(&mut b, ids, |b, id| b.extend_from_slice(id));
    }
    put_list(&mut b, &saved.signers, |b, k| {
        b.extend_from_slice(&k.ed);
        b.extend_from_slice(&k.mldsa[..]);
    });
    put_list(&mut b, &saved.notices, |b, n| put_bytes(b, &n.encode()));
    for ids in [&saved.pass_ids, &saved.lifted] {
        put_list(&mut b, ids, |b, id| b.extend_from_slice(id));
    }
    // The passes it holds as their holder (control §10, draft 88). Written last, and
    // only when there is one: a file with none is byte for byte what it was before.
    if !saved.own_passes.is_empty() {
        put_list(&mut b, &saved.own_passes, |b, own| {
            put_bytes(b, &own.bytes);
            b.extend_from_slice(&own.ran.to_le_bytes());
        });
    }
    seal(p, &b)
}

/// What a `State` file holds, as the machine's saved state with no time in it (`top`
/// and `est` are `None` and the flag clear: the caller sets them from the other files).
pub fn read_state<P: Provider>(p: &P, bytes: &[u8]) -> Result<Saved, Corrupt> {
    let mut r = In(open(p, bytes)?);
    let chain = r.list(|r| r.bytes())?;
    let kept = r.list(|r| r.bytes())?;
    let frozen = match r.u8()? {
        0 => None,
        1 => Some(r.array::<32>()?),
        _ => return Err(Corrupt),
    };
    let log_carried = r.list(|r| r.array::<16>())?;
    let held = r.list(|r| {
        Ok(SavedHeld {
            bytes: r.bytes()?,
            hold: r.u64()?,
            ran: r.u64()?,
            new_signer: match r.u8()? {
                0 => false,
                1 => true,
                _ => return Err(Corrupt),
            },
        })
    })?;
    let vetoes = r.list(|r| Veto::decode(&r.bytes()?).map_err(|_| Corrupt))?;
    let carried = r.list(|r| {
        Ok(CarriedVeto {
            vetoed: r.array::<KEY_RECORD_LEN>()?,
            by: r.array::<KEY_RECORD_LEN>()?,
        })
    })?;
    let objections = r.list(|r| Objection::decode(&r.bytes()?).map_err(|_| Corrupt))?;
    let dropped = r.list(|r| r.array::<32>())?;
    let was_last = r.list(|r| r.array::<32>())?;
    let alarmed = r.list(|r| r.array::<32>())?;
    let seen = r.list(|r| r.array::<32>())?;
    let signers = r.list(|r| {
        Ok(HybridPublic {
            ed: r.array::<32>()?,
            mldsa: Box::new(r.array::<MLDSA_PK_LEN>()?),
        })
    })?;
    let notices = r.list(|r| Notice::decode(&r.bytes()?).map_err(|_| Corrupt))?;
    let pass_ids = r.list(|r| r.array::<8>())?;
    let lifted = r.list(|r| r.array::<8>())?;
    // The holder's own passes: absent in a file with none.
    let own_passes = if r.0.is_empty() {
        Vec::new()
    } else {
        let list = r.list(|r| {
            Ok(OwnPass {
                bytes: r.bytes()?,
                ran: r.u64()?,
            })
        })?;
        // An empty list is never written: such a file is not one this code made.
        if list.is_empty() {
            return Err(Corrupt);
        }
        list
    };
    r.end()?;
    Ok(Saved {
        log: log::Saved {
            chain,
            kept,
            frozen,
            carried: log_carried,
        },
        held,
        vetoes,
        carried,
        objections,
        dropped,
        was_last,
        alarmed,
        seen,
        signers,
        notices,
        pass_ids,
        lifted,
        own_passes,
        top: None,
        top_heartbeat: false,
        est: None,
    })
}

/// The `Top` file.
pub fn top<P: Provider>(p: &P, top: &Top) -> Vec<u8> {
    let mut b = Vec::with_capacity(9 + HEARTBEAT_LEN);
    b.extend_from_slice(&top.top.to_le_bytes());
    match &top.heartbeat {
        Some(bytes) => {
            b.push(1);
            b.extend_from_slice(bytes);
        }
        None => b.push(0),
    }
    seal(p, &b)
}

/// What a `Top` file holds. The heartbeat's own checks (its signature, its `issued`
/// against `top`) are the caller's.
pub fn read_top<P: Provider>(p: &P, bytes: &[u8]) -> Result<Top, Corrupt> {
    let mut r = In(open(p, bytes)?);
    let top = r.u64()?;
    let heartbeat = match r.u8()? {
        0 => None,
        1 => Some(r.take(HEARTBEAT_LEN)?.to_vec()),
        _ => return Err(Corrupt),
    };
    r.end()?;
    Ok(Top { top, heartbeat })
}

/// The `Est` file.
pub fn est<P: Provider>(p: &P, est: u64) -> Vec<u8> {
    seal(p, &est.to_le_bytes())
}

/// What an `Est` file holds.
pub fn read_est<P: Provider>(p: &P, bytes: &[u8]) -> Result<u64, Corrupt> {
    let mut r = In(open(p, bytes)?);
    let est = r.u64()?;
    r.end()?;
    Ok(est)
}

/// The `SignerTime` file.
pub fn signer_time<P: Provider>(p: &P, time: u64) -> Vec<u8> {
    seal(p, &time.to_le_bytes())
}

/// What a `SignerTime` file holds.
pub fn read_signer_time<P: Provider>(p: &P, bytes: &[u8]) -> Result<u64, Corrupt> {
    let mut r = In(open(p, bytes)?);
    let time = r.u64()?;
    r.end()?;
    Ok(time)
}

fn put_keys(out: &mut Vec<u8>, keys: &[[u8; KEY_RECORD_LEN]]) {
    put_list(out, keys, |out, key| out.extend_from_slice(key));
}

/// The `SignerRecord` file.
pub fn signer_record<P: Provider>(p: &P, records: &Records) -> Vec<u8> {
    let mut body = Vec::new();
    put_list(&mut body, &records.positions, |out, at| {
        out.extend_from_slice(&at.prev);
        out.extend_from_slice(&at.entry_id);
        out.push(u8::from(at.reroot));
        match &at.signed {
            Some(entry) => {
                out.push(1);
                put_bytes(out, entry);
            }
            None => out.push(0),
        }
        match &at.held_by {
            Some(keys) => {
                out.push(1);
                put_keys(out, keys);
            }
            None => out.push(0),
        }
    });
    put_list(&mut body, &records.removals, |out, (key, time)| {
        out.extend_from_slice(key);
        out.extend_from_slice(&time.to_le_bytes());
    });
    put_list(&mut body, &records.bindings, |out, (machine, time)| {
        out.extend_from_slice(machine);
        out.extend_from_slice(&time.to_le_bytes());
    });
    put_list(&mut body, &records.hub_bindings, |out, (hub, time)| {
        out.extend_from_slice(hub);
        out.extend_from_slice(&time.to_le_bytes());
    });
    seal(p, &body)
}

/// A flag byte: 0 or 1, anything else is [`Corrupt`].
fn flag(r: &mut In<'_>) -> Result<bool, Corrupt> {
    match r.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Corrupt),
    }
}

/// What a `SignerRecord` file holds.
pub fn read_signer_record<P: Provider>(p: &P, bytes: &[u8]) -> Result<Records, Corrupt> {
    let mut r = In(open(p, bytes)?);
    let positions = r.list(|r| {
        let prev = r.array()?;
        let entry_id = r.array()?;
        let reroot = flag(r)?;
        let signed = if flag(r)? { Some(r.bytes()?) } else { None };
        let held_by = if flag(r)? {
            Some(r.list(|r| r.array::<KEY_RECORD_LEN>())?)
        } else {
            None
        };
        Ok(Position {
            prev,
            entry_id,
            signed,
            held_by,
            reroot,
        })
    })?;
    let removals = r.list(|r| Ok((r.array::<KEY_RECORD_LEN>()?, r.u64()?)))?;
    let bindings = r.list(|r| Ok((r.array::<16>()?, r.u64()?)))?;
    let hub_bindings = r.list(|r| Ok((r.array::<16>()?, r.u64()?)))?;
    r.end()?;
    Ok(Records {
        positions,
        removals,
        bindings,
        hub_bindings,
    })
}

/// When a pending binding is submitted next (control §3.4, draft 133). The seconds are
/// the node's clock, which runs while the daemon does: a wait kept across a restart
/// goes on from what was left of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    /// As soon as it can be: just built and signed, or never sent.
    Now,
    /// Submitted, and no answer yet: again when this many seconds have run after
    /// control §8's repeats are over ("no answer at all": 60).
    Answer(u64),
    /// Again when this many seconds have run (code 8: 60; codes 7, 9 and 10: 3,600).
    Secs(u64),
    /// Built again when the head next moves, or when this many seconds have run if
    /// `Some` (code 1: 60); `None`: only when the head moves (codes 2, 3, 4).
    Head(Option<u64>),
    /// Co-signed (code 0): nothing more is sent; it waits to be applied.
    Cosigned,
}

/// What the `Binding` file holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    /// The machine it is for: this machine's `peer_id` when it began (interface v2.20: a
    /// start under another, after a device-key replacement, drops it).
    pub peer_id: [u8; 16],
    /// The binding's `counter`: the record's when it began, plus one.
    pub counter: u64,
    /// The new static key.
    pub s: [u8; 32],
    /// The new KEM key.
    pub ek_s: Box<[u8; KEM_EK_LEN]>,
    /// The suites the body lists.
    pub suites: u8,
    /// The signed entry last built (device-signed, not co-signed), if one was.
    pub built: Option<Vec<u8>>,
    /// The last `SUBMIT_RESULT` code for it.
    pub code: Option<u8>,
    /// When it goes next.
    pub wait: Wait,
    /// The head a body built on it was last handed to the send path on (draft 134:
    /// while the machine's head is that head, a body that left it can still be
    /// co-signed).
    pub sent_on: Option<[u8; 32]>,
    /// The operator withdrew it (draft 134): nothing more is submitted, and it ends when
    /// its body can no longer be applied.
    pub withdrawn: bool,
}

/// The `Binding` file.
pub fn binding<P: Provider>(p: &P, b: &Binding) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + KEM_EK_LEN + b.built.as_ref().map_or(0, Vec::len));
    out.extend_from_slice(&b.peer_id);
    out.extend_from_slice(&b.counter.to_le_bytes());
    out.extend_from_slice(&b.s);
    out.extend_from_slice(&b.ek_s[..]);
    out.push(b.suites);
    match &b.built {
        Some(bytes) => {
            out.push(1);
            put_bytes(&mut out, bytes);
        }
        None => out.push(0),
    }
    match b.code {
        Some(code) => out.extend_from_slice(&[1, code]),
        None => out.push(0),
    }
    let (kind, left) = match b.wait {
        Wait::Now => (0, 0),
        Wait::Answer(left) => (1, left),
        Wait::Secs(left) => (2, left),
        Wait::Head(Some(left)) => (3, left),
        Wait::Head(None) => (4, 0),
        Wait::Cosigned => (5, 0),
    };
    out.push(kind);
    out.extend_from_slice(&left.to_le_bytes());
    match &b.sent_on {
        Some(head) => {
            out.push(1);
            out.extend_from_slice(head);
        }
        None => out.push(0),
    }
    out.push(u8::from(b.withdrawn));
    seal(p, &out)
}

/// What a `Binding` file holds. Whether its body still fits the roster is the caller's.
pub fn read_binding<P: Provider>(p: &P, bytes: &[u8]) -> Result<Binding, Corrupt> {
    let mut r = In(open(p, bytes)?);
    let peer_id = r.array()?;
    binding_rest(r, peer_id)
}

/// What a `Binding` file holds, at the machine `me`: the form above, or the one interface
/// v2.19 wrote, with no `peer_id` (a binding v2.19 began, kept across the upgrade). That
/// form's `peer_id` is this machine's at the time it was written: the built body's, if
/// it holds one (a `Binding` change names it), else `me`, since a v2.19 machine had no
/// device-key replacement. A v2.20 file is read as such first; the v2.19 form is 16 bytes
/// shorter, and read only when that fails. With it, whether the file was in the v2.19
/// form: the node writes it again in the v2.20 form at once, so that its `peer_id` is
/// pinned at the upgrade.
pub fn read_binding_at<P: Provider>(
    p: &P,
    bytes: &[u8],
    me: &[u8; 16],
) -> Result<(Binding, bool), Corrupt> {
    if let Ok(b) = read_binding(p, bytes) {
        return Ok((b, false));
    }
    let mut b = binding_rest(In(open(p, bytes)?), *me)?;
    if let Some(built) = &b.built {
        let entry = k5control::entry::SignedEntry::decode(built).map_err(|_| Corrupt)?;
        match entry.body.change(p) {
            Ok(k5control::entry::Change::Binding { peer_id, .. }) => b.peer_id = peer_id,
            _ => return Err(Corrupt),
        }
    }
    Ok((b, true))
}

/// The fields of a `Binding` file after its `peer_id`.
fn binding_rest(mut r: In<'_>, peer_id: [u8; 16]) -> Result<Binding, Corrupt> {
    let counter = r.u64()?;
    let s = r.array()?;
    let ek_s = Box::new(r.array::<KEM_EK_LEN>()?);
    let suites = r.u8()?;
    let built = match r.u8()? {
        0 => None,
        1 => Some(r.bytes()?),
        _ => return Err(Corrupt),
    };
    let code = match r.u8()? {
        0 => None,
        1 => Some(r.u8()?),
        _ => return Err(Corrupt),
    };
    let kind = r.u8()?;
    let left = r.u64()?;
    let wait = match (kind, left) {
        (0, 0) => Wait::Now,
        (1, left) => Wait::Answer(left),
        (2, left) => Wait::Secs(left),
        (3, left) => Wait::Head(Some(left)),
        (4, 0) => Wait::Head(None),
        (5, 0) => Wait::Cosigned,
        _ => return Err(Corrupt),
    };
    let sent_on = match r.u8()? {
        0 => None,
        1 => Some(r.array()?),
        _ => return Err(Corrupt),
    };
    let withdrawn = match r.u8()? {
        0 => false,
        1 => true,
        _ => return Err(Corrupt),
    };
    r.end()?;
    Ok(Binding {
        peer_id,
        counter,
        s,
        ek_s,
        suites,
        built,
        code,
        wait,
        sent_on,
        withdrawn,
    })
}
