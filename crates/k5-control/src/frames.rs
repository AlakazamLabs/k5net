//! The control frames (§8.1, §9.2): each `ctype`'s body as bytes, and which kind of
//! session may carry it. A frame travels as one K5P control message (K5P §8.1); this
//! module is the body's layout and nothing else.
//!
//! **Signed objects stay bytes here.** An `ENTRY`'s signed entry, a `HEARTBEAT`'s
//! heartbeat, a notice, a pass: the frame checks the length the table fixes and hands
//! the bytes on; the object's own decoder and the machine's rules judge them. So a
//! frame that decodes says nothing about what is inside it.
//!
//! One byte string per meaning: what decodes encodes back to the same bytes.

use crate::file::{MAX_BIG_ENTRY, MAX_ENTRY, SEGMENT};
use crate::objects::{HEARTBEAT_LEN, INVITE_LEN, OBJECTION_LEN, VETO_LEN};
use crate::sig::HYBRID_SIG_LEN;
use crate::state::{Cursor, HUB_LEN, MEMBER_LEN, Malformed};

/// The length of an invite as it is sent for co-signing: bytes 0..234.
pub const INVITE_APPROVED_LEN: usize = INVITE_LEN - HYBRID_SIG_LEN;
/// The most entries one `GET_ENTRIES` asks for.
pub const MAX_COUNT: u16 = 64;
/// A notice with one approval, and with two (§7).
pub const NOTICE_LENS: [usize; 2] = [165, 263];
/// The longest pass: 32 targets (§10).
pub const MAX_PASS: usize = 2 + 32 + 8 + 8 + 32 + 16 + 4 + 1 + 32 * 16 + HEARTBEAT_LEN + 2 * 65;
/// The shortest: one target.
pub const MIN_PASS: usize = MAX_PASS - 31 * 16;

/// One control frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    /// `0x10`.
    Head {
        /// The sender's head's epoch.
        epoch: u64,
        /// Its head.
        head: [u8; 32],
        /// Its last re-root's id; entry 0's if none.
        reroot: [u8; 32],
        /// Its `est`.
        est: u64,
        /// Its `top`.
        top: u64,
        /// Whether it is frozen.
        frozen: bool,
    },
    /// `0x11`.
    GetEntries {
        /// The next entries on the responder's chain at this epoch or above.
        from_epoch: u64,
        /// How many, at most 64.
        count: u16,
        /// Zeros, or one `entry_id` wanted by name.
        want: [u8; 32],
    },
    /// `0x12`: one signed entry of at most 196,608 bytes.
    Entry(Vec<u8>),
    /// `0x26`: in place of `ENTRY` for a larger one.
    EntryBig {
        /// Its id.
        entry_id: [u8; 32],
        /// Its length: above 196,608, at most 16,777,216.
        length: u32,
    },
    /// `0x27`, kind 0.
    GetPart {
        /// Of which entry.
        entry_id: [u8; 32],
        /// At which offset, a multiple of 32,768.
        offset: u32,
    },
    /// `0x27`, kind 1.
    EntryPart {
        /// Of which entry.
        entry_id: [u8; 32],
        /// At which offset.
        offset: u32,
        /// 1 to 32,768 bytes (fewer than 32,768 only in the last).
        data: Vec<u8>,
    },
    /// `0x28`: hub → the member that sent the `INVITE` or the `INVITE_END`.
    InviteResult {
        /// Which invite.
        invite_id: [u8; 8],
        /// 0 held, 1 to 6 why not; to an `INVITE_END`: 1, 7 ended by its issuer, 8 the
        /// hub holds no unbound invite with this id (draft 66).
        code: u8,
    },
    /// `0x2C`: issuer → hub, on their member session: ends a live invite that is not
    /// yet bound (§9.1 "Withdrawing", draft 66).
    InviteEnd {
        /// Which invite.
        invite_id: [u8; 8],
    },
    /// `0x29`: an invite's bytes 0..234, to the signer.
    InviteSign(Vec<u8>),
    /// `0x2A`: the signer's answer.
    InviteSigned {
        /// Which invite.
        invite_id: [u8; 8],
        /// 0 co-signed, 1 to 6 why not.
        code: u8,
        /// For code 0, the whole invite (3,607 bytes); otherwise nothing.
        invite: Option<Vec<u8>>,
    },
    /// `0x13`: one heartbeat.
    Heartbeat(Vec<u8>),
    /// `0x14`: two signed entries.
    ForkProof(Vec<u8>, Vec<u8>),
    /// `0x15`: one notice.
    Suspension(Vec<u8>),
    /// `0x16`: one pass.
    Pass(Vec<u8>),
    /// `0x17`: a body with its approvals or its device signature.
    Submit(Vec<u8>),
    /// `0x18`.
    SubmitResult {
        /// The submitted body's id.
        entry_id: [u8; 32],
        /// 0 accepted, 1 to 4 and 7 to 9 why not (5 and 6 are reserved).
        code: u8,
    },
    /// `0x19`: a signed invite and its `join_psk`.
    Invite {
        /// The invite, 3,607 bytes.
        invite: Vec<u8>,
        /// Its `join_psk`.
        join_psk: [u8; 32],
    },
    /// `0x1A`: a signer's objection (§5.4).
    Objection(Vec<u8>),
    /// `0x1A`: a veto (§4.3). The first byte of the body tells the two apart.
    Veto(Vec<u8>),
    /// `0x25`: asks for what the responder holds (§4.3, §8.1).
    GetHeld {
        /// A value the asker has not sent on that session before.
        nonce: [u8; 8],
    },
    /// `0x2B`: the last frame of the answer to a `GET_HELD`, naming what it carried.
    HeldEnd {
        /// The asker's nonce.
        nonce: [u8; 8],
        /// The `entry_id` of the responder's last re-root (of entry 0 if none).
        base: [u8; 32],
        /// The keys vetoed in force at the responder: at most 6 key records.
        vetoes: Vec<[u8; 34]>,
        /// The keys objected at the responder (§5.4): at most 6 key records.
        objected: Vec<[u8; 34]>,
        /// The re-roots it holds: at most 6.
        held: Vec<[u8; 32]>,
    },
    /// `0x1B`: hub → the invite's issuer.
    JoinWaiting {
        /// Which invite.
        invite_id: [u8; 8],
        /// The `J_HELLO` body as the hub received it.
        hello: Vec<u8>,
        /// The address the join came from (an IPv4 address as `::ffff:a.b.c.d`).
        addr: [u8; 16],
        /// And the port.
        port: u16,
    },
    /// `0x1C`: issuer → hub.
    JoinNonce {
        /// Which invite.
        invite_id: [u8; 8],
        /// The issuer's fresh nonce.
        n_a: [u8; 32],
        /// The issuer's head.
        head: [u8; 32],
    },
    /// `0x1D`: hub → issuer.
    JoinReveal {
        /// Which invite.
        invite_id: [u8; 8],
        /// The joiner's nonce, opened.
        n_j: [u8; 32],
    },
    /// `0x1E`: issuer → hub.
    JoinDecision {
        /// Which invite.
        invite_id: [u8; 8],
        /// Yes or no.
        yes: bool,
    },
    /// `0x1F`, kind 0: the signer asks a hub for its time report.
    TimeAsk,
    /// `0x1F`, kind 1: the hub's report.
    TimeReport {
        /// The heartbeat with the highest `issued` the hub holds.
        heartbeat: Vec<u8>,
        /// The hub's own `est`.
        est: u64,
    },
    /// `0x20`: the proposed record (3,279 bytes), the commit, and the device signature.
    JHello(Vec<u8>),
    /// `0x21`.
    JNonce {
        /// The issuer's nonce.
        n_a: [u8; 32],
        /// The issuer's head.
        head: [u8; 32],
        /// The invite's name.
        name: [u8; 32],
        /// Its role.
        role: u8,
        /// Its addresses.
        v4: [u8; 4],
        /// See `v4`.
        v6: [u8; 16],
        /// The hub's own hub record (3,249 bytes).
        hub: Vec<u8>,
    },
    /// `0x22`: the joiner's nonce, opened.
    JReveal([u8; 32]),
    /// `0x23`: the epoch of the add entry.
    JDone(u64),
    /// `0x24`: 1 the issuer refused, 2 the invite ended, 3 the record is malformed,
    /// 4 not this invite.
    JRefused(u8),
}

/// The length of a `J_HELLO` body.
pub const J_HELLO_LEN: usize = MEMBER_LEN + 32 + HYBRID_SIG_LEN;

/// The kind of session a frame arrives on or is sent on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Session {
    /// A normal member session.
    Normal,
    /// A restricted session (K5P §8.5): no pair key yet.
    Restricted,
    /// A control-only session: the lease does not hold.
    ControlOnly,
    /// A join session before the hub has sent `J_DONE`.
    Join,
    /// A join session after `J_DONE`.
    JoinDone,
    /// A hub's control-only session with a member that is suspended there (§7).
    Door,
}

/// Whether a frame of this `ctype` may travel on this kind of session, in either
/// direction (§8.1's last column, §7's door, §9.2). At the door the direction matters
/// too (`GET_PART` from the member, `ENTRY_PART` from the hub): that is the caller's.
pub fn carried_on(ctype: u8, session: Session) -> bool {
    // The roster frames: self-authenticating, so allowed before a pair key exists and
    // after a lease has run out.
    let roster = matches!(
        ctype,
        0x10 | 0x11 | 0x12 | 0x13 | 0x14 | 0x15 | 0x1A | 0x25 | 0x26 | 0x27 | 0x2B
    );
    match session {
        Session::Normal => !(0x20..=0x24).contains(&ctype) && Frame::known(ctype),
        Session::Restricted => roster,
        Session::ControlOnly => roster || ctype == 0x16,
        Session::Join => (0x20..=0x24).contains(&ctype),
        Session::JoinDone => {
            (0x20..=0x24).contains(&ctype) || matches!(ctype, 0x11 | 0x12 | 0x13 | 0x26 | 0x27)
        }
        Session::Door => matches!(ctype, 0x10 | 0x12 | 0x15 | 0x1A | 0x25 | 0x26 | 0x27 | 0x2B),
    }
}

/// The most keys a `HELD_END` names as vetoed (§4.3: the admin list holds 6 keys).
pub const MAX_NAMED_VETOES: u8 = 6;
/// The most keys a `HELD_END` names as objected (§5.4: the admin list holds 6 keys).
pub const MAX_NAMED_OBJECTED: u8 = 6;
/// The most held re-roots a `HELD_END` names (§4.3: one for each approving key).
pub const MAX_NAMED_HELD: u8 = 6;

fn exact(bytes: &[u8], len: usize) -> Result<Vec<u8>, Malformed> {
    if bytes.len() < len {
        return Err(Malformed::Short);
    }
    if bytes.len() > len {
        return Err(Malformed::Trailing);
    }
    Ok(bytes.to_vec())
}

fn bit(byte: u8) -> Result<bool, Malformed> {
    match byte {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Malformed::Reserved),
    }
}

impl Frame {
    /// Whether this `ctype` is one of this file's.
    pub fn known(ctype: u8) -> bool {
        matches!(ctype, 0x10..=0x2C)
    }

    /// Its `ctype`.
    pub fn ctype(&self) -> u8 {
        match self {
            Frame::Head { .. } => 0x10,
            Frame::GetEntries { .. } => 0x11,
            Frame::Entry(_) => 0x12,
            Frame::Heartbeat(_) => 0x13,
            Frame::ForkProof(..) => 0x14,
            Frame::Suspension(_) => 0x15,
            Frame::Pass(_) => 0x16,
            Frame::Submit(_) => 0x17,
            Frame::SubmitResult { .. } => 0x18,
            Frame::Invite { .. } => 0x19,
            Frame::Objection(_) | Frame::Veto(_) => 0x1A,
            Frame::JoinWaiting { .. } => 0x1B,
            Frame::JoinNonce { .. } => 0x1C,
            Frame::JoinReveal { .. } => 0x1D,
            Frame::JoinDecision { .. } => 0x1E,
            Frame::TimeAsk | Frame::TimeReport { .. } => 0x1F,
            Frame::JHello(_) => 0x20,
            Frame::JNonce { .. } => 0x21,
            Frame::JReveal(_) => 0x22,
            Frame::JDone(_) => 0x23,
            Frame::JRefused(_) => 0x24,
            Frame::GetHeld { .. } => 0x25,
            Frame::HeldEnd { .. } => 0x2B,
            Frame::EntryBig { .. } => 0x26,
            Frame::GetPart { .. } | Frame::EntryPart { .. } => 0x27,
            Frame::InviteResult { .. } => 0x28,
            Frame::InviteEnd { .. } => 0x2C,
            Frame::InviteSign(_) => 0x29,
            Frame::InviteSigned { .. } => 0x2A,
        }
    }

    /// Takes a frame's body apart, exactly, by its `ctype`.
    pub fn decode(ctype: u8, body: &[u8]) -> Result<Frame, Malformed> {
        let mut c = Cursor::new(body);
        let frame = match ctype {
            0x10 => Frame::Head {
                epoch: c.u64()?,
                head: c.array()?,
                reroot: c.array()?,
                est: c.u64()?,
                top: c.u64()?,
                frozen: bit(c.u8()?)?,
            },
            0x11 => {
                let (from_epoch, count, want) = (c.u64()?, c.u16()?, c.array()?);
                if count > MAX_COUNT {
                    return Err(Malformed::Count);
                }
                Frame::GetEntries {
                    from_epoch,
                    count,
                    want,
                }
            }
            0x12 | 0x17 => {
                if body.is_empty() {
                    return Err(Malformed::Short);
                }
                if body.len() > MAX_ENTRY {
                    return Err(Malformed::Trailing);
                }
                return Ok(if ctype == 0x12 {
                    Frame::Entry(body.to_vec())
                } else {
                    Frame::Submit(body.to_vec())
                });
            }
            0x13 => return Ok(Frame::Heartbeat(exact(body, HEARTBEAT_LEN)?)),
            0x14 => {
                let mut halves = Vec::with_capacity(2);
                for _ in 0..2 {
                    let len = c.u32()? as usize;
                    if len == 0 || len > MAX_ENTRY {
                        return Err(Malformed::Count);
                    }
                    halves.push(c.take(len)?.to_vec());
                }
                let second = halves.pop().expect("two were read");
                Frame::ForkProof(halves.pop().expect("two were read"), second)
            }
            0x15 => {
                if !NOTICE_LENS.contains(&body.len()) {
                    return Err(Malformed::Count);
                }
                return Ok(Frame::Suspension(body.to_vec()));
            }
            0x16 => {
                // 1 to 32 targets of 16 bytes each.
                if body.len() < MIN_PASS {
                    return Err(Malformed::Short);
                }
                if body.len() > MAX_PASS || !(body.len() - MIN_PASS).is_multiple_of(16) {
                    return Err(Malformed::Count);
                }
                return Ok(Frame::Pass(body.to_vec()));
            }
            0x18 => {
                // A code the row does not list is a refusal, not a malformed frame
                // (§8.1, draft 67): whoever asked is told no.
                let (entry_id, code) = (c.array()?, c.u8()?);
                Frame::SubmitResult { entry_id, code }
            }
            0x19 => Frame::Invite {
                invite: c.take(INVITE_LEN)?.to_vec(),
                join_psk: c.array()?,
            },
            0x1A => {
                return Ok(match body.first() {
                    Some(0x14) => Frame::Objection(exact(body, OBJECTION_LEN)?),
                    Some(0x17) => Frame::Veto(exact(body, VETO_LEN)?),
                    Some(_) => return Err(Malformed::Type),
                    None => return Err(Malformed::Short),
                });
            }
            0x1B => Frame::JoinWaiting {
                invite_id: c.array()?,
                hello: c.take(J_HELLO_LEN)?.to_vec(),
                addr: c.array()?,
                port: c.u16()?,
            },
            0x1C => Frame::JoinNonce {
                invite_id: c.array()?,
                n_a: c.array()?,
                head: c.array()?,
            },
            0x1D => Frame::JoinReveal {
                invite_id: c.array()?,
                n_j: c.array()?,
            },
            0x1E => Frame::JoinDecision {
                invite_id: c.array()?,
                yes: bit(c.u8()?)?,
            },
            0x1F => match c.u8()? {
                0 => Frame::TimeAsk,
                1 => Frame::TimeReport {
                    heartbeat: c.take(HEARTBEAT_LEN)?.to_vec(),
                    est: c.u64()?,
                },
                _ => return Err(Malformed::Type),
            },
            0x20 => return Ok(Frame::JHello(exact(body, J_HELLO_LEN)?)),
            0x21 => Frame::JNonce {
                n_a: c.array()?,
                head: c.array()?,
                name: c.array()?,
                role: c.u8()?,
                v4: c.array()?,
                v6: c.array()?,
                hub: c.take(HUB_LEN)?.to_vec(),
            },
            0x22 => Frame::JReveal(c.array()?),
            0x23 => Frame::JDone(c.u64()?),
            0x24 => {
                // Any code refuses (§8.1, draft 67).
                Frame::JRefused(c.u8()?)
            }
            0x25 => Frame::GetHeld { nonce: c.array()? },
            0x2B => {
                let (nonce, base) = (c.array()?, c.array()?);
                // Each list: a count of at most its limit, then that many.
                let mut keys = |most: u8| -> Result<Vec<[u8; 34]>, Malformed> {
                    let count = c.u8()?;
                    if count > most {
                        return Err(Malformed::Count);
                    }
                    (0..count).map(|_| c.array()).collect()
                };
                let vetoes = keys(MAX_NAMED_VETOES)?;
                let objected = keys(MAX_NAMED_OBJECTED)?;
                let count = c.u8()?;
                if count > MAX_NAMED_HELD {
                    return Err(Malformed::Count);
                }
                let held = (0..count)
                    .map(|_| c.array())
                    .collect::<Result<Vec<[u8; 32]>, Malformed>>()?;
                Frame::HeldEnd {
                    nonce,
                    base,
                    vetoes,
                    objected,
                    held,
                }
            }
            0x26 => {
                let (entry_id, length) = (c.array()?, c.u32()?);
                if length as usize <= MAX_ENTRY || length as usize > MAX_BIG_ENTRY {
                    return Err(Malformed::Count);
                }
                Frame::EntryBig { entry_id, length }
            }
            0x27 => {
                let (kind, entry_id, offset) = (c.u8()?, c.array()?, c.u32()?);
                if !(offset as usize).is_multiple_of(SEGMENT) || offset as usize >= MAX_BIG_ENTRY {
                    return Err(Malformed::Count);
                }
                match kind {
                    0 => Frame::GetPart { entry_id, offset },
                    1 => {
                        let data = &body[37..];
                        if data.is_empty() {
                            return Err(Malformed::Short);
                        }
                        if data.len() > SEGMENT {
                            return Err(Malformed::Trailing);
                        }
                        return Ok(Frame::EntryPart {
                            entry_id,
                            offset,
                            data: data.to_vec(),
                        });
                    }
                    _ => return Err(Malformed::Type),
                }
            }
            0x28 => {
                // 0 held; any other code refuses, listed or not (§8.1, draft 67).
                let (invite_id, code) = (c.array()?, c.u8()?);
                Frame::InviteResult { invite_id, code }
            }
            0x2C => Frame::InviteEnd {
                invite_id: c.array()?,
            },
            0x29 => return Ok(Frame::InviteSign(exact(body, INVITE_APPROVED_LEN)?)),
            0x2A => {
                let (invite_id, code) = (c.array()?, c.u8()?);
                let invite = match code {
                    0 => Some(c.take(INVITE_LEN)?.to_vec()),
                    // Any other code refuses, listed or not, and carries no invite
                    // (§8.1, draft 67).
                    _ => None,
                };
                Frame::InviteSigned {
                    invite_id,
                    code,
                    invite,
                }
            }
            _ => return Err(Malformed::Type),
        };
        c.end()?;
        Ok(frame)
    }

    /// The frame's `ctype` and body.
    pub fn encode(&self) -> (u8, Vec<u8>) {
        let mut out = Vec::new();
        match self {
            Frame::Head {
                epoch,
                head,
                reroot,
                est,
                top,
                frozen,
            } => {
                out.extend_from_slice(&epoch.to_le_bytes());
                out.extend_from_slice(head);
                out.extend_from_slice(reroot);
                out.extend_from_slice(&est.to_le_bytes());
                out.extend_from_slice(&top.to_le_bytes());
                out.push(u8::from(*frozen));
            }
            Frame::GetEntries {
                from_epoch,
                count,
                want,
            } => {
                out.extend_from_slice(&from_epoch.to_le_bytes());
                out.extend_from_slice(&count.to_le_bytes());
                out.extend_from_slice(want);
            }
            Frame::Entry(bytes)
            | Frame::Heartbeat(bytes)
            | Frame::Suspension(bytes)
            | Frame::Pass(bytes)
            | Frame::Submit(bytes)
            | Frame::Objection(bytes)
            | Frame::Veto(bytes)
            | Frame::JHello(bytes)
            | Frame::InviteSign(bytes) => out.extend_from_slice(bytes),
            Frame::ForkProof(one, two) => {
                for half in [one, two] {
                    out.extend_from_slice(&(half.len() as u32).to_le_bytes());
                    out.extend_from_slice(half);
                }
            }
            Frame::SubmitResult { entry_id, code } => {
                out.extend_from_slice(entry_id);
                out.push(*code);
            }
            Frame::Invite { invite, join_psk } => {
                out.extend_from_slice(invite);
                out.extend_from_slice(join_psk);
            }
            Frame::TimeAsk => out.push(0),
            Frame::TimeReport { heartbeat, est } => {
                out.push(1);
                out.extend_from_slice(heartbeat);
                out.extend_from_slice(&est.to_le_bytes());
            }
            Frame::JoinWaiting {
                invite_id,
                hello,
                addr,
                port,
            } => {
                out.extend_from_slice(invite_id);
                out.extend_from_slice(hello);
                out.extend_from_slice(addr);
                out.extend_from_slice(&port.to_le_bytes());
            }
            Frame::JoinNonce {
                invite_id,
                n_a,
                head,
            } => {
                out.extend_from_slice(invite_id);
                out.extend_from_slice(n_a);
                out.extend_from_slice(head);
            }
            Frame::JoinReveal { invite_id, n_j } => {
                out.extend_from_slice(invite_id);
                out.extend_from_slice(n_j);
            }
            Frame::JoinDecision { invite_id, yes } => {
                out.extend_from_slice(invite_id);
                out.push(u8::from(*yes));
            }
            Frame::JNonce {
                n_a,
                head,
                name,
                role,
                v4,
                v6,
                hub,
            } => {
                out.extend_from_slice(n_a);
                out.extend_from_slice(head);
                out.extend_from_slice(name);
                out.push(*role);
                out.extend_from_slice(v4);
                out.extend_from_slice(v6);
                out.extend_from_slice(hub);
            }
            Frame::JReveal(n_j) => out.extend_from_slice(n_j),
            Frame::JDone(epoch) => out.extend_from_slice(&epoch.to_le_bytes()),
            Frame::JRefused(code) => out.push(*code),
            Frame::EntryBig { entry_id, length } => {
                out.extend_from_slice(entry_id);
                out.extend_from_slice(&length.to_le_bytes());
            }
            Frame::GetPart { entry_id, offset } => {
                out.push(0);
                out.extend_from_slice(entry_id);
                out.extend_from_slice(&offset.to_le_bytes());
            }
            Frame::EntryPart {
                entry_id,
                offset,
                data,
            } => {
                out.push(1);
                out.extend_from_slice(entry_id);
                out.extend_from_slice(&offset.to_le_bytes());
                out.extend_from_slice(data);
            }
            Frame::InviteResult { invite_id, code } => {
                out.extend_from_slice(invite_id);
                out.push(*code);
            }
            Frame::InviteEnd { invite_id } => out.extend_from_slice(invite_id),
            Frame::GetHeld { nonce } => out.extend_from_slice(nonce),
            Frame::HeldEnd {
                nonce,
                base,
                vetoes,
                objected,
                held,
            } => {
                out.extend_from_slice(nonce);
                out.extend_from_slice(base);
                for keys in [vetoes, objected] {
                    out.push(keys.len() as u8);
                    for key in keys {
                        out.extend_from_slice(key);
                    }
                }
                out.push(held.len() as u8);
                for id in held {
                    out.extend_from_slice(id);
                }
            }
            Frame::InviteSigned {
                invite_id,
                code,
                invite,
            } => {
                out.extend_from_slice(invite_id);
                out.push(*code);
                if let Some(invite) = invite {
                    out.extend_from_slice(invite);
                }
            }
        }
        (self.ctype(), out)
    }
}
