//! The log's entries (§2): the body, the signed entry around it, and the change a body
//! carries (§2.3, §4.3), as bytes. What a machine then does with an entry (§2.4, §4.3)
//! is not here.

use k5p_crypto::{KEM_EK_LEN, Provider};

use crate::sig::{
    BadSignature, HYBRID_SIG_LEN, TOKEN_SIG_LEN, hybrid_verify, token_digest, token_verify,
};
use crate::state::{
    Cursor, HUB_LEN, Hub, HybridPublic, KEY_RECORD_LEN, MAX_RULES, MEMBER_LEN, Malformed, Member,
    Rule, State,
};

/// No epoch and no time value is this or more (§1, §2.1).
pub const TIME_LIMIT: u64 = 1 << 62;
/// A re-root's `time` is below this (§1): 2^61 − 604,800.
pub const REROOT_TIME_LIMIT: u64 = (1 << 61) - 604_800;
/// The most approvals a signed entry carries (§2.1).
pub const MAX_APPROVALS: usize = 6;
/// `change_type` of a re-root.
pub const CHANGE_REROOT: u8 = 0x0D;

/// §2.1: an entry body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Body {
    /// The network: the `entry_id` of entry 0 (zeros in entry 0 itself).
    pub network_id: [u8; 32],
    /// The entry's epoch, below 2^62.
    pub epoch: u64,
    /// The parent's `entry_id` (zeros in entry 0).
    pub prev: [u8; 32],
    /// What kind of change (§2.3).
    pub change_type: u8,
    /// The change's bytes, as they are.
    pub change: Vec<u8>,
    /// The hash of the state after the change.
    pub state_hash: [u8; 32],
}

impl Body {
    /// Reads a body from the front of `c`.
    pub(crate) fn read(c: &mut Cursor<'_>) -> Result<Body, Malformed> {
        if c.u8()? != 0x01 || c.u8()? != 1 {
            return Err(Malformed::Type);
        }
        let network_id = c.array()?;
        let epoch = c.u64()?;
        if epoch >= TIME_LIMIT {
            return Err(Malformed::Time);
        }
        let prev = c.array()?;
        let change_type = c.u8()?;
        // The length is believed only as far as the bytes go: `take` refuses the rest.
        let change_len = c.u32()? as usize;
        let change = c.take(change_len)?.to_vec();
        Ok(Body {
            network_id,
            epoch,
            prev,
            change_type,
            change,
            state_hash: c.array()?,
        })
    }

    /// Takes a body's bytes apart, exactly.
    pub fn decode(bytes: &[u8]) -> Result<Body, Malformed> {
        let mut c = Cursor::new(bytes);
        let body = Self::read(&mut c)?;
        c.end()?;
        Ok(body)
    }

    /// The body's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(111 + self.change.len());
        out.extend_from_slice(&[0x01, 1]);
        out.extend_from_slice(&self.network_id);
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.prev);
        out.push(self.change_type);
        // A change is never 4 GiB: a state's own limits keep it far below.
        out.extend_from_slice(&(self.change.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.change);
        out.extend_from_slice(&self.state_hash);
        out
    }

    /// `entry_id = HASH("k5r entry" ‖ body)`.
    pub fn entry_id<P: Provider>(&self, p: &P) -> [u8; 32] {
        p.hash(&[b"k5r entry", &self.encode()])
    }

    /// The label a token's approval of this body is made under: `"k5r reroot"` for a
    /// re-root (§4.3), `"k5r approve"` for every other entry (§2.2).
    pub fn approval_label(&self) -> &'static [u8] {
        if self.change_type == CHANGE_REROOT {
            b"k5r reroot"
        } else {
            b"k5r approve"
        }
    }

    /// What a token signs to approve this body.
    pub fn approval_digest<P: Provider>(&self, p: &P) -> [u8; 32] {
        token_digest(p, self.approval_label(), &self.encode())
    }

    /// The change this body carries, taken apart and judged for shape.
    pub fn change<P: Provider>(&self, p: &P) -> Result<Change, Malformed> {
        Change::decode(p, self.change_type, &self.change)
    }
}

/// The most vetoes a re-root carries: one for each key of an admin list (§4.3).
pub const MAX_CARRIED_VETOES: usize = 6;

/// One veto a re-root's change lists (§4.3, draft 46): in force at every machine that
/// applies the re-root, whether or not it ever held the veto object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CarriedVeto {
    /// The key record whose held re-roots are refused.
    pub vetoed: [u8; KEY_RECORD_LEN],
    /// The token that vetoed it.
    pub by: [u8; KEY_RECORD_LEN],
}

/// §2.3: the change of an entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// `0x00`, birth: the full state.
    Birth(Box<State>),
    /// `0x01`, add a member.
    AddMember(Box<Member>),
    /// `0x02`, remove a member or hub.
    Remove([u8; 16]),
    /// `0x03`, binding: new static keys for one member or hub.
    Binding {
        /// Whose keys.
        peer_id: [u8; 16],
        /// The binding's counter.
        counter: u64,
        /// The new static key.
        s: [u8; 32],
        /// The new KEM key.
        ek_s: Box<[u8; KEM_EK_LEN]>,
        /// The suites the machine offers.
        suites: u8,
    },
    /// `0x04`, replace a member's device signing key: the old `peer_id`, the new record.
    ReplaceMemberKey([u8; 16], Box<Member>),
    /// `0x04`, replace a hub's device signing key.
    ReplaceHubKey([u8; 16], Box<Hub>),
    /// `0x05`, add or change a hub.
    SetHub(Box<Hub>),
    /// `0x06`, set access rules: the whole policy block.
    SetRules(Vec<Rule>),
    /// `0x07`, set leases.
    SetLeases([u32; 6]),
    /// `0x08`, reinstate: 1 to 16 notice ids.
    Reinstate(Vec<[u8; 8]>),
    /// `0x0D`, re-root (§4.3).
    Reroot {
        /// Bit 0 of `flags`: lower (§6.5).
        lower: bool,
        /// §6.5's time, below 2^61 − 604,800.
        time: u64,
        /// The epoch of the last re-root below this one; taken as given.
        base_epoch: u64,
        /// The vetoes that stay in force across this re-root, in ascending order of
        /// the vetoed key: at most [`MAX_CARRIED_VETOES`].
        vetoes: Vec<CarriedVeto>,
        /// The full state.
        state: Box<State>,
    },
}

impl Change {
    /// Takes a change's bytes apart, exactly, by its type. A state inside it (birth,
    /// re-root) must be well formed.
    pub fn decode<P: Provider>(p: &P, change_type: u8, bytes: &[u8]) -> Result<Change, Malformed> {
        let mut c = Cursor::new(bytes);
        let change = match change_type {
            0x00 => Change::Birth(Box::new(State::read(&mut c)?)),
            0x01 => Change::AddMember(Box::new(Member::read(&mut c)?)),
            0x02 => Change::Remove(c.array()?),
            0x03 => Change::Binding {
                peer_id: c.array()?,
                counter: c.u64()?,
                s: c.array()?,
                ek_s: c.boxed()?,
                suites: c.u8()?,
            },
            // The two records differ in length, and that is all that tells them apart.
            0x04 if bytes.len() == 16 + MEMBER_LEN => {
                Change::ReplaceMemberKey(c.array()?, Box::new(Member::read(&mut c)?))
            }
            0x04 if bytes.len() == 16 + HUB_LEN => {
                Change::ReplaceHubKey(c.array()?, Box::new(Hub::read(&mut c)?))
            }
            0x04 => return Err(Malformed::Short),
            0x05 => Change::SetHub(Box::new(Hub::read(&mut c)?)),
            0x06 => {
                let n = usize::from(c.u16()?);
                if n > MAX_RULES {
                    return Err(Malformed::Count);
                }
                let mut rules = Vec::with_capacity(n);
                for _ in 0..n {
                    rules.push(Rule::read(&mut c)?);
                }
                // The length is judged before any rule's content: bytes of another
                // kind are "cut short", whatever their first rule looks like.
                c.end()?;
                if !rules.iter().all(Rule::well_formed) {
                    return Err(Malformed::Rule);
                }
                Change::SetRules(rules)
            }
            0x07 => {
                let mut leases = [0u32; 6];
                for lease in &mut leases {
                    *lease = c.u32()?;
                }
                Change::SetLeases(leases)
            }
            0x08 => {
                let n = usize::from(c.u8()?);
                if !(1..=16).contains(&n) {
                    return Err(Malformed::Count);
                }
                let mut ids = Vec::with_capacity(n);
                for _ in 0..n {
                    ids.push(c.array()?);
                }
                Change::Reinstate(ids)
            }
            CHANGE_REROOT => {
                let flags = c.u8()?;
                if flags & !1 != 0 {
                    return Err(Malformed::Reserved);
                }
                let time = c.u64()?;
                if time >= REROOT_TIME_LIMIT {
                    return Err(Malformed::Time);
                }
                let base_epoch = c.u64()?;
                let n = usize::from(c.u8()?);
                if n > MAX_CARRIED_VETOES {
                    return Err(Malformed::Count);
                }
                let mut vetoes: Vec<CarriedVeto> = Vec::with_capacity(n);
                for _ in 0..n {
                    let veto = CarriedVeto {
                        vetoed: c.array()?,
                        by: c.array()?,
                    };
                    if vetoes.last().is_some_and(|last| last.vetoed >= veto.vetoed) {
                        return Err(Malformed::Order);
                    }
                    vetoes.push(veto);
                }
                let state = State::read(&mut c)?;
                // Each pair: `by` is a token and not the vetoed key, and both are keys
                // of the re-root's own admin list.
                for veto in &vetoes {
                    if !matches!(veto.by[0], 1 | 2)
                        || veto.by == veto.vetoed
                        || !state.admin.contains(&veto.by)
                        || !state.admin.contains(&veto.vetoed)
                    {
                        return Err(Malformed::CarriedVeto);
                    }
                }
                Change::Reroot {
                    lower: flags == 1,
                    time,
                    base_epoch,
                    vetoes,
                    state: Box::new(state),
                }
            }
            _ => return Err(Malformed::Type),
        };
        c.end()?;
        if let Change::Birth(state) | Change::Reroot { state, .. } = &change {
            state.well_formed(p)?;
        }
        Ok(change)
    }

    /// The `change_type` and the change's bytes.
    pub fn encode(&self) -> (u8, Vec<u8>) {
        let mut out = Vec::new();
        let change_type = match self {
            Change::Birth(state) => {
                out = state.encode();
                0x00
            }
            Change::AddMember(member) => {
                member.put(&mut out);
                0x01
            }
            Change::Remove(peer_id) => {
                out.extend_from_slice(peer_id);
                0x02
            }
            Change::Binding {
                peer_id,
                counter,
                s,
                ek_s,
                suites,
            } => {
                out.extend_from_slice(peer_id);
                out.extend_from_slice(&counter.to_le_bytes());
                out.extend_from_slice(s);
                out.extend_from_slice(&ek_s[..]);
                out.push(*suites);
                0x03
            }
            Change::ReplaceMemberKey(old, member) => {
                out.extend_from_slice(old);
                member.put(&mut out);
                0x04
            }
            Change::ReplaceHubKey(old, hub) => {
                out.extend_from_slice(old);
                hub.put(&mut out);
                0x04
            }
            Change::SetHub(hub) => {
                hub.put(&mut out);
                0x05
            }
            Change::SetRules(rules) => {
                out.extend_from_slice(&(rules.len() as u16).to_le_bytes());
                for rule in rules {
                    rule.put(&mut out);
                }
                0x06
            }
            Change::SetLeases(leases) => {
                for lease in leases {
                    out.extend_from_slice(&lease.to_le_bytes());
                }
                0x07
            }
            Change::Reinstate(ids) => {
                out.push(ids.len() as u8);
                for id in ids {
                    out.extend_from_slice(id);
                }
                0x08
            }
            Change::Reroot {
                lower,
                time,
                base_epoch,
                vetoes,
                state,
            } => {
                out.push(u8::from(*lower));
                out.extend_from_slice(&time.to_le_bytes());
                out.extend_from_slice(&base_epoch.to_le_bytes());
                // The count is one byte: a list longer than 255 cannot be written, and
                // one longer than six does not decode.
                out.push(u8::try_from(vetoes.len()).expect("at most 255 pairs"));
                for veto in vetoes {
                    out.extend_from_slice(&veto.vetoed);
                    out.extend_from_slice(&veto.by);
                }
                out.extend_from_slice(&state.encode());
                CHANGE_REROOT
            }
        };
        (change_type, out)
    }
}

/// §1: one approval. An ordinary entry names the token by its place in the admin list
/// (65 bytes); a re-root carries the key record itself (98 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Approval {
    /// `key_index[1]`, `sig[64]`.
    Indexed(u8, [u8; TOKEN_SIG_LEN]),
    /// The key record `[34]`, `sig[64]`.
    Keyed([u8; KEY_RECORD_LEN], [u8; TOKEN_SIG_LEN]),
}

/// §2.1: a stored or transmitted signed entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedEntry {
    /// The body.
    pub body: Body,
    /// The approvals: by different keys, in ascending order of `key_index` (or, for a
    /// re-root, of key record).
    pub approvals: Vec<Approval>,
    /// A machine's own signature on a binding change.
    pub device_sig: Option<Box<[u8; HYBRID_SIG_LEN]>>,
    /// The co-signature by the active signer key.
    pub cosign: Option<Box<[u8; HYBRID_SIG_LEN]>>,
}

fn optional_sig(c: &mut Cursor<'_>) -> Result<Option<Box<[u8; HYBRID_SIG_LEN]>>, Malformed> {
    match c.u8()? {
        0 => Ok(None),
        1 => Ok(Some(c.boxed()?)),
        _ => Err(Malformed::Reserved),
    }
}

fn put_optional_sig(out: &mut Vec<u8>, sig: &Option<Box<[u8; HYBRID_SIG_LEN]>>) {
    match sig {
        None => out.push(0),
        Some(sig) => {
            out.push(1);
            out.extend_from_slice(&sig[..]);
        }
    }
}

impl SignedEntry {
    /// Takes a signed entry's bytes apart, exactly. More than six approvals are refused
    /// before any record is read; approvals out of order or by one key twice are
    /// malformed.
    pub fn decode(bytes: &[u8]) -> Result<SignedEntry, Malformed> {
        let mut c = Cursor::new(bytes);
        let body = Body::read(&mut c)?;
        let n = usize::from(c.u8()?);
        if n > MAX_APPROVALS {
            return Err(Malformed::Count);
        }
        let mut approvals = Vec::with_capacity(n);
        for _ in 0..n {
            approvals.push(if body.change_type == CHANGE_REROOT {
                Approval::Keyed(c.array()?, c.array()?)
            } else {
                Approval::Indexed(c.u8()?, c.array()?)
            });
        }
        let ascending = approvals.windows(2).all(|pair| match (&pair[0], &pair[1]) {
            (Approval::Indexed(a, _), Approval::Indexed(b, _)) => a < b,
            (Approval::Keyed(a, _), Approval::Keyed(b, _)) => a < b,
            _ => false,
        });
        if !ascending {
            return Err(Malformed::Order);
        }
        let device_sig = optional_sig(&mut c)?;
        let cosign = optional_sig(&mut c)?;
        c.end()?;
        Ok(SignedEntry {
            body,
            approvals,
            device_sig,
            cosign,
        })
    }

    /// `n_approvals ‖ approvals ‖ device_sig_present ‖ device_sig`.
    fn put_attested(&self, out: &mut Vec<u8>) {
        out.push(self.approvals.len() as u8);
        for approval in &self.approvals {
            match approval {
                Approval::Indexed(index, sig) => {
                    out.push(*index);
                    out.extend_from_slice(sig);
                }
                Approval::Keyed(record, sig) => {
                    out.extend_from_slice(record);
                    out.extend_from_slice(sig);
                }
            }
        }
        put_optional_sig(out, &self.device_sig);
    }

    /// The signed entry's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.cosign_object();
        put_optional_sig(&mut out, &self.cosign);
        out
    }

    /// What the co-signature covers after its label (§2.2): the body and exactly the
    /// approvals and device signature the signer saw.
    pub fn cosign_object(&self) -> Vec<u8> {
        let mut out = self.body.encode();
        self.put_attested(&mut out);
        out
    }

    /// Every approval verifies under a token key of `admin` (for an ordinary entry, the
    /// key at its index; for a re-root, a record that is in the list). How many are
    /// needed, and of which kind, is the caller's rule.
    pub fn verify_approvals<P: Provider>(
        &self,
        p: &P,
        admin: &[[u8; KEY_RECORD_LEN]],
    ) -> Result<(), BadSignature> {
        let digest = self.body.approval_digest(p);
        for approval in &self.approvals {
            match approval {
                Approval::Indexed(index, sig) => {
                    let record = admin.get(usize::from(*index)).ok_or(BadSignature)?;
                    token_verify(record, &digest, sig)?;
                }
                Approval::Keyed(record, sig) => {
                    if !admin.contains(record) {
                        return Err(BadSignature);
                    }
                    token_verify(record, &digest, sig)?;
                }
            }
        }
        Ok(())
    }

    /// Whether `bytes`, the joined parts of a large entry, are a signed entry whose
    /// body hashes to `entry_id` (§8.1): only then is the whole treated as an `ENTRY`.
    /// The signatures are outside what `entry_id` covers and are judged after, as for
    /// any entry.
    pub fn hashes_to<P: Provider>(p: &P, bytes: &[u8], entry_id: &[u8; 32]) -> bool {
        SignedEntry::decode(bytes).is_ok_and(|entry| &entry.body.entry_id(p) == entry_id)
    }

    /// The device signature is there and verifies under `device` (§2.2).
    pub fn verify_device(&self, device: &HybridPublic) -> Result<(), BadSignature> {
        let sig = self.device_sig.as_ref().ok_or(BadSignature)?;
        hybrid_verify(device, b"k5r device", &self.body.encode(), sig)
    }

    /// The co-signature is there and verifies under `signer` (§2.2).
    pub fn verify_cosign(&self, signer: &HybridPublic) -> Result<(), BadSignature> {
        let sig = self.cosign.as_ref().ok_or(BadSignature)?;
        hybrid_verify(signer, b"k5r cosign", &self.cosign_object(), sig)
    }
}
