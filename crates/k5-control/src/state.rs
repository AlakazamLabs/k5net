//! The roster state (§3): one byte string, as a typed value. [`State::decode`] takes
//! the bytes apart and applies every "a state is malformed unless" of §3 that the bytes
//! alone decide; [`State::encode`] gives the same bytes back; [`State::hash`] is §3.7.
//!
//! What is NOT checked here, because it needs a curve: that an Ed25519 key record is a
//! canonical encoding of a point that is not of small order (§1), and that a P-256
//! record is a point on the curve. [`crate::keys`] has those, and
//! [`State::decode`] calls them.

use k5p_crypto::{KEM_EK_LEN, Provider};

/// The length of an ML-DSA-65 public key.
pub const MLDSA_PK_LEN: usize = 1952;
/// The length of a key record of the admin list.
pub const KEY_RECORD_LEN: usize = 34;
/// The length of a member record.
pub const MEMBER_LEN: usize = 3279;
/// The length of a hub record.
pub const HUB_LEN: usize = 3249;
/// The length of one access rule.
pub const RULE_LEN: usize = 39;
/// The most members a state lists.
pub const MAX_MEMBERS: usize = 4096;
/// The most hubs a state lists.
pub const MAX_HUBS: usize = 8;
/// The most access rules a state lists.
pub const MAX_RULES: usize = 1024;

const HOLD_MIN: u32 = 86_400;
const HOLD_MAX: u32 = 2_592_000;
const LEASE_MIN: u32 = 60;
const LEASE_MAX: u32 = 604_800;

/// Why a byte string is not a state (or not another object of this crate). It names
/// the rule for a log line; it is never sent to a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Malformed {
    /// The bytes end before the object does.
    Short,
    /// Bytes follow the object's end.
    Trailing,
    /// A type or version byte is not the one this object has.
    Type,
    /// A reserved byte is not zero.
    Reserved,
    /// A count is outside its limits.
    Count,
    /// A list is not in strictly ascending order, or holds something twice.
    Order,
    /// A key record's algorithm or shape is not one of §1's.
    KeyRecord,
    /// The admin list has fewer than two tokens, or more than one recovery key.
    Authority,
    /// The approval policy breaks a rule of §3.2.
    Policy,
    /// There is no standby signer key, or it equals the active one.
    Standby,
    /// A member's name, role, flags or suites are not allowed.
    Member,
    /// A member's address is outside the network's prefixes, or shared.
    Address,
    /// A `peer_id` is not the hash of its record's device keys.
    PeerId,
    /// A `peer_id` is in more than one of members, hubs and removed.
    Listed,
    /// Two records share a static key, a KEM key or a device key.
    SharedKey,
    /// A lease is outside 60 to 604,800 seconds.
    Lease,
    /// An access rule is not well formed (§3.6).
    Rule,
    /// A time value is outside its bound (§1).
    Time,
    /// A pair of a re-root's veto list breaks a rule of §4.3: `by` is not a token, or
    /// is the vetoed key, or a key is not in the re-root's own admin list.
    CarriedVeto,
}

/// §3.1: the network's prefixes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// The tunnel's IPv4 network.
    pub v4_net: [u8; 4],
    /// Its prefix length.
    pub v4_len: u8,
    /// The tunnel's IPv6 /48.
    pub v6_prefix: [u8; 6],
}

/// §3.2: the approval policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApprovalPolicy {
    /// How many tokens a routine entry needs (1 or 2).
    pub routine_need: u8,
    /// How many tokens the removal of an ordinary member needs (1 or 2).
    pub remove_need: u8,
    /// The hold of a re-root approved by one token alone; 0: not allowed.
    pub hold_one: u32,
    /// The hold of a re-root approved by one token and the recovery key; 0: not allowed.
    pub hold_with_recovery: u32,
    /// The hold of a re-root approved by the recovery key alone; 0: not allowed.
    pub hold_recovery_alone: u32,
}

/// An Ed25519 and an ML-DSA-65 public key: a signer's or a device's (§1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridPublic {
    /// The Ed25519 public key.
    pub ed: [u8; 32],
    /// The ML-DSA-65 public key.
    pub mldsa: Box<[u8; MLDSA_PK_LEN]>,
}

/// §3.3: one member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// Its `peer_id`.
    pub peer_id: [u8; 16],
    /// Its name, zero-padded.
    pub name: [u8; 32],
    /// Its role, 1 to 5.
    pub role: u8,
    /// Its tunnel IPv4 address.
    pub v4: [u8; 4],
    /// Its tunnel IPv6 address.
    pub v6: [u8; 16],
    /// Its device keys.
    pub device: HybridPublic,
    /// Its static X25519 public key.
    pub s: [u8; 32],
    /// Its static ML-KEM-768 encapsulation key.
    pub ek_s: Box<[u8; KEM_EK_LEN]>,
    /// Its binding counter.
    pub counter: u64,
    /// The suites it speaks.
    pub suites: u8,
}

/// §3.4: one hub.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hub {
    /// Its `peer_id`.
    pub peer_id: [u8; 16],
    /// Its device keys.
    pub device: HybridPublic,
    /// Its static X25519 public key.
    pub s: [u8; 32],
    /// Its static ML-KEM-768 encapsulation key.
    pub ek_s: Box<[u8; KEM_EK_LEN]>,
    /// Its binding counter.
    pub counter: u64,
    /// The suites it speaks.
    pub suites: u8,
    /// Its IPv4 address.
    pub addr4: [u8; 4],
    /// Its IPv4 port.
    pub port4: u16,
    /// Its IPv6 address.
    pub addr6: [u8; 16],
    /// Its IPv6 port.
    pub port6: u16,
}

/// §3.6: one access rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rule {
    /// What `from` is: 0 any, 1 a role, 2 a member.
    pub from_kind: u8,
    /// The source.
    pub from: [u8; 16],
    /// What `to` is.
    pub to_kind: u8,
    /// The destination.
    pub to: [u8; 16],
    /// 0, 1 (ICMP echo), 6 (TCP) or 17 (UDP).
    pub proto: u8,
    /// The lowest port.
    pub port_lo: u16,
    /// The highest port.
    pub port_hi: u16,
}

/// The roster state (§3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    /// §3.1.
    pub header: Header,
    /// The admin list's key records, in ascending order.
    pub admin: Vec<[u8; KEY_RECORD_LEN]>,
    /// The approval policy.
    pub policy: ApprovalPolicy,
    /// The active signer key's generation.
    pub signer_gen: u32,
    /// The active signer key.
    pub signer: HybridPublic,
    /// The standby signer key.
    pub standby: HybridPublic,
    /// The members, by `peer_id`.
    pub members: Vec<Member>,
    /// The hubs, by `peer_id`.
    pub hubs: Vec<Hub>,
    /// The direct-path lease of roles 1 to 5, then the relayed-path lease.
    pub leases: [u32; 6],
    /// The removed `peer_id`s, ascending.
    pub removed: Vec<[u8; 16]>,
    /// The lifted notice ids, ascending.
    pub lifted: Vec<[u8; 8]>,
    /// The access rules, in the order given.
    pub rules: Vec<Rule>,
}

/// A cursor over bytes being decoded.
pub(crate) struct Cursor<'a> {
    bytes: &'a [u8],
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Cursor { bytes }
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], Malformed> {
        if self.bytes.len() < n {
            return Err(Malformed::Short);
        }
        let (head, rest) = self.bytes.split_at(n);
        self.bytes = rest;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    pub(crate) fn boxed<const N: usize>(&mut self) -> Result<Box<[u8; N]>, Malformed> {
        let mut out = Box::new([0u8; N]);
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Malformed> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16, Malformed> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, Malformed> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, Malformed> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    /// Bytes that must be zero.
    pub(crate) fn zeros(&mut self, n: usize) -> Result<(), Malformed> {
        if self.take(n)?.iter().any(|b| *b != 0) {
            return Err(Malformed::Reserved);
        }
        Ok(())
    }

    pub(crate) fn end(&self) -> Result<(), Malformed> {
        if self.bytes.is_empty() {
            Ok(())
        } else {
            Err(Malformed::Trailing)
        }
    }
}

fn hybrid(c: &mut Cursor<'_>) -> Result<HybridPublic, Malformed> {
    Ok(HybridPublic {
        ed: c.array()?,
        mldsa: c.boxed()?,
    })
}

fn put_hybrid(out: &mut Vec<u8>, key: &HybridPublic) {
    out.extend_from_slice(&key.ed);
    out.extend_from_slice(&key.mldsa[..]);
}

/// Strictly ascending as byte strings: sorted, and nothing twice.
fn ascending<T: Ord>(items: impl Iterator<Item = T>) -> bool {
    let mut last: Option<T> = None;
    for item in items {
        if last.as_ref().is_some_and(|l| *l >= item) {
            return false;
        }
        last = Some(item);
    }
    true
}

/// K5P §2: the `peer_id` of a machine's device keys.
pub fn peer_id<P: Provider>(p: &P, device: &HybridPublic) -> [u8; 16] {
    let hash = p.hash(&[b"k5p id", &device.ed, &device.mldsa[..]]);
    let mut out = [0u8; 16];
    out.copy_from_slice(&hash[..16]);
    out
}

impl Member {
    /// Reads one member record (§3.3) from the front of `c` without judging it, except
    /// that its reserved byte must be zero.
    pub(crate) fn read(c: &mut Cursor<'_>) -> Result<Member, Malformed> {
        let peer_id = c.array()?;
        let name = c.array()?;
        let role = c.u8()?;
        if c.u8()? != 0 {
            return Err(Malformed::Member);
        }
        Ok(Member {
            peer_id,
            name,
            role,
            v4: c.array()?,
            v6: c.array()?,
            device: hybrid(c)?,
            s: c.array()?,
            ek_s: c.boxed()?,
            counter: c.u64()?,
            suites: c.u8()?,
        })
    }

    /// Appends the record's bytes.
    pub(crate) fn put(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.peer_id);
        out.extend_from_slice(&self.name);
        out.push(self.role);
        out.push(0);
        out.extend_from_slice(&self.v4);
        out.extend_from_slice(&self.v6);
        put_hybrid(out, &self.device);
        out.extend_from_slice(&self.s);
        out.extend_from_slice(&self.ek_s[..]);
        out.extend_from_slice(&self.counter.to_le_bytes());
        out.push(self.suites);
    }
}

impl Hub {
    /// Reads one hub record (§3.4) from the front of `c` without judging it.
    pub(crate) fn read(c: &mut Cursor<'_>) -> Result<Hub, Malformed> {
        Ok(Hub {
            peer_id: c.array()?,
            device: hybrid(c)?,
            s: c.array()?,
            ek_s: c.boxed()?,
            counter: c.u64()?,
            suites: c.u8()?,
            addr4: c.array()?,
            port4: c.u16()?,
            addr6: c.array()?,
            port6: c.u16()?,
        })
    }

    /// Appends the record's bytes.
    pub(crate) fn put(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.peer_id);
        put_hybrid(out, &self.device);
        out.extend_from_slice(&self.s);
        out.extend_from_slice(&self.ek_s[..]);
        out.extend_from_slice(&self.counter.to_le_bytes());
        out.push(self.suites);
        out.extend_from_slice(&self.addr4);
        out.extend_from_slice(&self.port4.to_le_bytes());
        out.extend_from_slice(&self.addr6);
        out.extend_from_slice(&self.port6.to_le_bytes());
    }
}

/// A member's or a hub's `peer_id`, device key, static key and KEM key.
type RecordKeys<'a> = (
    &'a [u8; 16],
    &'a HybridPublic,
    &'a [u8; 32],
    &'a [u8; KEM_EK_LEN],
);

impl State {
    /// Takes a state's bytes apart, exactly: nothing may follow, and every rule of §3
    /// that the bytes decide must hold, or the state is malformed.
    pub fn decode<P: Provider>(p: &P, bytes: &[u8]) -> Result<State, Malformed> {
        let mut c = Cursor::new(bytes);
        let state = Self::read(&mut c)?;
        c.end()?;
        state.well_formed(p)?;
        Ok(state)
    }

    /// Reads a state from the front of `c` without judging it.
    pub(crate) fn read(c: &mut Cursor<'_>) -> Result<State, Malformed> {
        // §3.1
        if c.u8()? != 0x20 || c.u8()? != 1 {
            return Err(Malformed::Type);
        }
        let header = Header {
            v4_net: c.array()?,
            v4_len: c.u8()?,
            v6_prefix: c.array()?,
        };
        c.zeros(2)?;
        // §3.2
        let n_admin = usize::from(c.u8()?);
        if !(2..=6).contains(&n_admin) {
            return Err(Malformed::Count);
        }
        let mut admin = Vec::with_capacity(n_admin);
        for _ in 0..n_admin {
            admin.push(c.array::<KEY_RECORD_LEN>()?);
        }
        let routine_need = c.u8()?;
        let remove_need = c.u8()?;
        c.zeros(2)?;
        let policy = ApprovalPolicy {
            routine_need,
            remove_need,
            hold_one: c.u32()?,
            hold_with_recovery: c.u32()?,
            hold_recovery_alone: c.u32()?,
        };
        c.zeros(32)?;
        let signer_gen = c.u32()?;
        let signer = hybrid(c)?;
        if c.u8()? != 1 {
            return Err(Malformed::Standby);
        }
        let standby = hybrid(c)?;
        // §3.3
        let n = usize::from(c.u16()?);
        if n > MAX_MEMBERS {
            return Err(Malformed::Count);
        }
        let mut members = Vec::with_capacity(n);
        for _ in 0..n {
            members.push(Member::read(c)?);
        }
        // §3.4
        let n = usize::from(c.u8()?);
        if n > MAX_HUBS {
            return Err(Malformed::Count);
        }
        let mut hubs = Vec::with_capacity(n);
        for _ in 0..n {
            hubs.push(Hub::read(c)?);
        }
        // §3.5
        let mut leases = [0u32; 6];
        for lease in &mut leases {
            *lease = c.u32()?;
        }
        // §3.6
        let n = usize::from(c.u16()?);
        let mut removed = Vec::with_capacity(n.min(MAX_MEMBERS));
        for _ in 0..n {
            removed.push(c.array()?);
        }
        let n = usize::from(c.u16()?);
        let mut lifted = Vec::with_capacity(n.min(MAX_MEMBERS));
        for _ in 0..n {
            lifted.push(c.array()?);
        }
        let n = usize::from(c.u16()?);
        if n > MAX_RULES {
            return Err(Malformed::Count);
        }
        let mut rules = Vec::with_capacity(n);
        for _ in 0..n {
            rules.push(Rule::read(c)?);
        }
        Ok(State {
            header,
            admin,
            policy,
            signer_gen,
            signer,
            standby,
            members,
            hubs,
            leases,
            removed,
            lifted,
            rules,
        })
    }

    /// The state's bytes (§3): the blocks in order.
    pub fn encode(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(8_192 + self.members.len() * MEMBER_LEN + self.hubs.len() * HUB_LEN);
        out.extend_from_slice(&[0x20, 1]);
        out.extend_from_slice(&self.header.v4_net);
        out.push(self.header.v4_len);
        out.extend_from_slice(&self.header.v6_prefix);
        out.extend_from_slice(&[0, 0]);
        // The counts fit their fields in any state `well_formed` passes; a larger list
        // is cut off by the cast and the bytes then do not decode as this state.
        out.push(self.admin.len() as u8);
        for record in &self.admin {
            out.extend_from_slice(record);
        }
        out.push(self.policy.routine_need);
        out.push(self.policy.remove_need);
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&self.policy.hold_one.to_le_bytes());
        out.extend_from_slice(&self.policy.hold_with_recovery.to_le_bytes());
        out.extend_from_slice(&self.policy.hold_recovery_alone.to_le_bytes());
        out.extend_from_slice(&[0u8; 32]);
        out.extend_from_slice(&self.signer_gen.to_le_bytes());
        put_hybrid(&mut out, &self.signer);
        out.push(1);
        put_hybrid(&mut out, &self.standby);
        out.extend_from_slice(&(self.members.len() as u16).to_le_bytes());
        for m in &self.members {
            m.put(&mut out);
        }
        out.push(self.hubs.len() as u8);
        for h in &self.hubs {
            h.put(&mut out);
        }
        for lease in &self.leases {
            out.extend_from_slice(&lease.to_le_bytes());
        }
        out.extend_from_slice(&(self.removed.len() as u16).to_le_bytes());
        for id in &self.removed {
            out.extend_from_slice(id);
        }
        out.extend_from_slice(&(self.lifted.len() as u16).to_le_bytes());
        for id in &self.lifted {
            out.extend_from_slice(id);
        }
        out.extend_from_slice(&(self.rules.len() as u16).to_le_bytes());
        for r in &self.rules {
            r.put(&mut out);
        }
        out
    }

    /// §3.7: the hash of the state's bytes.
    pub fn hash<P: Provider>(&self, p: &P) -> [u8; 32] {
        p.hash(&[b"k5r state", &self.encode()])
    }

    /// How many of the admin list's keys are tokens (`alg 1` or `2`).
    pub fn tokens(&self) -> usize {
        self.admin.iter().filter(|r| matches!(r[0], 1 | 2)).count()
    }

    /// Whether the admin list holds a recovery key (`alg 3`).
    pub fn has_recovery_key(&self) -> bool {
        self.admin.iter().any(|r| r[0] == 3)
    }

    /// Every rule of §3 that makes a state malformed, on a state already read.
    pub fn well_formed<P: Provider>(&self, p: &P) -> Result<(), Malformed> {
        self.authority_well_formed()?;
        self.records_well_formed(p)?;
        self.addresses_well_formed()?;
        if self
            .leases
            .iter()
            .any(|l| !(LEASE_MIN..=LEASE_MAX).contains(l))
        {
            return Err(Malformed::Lease);
        }
        if !ascending(self.removed.iter()) || !ascending(self.lifted.iter()) {
            return Err(Malformed::Order);
        }
        if self.rules.len() > MAX_RULES || self.rules.iter().any(|r| !r.well_formed()) {
            return Err(Malformed::Rule);
        }
        Ok(())
    }

    /// §3.2.
    fn authority_well_formed(&self) -> Result<(), Malformed> {
        if !(2..=6).contains(&self.admin.len()) {
            return Err(Malformed::Count);
        }
        if !ascending(self.admin.iter()) {
            return Err(Malformed::Order);
        }
        for record in &self.admin {
            crate::keys::record_well_formed(record)?;
        }
        let recovery = self.admin.iter().filter(|r| r[0] == 3).count();
        if self.tokens() < 2 || recovery > 1 {
            return Err(Malformed::Authority);
        }
        let policy = &self.policy;
        let holds = [
            policy.hold_one,
            policy.hold_with_recovery,
            policy.hold_recovery_alone,
        ];
        let needs_ok = matches!(policy.routine_need, 1 | 2) && matches!(policy.remove_need, 1 | 2);
        let holds_ok = holds
            .iter()
            .all(|h| *h == 0 || (HOLD_MIN..=HOLD_MAX).contains(h));
        let recovery_ok = recovery == 1 || (holds[1] == 0 && holds[2] == 0);
        let a_way_back = self.tokens() >= 3 || holds.iter().any(|h| *h != 0);
        if !(needs_ok && holds_ok && recovery_ok && a_way_back) {
            return Err(Malformed::Policy);
        }
        for key in [&self.signer, &self.standby] {
            crate::keys::ed25519_well_formed(&key.ed)?;
        }
        if self.signer == self.standby {
            return Err(Malformed::Standby);
        }
        Ok(())
    }

    /// §3.3, §3.4 and the lists: the records themselves, their order, and that no key
    /// and no `peer_id` is shared.
    fn records_well_formed<P: Provider>(&self, p: &P) -> Result<(), Malformed> {
        if self.members.len() > MAX_MEMBERS || self.hubs.len() > MAX_HUBS {
            return Err(Malformed::Count);
        }
        if !ascending(self.members.iter().map(|m| &m.peer_id))
            || !ascending(self.hubs.iter().map(|h| &h.peer_id))
        {
            return Err(Malformed::Order);
        }
        for m in &self.members {
            let named = m.name.iter().take_while(|b| **b != 0).count();
            let name_ok = named > 0
                && m.name[named..].iter().all(|b| *b == 0)
                && m.name[..named]
                    .iter()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
            if !name_ok || !(1..=5).contains(&m.role) || !matches!(m.suites, 1..=3) {
                return Err(Malformed::Member);
            }
        }
        if self.hubs.iter().any(|h| !matches!(h.suites, 1..=3)) {
            return Err(Malformed::Member);
        }
        // One list of every record's keys, members then hubs.
        let records: Vec<RecordKeys<'_>> = self
            .members
            .iter()
            .map(|m| (&m.peer_id, &m.device, &m.s, &*m.ek_s))
            .chain(
                self.hubs
                    .iter()
                    .map(|h| (&h.peer_id, &h.device, &h.s, &*h.ek_s)),
            )
            .collect();
        for (id, device, _, _) in &records {
            crate::keys::ed25519_well_formed(&device.ed)?;
            if **id != peer_id(p, device) {
                return Err(Malformed::PeerId);
            }
        }
        // A peer_id is in at most one of members, hubs and removed. (Members and hubs
        // with one peer_id would share a device key, which the next check also refuses.)
        let mut ids: Vec<&[u8; 16]> = records
            .iter()
            .map(|r| r.0)
            .chain(self.removed.iter())
            .collect();
        ids.sort_unstable();
        if ids.windows(2).any(|w| w[0] == w[1]) {
            return Err(Malformed::Listed);
        }
        let mut statics: Vec<&[u8; 32]> = records.iter().map(|r| r.2).collect();
        let mut kems: Vec<&[u8; KEM_EK_LEN]> = records.iter().map(|r| r.3).collect();
        let mut eds: Vec<&[u8; 32]> = records.iter().map(|r| &r.1.ed).collect();
        let mut mldsas: Vec<&[u8; MLDSA_PK_LEN]> = records.iter().map(|r| &*r.1.mldsa).collect();
        statics.sort_unstable();
        kems.sort_unstable();
        eds.sort_unstable();
        mldsas.sort_unstable();
        let twice = statics.windows(2).any(|w| w[0] == w[1])
            || kems.windows(2).any(|w| w[0] == w[1])
            || eds.windows(2).any(|w| w[0] == w[1])
            || mldsas.windows(2).any(|w| w[0] == w[1]);
        if twice {
            return Err(Malformed::SharedKey);
        }
        Ok(())
    }

    /// §3.3: every member's addresses lie in the network's prefixes and are its own.
    fn addresses_well_formed(&self) -> Result<(), Malformed> {
        let len = u32::from(self.header.v4_len);
        if len > 32 {
            return Err(Malformed::Address);
        }
        let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
        let net = u32::from_be_bytes(self.header.v4_net);
        if net & !mask != 0 {
            return Err(Malformed::Address);
        }
        let mut v4s = Vec::with_capacity(self.members.len());
        let mut slash64s = Vec::with_capacity(self.members.len());
        let mut names = Vec::with_capacity(self.members.len());
        for m in &self.members {
            let v4 = u32::from_be_bytes(m.v4);
            let inside = v4 & mask == net;
            let network_or_broadcast = v4 == net || v4 == net | !mask;
            let v6_inside = m.v6[..6] == self.header.v6_prefix;
            let interface_zero = m.v6[8..].iter().all(|b| *b == 0);
            if !inside || network_or_broadcast || !v6_inside || interface_zero {
                return Err(Malformed::Address);
            }
            v4s.push(v4);
            slash64s.push(&m.v6[..8]);
            names.push(&m.name);
        }
        v4s.sort_unstable();
        slash64s.sort_unstable();
        names.sort_unstable();
        if v4s.windows(2).any(|w| w[0] == w[1])
            || slash64s.windows(2).any(|w| w[0] == w[1])
            || names.windows(2).any(|w| w[0] == w[1])
        {
            return Err(Malformed::Address);
        }
        Ok(())
    }
}

impl Rule {
    /// Reads one access rule (§3.6) from the front of `c` without judging it.
    pub(crate) fn read(c: &mut Cursor<'_>) -> Result<Rule, Malformed> {
        Ok(Rule {
            from_kind: c.u8()?,
            from: c.array()?,
            to_kind: c.u8()?,
            to: c.array()?,
            proto: c.u8()?,
            port_lo: c.u16()?,
            port_hi: c.u16()?,
        })
    }

    /// One access rule from exactly its [`RULE_LEN`] bytes, if they are a well-formed
    /// rule (§3.6); `None` otherwise.
    pub fn from_bytes(bytes: &[u8]) -> Option<Rule> {
        let mut c = Cursor::new(bytes);
        let rule = Rule::read(&mut c).ok()?;
        c.end().ok()?;
        rule.well_formed().then_some(rule)
    }

    /// Appends the rule's bytes.
    pub(crate) fn put(&self, out: &mut Vec<u8>) {
        out.push(self.from_kind);
        out.extend_from_slice(&self.from);
        out.push(self.to_kind);
        out.extend_from_slice(&self.to);
        out.push(self.proto);
        out.extend_from_slice(&self.port_lo.to_le_bytes());
        out.extend_from_slice(&self.port_hi.to_le_bytes());
    }

    /// §3.6: "a rule is well formed only if".
    pub fn well_formed(&self) -> bool {
        let end_ok = |kind: u8, id: &[u8; 16]| match kind {
            0 => id.iter().all(|b| *b == 0),
            1 => (1..=4).contains(&id[0]) && id[1..].iter().all(|b| *b == 0),
            2 => true,
            _ => false,
        };
        end_ok(self.from_kind, &self.from)
            && end_ok(self.to_kind, &self.to)
            && matches!(self.proto, 0 | 1 | 6 | 17)
            && self.port_lo <= self.port_hi
            && (self.proto != 1 || (self.port_lo == 0 && self.port_hi == 0))
    }
}
