//! The signed objects that are not log entries: the heartbeat (§6.1), the suspension
//! notice (§7), the break-glass pass (§10), the invite (§9.1), the veto (§4.3) and the
//! signer objection (§5.4), as bytes, with their signatures; and what a join code gives (K5P §4.9, §9.1, §9.2).
//!
//! Each `decode` is exact and judges only what the bytes decide. Whether a machine acts
//! on the object (its epoch, its keys' place in the working state, its limits) is not
//! here.

use k5p_crypto::{CryptoError, Provider, Zeroizing};

use crate::entry::TIME_LIMIT;
use crate::keys::record_well_formed;
use crate::sig::{
    BadSignature, HYBRID_SIG_LEN, TOKEN_SIG_LEN, hybrid_verify, token_digest, token_verify,
};
use crate::state::{Cursor, HybridPublic, KEY_RECORD_LEN, Malformed};

/// The length of a heartbeat.
pub const HEARTBEAT_LEN: usize = 3459;
/// The length of an invite.
pub const INVITE_LEN: usize = 3607;
/// A heartbeat's `issued` is below this (§1): 2^61.
pub const ISSUED_LIMIT: u64 = 1 << 61;
/// The longest a pass lasts, in seconds (§10).
pub const PASS_MAX_DUR: u32 = 259_200;
/// The longest an invite gives a joiner to start, in seconds (§9.1).
pub const INVITE_MAX_LIFE: u16 = 600;

/// §6.1: a heartbeat.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Heartbeat {
    /// The network.
    pub network_id: [u8; 32],
    /// Which signer key generation signed it.
    pub signer_gen: u32,
    /// Signer time, below 2^61.
    pub issued: u64,
    /// The epoch of the signer's head.
    pub epoch: u64,
    /// The signer's head `entry_id`.
    pub head: [u8; 32],
    /// The hybrid signature over bytes 0..86.
    pub sig: Box<[u8; HYBRID_SIG_LEN]>,
}

impl Heartbeat {
    pub(crate) fn read(c: &mut Cursor<'_>) -> Result<Heartbeat, Malformed> {
        if c.u8()? != 0x10 || c.u8()? != 1 {
            return Err(Malformed::Type);
        }
        let network_id = c.array()?;
        let signer_gen = c.u32()?;
        let issued = c.u64()?;
        let epoch = c.u64()?;
        if issued >= ISSUED_LIMIT || epoch >= TIME_LIMIT {
            return Err(Malformed::Time);
        }
        Ok(Heartbeat {
            network_id,
            signer_gen,
            issued,
            epoch,
            head: c.array()?,
            sig: c.boxed()?,
        })
    }

    /// Takes a heartbeat's 3,459 bytes apart, exactly.
    pub fn decode(bytes: &[u8]) -> Result<Heartbeat, Malformed> {
        let mut c = Cursor::new(bytes);
        let heartbeat = Self::read(&mut c)?;
        c.end()?;
        Ok(heartbeat)
    }

    /// Bytes 0..86: what the signature covers.
    pub fn signed_part(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEARTBEAT_LEN);
        out.extend_from_slice(&[0x10, 1]);
        out.extend_from_slice(&self.network_id);
        out.extend_from_slice(&self.signer_gen.to_le_bytes());
        out.extend_from_slice(&self.issued.to_le_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.head);
        out
    }

    /// The heartbeat's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.signed_part();
        out.extend_from_slice(&self.sig[..]);
        out
    }

    /// The signature verifies under `signer`.
    pub fn verify(&self, signer: &HybridPublic) -> Result<(), BadSignature> {
        hybrid_verify(signer, b"k5r heartbeat", &self.signed_part(), &self.sig)
    }
}

/// §7: a suspension notice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    /// The network.
    pub network_id: [u8; 32],
    /// The notice's own random id.
    pub notice_id: [u8; 8],
    /// The machine it suspends.
    pub peer_id: [u8; 16],
    /// The epoch of the issuer's last applied re-root.
    pub epoch: u64,
    /// One or two approvals, each the token key record and its signature, in ascending
    /// order of key record.
    pub approvals: Vec<([u8; KEY_RECORD_LEN], [u8; TOKEN_SIG_LEN])>,
}

impl Notice {
    /// Takes a notice's bytes apart, exactly: 165 bytes with one approval, 263 with two.
    pub fn decode(bytes: &[u8]) -> Result<Notice, Malformed> {
        let mut c = Cursor::new(bytes);
        if c.u8()? != 0x11 || c.u8()? != 1 {
            return Err(Malformed::Type);
        }
        let network_id = c.array()?;
        let notice_id = c.array()?;
        let peer_id = c.array()?;
        let epoch = c.u64()?;
        if epoch >= TIME_LIMIT {
            return Err(Malformed::Time);
        }
        let n = usize::from(c.u8()?);
        if !(1..=2).contains(&n) {
            return Err(Malformed::Count);
        }
        let mut approvals = Vec::with_capacity(n);
        for _ in 0..n {
            approvals.push((c.array()?, c.array()?));
        }
        c.end()?;
        if n == 2 && approvals[0].0 >= approvals[1].0 {
            return Err(Malformed::Order);
        }
        Ok(Notice {
            network_id,
            notice_id,
            peer_id,
            epoch,
            approvals,
        })
    }

    /// Bytes 0..66: what each approval covers.
    pub fn signed_part(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(263);
        out.extend_from_slice(&[0x11, 1]);
        out.extend_from_slice(&self.network_id);
        out.extend_from_slice(&self.notice_id);
        out.extend_from_slice(&self.peer_id);
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out
    }

    /// The notice's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.signed_part();
        out.push(self.approvals.len() as u8);
        for (record, sig) in &self.approvals {
            out.extend_from_slice(record);
            out.extend_from_slice(sig);
        }
        out
    }

    /// What a token signs: `HASH("k5r suspend" ‖ bytes 0..66)`.
    pub fn digest<P: Provider>(&self, p: &P) -> [u8; 32] {
        token_digest(p, b"k5r suspend", &self.signed_part())
    }

    /// Every signature verifies under the key record beside it. Whether those keys are
    /// tokens of the working state is the caller's rule.
    pub fn verify<P: Provider>(&self, p: &P) -> Result<(), BadSignature> {
        let digest = self.digest(p);
        for (record, sig) in &self.approvals {
            token_verify(record, &digest, sig)?;
        }
        Ok(())
    }
}

/// §10: a break-glass pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pass {
    /// The network.
    pub network_id: [u8; 32],
    /// The pass's own random id.
    pub pass_id: [u8; 8],
    /// The epoch of the issuer's last re-root.
    pub epoch: u64,
    /// The issuer's head.
    pub head: [u8; 32],
    /// The machine the pass is for.
    pub holder: [u8; 16],
    /// How long it lasts, in seconds: at most 259,200.
    pub dur: u32,
    /// The machines it reaches: 1 to 32, ascending.
    pub targets: Vec<[u8; 16]>,
    /// The newest heartbeat the issuer held.
    pub heartbeat: Heartbeat,
    /// Two approvals by different tokens: `key_index` and signature, ascending.
    pub approvals: [(u8, [u8; TOKEN_SIG_LEN]); 2],
}

impl Pass {
    /// Takes a pass's bytes apart, exactly.
    pub fn decode(bytes: &[u8]) -> Result<Pass, Malformed> {
        let mut c = Cursor::new(bytes);
        if c.u8()? != 0x12 || c.u8()? != 1 {
            return Err(Malformed::Type);
        }
        let network_id = c.array()?;
        let pass_id = c.array()?;
        let epoch = c.u64()?;
        if epoch >= TIME_LIMIT {
            return Err(Malformed::Time);
        }
        let head = c.array()?;
        let holder = c.array()?;
        let dur = c.u32()?;
        if dur > PASS_MAX_DUR {
            return Err(Malformed::Time);
        }
        let n = usize::from(c.u8()?);
        if !(1..=32).contains(&n) {
            return Err(Malformed::Count);
        }
        let mut targets: Vec<[u8; 16]> = Vec::with_capacity(n);
        for _ in 0..n {
            targets.push(c.array()?);
        }
        if !targets.windows(2).all(|pair| pair[0] < pair[1]) {
            return Err(Malformed::Order);
        }
        let heartbeat = Heartbeat::read(&mut c)?;
        let approvals = [(c.u8()?, c.array()?), (c.u8()?, c.array()?)];
        c.end()?;
        if approvals[0].0 >= approvals[1].0 {
            return Err(Malformed::Order);
        }
        Ok(Pass {
            network_id,
            pass_id,
            epoch,
            head,
            holder,
            dur,
            targets,
            heartbeat,
            approvals,
        })
    }

    /// Every byte before the approvals: what each approval covers.
    pub fn signed_part(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4_096);
        out.extend_from_slice(&[0x12, 1]);
        out.extend_from_slice(&self.network_id);
        out.extend_from_slice(&self.pass_id);
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.head);
        out.extend_from_slice(&self.holder);
        out.extend_from_slice(&self.dur.to_le_bytes());
        out.push(self.targets.len() as u8);
        for target in &self.targets {
            out.extend_from_slice(target);
        }
        out.extend_from_slice(&self.heartbeat.encode());
        out
    }

    /// The pass's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.signed_part();
        for (index, sig) in &self.approvals {
            out.push(*index);
            out.extend_from_slice(sig);
        }
        out
    }

    /// What a token signs: `HASH("k5r pass" ‖ every byte before the approvals)`.
    pub fn digest<P: Provider>(&self, p: &P) -> [u8; 32] {
        token_digest(p, b"k5r pass", &self.signed_part())
    }

    /// Both approvals verify under the keys at their indexes in `admin`, and both keys
    /// are tokens (`alg 1` or `2`).
    pub fn verify_approvals<P: Provider>(
        &self,
        p: &P,
        admin: &[[u8; KEY_RECORD_LEN]],
    ) -> Result<(), BadSignature> {
        let digest = self.digest(p);
        for (index, sig) in &self.approvals {
            let record = admin.get(usize::from(*index)).ok_or(BadSignature)?;
            if !matches!(record[0], 1 | 2) {
                return Err(BadSignature);
            }
            token_verify(record, &digest, sig)?;
        }
        Ok(())
    }
}

/// §9.1: an invite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invite {
    /// The network.
    pub network_id: [u8; 32],
    /// K5P §4.9's `invite_id`.
    pub invite_id: [u8; 8],
    /// `HASH("k5p join commit" ‖ join_psk)`.
    pub psk_commit: [u8; 32],
    /// The name the new member gets.
    pub name: [u8; 32],
    /// Its role.
    pub role: u8,
    /// Its IPv4 address.
    pub v4: [u8; 4],
    /// Its IPv6 address.
    pub v6: [u8; 16],
    /// How long a joiner has to start, in seconds: at most 600.
    pub life: u16,
    /// The admin's head epoch when it was made.
    pub epoch: u64,
    /// Random.
    pub nonce: [u8; 16],
    /// The `peer_id` of the admin machine that made it.
    pub issuer: [u8; 16],
    /// The token's approval: `key_index` and signature over bytes 0..169.
    pub approval: (u8, [u8; TOKEN_SIG_LEN]),
    /// The signer's hybrid signature over bytes 0..234.
    pub signer_sig: Box<[u8; HYBRID_SIG_LEN]>,
}

impl Invite {
    /// Takes an invite's 3,607 bytes apart, exactly.
    pub fn decode(bytes: &[u8]) -> Result<Invite, Malformed> {
        let mut c = Cursor::new(bytes);
        if c.u8()? != 0x13 || c.u8()? != 1 {
            return Err(Malformed::Type);
        }
        let network_id = c.array()?;
        let invite_id = c.array()?;
        let psk_commit = c.array()?;
        let name = c.array()?;
        let role = c.u8()?;
        let v4 = c.array()?;
        let v6 = c.array()?;
        let life = c.u16()?;
        let epoch = c.u64()?;
        if life > INVITE_MAX_LIFE || epoch >= TIME_LIMIT {
            return Err(Malformed::Time);
        }
        let invite = Invite {
            network_id,
            invite_id,
            psk_commit,
            name,
            role,
            v4,
            v6,
            life,
            epoch,
            nonce: c.array()?,
            issuer: c.array()?,
            approval: (c.u8()?, c.array()?),
            signer_sig: c.boxed()?,
        };
        c.end()?;
        Ok(invite)
    }

    /// Bytes 0..169: what the token's approval covers.
    pub fn approved_part(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(INVITE_LEN);
        out.extend_from_slice(&[0x13, 1]);
        out.extend_from_slice(&self.network_id);
        out.extend_from_slice(&self.invite_id);
        out.extend_from_slice(&self.psk_commit);
        out.extend_from_slice(&self.name);
        out.push(self.role);
        out.extend_from_slice(&self.v4);
        out.extend_from_slice(&self.v6);
        out.extend_from_slice(&self.life.to_le_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.issuer);
        out
    }

    /// Bytes 0..234: what the signer's signature covers.
    pub fn signed_part(&self) -> Vec<u8> {
        let mut out = self.approved_part();
        out.push(self.approval.0);
        out.extend_from_slice(&self.approval.1);
        out
    }

    /// The invite's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.signed_part();
        out.extend_from_slice(&self.signer_sig[..]);
        out
    }

    /// What the token signs: `HASH("k5r invite" ‖ bytes 0..169)`.
    pub fn digest<P: Provider>(&self, p: &P) -> [u8; 32] {
        token_digest(p, b"k5r invite", &self.approved_part())
    }

    /// Both signatures verify: the approval under a token (`alg 1` or `2`) at its index
    /// in `admin`, and the signer's under `signer`.
    pub fn verify<P: Provider>(
        &self,
        p: &P,
        admin: &[[u8; KEY_RECORD_LEN]],
        signer: &HybridPublic,
    ) -> Result<(), BadSignature> {
        let record = admin
            .get(usize::from(self.approval.0))
            .ok_or(BadSignature)?;
        if !matches!(record[0], 1 | 2) {
            return Err(BadSignature);
        }
        token_verify(record, &self.digest(p), &self.approval.1)?;
        hybrid_verify(signer, b"k5r invite", &self.signed_part(), &self.signer_sig)
    }
}

/// The length of a veto.
pub const VETO_LEN: usize = 198;
/// The length of a signer objection.
pub const OBJECTION_LEN: usize = 166 + HYBRID_SIG_LEN;

/// §4.3: a veto. A token of the base stops every held re-root another key of the
/// base's admin list approves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Veto {
    /// The network.
    pub network_id: [u8; 32],
    /// The `entry_id` of the base's re-root (of entry 0 if there is none).
    pub base: [u8; 32],
    /// The key record that is vetoed.
    pub vetoed: [u8; KEY_RECORD_LEN],
    /// The vetoing token's key record: `alg 1` or `2`, and not `vetoed`.
    pub by: [u8; KEY_RECORD_LEN],
    /// `by`'s signature over `HASH("k5r object" ‖ bytes 0..134)`.
    pub sig: [u8; TOKEN_SIG_LEN],
}

impl Veto {
    /// Takes a veto's 198 bytes apart, exactly. Its version is 2. Both key records
    /// must have one of §1's shapes; `by` must be a token and must not be `vetoed`.
    pub fn decode(bytes: &[u8]) -> Result<Veto, Malformed> {
        let mut c = Cursor::new(bytes);
        if c.u8()? != 0x17 || c.u8()? != 2 {
            return Err(Malformed::Type);
        }
        let veto = Veto {
            network_id: c.array()?,
            base: c.array()?,
            vetoed: c.array()?,
            by: c.array()?,
            sig: c.array()?,
        };
        c.end()?;
        record_well_formed(&veto.vetoed)?;
        record_well_formed(&veto.by)?;
        if !matches!(veto.by[0], 1 | 2) || veto.by == veto.vetoed {
            return Err(Malformed::KeyRecord);
        }
        Ok(veto)
    }

    /// Bytes 0..134: what the signature covers.
    pub fn signed_part(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(VETO_LEN);
        out.extend_from_slice(&[0x17, 2]);
        out.extend_from_slice(&self.network_id);
        out.extend_from_slice(&self.base);
        out.extend_from_slice(&self.vetoed);
        out.extend_from_slice(&self.by);
        out
    }

    /// The veto's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.signed_part();
        out.extend_from_slice(&self.sig);
        out
    }

    /// What `by` signs: `HASH("k5r object" ‖ bytes 0..134)`.
    pub fn digest<P: Provider>(&self, p: &P) -> [u8; 32] {
        token_digest(p, b"k5r object", &self.signed_part())
    }

    /// The signature verifies under `by`. Whether `by` and `vetoed` are keys of the
    /// machine's base is the caller's rule.
    pub fn verify<P: Provider>(&self, p: &P) -> Result<(), BadSignature> {
        token_verify(&self.by, &self.digest(p), &self.sig)
    }
}

/// §5.4: a signer's objection to a held re-root that names a brand-new signer key.
/// Version 2 (control draft 65): it carries the two key records that approved that
/// re-root, and marks them: 3,539 bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Objection {
    /// The network.
    pub network_id: [u8; 32],
    /// The re-root the signer objected to. For the operator's record: a machine checks
    /// nothing about it.
    pub entry_id: [u8; 32],
    /// The two key records that approved that re-root, the first below the second as
    /// byte strings: the keys this objection marks.
    pub keys: [[u8; KEY_RECORD_LEN]; 2],
    /// The Ed25519 public key of the objecting signer key.
    pub signer_ed: [u8; 32],
    /// That key's hybrid signature over bytes 0..166.
    pub sig: Box<[u8; HYBRID_SIG_LEN]>,
}

impl Objection {
    /// Takes an objection's bytes apart, exactly.
    pub fn decode(bytes: &[u8]) -> Result<Objection, Malformed> {
        let mut c = Cursor::new(bytes);
        // Version 1 (no `keys`) is refused (§5.4).
        if c.u8()? != 0x14 || c.u8()? != 2 {
            return Err(Malformed::Type);
        }
        let objection = Objection {
            network_id: c.array()?,
            entry_id: c.array()?,
            keys: [c.array()?, c.array()?],
            signer_ed: c.array()?,
            sig: c.boxed()?,
        };
        c.end()?;
        // "In strictly ascending order as byte strings": so they are two keys.
        if objection.keys[0] >= objection.keys[1] {
            return Err(Malformed::Order);
        }
        Ok(objection)
    }

    /// Bytes 0..166: every byte before the signature.
    pub fn signed_part(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(OBJECTION_LEN);
        out.extend_from_slice(&[0x14, 2]);
        out.extend_from_slice(&self.network_id);
        out.extend_from_slice(&self.entry_id);
        out.extend_from_slice(&self.keys[0]);
        out.extend_from_slice(&self.keys[1]);
        out.extend_from_slice(&self.signer_ed);
        out
    }

    /// The objection's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.signed_part();
        out.extend_from_slice(&self.sig[..]);
        out
    }

    /// `signer` is the key the objection names, and its signature verifies. Whether
    /// `signer` is the active or standby signer key of the machine's base is the
    /// caller's rule: it passes each of the two in turn.
    pub fn verify(&self, signer: &HybridPublic) -> Result<(), BadSignature> {
        if signer.ed != self.signer_ed {
            return Err(BadSignature);
        }
        hybrid_verify(signer, b"k5r object", &self.signed_part(), &self.sig)
    }
}

/// A join code as typed, brought to its 20 characters (K5P §4.9): upper case, hyphens
/// and spaces removed, `I` and `L` read as `1` and `O` as `0`. `None` if what is left is
/// not 20 characters of the Crockford base32 alphabet.
pub fn normalize_code(typed: &str) -> Option<Zeroizing<[u8; 20]>> {
    let mut code = Zeroizing::new([0u8; 20]);
    let mut n = 0;
    for ch in typed.bytes() {
        let ch = match ch.to_ascii_uppercase() {
            b'-' | b' ' => continue,
            b'I' | b'L' => b'1',
            b'O' => b'0',
            b'U' => return None,
            other if other.is_ascii_digit() || other.is_ascii_uppercase() => other,
            _ => return None,
        };
        *code.get_mut(n)? = ch;
        n += 1;
    }
    (n == 20).then_some(code)
}

/// What a join code gives, each under its own label.
pub struct JoinKeys {
    /// `HASH("k5p invite id" ‖ network_id ‖ code)[0..8]`.
    pub invite_id: [u8; 8],
    /// K5P §4.9's handshake key.
    pub join_psk: Zeroizing<[u8; 32]>,
    /// §9.1's key for the check code. No hub ever has it.
    pub check_key: Zeroizing<[u8; 32]>,
}

impl JoinKeys {
    /// Derives the three from the code and the network.
    pub fn derive<P: Provider>(
        p: &P,
        network_id: &[u8; 32],
        code: &[u8; 20],
    ) -> Result<JoinKeys, CryptoError> {
        let hash = p.hash(&[b"k5p invite id", network_id, code]);
        let mut invite_id = [0u8; 8];
        invite_id.copy_from_slice(&hash[..8]);
        let prk = p.hkdf_extract(network_id, code);
        let mut join_psk = Zeroizing::new([0u8; 32]);
        p.hkdf_expand(
            &prk,
            &[&b"k5p join psk"[..], &invite_id].concat(),
            &mut join_psk[..],
        )?;
        let mut check_key = Zeroizing::new([0u8; 32]);
        p.hkdf_expand(
            &prk,
            &[&b"k5p check key"[..], &invite_id].concat(),
            &mut check_key[..],
        )?;
        Ok(JoinKeys {
            invite_id,
            join_psk,
            check_key,
        })
    }

    /// The invite's `psk_commit`: `HASH("k5p join commit" ‖ join_psk)`.
    pub fn psk_commit<P: Provider>(&self, p: &P) -> [u8; 32] {
        p.hash(&[b"k5p join commit", &self.join_psk[..]])
    }
}

/// §9.2: the joiner's commit, `HASH("k5p check commit" ‖ n_J ‖ proposed record)`.
pub fn check_commit<P: Provider>(p: &P, n_j: &[u8; 32], proposed_record: &[u8]) -> [u8; 32] {
    p.hash(&[b"k5p check commit", n_j, proposed_record])
}

/// What one join's check code is computed over (§9.2 step 5), beside `check_key`.
pub struct CheckInputs<'a> {
    /// The network.
    pub network_id: &'a [u8; 32],
    /// The invite.
    pub invite_id: &'a [u8; 8],
    /// The joiner's nonce, opened in `J_REVEAL`.
    pub n_j: &'a [u8; 32],
    /// The issuer's nonce.
    pub n_a: &'a [u8; 32],
    /// The issuer's head.
    pub head: &'a [u8; 32],
    /// The completed member record.
    pub completed_record: &'a [u8],
}

/// §9.2 step 5: the check code, a number below 1,000,000 that is shown as six decimal
/// digits.
pub fn check_code<P: Provider>(p: &P, check_key: &[u8; 32], of: &CheckInputs<'_>) -> u32 {
    let record_hash = p.hash(&[of.completed_record]);
    let mac = p.hmac(
        check_key,
        &[
            b"k5p check",
            of.network_id,
            of.invite_id,
            of.n_j,
            of.n_a,
            of.head,
            &record_hash,
        ],
    );
    u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]) % 1_000_000
}

/// The join line an invite's issuer gives the joiner (§9.2):
/// `k5n1:<code>@<hub address>:<port>/<hub S, base32>/<network_id, base32>`, base32 in
/// RFC 4648's alphabet in lower case, without padding.
pub struct JoinLine {
    /// The join code, as [`normalize_code`] reads it.
    pub code: Zeroizing<[u8; 20]>,
    /// The hub's address, an IPv4 address as `::ffff:a.b.c.d`.
    pub addr: [u8; 16],
    /// The hub's port.
    pub port: u16,
    /// The hub's static key `S`.
    pub hub_s: [u8; 32],
    /// The network: entry 0's `entry_id`.
    pub network_id: [u8; 32],
}

const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// 32 bytes as 52 characters of lower-case base32 without padding.
pub fn base32_of(bytes: &[u8; 32]) -> String {
    let (mut out, mut acc, mut bits) = (String::with_capacity(52), 0u32, 0u32);
    for byte in bytes {
        acc = (acc << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(BASE32[((acc >> bits) & 31) as usize]));
        }
    }
    // 256 bits are 51 characters and one bit: the last character holds it, high.
    out.push(char::from(BASE32[((acc << (5 - bits)) & 31) as usize]));
    out
}

/// The 32 bytes of 52 characters of lower-case base32 without padding. `None` for any
/// other length, a character outside the alphabet (an upper-case one too), or spare
/// bits that are not zero: one value has one spelling.
fn base32_32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 52 {
        return None;
    }
    let (mut out, mut at, mut acc, mut bits) = ([0u8; 32], 0usize, 0u32, 0u32);
    for ch in text.bytes() {
        let value = BASE32.iter().position(|c| *c == ch)? as u32;
        acc = (acc << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            *out.get_mut(at)? = (acc >> bits) as u8;
            at += 1;
        }
    }
    (at == 32 && acc & ((1 << bits) - 1) == 0).then_some(out)
}

impl JoinLine {
    /// Reads a join line. `None` if it is not one: the prefix, a code that
    /// [`normalize_code`] refuses, an address and port that do not parse (an IPv6
    /// address is written in brackets, `[2001:db8::1]:5000`) or are not in their one
    /// spelling (control draft 81: a port with no leading zero, an IPv4 address in
    /// dotted decimal and never as an IPv4-mapped IPv6 one, an IPv6 address in RFC
    /// 5952's canonical form), port 0, either key not 52 characters of base32, or
    /// anything left over.
    pub fn parse(line: &str) -> Option<JoinLine> {
        let rest = line.trim().strip_prefix("k5n1:")?;
        let (code, rest) = rest.split_once('@')?;
        let mut parts = rest.split('/');
        let (at, hub_s, network_id) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() {
            return None;
        }
        let text = at;
        let at: core::net::SocketAddr = text.parse().ok()?;
        let addr = match at.ip() {
            core::net::IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
            // An IPv4 address has one spelling, the dotted one.
            core::net::IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => return None,
            core::net::IpAddr::V6(v6) => v6.octets(),
        };
        // One spelling: what was read is what would be written (the formatter writes a
        // port with no leading zero and an IPv6 address in RFC 5952's form).
        if at.to_string() != text {
            return None;
        }
        if at.port() == 0 {
            return None;
        }
        Some(JoinLine {
            code: normalize_code(code)?,
            addr,
            port: at.port(),
            hub_s: base32_32(hub_s)?,
            network_id: base32_32(network_id)?,
        })
    }

    /// Writes the line, the code as its 20 characters.
    pub fn write(&self) -> String {
        let mut v4 = [0u8; 4];
        v4.copy_from_slice(&self.addr[12..]);
        let at = if self.addr[..10] == [0; 10] && self.addr[10..12] == [0xff, 0xff] {
            core::net::SocketAddr::from((v4, self.port))
        } else {
            core::net::SocketAddr::from((self.addr, self.port))
        };
        format!(
            "k5n1:{}@{at}/{}/{}",
            core::str::from_utf8(&self.code[..]).unwrap_or(""),
            base32_of(&self.hub_s),
            base32_of(&self.network_id)
        )
    }
}
