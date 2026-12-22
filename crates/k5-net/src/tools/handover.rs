//! The switch to the standby key, and the standby's one move (control §5.3; re-root part
//! 2; the release review's conditions: Touch ID on every decrypt, the seed sealed straight
//! to the new host's key, the move recorded at both ends).
//!
//! ```text
//! the new signer host:  k5net standby receive --prepare [--out FILE] [--config PATH]
//!                         a one-time transport key, its public half signed by this
//!                         host's device key
//! the laptop:           k5net reroot cosign-standby <approved> --to <device-key-fp>
//!                         --transport <transport-file> [--confirm <entry id>]
//!                         [--out FILE] [--config PATH]
//!                         the switch co-signed by the standby, and its seed sealed to the
//!                         transport key, behind ONE Touch ID
//! the new signer host:  k5net standby receive --take <move-file> --reroot <cosigned>
//!                         the re-root judged by this host's own roster; the seed opened,
//!                         checked against the re-root's active key, kept as this host's
//!                         signer key; a receipt signed by it; the move in this host's log
//!                       k5net standby receipt [--out FILE]
//!                         a lost receipt made again, by the moved key, for the same take
//! the laptop:           k5net standby moved <receipt-file>
//!                         the receipt checked against the switch and the transport key
//!                         this Mac sealed to; the record kept; this Mac's sealed copy
//!                         destroyed
//! ```
//!
//! **The transport key** is X25519 and ML-KEM-768 together, from the provider the daemon
//! uses (no new crate). Its secret half (the X25519 key and ML-KEM's 64-byte key-generation
//! seed) is kept as the signer key is on this host: sealed by `systemd-creds` to its TPM
//! with `signer-key sealed`, otherwise a 0600 file in `keys/`. Its public half is signed
//! by the host's device key over the network's id, the host's `peer_id` and both keys
//! (label `"k5net standby transport"`).
//!
//! **The move file** seals the 32-byte seed: an ephemeral X25519 key and an ML-KEM
//! encapsulation to the transport key; both shared secrets through HKDF (salt
//! `"k5net standby move"`), the key bound to the network's id, the re-root's id, the
//! transport key's hash, the ephemeral key, the KEM ciphertext and the host's `peer_id`,
//! which are also the AEAD's associated data (ChaCha20-Poly1305; the key is used once).
//! Opening it needs both secrets: nothing from it on the path, now or after a quantum
//! computer breaks one of the two exchanges.
//!
//! **The receipt** is a signature by the moved key itself over the network's id, the
//! re-root's id and the transport key's hash (label `"k5net standby receipt"`): only a
//! host that opened the move file can make it. The laptop destroys its sealed copy only
//! after it verifies one, so the key is never in neither place.
//!
//! **What an attacker gets** (the run sheet says the same):
//! - on the path (reads and changes the files): nothing from the move file; a changed one
//!   is refused; one replayed to another host does not open; a transport key of its own
//!   is refused unless it forges a hybrid signature of the member both approvers saw;
//! - on the laptop's disk before the switch: the sealed seed, which opens only in this
//!   Mac's Enclave behind the owner's finger; the record and the log hold no secret;
//! - on the laptop while `cosign-standby` runs: the seed, in that process's memory, for
//!   one command (the cost of the laptop's standby);
//! - on the laptop's disk after the receipt: nothing. **Stated limit:** a copy of the
//!   sealed file taken earlier still opens on this Mac with this finger. The retiring
//!   re-root (a brand-new signer key made on the new host, control §5.4) makes every such
//!   copy open a key every machine refuses;
//! - on the new host: the signer key, as any signer key is kept there. The transport key
//!   is destroyed once the seed is taken.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use k5control::entry::{Change, SignedEntry};
use k5control::sig::{HYBRID_SIG_LEN, HybridSecret, Rnd, hybrid_verify};
use k5control::state::{HybridPublic, State};
use k5p_crypto::{
    AeadAlg, DH_LEN, KEM_CT_LEN, KEM_EK_LEN, KEM_ENCAPS_SEED_LEN, KEM_KEYGEN_SEED_LEN, NONCE_LEN,
    Provider, TAG_LEN, Zeroizing,
};

use super::standby::{self, PUBLIC_LEN};
use super::{Fail, Opts, Os, fp128, load_config, name_text, own_machine, short, write_new};
use crate::config::Config;
use crate::hex;

/// The label of the transport key's signature.
pub const TRANSPORT_LABEL: &[u8] = b"k5net standby transport";
/// The label of the receipt's signature.
pub const RECEIPT_LABEL: &[u8] = b"k5net standby receipt";
/// HKDF's salt for the move file's key.
pub const MOVE_SALT: &[u8] = b"k5net standby move";
/// The transport key's secret, as a file or a credential: its name.
pub const TRANSPORT_SECRET: &str = "standby-transport";
/// The transport key's public half, in the state directory: its default name.
pub const TRANSPORT_PUBLIC: &str = "standby-transport.public";
/// The first byte of the transport secret's file (its version).
pub const SECRET_VERSION: u8 = 0x54;
/// The transport secret's length: the version, X25519's 32 bytes, ML-KEM's 64.
pub const SECRET_LEN: usize = 1 + DH_LEN + KEM_KEYGEN_SEED_LEN;

const TRANSPORT_MAGIC: &[u8; 8] = b"k5netstp";
const MOVE_MAGIC: &[u8; 8] = b"k5netmov";
const RECEIPT_MAGIC: &[u8; 8] = b"k5netrcp";
const VERSION: u8 = 1;

/// The transport key's public half, signed by the host's device key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transport {
    /// The network.
    pub network_id: [u8; 32],
    /// The host: a role-5 member of the switch's state.
    pub peer_id: [u8; 16],
    /// X25519.
    pub x25519: [u8; DH_LEN],
    /// ML-KEM-768's encapsulation key.
    pub ek: Box<[u8; KEM_EK_LEN]>,
    /// The device key's hybrid signature over the bytes before it.
    pub sig: Box<[u8; HYBRID_SIG_LEN]>,
}

/// The length of a [`Transport`] file.
pub const TRANSPORT_LEN: usize = 8 + 1 + 32 + 16 + DH_LEN + KEM_EK_LEN + HYBRID_SIG_LEN;

impl Transport {
    /// The bytes the signature covers.
    pub fn signed_part(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(TRANSPORT_LEN);
        b.extend_from_slice(TRANSPORT_MAGIC);
        b.push(VERSION);
        b.extend_from_slice(&self.network_id);
        b.extend_from_slice(&self.peer_id);
        b.extend_from_slice(&self.x25519);
        b.extend_from_slice(&self.ek[..]);
        b
    }

    /// The file's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = self.signed_part();
        b.extend_from_slice(&self.sig[..]);
        b
    }

    /// Reads a transport file, exactly.
    pub fn decode(b: &[u8]) -> Result<Transport, String> {
        if b.len() != TRANSPORT_LEN || &b[..8] != TRANSPORT_MAGIC || b[8] != VERSION {
            return Err(
                "not a transport key (`k5net standby receive --prepare` writes one)".into(),
            );
        }
        let mut at = 9;
        let mut take = |n: usize| {
            let s = &b[at..at + n];
            at += n;
            s
        };
        Ok(Transport {
            network_id: take(32).try_into().expect("32"),
            peer_id: take(16).try_into().expect("16"),
            x25519: take(DH_LEN).try_into().expect("32"),
            ek: Box::new(take(KEM_EK_LEN).try_into().expect("ek")),
            sig: Box::new(take(HYBRID_SIG_LEN).try_into().expect("sig")),
        })
    }

    /// Its hash: what the move file and the receipt name it by.
    pub fn hash<P: Provider>(&self, p: &P) -> [u8; 32] {
        p.hash(&[b"k5net standby transport hash", &self.encode()])
    }

    /// Its fingerprint, for screens: 128 bits of the whole file.
    pub fn fingerprint<P: Provider>(&self, p: &P) -> String {
        fp128(p, b"k5net standby transport", &self.encode())
    }

    /// The signature verifies under `device` (the host's device key, as a state lists it).
    pub fn verify(&self, device: &HybridPublic) -> bool {
        hybrid_verify(device, TRANSPORT_LABEL, &self.signed_part(), &self.sig).is_ok()
    }
}

/// The transport key's secret half, in memory only (wiped when dropped).
pub struct TransportSecret {
    x25519: Zeroizing<[u8; DH_LEN]>,
    kem_seed: Zeroizing<[u8; KEM_KEYGEN_SEED_LEN]>,
}

impl TransportSecret {
    /// A new one, from the system's generator.
    pub fn generate() -> Result<TransportSecret, Fail> {
        let mut x = Zeroizing::new([0u8; DH_LEN]);
        let mut k = Zeroizing::new([0u8; KEM_KEYGEN_SEED_LEN]);
        crate::random::os_random(&mut x[..])
            .and_then(|()| crate::random::os_random(&mut k[..]))
            .map_err(|e| Fail::no(format!("the generator: {e}")))?;
        Ok(TransportSecret {
            x25519: x,
            kem_seed: k,
        })
    }

    /// Its bytes as kept: the version, then both secrets.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut b = Zeroizing::new(Vec::with_capacity(SECRET_LEN));
        b.push(SECRET_VERSION);
        b.extend_from_slice(&self.x25519[..]);
        b.extend_from_slice(&self.kem_seed[..]);
        b
    }

    /// Read back from its bytes.
    pub fn from_bytes(b: &[u8]) -> Result<TransportSecret, String> {
        if b.len() != SECRET_LEN || b[0] != SECRET_VERSION {
            return Err("not a transport secret".into());
        }
        let mut x = Zeroizing::new([0u8; DH_LEN]);
        let mut k = Zeroizing::new([0u8; KEM_KEYGEN_SEED_LEN]);
        x.copy_from_slice(&b[1..1 + DH_LEN]);
        k.copy_from_slice(&b[1 + DH_LEN..]);
        Ok(TransportSecret {
            x25519: x,
            kem_seed: k,
        })
    }

    /// The public keys it gives: X25519's and ML-KEM's.
    pub fn public<P: Provider>(&self, p: &P) -> ([u8; DH_LEN], Box<[u8; KEM_EK_LEN]>) {
        let pair = p.kem_keygen(&self.kem_seed);
        (p.dh_public(&self.x25519), Box::new(pair.ek))
    }
}

/// The move file: the seed sealed to a transport key, for one re-root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Move {
    /// The network.
    pub network_id: [u8; 32],
    /// The switch's re-root.
    pub reroot_id: [u8; 32],
    /// The transport key it is sealed to ([`Transport::hash`]).
    pub transport_hash: [u8; 32],
    /// The sender's ephemeral X25519 key.
    pub eph: [u8; DH_LEN],
    /// ML-KEM's ciphertext.
    pub kem_ct: Box<[u8; KEM_CT_LEN]>,
    /// The sealed seed.
    pub sealed: [u8; 32],
    /// The AEAD's tag.
    pub tag: [u8; TAG_LEN],
}

/// The length of a [`Move`] file.
pub const MOVE_LEN: usize = 8 + 1 + 32 + 32 + 32 + DH_LEN + KEM_CT_LEN + 32 + TAG_LEN;

impl Move {
    /// The file's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(MOVE_LEN);
        b.extend_from_slice(MOVE_MAGIC);
        b.push(VERSION);
        b.extend_from_slice(&self.network_id);
        b.extend_from_slice(&self.reroot_id);
        b.extend_from_slice(&self.transport_hash);
        b.extend_from_slice(&self.eph);
        b.extend_from_slice(&self.kem_ct[..]);
        b.extend_from_slice(&self.sealed);
        b.extend_from_slice(&self.tag);
        b
    }

    /// Reads a move file, exactly.
    pub fn decode(b: &[u8]) -> Result<Move, String> {
        if b.len() != MOVE_LEN || &b[..8] != MOVE_MAGIC || b[8] != VERSION {
            return Err("not a move file (`k5net reroot cosign-standby` writes one)".into());
        }
        let mut at = 9;
        let mut take = |n: usize| {
            let s = &b[at..at + n];
            at += n;
            s
        };
        Ok(Move {
            network_id: take(32).try_into().expect("32"),
            reroot_id: take(32).try_into().expect("32"),
            transport_hash: take(32).try_into().expect("32"),
            eph: take(DH_LEN).try_into().expect("32"),
            kem_ct: Box::new(take(KEM_CT_LEN).try_into().expect("ct")),
            sealed: take(32).try_into().expect("32"),
            tag: take(TAG_LEN).try_into().expect("16"),
        })
    }
}

/// What the key and the associated data are bound to: the network, the re-root, the
/// transport key, the ephemeral key, the KEM ciphertext, the host.
fn binding(m: &Move, t: &Transport) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&m.network_id);
    b.extend_from_slice(&m.reroot_id);
    b.extend_from_slice(&m.transport_hash);
    b.extend_from_slice(&m.eph);
    b.extend_from_slice(&m.kem_ct[..]);
    b.extend_from_slice(&t.peer_id);
    b
}

/// The move's AEAD key from both shared secrets.
fn move_key<P: Provider>(
    p: &P,
    dh: &[u8; DH_LEN],
    kss: &[u8; 32],
    bound: &[u8],
) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(dh);
    ikm.extend_from_slice(kss);
    let prk = p.hkdf_extract(MOVE_SALT, &ikm);
    let mut key = Zeroizing::new([0u8; 32]);
    let info = p.hash(&[b"k5net standby move key", bound]);
    p.hkdf_expand(&prk, &info, &mut key[..])
        .map_err(|_| "HKDF refused".to_string())?;
    Ok(key)
}

/// Seals `seed` to `t` for the re-root `reroot_id`.
pub fn seal_seed<P: Provider>(
    p: &P,
    t: &Transport,
    reroot_id: &[u8; 32],
    seed: &[u8; 32],
) -> Result<Move, Fail> {
    let mut eph = Zeroizing::new([0u8; DH_LEN]);
    let mut rand = Zeroizing::new([0u8; KEM_ENCAPS_SEED_LEN]);
    crate::random::os_random(&mut eph[..])
        .and_then(|()| crate::random::os_random(&mut rand[..]))
        .map_err(|e| Fail::no(format!("the generator: {e}")))?;
    let dh = p
        .dh(&eph, &t.x25519)
        .map_err(|_| Fail::no("the transport key's X25519 half is refused"))?;
    let (kem_ct, kss) = p
        .kem_encaps(&t.ek, &rand)
        .map_err(|_| Fail::no("the transport key's ML-KEM half is refused"))?;
    let mut m = Move {
        network_id: t.network_id,
        reroot_id: *reroot_id,
        transport_hash: t.hash(p),
        eph: p.dh_public(&eph),
        kem_ct: Box::new(kem_ct),
        sealed: *seed,
        tag: [0; TAG_LEN],
    };
    let bound = binding(&m, t);
    let key = move_key(p, &dh, &kss, &bound).map_err(Fail::no)?;
    m.tag = p.aead_seal(
        AeadAlg::ChaCha20Poly1305,
        &key,
        &[0; NONCE_LEN],
        &bound,
        &mut m.sealed,
    );
    if m.sealed == *seed {
        return Err(Fail::no("the move file would hold the seed in the clear"));
    }
    Ok(m)
}

/// Opens a move file with the transport key's secret: the seed, or why not (a move for
/// another transport key, another network, or one changed on the way).
pub fn open_move<P: Provider>(
    p: &P,
    secret: &TransportSecret,
    t: &Transport,
    m: &Move,
) -> Result<Zeroizing<[u8; 32]>, String> {
    if m.network_id != t.network_id {
        return Err("the move file is for another network".into());
    }
    if m.transport_hash != t.hash(p) {
        return Err("the move file is sealed to another transport key".into());
    }
    let dh = p
        .dh(&secret.x25519, &m.eph)
        .map_err(|_| "the move file's X25519 key is refused".to_string())?;
    let pair = p.kem_keygen(&secret.kem_seed);
    let kss = p.kem_decaps(&pair.dk, &m.kem_ct);
    let bound = binding(m, t);
    let key = move_key(p, &dh, &kss, &bound)?;
    let mut seed = Zeroizing::new(m.sealed);
    p.aead_open(
        AeadAlg::ChaCha20Poly1305,
        &key,
        &[0; NONCE_LEN],
        &bound,
        &mut seed[..],
        &m.tag,
    )
    .map_err(|_| {
        "the move file does not open: changed on the way, or not for this key".to_string()
    })?;
    Ok(seed)
}

/// The receipt: the moved key's signature over the network, the re-root and the
/// transport key's hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    /// The network.
    pub network_id: [u8; 32],
    /// The switch's re-root.
    pub reroot_id: [u8; 32],
    /// The transport key the seed came through.
    pub transport_hash: [u8; 32],
    /// The moved key's hybrid signature over the bytes before it.
    pub sig: Box<[u8; HYBRID_SIG_LEN]>,
}

/// The length of a [`Receipt`] file.
pub const RECEIPT_LEN: usize = 8 + 1 + 32 + 32 + 32 + HYBRID_SIG_LEN;

impl Receipt {
    /// The bytes the signature covers.
    pub fn signed_part(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(RECEIPT_LEN);
        b.extend_from_slice(RECEIPT_MAGIC);
        b.push(VERSION);
        b.extend_from_slice(&self.network_id);
        b.extend_from_slice(&self.reroot_id);
        b.extend_from_slice(&self.transport_hash);
        b
    }

    /// The file's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = self.signed_part();
        b.extend_from_slice(&self.sig[..]);
        b
    }

    /// Reads a receipt, exactly.
    pub fn decode(b: &[u8]) -> Result<Receipt, String> {
        if b.len() != RECEIPT_LEN || &b[..8] != RECEIPT_MAGIC || b[8] != VERSION {
            return Err("not a receipt (`k5net standby receive --take` writes one)".into());
        }
        Ok(Receipt {
            network_id: b[9..41].try_into().expect("32"),
            reroot_id: b[41..73].try_into().expect("32"),
            transport_hash: b[73..105].try_into().expect("32"),
            sig: Box::new(b[105..].try_into().expect("sig")),
        })
    }

    /// The signature verifies under `moved` (the standby's public half).
    pub fn verify(&self, moved: &HybridPublic) -> bool {
        hybrid_verify(moved, RECEIPT_LABEL, &self.signed_part(), &self.sig).is_ok()
    }
}

// ---------------------------------------------------------------------------------------
// The laptop: the switch co-signed by the standby, and the move.

/// Where the standby's seed comes from: in the program, this Mac's Secure Enclave behind
/// Touch ID ([`standby::open_seed`]); in the tests that run on Linux, a seed they hold.
pub trait SeedOpener {
    /// The standby's seed and public half, after the user's check with `reason`.
    fn open(&self, dir: &Path, reason: &str) -> Result<(Zeroizing<[u8; 32]>, HybridPublic), Fail>;
}

/// This Mac's Enclave.
pub struct Enclave;

impl SeedOpener for Enclave {
    fn open(&self, dir: &Path, reason: &str) -> Result<(Zeroizing<[u8; 32]>, HybridPublic), Fail> {
        let p = k5p_crypto::Selected::at_start_up().provider;
        standby::open_seed(&p, dir, reason)
    }
}

/// What `cosign-standby` judges before anything is shown: the switch (the standby made
/// active, `signer_gen` one up, a new standby that is neither of the two), its approvals
/// and form by the roster's own rule, and the transport key signed by a role-5 member of
/// the state the switch makes. The member's name and the state.
pub(crate) fn judge_switch<P: Provider>(
    p: &P,
    own: &State,
    machine: &k5roster::reroot::Machine,
    entry: &SignedEntry,
    t: &Transport,
    to: &str,
) -> Result<(String, State), Fail> {
    let Ok(Change::Reroot { state, .. }) = entry.body.change(p) else {
        return Err(Fail::no("not a re-root. Nothing was shown or signed"));
    };
    if state.signer != own.standby {
        return Err(Fail::no(
            "not a switch to this network's standby key: its state names another active signer \
             key. Nothing was shown or signed",
        ));
    }
    if own.signer_gen.checked_add(1) != Some(state.signer_gen) {
        return Err(Fail::no(
            "the switch's signer_gen is not this network's + 1. Nothing was shown or signed",
        ));
    }
    if state.standby == own.signer || state.standby == own.standby {
        return Err(Fail::no(
            "the switch's new standby is a key this network already names as a signer key. \
             Nothing was shown or signed",
        ));
    }
    machine.judge_submitted_reroot(p, entry).map_err(|why| {
        Fail::no(format!(
            "the switch is refused by the roster's own rule: {}. Nothing was shown or signed",
            super::reroot::refusal_text(&why)
        ))
    })?;
    if t.network_id != entry.body.network_id {
        return Err(Fail::no(
            "the transport key is another network's. Nothing was shown or signed",
        ));
    }
    let member = state
        .members
        .iter()
        .find(|m| m.peer_id == t.peer_id && m.role == 5)
        .ok_or_else(|| {
            Fail::no(format!(
                "the transport key names peer {}, which is no member with the role signer in \
                 the state this switch makes. Nothing was shown or signed",
                hex::encode(&t.peer_id)
            ))
        })?;
    // The receiving member is named on the command line by its device key's fingerprint
    // (`--to`, read from that machine's own `--prepare` screen): a transport key signed by
    // any other member, the old signer's machine among them, is refused (control §5.3).
    let typed = |text: &str| -> String {
        text.chars()
            .filter(|c| !matches!(c, ' ' | '-' | ':'))
            .flat_map(char::to_lowercase)
            .collect()
    };
    let named = state
        .members
        .iter()
        .find(|m| m.role == 5 && typed(&super::hybrid_fp(p, &m.device)) == typed(to))
        .ok_or_else(|| {
            Fail::no(
                "--to names no member with the role signer in the state this switch makes (its \
                 device key's fingerprint, as the new host's `standby receive --prepare` shows \
                 it). Nothing was shown or signed",
            )
        })?;
    if member.peer_id != named.peer_id {
        return Err(Fail::no(format!(
            "the transport key is {}'s, not {}'s, the member named with --to: whoever could swap \
             it would be handed the signer's key. Nothing was shown or signed",
            name_text(&member.name),
            name_text(&named.name)
        )));
    }
    if !t.verify(&member.device) {
        return Err(Fail::no(format!(
            "the transport key is not signed by {}'s device key: whoever could swap it would \
             be handed the signer's key. Nothing was shown or signed",
            name_text(&member.name)
        )));
    }
    Ok((name_text(&member.name), *state))
}

/// The standby's co-signature over the switch `entry` (k5-signer's `Standby`, judged
/// against `own`, this machine's state): its record (`records`) is saved by `save` BEFORE
/// the signature is made (control §4.3: one re-root for one `prev`, so a crash between the
/// two never leaves a signature the record does not hold), and again with the signed
/// entry. A `save` that fails signs nothing. The co-signed entry.
pub fn standby_sign<P: Provider>(
    p: &P,
    key: &HybridSecret,
    own: &State,
    entry: &[u8],
    records: k5signer::StandbyRecords,
    save: &mut dyn FnMut(&k5signer::StandbyRecords) -> Result<(), Fail>,
) -> Result<Vec<u8>, Fail> {
    let mut medium = k5signer::Standby::start(records);
    let refusal = |r: k5signer::StandbyRefusal| {
        Fail::no(format!(
            "the standby refuses to co-sign ({r:?}). Nothing was signed"
        ))
    };
    medium.prepare(p, key, own, entry).map_err(refusal)?;
    save(medium.records())?;
    let signed = medium
        .cosign(p, key, &mut Os, own, entry)
        .map_err(refusal)?;
    save(medium.records())?;
    Ok(signed.entry)
}

/// `k5net reroot cosign-standby <approved-file> --to <fingerprint> --transport <file> …`
/// with the seed
/// from `opener` (the program: this Mac's Enclave).
pub fn cosign_standby<P: Provider>(
    p: &P,
    args: &[String],
    out: &mut dyn Write,
    opener: &dyn SeedOpener,
) -> Result<(), Fail> {
    let o = Opts::parse(
        args,
        &[
            "to",
            "transport",
            "confirm",
            "out",
            "config",
            "approver-dir",
        ],
        &[],
    )?;
    let [approved] = &o.words[..] else {
        return Err(Fail::usage(super::reroot::USAGE));
    };
    let to = o.one("to")?.ok_or_else(|| {
        Fail::usage(
            "--to <fingerprint>: the receiving member's device key, as the new host's `standby \
             receive --prepare` shows it",
        )
    })?;
    let transport = o
        .one("transport")?
        .ok_or_else(|| Fail::usage("--transport <file>: the new signer host's transport key"))?;
    let cfg = load_config(&o.config()?)?;
    let machine = own_machine(p, &cfg)?;
    let own = machine.log().state().clone();
    let bytes = fs::read(approved).map_err(|e| Fail::no(format!("{approved}: {e}")))?;
    let mut entry = SignedEntry::decode(&bytes)
        .map_err(|m| Fail::no(format!("{approved}: not a signed entry ({m:?})")))?;
    if entry.cosign.is_some() {
        return Err(Fail::no(format!("{approved}: it is co-signed already")));
    }
    entry.cosign = None;
    let t =
        Transport::decode(&fs::read(transport).map_err(|e| Fail::no(format!("{transport}: {e}")))?)
            .map_err(|why| Fail::no(format!("{transport}: {why}")))?;
    let (member, state) = judge_switch(p, &own, &machine, &entry, &t, to)?;
    let dir = super::approver::dir_of(&o)?;
    let records = standby::read_records(&dir)?;
    let moved = standby::moved_records(&dir)?;
    let id = entry.body.entry_id(p);
    if records
        .positions
        .iter()
        .chain(moved.iter())
        .any(|pos| pos.prev == entry.body.prev && pos.entry_id != id)
    {
        return Err(Fail::no(format!(
            "this standby has signed another re-root on head {} already (its record, control \
             §4.3): it never signs a second. Nothing was shown or signed",
            short(&entry.body.prev)
        )));
    }
    let shown =
        k5roster::approve::review(p, &machine, &entry.body.encode(), None).map_err(|r| {
            Fail::no(format!(
                "not offered: {}. Nothing was signed",
                super::approve::refused_text(&r)
            ))
        })?;
    let form = "co-signed by the STANDBY key: the switch to it (control §5.3)";
    let view = super::reroot::Screen::of(p, &machine, &entry.body, &shown, form);
    let hex_id = hex::encode(&id);
    let what = format!(
        "co-sign as the standby signer, and move the key to {member}, record {}, transport \
         key {}",
        super::member_fp(
            p,
            state
                .members
                .iter()
                .find(|m| m.peer_id == t.peer_id)
                .expect("judged")
        ),
        t.fingerprint(p)
    );
    let _ = writeln!(out, "{}  {what}", view.text());
    let Some(confirm) = o.one("confirm")? else {
        let _ = writeln!(
            out,
            "nothing was decrypted or signed. To do exactly this: the same command with \
             --confirm {hex_id}"
        );
        return Ok(());
    };
    if !confirm.eq_ignore_ascii_case(&hex_id) {
        return Err(Fail::no(format!(
            "--confirm {confirm} is not this re-root's entry id {hex_id}. Nothing was signed"
        )));
    }
    let file = o.one("out")?.map_or_else(
        || PathBuf::from(format!("k5net-{}.cosigned", &hex_id[..8])),
        PathBuf::from,
    );
    let move_file = PathBuf::from(format!("{}.move", file.display()));
    for f in [&file, &move_file] {
        if f.exists() {
            return Err(Fail::no(format!(
                "{} exists: a tool never writes over a file",
                f.display()
            )));
        }
    }
    // One Touch ID, its prompt both things; then, in memory and in this order: the seed,
    // the record written, the co-signature, its check, the seed sealed to the transport
    // key, the seed forgotten.
    let reason = super::approver::bounded_prompt(
        format!("k5net: {what}; RE-ROOT {hex_id}"),
        &view.prompt_parts(),
    );
    let (seed, public) = opener.open(&dir, &reason)?;
    let key = HybridSecret::from_seed(p, &seed).map_err(|_| Fail::no("the seed made no key"))?;
    if key.public() != &public || public != own.standby {
        return Err(Fail::no(
            "the opened seed is not this network's standby key. Nothing was signed",
        ));
    }
    let signed = standby_sign(p, &key, &own, &entry.encode(), records, &mut |r| {
        standby::write_records(&dir, r)
    })?;
    let co = SignedEntry::decode(&signed).expect("the medium wrote an entry");
    co.verify_cosign(&own.standby).map_err(|_| {
        Fail::no("the co-signature does not verify under the standby key: not used")
    })?;
    let m = seal_seed(p, &t, &id, &seed)?;
    drop(key);
    drop(seed);
    write_new(&file, &signed, 0o600)?;
    write_new(&move_file, &m.encode(), 0o600)?;
    write_new(
        &PathBuf::from(format!("{}.file", file.display())),
        &importable(p, &signed)?,
        0o644,
    )?;
    standby::log_line(
        &dir,
        &format!(
            "switch co-signed: re-root {hex_id}; moved to {member} (peer {}), transport key \
             {}; transport hash {}",
            hex::encode(&t.peer_id),
            t.fingerprint(p),
            hex::encode(&m.transport_hash)
        ),
    )?;
    let _ = writeln!(
        out,
        "co-signed by the standby and sealed to {member}'s transport key: {} and {}\nnext: \
         publish the re-root (`k5net import {}.file` on any machine, or a hub); carry {} to {member} \
         and run `k5net standby receive --take <move-file> --reroot <the co-signed file>` \
         there; then `k5net standby moved <receipt>` here",
        file.display(),
        move_file.display(),
        file.display(),
        move_file.display()
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------
// The new signer host.

/// A signed entry as a file `k5net import` reads (control §5.1: the control message in
/// K5P §8.1's container, cut the one way a file is cut).
pub fn importable<P: Provider>(p: &P, entry: &[u8]) -> Result<Vec<u8>, Fail> {
    let messages = k5control::file::export_entry(p, entry)
        .map_err(|e| Fail::no(format!("the entry as a file: {e:?}")))?;
    k5control::file::write(&messages).map_err(|e| Fail::no(format!("the entry as a file: {e:?}")))
}

/// Where this host keeps the transport secret: beside its signer key.
fn secret_place(cfg: &Config) -> PathBuf {
    if cfg.signer_key_sealed {
        cfg.signer_credential
            .parent()
            .unwrap_or(Path::new("/"))
            .join(format!("{TRANSPORT_SECRET}.cred"))
    } else {
        cfg.state_dir.join("keys").join(TRANSPORT_SECRET)
    }
}

fn keep_secret(cfg: &Config, secret: &TransportSecret) -> Result<PathBuf, Fail> {
    let place = secret_place(cfg);
    if place.symlink_metadata().is_ok() {
        return Err(Fail::no(format!(
            "{}: a transport key is there already (one move at a time; `--take` destroys \
             it). Nothing was made",
            place.display()
        )));
    }
    let bytes = secret.to_bytes();
    if cfg.signer_key_sealed {
        crate::sealed::encrypt_named(&bytes, &place, TRANSPORT_SECRET).map_err(Fail::no)?;
    } else {
        write_new(&place, &bytes, 0o600)?;
    }
    Ok(place)
}

fn open_secret(cfg: &Config) -> Result<TransportSecret, Fail> {
    let place = secret_place(cfg);
    let bytes = if cfg.signer_key_sealed {
        crate::sealed::open_named(&place, TRANSPORT_SECRET, SECRET_LEN).map_err(Fail::no)?
    } else {
        Zeroizing::new(
            super::approver::read_private_max(&place, SECRET_LEN + 1)
                .map_err(|f| Fail::no(format!("{} (no transport key: --prepare)", f.msg)))?,
        )
    };
    TransportSecret::from_bytes(&bytes)
        .map_err(|why| Fail::no(format!("{}: {why}", place.display())))
}

/// Overwrites a file with zeros, syncs it, and removes it.
fn destroy(path: &Path) -> Result<(), Fail> {
    let len = fs::metadata(path)
        .map_err(|e| Fail::no(format!("{}: {e}", path.display())))?
        .len();
    fs::write(path, vec![0u8; len as usize])
        .and_then(|()| fs::OpenOptions::new().write(true).open(path)?.sync_all())
        .and_then(|()| fs::remove_file(path))
        .map_err(|e| Fail::no(format!("{}: {e}", path.display())))
}

/// `k5net standby receive …`.
pub fn receive_main<P: Provider>(p: &P, args: &[String], out: &mut dyn Write) -> Result<(), Fail> {
    let o = Opts::parse(
        args,
        &["take", "reroot", "out", "config", "transport"],
        &["prepare"],
    )?;
    let cfg = load_config(&o.config()?)?;
    match (o.has("prepare"), o.one("take")?) {
        (true, None) => prepare(p, &cfg, o.one("out")?, out),
        (false, Some(m)) => {
            let reroot = o
                .one("reroot")?
                .ok_or_else(|| Fail::usage("--take needs --reroot <the co-signed switch>"))?;
            take(
                p,
                &cfg,
                Path::new(m),
                Path::new(reroot),
                o.one("transport")?,
                o.one("out")?,
                out,
            )
        }
        _ => Err(Fail::usage(standby::USAGE)),
    }
}

/// `--prepare`: a transport key, its secret kept as this host's signer key is kept, its
/// public half signed by the device key and written (0644).
pub fn prepare<P: Provider>(
    p: &P,
    cfg: &Config,
    out_file: Option<&str>,
    out: &mut dyn Write,
) -> Result<(), Fail> {
    let machine = own_machine(p, cfg)?;
    let keys = cfg.state_dir.join("keys");
    let device = crate::node::run::read_signing_key(&keys, crate::node::KeyKind::Device)
        .map_err(|e| Fail::no(format!("{}: the device key: {e}", keys.display())))?;
    let seed: &[u8; 32] = device
        .bytes()
        .try_into()
        .map_err(|_| Fail::no("the device key's seed is 32 bytes"))?;
    let device =
        HybridSecret::from_seed(p, seed).map_err(|_| Fail::no("the device key made no key"))?;
    let peer_id = k5control::state::peer_id(p, device.public());
    if !machine
        .log()
        .state()
        .members
        .iter()
        .any(|m| m.peer_id == peer_id)
    {
        return Err(Fail::no(format!(
            "this machine (peer {}) is no member of its network yet: install it as a member \
             first. Nothing was made",
            hex::encode(&peer_id)
        )));
    }
    let file = out_file.map_or_else(|| cfg.state_dir.join(TRANSPORT_PUBLIC), PathBuf::from);
    if file.exists() {
        return Err(Fail::no(format!(
            "{} exists: a tool never writes over a file",
            file.display()
        )));
    }
    let secret = TransportSecret::generate()?;
    let (x25519, ek) = secret.public(p);
    let mut t = Transport {
        network_id: machine.log().network_id(),
        peer_id,
        x25519,
        ek,
        sig: Box::new([0; HYBRID_SIG_LEN]),
    };
    t.sig = device
        .sign(TRANSPORT_LABEL, &t.signed_part(), Rnd::fresh(&mut Os))
        .map_err(|_| Fail::no("the device key could not sign"))?;
    if !t.verify(device.public()) {
        return Err(Fail::no(
            "the transport key's signature does not verify: not kept",
        ));
    }
    let place = keep_secret(cfg, &secret)?;
    drop(secret);
    if let Err(f) = write_new(&file, &t.encode(), 0o644) {
        let _ = fs::remove_file(&place);
        return Err(f);
    }
    let _ = writeln!(
        out,
        "a transport key for the standby's move, its secret kept at {} and its public half, \
         signed by this machine's device key, written to {} (fingerprint {}).\nthis machine's \
         device key: {}\nnext: carry the file to the laptop that holds the standby and type \
         this machine's device key there, read from this screen: `k5net reroot \
         cosign-standby <approved> --to <device key> --transport <this file>`",
        place.display(),
        file.display(),
        t.fingerprint(p),
        super::hybrid_fp(p, device.public())
    );
    Ok(())
}

/// What `--take` judges of the co-signed switch by this host's own roster, before the
/// transport key is opened: a switch to this network's standby key (its active key the
/// standby, `signer_gen` one up), that the roster has applied (its last re-root) or
/// holds, or else that the roster's own rule (§4.3, as the signer judges a submission)
/// and an approver's review would take on this host's head; and co-signed by the key it
/// makes active. A re-root and move file made up by anyone else is refused here: nothing
/// is sealed, and the transport key is kept. The state the switch makes.
pub(crate) fn judge_take<P: Provider>(
    p: &P,
    machine: &k5roster::reroot::Machine,
    entry: &SignedEntry,
) -> Result<State, Fail> {
    let Ok(Change::Reroot { state, .. }) = entry.body.change(p) else {
        return Err(Fail::no(
            "not a re-root. Nothing was taken; the transport key is kept",
        ));
    };
    let log = machine.log();
    let own = log.state();
    if entry.body.network_id != log.network_id() {
        return Err(Fail::no(
            "the re-root is another network's. Nothing was taken; the transport key is kept",
        ));
    }
    let id = entry.body.entry_id(p);
    if log.last_reroot() == id {
        // Applied here: the roster judged it whole when it took it.
        if own.signer != state.signer {
            return Err(Fail::no(
                "the re-root is this roster's last, but its active signer key is not the one \
                 this roster names now. Nothing was taken; the transport key is kept",
            ));
        }
    } else {
        if state.signer != own.standby || own.signer_gen.checked_add(1) != Some(state.signer_gen) {
            return Err(Fail::no(
                "not a switch to this network's standby key (this host's roster): its state \
                 names another active signer key or signer_gen. Nothing was taken; the \
                 transport key is kept",
            ));
        }
        if !machine.held().contains(&id) {
            machine.judge_submitted_reroot(p, entry).map_err(|why| {
                Fail::no(format!(
                    "the switch is refused by this host's roster: {}. Nothing was taken; the \
                     transport key is kept",
                    super::reroot::refusal_text(&why)
                ))
            })?;
            k5roster::approve::review(p, machine, &entry.body.encode(), None).map_err(|r| {
                Fail::no(format!(
                    "the switch is refused by this host's roster: {}. Nothing was taken; the \
                     transport key is kept",
                    super::approve::refused_text(&r)
                ))
            })?;
        }
    }
    entry.verify_cosign(&state.signer).map_err(|_| {
        Fail::no(
            "the re-root is not co-signed by the key its state names as active (the standby). \
             Nothing was taken; the transport key is kept",
        )
    })?;
    Ok(*state)
}

/// `--take`: the move file opened with the transport key, the seed checked against the
/// active signer key of the co-signed switch, kept as this host's signer key; the
/// transport key destroyed; a receipt signed by the moved key.
pub fn take<P: Provider>(
    p: &P,
    cfg: &Config,
    move_path: &Path,
    reroot_path: &Path,
    transport_file: Option<&str>,
    out_file: Option<&str>,
    out: &mut dyn Write,
) -> Result<(), Fail> {
    let read =
        |path: &Path| fs::read(path).map_err(|e| Fail::no(format!("{}: {e}", path.display())));
    let m = Move::decode(&read(move_path)?)
        .map_err(|w| Fail::no(format!("{}: {w}", move_path.display())))?;
    let public_path =
        transport_file.map_or_else(|| cfg.state_dir.join(TRANSPORT_PUBLIC), PathBuf::from);
    let t = Transport::decode(&read(&public_path)?)
        .map_err(|w| Fail::no(format!("{}: {w}", public_path.display())))?;
    let entry = SignedEntry::decode(&read(reroot_path)?).map_err(|w| {
        Fail::no(format!(
            "{}: not a signed entry ({w:?})",
            reroot_path.display()
        ))
    })?;
    let reroot_id = entry.body.entry_id(p);
    if reroot_id != m.reroot_id {
        return Err(Fail::no(
            "the move file is for another re-root than the one given. Nothing was taken; the \
             transport key is kept",
        ));
    }
    let machine = own_machine(p, cfg)?;
    let state = judge_take(p, &machine, &entry)?;
    let secret = open_secret(cfg)?;
    let (x, ek) = secret.public(p);
    if x != t.x25519 || ek != t.ek {
        return Err(Fail::no(format!(
            "{} is not the public half of this host's transport key. Nothing was taken",
            public_path.display()
        )));
    }
    let seed = open_move(p, &secret, &t, &m).map_err(|why| {
        Fail::no(format!(
            "{why}. Nothing was taken; the transport key is kept for another try"
        ))
    })?;
    let key = HybridSecret::from_seed(p, &seed).map_err(|_| Fail::no("the seed made no key"))?;
    if key.public() != &state.signer {
        return Err(Fail::no(
            "the seed does not give the key the switch makes active. Nothing was taken; the \
             transport key is kept",
        ));
    }
    let receipt_file =
        out_file.map_or_else(|| cfg.state_dir.join("standby-receipt"), PathBuf::from);
    if receipt_file.exists() {
        return Err(Fail::no(format!(
            "{} exists: a tool never writes over a file",
            receipt_file.display()
        )));
    }
    // Kept as this host's signer key, as `k5net key --signer [--sealed]` keeps one.
    let mut file = Zeroizing::new(Vec::with_capacity(crate::node::run::KEY_FILE_LEN));
    file.push(crate::node::run::KEY_FILE_VERSION);
    file.extend_from_slice(&seed[..]);
    let kept = if cfg.signer_key_sealed {
        if cfg.signer_credential.symlink_metadata().is_ok() {
            return Err(Fail::no(format!(
                "{}: a signer key is sealed there already. Nothing was taken",
                cfg.signer_credential.display()
            )));
        }
        crate::sealed::encrypt_named(
            &file,
            &cfg.signer_credential,
            crate::sealed::credential_name(),
        )
        .map_err(Fail::no)?;
        cfg.signer_credential.clone()
    } else {
        let path = cfg
            .state_dir
            .join("keys")
            .join(crate::sealed::credential_name());
        write_new(&path, &file, 0o600)?;
        path
    };
    drop(file);
    // The host's own record of the move (no key material): written before the receipt,
    // so a receipt lost after this line can be made again (`k5net standby receipt`).
    let log = host_log(cfg);
    standby::append_line(
        &log,
        &format!(
            "{TAKEN} re-root {}; transport key {}; transport hash {}; moved key {}; network {}; \
             kept as {}",
            hex::encode(&reroot_id),
            t.fingerprint(p),
            hex::encode(&m.transport_hash),
            super::hybrid_fp(p, key.public()),
            hex::encode(&m.network_id),
            kept.display()
        ),
    )?;
    let r = sign_receipt(&key, m.network_id, reroot_id, m.transport_hash)?;
    drop(key);
    drop(seed);
    destroy(&secret_place(cfg))?;
    drop(secret);
    write_new(&receipt_file, &r.encode(), 0o644)?;
    standby::append_line(
        &log,
        &format!(
            "receipt: re-root {}; receipt {} written to {}; the transport key destroyed",
            hex::encode(&reroot_id),
            fp128(p, RECEIPT_LABEL, &r.encode()),
            receipt_file.display()
        ),
    )?;
    let _ = writeln!(
        out,
        "the standby's seed taken and kept as this host's signer key ({}); the transport key \
         destroyed; the move recorded in the receipt {} and in this host's log {}.\nnext: carry the \
         receipt to the laptop: `k5net standby moved <receipt>` (lost: `k5net standby receipt` \
         makes it again); set this host's configuration to `role signer` and start it",
        kept.display(),
        receipt_file.display(),
        log.display()
    );
    let _ = public_path;
    Ok(())
}

/// The new host's log of the move, in its state directory (0600, appended; the re-root,
/// the transport key's fingerprint and hash, the moved key's fingerprint, the receipt
/// made: no key material).
pub const HOST_LOG: &str = "standby-move.log";

/// How the host's log begins the line of a take.
const TAKEN: &str = "taken:";

fn host_log(cfg: &Config) -> PathBuf {
    cfg.state_dir.join(HOST_LOG)
}

/// The receipt for (`network_id`, `reroot_id`, `transport_hash`), signed by the moved key.
fn sign_receipt(
    key: &HybridSecret,
    network_id: [u8; 32],
    reroot_id: [u8; 32],
    transport_hash: [u8; 32],
) -> Result<Receipt, Fail> {
    let mut r = Receipt {
        network_id,
        reroot_id,
        transport_hash,
        sig: Box::new([0; HYBRID_SIG_LEN]),
    };
    r.sig = key
        .sign(RECEIPT_LABEL, &r.signed_part(), Rnd::fresh(&mut Os))
        .map_err(|_| Fail::no("the moved key could not sign the receipt"))?;
    Ok(r)
}

/// What the host's log says of its last take: the network, the re-root, the transport
/// key's hash and the moved key's fingerprint.
struct Taken {
    network_id: [u8; 32],
    reroot_id: [u8; 32],
    transport_hash: [u8; 32],
    moved_fp: String,
}

/// The host log's last take, or why there is none.
fn last_take(log: &Path) -> Result<Taken, Fail> {
    let text = fs::read_to_string(log).map_err(|e| {
        Fail::no(format!(
            "{}: {e}: this host has taken no standby's seed (`k5net standby receive --take`)",
            log.display()
        ))
    })?;
    let line = text
        .lines()
        .rev()
        .find(|l| l.starts_with(TAKEN))
        .ok_or_else(|| {
            Fail::no(format!(
                "{}: no take in this host's log: no receipt to make again",
                log.display()
            ))
        })?;
    let field = |name: &str| -> Result<&str, Fail> {
        line[TAKEN.len()..]
            .split(';')
            .map(str::trim)
            .find_map(|f| f.strip_prefix(name).map(str::trim))
            .ok_or_else(|| Fail::no(format!("{}: a take line with no {name}", log.display())))
    };
    let id = |name: &str| -> Result<[u8; 32], Fail> {
        hex::decode::<32>(field(name)?).ok_or_else(|| {
            Fail::no(format!(
                "{}: a take line's {name} is not 32 bytes",
                log.display()
            ))
        })
    };
    Ok(Taken {
        network_id: id("network ")?,
        reroot_id: id("re-root ")?,
        transport_hash: id("transport hash ")?,
        moved_fp: field("moved key ")?.to_string(),
    })
}

/// `k5net standby receipt [--out FILE] [--config PATH]` on the new signer host: the
/// receipt of its last take made again (one lost on the way to the laptop), for the same
/// re-root and transport key's hash its log names, signed by the key this host keeps,
/// which must still be the moved key. Nothing else is signed.
pub fn receipt_main<P: Provider>(p: &P, args: &[String], out: &mut dyn Write) -> Result<(), Fail> {
    let o = Opts::parse(args, &["out", "config"], &[])?;
    if !o.words.is_empty() {
        return Err(Fail::usage(standby::USAGE));
    }
    let cfg = load_config(&o.config()?)?;
    let log = host_log(&cfg);
    let taken = last_take(&log)?;
    let file = o
        .one("out")?
        .map_or_else(|| cfg.state_dir.join("standby-receipt"), PathBuf::from);
    if file.exists() {
        return Err(Fail::no(format!(
            "{} exists: a tool never writes over a file (--out FILE)",
            file.display()
        )));
    }
    let kept = crate::sealed::signer_key(&cfg)
        .map_err(|why| Fail::no(format!("the signer key: {why}")))?;
    let seed: &[u8; 32] = kept
        .bytes()
        .try_into()
        .map_err(|_| Fail::no("a signer key's seed is 32 bytes"))?;
    let key =
        HybridSecret::from_seed(p, seed).map_err(|_| Fail::no("the signer key made no key"))?;
    drop(kept);
    let fp = super::hybrid_fp(p, key.public());
    if fp != taken.moved_fp {
        return Err(Fail::no(format!(
            "the signer key this host keeps ({fp}) is not the moved key its log names ({}): a \
             receipt is signed by the moved key alone. Nothing was signed",
            taken.moved_fp
        )));
    }
    let r = sign_receipt(
        &key,
        taken.network_id,
        taken.reroot_id,
        taken.transport_hash,
    )?;
    drop(key);
    write_new(&file, &r.encode(), 0o644)?;
    standby::append_line(
        &log,
        &format!(
            "receipt made again: re-root {}; receipt {} written to {}",
            hex::encode(&taken.reroot_id),
            fp128(p, RECEIPT_LABEL, &r.encode()),
            file.display()
        ),
    )?;
    let _ = writeln!(
        out,
        "the receipt of this host's last take made again (re-root {}, the same transport key's \
         hash), signed by the moved key: {}\nnext: carry it to the laptop: `k5net standby moved \
         <receipt>`",
        hex::encode(&taken.reroot_id),
        file.display()
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------
// The laptop, after: the receipt, then the sealed copy destroyed.

/// `k5net standby moved <receipt>` on this Mac: the standby's public half read from its
/// files (the Enclave key loaded, no prompt), then [`moved_in`].
pub fn moved<P: Provider>(
    p: &P,
    dir: &Path,
    receipt: &Path,
    out: &mut dyn Write,
) -> Result<(), Fail> {
    let public = standby::public_of(p, dir, standby::Which::Current)?;
    let bytes = fs::read(receipt).map_err(|e| Fail::no(format!("{}: {e}", receipt.display())))?;
    moved_in(p, dir, &bytes, &public, out)
}

/// The receipt verified under `public` (the standby's public half), for a switch this
/// Mac's log says it co-signed and sealed to the receipt's transport key; only then the
/// record kept under a name of its own, the sealed copy overwritten and removed with its
/// public file, the next standby made the standby, and the move logged. Without a valid
/// receipt nothing is destroyed: the key is never in neither place.
pub fn moved_in<P: Provider>(
    p: &P,
    dir: &Path,
    receipt: &[u8],
    public: &[u8; PUBLIC_LEN],
    out: &mut dyn Write,
) -> Result<(), Fail> {
    let r = Receipt::decode(receipt).map_err(Fail::no)?;
    let moved = HybridPublic {
        ed: public[..32].try_into().expect("32"),
        mldsa: Box::new(public[32..].try_into().expect("1952")),
    };
    if !r.verify(&moved) {
        return Err(Fail::no(
            "the receipt is not signed by this standby key: the move is not shown done, and \
             this Mac's sealed copy stays",
        ));
    }
    let logged = fs::read_to_string(dir.join(standby::LOG_FILE)).unwrap_or_default();
    let id = hex::encode(&r.reroot_id);
    let cosigned: Vec<&str> = logged
        .lines()
        .filter(|l| l.starts_with(&format!("switch co-signed: re-root {id};")))
        .collect();
    if cosigned.is_empty() {
        return Err(Fail::no(format!(
            "the receipt is for re-root {id}, which this Mac's standby log does not name: not \
             the switch co-signed here. This Mac's sealed copy stays"
        )));
    }
    let hash = hex::encode(&r.transport_hash);
    if !cosigned
        .iter()
        .any(|l| l.ends_with(&format!("; transport hash {hash}")))
    {
        return Err(Fail::no(format!(
            "the receipt names the transport key {hash}, not the one this Mac sealed the seed \
             to for re-root {id} (its standby log): the move is not shown done. This Mac's \
             sealed copy stays"
        )));
    }
    // The record is kept (control §4.3: one re-root for one `prev`), under a name of its
    // own: a sealed copy restored later signs no second re-root on a head it signed on.
    let record = dir.join(standby::RECORD_FILE);
    if record.exists() {
        let kept = dir.join(format!("{}{}", standby::MOVED_RECORD_PREFIX, &id[..16]));
        if kept.exists() {
            return Err(Fail::no(format!(
                "{} exists: a tool never writes over a file. This Mac's sealed copy stays",
                kept.display()
            )));
        }
        fs::rename(&record, &kept)
            .map_err(|e| Fail::no(format!("{} to {}: {e}", record.display(), kept.display())))?;
    }
    destroy(&dir.join(standby::KEY_FILE))?;
    let public = dir.join(standby::PUBLIC_FILE);
    if public.exists() {
        fs::remove_file(&public).map_err(|e| Fail::no(format!("{}: {e}", public.display())))?;
    }
    let next = dir.join(standby::NEXT_KEY_FILE).exists();
    if next {
        for (from, to) in [
            (standby::NEXT_KEY_FILE, standby::KEY_FILE),
            (standby::NEXT_PUBLIC_FILE, standby::PUBLIC_FILE),
        ] {
            fs::rename(dir.join(from), dir.join(to))
                .map_err(|e| Fail::no(format!("{} to {}: {e}", from, to)))?;
        }
    }
    standby::log_line(
        dir,
        &format!(
            "moved: receipt for re-root {id} verified (receipt {}); the sealed copy destroyed{}",
            fp128(p, RECEIPT_LABEL, receipt),
            if next {
                "; the next standby is the standby now"
            } else {
                ""
            }
        ),
    )?;
    let _ = writeln!(
        out,
        "the receipt verifies under the moved key: this Mac's sealed copy is overwritten and \
         removed{}.\nSTATED LIMIT: a copy of the sealed file taken before now still opens on this \
         Mac with this finger. What makes it worthless: (1) the retiring re-root (a brand-new \
         signer key made on the new host, run after every switch: after it every copy opens a \
         key every machine refuses); (2) changing this Mac's fingers (kills every key made with \
         them, the approval key too: enrol again by a re-root; never while the retiring re-root \
         is held); (3) erasing the Mac",
        if next {
            "; the next standby is this Mac's standby now"
        } else {
            ""
        }
    );
    Ok(())
}

#[cfg(test)]
mod tests;
