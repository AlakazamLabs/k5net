//! The handshake's messages, as functions: what each side computes to build or open
//! INIT, RESP and CONF (`spec/k5p-v1.md` §4.1 to §4.5).
//!
//! These functions decide nothing about who a peer is, what it may do or how often.
//! The caller supplies those answers between the steps: the roster and `admit` after
//! [`open_init`], the pair key or join key before [`answer_init`], and the budgets and
//! the duplicate filter around both. Every random value is an argument.

use k5p_crypto::{
    CryptoError, KEM_CT_LEN, KEM_EK_LEN, KEY_LEN, Provider, TAG_LEN, Zeroizing, ct_eq,
};

use crate::keys::{
    Secret, SessionSecrets, biscuit_key, lane_key, lane_secret, mac1_key, resp_mac_key,
    session_secrets, transport_nonce,
};
use crate::state::{SymmetricState, aead_of, counter_nonce};
use crate::wire::{
    BISCUIT_LEN, BISCUIT_PLAIN_LEN, BiscuitPlain, CONF_LEN, Conf, INIT_LEN, Init, InitParts,
    PAYLOAD1_LEN, PAYLOAD2_LEN, Payload1, Payload2, PrincipalKind, RESP_LEN, Resp, RespParts,
    Suite, WireError, build_conf, build_init, build_resp, init_header, resp_header, set_conf_tag,
    set_init_mac1, set_init_mac2, set_resp_mac1,
};

/// The associated data of the biscuit's seal (§4.4).
pub const BISCUIT_AAD: &[u8] = b"k5p biscuit";

/// Why a handshake message was dropped. A drop changes nothing at the receiver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dropped {
    /// The bytes are not the message (a length, a header byte, a reserved field).
    Wire(WireError),
    /// A MAC or a tag did not verify, or a public value failed its check.
    Crypto,
    /// The message is well formed and authentic but breaks a rule of the handshake:
    /// a suite that differs from the INIT's, a flag that may not be set, a pre-shared
    /// key the receiver doesn't hold.
    Rule,
}

impl From<WireError> for Dropped {
    fn from(e: WireError) -> Self {
        Dropped::Wire(e)
    }
}

impl From<CryptoError> for Dropped {
    fn from(_: CryptoError) -> Self {
        Dropped::Crypto
    }
}

fn mac16<P: Provider>(p: &P, key: &[u8], data: &[u8]) -> Result<[u8; TAG_LEN], CryptoError> {
    p.mac(key, &[data])
}

fn to_array<const N: usize>(v: &[u8]) -> Result<[u8; N], CryptoError> {
    v.try_into().map_err(|_| CryptoError)
}

// ---------------------------------------------------------------------------
// The initiator (§4.1, §4.3, §4.5)
// ---------------------------------------------------------------------------

/// The random values one INIT uses. A retransmitted INIT uses none: it is the same
/// bytes.
pub struct InitRandom {
    /// The index this handshake is known by; it must be unused at the initiator.
    pub sender_index: u32,
    /// The ephemeral X25519 secret key.
    pub e_i: Secret,
    /// The seed of the ephemeral ML-KEM key pair.
    pub kem_seed: Zeroizing<[u8; 64]>,
}

/// What an initiator keeps between sending INIT and receiving RESP.
pub struct InitiatorHandshake {
    suite: Suite,
    state: SymmetricState,
    rmk: Secret,
    e_i: Secret,
    s_i: Secret,
    dk: Zeroizing<[u8; k5p_crypto::KEM_DK_LEN]>,
    sender_index: u32,
    payload1: Payload1,
    init: [u8; INIT_LEN],
}

impl core::fmt::Debug for InitiatorHandshake {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InitiatorHandshake")
            .field("suite", &self.suite)
            .field("sender_index", &self.sender_index)
            .finish_non_exhaustive()
    }
}

/// The pre-shared key an initiator mixes in when it opens a RESP (§4.3 step 6).
pub enum InitiatorPsk<'a> {
    /// The INIT named no pair key and is not a join: only a restricted RESP is valid.
    None,
    /// The INIT named this pair key.
    PairKey(&'a [u8; KEY_LEN]),
    /// The INIT is a join; this is the invite's `join_psk`.
    Join(&'a [u8; KEY_LEN]),
}

/// A handshake the initiator has completed: everything it needs to send CONF and run
/// the session.
pub struct InitiatorDone {
    /// CONF, ready to send and to resend unchanged.
    pub conf: [u8; CONF_LEN],
    /// The session's secrets.
    pub secrets: SessionSecrets,
    /// The session transcript hash.
    pub th: [u8; KEY_LEN],
    /// The responder's index for the session.
    pub responder_index: u32,
    /// Whether the session is restricted (§8.5).
    pub restricted: bool,
    /// What the responder said of its roster, and the lanes agreed.
    pub payload2: Payload2,
}

impl InitiatorHandshake {
    /// Builds an INIT to the responder whose static key is `s_r_pub` (§4.1). `mac2` is
    /// zeros; [`InitiatorHandshake::set_cookie`] fills it.
    pub fn start<P: Provider>(
        p: &P,
        suite: Suite,
        network_id: &[u8; 32],
        s_i: Secret,
        s_r_pub: &[u8; 32],
        payload1: Payload1,
        random: InitRandom,
    ) -> Result<Self, CryptoError> {
        let bytes = payload1.encode();
        Self::start_sealing(p, suite, network_id, s_i, s_r_pub, payload1, bytes, random)
    }

    /// [`InitiatorHandshake::start`], sealing `payload1_bytes` as payload 1. The two
    /// differ only under the `test-hooks` feature.
    // A private function: the eighth argument is the one the test hook varies.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_sealing<P: Provider>(
        p: &P,
        suite: Suite,
        network_id: &[u8; 32],
        s_i: Secret,
        s_r_pub: &[u8; 32],
        payload1: Payload1,
        payload1_bytes: [u8; crate::wire::PAYLOAD1_LEN],
        random: InitRandom,
    ) -> Result<Self, CryptoError> {
        let s_i_pub = p.dh_public(&s_i);
        let e_i_pub = p.dh_public(&random.e_i);
        let kem = p.kem_keygen(&random.kem_seed);

        let mut st = SymmetricState::new(p, suite, network_id, s_r_pub);
        st.mix_hash(p, &[&init_header(suite, random.sender_index)]);
        st.mix_hash(p, &[&e_i_pub]);
        st.mix_key(p, &e_i_pub)?;
        st.mix_key(p, &p.dh(&random.e_i, s_r_pub)?[..])?;
        let sealed_ek = st.encrypt_and_hash(p, &kem.ek)?;
        let sealed_s = st.encrypt_and_hash(p, &s_i_pub)?;
        st.mix_key(p, &p.dh(&s_i, s_r_pub)?[..])?;
        let sealed_p1 = st.encrypt_and_hash(p, &payload1_bytes)?;

        let mut init = build_init(&InitParts {
            suite,
            sender_index: random.sender_index,
            e_i: &e_i_pub,
            sealed_ek: &to_array(&sealed_ek)?,
            sealed_s: &to_array(&sealed_s)?,
            sealed_payload1: &to_array(&sealed_p1)?,
        });
        let mac1 = mac16(p, &mac1_key(p, s_r_pub), &init[..1368])?;
        set_init_mac1(&mut init, &mac1);
        let rmk = resp_mac_key(p, st.ck())?;
        Ok(InitiatorHandshake {
            suite,
            state: st,
            rmk,
            e_i: random.e_i,
            s_i,
            dk: kem.dk,
            sender_index: random.sender_index,
            payload1,
            init,
        })
    }

    /// The INIT's bytes. A retransmission sends these again.
    pub fn init(&self) -> &[u8; INIT_LEN] {
        &self.init
    }

    /// Test hook: the secrets it holds, in INTEROP.md §3.8's words. (`ss` is not among
    /// them: it is made from the RESP. Its copy of the static `s_i` is the machine's own
    /// key, not the handshake's.)
    #[cfg(feature = "test-hooks")]
    pub fn held_words(&self) -> Vec<String> {
        let mut words: Vec<String> = ["e_i", "dk_i", "ck", "rmk"].map(String::from).into();
        if self.state.holds_k() {
            words.push("k".into());
        }
        words
    }

    /// This handshake's index.
    pub fn sender_index(&self) -> u32 {
        self.sender_index
    }

    /// The INIT's `mac1`, which a cookie reply's seal is bound to (§4.6).
    pub fn mac1(&self) -> [u8; TAG_LEN] {
        let mut m = [0u8; TAG_LEN];
        m.copy_from_slice(&self.init[1368..1384]);
        m
    }

    /// `rmk`, the key of the RESP's `mac1` and the root of its fragments' key.
    pub fn rmk(&self) -> &[u8; KEY_LEN] {
        &self.rmk
    }

    /// Writes `mac2` from a cookie (§4.1). Nothing else in the INIT changes.
    pub fn set_cookie<P: Provider>(&mut self, p: &P, cookie: &[u8; 16]) -> Result<(), CryptoError> {
        let mac2 = mac16(p, cookie, &self.init[..1384])?;
        set_init_mac2(&mut self.init, &mac2);
        Ok(())
    }

    /// Whether a RESP is for this handshake and carries a valid `mac1` (§4.3 steps 1 to
    /// 3). This is all a forged RESP costs: one MAC.
    pub fn check_resp<P: Provider>(&self, p: &P, resp: &Resp<'_>) -> Result<(), Dropped> {
        hook!(step("4.3/1"));
        if resp.suite() != self.suite || resp.receiver_index() != self.sender_index {
            return Err(Dropped::Rule);
        }
        hook!(step("4.3/3"));
        let want = mac16(p, &self.rmk[..], resp.mac1_input())?;
        if !ct_eq(&want, &resp.mac1()) {
            return Err(Dropped::Crypto);
        }
        Ok(())
    }

    /// Opens a RESP (§4.3) and, if every check passes, returns the finished handshake
    /// with its CONF. Works on a copy of the state: a RESP that is dropped leaves this
    /// handshake exactly as it was, so the real one can still arrive.
    pub fn finish<P: Provider>(
        &self,
        p: &P,
        resp_bytes: &[u8],
        psk: &InitiatorPsk<'_>,
    ) -> Result<InitiatorDone, Dropped> {
        hook!(step("4.3/1"));
        let resp = Resp::parse(resp_bytes)?;
        self.check_resp(p, &resp)?;
        let join = self.payload1.join;
        // Step 4: a join is never restricted.
        hook!(step("4.3/4"));
        if join && resp.restricted() {
            return Err(Dropped::Rule);
        }
        let mut st = self.state.clone();
        // Step 5.
        hook!(step("4.3/5"));
        let e_r = resp.e_r();
        st.mix_hash(p, &[resp.header()]);
        st.mix_hash(p, &[&e_r]);
        st.mix_key(p, &e_r)?;
        st.mix_key(p, &p.dh(&self.e_i, &e_r)?[..])?;
        st.mix_key(p, &p.dh(&self.s_i, &e_r)?[..])?;
        let ct = st.decrypt_and_hash(p, resp.sealed_ct())?;
        let ct: [u8; KEM_CT_LEN] = to_array(&ct)?;
        let ss = p.kem_decaps(&self.dk, &ct);
        st.mix_key(p, &ss[..])?;
        // Step 6.
        hook!(step("4.3/6"));
        let zero = [0u8; KEY_LEN];
        let chosen: &[u8; KEY_LEN] = if resp.restricted() {
            &zero
        } else {
            match psk {
                InitiatorPsk::Join(k) if join => k,
                InitiatorPsk::PairKey(k) if !join => k,
                _ => return Err(Dropped::Rule),
            }
        };
        st.mix_key_and_hash(p, chosen)?;
        // Step 7.
        hook!(step("4.3/7"));
        let p2 = st.decrypt_and_hash(p, resp.sealed_payload2())?;
        let p2: [u8; PAYLOAD2_LEN] = to_array(&p2)?;
        let payload2 = Payload2::decode(&p2, self.payload1.lanes_offered)?;
        // Step 8.
        st.mix_hash(p, &[resp.biscuit()]);
        // Step 9 and §4.5.
        let th = *st.h();
        let secrets = session_secrets(p, st.ck(), &th)?;
        let biscuit: [u8; BISCUIT_LEN] = to_array(resp.biscuit())?;
        let mut conf = build_conf(self.suite, resp.sender_index(), &biscuit);
        let tag = conf_tag(p, self.suite, &secrets.c_i2r, &conf[..168])?;
        set_conf_tag(&mut conf, &tag);
        Ok(InitiatorDone {
            conf,
            secrets,
            th,
            responder_index: resp.sender_index(),
            restricted: resp.restricted(),
            payload2,
        })
    }
}

/// CONF's tag: an empty plaintext sealed with lane 0's initiator key and IV at counter
/// 0, with CONF's first 168 bytes as associated data (§4.5).
fn conf_tag<P: Provider>(
    p: &P,
    suite: Suite,
    c_i2r: &[u8; KEY_LEN],
    aad: &[u8],
) -> Result<[u8; TAG_LEN], CryptoError> {
    let ls = lane_secret(p, c_i2r, 0)?;
    let lk = lane_key(p, &ls)?;
    let mut empty: [u8; 0] = [];
    Ok(p.aead_seal(
        aead_of(suite),
        &lk.key,
        &transport_nonce(&lk.iv, 0),
        aad,
        &mut empty,
    ))
}

// ---------------------------------------------------------------------------
// The responder (§4.1 steps 1 to 5 and 8, §4.2, §4.4, §4.5)
// ---------------------------------------------------------------------------

/// Whether an INIT's or a cookie request's `mac1` is right for the responder's static
/// key (§4.1 step 2, §4.7). `covered` is the bytes the MAC covers.
pub fn mac1_is_valid<P: Provider>(
    p: &P,
    s_r_pub: &[u8; 32],
    covered: &[u8],
    mac1: &[u8; TAG_LEN],
) -> bool {
    match mac16(p, &mac1_key(p, s_r_pub), covered) {
        Ok(want) => ct_eq(&want, mac1),
        Err(_) => false,
    }
}

/// Whether an INIT's `mac2` is right for a cookie (§4.1 step 3).
pub fn mac2_is_valid<P: Provider>(p: &P, cookie: &[u8; 16], init: &Init<'_>) -> bool {
    match mac16(p, cookie, init.mac2_input()) {
        Ok(want) => ct_eq(&want, &init.mac2()),
        Err(_) => false,
    }
}

/// An INIT the responder has opened (§4.1 step 5): who it claims to be and what it
/// carries. Nothing has been decided yet about whether to answer.
pub struct OpenedInit {
    suite: Suite,
    state: SymmetricState,
    rmk: Secret,
    /// The initiator's index.
    pub sender_index: u32,
    /// The initiator's ephemeral X25519 public key.
    pub e_i: [u8; 32],
    /// The initiator's static key, as decrypted.
    pub s_i: [u8; 32],
    /// The initiator's ephemeral ML-KEM encapsulation key, which passed its check.
    pub ek_i: [u8; KEM_EK_LEN],
    /// Payload 1.
    pub payload1: Payload1,
}

impl core::fmt::Debug for OpenedInit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OpenedInit")
            .field("suite", &self.suite)
            .field("sender_index", &self.sender_index)
            .finish_non_exhaustive()
    }
}

impl OpenedInit {
    /// The suite the initiator chose.
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// `rmk`, from the state as it stands after INIT: the key of the RESP's `mac1` and
    /// the root of its fragments' key.
    pub fn rmk(&self) -> &[u8; KEY_LEN] {
        &self.rmk
    }
}

/// Opens an INIT with the responder's static key (§4.1 step 5). The caller has already
/// checked `mac1` and done the budget and filter work of steps 3 and 4.
pub fn open_init<P: Provider>(
    p: &P,
    network_id: &[u8; 32],
    s_r: &[u8; 32],
    init: &Init<'_>,
) -> Result<OpenedInit, Dropped> {
    open_init_with(p, network_id, s_r, &p.dh_public(s_r), init)
}

/// [`open_init`] for a responder that holds its public key `s_r_pub` already (the
/// public half of `s_r`): step 5's two X25519 operations and no third.
pub fn open_init_with<P: Provider>(
    p: &P,
    network_id: &[u8; 32],
    s_r: &[u8; 32],
    s_r_pub: &[u8; 32],
    init: &Init<'_>,
) -> Result<OpenedInit, Dropped> {
    let suite = init.suite();
    let e_i = init.e_i();
    let mut st = SymmetricState::new(p, suite, network_id, s_r_pub);
    st.mix_hash(p, &[init.header()]);
    st.mix_hash(p, &[&e_i]);
    st.mix_key(p, &e_i)?;
    st.mix_key(p, &p.dh(s_r, &e_i)?[..])?;
    let ek = st.decrypt_and_hash(p, init.sealed_ek())?;
    let ek_i: [u8; KEM_EK_LEN] = to_array(&ek)?;
    let s_i_plain = st.decrypt_and_hash(p, init.sealed_s())?;
    let s_i: [u8; 32] = to_array(&s_i_plain)?;
    st.mix_key(p, &p.dh(s_r, &s_i)?[..])?;
    let p1 = st.decrypt_and_hash(p, init.sealed_payload1())?;
    let p1: [u8; PAYLOAD1_LEN] = to_array(&p1)?;
    let payload1 = Payload1::decode(&p1)?;
    let rmk = resp_mac_key(p, st.ck())?;
    Ok(OpenedInit {
        suite,
        state: st,
        rmk,
        sender_index: init.sender_index(),
        e_i,
        s_i,
        ek_i,
        payload1,
    })
}

/// The random values one RESP uses.
pub struct RespRandom {
    /// The index the session will have at the responder.
    pub sender_index: u32,
    /// The ephemeral X25519 secret key.
    pub e_r: Secret,
    /// The randomness of the ML-KEM encapsulation.
    pub kem_randomness: Zeroizing<[u8; 32]>,
}

/// What the responder decided between opening the INIT and answering it (§4.2).
pub struct RespChoice<'a> {
    /// A member or hub, or a join.
    pub kind: PrincipalKind,
    /// The principal: a `peer_id`, or an invite id followed by 8 zero bytes.
    pub principal: [u8; 16],
    /// The pre-shared key to mix in: the pair key the INIT named, the invite's
    /// `join_psk`, or `None` for 32 zero bytes, which makes the session restricted.
    pub psk: Option<&'a [u8; KEY_LEN]>,
    /// How many lanes the session gets, from 1 to the number offered.
    pub lanes_agreed: u8,
    /// The responder's roster epoch.
    pub roster_epoch: u64,
    /// The first 8 bytes of the responder's roster head.
    pub roster_head: [u8; 8],
    /// The responder's current biscuit key, before the per-suite step.
    pub bk: &'a [u8; KEY_LEN],
    /// This RESP's biscuit number: the process's counter, never reused.
    pub biscuit_no: u64,
    /// The INIT was addressed to this machine's previous static key (§2): recorded in
    /// the biscuit (`flags` bit 1), because the responder keeps no other state.
    pub previous_static: bool,
    /// The INIT was addressed to a static key this machine has submitted and not yet
    /// applied (§2, draft 101): recorded in the biscuit (`flags` bit 2).
    pub submitted_static: bool,
    /// The INIT's payload 1 showed a `roster_epoch` above this machine's own (§8.4,
    /// draft 106): recorded in the biscuit (`flags` bit 3).
    pub behind_on_roster: bool,
}

/// Builds the RESP to an opened INIT (§4.2, §4.4). The responder keeps nothing
/// afterwards: everything it needs to finish is in the biscuit.
pub fn answer_init<P: Provider>(
    p: &P,
    opened: OpenedInit,
    choice: &RespChoice<'_>,
    random: RespRandom,
) -> Result<[u8; RESP_LEN], Dropped> {
    answer_init_with(p, opened, choice, random, &Tamper::default())
}

/// What the `test-hooks` feature can put in a RESP in place of the honest bytes. The
/// default changes nothing.
#[derive(Default)]
pub(crate) struct Tamper {
    /// Bytes to seal as payload 2.
    pub(crate) payload2: Option<[u8; crate::wire::PAYLOAD2_LEN]>,
    /// A value for the first byte of the biscuit's plaintext, its kind.
    pub(crate) biscuit_kind: Option<u8>,
}

/// [`answer_init`], with whatever `tamper` replaces.
pub(crate) fn answer_init_with<P: Provider>(
    p: &P,
    opened: OpenedInit,
    choice: &RespChoice<'_>,
    random: RespRandom,
    tamper: &Tamper,
) -> Result<[u8; RESP_LEN], Dropped> {
    if choice.lanes_agreed == 0 || choice.lanes_agreed > opened.payload1.lanes_offered {
        return Err(Dropped::Rule);
    }
    let join = choice.kind == PrincipalKind::Join;
    if join != opened.payload1.join || (join && choice.psk.is_none()) {
        return Err(Dropped::Rule);
    }
    let restricted = choice.psk.is_none();
    let suite = opened.suite;
    let mut st = opened.state;
    let e_r_pub = p.dh_public(&random.e_r);
    let header = resp_header(suite, restricted, random.sender_index, opened.sender_index);
    st.mix_hash(p, &[&header]);
    st.mix_hash(p, &[&e_r_pub]);
    st.mix_key(p, &e_r_pub)?;
    st.mix_key(p, &p.dh(&random.e_r, &opened.e_i)?[..])?;
    st.mix_key(p, &p.dh(&random.e_r, &opened.s_i)?[..])?;
    let (ct, ss) = p.kem_encaps(&opened.ek_i, &random.kem_randomness)?;
    let sealed_ct = st.encrypt_and_hash(p, &ct)?;
    st.mix_key(p, &ss[..])?;
    let zero = [0u8; KEY_LEN];
    st.mix_key_and_hash(p, choice.psk.unwrap_or(&zero))?;
    let payload2 = Payload2 {
        roster_epoch: choice.roster_epoch,
        roster_head: choice.roster_head,
        lanes_agreed: choice.lanes_agreed,
    };
    let sealed_p2 =
        st.encrypt_and_hash(p, &tamper.payload2.unwrap_or_else(|| payload2.encode()))?;

    // The biscuit holds the state as it is now, before it is itself mixed in.
    let plain = BiscuitPlain {
        kind: choice.kind,
        restricted,
        previous_static: choice.previous_static,
        submitted_static: choice.submitted_static,
        behind_on_roster: choice.behind_on_roster,
        suite,
        lanes: choice.lanes_agreed,
        index_i: opened.sender_index,
        principal: choice.principal,
        pair_key_id: if restricted || join {
            [0u8; 8]
        } else {
            opened.payload1.pair_key_id
        },
        s_i: opened.s_i,
        ck: *st.ck(),
        h: *st.h(),
    };
    let mut plain_bytes = Zeroizing::new(plain.encode());
    if let Some(kind) = tamper.biscuit_kind {
        plain_bytes[0] = kind;
    }
    let biscuit = seal_biscuit(p, suite, choice.bk, choice.biscuit_no, plain_bytes)?;

    let mut resp = build_resp(&RespParts {
        suite,
        restricted,
        sender_index: random.sender_index,
        receiver_index: opened.sender_index,
        e_r: &e_r_pub,
        sealed_ct: &to_array(&sealed_ct)?,
        sealed_payload2: &to_array(&sealed_p2)?,
        biscuit: &biscuit,
    });
    let mac1 = mac16(p, &opened.rmk[..], &resp[..1340])?;
    set_resp_mac1(&mut resp, &mac1);
    Ok(resp)
}

fn seal_biscuit<P: Provider>(
    p: &P,
    suite: Suite,
    bk: &[u8; KEY_LEN],
    biscuit_no: u64,
    mut body: Zeroizing<[u8; BISCUIT_PLAIN_LEN]>,
) -> Result<[u8; BISCUIT_LEN], CryptoError> {
    let key = biscuit_key(p, bk, suite)?;
    let tag = p.aead_seal(
        aead_of(suite),
        &key,
        &counter_nonce(biscuit_no),
        BISCUIT_AAD,
        &mut body[..],
    );
    let mut out = [0u8; BISCUIT_LEN];
    out[..8].copy_from_slice(&biscuit_no.to_le_bytes());
    out[8..8 + BISCUIT_PLAIN_LEN].copy_from_slice(&body[..]);
    out[8 + BISCUIT_PLAIN_LEN..].copy_from_slice(&tag);
    Ok(out)
}

/// A CONF the responder has opened (§4.5 steps 1 to 3): the state its own biscuit
/// carried, and the session's secrets. Whether to create the session is the caller's
/// decision (steps 4 and 5).
pub struct OpenedConf {
    /// The biscuit's plaintext: who the handshake was with and on what terms.
    pub biscuit: BiscuitPlain,
    /// The biscuit's number, to compare with `last_used` for its principal.
    pub biscuit_no: u64,
    /// The index the session has at the responder: the RESP's `sender_index`.
    pub responder_index: u32,
    /// The session's secrets.
    pub secrets: SessionSecrets,
    /// The session transcript hash.
    pub th: [u8; KEY_LEN],
}

/// Opens a CONF with the biscuit key the caller chose by `biscuit_no` and `first_no`
/// (§4.4, §4.5 steps 1 to 3). There is no trial decryption: exactly one key is tried.
pub fn open_conf<P: Provider>(
    p: &P,
    bk: &[u8; KEY_LEN],
    conf_bytes: &[u8],
) -> Result<OpenedConf, Dropped> {
    let conf = Conf::parse(conf_bytes)?;
    let suite = conf.suite();
    let biscuit = conf.biscuit();
    let biscuit_no = crate::wire::biscuit_no(&biscuit);
    let key = biscuit_key(p, bk, suite)?;
    let mut body = Zeroizing::new([0u8; BISCUIT_PLAIN_LEN]);
    body.copy_from_slice(&biscuit[8..8 + BISCUIT_PLAIN_LEN]);
    let tag: [u8; TAG_LEN] = to_array(&biscuit[8 + BISCUIT_PLAIN_LEN..])?;
    p.aead_open(
        aead_of(suite),
        &key,
        &counter_nonce(biscuit_no),
        BISCUIT_AAD,
        &mut body[..],
        &tag,
    )?;
    let plain = BiscuitPlain::decode(&body)?;
    if plain.suite != suite {
        return Err(Dropped::Rule);
    }
    hook!(step("4.5/3"));
    let mut st = SymmetricState::from_biscuit(suite, plain.ck, plain.h);
    st.mix_hash(p, &[&biscuit]);
    let th = *st.h();
    let secrets = session_secrets(p, st.ck(), &th)?;
    let want = conf_tag(p, suite, &secrets.c_i2r, conf.aad())?;
    if !ct_eq(&want, &conf.tag()) {
        return Err(Dropped::Crypto);
    }
    Ok(OpenedConf {
        biscuit: plain,
        biscuit_no,
        responder_index: conf.receiver_index(),
        secrets,
        th,
    })
}
