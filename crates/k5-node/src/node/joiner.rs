//! The joiner's side of a join (control §9.2, K5P §4.9): to the check code (slice 6b),
//! and after `J_DONE` the whole log, its four checks and the first heartbeat (6c).
//!
//! A machine that has never joined has no state and no roster. It is given, by its
//! daemon: 32 fresh bytes after each start ([`Node::seed`]), the public parts of the
//! keys it made ([`Node::own_record`]), and the join line (`Command::Join`). From the
//! line it derives the invite's keys, makes the proposed record and its commit, asks
//! for the device key to sign `J_HELLO`, and has the daemon handshake with the hub as
//! the invite's principal. On the join session it sends `J_HELLO` every second until
//! `J_NONCE` comes, checks that the hub in it is the join line's, opens its commit in
//! `J_REVEAL`, and shows the check code in its status.

use k5control::objects::{CheckInputs, JoinKeys, JoinLine, check_code, check_commit};
use k5control::state::{HybridPublic, Member};
use k5p_crypto::KEM_EK_LEN;

use super::*;

/// When `J_REVEAL` is sent again, in seconds after it was first sent: control §8's 1, 2
/// and 4 seconds, one after the other.
const REVEAL_AGAIN: [u64; 3] = [1, 3, 7];

/// The public parts of this machine's own keys (interface v2.12): what its proposed
/// record is made of.
pub(super) struct Own {
    device: HybridPublic,
    s: [u8; 32],
    ek_s: Box<[u8; KEM_EK_LEN]>,
    suites: u8,
}

/// Where a join stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum JoinStage {
    /// The device key is asked for, to sign `J_HELLO`.
    Signing,
    /// `J_HELLO` is sent every second until `J_NONCE` comes.
    Hello,
    /// `J_REVEAL` is sent and the check code is shown: a person compares the screens.
    Code(u32),
    /// The hub said `J_DONE`, with the add entry's epoch: the whole log is being
    /// fetched from entry 0 on the join session (§9.2 step 7).
    Done(u64),
    /// The log passed step 7's checks and is being written to the disk.
    Saving(WriteId),
    /// It is a member and runs: it waits for its first heartbeat on the join session,
    /// and then ends that session.
    Joined,
    /// `J_REFUSED` 2: the invite ended. It keeps asking for the log until this second
    /// (§9.2 step 8: the add may have been signed after the invite ended).
    Waiting(u64),
    /// The hub said `J_REFUSED`, with its code.
    Refused(u8),
    /// It stopped by itself, and why.
    Failed(&'static str),
    /// The hub said `J_DONE`, the join session ended before the log was checked, and
    /// no log came in the 600 seconds after (§9.2 step 8, control draft 91): the add
    /// very likely exists, with no machine behind it.
    Orphaned,
}

/// One join under way.
pub(super) struct Joining {
    network_id: [u8; 32],
    hub_s: [u8; 32],
    invite_id: [u8; 8],
    check_key: Secret,
    n_j: [u8; 32],
    /// The proposed record: this machine's record with `name`, `role`, `v4`, `v6` zero.
    proposed: Member,
    /// `J_HELLO`'s body, once the device key has signed it.
    hello: Option<Vec<u8>>,
    /// The join session, while it is up.
    session: Option<(PeerId, u32)>,
    /// The second `J_HELLO`, or the last ask for the log, was sent in.
    sent: u64,
    stage: JoinStage,
    /// The record as `J_NONCE` completed it, and the issuer's head it named.
    completed: Option<Member>,
    head: [u8; 32],
    /// The log as the hub gives it, from entry 0, in order.
    chain: Vec<SignedEntry>,
    /// The machine the checked log gives, until its state is on the disk.
    machine: Option<Machine>,
    /// A log entry too large for one frame that is being fetched in parts (control
    /// §8.1), by the bookkeeping and the file a running machine uses.
    big: Option<[u8; 32]>,
    /// The second the fetch's clock last ran to.
    clock: u64,
    /// The newest heartbeat the hub sent on the join session before this machine had
    /// a state to judge it by (the hub sends one right after `J_DONE`): judged the
    /// moment it runs (§9.2 step 7: the log first, "then it takes its first
    /// heartbeat").
    beat: Option<Vec<u8>>,
    /// The issuer's head is on the chain taken so far (§4.3: a re-root that comes
    /// before it is at or below the head; one that comes after is above it).
    seen_head: bool,
    /// `ENTRY` and `ENTRY_BIG` frames that came since the last ask (§9.2 step 7: at
    /// the 64th it asks again).
    frames: u32,
    /// The hub's own record, from `J_NONCE` (its `S` is the join line's): what step 8's
    /// handshake as a member is made with.
    hub_record: Option<(PeerId, PeerRecord)>,
    /// The second `J_REVEAL` was sent in: from then, silence counts (§9.2 step 8).
    revealed: Option<u64>,
    /// How many times `J_REVEAL` has been sent again (§9.2 step 4, draft 96): 1, 2 and
    /// 4 seconds one after the other, unless `J_DONE` or `J_REFUSED` has come.
    reveal_again: usize,
    /// Step 8's session with the hub as a member, once it is up.
    member: Option<(PeerId, u32)>,
    /// Whether that session is a restricted one. A joiner holds no roster, so it is
    /// behind the hub: K5P runs no pair-key exchange between them until the joiner is
    /// level (K5P §8.4, draft 105), and until then the session is restricted.
    member_restricted: bool,
    /// The second of its first `J_HELLO` on the join session: 600 seconds from it with
    /// no `J_NONCE`, the join stops (§9.2 step 1, control draft 90).
    first_hello: Option<u64>,
    /// The wait began after `J_DONE` (control draft 91): the hub said the add was
    /// accepted, so a wait that ends with no log ends with other words.
    after_done: bool,
}

/// How long the joiner goes on asking for the log after `J_REFUSED` 2 (§9.2 step 8).
const JOIN_WAIT: u64 = 600;
/// An ask for the log that brought nothing is made again after this many seconds.
const LOG_AGAIN: u64 = 5;

fn record_bytes(record: &Member) -> Vec<u8> {
    Change::AddMember(Box::new(record.clone())).encode().1
}

impl Node {
    /// 32 bytes from the operating system's generator, given by the daemon after every
    /// start and never saved (interface v2.12). The node's nonces (`n_J`, `n_A`) are
    /// derived from them with a counter kept in memory, so none repeats.
    pub fn seed(&mut self, seed: &[u8; 32]) {
        self.seed = Some(Zeroizing::new(*seed));
        self.nonces = 0;
    }

    /// The public parts of this machine's own keys (interface v2.12), given by the
    /// daemon before `Command::Join`: the node holds no key, and its proposed record
    /// (control §9.2) is made of these.
    pub fn own_record(
        &mut self,
        device: HybridPublic,
        s: [u8; 32],
        ek_s: Box<[u8; KEM_EK_LEN]>,
        suites: u8,
    ) {
        self.own = Some(Own {
            device,
            s,
            ek_s,
            suites,
        });
    }

    /// TEST ONLY: the next nonce the node uses is this one, not one derived from its
    /// seed. Behind the feature `test-nonce`, which does not compile in a release
    /// build.
    #[cfg(feature = "test-nonce")]
    pub fn next_nonce(&mut self, nonce: [u8; 32]) {
        self.next_nonces.push_back(nonce);
    }

    /// A fresh nonce: HKDF of the seed (the provider's, RFC 5869) with a label and a
    /// counter. `None` without a seed.
    pub(super) fn fresh<P: Provider>(&mut self, p: &P, label: &[u8]) -> Option<[u8; 32]> {
        #[cfg(feature = "test-nonce")]
        if let Some(nonce) = self.next_nonces.pop_front() {
            return Some(nonce);
        }
        let seed = self.seed.as_ref()?;
        let prk = p.hkdf_extract(b"k5n node seed", &seed[..]);
        let info = [label, &self.nonces.to_le_bytes()[..]].concat();
        let mut out = [0u8; 32];
        p.hkdf_expand(&prk, &info, &mut out[..]).ok()?;
        self.nonces += 1;
        Some(out)
    }

    /// `Command::Join` (control §9.2): only on a machine that has never joined.
    pub(super) fn join_command<P: Provider>(
        &mut self,
        p: &P,
        line: &str,
        out: &mut Vec<Effect>,
    ) -> Answer {
        if self.stage != Stage::NotJoined {
            return Answer::Refused("this machine has joined a network already".into());
        }
        // A join that was refused or that stopped is over: another line may be tried
        // (the joiner "does not use the invite again and does not retry by itself").
        if self.joining.as_ref().is_some_and(|j| {
            !matches!(
                j.stage,
                JoinStage::Refused(_) | JoinStage::Failed(_) | JoinStage::Orphaned
            )
        }) {
            return Answer::Refused("a join is under way".into());
        }
        let Some(line) = JoinLine::parse(line) else {
            return Answer::Refused(
                "not a join line: k5n1:<code>@<hub address>:<port>/<hub key>/<network>".into(),
            );
        };
        let Some(own) = &self.own else {
            return Answer::Refused("this machine's own keys were not given to the node".into());
        };
        let proposed = Member {
            peer_id: self.me,
            name: [0; 32],
            role: 0,
            v4: [0; 4],
            v6: [0; 16],
            device: own.device.clone(),
            s: own.s,
            ek_s: own.ek_s.clone(),
            counter: 0,
            suites: own.suites,
        };
        let Ok(keys) = JoinKeys::derive(p, &line.network_id, &line.code) else {
            return Answer::Refused("the join code's keys could not be derived".into());
        };
        let Some(n_j) = self.fresh(p, b"k5n join n_J") else {
            return Answer::Refused("the node was given no fresh bytes after its start".into());
        };
        // An IPv4 hub address is `::ffff:a.b.c.d` in the line as the node holds it.
        let mut addr4 = [0u8; 4];
        addr4.copy_from_slice(&line.addr[12..]);
        let v4 = line.addr[..10] == [0; 10] && line.addr[10..12] == [0xff, 0xff];
        let hub_addr = HubAddr {
            addr4: if v4 { addr4 } else { [0; 4] },
            port4: if v4 { line.port } else { 0 },
            addr6: if v4 { [0; 16] } else { line.addr },
            port6: if v4 { 0 } else { line.port },
        };
        out.push(Effect::JoinThrough {
            hub_static: line.hub_s,
            // The join handshake needs the hub's `S` alone (K5P §4.9), and the line has
            // no other key.
            hub_kem: Vec::new().into_boxed_slice(),
            hub_addr,
            invite_id: keys.invite_id,
            join_psk: keys.join_psk.clone(),
        });
        out.push(Effect::SignNow {
            with: KeyKind::Device,
        });
        self.joining = Some(Box::new(Joining {
            network_id: line.network_id,
            hub_s: line.hub_s,
            invite_id: keys.invite_id,
            check_key: keys.check_key.clone(),
            n_j,
            proposed,
            hello: None,
            session: None,
            sent: 0,
            stage: JoinStage::Signing,
            completed: None,
            head: [0; 32],
            chain: Vec::new(),
            machine: None,
            big: None,
            clock: self.secs.unwrap_or(0),
            beat: None,
            seen_head: false,
            frames: 0,
            hub_record: None,
            revealed: None,
            reveal_again: 0,
            member: None,
            member_restricted: false,
            first_hello: None,
            after_done: false,
        }));
        out.push(Effect::Status(self.status()));
        Answer::Done("joining: the check code will be in the status".into())
    }

    /// The device key is lent to sign `J_HELLO`: `invite_id ‖ network_id ‖ proposed
    /// record ‖ commit`, label `"k5r join"`. Returns whether a join waited for it.
    pub(super) fn join_sign<P: Provider>(
        &mut self,
        p: &P,
        key: &Key<'_>,
        fresh: &mut dyn FreshBytes,
        out: &mut Vec<Effect>,
    ) -> bool {
        let Some(join) = self
            .joining
            .as_mut()
            .filter(|j| j.stage == JoinStage::Signing)
        else {
            return false;
        };
        let seed: Option<[u8; 32]> = match key {
            Key::Device(key) => key.bytes().try_into().ok(),
            Key::Signer(_) => None,
        };
        let secret = seed.and_then(|seed| k5control::sig::HybridSecret::from_seed(p, &seed).ok());
        let mut body = record_bytes(&join.proposed);
        let commit = check_commit(p, &join.n_j, &body);
        body.extend_from_slice(&commit);
        let signed = [&join.invite_id[..], &join.network_id[..], &body[..]].concat();
        let sig = secret
            // Its own device key, or the hub would refuse the record (§9.2 step 2).
            .filter(|secret| secret.public() == &join.proposed.device)
            .and_then(|secret| {
                secret
                    .sign(
                        b"k5r join",
                        &signed,
                        k5control::sig::Rnd::fresh(&mut Fresh(fresh)),
                    )
                    .ok()
            });
        let Some(sig) = sig else {
            join.stage = JoinStage::Failed("the device key lent is not this machine's own");
            out.push(Effect::Alarm(Alarm::Other(
                "the join stopped: the device key lent is not the one this machine's record names"
                    .into(),
            )));
            out.push(Effect::Status(self.status()));
            return true;
        };
        body.extend_from_slice(&sig[..]);
        join.hello = Some(body);
        join.stage = JoinStage::Hello;
        self.join_hello(out);
        true
    }

    /// The daemon could not lend the device key a join waits for.
    pub(super) fn join_sign_failed(&mut self, out: &mut Vec<Effect>) -> bool {
        let Some(join) = self
            .joining
            .as_mut()
            .filter(|j| j.stage == JoinStage::Signing)
        else {
            return false;
        };
        join.stage = JoinStage::Failed("the device key could not be lent");
        out.push(Effect::Alarm(Alarm::Other(
            "the join stopped: the device key could not be lent".into(),
        )));
        out.push(Effect::Status(self.status()));
        true
    }

    /// Whether a join is at a stage that time moves: `J_HELLO` being resent on a
    /// session that is up, the silence after `J_REVEAL`, the fetch of the log, or step
    /// 8's wait. (Signing and saving wait for the daemon's answer, not for the clock.)
    pub(super) fn join_wants_time(&self) -> bool {
        self.joining.as_ref().is_some_and(|j| match j.stage {
            JoinStage::Hello => j.session.is_some(),
            JoinStage::Code(_) | JoinStage::Done(_) | JoinStage::Waiting(_) => true,
            JoinStage::Signing
            | JoinStage::Saving(_)
            | JoinStage::Joined
            | JoinStage::Refused(_)
            | JoinStage::Failed(_)
            | JoinStage::Orphaned => false,
        })
    }

    /// `J_HELLO` on the join session, if both exist.
    fn join_hello(&mut self, out: &mut Vec<Effect>) {
        let secs = self.secs.unwrap_or(0);
        let Some(join) = self.joining.as_mut() else {
            return;
        };
        if let (JoinStage::Hello, Some((peer, _)), Some(hello)) =
            (join.stage, join.session, &join.hello)
        {
            join.sent = secs;
            join.first_hello.get_or_insert(secs);
            out.push(Effect::Send {
                peer,
                ctype: J_HELLO,
                body: hello.clone(),
            });
        }
    }

    /// What reaches a machine that has never joined while a join is under way: its
    /// join session coming and going, the hub's frames on it, and the clock. Returns
    /// whether the input was the join's.
    pub(super) fn join_input<P: Provider>(
        &mut self,
        p: &P,
        input: &Input<'_>,
        out: &mut Vec<Effect>,
    ) -> bool {
        if self.joining.is_none() {
            return false;
        }
        if self.stage == Stage::Running {
            return self.joined_input(p, input, out);
        }
        match input {
            Input::SessionUp {
                peer,
                session,
                kind: SessionKind::Join,
                ..
            } => {
                if let Some(join) = self.joining.as_mut() {
                    join.session = Some((*peer, *session));
                }
                self.join_hello(out);
            }
            // Step 8's session with the hub, as a member (interface v2.14), of whatever
            // kind: a join session was taken above. It is a restricted one while the
            // joiner is behind the hub on the roster, which a machine with no roster
            // is: no pair-key exchange runs in it until the joiner is level (K5P §8.4,
            // draft 105), and it is by this session that it gets level. The log is
            // asked for on it (control §8.1: `GET_ENTRIES` and `ENTRY` are carried on a
            // restricted session).
            Input::SessionUp {
                peer,
                session,
                kind,
                ..
            } if self.joining.as_ref().is_some_and(|j| {
                matches!(j.stage, JoinStage::Waiting(_))
                    && j.hub_record.as_ref().is_some_and(|(hub, _)| hub == peer)
            }) =>
            {
                if let Some(join) = self.joining.as_mut() {
                    join.member = Some((*peer, *session));
                    join.member_restricted = *kind == SessionKind::Restricted;
                }
                self.join_ask_log(out);
            }
            Input::SessionDown { peer, session } => {
                let mut ended = None;
                if let Some(join) = self.joining.as_mut() {
                    if join.member == Some((*peer, *session)) {
                        join.member = None;
                    }
                    if join.session == Some((*peer, *session)) {
                        join.session = None;
                        ended = Some(join.stage);
                    }
                }
                match ended {
                    // §9.2 step 8 (control draft 89): "after the joiner has sent
                    // `J_REVEAL`, its join session ends … with no `J_DONE` and no
                    // `J_REFUSED`": it hears nothing, and the wait begins.
                    Some(JoinStage::Code(_)) => self.join_wait(out),
                    // Control draft 91: "A joiner that has had `J_DONE` and whose join
                    // session ends before its log has passed step 7 goes on in the
                    // same way": a member's handshake, the fetch from the start, 600
                    // seconds from this moment.
                    Some(JoinStage::Done(_)) => {
                        if let Some(join) = self.joining.as_mut() {
                            join.after_done = true;
                        }
                        self.join_wait(out);
                    }
                    // "Before `J_REVEAL` no add can exist … a join session that ends
                    // then just stops the join, and the same join line may be used
                    // again."
                    Some(JoinStage::Signing | JoinStage::Hello) => {
                        self.joining = None;
                        out.push(Effect::Alarm(Alarm::Other(
                            "the join stopped: its session ended before the check code; the same join line may be used again".into(),
                        )));
                        out.push(Effect::Status(self.status()));
                    }
                    _ => {}
                }
            }
            // A machine that has never joined writes one file: the state it joined by.
            Input::Written { what, file } => return self.join_written(p, *what, *file, out),
            Input::WriteFailed { file, .. } => {
                if *file != FileId::State
                    || !self
                        .joining
                        .as_ref()
                        .is_some_and(|j| matches!(j.stage, JoinStage::Saving(_)))
                {
                    return false;
                }
                self.join_fail(
                    "the state it joined by could not be written to the disk",
                    out,
                );
            }
            Input::Tick => {
                // "The joiner sends `J_HELLO` and resends it every second until
                // `J_NONCE` arrives" (§9.2 step 1).
                let secs = self.secs.unwrap_or(0);
                // §9.2 step 1 (control draft 90): "It stops when 600 seconds of its own
                // clock have passed since its first `J_HELLO` on that session with no
                // `J_NONCE`: it sends no more, and the join stops."
                if self.joining.as_ref().is_some_and(|j| {
                    j.stage == JoinStage::Hello
                        && j.first_hello.is_some_and(|at| secs >= at + JOIN_WAIT)
                }) {
                    self.joining = None;
                    out.push(Effect::Alarm(Alarm::Other(
                        "the join stopped: no answer in 600 seconds; a new join wants a new invite"
                            .into(),
                    )));
                    out.push(Effect::Status(self.status()));
                } else if self
                    .joining
                    .as_ref()
                    .is_some_and(|j| j.stage == JoinStage::Hello && secs > j.sent)
                {
                    self.join_hello(out);
                }
                self.join_log_tick(out);
            }
            Input::Frame {
                peer,
                session,
                ctype,
                body,
            } => {
                let on_it = self.joining.as_ref().is_some_and(|j| {
                    j.session == Some((*peer, *session)) || j.member == Some((*peer, *session))
                });
                if !on_it {
                    self.counts.no_session += 1;
                    return true;
                }
                match *ctype {
                    J_NONCE => self.j_nonce_in(p, body, out),
                    J_DONE => self.j_done_in(body, out),
                    ENTRY => self.join_entry_in(p, body, out),
                    ENTRY_BIG => self.join_big_in(*peer, body, out),
                    // A heartbeat before it runs: kept, the newest one, for then.
                    HEARTBEAT
                        if self.joining.as_ref().is_some_and(|j| {
                            matches!(
                                j.stage,
                                JoinStage::Done(_) | JoinStage::Saving(_) | JoinStage::Waiting(_)
                            )
                        }) =>
                    {
                        if let Some(join) = self.joining.as_mut() {
                            join.beat = Some(body.to_vec());
                        }
                    }
                    // The parts of a large entry it asked this hub for.
                    ENTRY_PART
                        if self.joining.as_ref().is_some_and(|j| j.big.is_some())
                            && body.first() != Some(&0) =>
                    {
                        self.part_frame_in(*peer, *session, body, out);
                    }
                    J_REFUSED => self.j_refused_in(body, out),
                    // The issuer's range, and the joiner's own frames coming back.
                    0x1B..=0x1E | J_HELLO | J_REVEAL => self.counts.join_wrong_session += 1,
                    _ => self.counts.join_dropped += 1,
                }
            }
            _ => return false,
        }
        true
    }

    /// `J_NONCE` (§9.2 steps 3 to 5): the hub in it must be the join line's; the record
    /// is completed from it; the commit is opened in `J_REVEAL`; the check code is
    /// computed and shown.
    fn j_nonce_in<P: Provider>(&mut self, p: &P, body: &[u8], out: &mut Vec<Effect>) {
        let Ok(Frame::JNonce {
            n_a,
            head,
            name,
            role,
            v4,
            v6,
            hub,
        }) = Frame::decode(J_NONCE, body)
        else {
            self.counts.malformed += 1;
            return;
        };
        let Some(join) = self.joining.as_mut() else {
            return;
        };
        if join.stage != JoinStage::Hello {
            // A second `J_NONCE` for one join changes nothing: the commit is opened
            // once, against the first.
            self.counts.join_dropped += 1;
            return;
        }
        let hub_record = match Change::decode(p, 0x05, &hub) {
            Ok(Change::SetHub(h)) => Some((
                h.peer_id,
                h.s,
                PeerRecord {
                    hub: true,
                    role: 0,
                    static_key: h.s,
                    kem_key: h.ek_s.to_vec().into_boxed_slice(),
                    suites: h.suites,
                    v4: [0; 4],
                    v6: [0; 16],
                    hub_addr: Some(HubAddr {
                        addr4: h.addr4,
                        port4: h.port4,
                        addr6: h.addr6,
                        port6: h.port6,
                    }),
                },
            )),
            _ => None,
        };
        let hub_s = hub_record.as_ref().map(|(_, s, _)| *s);
        if hub_s != Some(join.hub_s) {
            join.stage = JoinStage::Failed("the hub's record is not the join line's hub");
            out.push(Effect::Alarm(Alarm::Other(
                "the join stopped: the hub's record in J_NONCE does not have the static key of the join line".into(),
            )));
            out.push(Effect::Status(self.status()));
            return;
        }
        // The hub's record lists its suites: from here the join handshakes follow K5P
        // §4.1 with this list and the machine's own, not suite 2 alone (interface v2.16).
        if let Some((_, _, record)) = &hub_record {
            out.push(Effect::JoinHub {
                suites: record.suites,
            });
        }
        let mut completed = join.proposed.clone();
        (completed.name, completed.role, completed.v4, completed.v6) = (name, role, v4, v6);
        join.head = head;
        join.hub_record = hub_record.map(|(id, _, record)| (id, record));
        join.revealed = Some(self.secs.unwrap_or(0));
        join.completed = Some(completed.clone());
        let code = check_code(
            p,
            &join.check_key,
            &CheckInputs {
                network_id: &join.network_id,
                invite_id: &join.invite_id,
                n_j: &join.n_j,
                n_a: &n_a,
                head: &head,
                completed_record: &record_bytes(&completed),
            },
        );
        join.stage = JoinStage::Code(code);
        if let Some((peer, _)) = join.session {
            let (ctype, body) = Frame::JReveal(join.n_j).encode();
            out.push(Effect::Send { peer, ctype, body });
        }
        out.push(Effect::Status(self.status()));
    }

    fn j_done_in(&mut self, body: &[u8], out: &mut Vec<Effect>) {
        let Ok(Frame::JDone(epoch)) = Frame::decode(J_DONE, body) else {
            self.counts.malformed += 1;
            return;
        };
        let Some(join) = self.joining.as_mut() else {
            return;
        };
        // Only after the code: a `J_DONE` before `J_REVEAL` is for no join of this
        // machine's.
        if !matches!(join.stage, JoinStage::Code(_)) {
            self.counts.join_dropped += 1;
            return;
        }
        join.stage = JoinStage::Done(epoch);
        join.chain.clear();
        join.machine = None;
        join.seen_head = false;
        self.join_ask_log(out);
        out.push(Effect::Status(self.status()));
    }

    /// `GET_ENTRIES` on the join session, from the first entry it does not have yet
    /// (§9.2 step 7: "the whole log from entry 0").
    fn join_ask_log(&mut self, out: &mut Vec<Effect>) {
        let secs = self.secs.unwrap_or(0);
        let Some(join) = self.joining.as_mut() else {
            return;
        };
        // After `J_DONE`, on the join session. In step 8's wait, on the member's session
        // alone: no `J_DONE` passed on the join session, so K5P carries no `GET_ENTRIES`
        // there (K5P §4.9, draft 61), and step 8 asks "by a member's handshake".
        let on = if matches!(join.stage, JoinStage::Waiting(_)) {
            join.member
        } else {
            join.member.or(join.session)
        };
        let Some((peer, _)) = on else {
            return;
        };
        join.sent = secs;
        join.frames = 0;
        let (ctype, body) = Frame::GetEntries {
            // §9.2 step 7 (control draft 83): from "the epoch of the last entry it has,
            // not one above": a re-root may stand at the epoch of the entry it is built
            // on. The entry it has comes again and is dropped.
            from_epoch: join.chain.last().map_or(0, |last| last.body.epoch),
            count: 64,
            want: [0; 32],
        }
        .encode();
        out.push(Effect::Send { peer, ctype, body });
    }

    /// A log entry too large for one frame is announced (`ENTRY_BIG`, control §8.1): it
    /// is fetched in parts from this hub, written to its file as a running machine's
    /// is, and joined and checked against its `entry_id` before it is taken.
    fn join_big_in(&mut self, peer: PeerId, body: &[u8], out: &mut Vec<Effect>) {
        let Ok(Frame::EntryBig { entry_id, length }) = Frame::decode(ENTRY_BIG, body) else {
            self.counts.malformed += 1;
            return;
        };
        let Some(join) = self.joining.as_mut() else {
            return;
        };
        if !matches!(join.stage, JoinStage::Done(_) | JoinStage::Waiting(_)) {
            self.counts.join_dropped += 1;
            return;
        }
        join.frames += 1;
        // One announced while another is being fetched: dropped, and it counts.
        if join.big.is_some() {
            self.counts.join_dropped += 1;
            self.join_counted_ask(out);
            return;
        }
        // The entry it has comes again when it asks from that entry's epoch (§9.2
        // step 7): an announcement of one already on its chain is dropped, not fetched
        // a second time.
        if join
            .machine
            .as_ref()
            .is_some_and(|m| m.log().holds(&entry_id))
        {
            self.counts.join_dropped += 1;
            self.join_counted_ask(out);
            return;
        }
        join.big = Some(entry_id);
        self.counts.big_announced += 1;
        let dos = self.fetches.announced(peer, entry_id, length, false, false);
        self.fetch_do(dos, None, out);
    }

    /// The joined bytes of a large entry hash to its id (the node's `joined` checked
    /// that): it is the next entry of the log.
    pub(super) fn join_big_joined<P: Provider>(
        &mut self,
        p: &P,
        id: [u8; 32],
        bytes: &[u8],
        out: &mut Vec<Effect>,
    ) {
        let Some(join) = self.joining.as_mut().filter(|j| j.big == Some(id)) else {
            return;
        };
        join.big = None;
        match SignedEntry::decode(bytes) {
            Ok(entry) => self.join_entry(p, entry, true, out),
            Err(_) => self.counts.malformed += 1,
        }
    }

    /// The clock, while the log is fetched or waited for.
    fn join_log_tick(&mut self, out: &mut Vec<Effect>) {
        let secs = self.secs.unwrap_or(0);
        // The fetch of a large entry runs on the same clock as a running machine's
        // (a part must come within 5 seconds of its ask, control §8.2).
        let elapsed = self.joining.as_mut().map_or(0, |join| {
            let elapsed = secs.saturating_sub(join.clock);
            join.clock = secs;
            elapsed
        });
        if elapsed > 0 && self.joining.as_ref().is_some_and(|j| j.big.is_some()) {
            let dos = self.fetches.tick(elapsed);
            self.fetch_do(dos, None, out);
        }
        // While its parts are coming the log is not asked for again; a fetch that was
        // given up is forgotten, and the ask below starts it again.
        let fetching = self
            .joining
            .as_ref()
            .and_then(|j| j.big)
            .map(|id| self.fetches.wants(&id).is_some());
        match fetching {
            Some(true) => return,
            Some(false) => {
                if let Some(join) = self.joining.as_mut() {
                    join.big = None;
                }
            }
            None => {}
        }
        let Some(join) = self.joining.as_mut() else {
            return;
        };
        // `J_REVEAL` again, 1, 2 and 4 seconds one after the other (at 1, 3 and 7 s),
        // while the check code is shown and neither `J_DONE` nor `J_REFUSED` has come
        // (§9.2 step 4, draft 96): nothing else tells the joiner its one frame arrived.
        if let (JoinStage::Code(_), Some(at), Some((peer, _))) =
            (&join.stage, join.revealed, join.session)
            && let Some(after) = REVEAL_AGAIN.get(join.reveal_again)
            && secs >= at + after
        {
            join.reveal_again += 1;
            let (ctype, body) = Frame::JReveal(join.n_j).encode();
            out.push(Effect::Send { peer, ctype, body });
        }
        match join.stage {
            JoinStage::Done(_) if secs >= join.sent + LOG_AGAIN => self.join_ask_log(out),
            JoinStage::Waiting(until) if secs >= until => {
                let orphaned = join.after_done;
                join.stage = if orphaned {
                    JoinStage::Orphaned
                } else {
                    JoinStage::Refused(2)
                };
                self.join_wait_over(out);
                if orphaned {
                    // "it tells the person what step 8's other cases don't have to".
                    out.push(Effect::Alarm(Alarm::Other(format!(
                        "the join stopped: {}",
                        self.join_orphan_words()
                    ))));
                }
                out.push(Effect::Status(self.status()));
            }
            // "… or 600 seconds of its own clock pass" after `J_REVEAL` with no
            // `J_DONE` and no `J_REFUSED` (§9.2 step 8, control draft 89).
            JoinStage::Code(_) if join.revealed.is_some_and(|at| secs >= at + JOIN_WAIT) => {
                self.join_wait(out);
            }
            JoinStage::Waiting(_) if secs >= join.sent + LOG_AGAIN => self.join_ask_log(out),
            _ => {}
        }
    }

    /// The join stops by itself, and says why. It does not retry (§9.2 step 7).
    fn join_fail(&mut self, why: &'static str, out: &mut Vec<Effect>) {
        let mut big = None;
        if let Some(join) = self.joining.as_mut() {
            join.stage = JoinStage::Failed(why);
            join.chain.clear();
            join.machine = None;
            join.seen_head = false;
            big = join.big.take();
        }
        if let Some(id) = big {
            let dos = self.fetches.give_up(&id);
            self.fetch_do(dos, None, out);
        }
        self.join_wait_over(out);
        out.push(Effect::Alarm(Alarm::Other(format!(
            "the join stopped: {why}"
        ))));
        out.push(Effect::Status(self.status()));
    }

    /// §9.2 step 8: the wait begins. "It asks the hub named in its join line for the log
    /// for 600 seconds more (a fresh handshake as a member succeeds as soon as it is in
    /// the roster)": the daemon is told to try that handshake, and the log is asked
    /// for on whatever session there is.
    fn join_wait(&mut self, out: &mut Vec<Effect>) {
        let secs = self.secs.unwrap_or(0);
        let Some(join) = self.joining.as_mut() else {
            return;
        };
        join.stage = JoinStage::Waiting(secs + JOIN_WAIT);
        join.chain.clear();
        join.machine = None;
        join.seen_head = false;
        // The join's principal has no more use: nothing of step 8 goes on a join session,
        // and the invite has ended at the hub or will (K5P §4.9: no new join handshake is
        // answered on it). So the daemon is told to forget it: it ends the join session
        // if one is up, and does not dial that principal again, after a restart either.
        let mut principal = [0u8; 16];
        principal[..8].copy_from_slice(&join.invite_id);
        join.session = None;
        out.push(Effect::Forget { peer: principal });
        if let Some((hub, record)) = join.hub_record.clone() {
            out.push(Effect::TryAsMember { hub, record });
        }
        self.join_ask_log(out);
        out.push(Effect::Status(self.status()));
    }

    /// The wait is over with no join, or the join stopped: the hub it was trying as a
    /// member is forgotten.
    fn join_wait_over(&mut self, out: &mut Vec<Effect>) {
        let Some(join) = self.joining.as_mut() else {
            return;
        };
        if let Some((hub, _)) = join.hub_record.take() {
            join.member = None;
            out.push(Effect::Forget { peer: hub });
        }
    }

    /// One entry of the log in an `ENTRY` frame on the join session.
    fn join_entry_in<P: Provider>(&mut self, p: &P, body: &[u8], out: &mut Vec<Effect>) {
        let entry = match Frame::decode(ENTRY, body) {
            Ok(Frame::Entry(bytes)) => SignedEntry::decode(&bytes).ok(),
            _ => None,
        };
        match entry {
            Some(entry) => {
                self.join_entry(p, entry, false, out);
                self.join_counted(out);
            }
            None => self.counts.malformed += 1,
        }
    }

    /// One more `ENTRY` or `ENTRY_BIG` frame since the last ask: at the 64th it asks
    /// again, unless it has its add or is fetching a large entry (§9.2 step 7).
    fn join_counted(&mut self, out: &mut Vec<Effect>) {
        let Some(join) = self.joining.as_mut() else {
            return;
        };
        join.frames += 1;
        self.join_counted_ask(out);
    }

    /// At the 64th frame since the last ask, the next ask.
    fn join_counted_ask(&mut self, out: &mut Vec<Effect>) {
        let Some(join) = self.joining.as_ref() else {
            return;
        };
        // No exception while a large entry is being fetched: the text has none (§9.2
        // step 7), and both builds ask alike.
        if join.frames >= 64 && matches!(join.stage, JoinStage::Done(_) | JoinStage::Waiting(_)) {
            self.join_ask_log(out);
        }
    }

    /// One entry of the log, in order from entry 0, however it came (a frame, or the
    /// joined parts of a large one). When the add entry's epoch is reached the whole
    /// log is checked (§9.2 step 7).
    fn join_entry<P: Provider>(
        &mut self,
        p: &P,
        entry: SignedEntry,
        was_big: bool,
        out: &mut Vec<Effect>,
    ) {
        let Some(join) = self.joining.as_mut() else {
            return;
        };
        let wanted = match join.stage {
            JoinStage::Done(epoch) => Some(epoch),
            // After a `J_REFUSED` 2 it does not know the add's epoch: it looks for its
            // own record in each entry that comes.
            JoinStage::Waiting(_) => None,
            _ => {
                self.counts.join_dropped += 1;
                return;
            }
        };
        // The next entry is the one built on the last it has: entry 0 first (epoch 0),
        // then each by its `prev`. Epochs are not counted: a re-root may set a higher
        // one (control §4.3).
        let follows = match join.chain.last() {
            None => entry.body.epoch == 0,
            Some(last) => entry.body.prev == last.body.entry_id(p),
        };
        if !follows {
            // One sent twice, or one that came while a large entry before it was still
            // being fetched. The ask is made again from where the log stands.
            self.counts.join_dropped += 1;
            return;
        }
        // It is judged now, as it arrives (nothing is written before step 7 passes).
        if let Some(why) = Self::join_take(p, join, &entry) {
            self.join_fail(why, out);
            return;
        }
        let mine = join.completed.as_ref().is_some_and(|completed| {
            matches!(entry.body.change(p), Ok(Change::AddMember(added)) if &*added == completed)
        });
        let epoch = entry.body.epoch;
        join.chain.push(entry);
        // "When 5 seconds pass in which it took no entry": the clock starts again.
        join.sent = self.secs.unwrap_or(0);
        match wanted {
            Some(wanted) if epoch == wanted => self.join_verify(p, out),
            None if mine => self.join_verify(p, out),
            // What followed a large entry was dropped while it was fetched: asked again.
            _ if was_big => self.join_ask_log(out),
            _ => {}
        }
    }

    /// The next entry of the chain is JUDGED, as any machine judges an entry it is
    /// given (§2.4: approvals, the device signature, the co-signature, the state hash;
    /// §4.3's four steps for a re-root). Entry 0 is the root of trust: its id must be
    /// the join line's `network_id`, which authenticates its body, and it is judged
    /// whole besides, its founding approvals and its co-signature (`Machine::start`
    /// judges an entry 0, `k5roster::log::judge_birth`). (`Machine::start` on a whole
    /// chain would not do for the rest: above entry 0 it replays what a machine
    /// accepted before and verifies no signature.)
    ///
    /// §4.3, a machine that holds no head (control draft 82): a re-root that comes
    /// before the issuer's head is on the chain is judged in full and applied without
    /// a hold; one that comes after it stops the join. The chain is one line by `prev`
    /// and the head's own `prev` is signed, so a re-root before the head on it is an
    /// entry the head is built on. If the head never comes, step 7 fails and nothing
    /// was written.
    fn join_take<P: Provider>(
        p: &P,
        join: &mut Joining,
        entry: &SignedEntry,
    ) -> Option<&'static str> {
        let id = entry.body.entry_id(p);
        match join.machine.as_mut() {
            None => {
                if id != join.network_id {
                    return Some("entry 0 of the log is not the network of the join line");
                }
                match Machine::start(p, vec![entry.clone()], None) {
                    Ok(machine) => join.machine = Some(machine),
                    Err(_) => return Some("the log the hub gave does not verify from entry 0"),
                }
            }
            Some(machine) => {
                let reroot = entry.body.change_type == k5control::entry::CHANGE_REROOT;
                if reroot && join.seen_head {
                    return Some(
                        "the log has a re-root above the issuer's head, which a joiner neither applies nor holds: ask for a new invite",
                    );
                }
                let did = if join.seen_head {
                    machine.give(p, &entry.encode())
                } else {
                    machine.give_below_head(p, &entry.encode())
                };
                let took = did
                    .iter()
                    .any(|did| matches!(did, Did::Apply(_) | Did::Log(Outcome::Accept(_))));
                if !took {
                    return Some("the log the hub gave does not verify from entry 0");
                }
            }
        }
        if id == join.head {
            join.seen_head = true;
        }
        None
    }

    /// §9.2 step 7, on the whole log: it verifies from entry 0; "entry 0's id MUST be
    /// the `network_id` of its join line; the hub it is talking to MUST be in the hub
    /// list with the `S` of its join line; its own record MUST be there exactly as
    /// completed; and the chain MUST contain the entry `head` that `J_NONCE` named."
    /// Then the state is written, and nothing more is done before it is on the disk.
    fn join_verify<P: Provider>(&mut self, p: &P, out: &mut Vec<Effect>) {
        let Some(join) = self.joining.as_mut() else {
            return;
        };
        let why = Self::join_judge(join);
        if let Some(why) = why {
            self.join_fail(why, out);
            return;
        }
        let file = self
            .joining
            .as_ref()
            .and_then(|j| j.machine.as_ref())
            .map(|m| files::state(p, &m.saved()));
        if let Some(file) = file {
            let what = self.write(FileId::State, file, out);
            if let Some(join) = self.joining.as_mut() {
                join.stage = JoinStage::Saving(what);
            }
            out.push(Effect::Status(self.status()));
        }
    }

    /// §9.2 step 7's checks on the whole chain, every entry of which was judged as it
    /// came. Returns why the join stops, if it does.
    fn join_judge(join: &mut Joining) -> Option<&'static str> {
        let Some(machine) = join.machine.as_ref() else {
            return Some("the hub gave no log");
        };
        let log = machine.log();
        let state = log.state();
        if !state.hubs.iter().any(|h| h.s == join.hub_s) {
            return Some("the hub of the join line is not in the log's hub list with that key");
        }
        if !join
            .completed
            .as_ref()
            .is_some_and(|c| state.members.contains(c))
        {
            return Some("this machine's record is not in the log exactly as it was completed");
        }
        if !log.holds(&join.head) {
            return Some(
                "the log does not contain the issuer's head that the check code covered: it is not the issuer's log",
            );
        }
        join.chain.clear();
        None
    }

    /// The state of the log it joined by is on the disk: the machine is a member and
    /// runs. Returns whether the write was the join's.
    fn join_written<P: Provider>(
        &mut self,
        p: &P,
        what: WriteId,
        file: FileId,
        out: &mut Vec<Effect>,
    ) -> bool {
        let Some(join) = self.joining.as_mut() else {
            return false;
        };
        let JoinStage::Saving(write) = join.stage else {
            return false;
        };
        if file != FileId::State || what < write {
            return false;
        }
        let Some(machine) = join.machine.take() else {
            return false;
        };
        join.stage = JoinStage::Joined;
        let member = join.member.take();
        let member_restricted = std::mem::take(&mut join.member_restricted);
        // The hub is in the roster the node now gives: no `Forget` for it.
        join.hub_record = None;
        let on_join_session = join.session.is_some();
        let kept = join.beat.take().zip(join.session.or(member));
        let network_id = machine.log().network_id();
        self.machine = Some(self.held(p, machine, out));
        self.stage = Stage::Running;
        self.refresh(out);
        out.push(Effect::Ready { network_id });
        out.push(Effect::Status(self.status()));
        // Step 8's session is a member's session with a hub of its roster from now: a
        // restricted one is held as one (it carries the roster's own frames and no
        // other, control §8.1) until the normal session that follows the exchange.
        if let Some((hub, session)) = member {
            if member_restricted {
                self.limited.insert((hub, session), Session::Restricted);
            }
            self.session_up(hub, session, 0, out);
        }
        // The heartbeat that came while the log was fetched: its first, if it is good.
        if let Some((beat, (peer, session))) = kept {
            let input = Input::Frame {
                peer,
                session,
                ctype: HEARTBEAT,
                body: &beat,
            };
            if on_join_session {
                self.joined_input(p, &input, out);
            } else {
                // It came on step 8's session, a member's now: judged as any heartbeat.
                self.heartbeat_in(p, peer, session, &beat, out);
            }
        }
        if !on_join_session {
            // No join session is left to end: the join is over.
            self.joining = None;
        }
        true
    }

    /// The join session of a machine that has just joined and runs: "Then it takes its
    /// first heartbeat (§6.3), ends the join session and handshakes as a member".
    fn joined_input<P: Provider>(
        &mut self,
        p: &P,
        input: &Input<'_>,
        out: &mut Vec<Effect>,
    ) -> bool {
        let Some((hub, on)) = self.joining.as_ref().and_then(|j| j.session) else {
            // The join session is gone: the join is over.
            self.joining = None;
            return false;
        };
        match input {
            Input::Frame {
                peer,
                session,
                ctype,
                body,
            } if (*peer, *session) == (hub, on) => {
                if *ctype != HEARTBEAT {
                    self.counts.join_dropped += 1;
                    return true;
                }
                let before = self.counts.heartbeats_accepted;
                self.heartbeat_in(p, *peer, *session, body, out);
                if self.counts.heartbeats_accepted > before {
                    // The join is done: the session it ran on ends.
                    self.joining = None;
                    out.push(Effect::Forget { peer: hub });
                    out.push(Effect::Status(self.status()));
                }
                true
            }
            Input::SessionDown { peer, session } if (*peer, *session) == (hub, on) => {
                self.joining = None;
                true
            }
            _ => false,
        }
    }

    fn j_refused_in(&mut self, body: &[u8], out: &mut Vec<Effect>) {
        let Ok(Frame::JRefused(code)) = Frame::decode(J_REFUSED, body) else {
            self.counts.malformed += 1;
            return;
        };
        let Some(join) = self.joining.as_mut() else {
            return;
        };
        if !matches!(
            join.stage,
            JoinStage::Signing | JoinStage::Hello | JoinStage::Code(_)
        ) {
            self.counts.join_dropped += 1;
            return;
        }
        // "If the joiner is told `J_REFUSED` code 2 … it asks the hub named in its join
        // line for the log for 600 seconds more" (§9.2 step 8), once it has a record
        // to look for. Any other code, or 2 before `J_NONCE`, ends the join.
        if code == 2 && join.completed.is_some() {
            self.join_wait(out);
        } else {
            join.stage = JoinStage::Refused(code);
            out.push(Effect::Status(self.status()));
        }
    }

    /// What a joiner that stops after `J_DONE` tells the person (control draft 91): "the
    /// hub said the add was accepted, so the add very likely exists, and since this
    /// machine now throws its keys away no machine holds the keys of that record; an
    /// admin should remove the record, which it names by its name and its device key."
    fn join_orphan_words(&self) -> String {
        let named = self
            .joining
            .as_ref()
            .and_then(|j| j.completed.as_ref())
            .map(|m| {
                let end = m.name.iter().position(|b| *b == 0).unwrap_or(m.name.len());
                let ed: String = m.device.ed.iter().map(|b| format!("{b:02x}")).collect();
                format!(
                    "name \"{}\", device key (Ed25519) {ed}",
                    String::from_utf8_lossy(&m.name[..end])
                )
            })
            .unwrap_or_else(|| "this machine's".into());
        format!(
            "the hub said the add was accepted (J_DONE) and no log came in 600 seconds after the join session ended. The add very likely exists and no machine holds its keys: an admin should remove the record with {named}"
        )
    }

    /// The join's stage, in words, for the status.
    pub(super) fn join_status(&self) -> String {
        let Some(join) = &self.joining else {
            return String::new();
        };
        match join.stage {
            JoinStage::Signing => "; join: waiting for the device key".into(),
            JoinStage::Hello if join.session.is_none() => {
                "; join: waiting for the hub (no join session yet)".into()
            }
            JoinStage::Hello => "; join: J_HELLO sent, waiting for the issuer".into(),
            JoinStage::Code(code) => {
                format!("; join: CHECK CODE {code:06}: compare it with the issuer's screen")
            }
            JoinStage::Done(epoch) => format!(
                "; join: added at epoch {epoch}; fetching the log ({} entries so far){}",
                join.chain.len(),
                if join.beat.is_some() {
                    "; a heartbeat is kept for when it runs"
                } else {
                    ""
                }
            ),
            JoinStage::Saving(_) => "; join: the log is checked; saving it".into(),
            JoinStage::Joined => "; join: joined; waiting for the first heartbeat".into(),
            JoinStage::Waiting(until) if join.after_done => format!(
                "; join: the join session ended after J_DONE; asking for the log as a member until second {until}"
            ),
            JoinStage::Waiting(until) => format!(
                "; join: the invite ended (J_REFUSED code 2); asking for the log until second {until}, in case the add was signed"
            ),
            JoinStage::Orphaned => format!("; join: stopped: {}", self.join_orphan_words()),
            JoinStage::Refused(code) => format!(
                "; join: refused, J_REFUSED code {code} ({})",
                match code {
                    1 => "the issuer refused",
                    2 => "the invite ended",
                    3 => "the record is malformed",
                    4 => "not this invite",
                    _ => "a code this machine has no name for",
                }
            ),
            JoinStage::Failed(why) => format!("; join: stopped: {why}"),
        }
    }
}
