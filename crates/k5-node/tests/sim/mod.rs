//! The simulated network's one machine: a real [`Node`] with a disk in memory and a
//! clock the test moves. It carries the node's effects out as the daemon would: a
//! `ReadBack` is answered from the disk, a `Write` lands (at once, or when the test says,
//! or fails), and what the node tells k5-p is kept for the test to read.

#![allow(dead_code)]

pub mod setup;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use k5node::{
    Answer, Effect, FileId, FreshBytes, Input, Key, KeyError, KeyKind, Lease, Missing, Node, Now,
    PeerId, ReadId, Role, SigningKey, WriteId,
};
use k5p_crypto::RustCrypto;

pub const P: RustCrypto = RustCrypto;

/// What the disk owes the node.
enum Owed {
    Read(ReadId, FileId, Result<Vec<u8>, Missing>),
    Written(WriteId, FileId),
    Failed(WriteId, FileId),
    /// A `SignNow`: the key is lent, or there is none.
    Sign(KeyKind),
}

/// The vectors' fresh bytes: zeros. A TEST source; a daemon's is the operating system's.
struct Zeros;

impl FreshBytes for Zeros {
    fn fill(&mut self, out: &mut [u8]) {
        out.fill(0);
    }
}

/// One machine.
pub struct Host {
    pub node: Node,
    pub role: Role,
    pub me: PeerId,
    /// The next device key's `peer_id`, given at `Start` (interface v2.20).
    pub next: Option<PeerId>,
    /// What is on the disk.
    pub files: BTreeMap<FileId, Vec<u8>>,
    /// Every write that landed, in order: the file and its bytes.
    pub writes: Vec<(FileId, Vec<u8>)>,
    /// Writes the node asked for that have not landed (`hold_writes`), in order.
    pub held: Vec<(WriteId, FileId, Vec<u8>)>,
    /// Writes wait in `held` until [`Host::land`].
    pub hold_writes: bool,
    /// Writes of these files fail.
    pub fail: BTreeSet<FileId>,
    /// The clock, in milliseconds.
    pub ms: u64,
    /// Every `Send` since the last look: the peer, the type, the body.
    pub sent: Vec<(PeerId, u8, Vec<u8>)>,
    /// What k5-p was last told of each peer: suspended, and where data may go.
    pub admits: BTreeMap<PeerId, (bool, Lease)>,
    /// The record each peer's last `Admit` carried.
    pub records: BTreeMap<PeerId, k5node::PeerRecord>,
    /// Every `Forget`, in order.
    pub forgot: Vec<PeerId>,
    /// The members of every `Policy` said, in order.
    pub policies: Vec<Vec<k5node::PolicyMember>>,
    /// `Ready`'s network id.
    pub ready: Option<[u8; 32]>,
    /// Every alarm, in words.
    pub alarms: Vec<String>,
    /// Every answer to a command.
    pub answers: Vec<(u64, Answer)>,
    /// The last `Suspended`.
    pub suspended: bool,
    /// Every `Frozen`, in order.
    pub frozen: Vec<bool>,
    /// Every `Handshake` since the last look: the peer.
    pub handshakes: Vec<PeerId>,
    /// Every effect, in order, as the node's `Debug` writes it (no body, no key).
    pub trace: Vec<String>,
    /// The seed of the signer key on this machine's disk (the harness's fixed TEST
    /// active signer key); `None`: there is no key file, and a `SignNow` fails.
    pub signer_seed: Option<[u8; 32]>,
    /// The seed of this machine's device key; `None`: a `SignNow` for it fails.
    pub device_seed: Option<[u8; 32]>,
    /// A `SignNow` waits in `held_signs` until [`Host::lend`]: a daemon that has not
    /// lent the key yet.
    pub hold_signs: bool,
    /// The `SignNow`s that wait, in order.
    pub held_signs: Vec<KeyKind>,
}

impl Host {
    /// A machine with these files on its disk, not started.
    pub fn new(role: Role, me: PeerId, files: BTreeMap<FileId, Vec<u8>>) -> Host {
        Host {
            node: Node::new(),
            role,
            me,
            next: None,
            files,
            writes: Vec::new(),
            held: Vec::new(),
            hold_writes: false,
            fail: BTreeSet::new(),
            ms: 0,
            sent: Vec::new(),
            admits: BTreeMap::new(),
            records: BTreeMap::new(),
            forgot: Vec::new(),
            policies: Vec::new(),
            ready: None,
            alarms: Vec::new(),
            answers: Vec::new(),
            suspended: false,
            frozen: Vec::new(),
            handshakes: Vec::new(),
            trace: Vec::new(),
            signer_seed: Some([0x24; 32]),
            device_seed: None,
            hold_signs: false,
            held_signs: Vec::new(),
        }
    }

    /// `Start`, and the reads it asks for.
    pub fn start(&mut self) {
        self.give(Input::Start {
            role: self.role,
            me: self.me,
            next: self.next,
        });
    }

    /// One input, and everything the disk owes for it.
    pub fn give(&mut self, input: Input<'_>) {
        let effects = self.node.handle(&P, Now { ms: self.ms }, input);
        let mut owed = VecDeque::new();
        self.carry_out(effects, &mut owed);
        self.settle(owed);
    }

    /// Every `SignNow` that waited is answered now, in order, and no later one waits.
    pub fn lend(&mut self) {
        self.hold_signs = false;
        let owed = std::mem::take(&mut self.held_signs)
            .into_iter()
            .map(Owed::Sign)
            .collect();
        self.settle(owed);
    }

    fn settle(&mut self, mut owed: VecDeque<Owed>) {
        while let Some(one) = owed.pop_front() {
            let now = Now { ms: self.ms };
            let effects = match one {
                Owed::Read(what, file, result) => self.node.handle(
                    &P,
                    now,
                    Input::Read {
                        what,
                        file,
                        result: result.as_deref().map_err(|m| *m),
                    },
                ),
                Owed::Written(what, file) => {
                    self.node.handle(&P, now, Input::Written { what, file })
                }
                Owed::Sign(with) if self.hold_signs => {
                    self.held_signs.push(with);
                    Vec::new()
                }
                Owed::Sign(with) => match (with, self.signer_seed, self.device_seed) {
                    (KeyKind::Signer, Some(seed), _) => {
                        let key = SigningKey::new(k5p_crypto::Zeroizing::new(seed.to_vec()));
                        self.node.sign(&P, now, Key::Signer(&key), &mut Zeros)
                    }
                    (KeyKind::Device, _, Some(seed)) => {
                        let key = SigningKey::new(k5p_crypto::Zeroizing::new(seed.to_vec()));
                        self.node.sign(&P, now, Key::Device(&key), &mut Zeros)
                    }
                    _ => self.node.handle(
                        &P,
                        now,
                        Input::SignFailed {
                            with,
                            why: KeyError::Missing,
                        },
                    ),
                },
                Owed::Failed(what, file) => self.node.handle(
                    &P,
                    now,
                    Input::WriteFailed {
                        what,
                        file,
                        why: std::io::ErrorKind::StorageFull,
                    },
                ),
            };
            self.carry_out(effects, &mut owed);
        }
    }

    fn carry_out(&mut self, effects: Vec<Effect>, owed: &mut VecDeque<Owed>) {
        for effect in effects {
            self.trace.push(format!("{effect:?}"));
            match effect {
                Effect::ReadBack { what, file } => {
                    let result = self.files.get(&file).cloned().ok_or(Missing::NotFound);
                    owed.push_back(Owed::Read(what, file, result));
                }
                Effect::Write { what, file, bytes } => {
                    if self.fail.contains(&file) {
                        owed.push_back(Owed::Failed(what, file));
                    } else if self.hold_writes {
                        self.held.push((what, file, bytes));
                    } else {
                        self.writes.push((file, bytes.clone()));
                        self.files.insert(file, bytes);
                        owed.push_back(Owed::Written(what, file));
                    }
                }
                Effect::Append {
                    what,
                    file,
                    offset,
                    bytes,
                } => {
                    if self.fail.contains(&file) {
                        owed.push_back(Owed::Failed(what, file));
                    } else {
                        let on_disk = self.files.entry(file).or_default();
                        assert_eq!(
                            on_disk.len() as u64,
                            offset,
                            "a part is appended at the end"
                        );
                        on_disk.extend_from_slice(&bytes);
                        owed.push_back(Owed::Written(what, file));
                    }
                }
                Effect::Delete { what, file } => {
                    self.files.remove(&file);
                    owed.push_back(Owed::Written(what, file));
                }
                Effect::SignNow { with } => owed.push_back(Owed::Sign(with)),
                Effect::Send { peer, ctype, body } => self.sent.push((peer, ctype, body)),
                Effect::Admit {
                    peer,
                    record,
                    suspended,
                    data,
                } => {
                    self.admits.insert(peer, (suspended, data));
                    self.records.insert(peer, record);
                }
                Effect::Forget { peer } => {
                    self.admits.remove(&peer);
                    self.records.remove(&peer);
                    self.forgot.push(peer);
                }
                Effect::Ready { network_id } => self.ready = Some(network_id),
                Effect::Policy { members, .. } => self.policies.push(members),
                Effect::Alarm(alarm) => self.alarms.push(alarm.to_string()),
                Effect::Answer { id, answer } => self.answers.push((id, answer)),
                Effect::Suspended(yes) => self.suspended = yes,
                Effect::Frozen(yes) => self.frozen.push(yes),
                Effect::Handshake { peer } => self.handshakes.push(peer),
                _ => {}
            }
        }
    }

    /// Every held write lands, in order, and the node is told.
    pub fn land(&mut self) {
        for (what, file, bytes) in std::mem::take(&mut self.held) {
            self.writes.push((file, bytes.clone()));
            self.files.insert(file, bytes);
            self.give(Input::Written { what, file });
        }
    }

    /// `secs` seconds pass, a `Tick` at each.
    pub fn tick(&mut self, secs: u64) {
        for _ in 0..secs {
            self.ms += 1000;
            self.give(Input::Tick);
        }
    }

    /// At a machine to which nothing arrives, as the daemon runs one: the next `Tick` the
    /// node asks for ([`Node::next_deadline`]), if it is at or before `end_ms`, is given
    /// at its instant (`true`); if there is none by then the clock is set to `end_ms`
    /// with no `Tick` (`false`). No `Tick` is ever given that the node did not ask for.
    pub fn quiet_step(&mut self, end_ms: u64) -> bool {
        match self.node.next_deadline() {
            Some(at) if at <= end_ms => {
                assert!(at > self.ms, "a deadline at {at} ms, at {} ms", self.ms);
                self.ms = at;
                self.give(Input::Tick);
                true
            }
            _ => {
                self.ms = end_ms;
                false
            }
        }
    }

    /// `secs` seconds pass with nothing arriving: a `Tick` at each instant the node asks
    /// for, and at no other.
    pub fn quiet(&mut self, secs: u64) {
        let end = self.ms + secs * 1000;
        while self.quiet_step(end) {}
    }

    /// The process dies and starts again from what is on the disk: a write that had not
    /// landed is lost, and k5-p knows nothing. The clock goes on.
    pub fn crash(&mut self) {
        self.held.clear();
        // "At start the daemon deletes every `fetch-*` file" (interface §6).
        self.files
            .retain(|file, _| !matches!(file, FileId::Fetch(_)));
        self.node = Node::new();
        self.sent.clear();
        self.admits.clear();
        self.records.clear();
        self.forgot.clear();
        self.ready = None;
        self.suspended = false;
        self.start();
    }

    /// A session with `peer` is up.
    pub fn session_up(&mut self, peer: PeerId, session: u32) {
        self.give(Input::SessionUp {
            peer,
            session,
            kind: k5node::SessionKind::Normal,
            roster: (0, [0; 8]),
            join: None,
        });
    }

    /// A session with `peer` is up, and its handshake payload showed this epoch.
    pub fn session_up_at(&mut self, peer: PeerId, session: u32, epoch: u64) {
        self.give(Input::SessionUp {
            peer,
            session,
            kind: k5node::SessionKind::Normal,
            roster: (epoch, [0; 8]),
            join: None,
        });
    }

    /// A session with `peer` is gone.
    pub fn session_down(&mut self, peer: PeerId, session: u32) {
        self.give(Input::SessionDown { peer, session });
    }

    /// One control message from `peer` on that session.
    pub fn frame(&mut self, peer: PeerId, session: u32, ctype: u8, body: &[u8]) {
        self.give(Input::Frame {
            peer,
            session,
            ctype,
            body,
        });
    }
}
