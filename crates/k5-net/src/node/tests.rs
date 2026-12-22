//! The control thread driven by a fake node over a fake plane: effects carried out in
//! order, a write durable before what the node holds behind its `Written`, coalescing, a
//! deadline that wakes the loop, a refusal that is an answer, a failed write, the
//! sessions told down, the mirror, the inbox's bounds, the trace and the shutdown.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use k5p::endpoint::Refused;
use k5p::keys::Secret;
use k5p_crypto::{KEM_EK_LEN, Provider, RustCrypto, Zeroizing};

use super::run::{self, Handle, Inbox, Plane, Settings};
use super::run::{KeyFileHook, OwnedCommand};
use super::{
    Alarm, Answer, Command, ControlNode, DiskAction, DiskFinding, Effect, FileId, FreshBytes,
    HubAddr, Input, Key, KeyKind, Lease, Missing, Now, Party, PeerId, PeerRecord, PolicyMember,
    ReadId, Role, Rule, SessionKind, WriteId,
};
use crate::random::os_random;

/// The fake machine's own `peer_id` (`Input::Start`'s `me`).
const ME: PeerId = [0x4D; 16];

type Log = Arc<Mutex<Vec<String>>>;
type Script = Box<dyn FnMut(&Input<'_>, u64) -> Vec<Effect> + Send>;

/// The fake node: logs every input (as the trace writes it, bodies whole) and answers
/// from its script.
struct Fake {
    log: Log,
    script: Script,
    deadline: Arc<Mutex<Option<u64>>>,
    signed: Signed,
    /// The active signer key's Ed25519 half this fake node reports: each node its own, so
    /// tests that run at once never see another's (`None` but in the signer-key tests).
    active: Option<[u8; 32]>,
    /// What this fake node's roster names as this machine's static key
    /// ([`ControlNode::static_of`]): `None`, no roster, but in the rotation tests.
    own_s: Option<Option<[u8; 32]>>,
}

impl ControlNode for Fake {
    fn handle<P: Provider>(&mut self, _p: &P, now: Now, input: Input<'_>) -> Vec<Effect> {
        let mut line = run::describe_input(&input, true, None);
        if let Input::Tick = input {
            line = format!("tick at {}", now.ms);
        }
        self.log.lock().unwrap().push(line);
        (self.script)(&input, now.ms)
    }

    fn next_deadline(&self) -> Option<u64> {
        *self.deadline.lock().unwrap()
    }

    fn active_signer_ed(&self) -> Option<[u8; 32]> {
        self.active
    }

    fn static_of(&self, peer: &PeerId) -> Option<Option<[u8; 32]>> {
        self.own_s.map(|s| s.filter(|_| *peer == ME))
    }

    fn sign<P: Provider>(
        &mut self,
        _p: &P,
        now: Now,
        key: Key<'_>,
        fresh: &mut dyn FreshBytes,
    ) -> Vec<Effect> {
        let (kind, k) = match key {
            Key::Signer(k) => ("signer", k),
            Key::Device(k) => ("device", k),
        };
        let mut f = [0u8; 32];
        fresh.fill(&mut f);
        self.log
            .lock()
            .unwrap()
            .push(format!("sign {kind} {} bytes", k.bytes().len()));
        (self.signed)(k.bytes(), now.ms)
    }
}

/// The fake plane: logs every call; `send` refuses while `refuse` is set, and runs
/// `on_send` first.
struct FakePlane {
    log: Log,
    refuse: bool,
    on_send: Option<Box<dyn FnMut() -> String + Send>>,
}

impl Plane for FakePlane {
    fn send(&mut self, peer: &PeerId, ctype: u8, _body: &[u8], _now: u64) -> Result<(), Refused> {
        let mut line = format!("send {:02x} {ctype:#04x}", peer[0]);
        if let Some(f) = self.on_send.as_mut() {
            line = format!("{line} {}", f());
        }
        self.log.lock().unwrap().push(line);
        if self.refuse {
            Err(Refused::NoSession)
        } else {
            Ok(())
        }
    }
    fn admit(&mut self, peer: &PeerId, _r: &PeerRecord, suspended: bool, data: Lease, _now: u64) {
        self.log.lock().unwrap().push(format!(
            "admit {:02x} suspended={suspended} direct={}",
            peer[0], data.direct
        ));
    }
    fn forget(&mut self, peer: &PeerId, _now: u64) {
        self.log
            .lock()
            .unwrap()
            .push(format!("forget {:02x}", peer[0]));
    }
    fn before_exit(&mut self, _now: u64) {
        self.log.lock().unwrap().push("before-exit".into());
    }
    fn own_suites(&mut self, suites: u8, _now: u64) {
        self.log
            .lock()
            .unwrap()
            .push(format!("own-suites {suites}"));
    }
    fn join_hub(&mut self, suites: u8, _now: u64) {
        self.log.lock().unwrap().push(format!("join-hub {suites}"));
    }
    fn submit_rotation(&mut self, next: &crate::keyfile::NextKeys, _now: u64) {
        let s = next.static_public(&k5p_crypto::RustCrypto);
        self.log
            .lock()
            .unwrap()
            .push(format!("submit-rotation {:02x}", s[0]));
    }
    fn withdraw_rotation(&mut self, _now: u64) {
        self.log.lock().unwrap().push("withdraw-rotation".into());
    }
    fn apply_rotation(&mut self, epoch: u64, at_start: bool, _now: u64) {
        self.log
            .lock()
            .unwrap()
            .push(format!("apply-rotation {epoch} at_start={at_start}"));
    }
    fn policy(&mut self, rules: &[Rule], members: &[PolicyMember], _now: u64) {
        self.log
            .lock()
            .unwrap()
            .push(format!("policy {} {}", rules.len(), members.len()));
    }
    fn roster(&mut self, epoch: u64, _head8: [u8; 8]) {
        self.log.lock().unwrap().push(format!("roster {epoch}"));
    }
    fn suspended(&mut self, on: bool, _now_ms: u64) {
        self.log.lock().unwrap().push(format!("suspended {on}"));
    }
    fn invite(&mut self, id: &[u8; 8], _psk: &Secret) {
        self.log
            .lock()
            .unwrap()
            .push(format!("invite {:02x}", id[0]));
    }
    fn invite_over(&mut self, id: &[u8; 8]) {
        self.log
            .lock()
            .unwrap()
            .push(format!("invite-over {:02x}", id[0]));
    }
    fn ready(&mut self, _n: &[u8; 32], admitted: &[PeerId], _now: u64) {
        self.log
            .lock()
            .unwrap()
            .push(format!("ready {}", admitted.len()));
    }
    fn join_through(
        &mut self,
        _hub: &[u8; 32],
        _addr: &HubAddr,
        invite: &[u8; 8],
        _psk: &Secret,
        _now: u64,
    ) {
        self.log
            .lock()
            .unwrap()
            .push(format!("join-through {:02x}", invite[0]));
    }
    fn handshake(&mut self, peer: &PeerId, _now: u64) {
        self.log
            .lock()
            .unwrap()
            .push(format!("handshake {:02x}", peer[0]));
    }
    fn try_as_member(&mut self, hub: &PeerId, record: &PeerRecord, _now: u64) {
        self.log.lock().unwrap().push(format!(
            "try-as-member {:02x} static {:02x} hub {}",
            hub[0], record.static_key[0], record.hub
        ));
    }
}

fn scratch(name: &str) -> PathBuf {
    let mut n = [0u8; 8];
    os_random(&mut n).unwrap();
    std::env::temp_dir().join(format!("k5net-test-node-{name}-{}", crate::hex::encode(&n)))
}

fn record(id: u8) -> PeerRecord {
    PeerRecord {
        hub: false,
        role: 2,
        static_key: [id; 32],
        kem_key: vec![id; KEM_EK_LEN].into_boxed_slice(),
        suites: 1,
        v4: [198, 18, 0, id],
        v6: [0; 16],
        hub_addr: None,
    }
}

fn admit(id: u8, suspended: bool) -> Effect {
    Effect::Admit {
        peer: [id; 16],
        record: record(id),
        suspended,
        data: Lease {
            direct: true,
            relayed: false,
        },
    }
}

fn send(id: u8) -> Effect {
    Effect::Send {
        peer: [id; 16],
        ctype: 0x10,
        body: vec![id],
    }
}

/// The control thread over `dir` with a fake node running `script`.
fn start(dir: &Path, script: Script, disk_paused: bool) -> (Handle, Log, Arc<Mutex<Option<u64>>>) {
    start_as(dir, script, disk_paused, Role::Member, false)
}

fn start_as(
    dir: &Path,
    script: Script,
    disk_paused: bool,
    role: Role,
    record: bool,
) -> (Handle, Log, Arc<Mutex<Option<u64>>>) {
    let mut s = Settings::new(dir.to_path_buf(), role, ME);
    s.record = record;
    s.disk_paused = disk_paused;
    start_with(s, script, Box::new(|_, _| Vec::new()))
}

type Signed = Box<dyn FnMut(&[u8], u64) -> Vec<Effect> + Send>;

fn start_with(
    s: Settings,
    script: Script,
    signed: Signed,
) -> (Handle, Log, Arc<Mutex<Option<u64>>>) {
    start_with_active(s, script, signed, None)
}

/// [`start_with`], the fake node reporting `active` as the active signer key's Ed25519
/// half.
fn start_with_active(
    s: Settings,
    script: Script,
    signed: Signed,
    active: Option<[u8; 32]>,
) -> (Handle, Log, Arc<Mutex<Option<u64>>>) {
    let log: Log = Arc::default();
    let deadline = Arc::new(Mutex::new(None));
    let node = Fake {
        log: Arc::clone(&log),
        script,
        deadline: Arc::clone(&deadline),
        signed,
        active,
        own_s: None,
    };
    let h = run::spawn(node, RustCrypto, s).unwrap();
    (h, log, deadline)
}

fn plane(log: &Log, refuse: bool) -> Box<dyn Plane> {
    Box::new(FakePlane {
        log: Arc::clone(log),
        refuse,
        on_send: None,
    })
}

/// Waits (at most 5 s) until `f` holds.
fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let t0 = Instant::now();
    while !f() {
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn has(log: &Log, line: &str) -> bool {
    log.lock().unwrap().iter().any(|l| l == line)
}

fn count(log: &Log, prefix: &str) -> usize {
    log.lock()
        .unwrap()
        .iter()
        .filter(|l| l.starts_with(prefix))
        .count()
}

#[test]
fn effects_are_carried_out_in_the_order_given() {
    let dir = scratch("order");
    let pl: Log = Arc::default();
    let (h, log, _) = start(
        &dir,
        Box::new(|i, _| match i {
            Input::Frame { .. } => vec![
                send(1),
                admit(2, false),
                Effect::Roster {
                    epoch: 9,
                    head8: [0; 8],
                },
                Effect::Forget { peer: [1; 16] },
                Effect::Suspended(true),
                send(3),
            ],
            _ => Vec::new(),
        }),
        false,
    );
    h.plane_up(plane(&pl, false));
    h.inbox().frame([7; 16], 1, 0x20, vec![1, 2, 3]);
    wait_for("the frame", || {
        has(
            &log,
            "frame peer=07070707070707070707070707070707 session=1 ctype=0x20 body=010203",
        )
    });
    wait_for("six calls", || pl.lock().unwrap().len() >= 7);
    let got = pl.lock().unwrap().clone();
    // The plane came up with an empty mirror: `suspended false` first, then the six.
    assert_eq!(
        got,
        [
            "suspended false",
            "send 01 0x10",
            "admit 02 suspended=false direct=true",
            "roster 9",
            "forget 01",
            "suspended true",
            "send 03 0x10"
        ]
    );
    let v = h.view();
    assert_eq!((v.counters.sends, v.counters.effects), (2, 6));
    drop(h);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `Frozen` (control §4.2 L253): the view says frozen beside the fork alarm, and when
/// the freeze ends the fork alarms go and every other alarm stays.
#[test]
fn a_freeze_shows_in_the_view_and_its_alarms_go_when_it_ends() {
    use k5node::Alarm;
    let dir = scratch("frozen");
    let fork = || {
        Effect::Alarm(Alarm::Other(format!(
            "{}; the log is frozen until a re-root",
            super::run::FORK_ALARM
        )))
    };
    let (h, _, _) = start(
        &dir,
        Box::new(move |i, _| match i {
            Input::Frame { ctype: 0x21, .. } => vec![
                Effect::Alarm(Alarm::Other("another alarm".into())),
                fork(),
                Effect::Frozen(true),
            ],
            Input::Frame { ctype: 0x22, .. } => vec![Effect::Frozen(false)],
            _ => Vec::new(),
        }),
        false,
    );
    h.inbox().frame([7; 16], 1, 0x21, vec![1]);
    wait_for("frozen", || h.view().frozen);
    let v = h.view();
    assert!(
        v.alarms
            .iter()
            .any(|a| a.starts_with(super::run::FORK_ALARM)),
        "{:?}",
        v.alarms
    );
    h.inbox().frame([7; 16], 1, 0x22, vec![1]);
    wait_for("no longer frozen", || !h.view().frozen);
    let v = h.view();
    assert_eq!(
        v.alarms.iter().cloned().collect::<Vec<_>>(),
        ["another alarm"],
        "the fork's alarm went, the other stayed"
    );
    drop(h);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn what_waits_for_written_runs_after_the_file_is_down() {
    let dir = scratch("durable");
    let pl: Log = Arc::default();
    let (h, log, _) = start(
        &dir,
        Box::new(|i, _| match i {
            Input::Frame { .. } => vec![Effect::Write {
                what: WriteId(1),
                file: FileId::State,
                bytes: b"the chain".to_vec(),
            }],
            Input::Written {
                what: WriteId(1),
                file: FileId::State,
            } => vec![send(5)],
            _ => Vec::new(),
        }),
        false,
    );
    let d2 = dir.clone();
    h.plane_up(Box::new(FakePlane {
        log: Arc::clone(&pl),
        refuse: false,
        // What a peer would be sent: only after the state is on disk.
        on_send: Some(Box::new(move || match std::fs::read(d2.join("state")) {
            Ok(b) if b == b"the chain" => "after the state was down".into(),
            other => format!("BEFORE the state was down: {other:?}"),
        })),
    }));
    h.inbox().frame([7; 16], 1, 0x20, Vec::new());
    wait_for("the send", || count(&pl, "send") == 1);
    assert!(
        has(&pl, "send 05 0x10 after the state was down"),
        "{:?}",
        pl.lock().unwrap()
    );
    assert!(has(&log, "written what=1 file=state"));
    // Written whole and atomically: no `.new` is left, and the file is 0600.
    assert!(!dir.join("state.new").exists());
    let mode = std::fs::metadata(dir.join("state"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let dmode = std::fs::metadata(&dir).unwrap().permissions().mode();
    assert_eq!(dmode & 0o777, 0o700);
    drop(h);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_write_replaced_while_queued_is_skipped_and_a_read_between_sees_its_write() {
    let dir = scratch("coalesce");
    let (h, log, _) = start(
        &dir,
        Box::new(|i, _| match i {
            Input::Start { .. } => vec![
                Effect::Write {
                    what: WriteId(1),
                    file: FileId::State,
                    bytes: b"one".to_vec(),
                },
                Effect::Write {
                    what: WriteId(2),
                    file: FileId::State,
                    bytes: b"two".to_vec(),
                },
                Effect::Write {
                    what: WriteId(1),
                    file: FileId::Top,
                    bytes: b"t1".to_vec(),
                },
                Effect::ReadBack {
                    what: ReadId(1),
                    file: FileId::Top,
                },
                Effect::Write {
                    what: WriteId(2),
                    file: FileId::Top,
                    bytes: b"t2".to_vec(),
                },
                Effect::Write {
                    what: WriteId(3),
                    file: FileId::State,
                    bytes: b"three".to_vec(),
                },
                Effect::Append {
                    what: WriteId(1),
                    file: FileId::Fetch([0xAB; 32]),
                    offset: 4,
                    bytes: b"tail".to_vec(),
                },
                Effect::Append {
                    what: WriteId(2),
                    file: FileId::Fetch([0xAB; 32]),
                    offset: 0,
                    bytes: b"head".to_vec(),
                },
                Effect::ReadBack {
                    what: ReadId(2),
                    file: FileId::Fetch([0xAB; 32]),
                },
                Effect::Delete {
                    what: WriteId(3),
                    file: FileId::Fetch([0xAB; 32]),
                },
                Effect::ReadBack {
                    what: ReadId(3),
                    file: FileId::Fetch([0xAB; 32]),
                },
            ],
            _ => Vec::new(),
        }),
        true,
    );
    // Everything is queued while the disk is held; then it runs.
    wait_for("all eleven queued", || h.view().counters.disk_ops == 11);
    h.pause_disk(false);
    let fetch = FileId::Fetch([0xAB; 32]).name();
    wait_for("the last read", || {
        has(&log, &format!("read what=3 file={fetch} missing=NotFound"))
    });
    let got: Vec<String> = log
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.starts_with("written") || l.starts_with("read"))
        .cloned()
        .collect();
    assert_eq!(
        got,
        [
            // State 1 and 2 were replaced by 3 behind them: only 3 is written and told.
            "written what=1 file=top".to_string(),
            format!("read what=1 file=top bytes={}", crate::hex::encode(b"t1")),
            "written what=2 file=top".to_string(),
            "written what=3 file=state".to_string(),
            format!("written what=1 file={fetch}"),
            format!("written what=2 file={fetch}"),
            format!(
                "read what=2 file={fetch} bytes={}",
                crate::hex::encode(b"headtail")
            ),
            format!("written what=3 file={fetch}"),
            format!("read what=3 file={fetch} missing=NotFound"),
        ]
    );
    assert_eq!(std::fs::read(dir.join("state")).unwrap(), b"three");
    assert_eq!(h.view().writes_skipped, 2);
    drop(h);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_deadline_wakes_the_loop_with_no_input() {
    let dir = scratch("deadline");
    let (h, log, deadline) = start(&dir, Box::new(|_, _| Vec::new()), false);
    wait_for("the start", || {
        has(
            &log,
            "start role=Member me=4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d",
        )
    });
    let at = crate::clock::Clock::process().now_ms() + 150;
    *deadline.lock().unwrap() = Some(at);
    // Nothing else arrives: the deadline alone wakes the loop (it may be asleep for up
    // to its longest wait first, `MAX_WAIT_MS`).
    wait_for("a tick", || count(&log, "tick") > 0);
    *deadline.lock().unwrap() = None;
    let tick: u64 = log
        .lock()
        .unwrap()
        .iter()
        .find_map(|l| l.strip_prefix("tick at ").map(|t| t.parse().unwrap()))
        .unwrap();
    assert!(
        tick >= at,
        "the tick at {tick} came before its deadline {at}"
    );
    assert!(
        tick < at + run::MAX_WAIT_MS + 500,
        "the tick at {tick} for {at}"
    );
    drop(h);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_refused_send_is_an_answer_and_the_next_effect_runs() {
    let dir = scratch("refused");
    let pl: Log = Arc::default();
    let (h, _log, _) = start(
        &dir,
        Box::new(|i, _| match i {
            Input::Frame { .. } => vec![
                send(1),
                Effect::Roster {
                    epoch: 3,
                    head8: [0; 8],
                },
            ],
            _ => Vec::new(),
        }),
        false,
    );
    h.plane_up(plane(&pl, true));
    h.inbox().frame([7; 16], 1, 0x20, Vec::new());
    wait_for("the roster after the refusal", || has(&pl, "roster 3"));
    let v = h.view();
    assert_eq!((v.counters.send_refused, v.counters.sends), (1, 0));
    drop(h);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_write_that_fails_is_told_once_and_not_retried() {
    let dir = scratch("fails");
    std::fs::create_dir_all(&dir).unwrap();
    // A directory where the write's `.new` goes: the write can't be made.
    std::fs::create_dir(dir.join("top.new")).unwrap();
    let (h, log, _) = start(
        &dir,
        Box::new(|i, _| match i {
            Input::Start { .. } => vec![Effect::Write {
                what: WriteId(4),
                file: FileId::Top,
                bytes: b"x".to_vec(),
            }],
            _ => Vec::new(),
        }),
        false,
    );
    wait_for("the failure", || {
        count(&log, "write-failed what=4 file=top") == 1
    });
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(count(&log, "write-failed"), 1);
    assert_eq!(count(&log, "written"), 0);
    assert_eq!(h.view().counters.write_failed, 1);
    drop(h);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn each_session_is_told_up_once_and_down_once_however_it_ends() {
    let dir = scratch("sessions");
    let pl: Log = Arc::default();
    let (h, log, _) = start(
        &dir,
        Box::new(|i, _| match i {
            // The node forgets peer 1 when told of its second session.
            Input::SessionUp {
                peer, session: 8, ..
            } if peer[0] == 1 => {
                vec![Effect::Forget { peer: [1; 16] }]
            }
            // A suspension of peer 2, at a machine that is no hub.
            Input::SessionUp { peer, .. } if peer[0] == 2 => vec![admit(2, true)],
            _ => Vec::new(),
        }),
        false,
    );
    h.plane_up(plane(&pl, false));
    let inbox = h.inbox();
    inbox.session_up([1; 16], 7, SessionKind::Normal, (0, [0; 8]), None);
    inbox.session_up([1; 16], 7, SessionKind::Normal, (0, [0; 8]), None); // a repeat: filtered
    inbox.session_up([1; 16], 8, SessionKind::Restricted, (0, [0; 8]), None);
    // k5-p would say nothing of the erased ones; a stale down for one is filtered.
    inbox.session_down([1; 16], 7);
    inbox.session_up([2; 16], 9, SessionKind::Normal, (0, [0; 8]), None);
    inbox.session_up([3; 16], 4, SessionKind::Normal, (0, [0; 8]), None);
    let one = crate::hex::encode(&[1; 16]);
    let three = crate::hex::encode(&[3; 16]);
    wait_for("peer 2's down", || {
        count(
            &log,
            &format!("session-down peer={}", crate::hex::encode(&[2; 16])),
        ) == 1
    });
    wait_for("peer 3 up", || {
        count(&log, &format!("session-up peer={three}")) == 1
    });
    assert_eq!(count(&log, &format!("session-up peer={one}")), 2);
    assert_eq!(
        count(&log, &format!("session-down peer={one} session=7")),
        1
    );
    assert_eq!(
        count(&log, &format!("session-down peer={one} session=8")),
        1
    );
    // The tunnel goes down: peer 3's session is told down, once.
    h.plane_down();
    wait_for("peer 3 down", || {
        count(&log, &format!("session-down peer={three} session=4")) == 1
    });
    inbox.session_down([3; 16], 4);
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(count(&log, &format!("session-down peer={three}")), 1);
    let v = h.view();
    assert_eq!(v.counters.sessions_told_down, 4);
    assert_eq!(v.counters.sessions_filtered, 3);
    drop(h);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_new_endpoint_is_given_the_mirror_and_a_send_while_down_is_dropped() {
    let dir = scratch("mirror");
    let (h, log, _) = start(
        &dir,
        Box::new(|i, _| match i {
            Input::Start { .. } => vec![
                Effect::Roster {
                    epoch: 4,
                    head8: [0; 8],
                },
                admit(1, false),
                admit(2, false),
                Effect::Forget { peer: [2; 16] },
                Effect::Invite {
                    invite_id: [9; 8],
                    join_psk: Zeroizing::new([0x55; 32]),
                },
                Effect::Ready {
                    network_id: [6; 32],
                },
                send(1),
            ],
            _ => Vec::new(),
        }),
        false,
    );
    wait_for("the start", || {
        has(
            &log,
            "start role=Member me=4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d",
        )
    });
    wait_for("the ready", || h.view().ready);
    assert_eq!(h.view().counters.sends_while_down, 1);
    for _ in 0..2 {
        let pl: Log = Arc::default();
        h.plane_up(plane(&pl, false));
        wait_for("the replay", || has(&pl, "ready 1"));
        assert_eq!(
            *pl.lock().unwrap(),
            [
                "roster 4",
                "suspended false",
                "admit 01 suspended=false direct=true",
                "invite 09",
                "ready 1"
            ]
        );
        h.plane_down();
    }
    drop(h);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_inbox_drops_frames_past_its_bounds_and_never_a_session() {
    let dir = scratch("bounds");
    // A node that is never fed while this runs: the inbox fills.
    let (h, _log, _) = start(&dir, Box::new(|_, _| Vec::new()), false);
    let inbox: Arc<Inbox> = h.inbox();
    drop(h);
    let mut kept = 0;
    for _ in 0..run::MAX_QUEUED_FRAMES + 10 {
        kept += usize::from(inbox.frame([1; 16], 1, 0x20, vec![0; 8]));
    }
    assert_eq!(kept, run::MAX_QUEUED_FRAMES);
    assert_eq!(inbox.dropped(), 10);
    for s in 0..100 {
        inbox.session_up([1; 16], s, SessionKind::Normal, (0, [0; 8]), None);
    }
    assert_eq!(inbox.dropped(), 10);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_trace_has_every_input_and_effect_and_no_secret() {
    let dir = scratch("trace");
    let (h, log, _) = start_as(
        &dir,
        Box::new(|i, _| match i {
            Input::Start { .. } => vec![
                Effect::Invite {
                    invite_id: [9; 8],
                    join_psk: Zeroizing::new([0x5A; 32]),
                },
                Effect::ReadBack {
                    what: ReadId(1),
                    file: FileId::State,
                },
            ],
            _ => Vec::new(),
        }),
        false,
        Role::Hub,
        true,
    );
    wait_for("the read", || count(&log, "read what=1 file=state") == 1);
    drop(h);
    let path = dir.join("control-trace");
    let t = std::fs::read_to_string(&path).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let lines: Vec<&str> = t.lines().map(|l| l.split_once(' ').unwrap().1).collect();
    assert_eq!(
        lines,
        [
            "in start role=Hub me=4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d",
            "out invite id=0909090909090909 join_psk=<32 bytes>",
            "out read-back what=1 file=state",
            // After `Start` and what it gave, before any other input: the seed, as its
            // length only (interface v2.12).
            "in seed fresh=<32 bytes>",
            "in read what=1 file=state missing=NotFound",
        ]
    );
    assert!(!t.contains(&crate::hex::encode(&[0x5A; 32])));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_shutdown_waits_for_what_the_node_writes_in_answer() {
    let dir = scratch("shutdown");
    let (h, log, _) = start_as(
        &dir,
        Box::new(|i, _| match i {
            Input::Shutdown => vec![Effect::Write {
                what: WriteId(9),
                file: FileId::SignerTime,
                bytes: b"123".to_vec(),
            }],
            _ => Vec::new(),
        }),
        false,
        Role::Signer,
        false,
    );
    wait_for("the start", || {
        has(
            &log,
            "start role=Signer me=4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d",
        )
    });
    let t0 = Instant::now();
    h.shutdown();
    assert!(t0.elapsed() < run::SHUTDOWN_WAIT);
    assert_eq!(std::fs::read(dir.join("signer-time")).unwrap(), b"123");
    assert!(
        has(&log, "written what=9 file=signer-time"),
        "{:?}",
        log.lock().unwrap()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn leftover_fetches_and_interrupted_writes_are_deleted_before_start() {
    let dir = scratch("leftovers");
    std::fs::create_dir_all(&dir).unwrap();
    let fetch = FileId::Fetch([1; 32]).name();
    for f in [fetch.as_str(), "state.new", "state", "key"] {
        std::fs::write(dir.join(f), b"x").unwrap();
    }
    let (h, log, _) = start(
        &dir,
        Box::new(|i, _| match i {
            Input::Start { .. } => vec![Effect::ReadBack {
                what: ReadId(1),
                file: FileId::Fetch([1; 32]),
            }],
            _ => Vec::new(),
        }),
        false,
    );
    wait_for("the read", || {
        has(
            &log,
            &format!("read what=1 file={fetch} missing={:?}", Missing::NotFound),
        )
    });
    assert!(!dir.join("state.new").exists());
    assert!(dir.join("state").exists() && dir.join("key").exists());
    drop(h);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A 4,096-member state (13.4 MB) replaced whole and atomically, five times: each time
/// the file reads back as written. The times are printed (`--nocapture`) for the
/// interface's question on whole-file writes (ruling A4); they measure this machine's
/// disk, its `fsync` (`F_FULLFSYNC` on macOS) and its directory sync, nothing else.
#[test]
fn a_whole_13_4_mb_state_is_replaced_atomically() {
    let dir = scratch("big");
    super::disk::prepare_dir(&dir).unwrap();
    let mut state = vec![0u8; 13_400_000];
    for (i, b) in state.iter_mut().enumerate() {
        *b = (i.wrapping_mul(2_654_435_761) >> 13) as u8;
    }
    let mut times = Vec::new();
    for round in 0..5u8 {
        state[0] = round;
        let t0 = Instant::now();
        super::disk::atomic_write(&dir, "state", &state).unwrap();
        times.push(t0.elapsed());
        assert!(
            std::fs::read(dir.join("state")).unwrap() == state,
            "round {round}"
        );
    }
    let ms: Vec<String> = times
        .iter()
        .map(|t| format!("{:.1}", t.as_secs_f64() * 1e3))
        .collect();
    println!(
        "STATE-WRITE 13.4 MB write+fsync+rename+dir fsync, ms: {}",
        ms.join(" ")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `SignNow`: the key is read from the key directory, lent for one call, and its effects
/// carried out; the trace has its length and the fresh bytes' only. A key file that
/// others may read is refused with an alarm, and nothing is signed.
#[test]
fn a_sign_now_lends_the_key_for_one_call_and_never_shows_it() {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = scratch("sign");
    let keys = dir.join("keys");
    std::fs::create_dir_all(&keys).unwrap();
    let write = |name: &str, mode: u32, b: &[u8]| {
        use std::io::Write as _;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(keys.join(name))
            .unwrap();
        f.write_all(b).unwrap();
        std::fs::set_permissions(keys.join(name), std::fs::Permissions::from_mode(mode)).unwrap();
    };
    // Interface v2.5: the version byte and the 32-byte seed; the key lent is the seed.
    let mut signer = vec![run::KEY_FILE_VERSION];
    signer.extend_from_slice(&[0x6B; 32]);
    write("signer-key", 0o600, &signer);
    let mut device = vec![run::KEY_FILE_VERSION];
    device.extend_from_slice(&[0x6C; 32]);
    write("device-key", 0o644, &device);
    let mut s = Settings::new(dir.clone(), Role::Signer, ME);
    s.record = true;
    s.sign_dir = Some(keys.clone());
    let (h, log, _) = start_with(
        s,
        Box::new(|i, _| match i {
            Input::Start { .. } => vec![
                Effect::SignNow {
                    with: KeyKind::Signer,
                },
                Effect::SignNow {
                    with: KeyKind::Device,
                },
                send(1),
            ],
            _ => Vec::new(),
        }),
        Box::new(|key, _| {
            vec![Effect::Alarm(Alarm::Other(format!(
                "signed with {} bytes starting {:02x}",
                key.len(),
                key[0]
            )))]
        }),
    );
    wait_for("both", || h.view().counters.sign_failed == 1);
    let v = h.view();
    assert_eq!(v.counters.signs, 1);
    assert!(
        has(&log, "sign signer 32 bytes"),
        "{:?}",
        log.lock().unwrap()
    );
    assert_eq!(v.alarms[0], "signed with 32 bytes starting 6b");
    assert!(
        v.alarms[1].contains("Device key (device-key)") && v.alarms[1].contains("PermissionDenied"),
        "{:?}",
        v.alarms
    );
    drop(h);
    let t = std::fs::read_to_string(dir.join("control-trace")).unwrap();
    let lines: Vec<&str> = t.lines().map(|l| l.split_once(' ').unwrap().1).collect();
    assert_eq!(
        lines,
        [
            "in start role=Signer me=4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d",
            "out sign-now with=Signer",
            "out sign-now with=Device",
            "out send peer=01010101010101010101010101010101 ctype=0x10 body=01",
            "in sign with=Signer key=<32 bytes> fresh=<32 bytes>",
            "out alarm signed with 32 bytes starting 6b",
            // v2.1: the device key's file is not 0600, and the node is told.
            "in sign-failed with=Device why=Mode",
            "in seed fresh=<32 bytes>",
        ]
    );
    assert!(!t.contains(&crate::hex::encode(&[0x6B; 16])));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Writes `bytes` as the key file `name` in `keys`, with `mode`.
fn key_file(keys: &Path, name: &str, mode: u32, bytes: &[u8]) {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::create_dir_all(keys).unwrap();
    let _ = std::fs::remove_file(keys.join(name));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(keys.join(name))
        .unwrap();
    f.write_all(bytes).unwrap();
    std::fs::set_permissions(keys.join(name), std::fs::Permissions::from_mode(mode)).unwrap();
    // This process's group, whatever group the directory would give it (macOS).
    std::os::unix::fs::chown(keys.join(name), None, Some(k5net_io::process::egid())).unwrap();
}

/// Sets `p`'s mode.
fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// A sealed signer key (`signer-key sealed`): read from the credentials directory systemd
/// decrypted it into, in the key file's form, at mode 0400 or 0600 (the owner's alone), or
/// at 0440 (as systemd 255 hands it to the service's user) in a directory that gives others
/// nothing. Any other mode, a 0440 key in a directory others may enter, and a file of
/// another form are refused, the refusal naming the mode and the rule. A plain key file
/// keeps its own rule: 0400 and 0440 are refused there.
#[test]
fn a_sealed_key_is_the_key_files_form_at_0400_0600_or_0440() {
    use std::io::ErrorKind::{InvalidData as Bad, PermissionDenied as Mode};
    let dir = scratch("sealedform");
    let creds = dir.join("credentials");
    let mut good = vec![run::KEY_FILE_VERSION];
    good.extend_from_slice(&[0x7A; 32]);
    // Written with the directory open to its owner, then the directory given `dir_mode`.
    let put = |mode: u32, dir_mode: u32, bytes: &[u8]| {
        if creds.exists() {
            chmod(&creds, 0o700);
        }
        key_file(&creds, "signer-key", mode, bytes);
        chmod(&creds, dir_mode);
    };
    for (mode, dir_mode) in [
        (0o400, 0o755),
        (0o600, 0o755),
        (0o440, 0o500),
        (0o440, 0o550),
        (0o440, 0o700),
        (0o440, 0o750),
    ] {
        put(mode, dir_mode, &good);
        let k = run::read_sealed_key(&creds, KeyKind::Signer)
            .unwrap_or_else(|e| panic!("mode {mode:o} in a directory of {dir_mode:o}: {e}"));
        assert_eq!(k.bytes(), &[0x7A; 32][..], "mode {mode:o}");
    }
    for (mode, dir_mode) in [
        (0o440, 0o755),
        (0o440, 0o751),
        (0o440, 0o504),
        (0o444, 0o500),
        (0o460, 0o500),
        (0o640, 0o500),
        (0o644, 0o500),
        (0o640, 0o755),
        (0o442, 0o500),
        (0o700, 0o500),
        (0o200, 0o500),
    ] {
        put(mode, dir_mode, &good);
        let e = run::read_sealed_key(&creds, KeyKind::Signer)
            .map(|_| ())
            .unwrap_err();
        assert_eq!(e.kind(), Mode, "mode {mode:o} in {dir_mode:o}: {e}");
        // 0200: not opened at all, unless by root.
        if mode != 0o200 {
            let e = e.to_string();
            assert!(
                e.contains(&format!("signer-key: mode {mode:o}"))
                    && e.contains(run::SEALED_KEY_RULE),
                "{e}"
            );
            if dir_mode & 0o007 != 0 && mode == 0o440 {
                assert!(
                    e.contains(&format!("directory of mode {dir_mode:o}")),
                    "{e}"
                );
            }
        }
    }
    // The key file's rule is unchanged: 0400 and 0440 are still refused there.
    for mode in [0o400, 0o440] {
        put(mode, 0o500, &good);
        assert_eq!(
            run::read_signing_key(&creds, KeyKind::Signer)
                .map(|_| ())
                .unwrap_err()
                .kind(),
            Mode,
            "mode {mode:o}"
        );
    }
    for bad in [
        &good[1..],
        &[&good[..], &[0][..]].concat()[..],
        &[2u8; 33][..],
    ] {
        for mode in [0o400, 0o440] {
            put(mode, 0o500, bad);
            let e = run::read_sealed_key(&creds, KeyKind::Signer)
                .map(|_| ())
                .unwrap_err();
            assert_eq!(e.kind(), Bad, "{} bytes at {mode:o}: {e}", bad.len());
        }
    }
    chmod(&creds, 0o700);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The sealed key's rule by itself ([`run::sealed_key_mode`]), with the owners no test can
/// make as a normal user. systemd 255's hand-over as measured on a signer host (the
/// service's user uid 999, gid 988; the key `root:root` 0440, readable by the user through
/// a POSIX ACL; the credentials directory `root:root` 0550) is taken, and so is a 0440 key
/// that is the service user's own. Each condition broken alone is refused, and so is every
/// other mode with a group or other bit; 0400 and 0600 are taken as before.
#[test]
fn the_sealed_key_rule_takes_systemds_0440_and_nothing_wider() {
    let (euid, egid) = (999, 988);
    let judge = |mode, uid, gid, dir_mode, dir_uid| {
        run::sealed_key_mode(mode, uid, gid, dir_mode, dir_uid, euid, egid)
    };
    // As measured: the file root:root 0440, the directory root:root 0550.
    assert_eq!(judge(0o440, 0, 0, 0o550, 0), Ok(()));
    assert_eq!(judge(0o440, 999, 988, 0o500, 999), Ok(()));
    assert_eq!(judge(0o440, 0, 988, 0o500, 0), Ok(()));
    assert_eq!(judge(0o440, 999, 0, 0o550, 0), Ok(()));
    assert_eq!(judge(0o440, 0, 0, 0o750, 999), Ok(()));
    for mode in [0o400, 0o600] {
        assert_eq!(judge(mode, 0, 0, 0o550, 0), Ok(()), "{mode:o}");
    }
    let refused: [(u32, u32, u32, u32, u32, &str); 21] = [
        // The directory gives others something.
        (0o440, 0, 0, 0o551, 0, "directory of mode 551"),
        (0o440, 0, 0, 0o554, 0, "directory of mode 554"),
        (0o440, 0, 0, 0o552, 0, "directory of mode 552"),
        (0o440, 0, 0, 0o755, 0, "directory of mode 755"),
        // The file or the directory of someone else.
        (0o440, 1000, 0, 0o550, 0, "owned by uid 1000"),
        (0o440, 988, 0, 0o550, 0, "owned by uid 988"),
        (0o440, 0, 1000, 0o550, 0, "of gid 1000"),
        (0o440, 0, 999, 0o550, 0, "of gid 999"),
        (0o440, 0, 0, 0o550, 1000, "directory owned by uid 1000"),
        (0o440, 0, 0, 0o550, 988, "directory owned by uid 988"),
        // Other modes, in the measured directory.
        (0o444, 0, 0, 0o550, 0, ""),
        (0o460, 0, 0, 0o550, 0, ""),
        (0o640, 0, 0, 0o550, 0, ""),
        (0o644, 0, 0, 0o550, 0, ""),
        (0o442, 0, 0, 0o550, 0, ""),
        (0o450, 0, 0, 0o550, 0, ""),
        (0o540, 0, 0, 0o550, 0, ""),
        (0o040, 0, 0, 0o550, 0, ""),
        (0o441, 0, 0, 0o550, 0, ""),
        (0o700, 0, 0, 0o550, 0, ""),
        (0o660, 0, 0, 0o550, 0, ""),
    ];
    for (mode, uid, gid, dir_mode, dir_uid, says) in refused {
        let e = judge(mode, uid, gid, dir_mode, dir_uid).unwrap_err();
        assert!(
            e.starts_with(&format!("mode {mode:o}")) && e.contains(says),
            "{mode:o} {uid}:{gid} in {dir_mode:o} {dir_uid}: {e}"
        );
    }
}

/// With a sealed directory set, a `SignNow` for the signer key reads the sealed copy and
/// never the key directory's: the key lent is the sealed one, and with the sealed copy
/// gone the sign fails although `keys/signer-key` is there. The device key is still read
/// from the key directory.
#[test]
fn a_sign_now_with_a_sealed_signer_key_reads_it_alone() {
    let dir = scratch("signsealed");
    let (keys, creds) = (dir.join("keys"), dir.join("credentials"));
    let seed = |b: u8| {
        let mut v = vec![run::KEY_FILE_VERSION];
        v.extend_from_slice(&[b; 32]);
        v
    };
    key_file(&keys, "signer-key", 0o600, &seed(0x6B));
    key_file(&keys, "device-key", 0o600, &seed(0x6C));
    key_file(&creds, "signer-key", 0o400, &seed(0x7A));
    let run_once = |creds_there: bool| {
        if !creds_there {
            std::fs::remove_file(creds.join("signer-key")).unwrap();
        }
        let mut s = Settings::new(dir.clone(), Role::Signer, ME);
        s.sign_dir = Some(keys.clone());
        s.sealed_dir = Some(creds.clone());
        let (h, _, _) = start_with(
            s,
            Box::new(|i, _| match i {
                Input::Start { .. } => vec![
                    Effect::SignNow {
                        with: KeyKind::Signer,
                    },
                    Effect::SignNow {
                        with: KeyKind::Device,
                    },
                ],
                _ => Vec::new(),
            }),
            Box::new(|key, _| {
                vec![Effect::Alarm(Alarm::Other(format!(
                    "signed with a key starting {:02x}",
                    key[0]
                )))]
            }),
        );
        wait_for("both asked", || {
            let c = h.view().counters;
            c.signs + c.sign_failed == 2
        });
        let v = h.view();
        drop(h);
        v
    };
    let v = run_once(true);
    assert_eq!(v.counters.signs, 2, "{:?}", v.alarms);
    assert!(
        v.alarms
            .iter()
            .any(|a| a == "signed with a key starting 7a"),
        "the sealed signer key: {:?}",
        v.alarms
    );
    assert!(
        v.alarms
            .iter()
            .any(|a| a == "signed with a key starting 6c"),
        "the device key, from the key directory: {:?}",
        v.alarms
    );
    assert!(
        !v.alarms.iter().any(|a| a.contains("starting 6b")),
        "never the key directory's signer key: {:?}",
        v.alarms
    );
    let v = run_once(false);
    assert_eq!(
        (v.counters.signs, v.counters.sign_failed),
        (1, 1),
        "{:?}",
        v.alarms
    );
    assert!(
        v.alarms
            .iter()
            .any(|a| a.contains("Signer key (signer-key)") && a.contains("NotFound")),
        "{:?}",
        v.alarms
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Interface v2.5, for both key files alike (`signer-key` and `device-key`): exactly 33
/// bytes, the version byte 1 and the 32-byte seed, mode 0600. Every other file is refused
/// with a message that says what a key file is, and nothing of it is lent: the old
/// one-seed form (32 bytes and no version byte), another version byte, a byte too many, an
/// empty file, any mode but 0600 (one the group or others may read, 0700, 0400), and none
/// at all.
#[test]
fn a_key_file_is_the_version_byte_and_the_seed_and_mode_0600_or_it_is_refused() {
    use std::io::ErrorKind;
    use std::io::ErrorKind::{InvalidData as Bad, PermissionDenied as Mode};
    let dir = scratch("keyform");
    let keys = dir.join("keys");
    for with in [KeyKind::Signer, KeyKind::Device] {
        let name = run::key_name(with);
        let mut good = vec![1u8];
        good.extend_from_slice(&[0x5E; 32]);
        key_file(&keys, name, 0o600, &good);
        let k = run::read_signing_key(&keys, with).unwrap();
        assert_eq!(k.bytes(), &[0x5E; 32][..], "{name}: the seed is lent");
        assert_eq!(
            format!("{k:?}"),
            "SigningKey(<32 bytes>)",
            "Debug shows no byte"
        );
        let first = |v: u8| {
            let mut b = good.clone();
            b[0] = v;
            b
        };
        let mut long = good.clone();
        long.push(0);
        let (len, ver, mode600) = ("33 bytes", "the version byte 1", "0600");
        for (what, bytes, mode, kind, says) in [
            ("the old one-seed form", vec![0x5E; 32], 0o600, Bad, len),
            ("version byte 2", first(2), 0o600, Bad, ver),
            ("version byte 0", first(0), 0o600, Bad, ver),
            ("34 bytes", long, 0o600, Bad, len),
            ("empty", Vec::new(), 0o600, Bad, len),
            ("mode 0640", good.clone(), 0o640, Mode, mode600),
            ("mode 0604", good.clone(), 0o604, Mode, mode600),
            ("mode 0700", good.clone(), 0o700, Mode, mode600),
            ("mode 0400", good.clone(), 0o400, Mode, mode600),
        ] {
            key_file(&keys, name, mode, &bytes);
            let e = run::read_signing_key(&keys, with).expect_err(what);
            assert_eq!(e.kind(), kind, "{name}, {what}: {e}");
            let text = e.to_string();
            assert!(
                text.contains(name) && text.contains(says),
                "{name}, {what}: the message says what a key file is: {text}"
            );
            assert!(
                !text.contains("5e5e"),
                "{name}, {what}: no key byte in {text}"
            );
        }
        std::fs::remove_file(keys.join(name)).unwrap();
        assert_eq!(
            run::read_signing_key(&keys, with).unwrap_err().kind(),
            ErrorKind::NotFound
        );
    }
    // The device key's peer_id follows the same rules: the old form makes none.
    key_file(&keys, "device-key", 0o600, &[0x5E; 32]);
    assert_eq!(
        run::device_peer_id(&RustCrypto, &keys).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A key made here (`k5net key`): 33 bytes, version 1, mode 0600 in a 0700 directory, from
/// the system's generator, never replaced once made; each made key is another; the device
/// key's `peer_id` is control §1's (`HybridSecret::from_seed` of the seed, then
/// `state::peer_id`), and the public half printed for the signer is that pair's.
#[test]
fn a_key_made_here_is_version_1_mode_0600_and_never_replaced() {
    use std::io::ErrorKind;
    let dir = scratch("keymake");
    let keys = dir.join("keys");
    let mut seeds = Vec::new();
    for with in [KeyKind::Signer, KeyKind::Device] {
        let name = run::key_name(with);
        run::make_signing_key(&keys, with).unwrap();
        let path = keys.join(name);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&keys).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(bytes.len(), run::KEY_FILE_LEN);
        assert_eq!(bytes[0], run::KEY_FILE_VERSION);
        let seed: [u8; 32] = bytes[1..].try_into().unwrap();
        assert_eq!(
            run::read_signing_key(&keys, with).unwrap().bytes(),
            &seed[..]
        );
        let e = run::make_signing_key(&keys, with).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::AlreadyExists, "{name}: never replaced");
        assert_eq!(std::fs::read(&path).unwrap(), bytes, "{name}: unchanged");
        let pair = k5control::sig::HybridSecret::from_seed(&RustCrypto, &seed).unwrap();
        let public = run::signing_public(&RustCrypto, &keys, with).unwrap();
        assert_eq!(public.len(), 32 + 1952);
        assert_eq!(&public[..32], &pair.public().ed[..]);
        assert_eq!(&public[32..], &pair.public().mldsa[..]);
        if with == KeyKind::Device {
            assert_eq!(
                run::device_peer_id(&RustCrypto, &keys).unwrap(),
                k5control::state::peer_id(&RustCrypto, pair.public())
            );
        }
        seeds.push(seed);
    }
    assert_ne!(seeds[0], seeds[1], "two keys made here share nothing");
    // Another machine's key is another.
    let other = dir.join("other");
    run::make_signing_key(&other, KeyKind::Device).unwrap();
    assert_ne!(
        run::read_signing_key(&other, KeyKind::Device)
            .unwrap()
            .bytes(),
        &seeds[1][..]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A `SignNow` with a key file of another form: the node is told `SignFailed` with the
/// kind (`Unreadable(InvalidData)`), an alarm says why, and nothing is lent.
#[test]
fn a_sign_now_with_a_key_of_another_form_lends_nothing() {
    let dir = scratch("signform");
    let keys = dir.join("keys");
    key_file(&keys, "signer-key", 0o600, &[0x6B; 32]);
    let mut v2 = vec![2u8];
    v2.extend_from_slice(&[0x6C; 32]);
    key_file(&keys, "device-key", 0o600, &v2);
    let mut s = Settings::new(dir.clone(), Role::Signer, ME);
    s.sign_dir = Some(keys.clone());
    let (h, log, _) = start_with(
        s,
        Box::new(|i, _| match i {
            Input::Start { .. } => vec![
                Effect::SignNow {
                    with: KeyKind::Signer,
                },
                Effect::SignNow {
                    with: KeyKind::Device,
                },
            ],
            _ => Vec::new(),
        }),
        Box::new(|_, _| panic!("no key of another form is lent")),
    );
    wait_for("both refused", || h.view().counters.sign_failed == 2);
    let v = h.view();
    assert_eq!(v.counters.signs, 0);
    for with in ["Signer", "Device"] {
        assert!(
            has(
                &log,
                &format!("sign-failed with={with} why=Unreadable(InvalidData)")
            ),
            "{:?}",
            log.lock().unwrap()
        );
    }
    assert!(
        v.alarms.iter().all(|a| a.contains("InvalidData")),
        "{:?}",
        v.alarms
    );
    drop(h);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Commands go through the port and are answered in the node's own call; one the node
/// doesn't answer times out, and its late answer is dropped and counted.
#[test]
fn commands_are_answered_through_the_port_and_a_late_answer_is_dropped() {
    let dir = scratch("port");
    let pending: Arc<Mutex<Option<u64>>> = Arc::default();
    let p2 = Arc::clone(&pending);
    let (h, _log, _) = start(
        &dir,
        Box::new(move |i, _| match *i {
            Input::Command {
                id,
                cmd: Command::TimeSettle { confirm },
            } => {
                let answer = match confirm {
                    None => Answer::Done("issued 7".into()),
                    Some(7) => Answer::Done("settled".into()),
                    Some(n) => Answer::Refused(format!("{n} is no longer the heartbeat shown")),
                };
                vec![Effect::Answer { id, answer }]
            }
            Input::Command {
                id,
                cmd: Command::Status,
            } => {
                *p2.lock().unwrap() = Some(id);
                Vec::new()
            }
            Input::Command {
                id,
                cmd: Command::Publish { .. },
            } => {
                let old = p2.lock().unwrap().take().unwrap();
                vec![
                    Effect::Answer {
                        id: old,
                        answer: Answer::Done("late".into()),
                    },
                    Effect::Answer {
                        id,
                        answer: Answer::Done("published".into()),
                    },
                ]
            }
            Input::Imported { id, messages } => vec![Effect::Answer {
                id,
                answer: Answer::Done(format!(
                    "{} messages, {} bytes",
                    messages.len(),
                    messages.iter().map(|m| m.body.len()).sum::<usize>()
                )),
            }],
            _ => Vec::new(),
        }),
        false,
    );
    let port = h.port();
    let w = Duration::from_secs(5);
    let call = |c| port.call(c, w);
    assert_eq!(
        call(OwnedCommand::TimeSettle { confirm: None }),
        Some(Answer::Done("issued 7".into()))
    );
    assert_eq!(
        call(OwnedCommand::TimeSettle { confirm: Some(7) }),
        Some(Answer::Done("settled".into()))
    );
    assert_eq!(
        call(OwnedCommand::TimeSettle { confirm: Some(6) }),
        Some(Answer::Refused("6 is no longer the heartbeat shown".into()))
    );
    assert_eq!(
        call(OwnedCommand::Imported {
            messages: vec![
                k5control::file::Message {
                    ctype: 0x12,
                    body: vec![1; 1000]
                },
                k5control::file::Message {
                    ctype: 0x13,
                    body: vec![2; 24]
                },
            ]
        }),
        Some(Answer::Done("2 messages, 1024 bytes".into()))
    );
    assert_eq!(
        port.call(OwnedCommand::Status, Duration::from_millis(200)),
        None
    );
    assert_eq!(
        call(OwnedCommand::Publish {
            ctype: 1,
            body: vec![2]
        }),
        Some(Answer::Done("published".into()))
    );
    wait_for("the counters", || h.view().counters.answers_dropped == 1);
    let c = h.view().counters;
    assert_eq!((c.commands, c.answers, c.answers_dropped), (6, 5, 1));
    drop(h);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An alarm that stops the machine is kept for the daemon (A10); another is not.
#[test]
fn a_stopping_alarm_is_kept_for_the_daemon() {
    let dir = scratch("stopped");
    let (h, _log, _) = start(
        &dir,
        Box::new(|i, _| match i {
            Input::Start { .. } => vec![
                Effect::Alarm(Alarm::Disk {
                    file: FileId::Top,
                    was: DiskFinding::Missing(Missing::NotFound),
                    did: DiskAction::StartedWithout,
                }),
                Effect::Alarm(Alarm::Disk {
                    file: FileId::State,
                    was: DiskFinding::Corrupt,
                    did: DiskAction::Stopped,
                }),
            ],
            _ => Vec::new(),
        }),
        false,
    );
    wait_for("the alarms", || h.view().alarms.len() == 2);
    let v = h.view();
    assert_eq!(
        v.stopped.as_deref(),
        Some("disk: the file state was Corrupt; Stopped")
    );
    assert!(v.alarms[0].contains("StartedWithout"));
    drop(h);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The packet policy is kept and shown; JoinThrough reaches the plane, and a new
/// endpoint gets it from the mirror; the key file hears of Ready and Forget.
#[test]
fn policy_join_and_the_key_file_hook() {
    struct Hook(Log);
    impl KeyFileHook for Hook {
        fn ready(&self, admitted: &[PeerId]) {
            let ids: Vec<String> = admitted.iter().map(|p| format!("{:02x}", p[0])).collect();
            self.0
                .lock()
                .unwrap()
                .push(format!("keys ready {}", ids.join(",")));
        }
        fn forget(&self, peer: &PeerId) {
            self.0
                .lock()
                .unwrap()
                .push(format!("keys forget {:02x}", peer[0]));
        }
    }
    let dir = scratch("policy");
    let hooks: Log = Arc::default();
    let mut s = Settings::new(dir.clone(), Role::Member, ME);
    s.keys = Some(Arc::new(Hook(Arc::clone(&hooks))));
    let (h, _log, _) = start_with(
        s,
        Box::new(|i, _| match i {
            Input::Start { .. } => vec![
                admit(1, false),
                admit(2, false),
                Effect::Policy {
                    rules: vec![Rule {
                        from: Party::Role(2),
                        to: Party::Any,
                        proto: 6,
                        port_lo: 22,
                        port_hi: 22,
                    }],
                    members: vec![
                        PolicyMember {
                            peer: [1; 16],
                            name: [0; 32],
                            role: 2,
                            v4: [198, 18, 0, 1],
                            v6: [0; 16],
                            suspended: false,
                        },
                        PolicyMember {
                            peer: [2; 16],
                            name: [0; 32],
                            role: 2,
                            v4: [198, 18, 0, 2],
                            v6: [0; 16],
                            suspended: true,
                        },
                    ],
                },
                Effect::JoinThrough {
                    hub_static: [3; 32],
                    hub_kem: vec![0; 4].into_boxed_slice(),
                    hub_addr: HubAddr {
                        addr4: [198, 18, 0, 9],
                        port4: 51820,
                        addr6: [0; 16],
                        port6: 0,
                    },
                    invite_id: [7; 8],
                    join_psk: Zeroizing::new([0x33; 32]),
                },
                Effect::Ready {
                    network_id: [0; 32],
                },
                Effect::Forget { peer: [1; 16] },
            ],
            _ => Vec::new(),
        }),
        Box::new(|_, _| Vec::new()),
    );
    wait_for("ready", || h.view().ready);
    let v = h.view();
    assert_eq!(v.rules.len(), 1);
    assert_eq!(v.policy_members, 2);
    assert_eq!(
        *hooks.lock().unwrap(),
        ["keys ready 01,02", "keys forget 01"]
    );
    let pl: Log = Arc::default();
    h.plane_up(plane(&pl, false));
    wait_for("the mirror", || count(&pl, "ready") == 1);
    // `Ready` after the `JoinThrough`: the join is over (control §9.2 step 7), so a new
    // endpoint is not given the invite's principal again.
    assert!(!has(&pl, "join-through 07"), "{:?}", pl.lock().unwrap());
    // The rules are in the mirror too, given after the peers (the relay's `may_talk`).
    assert!(has(&pl, "policy 1 2"), "{:?}", pl.lock().unwrap());
    assert!(h.plane_down());
    drop(h);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Step 8's hub (interface v2.14's `TryAsMember`): carried out at once, kept in the
/// mirror for a new endpoint while the tunnel is down, and gone from it at the hub's
/// `Forget` (the wait over) or at its `Admit` (the join succeeded); the join's principal
/// forgotten is not dialled again by a new endpoint either.
#[test]
fn step_eights_hub_is_tried_and_mirrored_until_forgotten_or_admitted() {
    fn hub_record() -> PeerRecord {
        PeerRecord {
            hub: true,
            role: 0,
            hub_addr: Some(HubAddr {
                addr4: [198, 18, 0, 9],
                port4: 51820,
                addr6: [0; 16],
                port6: 0,
            }),
            ..record(9)
        }
    }
    let dir = scratch("trymember");
    let mut principal = [0u8; 16];
    principal[..8].copy_from_slice(&[7; 8]);
    let (h, _log, _) = start(
        &dir,
        Box::new(move |i, _| match i {
            Input::Start { .. } => vec![
                Effect::JoinThrough {
                    hub_static: [9; 32],
                    hub_kem: vec![0; 4].into_boxed_slice(),
                    hub_addr: HubAddr {
                        addr4: [198, 18, 0, 9],
                        port4: 51820,
                        addr6: [0; 16],
                        port6: 0,
                    },
                    invite_id: [7; 8],
                    join_psk: Zeroizing::new([0x33; 32]),
                },
                Effect::TryAsMember {
                    hub: [9; 16],
                    record: hub_record(),
                },
            ],
            // The first command: the wait is over, and the join's session forgotten.
            Input::Command { id: 1, .. } => vec![
                Effect::Forget { peer: [9; 16] },
                Effect::Forget { peer: principal },
            ],
            // The second: tried again, then the join succeeds (the hub admitted).
            Input::Command { id: 2, .. } => vec![
                Effect::TryAsMember {
                    hub: [9; 16],
                    record: hub_record(),
                },
                Effect::Admit {
                    peer: [9; 16],
                    record: hub_record(),
                    suspended: false,
                    data: Lease {
                        direct: true,
                        relayed: true,
                    },
                },
            ],
            _ => Vec::new(),
        }),
        false,
    );
    wait_for("the try counted", || h.view().counters.tries_as_member == 1);
    let pl: Log = Arc::default();
    h.plane_up(plane(&pl, false));
    wait_for("the mirror", || count(&pl, "try-as-member") == 1);
    assert!(has(&pl, "join-through 07"), "{:?}", pl.lock().unwrap());
    assert!(
        has(&pl, "try-as-member 09 static 09 hub true"),
        "{:?}",
        pl.lock().unwrap()
    );
    assert!(h.plane_down());
    let port = h.port();
    let _ = port.call(OwnedCommand::Status, Duration::from_millis(500));
    let pl2: Log = Arc::default();
    h.plane_up(plane(&pl2, false));
    wait_for("the second mirror", || count(&pl2, "suspended") == 1);
    assert_eq!(count(&pl2, "try-as-member"), 0, "{:?}", pl2.lock().unwrap());
    assert_eq!(count(&pl2, "join-through"), 0, "{:?}", pl2.lock().unwrap());
    assert!(h.plane_down());
    let _ = port.call(OwnedCommand::Status, Duration::from_millis(500));
    wait_for("tried twice", || h.view().counters.tries_as_member == 2);
    let pl3: Log = Arc::default();
    h.plane_up(plane(&pl3, false));
    wait_for("the third mirror", || count(&pl3, "admit 09") == 1);
    assert_eq!(count(&pl3, "try-as-member"), 0, "{:?}", pl3.lock().unwrap());
    assert!(h.plane_down());
    drop(h);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A write that keeps failing is told to the node every time, and logged at most once a
/// minute for each file.
#[test]
fn failed_writes_are_logged_at_most_once_a_minute() {
    let dir = scratch("faillog");
    std::fs::create_dir_all(dir.join("top")).unwrap();
    let (h, log, _) = start(
        &dir,
        Box::new(|i, _| match i {
            Input::Start { .. } => (1..=3)
                .map(|n| Effect::Append {
                    what: WriteId(n),
                    file: FileId::Top,
                    offset: 0,
                    bytes: vec![1],
                })
                .collect(),
            _ => Vec::new(),
        }),
        false,
    );
    wait_for("three failures", || count(&log, "write-failed") == 3);
    let c = h.view().counters;
    assert_eq!((c.write_failed, c.write_failed_unlogged), (3, 2));
    drop(h);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Control §3.3 (draft 116): the `suites` this machine writes in a record of its own is
/// 3 with hardware AES and 2 without, never 1, whatever the probe says.
#[test]
fn the_suites_written_are_3_with_hardware_aes_and_2_without() {
    assert_eq!(super::suites_written_with(|| true), 3);
    assert_eq!(super::suites_written_with(|| false), 2);
    // This machine's own: one of the two, as its CPU says.
    let own = super::suites_written();
    assert_eq!(
        own,
        if crate::dataplane::hardware_aes() {
            3
        } else {
            2
        }
    );
    assert_ne!(own, 1);
}

/// After the retiring re-root (re-root part 2, control §5.4) the signer's host keeps two
/// keys: the one it signs with and the brand-new one. `SignNow` lends the one the working
/// state names as active: while that is the old one, the old one, and nothing moves; once
/// it is the brand-new one, that one, and the old key file is overwritten and the
/// brand-new one takes its name.
#[test]
fn a_sign_now_lends_the_active_one_of_two_signer_keys_and_the_moved_one_goes() {
    let ed = |seed: u8| {
        k5control::sig::HybridSecret::from_seed(&RustCrypto, &[seed; 32])
            .unwrap()
            .public()
            .ed
    };
    for (active, lent, moved) in [(0x6B, 0x6B, false), (0x7C, 0x7C, true)] {
        let dir = scratch("sign-next");
        let keys = dir.join("keys");
        let mut old = vec![run::KEY_FILE_VERSION];
        old.extend_from_slice(&[0x6B; 32]);
        let mut next = vec![run::KEY_FILE_VERSION];
        next.extend_from_slice(&[0x7C; 32]);
        key_file(&keys, "signer-key", 0o600, &old);
        key_file(&keys, run::NEXT_SIGNER_KEY, 0o600, &next);
        let mut s = Settings::new(dir.clone(), Role::Signer, ME);
        s.sign_dir = Some(keys.clone());
        let (h, _log, _) = start_with_active(
            s,
            Box::new(|i, _| match i {
                Input::Start { .. } => vec![
                    Effect::SignNow {
                        with: KeyKind::Signer,
                    },
                    Effect::SignNow {
                        with: KeyKind::Signer,
                    },
                ],
                _ => Vec::new(),
            }),
            Box::new(|key, _| {
                vec![Effect::Alarm(Alarm::Other(format!(
                    "signed {:02x}",
                    key[0]
                )))]
            }),
            Some(ed(active)),
        );
        wait_for("two signatures", || h.view().counters.signs == 2);
        let v = h.view();
        let signed: Vec<&String> = v
            .alarms
            .iter()
            .filter(|a| a.starts_with("signed "))
            .collect();
        assert_eq!(
            signed,
            [&format!("signed {lent:02x}"), &format!("signed {lent:02x}")],
            "{:?}",
            v.alarms
        );
        drop(h);
        let in_place = std::fs::read(keys.join("signer-key")).unwrap();
        if moved {
            assert_eq!(in_place, next, "the brand-new key takes the old one's name");
            assert!(!keys.join(run::NEXT_SIGNER_KEY).exists());
        } else {
            assert_eq!(in_place, old, "nothing moves while the old key is active");
            assert!(keys.join(run::NEXT_SIGNER_KEY).exists());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// With `signer-key sealed` (simulated: a credentials directory with the old key alone)
/// the daemon can't make the brand-new credential the signer's itself: when the working
/// state names another key as active, it raises the alarm with the command once, and
/// `doctor` fails until it is done.
#[test]
fn a_sealed_signer_key_that_is_not_the_active_one_is_said_with_its_command() {
    let dir = scratch("sign-sealed-stale");
    let creds = dir.join("creds");
    let mut old = vec![run::KEY_FILE_VERSION];
    old.extend_from_slice(&[0x6B; 32]);
    key_file(&creds, "signer-key", 0o400, &old);
    let active = k5control::sig::HybridSecret::from_seed(&RustCrypto, &[0x7C; 32])
        .unwrap()
        .public()
        .ed;
    let mut s = Settings::new(dir.clone(), Role::Signer, ME);
    s.sealed_dir = Some(creds.clone());
    let (h, _log, _) = start_with_active(
        s,
        Box::new(|i, _| match i {
            Input::Start { .. } => vec![Effect::SignNow {
                with: KeyKind::Signer,
            }],
            _ => Vec::new(),
        }),
        Box::new(|_, _| Vec::new()),
        Some(active),
    );
    wait_for("the signature asked for", || h.view().counters.signs == 1);
    let v = h.view();
    let stale = v.signer_key_stale.clone().expect("the stale key is said");
    assert!(
        stale.contains("k5net key --signer --sealed --promote-next"),
        "{stale}"
    );
    assert!(v.alarms.iter().any(|a| a == &stale), "{:?}", v.alarms);
    assert_eq!(
        crate::control::signer_key_check(&v),
        Some(("fail", stale.clone()))
    );
    drop(h);
    let _ = std::fs::remove_dir_all(&dir);
}

/// With `signer-key sealed`, the retiring re-root's brand-new credential
/// (`signer-key-next`) is read by the sealed key's rule too: at 0440 in a credentials
/// directory closed to others (as systemd 255 hands it over), it is the key lent once it
/// is the active one, and the command that makes it the signer's is said.
#[test]
fn a_sealed_next_signer_key_at_0440_is_lent_once_active() {
    let dir = scratch("sign-sealed-next");
    let creds = dir.join("creds");
    let mut old = vec![run::KEY_FILE_VERSION];
    old.extend_from_slice(&[0x6B; 32]);
    let mut next = vec![run::KEY_FILE_VERSION];
    next.extend_from_slice(&[0x7C; 32]);
    key_file(&creds, "signer-key", 0o400, &old);
    key_file(&creds, run::NEXT_SIGNER_KEY, 0o440, &next);
    chmod(&creds, 0o500);
    let active = k5control::sig::HybridSecret::from_seed(&RustCrypto, &[0x7C; 32])
        .unwrap()
        .public()
        .ed;
    let mut s = Settings::new(dir.clone(), Role::Signer, ME);
    s.sealed_dir = Some(creds.clone());
    let (h, _log, _) = start_with_active(
        s,
        Box::new(|i, _| match i {
            Input::Start { .. } => vec![Effect::SignNow {
                with: KeyKind::Signer,
            }],
            _ => Vec::new(),
        }),
        Box::new(|key, _| {
            vec![Effect::Alarm(Alarm::Other(format!(
                "signed {:02x}",
                key[0]
            )))]
        }),
        Some(active),
    );
    wait_for("the signature asked for", || {
        let c = h.view().counters;
        c.signs + c.sign_failed == 1
    });
    let v = h.view();
    drop(h);
    chmod(&creds, 0o700);
    assert_eq!(v.counters.signs, 1, "{:?}", v.alarms);
    assert!(v.alarms.iter().any(|a| a == "signed 7c"), "{:?}", v.alarms);
    let stale = v.signer_key_stale.clone().expect("the stale key is said");
    assert!(
        stale.contains("k5net key --signer --sealed --promote-next"),
        "{stale}"
    );
    // Sealed: systemd keeps the credentials; nothing in the directory moved.
    assert_eq!(std::fs::read(creds.join("signer-key")).unwrap(), old);
    assert_eq!(
        std::fs::read(creds.join(run::NEXT_SIGNER_KEY)).unwrap(),
        next
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A node loop with a key file in `dir` (the daemon's own hook), the fake node answering
/// `Rotate` with `rotate` and saying `effects` at the first `Tick`; `Ready` at `Start`,
/// or after those effects if `ready_after`.
fn rotation_loop(
    dir: &Path,
    rotate: Answer,
    at_tick: Vec<Effect>,
    ready_after: bool,
    rotate_days: Option<u16>,
) -> (Handle, Log, Arc<Mutex<crate::keyfile::KeyFile>>) {
    let key = crate::keyfile::load_or_create(dir).unwrap();
    let keys = Arc::new(Mutex::new(crate::keyfile::KeyFile::new(dir, key)));
    let mut s = Settings::new(dir.to_path_buf(), Role::Member, ME);
    s.keys = Some(crate::daemon::key_file_hook(Arc::clone(&keys), Vec::new()));
    s.rotate_days = rotate_days;
    let mut at_tick = Some(at_tick);
    let script: Script = Box::new(move |input, _| match input {
        Input::Start { .. } if !ready_after => vec![Effect::Ready {
            network_id: [1; 32],
        }],
        Input::Start { .. } => {
            let mut e = at_tick.take().unwrap_or_default();
            e.push(Effect::Ready {
                network_id: [1; 32],
            });
            e
        }
        Input::Command {
            id,
            cmd: Command::Rotate { .. },
        } => vec![Effect::Answer {
            id: *id,
            answer: rotate.clone(),
        }],
        Input::Tick => at_tick.take().unwrap_or_default(),
        _ => Vec::new(),
    });
    let (h, log, deadline) = start_with(s, script, Box::new(|_, _| Vec::new()));
    assert!(h.plane_up(plane(&log, false)));
    *deadline.lock().unwrap() = Some(0);
    (h, log, keys)
}

fn next_public(keys: &Arc<Mutex<crate::keyfile::KeyFile>>) -> Option<[u8; 32]> {
    let k = keys.lock().unwrap();
    k.key().next.as_ref().map(|n| n.static_public(&RustCrypto))
}

/// `k5net rotate` refused by the node: the new keys come out of the endpoint and the key
/// file before the answer is given.
#[test]
fn a_rotation_the_node_refuses_takes_its_new_keys_back() {
    let dir = scratch("rotate-refused");
    let (h, log, keys) = rotation_loop(&dir, Answer::Refused("no".into()), Vec::new(), false, None);
    let answer = h
        .port()
        .call(OwnedCommand::Rotate, Duration::from_secs(5))
        .expect("an answer");
    assert!(matches!(answer, Answer::Refused(_)), "{answer:?}");
    assert_eq!(
        count(&log, "submit-rotation "),
        1,
        "{:?}",
        log.lock().unwrap()
    );
    assert_eq!(count(&log, "withdraw-rotation"), 1);
    assert!(next_public(&keys).is_none(), "the new keys erased");
    h.shutdown();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Taken by the node: the new keys stay on the disk and in the endpoint until the node
/// says the withdrawn binding is over (`OwnBindingOver`), and go then.
#[test]
fn a_rotation_taken_keeps_its_keys_until_the_node_says_it_is_over() {
    let dir = scratch("rotate-over");
    let (h, log, keys) = rotation_loop(&dir, Answer::Done("ok".into()), Vec::new(), false, None);
    let answer = h
        .port()
        .call(OwnedCommand::Rotate, Duration::from_secs(5))
        .expect("an answer");
    assert!(matches!(answer, Answer::Done(_)), "{answer:?}");
    let s = next_public(&keys).expect("the new keys beside the current ones");
    assert_eq!(count(&log, "withdraw-rotation"), 0);
    let again = h
        .port()
        .call(OwnedCommand::Rotate, Duration::from_secs(5))
        .expect("an answer");
    assert!(
        matches!(&again, Answer::Refused(why) if why.contains("pending")),
        "one at a time: {again:?}"
    );
    h.shutdown();
    // The node, at the next start, says the withdrawn binding is over.
    let key = crate::keyfile::load(&crate::keyfile::path(&dir)).unwrap();
    assert!(key.next.is_some(), "kept across the stop");
    let keys = Arc::new(Mutex::new(crate::keyfile::KeyFile::new(&dir, key)));
    let mut st = Settings::new(dir.clone(), Role::Member, ME);
    st.keys = Some(crate::daemon::key_file_hook(Arc::clone(&keys), Vec::new()));
    let mut once = Some(vec![Effect::OwnBindingOver { s }]);
    let script: Script = Box::new(move |input, _| match input {
        Input::Start { .. } => vec![Effect::Ready {
            network_id: [1; 32],
        }],
        Input::Tick => once.take().unwrap_or_default(),
        _ => Vec::new(),
    });
    let (h, log, deadline) = start_with(st, script, Box::new(|_, _| Vec::new()));
    assert!(h.plane_up(plane(&log, false)));
    *deadline.lock().unwrap() = Some(0);
    wait_for("the keys erased", || next_public(&keys).is_none());
    assert_eq!(count(&log, "withdraw-rotation"), 1);
    h.shutdown();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `OwnBinding`: the next keys become the current ones in the key file. While running,
/// the endpoint applies them (with the old key kept for its 86,400 s); at the node's first
/// step there is no endpoint yet, and the one made later is made from the key file.
#[test]
fn an_applied_rotation_makes_its_keys_current_at_a_start_and_while_running() {
    for at_start in [true, false] {
        let dir = scratch("rotate-applied");
        let key = crate::keyfile::load_or_create(&dir).unwrap();
        let mut file = crate::keyfile::KeyFile::new(&dir, key);
        file.begin_rotation().unwrap();
        let s = file.key().next.as_ref().unwrap().static_public(&RustCrypto);
        drop(file);
        let effects = vec![Effect::OwnBinding { epoch: 9, s }];
        let key = crate::keyfile::load(&crate::keyfile::path(&dir)).unwrap();
        let keys = Arc::new(Mutex::new(crate::keyfile::KeyFile::new(&dir, key)));
        let mut st = Settings::new(dir.clone(), Role::Member, ME);
        st.keys = Some(crate::daemon::key_file_hook(Arc::clone(&keys), Vec::new()));
        let mut at = Some(effects);
        let script: Script = Box::new(move |input, _| match input {
            Input::Start { .. } if at_start => {
                let mut e = at.take().unwrap_or_default();
                e.push(Effect::Ready {
                    network_id: [1; 32],
                });
                e
            }
            Input::Start { .. } => vec![Effect::Ready {
                network_id: [1; 32],
            }],
            Input::Tick => at.take().unwrap_or_default(),
            _ => Vec::new(),
        });
        let (h, log, deadline) = start_with(st, script, Box::new(|_, _| Vec::new()));
        assert!(h.plane_up(plane(&log, false)));
        *deadline.lock().unwrap() = Some(0);
        wait_for("the keys made current", || {
            let k = keys.lock().unwrap();
            k.key().static_public(&RustCrypto) == s && k.key().next.is_none()
        });
        if at_start {
            // No endpoint yet at the node's first step: one made later is made from the key
            // file, which holds the new keys and no previous one.
            std::thread::sleep(Duration::from_millis(50));
            assert_eq!(
                count(&log, "apply-rotation"),
                0,
                "{:?}",
                log.lock().unwrap()
            );
        } else {
            wait_for("the endpoint told", || {
                count(&log, "apply-rotation 9 at_start=false") == 1
            });
        }
        h.shutdown();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// `rotate-days`: when the running time its file says has run reaches it, the loop
/// begins a rotation by itself (the node is given `Rotate` with the new keys), and the
/// status says that one is pending.
#[test]
fn the_schedule_begins_a_rotation_when_its_days_have_run() {
    let dir = scratch("rotate-schedule");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(run::ROTATION_CLOCK), "ran 604800000\n").unwrap();
    let (h, log, keys) = rotation_loop(&dir, Answer::Done("ok".into()), Vec::new(), false, Some(7));
    wait_for("the node given a rotation", || {
        count(&log, "command id=0 rotate s=") == 1
    });
    let s = next_public(&keys).expect("the new keys");
    assert!(has(
        &log,
        &format!("command id=0 rotate s={}", crate::hex::encode(&s))
    ));
    wait_for("the status says it is pending", || {
        h.view().rotation.is_some_and(|r| r.contains("pending"))
    });
    h.shutdown();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Review H3. A key file in `dir` holding next keys, as the loop's `rotate` leaves it when
/// the process stops after the key file's write and before the node's binding is on the
/// disk: the current static public key and the next one.
fn keys_left_by_a_stop(dir: &Path) -> ([u8; 32], [u8; 32]) {
    let key = crate::keyfile::load_or_create(dir).unwrap();
    let mut file = crate::keyfile::KeyFile::new(dir, key);
    file.begin_rotation().unwrap();
    let k = file.key();
    let next = k.next.as_ref().unwrap().static_public(&RustCrypto);
    (k.static_public(&RustCrypto), next)
}

/// Review H3. A node loop started again over the key file in `dir`. Its fake node reads
/// its binding file at `Start`, as k5-node does, and says `at_read` once it is read;
/// its roster names `own_s` as this machine's static key. It takes a rotation, saving
/// its binding as k5-node does, and answers a withdrawal with [`NODE_CANCEL`].
fn restarted_loop(
    dir: &Path,
    own_s: [u8; 32],
    at_read: Vec<Effect>,
    rotate_days: Option<u16>,
) -> (Handle, Log, Arc<Mutex<crate::keyfile::KeyFile>>) {
    let key = crate::keyfile::load(&crate::keyfile::path(dir)).unwrap();
    let keys = Arc::new(Mutex::new(crate::keyfile::KeyFile::new(dir, key)));
    let mut s = Settings::new(dir.to_path_buf(), Role::Member, ME);
    s.keys = Some(crate::daemon::key_file_hook(Arc::clone(&keys), Vec::new()));
    s.rotate_days = rotate_days;
    let mut at_read = Some(at_read);
    let script: Script = Box::new(move |input, _| match input {
        Input::Start { .. } => vec![Effect::ReadBack {
            what: ReadId(1),
            file: FileId::Binding,
        }],
        Input::Read {
            file: FileId::Binding,
            ..
        } => at_read.take().unwrap_or_default(),
        Input::Command {
            id,
            cmd: Command::Rotate { .. },
        } => vec![
            Effect::Write {
                what: WriteId(1),
                file: FileId::Binding,
                bytes: b"pending".to_vec(),
            },
            Effect::Answer {
                id: *id,
                answer: Answer::Done("ok".into()),
            },
        ],
        Input::Command {
            id,
            cmd: Command::RotateCancel,
        } => vec![Effect::Answer {
            id: *id,
            answer: Answer::Refused(NODE_CANCEL.into()),
        }],
        _ => Vec::new(),
    });
    let log: Log = Arc::default();
    let deadline = Arc::new(Mutex::new(None));
    let node = Fake {
        log: Arc::clone(&log),
        script,
        deadline: Arc::clone(&deadline),
        signed: Box::new(|_, _| Vec::new()),
        active: None,
        own_s: Some(Some(own_s)),
    };
    let h = run::spawn(node, RustCrypto, s).unwrap();
    assert!(h.plane_up(plane(&log, false)));
    *deadline.lock().unwrap() = Some(0);
    (h, log, keys)
}

/// What [`restarted_loop`]'s node answers a withdrawal: the node was asked.
const NODE_CANCEL: &str = "the node's answer to rotate --cancel";

fn ready() -> Vec<Effect> {
    vec![Effect::Ready {
        network_id: [1; 32],
    }]
}

fn rotation_alarms(h: &Handle) -> Vec<String> {
    h.view()
        .alarms
        .iter()
        .filter(|a| a.contains("rotation") || a.contains("key"))
        .cloned()
        .collect()
}

/// Review H3, a stop between the two writes: the key file holds next keys, the node
/// holds no binding (it read no binding file at its start; or it read one and deleted
/// it, as k5-node does with another `peer_id`'s), and the roster names the current key.
/// At `Ready` the keys are erased, from the disk too, with no alarm, and `k5net rotate`
/// begins again.
#[test]
fn next_keys_no_binding_names_are_erased_at_ready() {
    for case in ["no file", "deleted"] {
        let dir = scratch("rotate-orphan");
        let (current, orphan) = keys_left_by_a_stop(&dir);
        let mut at_read = ready();
        if case == "deleted" {
            std::fs::write(dir.join(FileId::Binding.name()), b"another's").unwrap();
            at_read.insert(
                0,
                Effect::Delete {
                    what: WriteId(1),
                    file: FileId::Binding,
                },
            );
        }
        let (h, _log, keys) = restarted_loop(&dir, current, at_read, None);
        wait_for("the orphaned keys erased", || next_public(&keys).is_none());
        let read = crate::keyfile::load(&crate::keyfile::path(&dir)).unwrap();
        assert!(read.next.is_none(), "{case}: erased from the disk");
        assert!(
            rotation_alarms(&h).is_empty(),
            "{case}: {:?}",
            h.view().alarms
        );
        let answer = h
            .port()
            .call(OwnedCommand::Rotate, Duration::from_secs(5))
            .expect("an answer");
        assert!(matches!(answer, Answer::Done(_)), "{case}: {answer:?}");
        let new = next_public(&keys).expect("a new rotation's keys");
        assert_ne!(new, orphan, "{case}");
        h.shutdown();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// Review H3: the schedule, which waits while next keys are kept, begins its rotation
/// once the keys a stop left are erased at `Ready`.
#[test]
fn the_schedule_begins_a_rotation_after_keys_a_stop_left() {
    let dir = scratch("rotate-orphan-schedule");
    let (current, orphan) = keys_left_by_a_stop(&dir);
    std::fs::write(dir.join(run::ROTATION_CLOCK), "ran 604800000\n").unwrap();
    let (h, log, keys) = restarted_loop(&dir, current, ready(), Some(7));
    wait_for("the node given a rotation", || {
        count(&log, "command id=0 rotate s=") == 1
    });
    let s = next_public(&keys).expect("the new keys");
    assert_ne!(s, orphan, "new keys, not the ones the stop left");
    assert!(has(
        &log,
        &format!("command id=0 rotate s={}", crate::hex::encode(&s))
    ));
    h.shutdown();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Review H3, what is never erased: next keys the roster names (a binding applied while
/// the machine was down), and next keys while the node read a binding file at its start
/// (it holds that binding). A withdrawal then goes to the node, and erases nothing here.
#[test]
fn next_keys_the_roster_or_a_binding_names_are_kept_at_ready() {
    for case in ["named", "binding"] {
        let dir = scratch("rotate-kept");
        let (current, next) = keys_left_by_a_stop(&dir);
        if case == "binding" {
            std::fs::write(dir.join(FileId::Binding.name()), b"kept").unwrap();
        }
        let own = if case == "named" { next } else { current };
        let (h, log, keys) = restarted_loop(&dir, own, ready(), None);
        wait_for("ready", || h.view().ready);
        let answer = h
            .port()
            .call(OwnedCommand::RotateCancel, Duration::from_secs(5))
            .expect("an answer");
        assert!(
            matches!(&answer, Answer::Refused(w) if w == NODE_CANCEL),
            "{case}: the node's answer: {answer:?}"
        );
        assert_eq!(next_public(&keys), Some(next), "{case}: kept");
        let read = crate::keyfile::load(&crate::keyfile::path(&dir)).unwrap();
        assert!(read.next.is_some(), "{case}: kept on the disk");
        assert_eq!(count(&log, "withdraw-rotation"), 0, "{case}");
        h.shutdown();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// Review H3, `k5net rotate --cancel`: with next keys no binding names (the node read no
/// binding file, and the roster names the current key), the withdrawal erases them
/// itself and says so, where the node would refuse it with none pending.
#[test]
fn a_withdrawal_erases_next_keys_no_binding_names() {
    let dir = scratch("rotate-orphan-cancel");
    let (current, _) = keys_left_by_a_stop(&dir);
    let (h, log, keys) = restarted_loop(&dir, current, Vec::new(), None);
    wait_for("the binding file read", || {
        count(&log, "read what=1 file=binding missing=NotFound") == 1
    });
    let answer = h
        .port()
        .call(OwnedCommand::RotateCancel, Duration::from_secs(5))
        .expect("an answer");
    assert!(matches!(&answer, Answer::Done(_)), "{answer:?}");
    assert!(next_public(&keys).is_none(), "erased");
    let read = crate::keyfile::load(&crate::keyfile::path(&dir)).unwrap();
    assert!(read.next.is_none(), "erased from the disk");
    assert_eq!(
        count(&log, "withdraw-rotation"),
        1,
        "{:?}",
        log.lock().unwrap()
    );
    assert!(
        !log.lock()
            .unwrap()
            .iter()
            .any(|l| l.ends_with("rotate-cancel")),
        "the node is not asked"
    );
    assert!(rotation_alarms(&h).is_empty(), "{:?}", h.view().alarms);
    h.shutdown();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Review H3: a rotation the node took (its binding saved) is the node's to withdraw,
/// not erased as keys no binding names, though the node read no binding file at its
/// start.
#[test]
fn keys_of_a_binding_the_node_saved_are_withdrawn_by_the_node() {
    let dir = scratch("rotate-saved");
    let key = crate::keyfile::load_or_create(&dir).unwrap();
    let current = key.static_public(&RustCrypto);
    drop(key);
    let (h, log, keys) = restarted_loop(&dir, current, ready(), None);
    wait_for("ready", || h.view().ready);
    let answer = h
        .port()
        .call(OwnedCommand::Rotate, Duration::from_secs(5))
        .expect("an answer");
    assert!(matches!(answer, Answer::Done(_)), "{answer:?}");
    let s = next_public(&keys).expect("the new keys");
    let answer = h
        .port()
        .call(OwnedCommand::RotateCancel, Duration::from_secs(5))
        .expect("an answer");
    assert!(
        matches!(&answer, Answer::Refused(w) if w == NODE_CANCEL),
        "the node's answer: {answer:?}"
    );
    assert_eq!(
        next_public(&keys),
        Some(s),
        "kept until the node says it is over"
    );
    assert_eq!(count(&log, "withdraw-rotation"), 0);
    h.shutdown();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Review H3, a failed erase: a withdrawn binding is over (`OwnBindingOver`) and the key
/// file's write fails. The keys are not put back: nothing holds a rotation pending, the
/// alarm says the key file keeps them until its next write, and `k5net rotate` begins one.
#[test]
fn a_failed_erase_leaves_no_rotation_pending() {
    let dir = scratch("rotate-erase-failed");
    let key = crate::keyfile::load_or_create(&dir).unwrap();
    let keys = Arc::new(Mutex::new(crate::keyfile::KeyFile::new(&dir, key)));
    let mut st = Settings::new(dir.clone(), Role::Member, ME);
    st.keys = Some(crate::daemon::key_file_hook(Arc::clone(&keys), Vec::new()));
    let mut taken: Option<[u8; 32]> = None;
    let script: Script = Box::new(move |input, _| match input {
        Input::Start { .. } => vec![Effect::Ready {
            network_id: [1; 32],
        }],
        Input::Command {
            id,
            cmd: Command::Rotate { s, .. },
        } => {
            taken = Some(**s);
            vec![Effect::Answer {
                id: *id,
                answer: Answer::Done("ok".into()),
            }]
        }
        Input::Command {
            id,
            cmd: Command::RotateCancel,
        } => vec![
            Effect::Answer {
                id: *id,
                answer: Answer::Done("withdrawn".into()),
            },
            Effect::OwnBindingOver {
                s: taken.take().expect("a rotation taken"),
            },
        ],
        _ => Vec::new(),
    });
    let (h, log, deadline) = start_with(st, script, Box::new(|_, _| Vec::new()));
    assert!(h.plane_up(plane(&log, false)));
    *deadline.lock().unwrap() = Some(0);
    wait_for("ready", || h.view().ready);
    let port = h.port();
    let answer = port
        .call(OwnedCommand::Rotate, Duration::from_secs(5))
        .expect("an answer");
    assert!(matches!(answer, Answer::Done(_)), "{answer:?}");
    let first = next_public(&keys).expect("the new keys");
    // The key file's next write fails: a directory where its `key.new` goes.
    let blocker = dir.join("key.new");
    std::fs::create_dir(&blocker).unwrap();
    let answer = port
        .call(OwnedCommand::RotateCancel, Duration::from_secs(5))
        .expect("an answer");
    assert!(matches!(answer, Answer::Done(_)), "{answer:?}");
    wait_for("the alarm", || {
        h.view()
            .alarms
            .iter()
            .any(|a| a.contains("could not be erased"))
    });
    let v = h.view();
    let alarm = v
        .alarms
        .iter()
        .find(|a| a.contains("could not be erased"))
        .unwrap();
    assert!(alarm.contains("until its next write"), "{alarm}");
    assert!(!alarm.contains("are erased at the next write"), "{alarm}");
    assert!(next_public(&keys).is_none(), "not put back");
    let read = crate::keyfile::load(&crate::keyfile::path(&dir)).unwrap();
    assert_eq!(
        read.next.as_ref().map(|n| n.static_public(&RustCrypto)),
        Some(first),
        "still on the disk, as the alarm says"
    );
    std::fs::remove_dir(&blocker).unwrap();
    let answer = port
        .call(OwnedCommand::Rotate, Duration::from_secs(5))
        .expect("an answer");
    assert!(
        matches!(answer, Answer::Done(_)),
        "a new rotation: {answer:?}"
    );
    let second = next_public(&keys).expect("the new rotation's keys");
    assert_ne!(second, first);
    let read = crate::keyfile::load(&crate::keyfile::path(&dir)).unwrap();
    assert_eq!(
        read.next.as_ref().map(|n| n.static_public(&RustCrypto)),
        Some(second)
    );
    h.shutdown();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Promote-binding. A node loop over the key file in `dir` whose fake node reads its
/// binding file at `Start`, as k5-node does: if the file is there, it says the binding
/// is applied (`OwnBinding`, epoch 7, naming `s`) and deletes the file in the same step,
/// as k5-node's `binding_ended` does; else it says nothing of it. `Ready` follows, and a
/// write of `top` behind both on the disk thread (FIFO), whose `Written` says the delete
/// before it is done if it was asked for. With `at_tick`, the node is `Ready` at the read
/// and says all that at its first `Tick` instead, the plane up.
fn promoting_loop(
    dir: &Path,
    s: [u8; 32],
    at_tick: bool,
    clock: Option<fn() -> u64>,
) -> (Handle, Log, Arc<Mutex<crate::keyfile::KeyFile>>) {
    let key = crate::keyfile::load(&crate::keyfile::path(dir)).unwrap();
    let keys = Arc::new(Mutex::new(crate::keyfile::KeyFile::new(dir, key)));
    let mut st = Settings::new(dir.to_path_buf(), Role::Member, ME);
    st.keys = Some(crate::daemon::key_file_hook(Arc::clone(&keys), Vec::new()));
    st.clock = clock;
    let applied = move |ready_too: bool| {
        let mut e = vec![
            Effect::OwnBinding { epoch: 7, s },
            Effect::Delete {
                what: WriteId(2),
                file: FileId::Binding,
            },
        ];
        if ready_too {
            e.extend(ready());
        }
        e.push(Effect::Write {
            what: WriteId(1),
            file: FileId::Top,
            bytes: b"fence".to_vec(),
        });
        e
    };
    let mut at_tick = at_tick.then_some(());
    let script: Script = Box::new(move |input, _| match input {
        Input::Start { .. } => vec![Effect::ReadBack {
            what: ReadId(1),
            file: FileId::Binding,
        }],
        Input::Read {
            file: FileId::Binding,
            result: Ok(_),
            ..
        } if at_tick.is_none() => applied(true),
        Input::Read {
            file: FileId::Binding,
            ..
        } => ready(),
        Input::Tick if at_tick.take().is_some() => applied(false),
        _ => Vec::new(),
    });
    let log: Log = Arc::default();
    let deadline = Arc::new(Mutex::new(None));
    let node = Fake {
        log: Arc::clone(&log),
        script,
        deadline: Arc::clone(&deadline),
        signed: Box::new(|_, _| Vec::new()),
        active: None,
        own_s: Some(Some(s)),
    };
    let h = run::spawn(node, RustCrypto, st).unwrap();
    assert!(h.plane_up(plane(&log, false)));
    *deadline.lock().unwrap() = Some(0);
    (h, log, keys)
}

/// The words of the alarm a promotion the key file refused raises.
const UNPROMOTED: &str = "could not be made current in the key file";

/// The static public key the key file in `dir` holds as current, and its next one.
fn on_the_disk(dir: &Path) -> ([u8; 32], Option<[u8; 32]>) {
    let k = crate::keyfile::load(&crate::keyfile::path(dir)).unwrap();
    (
        k.static_public(&RustCrypto),
        k.next.as_ref().map(|n| n.static_public(&RustCrypto)),
    )
}

/// Promote-binding (H3's open item b), at a start: the binding is applied while the
/// daemon was down, and the key file's write fails when the node says so (`OwnBinding`).
/// The node's delete of its binding file in the same step is held back, so the file is
/// still there, as the alarm says; the next start, its write fixed, reads it, is told
/// the binding is applied again, and promotes the keys: the binding file goes then.
#[test]
fn a_promotion_the_key_file_refuses_keeps_the_binding_for_the_next_start() {
    let dir = scratch("promote-failed-start");
    let (current, next) = keys_left_by_a_stop(&dir);
    let binding = dir.join(FileId::Binding.name());
    std::fs::write(&binding, b"applied").unwrap();
    // The key file's writes fail: a directory where its `key.new` goes.
    let blocker = dir.join(crate::keyfile::NEW_FILE);
    std::fs::create_dir(&blocker).unwrap();
    let (h, log, keys) = promoting_loop(&dir, next, false, None);
    wait_for("the fence written", || has(&log, "written what=1 file=top"));
    assert!(
        binding.exists(),
        "the binding file is kept: {:?}",
        log.lock().unwrap()
    );
    assert_eq!(count(&log, "written what=2 file=binding"), 0);
    let alarms = rotation_alarms(&h);
    let alarm = alarms
        .iter()
        .find(|a| a.contains(UNPROMOTED))
        .unwrap_or_else(|| panic!("the alarm: {alarms:?}"));
    assert!(alarm.contains("binding file is kept"), "{alarm}");
    assert_eq!(next_public(&keys), Some(next), "not promoted");
    assert_eq!(on_the_disk(&dir), (current, Some(next)));
    h.shutdown();
    std::fs::remove_dir(&blocker).unwrap();
    // The next start reads the binding file the node did not delete.
    let (h, log, keys) = promoting_loop(&dir, next, false, None);
    wait_for("the keys promoted", || {
        let k = keys.lock().unwrap();
        k.key().static_public(&RustCrypto) == next && k.key().next.is_none()
    });
    wait_for("the binding file deleted", || {
        has(&log, "written what=2 file=binding")
    });
    assert!(
        !binding.exists(),
        "the binding file goes once they are promoted"
    );
    assert_eq!(on_the_disk(&dir), (next, None));
    assert!(
        rotation_alarms(&h).iter().all(|a| !a.contains(UNPROMOTED)),
        "{:?}",
        h.view().alarms
    );
    h.shutdown();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// [`a_promotion_the_key_file_refused_is_tried_again_while_running`]'s clock.
static PROMOTE_NOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1_000_000);

fn promote_now() -> u64 {
    PROMOTE_NOW.load(std::sync::atomic::Ordering::SeqCst)
}

/// Promote-binding (H3's open item b), while running: the key file's write fails when the
/// node says the binding is applied. The binding file is kept; 10 s later, the write fixed,
/// the promotion is done with no restart: the key file's keys, then the endpoint's at the
/// binding's epoch, and the binding file deleted only then.
#[test]
fn a_promotion_the_key_file_refused_is_tried_again_while_running() {
    let dir = scratch("promote-failed-running");
    let (current, next) = keys_left_by_a_stop(&dir);
    let binding = dir.join(FileId::Binding.name());
    std::fs::write(&binding, b"pending").unwrap();
    let blocker = dir.join(crate::keyfile::NEW_FILE);
    std::fs::create_dir(&blocker).unwrap();
    let (h, log, keys) = promoting_loop(&dir, next, true, Some(promote_now));
    wait_for("the fence written", || has(&log, "written what=1 file=top"));
    assert!(
        rotation_alarms(&h).iter().any(|a| a.contains(UNPROMOTED)),
        "{:?}",
        h.view().alarms
    );
    assert!(binding.exists(), "kept: {:?}", log.lock().unwrap());
    assert_eq!(count(&log, "apply-rotation"), 0);
    assert_eq!(next_public(&keys), Some(next));
    std::fs::remove_dir(&blocker).unwrap();
    PROMOTE_NOW.fetch_add(10_000, std::sync::atomic::Ordering::SeqCst);
    wait_for("the keys promoted", || {
        let k = keys.lock().unwrap();
        k.key().static_public(&RustCrypto) == next && k.key().next.is_none()
    });
    wait_for("the endpoint told", || {
        count(&log, "apply-rotation 7 at_start=false") == 1
    });
    wait_for("the binding file deleted", || {
        has(&log, "written what=2 file=binding")
    });
    assert!(!binding.exists());
    assert_eq!(on_the_disk(&dir), (next, None));
    assert_ne!(current, next);
    h.shutdown();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Control §3.4 (change `0x04`): the node says this machine's device key is replaced. Once
/// the step's writes have landed, the key file takes the new `peer_id` with no pair keys,
/// hints or pending static keys, `device-key-next` becomes `device-key`, and the process
/// ends with the restart status.
#[test]
fn a_replaced_device_key_is_made_this_machines_and_the_daemon_restarts() {
    let dir = scratch("rekey-switch");
    let keys = dir.join("keys");
    run::make_signing_key(&keys, KeyKind::Device).unwrap();
    run::make_signing_key_named(&keys, run::NEXT_DEVICE_KEY).unwrap();
    let next_seed = std::fs::read(keys.join(run::NEXT_DEVICE_KEY)).unwrap();
    let new = crate::tools::rekey::next_device_public(&RustCrypto, &keys)
        .map(|k| k5control::state::peer_id(&RustCrypto, &k))
        .unwrap();
    let key = crate::keyfile::load_or_create(&dir).unwrap();
    let mut file = crate::keyfile::KeyFile::new(&dir, key);
    file.begin_rotation().unwrap();
    file.set_pair(
        [9; 16],
        crate::keyfile::PairKeys {
            current: Some(Zeroizing::new([1; 32])),
            previous: None,
        },
    )
    .unwrap();
    let keys_file = Arc::new(Mutex::new(file));
    let exited: Arc<Mutex<Option<i32>>> = Arc::default();
    let mut s = Settings::new(dir.clone(), Role::Member, ME);
    s.keys = Some(crate::daemon::key_file_hook(
        Arc::clone(&keys_file),
        Vec::new(),
    ));
    s.sign_dir = Some(keys.clone());
    s.next_me = Some(new);
    let seen = Arc::clone(&exited);
    s.exit = Arc::new(move |code| *seen.lock().unwrap() = Some(code));
    let script: Script = Box::new(move |input, _| match input {
        Input::Start { next, .. } => {
            assert_eq!(*next, Some(new), "the next key's peer_id given at Start");
            vec![
                Effect::Ready {
                    network_id: [1; 32],
                },
                Effect::OwnDeviceReplaced { peer_id: new },
            ]
        }
        _ => Vec::new(),
    });
    let (h, _log, _deadline) = start_with(s, script, Box::new(|_, _| Vec::new()));
    wait_for("the restart", || exited.lock().unwrap().is_some());
    assert_eq!(*exited.lock().unwrap(), Some(crate::run::RESTART_STATUS));
    let read = crate::keyfile::load(&crate::keyfile::path(&dir)).unwrap();
    assert_eq!(read.peer_id, new, "the key file names the new peer_id");
    assert!(
        read.pairs.is_empty() && read.hints.is_empty(),
        "pair keys start again"
    );
    assert!(
        read.next.is_none(),
        "a pending rotation ended with the old peer_id"
    );
    assert_eq!(
        std::fs::read(keys.join(run::key_name(KeyKind::Device))).unwrap(),
        next_seed,
        "the next device key is the device key"
    );
    assert!(!keys.join(run::NEXT_DEVICE_KEY).exists());
    h.shutdown();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Control draft 145, the exit after this machine's own device-key replacement: the
/// step's frames (the sent-first `ENTRY` and `HEAD`) and its `Forget`s are given to the
/// data loop, and the process ends only after the plane's `before_exit` (the drain of the
/// lanes' outboxes, [`crate::dataplane::Observer::drain_unsent`]): in that order.
#[test]
fn the_restart_s_exit_comes_after_the_plane_s_drain() {
    let dir = scratch("rekey-drain");
    let keys = dir.join("keys");
    run::make_signing_key(&keys, KeyKind::Device).unwrap();
    run::make_signing_key_named(&keys, run::NEXT_DEVICE_KEY).unwrap();
    let new = crate::tools::rekey::next_device_public(&RustCrypto, &keys)
        .map(|k| k5control::state::peer_id(&RustCrypto, &k))
        .unwrap();
    let key = crate::keyfile::load_or_create(&dir).unwrap();
    let keys_file = Arc::new(Mutex::new(crate::keyfile::KeyFile::new(&dir, key)));
    let pl: Log = Arc::default();
    let mut s = Settings::new(dir.clone(), Role::Member, ME);
    s.keys = Some(crate::daemon::key_file_hook(
        Arc::clone(&keys_file),
        Vec::new(),
    ));
    s.sign_dir = Some(keys.clone());
    s.next_me = Some(new);
    let order = Arc::clone(&pl);
    s.exit = Arc::new(move |code| order.lock().unwrap().push(format!("exit {code}")));
    let script: Script = Box::new(move |input, _| match input {
        Input::Start { .. } => vec![Effect::Ready {
            network_id: [1; 32],
        }],
        Input::Frame { .. } => vec![
            send(3),
            Effect::Forget { peer: [3; 16] },
            Effect::OwnDeviceReplaced { peer_id: new },
        ],
        _ => Vec::new(),
    });
    let (h, _log, _deadline) = start_with(s, script, Box::new(|_, _| Vec::new()));
    h.plane_up(plane(&pl, false));
    h.inbox().frame([7; 16], 1, 0x20, vec![1]);
    let exit = format!("exit {}", crate::run::RESTART_STATUS);
    wait_for("the restart's exit", || has(&pl, &exit));
    let got = pl.lock().unwrap().clone();
    let at = |line: &str| {
        got.iter()
            .position(|l| l == line)
            .unwrap_or_else(|| panic!("no {line:?} in {got:?}"))
    };
    let (sent, forgot, drained, ended) = (
        at("send 03 0x10"),
        at("forget 03"),
        at("before-exit"),
        at(&exit),
    );
    assert!(
        sent < forgot && forgot < drained && drained < ended,
        "the send, the Forget, the plane's drain, then the exit: {got:?}"
    );
    assert_eq!(count(&pl, "before-exit"), 1, "one drain: {got:?}");
    h.shutdown();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The key file names the new peer_id and the rename of `device-key-next` fails (it is
/// gone): the process ends with the restart status all the same, not up as the removed
/// identity; the start finishes the promotion.
#[test]
fn a_failed_rename_after_the_key_file_names_the_new_peer_id_still_restarts() {
    let dir = scratch("rekey-rename-fails");
    let keys = dir.join("keys");
    run::make_signing_key(&keys, KeyKind::Device).unwrap();
    run::make_signing_key_named(&keys, run::NEXT_DEVICE_KEY).unwrap();
    let new = crate::tools::rekey::next_device_public(&RustCrypto, &keys)
        .map(|k| k5control::state::peer_id(&RustCrypto, &k))
        .unwrap();
    // The rename has nothing to rename: it fails after the key file is written.
    std::fs::remove_file(keys.join(run::NEXT_DEVICE_KEY)).unwrap();
    let key = crate::keyfile::load_or_create(&dir).unwrap();
    let keys_file = Arc::new(Mutex::new(crate::keyfile::KeyFile::new(&dir, key)));
    let exited: Arc<Mutex<Vec<i32>>> = Arc::default();
    let mut s = Settings::new(dir.clone(), Role::Member, ME);
    s.keys = Some(crate::daemon::key_file_hook(
        Arc::clone(&keys_file),
        Vec::new(),
    ));
    s.sign_dir = Some(keys.clone());
    s.next_me = Some(new);
    let seen = Arc::clone(&exited);
    s.exit = Arc::new(move |code| seen.lock().unwrap().push(code));
    let script: Script = Box::new(move |input, _| match input {
        Input::Start { .. } => vec![
            Effect::Ready {
                network_id: [1; 32],
            },
            Effect::OwnDeviceReplaced { peer_id: new },
        ],
        _ => Vec::new(),
    });
    let (h, _log, _deadline) = start_with(s, script, Box::new(|_, _| Vec::new()));
    wait_for("the restart", || !exited.lock().unwrap().is_empty());
    assert_eq!(*exited.lock().unwrap(), vec![crate::run::RESTART_STATUS]);
    let read = crate::keyfile::load(&crate::keyfile::path(&dir)).unwrap();
    assert_eq!(read.peer_id, new, "the key file names the new peer_id");
    h.shutdown();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The node says it while the next device key is not here: the alarm, and no restart.
#[test]
fn a_replacement_without_the_next_key_raises_the_alarm_and_does_not_restart() {
    let dir = scratch("rekey-no-next");
    let key = crate::keyfile::load_or_create(&dir).unwrap();
    let keys_file = Arc::new(Mutex::new(crate::keyfile::KeyFile::new(&dir, key)));
    let exited: Arc<Mutex<Option<i32>>> = Arc::default();
    let mut s = Settings::new(dir.clone(), Role::Member, ME);
    s.keys = Some(crate::daemon::key_file_hook(
        Arc::clone(&keys_file),
        Vec::new(),
    ));
    s.sign_dir = Some(dir.join("keys"));
    let seen = Arc::clone(&exited);
    s.exit = Arc::new(move |code| *seen.lock().unwrap() = Some(code));
    let script: Script = Box::new(move |input, _| match input {
        Input::Start { .. } => vec![Effect::OwnDeviceReplaced { peer_id: [7; 16] }],
        _ => Vec::new(),
    });
    let (h, _log, _deadline) = start_with(s, script, Box::new(|_, _| Vec::new()));
    wait_for("the alarm", || {
        h.view()
            .alarms
            .iter()
            .any(|a| a.contains("cannot take up its new identity"))
    });
    assert!(exited.lock().unwrap().is_none(), "no restart");
    h.shutdown();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// What `k5net suspend` calls fresh knowledge (control §7) is a `HEAD` from a hub or from
/// the signer's machine: a member's counts for nothing, nor does another frame of a
/// hub's, a frame that is no `HEAD`, or a `HEAD` of a peer the roster does not list.
#[test]
fn the_last_head_is_a_hubs_or_the_signers() {
    let dir = scratch("last-head");
    let with = |id: u8, hub: bool, role: u8| {
        let mut r = record(id);
        (r.hub, r.role) = (hub, role);
        Effect::Admit {
            peer: [id; 16],
            record: r,
            suspended: false,
            data: Lease::default(),
        }
    };
    let (h, log, _) = start(
        &dir,
        Box::new(move |i, _| match i {
            Input::Start { .. } => vec![with(1, true, 0), with(2, false, 1), with(5, false, 5)],
            _ => Vec::new(),
        }),
        false,
    );
    let head = k5control::frames::Frame::Head {
        epoch: 0,
        head: [1; 32],
        reroot: [1; 32],
        est: 0,
        top: 0,
        frozen: false,
    }
    .encode()
    .1;
    let mut n = 0;
    let mut give = |id: u8, ctype: u8, body: &[u8]| {
        n += 1;
        h.inbox().frame([id; 16], 1, ctype, body.to_vec());
        wait_for("the frame", || count(&log, "frame ") == n);
        // The view is written after the node has had the input.
        wait_for("the input's end", || h.view().counters.inputs > n as u64);
        h.view().last_head_ms
    };
    assert_eq!(give(2, 0x10, &head), None, "a member's");
    assert_eq!(give(9, 0x10, &head), None, "nobody the roster lists");
    assert_eq!(give(1, 0x13, &head), None, "another frame of the hub's");
    assert_eq!(give(1, 0x10, &head[1..]), None, "no HEAD at all");
    let hubs = give(1, 0x10, &head);
    assert!(hubs.is_some(), "the hub's");
    assert_eq!(give(2, 0x10, &head), hubs);
    std::thread::sleep(Duration::from_millis(20));
    assert!(give(5, 0x10, &head) > hubs, "the signer's");
    drop(h);
    let _ = std::fs::remove_dir_all(&dir);
}
