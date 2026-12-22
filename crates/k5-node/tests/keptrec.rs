//! Nine of the reference's records replayed on a real node, each given the record's own
//! bytes (nothing here is signed by this test):
//! - CN179 (control drafts 121 and 122, §6.2 "A heartbeat that comes before its entry is
//!   kept"; §6.5; §8.2): `vectors/control/ref/node/node-heartbeat-before-entry.json`;
//! - CN180 (drafts 123 and 125, §4.2 "A freeze is saved"): `node-frozen-restart.json`;
//! - CN181 (draft 124, §8.2: a re-root below the epoch shown): `node-reroot-below-shown.json`;
//! - CN182's last sentence (draft 126, §5.3: every machine accepts a switch whether or not
//!   it removes the old signer's machine): `node-switch-old-signer.json`;
//! - CN183 (draft 126, §1: a tool's signature is no object's): `node-tool-label.json`;
//! - CN184 (drafts 126 and 127, §5.2: a machine that holds the key a re-root makes
//!   active becomes the signer): `node-signer-takes-new-key.json`;
//! - CN185 (draft 126, §6.2: the second slot, for a heartbeat signed by the key the
//!   awaited re-root makes active): `node-heartbeat-second-slot.json`;
//! - CN186 (draft 128, §5.2 "At a start": a signer's time at a start is the highest of
//!   its saved value, its machine's `est` and the last re-root's `time`):
//!   `node-signer-first-start.json`;
//! - CN191 (draft 131, the conventions: a machine whose timers did not run does once
//!   what fell due meanwhile): `node-slept-a-day.json`.
//!
//! **CN179.** The machine M is a member of the record's chain (the reference's CV2 chain
//! to e4, then the record's own E5, which adds the second hub), with a session with
//! each of its two hubs. It starts from a saved `top` of 8,999 and is given the
//! record's H0 by `ha`, as the record says. Every object given is the record's own
//! bytes: nothing here is signed by this test. Each step of a case's trace is given at
//! its second (the tenths only order the steps), and after it this is compared with the
//! record:
//! - the step's log lines, written from what the node shows (what it applied, what it
//!   accepted, what it keeps): `KEEP`, `ACCEPT`, `REFUSE`, `APPLY`, `DROP`, `EMPTIED`;
//! - `top` and `est`; which heartbeat is kept; whether a lease holds (the record's "a
//!   heartbeat accepted since the start or the last re-root" and "direct lease holds",
//!   which it gives the same value at every step); the heartbeat in the `Top` file; and
//!   whether the machine is Behind;
//! - of the whole case: the `GET_ENTRIES` sent (when, from which epoch, to whom), the
//!   walks started (a `GET_ENTRIES` by name: when, for which head, with whom), the
//!   instants at which a `HEAD` went to every session, and the end: `top`, `est`, the
//!   epoch of the last re-root, the head's epoch, the active signer key and the slot.
//!
//! **Not compared:** the record's two lists of which signatures were verified and which
//! heartbeats were dropped before that. The node does not show them.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use std::collections::BTreeMap;

use judge::hybrid;
use judge::json::{self, Json};
use k5control::entry::SignedEntry;
use k5control::frames::Frame;
use k5control::objects::Heartbeat;
use k5control::sig::hybrid_verify;
use k5control::state::State;
use k5control::state::peer_id;
use k5node::files::{self, Top};
use k5node::{FileId, Input, PeerId, Role};
use k5roster::reroot::Machine;
use k5signer::Records;
use sim::{Host, P};

const HEAD: u8 = 0x10;
const GET_ENTRIES: u8 = 0x11;
const ENTRY: u8 = 0x12;
const HEARTBEAT: u8 = 0x13;
const FORK_PROOF: u8 = 0x14;
const SUBMIT: u8 = 0x17;
const SUBMIT_RESULT: u8 = 0x18;
const TIME: u8 = 0x1F;
const GET_HELD: u8 = 0x25;
const HELD_END: u8 = 0x2B;
/// A lease longer than any `est − top` of the record: it holds exactly when a heartbeat
/// was accepted since the start or the last re-root.
const LEASE: u64 = 900;
const HEARTBEATS: [&str; 8] = ["H0", "B1", "B2", "B3", "B1x", "B1@9000", "Bh", "none"];

fn tier1(file: &Json, name: &str) -> Vec<u8> {
    file.get("objects")
        .list()
        .iter()
        .find(|o| o.get("name").text() == name)
        .unwrap_or_else(|| panic!("no object {name}"))
        .get("signed_entry")
        .bytes()
}

/// The record's seconds, in tenths (0.2 is 2).
fn tenths(t: &Json) -> u64 {
    let s: f64 = t.text().parse().expect("seconds");
    (s * 10.0).round() as u64
}

/// A machine on the reference's CV2 chain from e0 to `last`, then `more`, the entries a
/// record brings of its own; and its state. The chain's entry ids are the record's.
fn on_chain(record: &Json, last: usize, more: &[Vec<u8>]) -> (Machine, State) {
    let (cv1, cv2) = (json::vector("tier1/cv1"), json::vector("tier1/cv2"));
    let mut chain = vec![SignedEntry::decode(&tier1(&cv1, "e0")).expect("e0")];
    for n in 1..=last {
        chain.push(SignedEntry::decode(&tier1(&cv2, &format!("e{n}"))).expect("an entry"));
    }
    for bytes in more {
        chain.push(SignedEntry::decode(bytes).expect("the record's entry"));
    }
    let ids: Vec<String> = chain
        .iter()
        .map(|e| json::hex(&e.body.entry_id(&P)))
        .collect();
    let listed = record
        .opt("M's chain (E0 to E5 entry_ids)")
        .or_else(|| record.opt("M's chain (E0 to E6N entry_ids)"))
        .or_else(|| record.opt("M's and S's chain (E0 to E5 entry_ids)"))
        .expect("the record's chain");
    let want: Vec<String> = listed
        .list()
        .iter()
        .map(|id| id.text().to_string())
        .collect();
    assert_eq!(ids, want, "M's chain is the record's");
    let machine = Machine::start(&P, chain, None).expect("the record's chain replays");
    let state = machine.log().state().clone();
    (machine, state)
}

/// The record's two hubs, which are the state's hub list: (ha, hb).
fn two_hubs(record: &Json, state: &State) -> (PeerId, PeerId) {
    let hubs = record.get("M's hubs (E5's state)");
    let (ha, hb): (PeerId, PeerId) = (
        hubs.get("ha").bytes().try_into().expect("16 bytes"),
        hubs.get("hb").bytes().try_into().expect("16 bytes"),
    );
    // The state lists its hubs in its own order; the record names the two.
    let mut listed: Vec<PeerId> = state.hubs.iter().map(|h| h.peer_id).collect();
    let mut named = vec![ha, hb];
    listed.sort_unstable();
    named.sort_unstable();
    assert_eq!(listed, named, "M's hub list is ha and hb");
    (ha, hb)
}

/// M where a record does not name it: a member that is no hub and not the signer's
/// machine.
fn a_member(state: &State) -> PeerId {
    state
        .members
        .iter()
        .find(|m| m.role != 5 && state.hubs.iter().all(|h| h.peer_id != m.peer_id))
        .expect("a member")
        .peer_id
}

struct Run {
    record: Json,
    host: Host,
    ha: PeerId,
    hb: PeerId,
    /// The second of the case's 0 s on the host's clock.
    zero: u64,
    /// The record's name of the heartbeat the node keeps, as this run follows it.
    kept: Option<String>,
    /// Each `GET_ENTRIES` sent since the case began: its step's tenths, its frame, to whom.
    asked: Vec<(u64, Frame, PeerId)>,
    /// The tenths of each step in which a `HEAD` went to both hubs.
    heads: Vec<u64>,
}

impl Run {
    /// M at E5 with `top` 9,000 by H0, as the record's cases start.
    fn new() -> Run {
        let record = json::vector("node/node-heartbeat-before-entry");
        assert!(record.get("rows").text().starts_with("CN179 "));
        // The record's chain: CV2's e0 to e4, then its own E5, which adds the hub hb.
        let e5 = record.get("objects").get("E5").get("signed_entry").bytes();
        let (machine, state) = on_chain(&record, 4, &[e5]);
        let (ha, hb) = two_hubs(&record, &state);
        let me = a_member(&state);
        let mut disk = BTreeMap::new();
        disk.insert(FileId::State, files::state(&P, &machine.saved()));
        let top = Top {
            top: 8_999,
            heartbeat: None,
        };
        disk.insert(FileId::Top, files::top(&P, &top));
        disk.insert(FileId::Est, files::est(&P, 8_999));
        let mut run = Run {
            record,
            host: Host::new(Role::Member, me, disk),
            ha,
            hb,
            zero: 0,
            kept: None,
            asked: Vec::new(),
            heads: Vec::new(),
        };
        run.host.start();
        run.sessions();
        let h0 = run.object("H0", "heartbeat");
        run.host.frame(ha, 10, HEARTBEAT, &h0);
        assert_eq!(
            (
                run.host.node.time(),
                run.host.node.counts().heartbeats_accepted
            ),
            ((Some(9_000), Some(9_000)), 1),
            "H0 is accepted at top 8,999: top 9,000"
        );
        run.zero = run.host.ms / 1000;
        run.host.sent.clear();
        run
    }

    fn sessions(&mut self) {
        assert!(self.host.ready.is_some(), "{:?}", self.host.alarms);
        self.host.session_up(self.ha, 10);
        self.host.session_up(self.hb, 11);
    }

    /// One of the record's objects: its bytes.
    fn object(&self, name: &str, member: &str) -> Vec<u8> {
        self.record.get("objects").get(name).get(member).bytes()
    }

    fn hub(&self, peer: &PeerId) -> &'static str {
        if *peer == self.ha {
            "ha"
        } else if *peer == self.hb {
            "hb"
        } else {
            panic!("a frame to a peer that is no hub of M's")
        }
    }

    /// The record's name of the heartbeat in the `Top` file, or "none".
    fn saved(&self) -> &'static str {
        let file = &self.host.files[&FileId::Top];
        let holds = |name: &str| {
            let bytes = self.object(name, "heartbeat");
            file.windows(bytes.len()).any(|w| w == bytes)
        };
        let found: Vec<&'static str> = HEARTBEATS[..7]
            .iter()
            .copied()
            .filter(|name| holds(name))
            .collect();
        assert!(found.len() <= 1, "one saved heartbeat: {found:?}");
        found.first().copied().unwrap_or("none")
    }

    /// One step of a trace: its event at its second, the lines it writes, and what the
    /// node shows after it against the step.
    fn step(&mut self, name: &str, step: &Json) {
        let at = tenths(step.get("t"));
        let lines: Vec<&str> = step.get("lines").list().iter().map(Json::text).collect();
        let now = self.host.ms / 1000 - self.zero;
        assert!(at / 10 >= now, "{name}: the steps are in order");
        self.host.tick(at / 10 - now);
        let before = self.host.node.counts();
        let sent = self.host.sent.len();
        let mut wrote = vec![lines[0].to_string()];
        // The slot's 150 seconds are over: it was emptied before this event.
        let live = self.host.node.heartbeat_kept();
        if let Some(kept) = self.kept.take_if(|_| live.is_none()) {
            wrote.push(format!("> EMPTIED M {kept}"));
        }
        let words: Vec<&str> = lines[0].split(' ').collect();
        match (words[0], words[1]) {
            ("RESTART", "M") => {
                self.host.land();
                self.host.crash();
                self.sessions();
                self.host.sent.clear();
                if let Some(kept) = self.kept.take() {
                    assert_eq!(self.host.node.heartbeat_kept(), None, "{name}: a restart");
                    wrote.push(format!("> EMPTIED M {kept}"));
                }
            }
            ("GIVE", "M") if lines[0].ends_with(" (from ha)") => {
                let what = words[2];
                let bytes = self.object(what, "heartbeat");
                self.host.frame(self.ha, 10, HEARTBEAT, &bytes);
                let after = self.host.node.counts();
                let now_kept = self.host.node.heartbeat_kept();
                if after.heartbeats_accepted > before.heartbeats_accepted {
                    wrote.push(format!("> ACCEPT M {what}"));
                } else if now_kept.is_some() && now_kept != live {
                    // It took the slot: from nothing, or from one with a lower `issued`.
                    if let Some(kept) = self.kept.replace(what.to_string()) {
                        wrote.push(format!("> EMPTIED M {kept}"));
                    }
                    wrote.push(format!("> KEEP M {what}"));
                } else {
                    assert!(
                        after.heartbeats_refused > before.heartbeats_refused,
                        "{name}: {what} was neither accepted, kept nor refused"
                    );
                    wrote.push(format!("> REFUSE M {what}"));
                }
            }
            ("GIVE", "M") => {
                let what = words[2];
                let bytes = self.object(what, "signed_entry");
                self.host.frame(self.ha, 10, ENTRY, &bytes);
                let after = self.host.node.counts();
                assert!(
                    after.entries_applied > before.entries_applied,
                    "{name}: {what} is applied"
                );
                wrote.push(format!("> APPLY M {what}"));
                // The kept heartbeat, judged again.
                if let Some(kept) = self.kept.clone() {
                    if after.heartbeats_accepted > before.heartbeats_accepted {
                        wrote.push(format!("> ACCEPT M {kept}"));
                        self.kept = None;
                    } else if self.host.node.heartbeat_kept().is_some() {
                        wrote.push(format!("> KEEP M {kept}"));
                    } else {
                        wrote.push(format!("> DROP M {kept}"));
                        self.kept = None;
                    }
                }
            }
            other => panic!("{name}: no event {other:?}"),
        }
        assert_eq!(
            wrote,
            lines,
            "{name}: the lines of the step at {} s",
            at as f64 / 10.0
        );
        // What the step sent.
        let mut heads = Vec::new();
        for (to, ctype, body) in &self.host.sent[sent.min(self.host.sent.len())..] {
            match *ctype {
                GET_ENTRIES => {
                    let frame = Frame::decode(GET_ENTRIES, body).expect("a GET_ENTRIES");
                    self.asked.push((at, frame, *to));
                }
                HEAD => heads.push(self.hub(to)),
                _ => {}
            }
        }
        heads.sort_unstable();
        if heads == ["ha", "hb"] {
            self.heads.push(at);
        } else {
            assert!(
                heads.is_empty(),
                "{name}: a HEAD to one hub alone: {heads:?}"
            );
        }
        // What the node shows after the step.
        let (top, est) = self.host.node.time();
        assert_eq!(
            (top, est),
            (
                Some(step.get("top").number()),
                Some(step.get("est").number())
            ),
            "{name}: top and est after the step at {} s",
            at as f64 / 10.0
        );
        let kept = match step.get("kept") {
            Json::Null => None,
            name => Some(name.text().to_string()),
        };
        assert_eq!(self.kept, kept, "{name}: the heartbeat kept");
        assert_eq!(
            self.host.node.heartbeat_kept().is_some(),
            kept.is_some(),
            "{name}: whether the node keeps one"
        );
        let accepted = matches!(
            step.get("a heartbeat accepted since the start or the last re-root"),
            Json::Bool(true)
        );
        assert_eq!(
            accepted,
            matches!(step.get("direct lease holds"), Json::Bool(true)),
            "{name}: the record's two answers are one at every step"
        );
        assert_eq!(
            self.host.node.lease_holds(LEASE),
            accepted,
            "{name}: whether a lease holds after the step at {} s",
            at as f64 / 10.0
        );
        let saved = match step.get("saved heartbeat") {
            Json::Null => "none",
            name => name.text(),
        };
        assert_eq!(self.saved(), saved, "{name}: the heartbeat in the Top file");
        let behind = match step.get("roster sync").text() {
            "Behind" => true,
            "Synced" => false,
            other => panic!("{name}: no roster sync {other}"),
        };
        assert_eq!(
            self.host.node.behind_of().is_some(),
            behind,
            "{name}: whether M is Behind after the step at {} s",
            at as f64 / 10.0
        );
    }

    /// The whole case against its record: every step, then what it sent and its end.
    fn case(mut self, name: &str, case: &Json) {
        for step in case.get("trace").list() {
            self.step(name, step);
        }
        // `GET_ENTRIES` with no name: (tenths, from epoch, to whom).
        let mut asks: Vec<(u64, u64, Vec<&str>)> = Vec::new();
        let mut walks: Vec<(u64, String, &str)> = Vec::new();
        for (at, frame, to) in &self.asked {
            let Frame::GetEntries {
                from_epoch, want, ..
            } = frame
            else {
                panic!("{name}: not a GET_ENTRIES: {frame:?}");
            };
            if *want == [0; 32] {
                match asks.iter_mut().find(|a| (a.0, a.1) == (*at, *from_epoch)) {
                    Some(ask) => ask.2.push(self.hub(to)),
                    None => asks.push((*at, *from_epoch, vec![self.hub(to)])),
                }
            } else {
                walks.push((*at, json::hex(want), self.hub(to)));
            }
        }
        for ask in &mut asks {
            ask.2.sort_unstable();
        }
        let want_asks: Vec<(u64, u64, Vec<&str>)> = case
            .get("GET_ENTRIES sent (t, from epoch, to)")
            .list()
            .iter()
            .map(Json::list)
            .map(|row| {
                let mut to: Vec<&str> = row[2].list().iter().map(Json::text).collect();
                to.sort_unstable();
                (tenths(&row[0]), row[1].number(), to)
            })
            .collect();
        assert_eq!(asks, want_asks, "{name}: the GET_ENTRIES sent");
        let want_walks: Vec<(u64, String, &str)> = case
            .get("walks started (t, head, with)")
            .list()
            .iter()
            .map(Json::list)
            .map(|row| (tenths(&row[0]), row[1].text().to_string(), row[2].text()))
            .collect();
        assert_eq!(walks, want_walks, "{name}: the walks started");
        let want_heads: Vec<u64> = case
            .get("HEAD sent to every session on becoming Synced (t)")
            .list()
            .iter()
            .map(tenths)
            .collect();
        assert_eq!(self.heads, want_heads, "{name}: a HEAD to every session");
        let end = case.get("at the end");
        let log = self.host.node.machine().expect("a running node").log();
        let signer = &log.state().signer;
        let key = if signer == hybrid(0x24).public() {
            "K1"
        } else if signer == hybrid(0x25).public() {
            "K2"
        } else {
            panic!("{name}: an active signer key that is neither K1 nor K2")
        };
        assert_eq!(
            (
                self.host.node.time(),
                log.last_reroot_epoch(),
                log.head_epoch(),
                key,
                self.host.node.heartbeat_kept().is_some()
            ),
            (
                (Some(end.get("top").number()), Some(end.get("est").number())),
                end.get("time_epoch").number(),
                end.get("head epoch").number(),
                end.get("active signer key").text(),
                !matches!(end.get("kept"), Json::Null)
            ),
            "{name}: the end (top and est, the last re-root's epoch, the head's, the signer, the slot)"
        );
    }
}

/// CN179 (a) to (g) on the reference's record, every run of it. Each run is judged by
/// itself, and every run that differs from the record is named: one difference in one
/// run does not hide another run's.
#[test]
fn cn179_replayed_from_the_references_record() {
    let cases = Run::new().record.get("cases").clone();
    let mut runs: Vec<(String, Json)> = Vec::new();
    for name in ["(a)", "(b)", "(d)", "(e)", "(f)"] {
        runs.push((format!("CN179 {name}"), cases.get(name).clone()));
    }
    for (name, of) in [
        ("(c)", vec!["R at 150 s", "R at 151 s"]),
        (
            "(g)",
            vec![
                "B1 with one bit of its signature changed",
                "B1 with issued 9,000",
                "issued 9,060, a head M does not hold, epoch 5",
            ],
        ),
    ] {
        for run in of {
            runs.push((
                format!("CN179 {name}, {run}"),
                cases.get(name).get(run).clone(),
            ));
        }
    }
    assert_eq!(runs.len(), 10, "the record's ten runs");
    let mut differ = Vec::new();
    for (name, case) in &runs {
        let run = std::panic::catch_unwind(|| Run::new().case(name, case));
        if let Err(why) = run {
            let why = why
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| why.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_else(|| "a panic with no message".to_string());
            differ.push(format!("{name}: {why}"));
        }
    }
    assert!(
        differ.is_empty(),
        "{} of the record's 10 runs differ:\n{}",
        differ.len(),
        differ.join("\n")
    );
}

/// One record's 32-byte id by the name the record gives it.
fn id_of(record: &Json, name: &str) -> [u8; 32] {
    record
        .get("objects")
        .get(name)
        .get("entry_id")
        .bytes()
        .try_into()
        .expect("32 bytes")
}

/// CN180 on the reference's record: a machine frozen by a `FORK_PROOF` restarts, and a
/// re-root ends the freeze. M is alpha on the reference's CV2 chain at e5, with a
/// session with ha. After each step of the record this is compared with its status:
/// the head, whether M is frozen, the hash of its working state, its carried removals
/// (by the fixture's names) and the entries it keeps beside the chain; of the alarm,
/// that a frozen machine has raised the fork alarm in this run, and that a run started
/// after the re-root raises none. And the record's frames: the `FORK_PROOF` sent on, and
/// the `HEAD` (frozen) and the proof given to the new session; and what the record says
/// is saved at the freeze.
///
/// **Not compared:** the record's log lines (the reference's own grammar; what they say
/// is compared through the status and the frames), and the alarm's going at the step
/// that applies the re-root: the node raises alarms and, as it stands, says nothing
/// when one ends. That it is gone is compared after the restart that follows.
#[test]
fn cn180_replayed_from_the_references_record() {
    let record = json::vector("node/node-frozen-restart");
    assert!(record.get("rows").text().starts_with("CN180 "));
    let (machine, state) = on_chain(&record, 5, &[]);
    let me: PeerId = record
        .get("M")
        .get("peer_id")
        .bytes()
        .try_into()
        .expect("16 bytes");
    let ha: PeerId = record
        .get("ha (E5's hub)")
        .bytes()
        .try_into()
        .expect("16 bytes");
    assert_eq!(state.hubs.len(), 1, "E5's state has one hub");
    assert_eq!(state.hubs[0].peer_id, ha, "ha is E5's hub");
    let names = json::vector("tier1/cv2").get("peer_ids").clone();
    let peer_named =
        |name: &str| -> PeerId { names.get(name).bytes().try_into().expect("16 bytes") };
    assert_eq!(peer_named("alpha"), me, "M is alpha");
    let mut disk = BTreeMap::new();
    disk.insert(FileId::State, files::state(&P, &machine.saved()));
    let mut host = Host::new(Role::Member, me, disk);
    host.start();
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    host.session_up(ha, 10);
    host.sent.clear();
    host.alarms.clear();
    let zero = host.ms / 1000;
    let head_named = |name: &str| -> [u8; 32] {
        if name == "E5" {
            let ids = record.get("M's chain (E0 to E5 entry_ids)").list();
            ids[5].bytes().try_into().expect("32 bytes")
        } else {
            id_of(&record, name)
        }
    };
    let entry = |name: &str| record.get("objects").get(name).get("signed_entry").bytes();
    let proof = Frame::ForkProof(entry("F1"), entry("F2")).encode().1;
    // The frames of the two kinds the record lists, as (tenths, to, kind, body).
    let mut frames: Vec<(u64, PeerId, u8, Vec<u8>)> = Vec::new();
    let case = record.get("case");
    let steps = case.get("trace").list();
    assert_eq!(steps.len(), 6, "the record's six steps");
    // Whether the record's alarm showed after the step before.
    let mut alarm_before = false;
    for step in steps {
        let at = tenths(step.get("t"));
        let name = format!("CN180 at {} s", at / 10);
        let now = host.ms / 1000 - zero;
        host.tick(at / 10 - now);
        let sent = host.sent.len();
        let said_before = host.frozen.len();
        let applied = host.node.counts().entries_applied;
        let first = step.get("lines").list()[0].text();
        let mut restarted = false;
        match first {
            "DELIVER M FORK_PROOF F1 F2 (from ha)" => host.frame(ha, 10, FORK_PROOF, &proof),
            "RESTART M" => {
                host.land();
                host.alarms.clear();
                host.crash();
                host.sent.clear();
                restarted = true;
                assert!(host.ready.is_some(), "{name}: it starts: {:?}", host.alarms);
            }
            "SESSION M ha" => host.session_up(ha, 10),
            "GIVE M O" => {
                let not_kept = host.node.counts().entries_not_kept;
                host.frame(ha, 10, ENTRY, &entry("O"));
                // The record's reason: "not kept: 2 bodies already for that position".
                assert_eq!(
                    host.node.counts().entries_not_kept,
                    not_kept + 1,
                    "{name}: O is counted as not kept"
                );
                assert_eq!(
                    host.node.counts().entries_applied,
                    applied,
                    "{name}: O is not applied"
                );
                assert_eq!(
                    step.get("lines").list()[1].text(),
                    "> REFUSE M O",
                    "{name}: the record's line"
                );
            }
            "GIVE M RR" => {
                host.frame(ha, 10, ENTRY, &entry("RR"));
                assert_eq!(
                    host.node.counts().entries_applied,
                    applied + 1,
                    "{name}: RR is applied"
                );
            }
            other => panic!("{name}: no event {other:?}"),
        }
        let from = if restarted { 0 } else { sent };
        for (to, ctype, body) in &host.sent[from.min(host.sent.len())..] {
            if *ctype == HEAD || *ctype == FORK_PROOF {
                frames.push((at, *to, *ctype, body.clone()));
            }
        }
        let status = step.get("status");
        let log = host.node.machine().expect("a running node").log();
        assert_eq!(
            json::hex(&log.head()),
            json::hex(&head_named(status.get("head").text())),
            "{name}: its head"
        );
        let frozen = matches!(status.get("frozen"), Json::Bool(true));
        assert_eq!(
            log.frozen().is_some(),
            frozen,
            "{name}: whether it is frozen"
        );
        assert_eq!(
            json::hex(&log.state().hash(&P)),
            status.get("working state hash").text(),
            "{name}: the hash of its working state"
        );
        let saved = log.saved();
        let mut carried: Vec<String> = saved.carried.iter().map(|id| json::hex(&id[..])).collect();
        let mut want: Vec<String> = status
            .get("carried removals")
            .list()
            .iter()
            .map(|n| json::hex(&peer_named(n.text())))
            .collect();
        carried.sort();
        want.sort();
        assert_eq!(carried, want, "{name}: its carried removals");
        let mut kept: Vec<String> = saved
            .kept
            .iter()
            .map(|bytes| {
                let entry = SignedEntry::decode(bytes).expect("a kept entry");
                json::hex(&entry.body.entry_id(&P))
            })
            .collect();
        let mut want: Vec<String> = status
            .get("kept beside the chain")
            .list()
            .iter()
            .map(|n| json::hex(&id_of(&record, n.text())))
            .collect();
        kept.sort();
        want.sort();
        assert_eq!(kept, want, "{name}: the entries kept beside the chain");
        // The alarm: a frozen machine has raised the fork alarm in this run; a run
        // started when it is not frozen raises none.
        let alarmed = host.alarms.iter().any(|a| a.contains("fork"));
        let alarm = !matches!(status.get("alarm"), Json::Null);
        assert_eq!(alarm, frozen, "{name}: the record's alarm is its freeze's");
        if frozen {
            assert!(
                alarmed,
                "{name}: frozen, it has raised the fork alarm in this run"
            );
        } else if restarted {
            assert!(
                !alarmed,
                "{name}: started unfrozen, it raises no fork alarm"
            );
        }
        // The alarm as the node says it (`Effect::Frozen`, control draft 125): it shows
        // from the step that freezes the machine, is said again by a start that finds the
        // freeze saved, and goes in the very step whose re-root ends the freeze (step 4),
        // not later. A step that changes nothing says nothing.
        let said: Vec<bool> = host.frozen[said_before..].to_vec();
        let expect: Vec<bool> = if alarm != alarm_before || (restarted && alarm) {
            vec![alarm]
        } else {
            Vec::new()
        };
        assert_eq!(
            said, expect,
            "{name}: what the node says of its freeze in this step"
        );
        alarm_before = alarm;
        if at == 0 {
            // What the record says is saved at the freeze.
            let at_freeze = case.get("saved at the freeze");
            assert_eq!(at_freeze.get("freeze").get("B").text(), "E5");
            assert_eq!(saved.frozen, Some(head_named("E5")), "{name}: frozen on E5");
            let mut proof_ids: Vec<String> = at_freeze
                .get("freeze")
                .get("proof")
                .list()
                .iter()
                .map(|n| json::hex(&id_of(&record, n.text())))
                .collect();
            proof_ids.sort();
            assert_eq!(
                kept, proof_ids,
                "{name}: the proof is saved with the freeze"
            );
        }
    }
    // The frames: FORK_PROOF and HEAD, in order.
    let got: Vec<(u64, &str, String)> = frames
        .iter()
        .map(|(at, to, ctype, body)| {
            assert_eq!(*to, ha, "CN180: every frame goes to ha");
            let what = match Frame::decode(*ctype, body).expect("a frame") {
                Frame::ForkProof(one, two) => {
                    let id = |bytes: &[u8]| {
                        let entry = SignedEntry::decode(bytes).expect("a half");
                        json::hex(&entry.body.entry_id(&P))
                    };
                    format!("{} {}", id(&one), id(&two))
                }
                Frame::Head {
                    epoch,
                    head,
                    frozen,
                    ..
                } => format!("{epoch} {} frozen={}", json::hex(&head), u8::from(frozen)),
                other => panic!("CN180: {other:?}"),
            };
            (
                *at / 10,
                if *ctype == HEAD { "HEAD" } else { "FORK_PROOF" },
                what,
            )
        })
        .collect();
    let want: Vec<(u64, &str, String)> = case
        .get("frames sent (t, to, frame, args)")
        .list()
        .iter()
        .map(Json::list)
        .map(|row| {
            assert_eq!(row[1].text(), "ha");
            let args: Vec<&str> = row[3].list().iter().map(Json::text).collect();
            let what = match row[2].text() {
                "FORK_PROOF" => format!(
                    "{} {}",
                    json::hex(&id_of(&record, args[0])),
                    json::hex(&id_of(&record, args[1]))
                ),
                "HEAD" => format!(
                    "{} {} {}",
                    args[0],
                    json::hex(&head_named(args[1])),
                    args[2]
                ),
                other => panic!("CN180: no frame {other}"),
            };
            (
                row[0].number(),
                if row[2].text() == "HEAD" {
                    "HEAD"
                } else {
                    "FORK_PROOF"
                },
                what,
            )
        })
        .collect();
    assert_eq!(got, want, "CN180: the HEADs and FORK_PROOFs sent");
}

/// CN181 on the reference's record: a re-root below the epoch a machine was shown
/// leaves it Behind. M is CN179's M (CV2 to e4, then CN179's E5), with a session with
/// each hub. After each step: the head's epoch and whether M is Behind. Of the case:
/// the `GET_ENTRIES` sent (after which step, from which epoch, to whom), the entries
/// passed on, and the instants at which a `HEAD` went to every session.
///
/// **Two things the record does not state, and how they are taken here.** The `HEAD` is
/// given by its epoch and its head; a `HEAD` frame also carries the sender's last
/// re-root, its `est` and `top` and whether it is frozen. They are sent as entry 0's id,
/// zero, zero and not frozen. And an ask is counted for the step it follows: this node
/// asks again at its next second, not in the step that applied the re-root, and one ask
/// sent again (control §8's retries, which the record does not model) counts once.
#[test]
fn cn181_replayed_from_the_references_record() {
    let record = json::vector("node/node-reroot-below-shown");
    assert!(record.get("rows").text().starts_with("CN181 "));
    let e5 = json::vector("node/node-heartbeat-before-entry")
        .get("objects")
        .get("E5")
        .get("signed_entry")
        .bytes();
    let (machine, state) = on_chain(&record, 4, &[e5]);
    let (ha, hb) = two_hubs(&record, &state);
    let me = a_member(&state);
    let mut disk = BTreeMap::new();
    disk.insert(FileId::State, files::state(&P, &machine.saved()));
    let mut host = Host::new(Role::Member, me, disk);
    host.start();
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    host.session_up(ha, 10);
    host.session_up(hb, 11);
    host.sent.clear();
    let zero = host.ms / 1000;
    let hub = |peer: &PeerId| if *peer == ha { "ha" } else { "hb" };
    let entry = |name: &str| record.get("objects").get(name).get("signed_entry").bytes();
    let case = record.get("case");
    let steps = case.get("trace").list();
    // What M sends, each with the second of the step it follows.
    let mut asks: Vec<(u64, u64, Vec<&str>)> = Vec::new();
    let mut passed: Vec<(u64, String, Vec<&str>)> = Vec::new();
    let mut heads: Vec<u64> = Vec::new();
    let mut head_frames: Vec<(u64, &str, String)> = Vec::new();
    // Each `GET_ENTRIES` by name: when, for which entry, to whom.
    let mut named: Vec<(u64, String, &str, String)> = Vec::new();
    let mut seen = 0;
    let mut after: Option<u64> = None;
    // The record states its HEAD frames whole. Each body is its stated fields by this
    // crate's own encoding, before any is used.
    let stated = case
        .get("HEAD frames (body: epoch, head, reroot, est, top, frozen)")
        .list();
    for frame in stated {
        let (ctype, body) = Frame::Head {
            epoch: frame.get("epoch").number(),
            head: id_of(&record, frame.get("head").text()),
            reroot: id_of(&record, frame.get("reroot").text()),
            est: frame.get("est").number(),
            top: frame.get("top").number(),
            frozen: frame.get("frozen").number() != 0,
        }
        .encode();
        assert_eq!(
            (ctype, json::hex(&body)),
            (HEAD, frame.get("body").text().to_string()),
            "CN181: a stated HEAD frame is its stated fields"
        );
    }
    let from_ha = stated
        .iter()
        .find(|f| f.get("from").text() == "ha" && f.get("t").number() == 0)
        .expect("the hub's HEAD at 0 s")
        .get("body")
        .bytes();
    let mut collect = |host: &Host, seen: &mut usize, at: u64| {
        let mut head_to = Vec::new();
        for (to, ctype, body) in &host.sent[*seen..] {
            match *ctype {
                GET_ENTRIES => {
                    let Ok(Frame::GetEntries {
                        from_epoch, want, ..
                    }) = Frame::decode(GET_ENTRIES, body)
                    else {
                        panic!("CN181: not a GET_ENTRIES");
                    };
                    if want != [0; 32] {
                        named.push((at, json::hex(&want), hub(to), json::hex(body)));
                        continue;
                    }
                    match asks.iter_mut().find(|a| (a.0, a.1) == (at, from_epoch)) {
                        Some(ask) if ask.2.contains(&hub(to)) => {}
                        Some(ask) => ask.2.push(hub(to)),
                        None => asks.push((at, from_epoch, vec![hub(to)])),
                    }
                }
                ENTRY => {
                    let e = SignedEntry::decode(body).expect("an entry passed on");
                    let id = json::hex(&e.body.entry_id(&P));
                    match passed.iter_mut().find(|p| (p.0, &p.1) == (at, &id)) {
                        Some(p) => p.2.push(hub(to)),
                        None => passed.push((at, id, vec![hub(to)])),
                    }
                }
                HEAD => {
                    head_to.push(hub(to));
                    head_frames.push((at, hub(to), json::hex(body)));
                }
                _ => {}
            }
        }
        *seen = host.sent.len();
        head_to.sort_unstable();
        if head_to == ["ha", "hb"] {
            heads.push(at);
        } else {
            assert!(head_to.is_empty(), "CN181: a HEAD to one hub alone");
        }
    };
    for step in steps {
        // The record's instants are tenths of a second, all inside one second: they
        // order the events and no second passes between them.
        let at = tenths(step.get("t"));
        // What was sent since the last event, the ticks up to now included, follows it.
        let now = host.ms / 1000 - zero;
        host.tick(at / 10 - now);
        if let Some(last) = after {
            collect(&host, &mut seen, last);
        }
        let line = step.get("lines").list()[0].text();
        let name = format!("CN181, {line}");
        match line {
            "HEAD M 8 E8 (from ha)" => host.frame(ha, 10, HEAD, &from_ha),
            "GIVE M R (from ha, in answer)" => host.frame(ha, 10, ENTRY, &entry("R")),
            "GIVE M E7 (from ha, in answer)" => host.frame(ha, 10, ENTRY, &entry("E7")),
            "GIVE M E8 (from ha, in answer)" => host.frame(ha, 10, ENTRY, &entry("E8")),
            other => panic!("no event {other:?}"),
        }
        collect(&host, &mut seen, at);
        after = Some(at);
        let log = host.node.machine().expect("a running node").log();
        assert_eq!(
            log.head_epoch(),
            step.get("head epoch").number(),
            "{name}: the head's epoch"
        );
        assert_eq!(
            host.node.behind_of().is_some(),
            step.get("roster sync").text() == "Behind",
            "{name}: whether M is Behind"
        );
    }
    for ask in &mut asks {
        ask.2.sort_unstable();
    }
    let want: Vec<(u64, u64, Vec<&str>)> = case
        .get("GET_ENTRIES sent (t, from epoch, to)")
        .list()
        .iter()
        .map(Json::list)
        .map(|row| {
            let mut to: Vec<&str> = row[2].list().iter().map(Json::text).collect();
            to.sort_unstable();
            (tenths(&row[0]), row[1].number(), to)
        })
        .collect();
    assert_eq!(asks, want, "CN181: the GET_ENTRIES sent");
    let want: Vec<(u64, String, Vec<&str>)> = case
        .get("passed on (t, entry, to)")
        .list()
        .iter()
        .map(Json::list)
        .map(|row| {
            (
                tenths(&row[0]),
                json::hex(&id_of(&record, row[1].text())),
                row[2].list().iter().map(Json::text).collect(),
            )
        })
        .collect();
    assert_eq!(passed, want, "CN181: the entries passed on");
    let want: Vec<u64> = case
        .get("HEAD sent to every session on becoming Synced (t)")
        .list()
        .iter()
        .map(tenths)
        .collect();
    assert_eq!(heads, want, "CN181: a HEAD to every session");
    // The asks by name, as the record lists them (control §8.1: the hub's `HEAD` names
    // R as its last re-root, which M does not hold): when, for which entry, to whom, and
    // the frame's body byte for byte. Every one M sent, with none left out: R comes
    // before the ask's resend, so there is one.
    let want: Vec<(u64, String, &str, String)> = case
        .get("GET_ENTRIES by name sent (t, want, to, body: from_epoch, count, want)")
        .list()
        .iter()
        .map(Json::list)
        .map(|row| {
            (
                tenths(&row[0]),
                json::hex(&id_of(&record, row[1].text())),
                row[2].text(),
                row[3].text().to_string(),
            )
        })
        .collect();
    assert_eq!(named, want, "CN181: the asks by name, whole");
    // Every HEAD M sent, whole: the record's frames from M, byte for byte.
    let mut want: Vec<(u64, &str, String)> = Vec::new();
    for frame in stated.iter().filter(|f| f.get("from").text() == "M") {
        for to in frame.get("to").list() {
            want.push((
                tenths(frame.get("t")),
                to.text(),
                frame.get("body").text().to_string(),
            ));
        }
    }
    want.sort();
    head_frames.sort();
    assert_eq!(head_frames, want, "CN181: the HEAD frames M sent, whole");
}

/// CN179's E5, which the later records build on and do not repeat: its bytes.
fn cn179_e5() -> Vec<u8> {
    json::vector("node/node-heartbeat-before-entry")
        .get("objects")
        .get("E5")
        .get("signed_entry")
        .bytes()
}

/// CN183 on the reference's record: a signature made under a tool's label (it begins
/// `"k5net "`) is no object's. Each of the four objects is given to a fresh M (CN179's
/// world, `top` 9,000): the heartbeat whose signature K1 made under the tool's label is
/// refused and the same bytes signed under the spec's label are accepted; the entry
/// co-signed under the tool's label is refused and the same entry co-signed under the
/// spec's is applied. And the record's own statement of each signature: it verifies
/// under the tool's label and not under the spec's.
#[test]
fn cn183_replayed_from_the_references_record() {
    let record = json::vector("node/node-tool-label");
    assert!(record.get("rows").text().starts_with("CN183 "));
    let label = record.get("tool label").text().as_bytes().to_vec();
    assert!(
        label.starts_with(b"k5net "),
        "the tool's label begins \"k5net \""
    );
    let k1 = hybrid(0x24).public().clone();
    let object = |name: &str| record.get("objects").get(name).bytes();
    let cases = record.get("cases");
    // (a) the heartbeat.
    let signed = object("the heartbeat's 86 signed bytes");
    let a = cases.get("(a) the heartbeat");
    for (case, name, spec_label) in [
        (
            "signed under \"k5net tool\"",
            "Bt (signed under \"k5net tool\")",
            false,
        ),
        (
            "the same bytes signed under \"k5r heartbeat\" (beside it)",
            "Bs (signed under \"k5r heartbeat\")",
            true,
        ),
    ] {
        let bytes = object(name);
        assert_eq!(
            bytes[..86],
            signed[..],
            "CN183 (a): the 86 signed bytes are the record's"
        );
        let sig: [u8; 3373] = bytes[86..].try_into().expect("a hybrid signature");
        assert_eq!(
            (
                hybrid_verify(&k1, &label, &signed, &sig).is_ok(),
                hybrid_verify(&k1, b"k5r heartbeat", &signed, &sig).is_ok()
            ),
            (!spec_label, spec_label),
            "CN183 (a), {case}: which label its signature verifies under"
        );
        let mut run = Run::new();
        let before = run.host.node.counts();
        run.host.frame(run.ha, 10, HEARTBEAT, &bytes);
        let after = run.host.node.counts();
        let want = a.get(case);
        let accepted = want.get("lines").list()[1].text().starts_with("> ACCEPT ");
        assert_eq!(accepted, spec_label, "CN183 (a), {case}: the record's line");
        assert_eq!(
            (
                after.heartbeats_accepted - before.heartbeats_accepted,
                after.heartbeats_refused - before.heartbeats_refused
            ),
            (u64::from(accepted), u64::from(!accepted)),
            "CN183 (a), {case}: accepted or refused"
        );
        assert_eq!(
            run.host.node.time().0,
            Some(want.get("top").number()),
            "CN183 (a), {case}: top"
        );
        assert_eq!(
            run.host.node.heartbeat_kept(),
            None,
            "CN183 (a), {case}: not kept"
        );
    }
    let said = a.get("the label is part of what is signed");
    assert!(
        matches!(said.get("verifies under \"k5net tool\""), Json::Bool(true))
            && matches!(
                said.get("verifies under \"k5r heartbeat\""),
                Json::Bool(false)
            ),
        "CN183 (a): the record's own statement"
    );
    // (b) the entry.
    let cosigned = object("the entry's co-signed object");
    let b = cases.get("(b) the entry");
    for (case, name, spec_label) in [
        (
            "co-signed under \"k5net tool\"",
            "Et (co-signed under \"k5net tool\")",
            false,
        ),
        (
            "the same entry co-signed under \"k5r cosign\" (CN179's E6, beside it)",
            "Es (CN179's E6)",
            true,
        ),
    ] {
        let bytes = object(name);
        let entry = SignedEntry::decode(&bytes).expect("an entry");
        assert_eq!(
            json::hex(&entry.cosign_object()),
            json::hex(&cosigned),
            "CN183 (b): the co-signed object is the record's"
        );
        let sig = entry.cosign.as_ref().expect("a co-signature");
        assert_eq!(
            (
                hybrid_verify(&k1, &label, &cosigned, sig).is_ok(),
                hybrid_verify(&k1, b"k5r cosign", &cosigned, sig).is_ok()
            ),
            (!spec_label, spec_label),
            "CN183 (b), {case}: which label its co-signature verifies under"
        );
        let mut run = Run::new();
        let before = run.host.node.counts();
        run.host.frame(run.ha, 10, ENTRY, &bytes);
        let after = run.host.node.counts();
        let want = b.get(case);
        let applied = want.get("lines").list()[1].text().starts_with("> APPLY ");
        assert_eq!(applied, spec_label, "CN183 (b), {case}: the record's line");
        assert_eq!(
            (
                after.entries_applied - before.entries_applied,
                after.entries_refused - before.entries_refused
            ),
            (u64::from(applied), u64::from(!applied)),
            "CN183 (b), {case}: applied or refused"
        );
        let log = run.host.node.machine().expect("a running node").log();
        assert_eq!(
            (log.head_epoch(), run.host.node.time().0),
            (
                want.get("head epoch").number(),
                Some(want.get("top").number())
            ),
            "CN183 (b), {case}: the head's epoch and top"
        );
    }
    let said = b.get("the label is part of what is signed");
    assert!(
        matches!(said.get("verifies under \"k5net tool\""), Json::Bool(true))
            && matches!(said.get("verifies under \"k5r cosign\""), Json::Bool(false)),
        "CN183 (b): the record's own statement"
    );
}

/// CN182's last sentence on the reference's record: every machine accepts a switch
/// whether or not it removes the old signer's machine (§4.3 judges neither by §5.3's
/// rule). M is on the record's chain (CV2 to e4, CN179's E5, then E6N, which adds the
/// spare N). RS- (S removed) and RS+ (S kept) are each given to a fresh M: applied; the
/// head's epoch, the active signer key and its generation, whether S is a member and
/// whether it is in the removed list, that N is a member, and the state's hash are the
/// record's.
///
/// The row's first half (the state an admin tool builds, and its warning) is the tool's
/// and is not here; the record says the same.
#[test]
fn cn182_replayed_from_the_references_record() {
    let record = json::vector("node/node-switch-old-signer");
    assert!(record.get("rows").text().starts_with("CN182"));
    let object = |name: &str| record.get("objects").get(name);
    let s: PeerId = record
        .get("S (CV2's member signer, role 5) peer_id")
        .bytes()
        .try_into()
        .expect("16 bytes");
    // N's peer_id, from the device seed the record gives.
    let n_seed = record
        .get("N (the README's member spare, role 5)")
        .get("device seed (32 bytes)")
        .bytes();
    assert!(n_seed.iter().all(|b| *b == 0x7a), "N's device seed is 7a…");
    let n = peer_id(&P, hybrid(0x7a).public());
    for (case, name) in [("RS- (S removed)", "RS-"), ("RS+ (S kept)", "RS+")] {
        let (machine, state) = on_chain(&record, 4, &[cn179_e5(), object("E6N").bytes()]);
        assert!(
            state.members.iter().any(|m| m.peer_id == s && m.role == 5)
                && state.members.iter().any(|m| m.peer_id == n && m.role == 5),
            "CN182: the head lists S and N, each of role 5"
        );
        let me = a_member(&state);
        let ha = state.hubs[0].peer_id;
        let mut disk = BTreeMap::new();
        disk.insert(FileId::State, files::state(&P, &machine.saved()));
        let mut host = Host::new(Role::Member, me, disk);
        host.start();
        assert!(host.ready.is_some(), "{:?}", host.alarms);
        host.session_up(ha, 10);
        let applied = host.node.counts().entries_applied;
        host.frame(ha, 10, ENTRY, &object(name).get("signed entry").bytes());
        let want = record.get("cases").get(case);
        assert_eq!(
            want.get("lines").list()[1].text(),
            format!("> APPLY M {name}")
        );
        assert_eq!(
            host.node.counts().entries_applied,
            applied + 1,
            "CN182, {case}: applied"
        );
        let log = host.node.machine().expect("a running node").log();
        let state = log.state();
        let key = if state.signer == *hybrid(0x25).public() {
            "K2"
        } else {
            "another"
        };
        let flag = |name: &str| matches!(want.get(name), Json::Bool(true));
        assert_eq!(
            (
                log.head_epoch(),
                key,
                u64::from(state.signer_gen),
                state.members.iter().any(|m| m.peer_id == s),
                state.removed.contains(&s),
                state.members.iter().any(|m| m.peer_id == n),
            ),
            (
                want.get("head epoch").number(),
                want.get("active signer key").text(),
                want.get("signer_gen").number(),
                flag("S is a member"),
                flag("S is in the removed list"),
                flag("N is a member"),
            ),
            "CN182, {case}: the state after it"
        );
        assert!(flag("its state hash is the re-root's"));
        assert_eq!(
            json::hex(&state.hash(&P)),
            object(name).get("state_hash").text(),
            "CN182, {case}: its state hash is the re-root's"
        );
    }
}

/// The heartbeats of the CN185 record, by its names.
const SLOT_BEATS: [&str; 5] = ["H0", "B'", "F", "B'3", "V"];

/// One run of CN185: CN179's M (on E5, `top` 9,000 by H0, a session with each hub),
/// followed through a trace with both slots.
struct Slots {
    record: Json,
    host: Host,
    ha: PeerId,
    hb: PeerId,
    /// P, the member that is no hub of M's list, where the run opens a session with it.
    p: Option<PeerId>,
    zero: u64,
    /// The record's name of the heartbeat in each slot, as this run follows the node.
    first: Option<String>,
    second: Option<String>,
    asked: Vec<(u64, Frame, PeerId)>,
    heads: Vec<u64>,
}

impl Slots {
    /// M as CN185's cases start. The record says it is CN179's world: its chain, its
    /// hubs and its H0 are compared with the CN179 record's, which this M is built from.
    fn new(case: &Json) -> Slots {
        let record = json::vector("node/node-heartbeat-second-slot");
        assert!(record.get("rows").text().starts_with("CN185 "));
        let run = Run::new();
        let ids = |r: &Json| -> Vec<String> {
            r.get("M's chain (E0 to E5 entry_ids)")
                .list()
                .iter()
                .map(|id| id.text().to_string())
                .collect()
        };
        assert_eq!(ids(&record), ids(&run.record), "CN185's chain is CN179's");
        let hubs = record.get("M's hubs (E5's state)");
        assert_eq!(
            (hubs.get("ha").bytes(), hubs.get("hb").bytes()),
            (run.ha.to_vec(), run.hb.to_vec()),
            "CN185's hubs are CN179's"
        );
        assert_eq!(
            record.get("objects").get("H0").get("heartbeat").bytes(),
            run.object("H0", "heartbeat"),
            "CN185's H0 is CN179's"
        );
        let Run {
            mut host,
            ha,
            hb,
            zero,
            ..
        } = run;
        // P: a peer M admits that is no hub of its list (the node keeps no session with a
        // peer it does not admit). A session with it only in a run that gives something
        // from it.
        let from_p = case.get("trace").list().iter().any(|step| {
            step.get("lines")
                .list()
                .iter()
                .any(|l| l.text().ends_with(" (from P)"))
        });
        let p = from_p.then(|| {
            let p = host
                .admits
                .keys()
                .copied()
                .find(|id| *id != ha && *id != hb)
                .expect("a peer M admits that is no hub");
            host.session_up(p, 12);
            host.sent.clear();
            p
        });
        Slots {
            record,
            host,
            ha,
            hb,
            p,
            zero,
            first: None,
            second: None,
            asked: Vec::new(),
            heads: Vec::new(),
        }
    }

    fn beat(&self, name: &str) -> Vec<u8> {
        self.record
            .get("objects")
            .get(name)
            .get("heartbeat")
            .bytes()
    }

    fn who(&self, peer: &PeerId) -> &'static str {
        if *peer == self.ha {
            "ha"
        } else if *peer == self.hb {
            "hb"
        } else if Some(*peer) == self.p {
            "P"
        } else {
            panic!("a frame to a peer M holds no session with")
        }
    }

    /// Everyone M holds a session with, by the record's names, sorted.
    fn sessions(&self) -> Vec<&'static str> {
        let mut all = vec!["ha", "hb"];
        if self.p.is_some() {
            all.insert(0, "P");
        }
        all
    }

    /// The record's name of the heartbeat in the `Top` file, or "none".
    fn saved(&self) -> &'static str {
        let file = &self.host.files[&FileId::Top];
        let found: Vec<&'static str> = SLOT_BEATS
            .iter()
            .copied()
            .filter(|name| {
                let bytes = self.beat(name);
                file.windows(bytes.len()).any(|w| w == bytes)
            })
            .collect();
        assert!(found.len() <= 1, "one saved heartbeat: {found:?}");
        found.first().copied().unwrap_or("none")
    }

    /// The record's name of the heartbeat the node holds in its second slot, by its
    /// bytes.
    fn second_now(&self) -> Option<&'static str> {
        let kept = self.host.node.heartbeat_kept_unverified_bytes()?;
        let found: Vec<&'static str> = SLOT_BEATS
            .iter()
            .copied()
            .filter(|name| self.beat(name) == kept)
            .collect();
        assert_eq!(found.len(), 1, "the second slot holds one of the record's");
        Some(found[0])
    }

    fn step(&mut self, name: &str, step: &Json) {
        let at = tenths(step.get("t"));
        let lines: Vec<&str> = step.get("lines").list().iter().map(Json::text).collect();
        let now = self.host.ms / 1000 - self.zero;
        assert!(at / 10 >= now, "{name}: the steps are in order");
        self.host.tick(at / 10 - now);
        let before = self.host.node.counts();
        let sent = self.host.sent.len();
        let mut wrote = vec![lines[0].to_string()];
        // A slot's 150 seconds are over: it was emptied before this event.
        if self.host.node.heartbeat_kept().is_none()
            && let Some(kept) = self.first.take()
        {
            wrote.push(format!("> EMPTIED M {kept}"));
        }
        if self.second_now().is_none()
            && let Some(kept) = self.second.take()
        {
            wrote.push(format!("> EMPTIED2 M {kept}"));
        }
        let words: Vec<&str> = lines[0].split(' ').collect();
        let from_p = lines[0].ends_with(" (from P)");
        match (words[0], words[1]) {
            ("RESTART", "M") => {
                self.host.land();
                self.host.crash();
                assert!(self.host.ready.is_some(), "{:?}", self.host.alarms);
                self.host.session_up(self.ha, 10);
                self.host.session_up(self.hb, 11);
                if let Some(p) = self.p {
                    self.host.session_up(p, 12);
                }
                self.host.sent.clear();
                if let Some(kept) = self.first.take() {
                    assert_eq!(self.host.node.heartbeat_kept(), None, "{name}: a restart");
                    wrote.push(format!("> EMPTIED M {kept}"));
                }
                if let Some(kept) = self.second.take() {
                    assert_eq!(self.second_now(), None, "{name}: a restart");
                    wrote.push(format!("> EMPTIED2 M {kept}"));
                }
            }
            ("GIVE", "M") if from_p || lines[0].ends_with(" (from ha)") => {
                let what = words[2];
                let bytes = self.beat(what);
                let (peer, session) = if from_p {
                    (self.p.expect("a session with P"), 12)
                } else {
                    (self.ha, 10)
                };
                let first_before = self.host.node.heartbeat_kept();
                let second_before = self
                    .host
                    .node
                    .heartbeat_kept_unverified_bytes()
                    .map(<[u8]>::to_vec);
                self.host.frame(peer, session, HEARTBEAT, &bytes);
                let after = self.host.node.counts();
                let first_now = self.host.node.heartbeat_kept();
                let second_now = self
                    .host
                    .node
                    .heartbeat_kept_unverified_bytes()
                    .map(<[u8]>::to_vec);
                if after.heartbeats_accepted > before.heartbeats_accepted {
                    wrote.push(format!("> ACCEPT M {what}"));
                } else if first_now.is_some() && first_now != first_before {
                    if let Some(kept) = self.first.replace(what.to_string()) {
                        wrote.push(format!("> EMPTIED M {kept}"));
                    }
                    wrote.push(format!("> KEEP M {what}"));
                } else if second_now.as_deref() == Some(&bytes[..]) && second_now != second_before {
                    // It took the second slot: from nothing, or from the one before it.
                    if let Some(kept) = self.second.replace(what.to_string()) {
                        wrote.push(format!("> EMPTIED2 M {kept}"));
                    }
                    wrote.push(format!("> KEEP2 M {what}"));
                } else {
                    assert!(
                        after.heartbeats_refused > before.heartbeats_refused,
                        "{name}: {what} was neither accepted, kept nor refused: {before:?} then {after:?}"
                    );
                    wrote.push(format!("> REFUSE M {what}"));
                }
            }
            ("GIVE", "M") => {
                let what = words[2];
                let bytes = self
                    .record
                    .get("objects")
                    .get(what)
                    .get("signed_entry")
                    .bytes();
                self.host.frame(self.ha, 10, ENTRY, &bytes);
                let after = self.host.node.counts();
                assert!(
                    after.entries_applied > before.entries_applied,
                    "{name}: {what} is applied"
                );
                wrote.push(format!("> APPLY M {what}"));
                // What the slots held, judged: the first slot again at every entry, the
                // second once, at a re-root. An accepted heartbeat is the one whose slot
                // is now empty.
                let mut accepted = after.heartbeats_accepted - before.heartbeats_accepted;
                let first_gone = self.first.is_some() && self.host.node.heartbeat_kept().is_none();
                let second_gone = self.second.is_some() && self.second_now().is_none();
                assert!(
                    !(first_gone && second_gone && accepted == 1),
                    "{name}: both slots emptied and one heartbeat accepted: the node does not show which"
                );
                if let Some(kept) = self.first.clone() {
                    if !first_gone {
                        wrote.push(format!("> KEEP M {kept}"));
                    } else {
                        if accepted > 0 {
                            accepted -= 1;
                            wrote.push(format!("> ACCEPT M {kept}"));
                        } else {
                            wrote.push(format!("> DROP M {kept}"));
                        }
                        self.first = None;
                    }
                }
                if second_gone {
                    let kept = self.second.take().expect("it held one");
                    if accepted > 0 {
                        accepted -= 1;
                        wrote.push(format!("> ACCEPT M {kept}"));
                    } else {
                        wrote.push(format!("> DROP M {kept}"));
                    }
                }
                assert_eq!(
                    accepted, 0,
                    "{name}: a heartbeat accepted that no slot held"
                );
            }
            other => panic!("{name}: no event {other:?}"),
        }
        assert_eq!(
            wrote,
            lines,
            "{name}: the lines of the step at {} s",
            at as f64 / 10.0
        );
        // What the step's event sent.
        let mut heads = Vec::new();
        for (to, ctype, body) in &self.host.sent[sent.min(self.host.sent.len())..] {
            match *ctype {
                GET_ENTRIES => {
                    let frame = Frame::decode(GET_ENTRIES, body).expect("a GET_ENTRIES");
                    self.asked.push((at, frame, *to));
                }
                HEAD => heads.push(self.who(to)),
                _ => {}
            }
        }
        heads.sort_unstable();
        if heads == self.sessions() {
            self.heads.push(at);
        } else {
            assert!(
                heads.is_empty(),
                "{name}: a HEAD to some sessions and not all: {heads:?}"
            );
        }
        // What the node shows after the step.
        let slot = |j: &Json| match j {
            Json::Null => None,
            name => Some(name.text().to_string()),
        };
        assert_eq!(
            self.host.node.time().0,
            Some(step.get("top").number()),
            "{name}: top after the step at {} s",
            at as f64 / 10.0
        );
        assert_eq!(
            (self.first.clone(), self.second.clone()),
            (slot(step.get("first slot")), slot(step.get("second slot"))),
            "{name}: the two slots after the step at {} s",
            at as f64 / 10.0
        );
        assert_eq!(
            (
                self.host.node.heartbeat_kept().is_some(),
                self.second_now().map(str::to_string)
            ),
            (self.first.is_some(), self.second.clone()),
            "{name}: what the node holds in its two slots"
        );
        let accepted = matches!(
            step.get("a heartbeat accepted since the start or the last re-root"),
            Json::Bool(true)
        );
        assert_eq!(
            accepted,
            matches!(step.get("direct lease holds"), Json::Bool(true)),
            "{name}: the record's two answers are one at every step"
        );
        assert_eq!(
            self.host.node.lease_holds(LEASE),
            accepted,
            "{name}: whether a lease holds after the step at {} s",
            at as f64 / 10.0
        );
        let saved = match step.get("saved heartbeat") {
            Json::Null => "none",
            name => name.text(),
        };
        assert_eq!(self.saved(), saved, "{name}: the heartbeat in the Top file");
    }

    /// The whole run against its record: every step, then what it sent and its end.
    fn case(mut self, name: &str, case: &Json) {
        for step in case.get("trace").list() {
            self.step(name, step);
        }
        let mut asks: Vec<(u64, u64, Vec<&str>)> = Vec::new();
        let mut walks: Vec<(u64, String, &str)> = Vec::new();
        for (at, frame, to) in &self.asked {
            let Frame::GetEntries {
                from_epoch, want, ..
            } = frame
            else {
                panic!("{name}: not a GET_ENTRIES: {frame:?}");
            };
            if *want == [0; 32] {
                match asks.iter_mut().find(|a| (a.0, a.1) == (*at, *from_epoch)) {
                    Some(ask) => ask.2.push(self.who(to)),
                    None => asks.push((*at, *from_epoch, vec![self.who(to)])),
                }
            } else {
                walks.push((*at, json::hex(want), self.who(to)));
            }
        }
        for ask in &mut asks {
            ask.2.sort_unstable();
        }
        let want_asks: Vec<(u64, u64, Vec<&str>)> = case
            .get("GET_ENTRIES sent (t, from epoch, to)")
            .list()
            .iter()
            .map(Json::list)
            .map(|row| {
                let mut to: Vec<&str> = row[2].list().iter().map(Json::text).collect();
                to.sort_unstable();
                (tenths(&row[0]), row[1].number(), to)
            })
            .collect();
        assert_eq!(asks, want_asks, "{name}: the GET_ENTRIES sent");
        let want_walks: Vec<(u64, String, &str)> = case
            .get("walks started (t, head, with)")
            .list()
            .iter()
            .map(Json::list)
            .map(|row| (tenths(&row[0]), row[1].text().to_string(), row[2].text()))
            .collect();
        assert_eq!(walks, want_walks, "{name}: the walks started");
        let want_heads: Vec<u64> = case
            .get("HEAD sent to every session on becoming Synced (t)")
            .list()
            .iter()
            .map(tenths)
            .collect();
        assert_eq!(self.heads, want_heads, "{name}: a HEAD to every session");
        let end = case.get("at the end");
        let slot = |j: &Json| match j {
            Json::Null => None,
            name => Some(name.text().to_string()),
        };
        let log = self.host.node.machine().expect("a running node").log();
        let signer = &log.state().signer;
        let key = if signer == hybrid(0x24).public() {
            "K1"
        } else if signer == hybrid(0x25).public() {
            "K2"
        } else {
            panic!("{name}: an active signer key that is neither K1 nor K2")
        };
        assert_eq!(
            (
                self.host.node.time(),
                log.last_reroot_epoch(),
                log.head_epoch(),
                key,
                self.first.clone(),
                self.second.clone()
            ),
            (
                (Some(end.get("top").number()), Some(end.get("est").number())),
                end.get("time_epoch").number(),
                end.get("head epoch").number(),
                end.get("active signer key").text(),
                slot(end.get("kept")),
                slot(end.get("second slot"))
            ),
            "{name}: the end (top and est, the last re-root's epoch, the head's, the signer, the two slots)"
        );
    }
}

/// CN185 (a) to (g) on the reference's record, every run of it, each judged by itself.
/// Every heartbeat and entry given is the record's own bytes. After each step: the
/// step's log lines, written from what the node shows (`KEEP2` and `EMPTIED2` for the
/// second slot, named by the bytes the node holds there; `ACCEPT` or `DROP` for a slot's
/// heartbeat judged at an entry, by which slot is empty after it); `top`; the name in
/// each slot; whether a lease holds; the heartbeat in the `Top` file. Of the whole run:
/// the `GET_ENTRIES` the events sent (when, from which epoch, to whom, P among them where
/// the run gives something from P), the walks, the instants of a `HEAD` to every
/// session, and the end.
///
/// **Not compared:** the record's two lists of which signatures were verified and which
/// heartbeats were dropped before that; the node does not show them. So "kept unverified"
/// is shown here only by (d) and (e): a heartbeat with a bad signature is kept, and
/// refused when it is judged.
#[test]
fn cn185_replayed_from_the_references_record() {
    let cases = json::vector("node/node-heartbeat-second-slot")
        .get("cases")
        .clone();
    let mut runs: Vec<(String, Json)> = Vec::new();
    for name in ["(a)", "(b)", "(c)", "(d)", "(g)"] {
        runs.push((format!("CN185 {name}"), cases.get(name).clone()));
    }
    for (name, of) in [
        ("(e)", ["B' then F", "F then B'"]),
        ("(f)", ["R' at 151 s", "a restart at 1 s"]),
    ] {
        for run in of {
            runs.push((
                format!("CN185 {name}, {run}"),
                cases.get(name).get(run).clone(),
            ));
        }
    }
    assert_eq!(runs.len(), 9, "the record's nine runs");
    let mut differ = Vec::new();
    for (name, case) in &runs {
        let run = std::panic::catch_unwind(|| Slots::new(case).case(name, case));
        if let Err(why) = run {
            let why = why
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| why.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_else(|| "a panic with no message".to_string());
            differ.push(format!("{name}: {why}"));
        }
    }
    assert!(
        differ.is_empty(),
        "{} of the record's 9 runs differ:\n{}",
        differ.len(),
        differ.join("\n")
    );
}

/// The nonce of the last `GET_HELD` the node sent this hub.
fn last_nonce(host: &Host, hub: PeerId) -> [u8; 8] {
    host.sent
        .iter()
        .rev()
        .find(|(to, ctype, _)| *to == hub && *ctype == GET_HELD)
        .map(|(_, _, body)| match Frame::decode(GET_HELD, body) {
            Ok(Frame::GetHeld { nonce }) => nonce,
            _ => panic!("not a GET_HELD"),
        })
        .expect("the node asked this hub what it holds")
}

/// A hub's `HELD_END` to `nonce`: whole, on the node's own last re-root, naming `held`,
/// with no veto and no objection.
fn held_end(host: &mut Host, hub: PeerId, session: u32, nonce: [u8; 8], held: Vec<[u8; 32]>) {
    let base = host.node.machine().expect("running").log().last_reroot();
    let end = Frame::HeldEnd {
        nonce,
        base,
        vetoes: Vec::new(),
        objected: Vec::new(),
        held,
    }
    .encode()
    .1;
    host.frame(hub, session, HELD_END, &end);
}

/// A hub's `HEAD` naming this head at this epoch, on the node's own last re-root.
fn hub_head(host: &mut Host, hub: PeerId, session: u32, epoch: u64, head: [u8; 32]) {
    let reroot = host.node.machine().expect("running").log().last_reroot();
    let frame = Frame::Head {
        epoch,
        head,
        reroot,
        est: 0,
        top: 0,
        frozen: false,
    }
    .encode()
    .1;
    host.frame(hub, session, HEAD, &frame);
}

/// The heartbeats among these frames, one for each `issued` (the node sends each to
/// every hub), in the order sent.
fn beats_in(sent: &[(PeerId, u8, Vec<u8>)]) -> Vec<Vec<u8>> {
    let mut beats: Vec<Vec<u8>> = Vec::new();
    for (_, ctype, body) in sent {
        if *ctype == HEARTBEAT && !beats.contains(body) {
            beats.push(body.clone());
        }
    }
    beats
}

/// CN184's S before the record's 0 s, as the record tells it: the signer's machine on
/// E5, caught up and signing with K1 (its heartbeat at 9,000 is the record's H0, byte
/// for byte); RN reaches it at its time 9,001 and is held; its last heartbeat is signed
/// with K1 at 95,400; at 95,401 the hold ends and it asks both hubs `GET_HELD`.
///
/// The daemon's part is played by the host: it lends the key it is told to hold. **For
/// the seconds 9,002 to 95,389 it lends none** (each heartbeat that falls due there is
/// skipped, on the same 60 seconds): 1,438 hybrid signatures the record does not look
/// at are not made. From 95,390 it lends K1 again.
///
/// `last_waits`: the daemon does not lend the key for the heartbeat of 95,400: its
/// `SignNow` is out, unanswered, when the hold ends.
fn cn184_signer(record: &Json, last_waits: bool) -> (Host, PeerId, PeerId) {
    let (machine, state) = on_chain(record, 4, &[cn179_e5()]);
    let (ha, hb) = two_hubs(record, &state);
    let me = state
        .members
        .iter()
        .find(|m| m.role == 5)
        .expect("the signer's machine")
        .peer_id;
    let e5 = machine.log().head();
    let before = record.get("before the record");
    let mut disk = BTreeMap::new();
    disk.insert(FileId::State, files::state(&P, &machine.saved()));
    disk.insert(
        FileId::SignerRecord,
        files::signer_record(&P, &Records::default()),
    );
    disk.insert(FileId::SignerTime, files::signer_time(&P, 8_999));
    let mut host = Host::new(Role::Signer, me, disk);
    host.signer_seed = Some([0x24; 32]);
    host.start();
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    host.session_up(ha, 10);
    host.session_up(hb, 11);
    // Its catch-up after the start: each hub names E5 and holds nothing.
    for (hub, session) in [(ha, 10), (hb, 11)] {
        hub_head(&mut host, hub, session, 5, e5);
        let nonce = last_nonce(&host, hub);
        held_end(&mut host, hub, session, nonce, Vec::new());
    }
    assert!(host.node.signer().expect("a signer").caught_up());
    host.tick(1);
    let h0 = record.get("objects").get("H0").get("heartbeat").bytes();
    assert_eq!(
        beats_in(&host.sent),
        std::slice::from_ref(&h0),
        "CN184: S's heartbeat at 9,000 is the record's H0"
    );
    // The hubs' TIME reports (it asked at its start): H0, and an `est` of 9,000.
    for (hub, session) in [(ha, 10), (hb, 11)] {
        let report = Frame::TimeReport {
            heartbeat: h0.clone(),
            est: 9_000,
        }
        .encode()
        .1;
        host.frame(hub, session, TIME, &report);
    }
    // The record's S last sent its own HEAD on each session at 95,400 (its readings:
    // "at -1 s"). A session's HEAD goes again every 60 seconds from its first, so S's
    // sessions with its hubs are those of its time 9,000: each comes up again here.
    for (hub, session) in [(ha, 10), (hb, 11)] {
        host.session_down(hub, session);
        host.session_up(hub, session);
    }
    host.tick(1);
    let time = |host: &Host| host.node.signer().expect("a signer").time();
    assert_eq!(
        time(&host),
        before.get("RN held by S from its time").number()
    );
    let rn = record.get("objects").get("RN");
    let rn_id: [u8; 32] = rn.get("entry_id").bytes().try_into().expect("32 bytes");
    host.frame(ha, 10, ENTRY, &rn.get("signed entry").bytes());
    assert_eq!(
        host.node.machine().expect("running").held(),
        [rn_id],
        "CN184: S holds RN"
    );
    assert_eq!(before.get("hold (s)").number(), 86_400);
    let last = before.get("S's last heartbeat (K1, issued)").number();
    host.signer_seed = None;
    while time(&host) < last - 10 {
        host.tick(1);
    }
    host.signer_seed = Some([0x24; 32]);
    host.hold_signs = last_waits;
    host.sent.clear();
    while time(&host) < last {
        host.tick(1);
    }
    let beats = beats_in(&host.sent);
    if last_waits {
        assert!(
            beats.is_empty(),
            "CN184: the heartbeat of 95,400 is not signed yet"
        );
        assert_eq!(host.held_signs.len(), 1, "CN184: its key request is out");
    } else {
        assert_eq!(
            beats.len(),
            1,
            "CN184: one heartbeat in the last ten seconds"
        );
        let beat = Heartbeat::decode(&beats[0]).expect("a heartbeat");
        assert_eq!(
            (
                beat.issued,
                beat.signer_gen,
                beat.verify(hybrid(0x24).public()).is_ok()
            ),
            (last, 1, true),
            "CN184: S's last heartbeat before the record is K1's, at 95,400"
        );
    }
    // The record's 0 s: the hold ends, and S asks every hub what it holds.
    host.sent.clear();
    host.tick(1);
    assert_eq!(time(&host), before.get("S's time at 0 s").number());
    let mut asked: Vec<PeerId> = host
        .sent
        .iter()
        .filter(|(_, ctype, _)| *ctype == GET_HELD)
        .map(|(to, _, _)| *to)
        .collect();
    asked.sort_unstable();
    let mut hubs = vec![ha, hb];
    hubs.sort_unstable();
    assert_eq!(
        asked, hubs,
        "CN184: at its hold's end S asks both hubs GET_HELD"
    );
    assert_eq!(host.node.machine().expect("running").held(), [rn_id]);
    (host, ha, hb)
}

/// CN184's M before its hold ends: CN179's M (on E5, H0 accepted), given RN, which it
/// holds for the day; at the hold's end it has asked both hubs `GET_HELD`.
fn cn184_member(record: &Json) -> Run {
    let mut run = Run::new();
    assert_eq!(
        record.get("objects").get("H0").get("heartbeat").bytes(),
        run.object("H0", "heartbeat"),
        "CN184's H0 is CN179's"
    );
    let rn = record.get("objects").get("RN");
    let rn_id: [u8; 32] = rn.get("entry_id").bytes().try_into().expect("32 bytes");
    run.host
        .frame(run.ha, 10, ENTRY, &rn.get("signed entry").bytes());
    assert_eq!(run.host.node.machine().expect("running").held(), [rn_id]);
    run.host.sent.clear();
    let asked = |host: &Host| host.sent.iter().any(|(_, ctype, _)| *ctype == GET_HELD);
    let mut ran = 0u64;
    while !asked(&run.host) {
        assert!(ran <= 86_400, "CN184: M's hold never ended");
        run.host.tick(1);
        ran += 1;
    }
    assert_eq!(ran, 86_400, "CN184: M holds RN for 86,400 seconds");
    run
}

/// CN184 on the reference's record: the signer's machine at the end of the hold of a
/// re-root that makes a brand-new key, K3, the active signer key.
///
/// **(a) it holds K1 and K3.** It applies RN and takes K3 up: it sends `HEAD` and
/// `GET_HELD` to both hubs on the sessions it holds, and no `TIME` ask; a submission
/// before it has caught up is answered 8; when a hub has answered both whole it has
/// caught up and signs a heartbeat at once with K3, generation 2, `issued` 95,402; it
/// then co-signs X with K3, the same bytes as the record's; its next heartbeat is 60
/// seconds later. It makes no signature with K1 from 0 s on.
/// **(b) it holds K1 alone.** It applies RN and is no longer the signer, with the alarm,
/// from 0 s: it sends no catch-up, answers every submission 8 and signs nothing.
/// **(c)** what K1 would sign after RN, given to M, which has applied RN: refused; X
/// co-signed by K3 is applied.
///
/// Beside S runs M, a member that held RN for its day: it accepts S's heartbeat of 1 s
/// and applies X as S co-signed it (the bytes S itself sent).
///
/// **How the daemon is played:** the host lends the key it holds that the state names
/// as active, as the daemon does: K3 from the moment RN is applied in (a), K1 throughout
/// in (b). S's own `HEAD` on each session, 60 seconds after its last there, is a step of
/// the record like any other ((a): at 60 s; (b): at 59 s and 119 s) and is compared as
/// one. **Not compared:** the reason beside (b)'s alarm at the end (the node's alarm has
/// its own words); the frames a step sends that are neither `HEAD`, `GET_HELD` nor
/// `TIME` are compared only as the heartbeats and results the record lists.
#[test]
fn cn184_replayed_from_the_references_record() {
    let record = json::vector("node/node-signer-takes-new-key");
    assert!(record.get("rows").text().starts_with("CN184 "));
    let keys = record.get("signer keys");
    assert!(
        keys.get("K3's seed (32 bytes)")
            .bytes()
            .iter()
            .all(|b| *b == 0x3c),
        "K3's seed is 3c…"
    );
    let (k1, k3) = (hybrid(0x24), hybrid(0x3c));
    let key_name = |key: &k5control::state::HybridPublic| {
        if key == k1.public() {
            "K1"
        } else if key == k3.public() {
            "K3"
        } else {
            "another"
        }
    };
    let object = |name: &str| record.get("objects").get(name).bytes();
    let rn_id: [u8; 32] = record
        .get("objects")
        .get("RN")
        .get("entry_id")
        .bytes()
        .try_into()
        .expect("32 bytes");
    let x_k3 = object("X (co-signed by K3)");
    let x = SignedEntry::decode(&x_k3).expect("X");
    let x_id = x.body.entry_id(&P);
    // X as a member submits it: the same entry with no co-signature.
    let submitted = {
        let mut bare = x.clone();
        bare.cosign = None;
        Frame::Submit(bare.encode()).encode().1
    };
    let cases = record.get("cases");
    let mut m_of_b: Option<Run> = None;
    for (name, holds_k3) in [
        ("(a) S holds K1 and K3", true),
        ("(b) S holds K1 alone", false),
    ] {
        let case = cases.get(name);
        let (mut s, ha, hb) = cn184_signer(&record, false);
        let mut m = cn184_member(&record);
        let zero = s.node.signer().expect("a signer").time();
        let hub = |peer: &PeerId| if *peer == ha { "ha" } else { "hb" };
        // The hold's own asks, which the hubs' answers at 0 s echo.
        let hold_nonces = [last_nonce(&s, ha), last_nonce(&s, hb)];
        s.alarms.clear();
        // What S has sent up to 0 s (the hold's own asks) is before the record.
        let mut seen = s.sent.len();
        let mut sends: Vec<(u64, &str, &str)> = Vec::new();
        let mut codes: Vec<(u64, u8)> = Vec::new();
        let mut heartbeats: Vec<(u64, &str, u64, u32)> = Vec::new();
        let mut cosigned: Vec<(u64, &str)> = Vec::new();
        let mut last_beat: Option<Vec<u8>> = None;
        let mut x_by_s: Option<Vec<u8>> = None;
        let (mut was_caught_up, mut was_not_signer) = (true, false);
        for step in case.get("trace").list() {
            let at = tenths(step.get("t"));
            let lines: Vec<&str> = step.get("lines").list().iter().map(Json::text).collect();
            let label = format!("CN184 {name}, at {} s", at as f64 / 10.0);
            let now = s.node.signer().expect("a signer").time() - zero;
            assert!(at / 10 >= now, "{label}: the steps are in order");
            // What S sends as a second passes, with no event, belongs to the record's
            // step of that second (its own HEAD on a session, a heartbeat): nothing is
            // sent in a second the record has no step for.
            let mut carried: Vec<(PeerId, u8, Vec<u8>)> = Vec::new();
            for second in now + 1..=at / 10 {
                s.tick(1);
                assert!(
                    second == at / 10 || s.sent.len() == seen,
                    "{label}: S sent something at {second} s, where the record has no step"
                );
                carried.extend(s.sent[seen..].iter().cloned());
                seen = s.sent.len();
            }
            m.host.tick(at / 10 - now);
            let took = s.node.counts().signer_took_key;
            let m_before = m.host.node.counts();
            let mut wrote: Vec<String> = Vec::new();
            let event = lines[0];
            if !event.starts_with("> ") {
                wrote.push(event.to_string());
            }
            if event.starts_with("HOLDEND S RN ") {
                // The daemon lends the key the state names as active, if it holds it.
                if holds_k3 {
                    s.signer_seed = Some([0x3c; 32]);
                }
                held_end(&mut s, ha, 10, hold_nonces[0], vec![rn_id]);
                held_end(&mut s, hb, 11, hold_nonces[1], vec![rn_id]);
                let log = s.node.machine().expect("running").log();
                if log.head() == rn_id {
                    wrote.push("> APPLY S RN".into());
                }
            } else if event == "HOLDEND M RN" {
                let nonces = [last_nonce(&m.host, m.ha), last_nonce(&m.host, m.hb)];
                held_end(&mut m.host, m.ha, 10, nonces[0], vec![rn_id]);
                held_end(&mut m.host, m.hb, 11, nonces[1], vec![rn_id]);
                if m.host.node.machine().expect("running").log().head() == rn_id {
                    wrote.push("> APPLY M RN".into());
                }
            } else if event == "SUBMIT S X (from a member, by ha)" {
                s.frame(ha, 10, SUBMIT, &submitted);
            } else if let Some(rest) = event.strip_prefix("ANSWER ") {
                let (peer, session) = if rest.starts_with("ha ") {
                    (ha, 10)
                } else {
                    (hb, 11)
                };
                let (epoch, head) = if rest.contains(" HEAD 6 RN;") {
                    (6, rn_id)
                } else if rest.contains(" HEAD 7 X;") {
                    (7, x_id)
                } else {
                    panic!("{label}: no answer {rest:?}")
                };
                assert!(rest.ends_with("HELD_END (whole, nothing held)"));
                hub_head(&mut s, peer, session, epoch, head);
                let nonce = last_nonce(&s, peer);
                held_end(&mut s, peer, session, nonce, Vec::new());
            } else if event == "GIVE M heartbeat at 1 s (from ha)" {
                let beat = last_beat.clone().expect("S signed a heartbeat at 1 s");
                m.host.frame(m.ha, 10, HEARTBEAT, &beat);
                if m.host.node.counts().heartbeats_accepted > m_before.heartbeats_accepted {
                    wrote.push("> ACCEPT M heartbeat at 1 s".into());
                }
            } else if event == "GIVE M X as S co-signed it" {
                let bytes = x_by_s.clone().expect("S co-signed X");
                m.host.frame(m.ha, 10, ENTRY, &bytes);
                if m.host.node.counts().entries_applied > m_before.entries_applied {
                    wrote.push("> APPLY M X as S co-signed it".into());
                }
            } else {
                // A step with no event: what S sends by itself as that second comes
                // (its heartbeat, or its own HEAD on each session, control §4.1).
                assert!(
                    event.starts_with("> HEARTBEAT S ") || event.starts_with("> HEAD S "),
                    "{label}: no event {event:?}"
                );
            }
            // What S did in this step, from what it shows and what it sent.
            let signer = s.node.signer().expect("a signer");
            let state = signer.machine().log().state().clone();
            if s.node.counts().signer_took_key > took {
                wrote.push(format!(
                    "> TAKE S {} (stops with K1)",
                    key_name(&state.signer)
                ));
            }
            if signer.not_signer() && !was_not_signer {
                wrote.push(format!(
                    "> NOTSIGNER S (RN names {} active; it holds K1)",
                    key_name(&state.signer)
                ));
            }
            was_not_signer = signer.not_signer();
            let mut new = carried;
            new.extend(s.sent[seen..].iter().cloned());
            seen = s.sent.len();
            for (to, ctype, body) in &new {
                match *ctype {
                    HEAD => {
                        sends.push((at, "HEAD", hub(to)));
                        wrote.push(format!("> HEAD S {}", hub(to)));
                    }
                    GET_HELD => {
                        sends.push((at, "GET_HELD", hub(to)));
                        wrote.push(format!("> GET_HELD S {}", hub(to)));
                    }
                    TIME => {
                        sends.push((at, "TIME", hub(to)));
                        wrote.push(format!("> TIME S {}", hub(to)));
                    }
                    SUBMIT_RESULT => {
                        let Ok(Frame::SubmitResult { entry_id, code }) =
                            Frame::decode(SUBMIT_RESULT, body)
                        else {
                            panic!("{label}: not a SUBMIT_RESULT");
                        };
                        assert_eq!(entry_id, x_id, "{label}: the result is X's");
                        codes.push((at, code));
                        wrote.push(
                            if code == 0 {
                                "> COSIGN S X"
                            } else {
                                "> REFUSE S X"
                            }
                            .into(),
                        );
                    }
                    ENTRY => {
                        let entry = SignedEntry::decode(body).expect("an entry");
                        if entry.body.entry_id(&P) == x_id && x_by_s.is_none() {
                            let by = [&k1, &k3]
                                .into_iter()
                                .find(|k| entry.verify_cosign(k.public()).is_ok())
                                .map(|k| key_name(k.public()))
                                .expect("X is co-signed by K1 or K3");
                            cosigned.push((at, by));
                            x_by_s = Some(body.clone());
                        }
                    }
                    _ => {}
                }
            }
            if signer.caught_up() && !was_caught_up {
                wrote.push("> CAUGHTUP S".into());
            }
            was_caught_up = signer.caught_up();
            for body in beats_in(&new) {
                let beat = Heartbeat::decode(&body).expect("a heartbeat");
                let by = [&k1, &k3]
                    .into_iter()
                    .find(|k| beat.verify(k.public()).is_ok())
                    .map(|k| key_name(k.public()))
                    .expect("a heartbeat signed by K1 or K3");
                heartbeats.push((at, by, beat.issued, beat.signer_gen));
                wrote.push(format!(
                    "> HEARTBEAT S {} ({by}, generation {})",
                    beat.issued, beat.signer_gen
                ));
                last_beat = Some(body);
            }
            assert_eq!(wrote, lines, "{label}: the lines of the step");
            // What S and M show after the step.
            let signs_with = match step.get("S signs with") {
                Json::Null => None,
                key => Some(key.text()),
            };
            let alarms: Vec<&str> = s
                .alarms
                .iter()
                .map(|a| {
                    if a.contains("no longer the signer") {
                        "not the signer"
                    } else {
                        a.as_str()
                    }
                })
                .collect();
            let want_alarms: Vec<&str> = step
                .get("S's alarms")
                .list()
                .iter()
                .map(Json::text)
                .collect();
            assert_eq!(
                (
                    signer.time(),
                    (!signer.not_signer()).then(|| key_name(&state.signer)),
                    signer.caught_up(),
                    alarms
                ),
                (
                    step.get("S's time").number(),
                    signs_with,
                    matches!(step.get("S caught up"), Json::Bool(true)),
                    want_alarms
                ),
                "{label}: S's time, the key it signs with, whether it is caught up, its alarms"
            );
            let m_log = m.host.node.machine().expect("running").log();
            assert_eq!(
                (m_log.head_epoch(), m.host.node.time().0),
                (
                    step.get("M's head epoch").number(),
                    Some(step.get("M's top").number())
                ),
                "{label}: M's head epoch and top"
            );
        }
        // The whole case.
        let want: Vec<(u64, &str, &str)> = case
            .get("S sends (t, what, to)")
            .list()
            .iter()
            .map(Json::list)
            .map(|row| (tenths(&row[0]), row[1].text(), row[2].text()))
            .collect();
        assert_eq!(
            sends, want,
            "CN184 {name}: the HEAD, GET_HELD and TIME frames S sends"
        );
        let want: Vec<(u64, u8)> = case
            .get("SUBMIT_RESULT codes (t, entry, code)")
            .list()
            .iter()
            .map(Json::list)
            .map(|row| {
                assert_eq!(row[1].text(), "X");
                (tenths(&row[0]), row[2].number() as u8)
            })
            .collect();
        assert_eq!(codes, want, "CN184 {name}: the SUBMIT_RESULT codes");
        let want: Vec<(u64, &str, u64, u32)> = case
            .get("S's heartbeats (t, key, issued, signer_gen)")
            .list()
            .iter()
            .map(Json::list)
            .map(|row| {
                (
                    tenths(&row[0]),
                    row[1].text(),
                    row[2].number(),
                    row[3].number() as u32,
                )
            })
            .collect();
        assert_eq!(heartbeats, want, "CN184 {name}: S's heartbeats");
        let want: Vec<(u64, &str)> = case
            .get("S's co-signatures (t, entry, key)")
            .list()
            .iter()
            .map(Json::list)
            .map(|row| {
                assert_eq!(row[1].text(), "X");
                (tenths(&row[0]), row[2].text())
            })
            .collect();
        assert_eq!(cosigned, want, "CN184 {name}: S's co-signatures");
        // Every signature S made from 0 s on, by key: its heartbeats and co-signatures.
        let made = |key: &str| {
            (heartbeats.iter().filter(|h| h.1 == key).count()
                + cosigned.iter().filter(|c| c.1 == key).count()) as u64
        };
        let by_key = case.get("signatures made by each key from 0 s");
        assert_eq!(made("K1"), by_key.get("K1").number(), "CN184 {name}: by K1");
        if let Some(n) = by_key.opt("K3") {
            assert_eq!(made("K3"), n.number(), "CN184 {name}: by K3");
        } else {
            assert_eq!(made("K3"), 0, "CN184 {name}: by K3");
        }
        if matches!(
            case.opt("X as S co-signed it is the same bytes as X co-signed by K3"),
            Some(Json::Bool(true))
        ) {
            assert_eq!(
                x_by_s.as_ref().map(|b| json::hex(b)),
                Some(json::hex(&x_k3)),
                "CN184 {name}: X as S co-signed it is the record's, byte for byte"
            );
        }
        let end = case.get("at the end");
        let signer = s.node.signer().expect("a signer");
        let log = signer.machine().log();
        let m_log = m.host.node.machine().expect("running").log();
        assert_eq!(
            (
                log.head_epoch(),
                key_name(&log.state().signer),
                u64::from(log.state().signer_gen),
                !signer.not_signer(),
                s.alarms.iter().any(|a| a.contains("no longer the signer")),
                s.alarms
                    .iter()
                    .filter(|a| !a.contains("no longer the signer"))
                    .count(),
                m_log.head_epoch(),
                m.host.node.time().0
            ),
            (
                end.get("S's head epoch").number(),
                end.get("S's active signer key").text(),
                end.get("S's generation").number(),
                matches!(end.get("S is the signer"), Json::Bool(true)),
                !end.get("S's alarms").list().is_empty(),
                0,
                end.get("M's head epoch").number(),
                Some(end.get("M's top").number())
            ),
            "CN184 {name}: the end"
        );
        if !holds_k3 {
            m_of_b = Some(m);
        }
    }
    // (c): on (b)'s M, which has applied RN and nothing since. A refusal changes
    // nothing, so the four are given one after the other, the applied one last.
    let mut m = m_of_b.expect("(b)'s M");
    let c = cases.get("(c) what K1 signs after RN, given to M");
    for (name, heartbeat) in [
        ("HK1", true),
        ("HK1 (generation 2)", true),
        ("X (co-signed by K1)", false),
        ("X", false),
    ] {
        let want = c.get(name);
        let lines: Vec<&str> = want.get("lines").list().iter().map(Json::text).collect();
        let before = m.host.node.counts();
        let bytes = if name == "X" {
            x_k3.clone()
        } else {
            object(name)
        };
        let mut wrote = vec![lines[0].to_string()];
        if heartbeat {
            assert_eq!(lines[0], format!("GIVE M heartbeat {name} (from ha)"));
            m.host.frame(m.ha, 10, HEARTBEAT, &bytes);
            let after = m.host.node.counts();
            assert_eq!(after.heartbeats_accepted, before.heartbeats_accepted);
            if after.heartbeats_refused > before.heartbeats_refused {
                wrote.push(format!("> REFUSE M heartbeat {name}"));
            }
        } else {
            assert_eq!(lines[0], format!("GIVE M {name}"));
            m.host.frame(m.ha, 10, ENTRY, &bytes);
            let after = m.host.node.counts();
            if after.entries_applied > before.entries_applied {
                wrote.push(format!("> APPLY M {name}"));
            } else if after.entries_refused > before.entries_refused {
                wrote.push(format!("> REFUSE M {name}"));
            }
        }
        assert_eq!(wrote, lines, "CN184 (c), {name}: the lines");
        let log = m.host.node.machine().expect("running").log();
        assert_eq!(
            (log.head_epoch(), m.host.node.time().0),
            (
                want.get("M's head epoch").number(),
                Some(want.get("M's top").number())
            ),
            "CN184 (c), {name}: M's head epoch and top"
        );
    }
}

/// S at CN184's 0 s with its hold's answers given: RN is applied. `seed`: the signer key
/// the daemon holds then. Returns S, the two hubs and RN's id.
fn cn184_at_the_apply(
    seed: Option<[u8; 32]>,
    last_waits: bool,
) -> (Host, PeerId, PeerId, [u8; 32]) {
    let record = json::vector("node/node-signer-takes-new-key");
    let rn_id: [u8; 32] = record
        .get("objects")
        .get("RN")
        .get("entry_id")
        .bytes()
        .try_into()
        .expect("32 bytes");
    let (mut s, ha, hb) = cn184_signer(&record, last_waits);
    let nonces = [last_nonce(&s, ha), last_nonce(&s, hb)];
    s.alarms.clear();
    s.signer_seed = seed;
    held_end(&mut s, ha, 10, nonces[0], vec![rn_id]);
    held_end(&mut s, hb, 11, nonces[1], vec![rn_id]);
    assert_eq!(s.node.machine().expect("running").log().head(), rn_id);
    (s, ha, hb, rn_id)
}

/// Control §5.2 (draft 127): the machine that takes a key up "catches up as after a
/// start": a hub has answered when it has answered the asks sent THEN. On CN184's world,
/// after S has taken K3 up: a hub's `HEAD` alone does not make it caught up; neither
/// does a `HELD_END` that echoes the nonce of the hold's own ask, sent before the
/// take-up (it is dropped); the `HELD_END` to the take-up's ask does.
#[test]
fn cn184_only_an_answer_to_the_take_ups_asks_counts() {
    let (mut s, ha, _, rn_id) = cn184_at_the_apply(Some([0x3c; 32]), false);
    let caught_up = |s: &Host| s.node.signer().expect("a signer").caught_up();
    assert_eq!(s.node.counts().signer_took_key, 1);
    assert!(!caught_up(&s), "taking the key up, it is not caught up");
    // The nonces S has sent ha: the hold's ask, then the take-up's.
    let nonces: Vec<[u8; 8]> = s
        .sent
        .iter()
        .filter(|(to, ctype, _)| *to == ha && *ctype == GET_HELD)
        .map(|(_, _, body)| match Frame::decode(GET_HELD, body) {
            Ok(Frame::GetHeld { nonce }) => nonce,
            _ => panic!("not a GET_HELD"),
        })
        .collect();
    assert_eq!(nonces.len(), 2, "the hold's ask and the take-up's");
    hub_head(&mut s, ha, 10, 6, rn_id);
    assert!(!caught_up(&s), "a HEAD alone is not both answers");
    let dropped = s.node.counts().held_ends_dropped;
    held_end(&mut s, ha, 10, nonces[0], Vec::new());
    assert_eq!(s.node.counts().held_ends_dropped, dropped + 1);
    assert!(
        !caught_up(&s),
        "an answer to the ask of before the take-up does not count"
    );
    assert!(
        beats_in(&s.sent).is_empty(),
        "nothing is signed before it has caught up"
    );
    held_end(&mut s, ha, 10, nonces[1], Vec::new());
    assert!(caught_up(&s), "the answer to the take-up's ask: caught up");
    let beats = beats_in(&s.sent);
    assert_eq!(beats.len(), 1, "and its heartbeat at once");
    let beat = Heartbeat::decode(&beats[0]).expect("a heartbeat");
    assert!(beat.verify(hybrid(0x3c).public()).is_ok() && beat.signer_gen == 2);
}

/// The daemon can lend no signer key at all when RN is applied (the request fails):
/// the machine does not hold the key RN names, so it is no longer the signer, with the
/// alarm, and sends no catch-up.
#[test]
fn cn184_with_no_key_to_lend_it_is_no_longer_the_signer() {
    let (s, _, _, _) = cn184_at_the_apply(None, false);
    let signer = s.node.signer().expect("a signer");
    assert!(signer.not_signer() && !signer.key_changed());
    assert_eq!(
        (
            s.node.counts().signer_took_key,
            s.node.counts().signer_stopped
        ),
        (0, 1)
    );
    assert!(s.alarms.iter().any(|a| a.contains("no longer the signer")));
    let asks = s
        .sent
        .iter()
        .filter(|(_, ctype, _)| *ctype == GET_HELD)
        .count();
    assert_eq!(asks, 2, "the hold's two asks and no catch-up's");
}

/// A heartbeat's key request is out, unanswered, when RN is applied (the heartbeat of
/// 95,400 fell due and the daemon had not lent the key). That heartbeat is not signed:
/// the request serves the take-up, and no second one is sent. When the daemon lends K3
/// the machine takes it up and sends the catch-up; there is no alarm and no heartbeat
/// before it has caught up.
#[test]
fn cn184_a_key_request_that_is_out_serves_the_take_up() {
    let (mut s, ha, hb, _) = cn184_at_the_apply(Some([0x3c; 32]), true);
    assert_eq!(
        s.held_signs.len(),
        1,
        "one request is out, and no second one"
    );
    assert!(s.node.signer().expect("a signer").key_changed());
    assert_eq!(
        s.node.counts().signer_took_key,
        0,
        "not before the key is lent"
    );
    let sent = s.sent.len();
    s.lend();
    assert_eq!(s.node.counts().signer_took_key, 1);
    let mut after: Vec<(PeerId, u8)> = s.sent[sent..].iter().map(|(to, c, _)| (*to, *c)).collect();
    after.sort_unstable();
    let mut want = vec![(ha, HEAD), (ha, GET_HELD), (hb, HEAD), (hb, GET_HELD)];
    want.sort_unstable();
    assert_eq!(after, want, "the catch-up's asks, and no heartbeat");
    assert!(s.alarms.is_empty(), "{:?}", s.alarms);
    assert!(s.held_signs.is_empty());
}

/// CN186's S2 at its start as the signer (control §5.2, draft 128): a machine on E5 that
/// has applied R' (CN179's switch: K2 active, generation 2, `time` 10,000) as any machine
/// does, started as the signer with K2. `saved`: its saved signer time, if it has one.
/// `top_est`: what its machine saved of `top` and `est`, if it still has them. Its two
/// hubs answer its catch-up at once. Returns it caught up, with the hub `ha`.
fn cn186_signer(saved: Option<u64>, top_est: Option<(u64, u64)>) -> (Host, PeerId) {
    let cn179 = json::vector("node/node-heartbeat-before-entry");
    let (mut machine, state) = on_chain(&cn179, 4, &[cn179_e5()]);
    let (ha, hb) = two_hubs(&cn179, &state);
    let r_prime = json::vector("node/node-heartbeat-second-slot")
        .get("objects")
        .get("R'")
        .clone();
    assert_eq!(r_prime.get("time").number(), 10_000);
    // R' is judged as a peer's entry, not replayed.
    machine.give(&P, &r_prime.get("signed_entry").bytes());
    let log = machine.log();
    assert_eq!(
        (
            log.head_epoch(),
            &log.state().signer == hybrid(0x25).public()
        ),
        (6, true),
        "CN186: the machine has applied R', and K2 is the active signer key"
    );
    let head = log.head();
    let me = state
        .members
        .iter()
        .find(|m| m.role == 5)
        .expect("a member of role 5")
        .peer_id;
    let mut disk = BTreeMap::new();
    disk.insert(FileId::State, files::state(&P, &machine.saved()));
    disk.insert(
        FileId::SignerRecord,
        files::signer_record(&P, &Records::default()),
    );
    if let Some(time) = saved {
        disk.insert(FileId::SignerTime, files::signer_time(&P, time));
    }
    if let Some((top, est)) = top_est {
        let top = Top {
            top,
            heartbeat: None,
        };
        disk.insert(FileId::Top, files::top(&P, &top));
        disk.insert(FileId::Est, files::est(&P, est));
    }
    let mut host = Host::new(Role::Signer, me, disk);
    host.signer_seed = Some([0x25; 32]);
    host.start();
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    host.session_up(ha, 10);
    host.session_up(hb, 11);
    for (hub, session) in [(ha, 10), (hb, 11)] {
        hub_head(&mut host, hub, session, 6, head);
        let nonce = last_nonce(&host, hub);
        held_end(&mut host, hub, session, nonce, Vec::new());
    }
    assert!(host.node.signer().expect("a signer").caught_up());
    host.sent.clear();
    (host, ha)
}

/// The first heartbeat S2 signs, one second after its catch-up: its bytes and `issued`.
/// It is K2's, of generation 2.
fn cn186_first_heartbeat(host: &mut Host) -> (Vec<u8>, u64) {
    host.tick(1);
    let beats = beats_in(&host.sent);
    assert_eq!(
        beats.len(),
        1,
        "CN186: one heartbeat in the second after the catch-up"
    );
    let beat = Heartbeat::decode(&beats[0]).expect("a heartbeat");
    assert!(
        beat.signer_gen == 2 && beat.verify(hybrid(0x25).public()).is_ok(),
        "CN186: it is K2's, of generation 2"
    );
    (beats[0].clone(), beat.issued)
}

/// CN186's M: CN179's M (on E5, `top` 9,000 by H0), which applies R' and then runs for
/// `after` seconds.
fn cn186_member(after: u64) -> Run {
    let mut m = Run::new();
    let r_prime = json::vector("node/node-heartbeat-second-slot")
        .get("objects")
        .get("R'")
        .get("signed_entry")
        .bytes();
    m.host.frame(m.ha, 10, ENTRY, &r_prime);
    assert_eq!(
        m.host.node.time(),
        (Some(10_000), Some(10_000)),
        "CN186: M has applied R': top and est are its time"
    );
    m.host.tick(after);
    m
}

/// One case of the reference's CN186 record (`node-signer-first-start.json`, control
/// draft 128, §5.2 "At a start"), replayed whole: S2 starts as the signer with K2 and no
/// saved signer time, `S2 starts at` seconds after R', with what the case says its
/// machine has of `est` and `top`.
///
/// **What of the record is compared:** S2's signer time at its start and at each step
/// that states it; each of its three heartbeats, at the record's second, byte for byte;
/// M's `top` and `est` after every step of the trace, and M's lease of 900 s where the
/// step states it; M at the end, 130 s past the start. M is given the RECORD's bytes of
/// each heartbeat, from `ha`. **Not replayed:** the reference's log lines (its own
/// grammar), and its three signers that are wrong on purpose.
fn cn186_case(name: &str) {
    let record = json::vector("node/node-signer-first-start");
    assert!(record.get("rows").text().starts_with("CN186 "));
    // The record's R' is CN179's switch, the one S2 and M are given here.
    assert_eq!(
        record.get("objects").get("R'").get("signed_entry").bytes(),
        json::vector("node/node-heartbeat-second-slot")
            .get("objects")
            .get("R'")
            .get("signed_entry")
            .bytes(),
        "CN186: the record's R' is CN179's"
    );
    let case = record.get("cases").get(name);
    let start = case.get("S2 starts at (s after R')").number();
    let had = case.get("S2's machine at the start: est, top").list();
    let top_est = match &had[0] {
        Json::Text(lost) => {
            assert_eq!((lost.as_str(), had[1].text()), ("lost", "lost"));
            None
        }
        est => Some((had[1].number(), est.number())),
    };
    let (mut s2, _) = cn186_signer(None, top_est);
    let signer_time = |s2: &Host| s2.node.signer().expect("a signer").time();
    assert_eq!(
        signer_time(&s2),
        case.get("S2's signer time at its start").number(),
        "CN186 {name}: S2's signer time at its start"
    );
    let rows = case
        .get("S2's heartbeats (t, issued, signer_gen, at M, bytes)")
        .list();
    let mut m = cn186_member(0);
    // The second, after R', that M and S2 have each run to.
    let (mut m_at, mut s2_at) = (0, start);
    let mut row = 0;
    for step in case.get("trace").list() {
        let t = step.get("t").number();
        m.host.tick(t - m_at);
        m_at = t;
        if t > start {
            // S2 runs to this second and signs in it.
            s2.tick(t - s2_at - 1);
            s2.sent.clear();
            s2.tick(1);
            s2_at = t;
            let beats = beats_in(&s2.sent);
            let want = rows[row].list();
            row += 1;
            assert_eq!(want[0].number(), t, "CN186 {name}: a heartbeat's second");
            assert_eq!(
                beats,
                [want[4].bytes()],
                "CN186 {name}: S2's heartbeat at {t} s is the record's, byte for byte"
            );
            let beat = Heartbeat::decode(&beats[0]).expect("a heartbeat");
            assert_eq!(
                (beat.issued, u64::from(beat.signer_gen)),
                (want[1].number(), want[2].number()),
                "CN186 {name}: its issued and generation at {t} s"
            );
            assert_eq!(want[3].text(), "ACCEPT");
            let before = m.host.node.counts().heartbeats_accepted;
            m.host.frame(m.ha, 10, HEARTBEAT, &want[4].bytes());
            assert_eq!(
                m.host.node.counts().heartbeats_accepted,
                before + 1,
                "CN186 {name}: M accepts the heartbeat of {t} s at once"
            );
        }
        if let Some(time) = step.opt("S2's signer time") {
            assert_eq!(
                signer_time(&s2),
                time.number(),
                "CN186 {name}: S2's signer time at {t} s"
            );
        }
        let (top, est) = m.host.node.time();
        let (top, est) = (top.expect("a top"), est.expect("an est"));
        assert_eq!(
            (top, est, est - top),
            (
                step.get("M's top").number(),
                step.get("M's est").number(),
                step.get("M's est - top").number()
            ),
            "CN186 {name}: M's top, est and est - top after the step at {t} s"
        );
        if let Some(holds) = step.opt("M's lease of 900 s holds") {
            assert_eq!(
                m.host.node.lease_holds(900),
                matches!(holds, Json::Bool(true)),
                "CN186 {name}: M's lease of 900 s at {t} s"
            );
        }
    }
    assert_eq!(
        row,
        rows.len(),
        "CN186 {name}: every heartbeat of the record"
    );
    // Each run goes on 130 s past the start.
    m.host.tick(start + 130 - m_at);
    let end = case.get("M at the end: top, est, est - top").list();
    let (top, est) = m.host.node.time();
    let (top, est) = (top.expect("a top"), est.expect("an est"));
    assert_eq!(
        (top, est, est - top),
        (end[0].number(), end[1].number(), end[2].number()),
        "CN186 {name}: M at the end"
    );
}

/// CN186 (a) on the reference's record: a machine that starts as the signer and was not
/// the signer before takes its machine's `est` as its time. S2 starts 30 seconds after
/// the switch with no saved signer time: its time is 10,030, its first heartbeat has
/// `issued` 10,031, and M, whose `top` is the re-root's 10,000, accepts it at once.
#[test]
fn cn186_a_new_signer_starts_from_its_machines_est() {
    cn186_case("(a)");
}

/// CN186 (b) on the reference's record: the start comes 1,000 seconds after the switch,
/// later than M's lease of 900 seconds. S2's time is its machine's `est`, 11,000, not
/// the re-root's 10,000: its first heartbeat has `issued` 11,001 and M's lease holds.
/// (From the re-root's `time` alone the heartbeat would be accepted with `est − top` 999
/// or more, and the lease would not hold, then or later.)
#[test]
fn cn186_b_a_late_start_still_gives_a_lease() {
    cn186_case("(b)");
}

/// CN186 (c) on the reference's record: S2 has lost what its machine saved of `top` and
/// `est`. Its time is the `time` of the last re-root on its log, 10,000; its first
/// heartbeat has `issued` 10,001 and M accepts it.
#[test]
fn cn186_c_with_no_est_it_starts_from_the_last_re_roots_time() {
    cn186_case("(c)");
}

/// A signer that restarts is not changed by CN186's rule: its saved value is the highest
/// of the three, and it starts from it.
#[test]
fn cn186_a_signer_that_restarts_takes_its_saved_time() {
    let (mut s2, _) = cn186_signer(Some(95_000), Some((10_000, 10_030)));
    assert_eq!(s2.node.signer().expect("a signer").time(), 95_000);
    let (_, issued) = cn186_first_heartbeat(&mut s2);
    assert_eq!(issued, 95_001);
}

/// What a machine sent in one second, as the reference's record of CN191 lists it: the
/// frame's name and, for a heartbeat, its `issued`; sorted. Frames of other types are
/// not in the record and are left out.
fn slept_frames(sent: &[(PeerId, u8, Vec<u8>)]) -> Vec<(String, u64)> {
    let mut rows: Vec<(String, u64)> = sent
        .iter()
        .filter_map(|(_, ctype, body)| match *ctype {
            HEAD => Some(("HEAD".to_string(), 0)),
            TIME => Some(("TIME".to_string(), 0)),
            HEARTBEAT => Some((
                "HEARTBEAT".to_string(),
                Heartbeat::decode(body).expect("a heartbeat").issued,
            )),
            _ => None,
        })
        .collect();
    rows.sort();
    rows
}

/// The record's frames of the second `t`, in the same form.
fn slept_record_frames(case: &Json, t: u64) -> Vec<(String, u64)> {
    let mut rows: Vec<(String, u64)> = case
        .get("frames (t, from, to, frame)")
        .list()
        .iter()
        .map(Json::list)
        .filter(|row| row[0].number() == t)
        .map(|row| {
            (
                row[3].text().to_string(),
                row.get(4).map_or(0, Json::number),
            )
        })
        .collect();
    rows.sort();
    rows
}

/// The values the record's lines say the machine saved in the second `t`, in order
/// (`saves its signer time`, `saves its est`).
fn slept_record_saves(case: &Json, t: u64) -> Vec<u64> {
    case.get("lines (t, machine, what)")
        .list()
        .iter()
        .map(Json::list)
        .filter(|row| row[0].number() == t && row[2].text().starts_with("saves its "))
        .map(|row| row[3].text().parse().expect("a saved value"))
        .collect()
}

/// The writes of `file` that landed since the host's list was last emptied, in order,
/// against the record's saves of the second `t`: as many, of the same values. **The
/// same bytes written twice running in one second are one save** (ruled for CN191): in
/// its waking second the signer writes its time on waking and again before its
/// heartbeat is signed, which waits on that second write; the record has one save
/// there, and nothing on the disk differs. Returns how many saves there were.
fn slept_saves(host: &Host, case: &Json, t: u64, saved: &(FileId, &dyn Fn(u64) -> Vec<u8>)) -> u64 {
    let (file, bytes) = saved;
    let mut wrote: Vec<&Vec<u8>> = host
        .writes
        .iter()
        .filter(|(f, _)| f == file)
        .map(|(_, b)| b)
        .collect();
    wrote.dedup();
    let want: Vec<Vec<u8>> = slept_record_saves(case, t).into_iter().map(bytes).collect();
    assert_eq!(
        wrote,
        want.iter().collect::<Vec<_>>(),
        "CN191: what it saved at {t} s: the record says {:?}",
        slept_record_saves(case, t)
    );
    wrote.len() as u64
}

/// One case of the reference's record of CN191 (`node-slept-a-day.json`, control drafts
/// 131 and 132: "A machine whose timers did not run for more than 120 seconds does
/// once, when they run again, what fell due meanwhile"), replayed on `host`, which is
/// at the record's 0 s (its frames of 0 s went out while it was set up).
///
/// **What is compared:** second by second to the last second the timers ran, in the one
/// tick in which they run again, and second by second to the end: every `HEAD`, `TIME`
/// and heartbeat the machine sends (each second's frames as a sorted list of name and
/// `issued`, and in the waking second how many go to each hub); every write of the
/// `saved` file, against the record's "saves" lines of that second (as many, of the
/// same values, in order, the same bytes twice running in one second being one save;
/// in the waking second also the record's count); and by
/// `state`, the record's values before the sleep, at the end of the waking second and
/// at the end. **Not compared:** the record's other log lines.
fn slept_case(
    case: &Json,
    host: &mut Host,
    hubs: [(&str, PeerId); 2],
    saved: (FileId, &dyn Fn(u64) -> Vec<u8>),
    state: &dyn Fn(&Host, &Json, &str),
) {
    let last = case.get("its timers last ran at").number();
    let again = case.get("they run again at").number();
    for t in 1..=last {
        host.sent.clear();
        host.writes.clear();
        host.tick(1);
        assert_eq!(
            slept_frames(&host.sent),
            slept_record_frames(case, t),
            "CN191: what it sent at {t} s"
        );
        slept_saves(host, case, t, &saved);
    }
    state(host, case.get("before the sleep"), "before the sleep");
    // Its clock goes on; its timers run again only now.
    host.sent.clear();
    host.writes.clear();
    host.ms += (again - last) * 1000;
    host.give(Input::Tick);
    assert_eq!(
        slept_frames(&host.sent),
        slept_record_frames(case, again),
        "CN191: what it sent in the second its timers ran again"
    );
    let done = case.get("done in that second");
    assert_eq!(
        slept_saves(host, case, again, &saved),
        done.get("saves").number(),
        "CN191: saves in that second"
    );
    for (name, hub) in hubs {
        for (frame, ctype) in [("HEAD", HEAD), ("TIME", TIME)] {
            assert_eq!(
                host.sent
                    .iter()
                    .filter(|(to, c, _)| *to == hub && *c == ctype)
                    .count() as u64,
                done.get(&format!("{frame} to {name}")).number(),
                "CN191: {frame} to {name} in that second"
            );
        }
    }
    assert_eq!(
        beats_in(&host.sent).len() as u64,
        done.get("heartbeats signed").number(),
        "CN191: heartbeats signed in that second (one for each `issued`)"
    );
    state(
        host,
        case.get("at the end of the second they run again"),
        "at the end of the second its timers ran again",
    );
    let mut t = again;
    let end = case
        .get("frames (t, from, to, frame)")
        .list()
        .iter()
        .map(|row| row.list()[0].number())
        .max()
        .expect("a frame");
    // The record runs 130 s more.
    while t < again + 130 {
        t += 1;
        host.sent.clear();
        host.writes.clear();
        host.tick(1);
        assert_eq!(
            slept_frames(&host.sent),
            slept_record_frames(case, t),
            "CN191: what it sent at {t} s"
        );
        slept_saves(host, case, t, &saved);
    }
    assert!(end <= t, "CN191: the record's last frame is inside the run");
    let last_line = case
        .get("lines (t, machine, what)")
        .list()
        .iter()
        .map(|row| row.list()[0].number())
        .max()
        .expect("a line");
    assert!(
        last_line <= t,
        "CN191: the record's last line is inside the run"
    );
    state(host, case.get("at the end"), "at the end");
}

/// CN191 (a) on the reference's record: CN186's signer, whose hubs answer no `TIME`
/// ask, sleeps a day. In the second its timers run again it sends each hub one `TIME`
/// ask and one `HEAD` and signs one heartbeat, whose `issued` is its time then; its
/// time went on by the day and is saved.
#[test]
fn slept_a_day_the_signer_does_once_what_fell_due_meanwhile() {
    let record = json::vector("node/node-slept-a-day");
    assert!(record.get("rows").text().starts_with("CN191 "));
    let (mut s, ha) = cn186_signer(None, Some((10_000, 10_030)));
    let cn179 = json::vector("node/node-heartbeat-before-entry");
    let (_, state) = on_chain(&cn179, 4, &[cn179_e5()]);
    let (first, hb) = two_hubs(&cn179, &state);
    assert_eq!(first, ha);
    let evals = std::cell::Cell::new(s.node.counts().time_evals);
    let judge = |host: &Host, want: &Json, when: &str| {
        assert_eq!(
            host.node.signer().expect("a signer").time(),
            want.get("signer time").number(),
            "CN191 (a): its signer time {when}"
        );
        assert_eq!(
            host.files[&FileId::SignerTime],
            files::signer_time(&P, want.get("saved signer time").number()),
            "CN191 (a): its saved signer time {when}"
        );
        if when.starts_with("at the end of the second") {
            assert_eq!(
                host.node.counts().time_evals,
                evals.get(),
                "CN191 (a): no time evaluation in that second"
            );
        }
        evals.set(host.node.counts().time_evals);
    };
    let case = record.get("cases").get("(a) S");
    assert_eq!(
        case.get("done in that second")
            .get("TIME evaluations")
            .number(),
        0
    );
    slept_case(
        case,
        &mut s,
        [("ha", ha), ("hb", hb)],
        (FileId::SignerTime, &|v| files::signer_time(&P, v)),
        &judge,
    );
}

/// CN191 (b) on the reference's record: CN179's member sleeps a day. On waking it sends
/// each hub one `HEAD` and no more, and its `est`, which went on by the day, is saved in
/// that second.
#[test]
fn slept_a_day_a_member_sends_one_head_and_saves_its_est() {
    let record = json::vector("node/node-slept-a-day");
    let mut m = Run::new();
    let judge = |host: &Host, want: &Json, when: &str| {
        assert_eq!(
            host.node.time(),
            (
                Some(want.get("top").number()),
                Some(want.get("est").number())
            ),
            "CN191 (b): its top and est {when}"
        );
        assert_eq!(
            host.files[&FileId::Est],
            files::est(&P, want.get("saved est").number()),
            "CN191 (b): its saved est {when}"
        );
    };
    let (ha, hb) = (m.ha, m.hb);
    slept_case(
        record.get("cases").get("(b) M"),
        &mut m.host,
        [("ha", ha), ("hb", hb)],
        (FileId::Est, &|v| files::est(&P, v)),
        &judge,
    );
}
