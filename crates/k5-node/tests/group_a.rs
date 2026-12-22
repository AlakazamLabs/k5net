//! The reference's record of job 78's group A (`vectors/control/ref/node/
//! audit78-group-a.json`): the rows a NODE decides, at a real node (`charlie`, a member).
//!
//! **How strong each tie to the record is.**
//! - **The world is the record's own.** charlie's disk holds the three signed entries
//!   the record gives (`e0`, `e1`, `add-hub2`); its head must be the record's `p0`.
//! - **CN26, on the record's own entry id.** The removal is built here on `p0` with the
//!   harness's test keys; its `entry_id` must be the record's `head_after_restart`, so
//!   its body is the reference's to the byte.
//! - **CN93 and CN52 (charlie's side) and CN121, by outcome only.** The record describes
//!   each input in words and gives the outcome as booleans and a log. Each is BUILT here
//!   from those words; where the words leave a choice it is written at the test.
//! - **CN56, by outcome only;** and control draft 95's row CN165 (a pass that waits
//!   while its entries are fetched) on the reference's own record of it,
//!   `node-pass-waits.json`, also by outcome.
//! - **Not here:** the standby medium's half of CN52, which no crate had.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use std::collections::BTreeMap;

use judge::json::{self, Json};
use judge::{CoSigner, Token, hybrid, hybrid_sign, signed_entry};
use k5control::entry::{Approval, Body, Change, SignedEntry};
use k5control::frames::Frame;
use k5control::objects::{Heartbeat, Notice, Pass};
use k5control::state::State;
use k5node::files;
use k5node::{FileId, PeerId, Role};
use k5roster::reroot::Machine;
use sim::{Host, P};

const ENTRY: u8 = 0x12;
const SUSPENSION: u8 = 0x15;
const PASS: u8 = 0x16;
const GET_ENTRIES: u8 = 0x11;

fn record() -> Json {
    json::vector("node/audit78-group-a")
}

fn row(id: &str) -> Json {
    record()
        .get("rows")
        .list()
        .iter()
        .find(|r| r.get("id").text() == id)
        .unwrap_or_else(|| panic!("no row {id}"))
        .clone()
}

fn yes(value: &Json) -> bool {
    matches!(value, Json::Bool(true))
}

fn lines(value: &Json) -> Vec<String> {
    value.list().iter().map(|l| l.text().to_string()).collect()
}

fn name_bytes(name: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..name.len()].copy_from_slice(name.as_bytes());
    out
}

/// The record's world at `p0`.
struct At {
    network: [u8; 32],
    p0: [u8; 32],
    p0_epoch: u64,
    /// The two hubs of `p0`'s state, in its order.
    hubs: [PeerId; 2],
    chain: Vec<SignedEntry>,
    state: State,
}

impl At {
    fn member(&self, name: &str) -> PeerId {
        self.state
            .members
            .iter()
            .find(|m| m.name == name_bytes(name))
            .unwrap_or_else(|| panic!("no member {name}"))
            .peer_id
    }
}

fn at_p0() -> At {
    let file = record();
    let world = file.get("world");
    let chain: Vec<SignedEntry> = ["e0", "e1", "add-hub2"]
        .iter()
        .map(|name| {
            let bytes = world.get("chain").get(name).get("signed_entry").bytes();
            SignedEntry::decode(&bytes).unwrap_or_else(|e| panic!("{name}: {e:?}"))
        })
        .collect();
    let p0 = world.get("chain").get("add-hub2");
    let machine = Machine::start(&P, chain.clone(), None).expect("the record's chain");
    let state = machine.log().state().clone();
    let at = At {
        network: world.get("network_id").array(),
        p0: p0.get("entry_id").array(),
        p0_epoch: p0.get("epoch").number(),
        hubs: [state.hubs[0].peer_id, state.hubs[1].peer_id],
        chain,
        state,
    };
    assert_eq!(machine.log().head(), at.p0, "the record's p0");
    at
}

/// charlie, started from a disk that holds the record's chain, with a session with each
/// hub (10 and 11).
fn charlie(at: &At) -> Host {
    let machine = Machine::start(&P, at.chain.clone(), None).expect("the record's chain");
    let mut disk = BTreeMap::new();
    disk.insert(FileId::State, files::state(&P, &machine.saved()));
    let mut host = Host::new(Role::Member, at.member("charlie"), disk);
    host.start();
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    host.session_up(at.hubs[0], 10);
    host.session_up(at.hubs[1], 11);
    host.sent.clear();
    host
}

fn head(host: &Host) -> [u8; 32] {
    host.node.machine().expect("running").log().head()
}

fn out(host: &Host) -> Vec<PeerId> {
    host.node.machine().expect("running").out()
}

fn entry_frame(host: &mut Host, from: PeerId, session: u32, entry: &SignedEntry) {
    host.frame(
        from,
        session,
        ENTRY,
        &Frame::Entry(entry.encode()).encode().1,
    );
}

/// A two-token re-root (tokA and tokB, by key record) on `prev` whose state is `state`,
/// naming `base_epoch`, co-signed by the active signer key s1.
fn reroot(at: &At, prev: [u8; 32], epoch: u64, base_epoch: u64, state: &State) -> SignedEntry {
    let change = Change::Reroot {
        lower: false,
        time: 1000,
        base_epoch,
        vetoes: Vec::new(),
        state: Box::new(state.clone()),
    };
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id: at.network,
        epoch,
        prev,
        change_type,
        change: bytes,
        state_hash: state.hash(&P),
    };
    let object = body.encode();
    let mut approvals: Vec<([u8; 34], [u8; 64])> = [Token::A, Token::B]
        .iter()
        .map(|t| (t.record(), t.sign(body.approval_label(), &object)))
        .collect();
    approvals.sort();
    let mut entry = SignedEntry {
        body,
        approvals: approvals
            .into_iter()
            .map(|(record, sig)| Approval::Keyed(record, sig))
            .collect(),
        device_sig: None,
        cosign: None,
    };
    entry.cosign = Some(hybrid_sign(
        &hybrid(0x24),
        b"k5r cosign",
        &entry.cosign_object(),
    ));
    entry
}

/// A notice against `peer` by tokA and tokB, stamped with `epoch`.
fn notice(at: &At, peer: PeerId, id: u8, epoch: u64) -> Vec<u8> {
    let mut notice = Notice {
        network_id: at.network,
        notice_id: [id; 8],
        peer_id: peer,
        epoch,
        approvals: Vec::new(),
    };
    let object = notice.signed_part();
    let mut approvals: Vec<([u8; 34], [u8; 64])> = [Token::A, Token::B]
        .iter()
        .map(|t| (t.record(), t.sign(b"k5r suspend", &object)))
        .collect();
    approvals.sort();
    notice.approvals = approvals;
    notice.encode()
}

/// A pass held by `holder` for charlie, for an hour, approved by tokA and tokB, naming
/// `head` (an entry at `head_epoch`) and stamped with `epoch`; its heartbeat is s1's,
/// naming that head.
fn pass(at: &At, id: u8, holder: PeerId, epoch: u64, head: [u8; 32], head_epoch: u64) -> Vec<u8> {
    pass_by(
        at,
        id,
        holder,
        epoch,
        head,
        head_epoch,
        &at.state.admin,
        [Token::A, Token::B],
    )
}

/// The same, approved by `tokens`, each named by its place in `admin`.
#[allow(clippy::too_many_arguments)]
fn pass_by(
    at: &At,
    id: u8,
    holder: PeerId,
    epoch: u64,
    head: [u8; 32],
    head_epoch: u64,
    admin: &[[u8; 34]],
    tokens: [Token; 2],
) -> Vec<u8> {
    let mut beat = Heartbeat {
        network_id: at.network,
        signer_gen: 1,
        issued: 1000,
        epoch: head_epoch,
        head,
        sig: Box::new([0; 3373]),
    };
    beat.sig = hybrid_sign(&hybrid(0x24), b"k5r heartbeat", &beat.signed_part());
    let mut pass = Pass {
        network_id: at.network,
        pass_id: [id; 8],
        epoch,
        head,
        holder,
        dur: 3600,
        targets: vec![at.member("charlie")],
        heartbeat: beat,
        approvals: [(0, [0; 64]); 2],
    };
    let object = pass.signed_part();
    let mut approvals: Vec<(u8, [u8; 64])> = tokens
        .iter()
        .map(|t| {
            let index = admin
                .iter()
                .position(|r| r == &t.record())
                .expect("a token");
            (index as u8, t.sign(b"k5r pass", &object))
        })
        .collect();
    approvals.sort_by_key(|(index, _)| *index);
    pass.approvals = [approvals[0], approvals[1]];
    pass.encode()
}

/// CN26 (§2.4: "the entry and the new head are saved to disk, then the removed machines'
/// sessions are erased, in that order"). charlie accepts a removal of bravo (0x02, by
/// tokA alone: `remove_need` 1). Until the write has landed bravo is not forgotten. It
/// crashes between the save and the erasing (the write is on the disk; the node was
/// never told) and restarts from its disk: its head is the removal, the record's
/// `head_after_restart`, and bravo is out. And the other order, a crash BEFORE the save:
/// it restarts at `p0` with bravo in.
#[test]
fn cn26_a_crash_between_saving_a_removal_and_erasing_the_sessions() {
    let r = row("CN26");
    let at = at_p0();
    let bravo = at.member("bravo");
    let change = Change::Remove(bravo);
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id: at.network,
        epoch: at.p0_epoch + 1,
        prev: at.p0,
        change_type,
        change: bytes,
        state_hash: judge::state_after(&at.state, &change).hash(&P),
    };
    let removal = signed_entry(&at.state, body, &[Token::A], None, CoSigner::Active);
    let id = removal.body.entry_id(&P);
    assert_eq!(
        id,
        r.get("head_after_restart").array::<32>(),
        "the record's removal, by its id"
    );
    for saved in [true, false] {
        let what = if saved {
            "saved, then the crash"
        } else {
            "the crash before the save"
        };
        let mut host = charlie(&at);
        assert!(!out(&host).contains(&bravo), "{what}: bravo is in at p0");
        // What the node has told its daemon of the roster so far.
        let said = |host: &Host| {
            host.trace
                .iter()
                .filter(|line| line.starts_with("Roster") || line.starts_with("Policy"))
                .count()
        };
        let before = said(&host);
        host.hold_writes = true;
        entry_frame(&mut host, at.hubs[0], 10, &removal);
        assert_eq!(host.node.counts().entries_applied, 1, "{what}");
        assert!(
            host.held.iter().any(|(_, file, _)| *file == FileId::State),
            "{what}: the save is asked for"
        );
        // Nothing of the removal is said before the save has landed: no `Forget`, and
        // no new roster or policy (charlie has no session with bravo in this world, so
        // the `Forget` alone would show nothing; the roster it tells its daemon does).
        assert!(
            host.forgot.is_empty() && said(&host) == before,
            "{what}: nothing is erased or said before the save has landed"
        );
        if saved {
            // The write reaches the disk, and the process dies before it is told.
            assert!(yes(r.get("crashed_between_save_and_erase")));
            for (_, file, bytes) in std::mem::take(&mut host.held) {
                host.files.insert(file, bytes);
            }
        }
        host.crash();
        assert!(host.ready.is_some(), "{what}: {:?}", host.alarms);
        if saved {
            assert_eq!(head(&host), id, "{what}: the head is the removal");
            assert!(out(&host).contains(&bravo), "{what}: bravo is out");
            assert!(!host.admits.contains_key(&bravo), "{what}");
            assert!(!yes(r.get("bravo_admitted")));
        } else {
            assert_eq!(head(&host), at.p0, "{what}: the head is p0");
            assert!(!out(&host).contains(&bravo), "{what}: bravo is in");
        }
    }
}

/// CN93, at a machine (§4.3: "a false `base_epoch` and what it buys"). The re-root at
/// `p0` naming `base_epoch` 5, which the signer refuses (`tests/base_epoch.rs` in
/// k5-signer), is co-signed all the same by s1's key, used outside the signer. charlie
/// applies it and judges notices by the value it names: one against bravo stamped 5 is
/// acted on and passed on; one against alpha stamped 1 is refused.
#[test]
fn cn93_a_machine_judges_notices_by_the_base_epoch_its_re_root_names() {
    let r = row("CN93-CN52");
    let at = at_p0();
    let (alpha, bravo) = (at.member("alpha"), at.member("bravo"));
    let mut host = charlie(&at);
    let forged = reroot(&at, at.p0, at.p0_epoch + 1, 5, &at.state);
    entry_frame(&mut host, at.hubs[0], 10, &forged);
    let applied = head(&host) == forged.body.entry_id(&P);
    assert_eq!(applied, yes(r.get("charlie_applied")), "{:?}", host.alarms);
    host.sent.clear();
    let (acted, refused) = (
        host.node.counts().notices_acted,
        host.node.counts().notices_refused,
    );
    let five = notice(&at, bravo, 5, 5);
    host.frame(at.hubs[0], 10, SUSPENSION, &five);
    assert_eq!(
        host.node.counts().notices_acted == acted + 1 && out(&host).contains(&bravo),
        yes(r.get("notice_stamped_5_acted_on")),
        "the notice stamped 5"
    );
    // Passed on: to the session it did not come on.
    let passed_on: Vec<PeerId> = host
        .sent
        .iter()
        .filter(|(_, ctype, body)| *ctype == SUSPENSION && body == &five)
        .map(|(to, _, _)| *to)
        .collect();
    assert_eq!(passed_on, [at.hubs[1]], "passed on, and not back");
    let one = notice(&at, alpha, 1, 1);
    host.frame(at.hubs[0], 10, SUSPENSION, &one);
    assert_eq!(
        out(&host).contains(&alpha),
        yes(r.get("notice_stamped_1_acted_on")),
        "the notice stamped 1"
    );
    assert_eq!(host.node.counts().notices_refused, refused + 1);
    assert_eq!(host.node.counts().notices_acted, acted + 1);
    // The record's four lines, in its order: applied, acted, passed on, refused.
    assert_eq!(
        lines(r.get("log")),
        [
            "> APPLY charlie the same, co-signed by s1 outside the signer",
            "> ACT charlie notice stamped 5",
            "> PASSON charlie notice stamped 5",
            "> REFUSE charlie notice stamped 1",
        ]
    );
}

/// CN121 (§10: "Passed for `dur`, or until M restarts or accepts a re-root"; a kept
/// notice is in memory only). charlie honours a pass Q of alpha's and keeps a notice
/// against bravo stamped with a re-root R it lacks; it restarts: the pass has ended and
/// the kept notice is lost; Q again is refused, its id being remembered; R comes, and
/// the lost notice is not acted on; given again it is; a pass Q2 under R is honoured,
/// and a re-root R3 on R ends it. **The record's words do not give** the passes' `dur`
/// (here an hour) or R's and R3's states (here `p0`'s own). The pass ids are the
/// record's (`9a…`, `9c…`, from its `PASSEND` lines).
#[test]
fn cn121_a_restart_and_a_re_root_each_end_a_pass_and_a_kept_notice_is_lost() {
    let r = row("CN121");
    let at = at_p0();
    let (alpha, bravo) = (at.member("alpha"), at.member("bravo"));
    let passed = |host: &Host| host.node.machine().expect("running").passed();
    let mut host = charlie(&at);
    host.session_up(alpha, 1);
    let q = pass(&at, 0x9a, alpha, 0, at.p0, at.p0_epoch);
    host.frame(alpha, 1, PASS, &q);
    assert_eq!(
        passed(&host) == [alpha],
        yes(r.get("before_restart").get("Q honoured")),
        "Q: {:?}",
        host.alarms
    );
    assert_eq!(host.node.counts().passes_accepted, 1);
    // A notice stamped with R's epoch, which charlie has not got: kept.
    let r_epoch = at.p0_epoch + 1;
    let n = notice(&at, bravo, 0x21, r_epoch);
    host.frame(at.hubs[0], 10, SUSPENSION, &n);
    assert_eq!(
        host.node.counts().notices_kept == 1,
        yes(r.get("before_restart").get("notice kept"))
    );
    assert!(!out(&host).contains(&bravo));
    // The restart.
    host.crash();
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    host.session_up(at.hubs[0], 20);
    host.session_up(at.hubs[1], 21);
    host.session_up(alpha, 2);
    assert_eq!(
        !passed(&host).is_empty(),
        yes(r.get("after_restart").get("Q honoured"))
    );
    assert!(!yes(r.get("after_restart").get("notice kept")));
    // Q again: refused, and before any signature (its id is on the disk).
    host.frame(alpha, 2, PASS, &q);
    assert_eq!(
        !passed(&host).is_empty(),
        yes(r.get("q_again_honoured")),
        "Q again"
    );
    assert_eq!(host.node.counts().passes_accepted, 0);
    assert_eq!(host.node.counts().passes_refused, 1);
    // R comes: the notice that was kept before the restart is gone, so nothing is
    // acted on and bravo stays in.
    let big_r = reroot(&at, at.p0, r_epoch, 0, &at.state);
    entry_frame(&mut host, at.hubs[0], 20, &big_r);
    let r_id = big_r.body.entry_id(&P);
    assert_eq!(head(&host), r_id, "R is applied: {:?}", host.alarms);
    assert_eq!(
        !out(&host).contains(&bravo),
        yes(r.get("bravo_admitted_when_R_comes"))
    );
    assert_eq!(host.node.counts().notices_acted, 0);
    // The notice again: acted on.
    host.frame(at.hubs[0], 20, SUSPENSION, &n);
    assert_eq!(
        out(&host).contains(&bravo),
        yes(r.get("notice_again_acted_on"))
    );
    // Q2 under R.
    let q2 = pass(&at, 0x9c, alpha, r_epoch, r_id, r_epoch);
    host.frame(alpha, 2, PASS, &q2);
    assert_eq!(
        passed(&host) == [alpha],
        yes(r.get("q2_honoured")),
        "Q2: {:?}",
        host.alarms
    );
    // R3 on R ends it.
    let r3 = reroot(&at, r_id, r_epoch + 1, r_epoch, &at.state);
    entry_frame(&mut host, at.hubs[0], 20, &r3);
    assert_eq!(head(&host), r3.body.entry_id(&P), "R3 is applied");
    assert_eq!(!passed(&host).is_empty(), yes(r.get("q2_after_R3")));
    // The record's ids for the two passes.
    let log = lines(r.get("log"));
    assert!(log.contains(&"> PASSEND charlie 9a9a9a9a9a9a9a9a".to_string()));
    assert!(log.contains(&"> PASSEND charlie 9c9c9c9c9c9c9c9c".to_string()));
}

/// R of CN56: a two-token re-root at `p0` whose state drops tokC from the admin list
/// and lists tokD.
fn r_without_c(at: &At) -> (SignedEntry, State) {
    let mut state = at.state.clone();
    let (c, d) = (Token::C.record(), Token::D.record());
    assert!(state.admin.contains(&c) && !state.admin.contains(&d));
    state.admin.retain(|record| record != &c);
    state.admin.push(d);
    state.admin.sort();
    (reroot(at, at.p0, at.p0_epoch + 1, 0, &state), state)
}

/// The asks for entries sent since the last look, by peer.
fn asks(host: &Host) -> Vec<PeerId> {
    host.sent
        .iter()
        .filter(|(_, ctype, _)| *ctype == GET_ENTRIES)
        .map(|(to, _, _)| *to)
        .collect()
}

fn passed(host: &Host) -> Vec<PeerId> {
    host.node.machine().expect("running").passed()
}

/// charlie at `p0` with a session with alpha (1) besides its hubs'.
fn charlie_and_alpha(at: &At) -> (Host, PeerId) {
    let alpha = at.member("alpha");
    let mut host = charlie(at);
    host.session_up(alpha, 1);
    host.sent.clear();
    (host, alpha)
}

/// CN56 (§10 step 2: "If M doesn't hold [`head`], M fetches the entries from the holder
/// first, including any re-root on the way; then it judges the approvals and the epoch
/// against the new state"). charlie holds `p0` and not R. alpha presents a pass that
/// names R as `head`, stamped with R's epoch. The record's three cases: approved by tokA
/// and tokD, which R lists: charlie fetches R from alpha and honours the pass; approved
/// by tokA and tokC, which R drops: R is applied and the pass is refused against R's
/// state; and entries that do not validate: the pass is refused and R is not applied.
/// **The record's words do not give** how the entries fail to validate: here R with one
/// bit of its co-signature flipped. In the tokC case the pass names its approvers by
/// their places in `p0`'s admin list, the only list that has tokC.
#[test]
fn cn56_a_pass_whose_head_the_machine_lacks_is_judged_after_the_fetch() {
    let r = row("CN56");
    let cases = r.get("cases");
    let at = at_p0();
    let (big_r, r_state) = r_without_c(&at);
    let (r_id, r_epoch) = (big_r.body.entry_id(&P), at.p0_epoch + 1);
    let ask = Frame::GetEntries {
        from_epoch: at.p0_epoch + 1,
        count: 64,
        want: [0; 32],
    }
    .encode()
    .1;
    let by_name = Frame::GetEntries {
        from_epoch: 0,
        count: 1,
        want: r_id,
    }
    .encode()
    .1;
    for (name, admin, tokens, good) in [
        (
            "approved by tokA and tokD (tokD listed by R)",
            &r_state.admin,
            [Token::A, Token::D],
            true,
        ),
        (
            "approved by tokA and tokC (tokC dropped by R)",
            &at.state.admin,
            [Token::A, Token::C],
            true,
        ),
        (
            "the entries do not validate",
            &r_state.admin,
            [Token::A, Token::D],
            false,
        ),
    ] {
        let case = cases.get(name);
        let (mut host, alpha) = charlie_and_alpha(&at);
        let q = pass_by(&at, 0x51, alpha, r_epoch, r_id, r_epoch, admin, tokens);
        host.frame(alpha, 1, PASS, &q);
        // The record's FETCH line: the pass waits, nothing is honoured or refused yet,
        // and alpha is asked for what is above charlie's head, first of all.
        assert_eq!(host.node.counts().passes_waited, 1, "{name}");
        assert_eq!(
            (
                host.node.counts().passes_accepted,
                host.node.counts().passes_refused
            ),
            (0, 0),
            "{name}: not judged before its head is on the chain"
        );
        assert!(passed(&host).is_empty(), "{name}");
        assert_eq!(asks(&host).first(), Some(&alpha), "{name}: alpha is asked");
        assert!(
            host.sent
                .iter()
                .any(|(to, ctype, body)| *to == alpha && *ctype == GET_ENTRIES && body == &ask),
            "{name}: for the entries above its head"
        );
        assert!(
            host.sent
                .iter()
                .any(|(to, ctype, body)| *to == alpha && *ctype == GET_ENTRIES && body == &by_name),
            "{name}: and for its head by name"
        );
        // alpha gives R, or an R that does not validate.
        let mut given = big_r.clone();
        if !good {
            let sig = given.cosign.as_mut().expect("co-signed");
            sig[0] ^= 1;
        }
        entry_frame(&mut host, alpha, 1, &given);
        assert_eq!(
            head(&host) == r_id,
            yes(case.get("R applied")),
            "{name}: R applied: {:?}",
            host.alarms
        );
        assert_eq!(
            passed(&host) == [alpha],
            yes(case.get("honoured")),
            "{name}: honoured"
        );
        let counts = host.node.counts();
        assert_eq!(
            (counts.passes_accepted, counts.passes_refused),
            if yes(case.get("honoured")) {
                (1, 0)
            } else {
                (0, 1)
            },
            "{name}"
        );
    }
    let Json::Object(all) = cases else {
        panic!("cases");
    };
    assert_eq!(all.len(), 3, "the record's three cases, and no other");
}

/// The times alpha was asked for the entries above `p0`, as the record counts them.
struct Asks {
    looked: usize,
    at: Vec<u64>,
    alpha: PeerId,
    ask: Vec<u8>,
}

impl Asks {
    fn note(&mut self, host: &Host) {
        let now = host.ms / 1000;
        for (to, ctype, body) in &host.sent[self.looked..] {
            if *to == self.alpha && *ctype == GET_ENTRIES && body == &self.ask {
                self.at.push(now);
            }
        }
        self.looked = host.sent.len();
    }
}

fn hex8(id: &[u8; 8]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// CN165 on the reference's record (`vectors/control/ref/node/node-pass-waits.json`,
/// control draft 95): its six cases at a real node, at the record's seconds (the clock
/// starts at 100). The passes are built here from the record's words with the
/// harness's test keys, with the record's `pass_id`s (`a1…`, `a2…`, `a3…`); what is
/// compared at each of the record's snapshots is the passes honoured (by id), the ids
/// saved, how many passes wait, and the seconds at which alpha was asked for the
/// entries above `p0`. **Outcome only:** the record gives no bytes for a pass or for R.
/// **What this node does besides,** and the record does not count: it also asks alpha
/// for the pass's `head` by name, and the hubs it has sessions with for the same
/// entries (an ordinary catch-up asks them too).
#[test]
fn cn165_the_references_six_cases_of_a_pass_that_waits() {
    let record = json::vector("node/node-pass-waits");
    let row = record.get("rows").list()[0].clone();
    assert_eq!(row.get("id").text(), "CN165");
    let cases = row.get("cases");
    let at = at_p0();
    let (big_r, r_state) = r_without_c(&at);
    let (r_id, r_epoch) = (big_r.body.entry_id(&P), at.p0_epoch + 1);
    let under_r = |id: u8, alpha: PeerId| {
        pass_by(
            &at,
            id,
            alpha,
            r_epoch,
            r_id,
            r_epoch,
            &r_state.admin,
            [Token::A, Token::D],
        )
    };
    // charlie with its clock at 100 s, a session with alpha, and the count of asks.
    let begin = || {
        let alpha = at.member("alpha");
        let mut host = charlie(&at);
        host.tick(100);
        host.session_up(alpha, 1);
        host.sent.clear();
        let ask = Frame::GetEntries {
            from_epoch: at.p0_epoch + 1,
            count: 64,
            want: [0; 32],
        }
        .encode()
        .1;
        let asks = Asks {
            looked: 0,
            at: Vec::new(),
            alpha,
            ask,
        };
        (host, alpha, asks)
    };
    // The clock to `second`, one second at a time, each ask stamped with its own second.
    let to = |host: &mut Host, asks: &mut Asks, second: u64| {
        asks.note(host);
        let now = host.ms / 1000;
        assert!(second >= now, "time runs forward");
        for _ in now..second {
            host.tick(1);
            asks.note(host);
        }
    };
    // One of the record's snapshots against the node.
    let same = |what: &str, snap: &Json, host: &Host, asks: &Asks| {
        let machine = host.node.machine().expect("running");
        let honoured: Vec<String> = machine.passes().iter().map(hex8).collect();
        assert_eq!(honoured, lines(snap.get("honoured")), "{what}: honoured");
        let saved: Vec<String> = [[0xa1; 8], [0xa2; 8], [0xa3; 8]]
            .iter()
            .filter(|id| machine.pass_seen(id))
            .map(hex8)
            .collect();
        assert_eq!(saved, lines(snap.get("ids saved")), "{what}: ids saved");
        assert_eq!(
            host.node.passes_waiting().len(),
            snap.get("waiting").list().len(),
            "{what}: waiting"
        );
        let theirs: Vec<u64> = snap
            .get("GET_ENTRIES asked (t, above)")
            .list()
            .iter()
            .map(|pair| pair.list()[0].number())
            .collect();
        assert_eq!(asks.at, theirs, "{what}: the seconds alpha was asked");
    };

    // (a) R comes from alpha at 105.
    let c = cases.get("(a)");
    let (mut host, alpha, mut asks) = begin();
    host.frame(alpha, 1, PASS, &under_r(0xa1, alpha));
    asks.note(&host);
    same("(a) on arrival", c.get("on arrival"), &host, &asks);
    for second in 101..=105 {
        to(&mut host, &mut asks, second);
        assert_eq!(
            !passed(&host).is_empty(),
            yes(c.get("honoured before R (t 100 to 105)")),
            "(a) at {second}"
        );
    }
    entry_frame(&mut host, alpha, 1, &big_r);
    asks.note(&host);
    same("(a) after R", c.get("after R at 105"), &host, &asks);

    // (b) a second pass on the session takes the first's place.
    let c = cases.get("(b)");
    let (mut host, alpha, mut asks) = begin();
    host.frame(alpha, 1, PASS, &under_r(0xa1, alpha));
    to(&mut host, &mut asks, 101);
    host.frame(alpha, 1, PASS, &under_r(0xa2, alpha));
    asks.note(&host);
    same("(b) after P2", c.get("after P2"), &host, &asks);
    to(&mut host, &mut asks, 102);
    entry_frame(&mut host, alpha, 1, &big_r);
    asks.note(&host);
    same("(b) after R", c.get("after R"), &host, &asks);

    // (c) alpha gives a refused entry: R with its last byte flipped.
    let c = cases.get("(c)");
    let (mut host, alpha, mut asks) = begin();
    let p = under_r(0xa1, alpha);
    host.frame(alpha, 1, PASS, &p);
    to(&mut host, &mut asks, 101);
    let mut bad = big_r.encode();
    *bad.last_mut().expect("bytes") ^= 1;
    host.frame(alpha, 1, ENTRY, &Frame::Entry(bad).encode().1);
    asks.note(&host);
    same(
        "(c) after the refused entry",
        c.get("after the refused entry"),
        &host,
        &asks,
    );
    assert_ne!(head(&host), r_id);
    to(&mut host, &mut asks, 102);
    host.frame(alpha, 1, PASS, &p);
    to(&mut host, &mut asks, 103);
    entry_frame(&mut host, alpha, 1, &big_r);
    asks.note(&host);
    same(
        "(c) the same pass again",
        c.get("the same pass again"),
        &host,
        &asks,
    );

    // (d) alpha's session ends at 130.
    let c = cases.get("(d)");
    let (mut host, alpha, mut asks) = begin();
    let p = under_r(0xa1, alpha);
    host.frame(alpha, 1, PASS, &p);
    to(&mut host, &mut asks, 130);
    host.session_down(alpha, 1);
    asks.note(&host);
    same(
        "(d) after the session ends",
        c.get("after the session ends at 130"),
        &host,
        &asks,
    );
    to(&mut host, &mut asks, 140);
    host.session_up(alpha, 2);
    host.frame(alpha, 2, PASS, &p);
    to(&mut host, &mut asks, 141);
    entry_frame(&mut host, alpha, 2, &big_r);
    asks.note(&host);
    same(
        "(d) the same pass again",
        c.get("the same pass again at 140"),
        &host,
        &asks,
    );

    // (e) no entry comes: refused at 600 seconds and not at 599.
    let c = cases.get("(e)");
    let (mut host, alpha, mut asks) = begin();
    let p = under_r(0xa1, alpha);
    host.frame(alpha, 1, PASS, &p);
    to(&mut host, &mut asks, 699);
    assert_eq!(
        host.node.passes_waiting().len(),
        c.get("599 s after it arrived (t 699)").list().len(),
        "(e) at 699"
    );
    assert_eq!(host.node.passes_waiting(), [[0xa1; 8]]);
    to(&mut host, &mut asks, 700);
    asks.note(&host);
    same("(e) at 700", c.get("600 s after (t 700)"), &host, &asks);
    to(&mut host, &mut asks, 710);
    host.frame(alpha, 1, PASS, &p);
    to(&mut host, &mut asks, 711);
    entry_frame(&mut host, alpha, 1, &big_r);
    asks.note(&host);
    same(
        "(e) the same pass again",
        c.get("the same pass again at 710"),
        &host,
        &asks,
    );

    // (f) a seen id never waits.
    let c = cases.get("(f)");
    let (mut host, alpha, mut asks) = begin();
    host.frame(
        alpha,
        1,
        PASS,
        &pass(&at, 0xa3, alpha, 0, at.p0, at.p0_epoch),
    );
    let first: Vec<String> = host
        .node
        .machine()
        .expect("running")
        .passes()
        .iter()
        .map(hex8)
        .collect();
    assert_eq!(first, lines(c.get("Q honoured first")));
    let sent = host.sent.len();
    host.frame(alpha, 1, PASS, &under_r(0xa3, alpha));
    asks.note(&host);
    same("(f) then", c.get("then"), &host, &asks);
    assert_eq!(host.sent.len(), sent, "(f): nothing at all is asked");
    assert_eq!(host.node.counts().passes_waited, 0);

    let Json::Object(all) = cases else {
        panic!("cases");
    };
    assert_eq!(all.len(), 6, "the record's six cases, and no other");
}

/// Beside the record: both of this node's asks are answered, so R comes twice, the
/// second while the first waits for the disk. The copy refuses nothing, and the pass is
/// honoured when R is saved, not before.
#[test]
fn a_waiting_pass_is_judged_when_its_head_is_saved_and_a_second_copy_harms_nothing() {
    let at = at_p0();
    let (big_r, r_state) = r_without_c(&at);
    let (r_id, r_epoch) = (big_r.body.entry_id(&P), at.p0_epoch + 1);
    let (mut host, alpha) = charlie_and_alpha(&at);
    let q = pass_by(
        &at,
        0x66,
        alpha,
        r_epoch,
        r_id,
        r_epoch,
        &r_state.admin,
        [Token::A, Token::D],
    );
    host.frame(alpha, 1, PASS, &q);
    host.hold_writes = true;
    entry_frame(&mut host, alpha, 1, &big_r);
    entry_frame(&mut host, alpha, 1, &big_r);
    assert!(passed(&host).is_empty(), "not before R is saved");
    host.hold_writes = false;
    host.land();
    assert_eq!(passed(&host), [alpha], "{:?}", host.alarms);
    assert_eq!(host.node.counts().passes_refused, 0);
}

/// §10: "Passed for `dur`". At a node to which nothing arrives, run only when it asks
/// to be (as the daemon runs it): the pass ends in its own second, and the daemon is
/// told then. The pass comes 7 seconds in, so that its end is on no 60-second mark of
/// the node's (its `est` save, its `HEAD`s): a node that did not ask for the second
/// itself would find the end at the next of those, up to 60 seconds late, and the
/// holder would be passed that long past its pass.
#[test]
fn a_pass_ends_at_a_quiet_node_in_its_own_second() {
    let at = at_p0();
    let (mut host, alpha) = charlie_and_alpha(&at);
    host.quiet(7);
    let before = host.admits.get(&alpha).copied();
    let q = pass(&at, 0x9a, alpha, 0, at.p0, at.p0_epoch);
    host.frame(alpha, 1, PASS, &q);
    assert_eq!(passed(&host), [alpha], "{:?}", host.alarms);
    let during = host.admits.get(&alpha).copied();
    assert_ne!(during, before, "the pass changes what the daemon is told");
    let end = host.ms + 4_000_000;
    while passed(&host) == [alpha] {
        assert!(host.quiet_step(end), "the pass never ended");
    }
    assert_eq!(host.ms, (7 + 3600) * 1000, "an hour after it was honoured");
    assert_eq!(
        host.admits.get(&alpha).copied(),
        before,
        "and the daemon is told"
    );
}

/// §7: a kept notice is held "for at most 600 seconds". At a quiet node, run only when
/// it asks to be: dropped 600 seconds after it came, 7 seconds in.
#[test]
fn a_kept_notice_is_dropped_at_a_quiet_node_600_seconds_after_it_came() {
    let at = at_p0();
    let bravo = at.member("bravo");
    let mut host = charlie(&at);
    host.quiet(7);
    let n = notice(&at, bravo, 0x21, at.p0_epoch + 1);
    host.frame(at.hubs[0], 10, SUSPENSION, &n);
    assert_eq!(host.node.counts().notices_kept, 1, "{:?}", host.alarms);
    assert_eq!(host.node.counts().notices_dropped, 0);
    let end = host.ms + 700_000;
    while host.node.counts().notices_dropped == 0 {
        assert!(host.quiet_step(end), "the kept notice was never dropped");
    }
    assert_eq!(host.ms, (7 + 600) * 1000);
    assert_eq!(host.node.counts().notices_dropped, 1);
}
