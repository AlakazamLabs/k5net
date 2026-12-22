//! Slice 7: which sessions exist (`k5net-policy-v1.md` §2; AC4, "a pair that may not
//! talk has no session"), at real nodes. The node says of every peer whether it is
//! admitted (`Effect::Admit`) or not (nothing, or `Effect::Forget`); K5P answers no
//! handshake of a peer that is not admitted (K5P §2), so "the daemon holds an
//! admission for it" is "a session can exist".
//!
//! The world is the reference's chain at CV2's e1: alpha (role 1), bravo (role 2),
//! charlie (role 4), the signer's machine (role 5), and one rule, "role 1 to any, TCP
//! 22". So alpha may talk with bravo and with charlie; bravo and charlie may not talk;
//! nobody talks with the signer's machine. (`may_talk` itself is held to the
//! reference's AV5 in `k5-control`.)

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use std::collections::BTreeMap;

use judge::timecase::Kc;
use judge::{CoSigner, Token, signed_entry};
use k5control::apply::apply;
use k5control::entry::{Body, Change};
use k5control::frames::Frame;
use k5control::state::Rule;
use k5node::files;
use k5node::{FileId, PeerId, Role};
use k5signer::Records;
use sim::setup::{disk, member, started, world};
use sim::{Host, P};

const ENTRY: u8 = 0x12;

fn signer_of(kc: &Kc) -> PeerId {
    kc.world
        .state
        .members
        .iter()
        .find(|m| m.role == 5)
        .expect("the signer's machine")
        .peer_id
}

/// Which of these peers the daemon holds an admission for, by name.
fn admitted(host: &Host, peers: &BTreeMap<&'static str, PeerId>) -> Vec<&'static str> {
    peers
        .iter()
        .filter(|(_, id)| host.admits.contains_key(*id))
        .map(|(name, _)| *name)
        .collect()
}

fn everyone(kc: &Kc) -> BTreeMap<&'static str, PeerId> {
    BTreeMap::from([
        ("alpha", member(kc, "alpha")),
        ("bravo", member(kc, "bravo")),
        ("charlie", member(kc, "charlie")),
        ("hub a", kc.hubs["ha"]),
        ("hub b", kc.hubs["hb"]),
        ("signer", signer_of(kc)),
    ])
}

#[test]
fn ac4_a_member_has_a_session_only_with_hubs_and_with_members_a_rule_connects_it_to() {
    let kc = world(&["HUBS 2"]);
    let all = everyone(&kc);
    // The one rule of this state, so the cases below are the world's and not a guess.
    let rules = &kc.world.state.rules;
    assert_eq!(rules.len(), 1);
    assert_eq!(
        (
            rules[0].from_kind,
            rules[0].from[0],
            rules[0].to_kind,
            rules[0].proto
        ),
        (1, 1, 0, 6),
        "role 1 to any, TCP"
    );
    // Policy §2's table, row by row, at each member.
    for (me, want) in [
        ("alpha", vec!["bravo", "charlie", "hub a", "hub b"]),
        // No rule connects bravo and charlie: "No handshake is answered and no session
        // exists." Each still has its hubs, and alpha.
        ("bravo", vec!["alpha", "hub a", "hub b"]),
        ("charlie", vec!["alpha", "hub a", "hub b"]),
    ] {
        let host = started(Role::Member, all[me], disk(&kc, Some((1000, 1000))));
        assert!(host.ready.is_some(), "{me}: {:?}", host.alarms);
        assert_eq!(admitted(&host, &all), want, "at {me}");
    }
    // At a hub, a member's admission is the control plane's answer alone: every
    // member, the signer's machine too, and the other hub.
    let host = started(Role::Hub, all["hub a"], disk(&kc, Some((1000, 1000))));
    assert_eq!(
        admitted(&host, &all),
        ["alpha", "bravo", "charlie", "hub b", "signer"],
        "at a hub"
    );
    // "The signer's machine has sessions with hubs only."
    let mut signer_disk = disk(&kc, None);
    signer_disk.insert(
        FileId::SignerRecord,
        files::signer_record(&P, &Records::default()),
    );
    signer_disk.insert(FileId::SignerTime, files::signer_time(&P, 990));
    let host = started(Role::Signer, all["signer"], signer_disk);
    assert!(host.ready.is_some(), "the signer: {:?}", host.alarms);
    assert_eq!(
        admitted(&host, &all),
        ["hub a", "hub b"],
        "at the signer's machine"
    );
}

/// An entry that sets the rules, on the world's head, approved by two of the
/// harness's test tokens and co-signed by its signer key; the world takes it.
fn set_rules(kc: &mut Kc, rules: Vec<Rule>) -> Vec<u8> {
    let state = kc.world.state.clone();
    let change = Change::SetRules(rules);
    let after = apply(&P, &state, &change).expect("the rules are set");
    let last = kc.world.chain.last().expect("a chain");
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id: kc.world.chain[0].body.entry_id(&P),
        epoch: last.body.epoch + 1,
        prev: last.body.entry_id(&P),
        change_type,
        change: bytes,
        state_hash: after.hash(&P),
    };
    let entry = signed_entry(&state, body, &[Token::A, Token::B], None, CoSigner::Active);
    let bytes = entry.encode();
    kc.world.chain.push(entry);
    kc.world.state = after;
    bytes
}

#[test]
fn a_rule_added_by_an_entry_makes_the_session_and_one_taken_away_ends_it() {
    // "This is checked again whenever the working state changes" (policy §2).
    let mut kc = world(&["HUBS 2"]);
    let all = everyone(&kc);
    let (hub, charlie) = (all["hub a"], all["charlie"]);
    let mut host = started(Role::Member, all["bravo"], disk(&kc, Some((1000, 1000))));
    host.session_up(hub, 1);
    assert_eq!(admitted(&host, &all), ["alpha", "hub a", "hub b"]);
    // A rule "role 4 to role 2, TCP 443" joins the first: charlie and bravo may talk
    // (either direction of a rule connects a pair).
    let first = kc.world.state.rules[0];
    let role = |n: u8| {
        let mut id = [0u8; 16];
        id[0] = n;
        id
    };
    let four_to_two = Rule {
        from_kind: 1,
        from: role(4),
        to_kind: 1,
        to: role(2),
        proto: 6,
        port_lo: 443,
        port_hi: 443,
    };
    let added = set_rules(&mut kc, vec![first, four_to_two]);
    host.frame(hub, 1, ENTRY, &Frame::Entry(added).encode().1);
    assert_eq!(
        admitted(&host, &all),
        ["alpha", "charlie", "hub a", "hub b"],
        "the rule is in: {:?}",
        host.alarms
    );
    assert!(host.forgot.is_empty());
    // The rules are set back: the session with charlie is over, at once, and nothing
    // else moves.
    let back = set_rules(&mut kc, vec![first]);
    host.frame(hub, 1, ENTRY, &Frame::Entry(back).encode().1);
    assert_eq!(admitted(&host, &all), ["alpha", "hub a", "hub b"]);
    assert_eq!(host.forgot, [charlie], "the daemon is told to forget it");
    // No rules at all: only the hubs are left.
    let none = set_rules(&mut kc, Vec::new());
    host.frame(hub, 1, ENTRY, &Frame::Entry(none).encode().1);
    assert_eq!(admitted(&host, &all), ["hub a", "hub b"]);
    assert_eq!(host.forgot, [charlie, all["alpha"]]);
}

#[test]
fn a_session_the_daemon_reports_with_a_peer_the_node_did_not_admit_is_a_fault() {
    // K5P answers no handshake of a peer the node did not admit, so an honest daemon
    // never reports such a session. One that does: nothing is kept for it, the alarm is
    // raised, and the daemon is told to forget the peer.
    let kc = world(&["HUBS 2"]);
    let all = everyone(&kc);
    let (hub, charlie) = (all["hub a"], all["charlie"]);
    let mut host = started(Role::Member, all["bravo"], disk(&kc, Some((1000, 1000))));
    host.session_up(hub, 1);
    host.sent.clear();
    host.alarms.clear();
    for (who, peer) in [
        ("a member no rule connects it to", charlie),
        ("the signer's machine", all["signer"]),
        ("a peer no state names", [0xC3; 16]),
    ] {
        let refused = host.node.counts().sessions_refused;
        host.session_up(peer, 4);
        assert_eq!(host.node.counts().sessions_refused, refused + 1, "{who}");
        assert_eq!(host.forgot.last(), Some(&peer), "{who}: Forget");
        assert!(
            host.alarms
                .iter()
                .any(|a| format!("{a:?}").contains("did not admit")),
            "{who}: {:?}",
            host.alarms
        );
        assert!(
            host.sent.iter().all(|(to, _, _)| *to != peer),
            "{who}: nothing is sent to it: {:?}",
            host.sent
        );
        host.alarms.clear();
    }
    // Nothing was kept for those sessions: an entry that comes from the hub is passed
    // on to nobody (bravo has no other session), and a frame from charlie's "session"
    // changes nothing.
    let first = kc.world.state.rules[0];
    let mut kc = kc;
    let set = set_rules(&mut kc, vec![first, first]);
    let applied = host.node.counts().entries_applied;
    host.frame(charlie, 4, ENTRY, &Frame::Entry(set.clone()).encode().1);
    assert_eq!(
        host.node.counts().entries_applied,
        applied,
        "not taken from it"
    );
    host.sent.clear();
    host.frame(hub, 1, ENTRY, &Frame::Entry(set).encode().1);
    assert_eq!(host.node.counts().entries_applied, applied + 1);
    assert!(
        host.sent.iter().all(|(to, _, _)| *to == hub),
        "passed on to no session that was refused: {:?}",
        host.sent
    );
    // An admitted peer's session is taken as before.
    let refused = host.node.counts().sessions_refused;
    host.session_up(all["alpha"], 2);
    assert_eq!(host.node.counts().sessions_refused, refused);
}

/// Interface v2.18: each `PolicyMember` carries its member's `name` as the working
/// state holds it, zero-padded, unchanged: every member of the state is given with its
/// own name, and each name is the state's.
#[test]
fn the_policy_gives_each_member_its_name_as_the_state_holds_it() {
    let kc = world(&["HUBS 2"]);
    let all = everyone(&kc);
    let host = started(Role::Member, all["alpha"], disk(&kc, Some((1000, 1000))));
    let members = host
        .policies
        .last()
        .expect("a policy was said at the start");
    let state = &kc.world.state;
    assert_eq!(members.len(), state.members.len(), "every member is given");
    for m in &state.members {
        let given = members
            .iter()
            .find(|p| p.peer == m.peer_id)
            .expect("each member is given");
        assert_eq!(given.name, m.name, "its name, as the state holds it");
        assert!(given.name[0] != 0, "a name is at least one character");
    }
    let names: std::collections::BTreeSet<[u8; 32]> = members.iter().map(|p| p.name).collect();
    assert_eq!(names.len(), members.len(), "no two members share a name");
}

#[test]
fn the_policy_says_which_members_are_suspended_and_says_so_again_on_a_change() {
    // Interface v2.14: `PolicyMember.suspended` is true while a notice against that
    // member is in force here; the member stays in the list; `Policy` is said again
    // when it changes.
    use judge::Token;
    use k5control::objects::Notice;
    const SUSPENSION: u8 = 0x15;
    let kc = world(&["HUBS 2"]);
    let all = everyone(&kc);
    let (hub, bravo) = (all["hub a"], all["bravo"]);
    let mut host = started(Role::Member, all["alpha"], disk(&kc, Some((1000, 1000))));
    host.session_up(hub, 1);
    let policies = |host: &Host| -> Vec<Vec<(PeerId, bool)>> {
        host.policies
            .iter()
            .map(|members| members.iter().map(|m| (m.peer, m.suspended)).collect())
            .collect()
    };
    let said = policies(&host);
    let last = said.last().expect("a policy was said at the start");
    assert!(last.iter().any(|(peer, _)| *peer == bravo));
    assert!(
        last.iter().all(|(_, suspended)| !suspended),
        "nobody is suspended"
    );
    let before = said.len();
    // A notice against bravo, by one token.
    let mut notice = Notice {
        network_id: kc.world.chain[0].body.entry_id(&P),
        notice_id: [7; 8],
        peer_id: bravo,
        epoch: 0,
        approvals: Vec::new(),
    };
    let object = notice.signed_part();
    notice.approvals = vec![(Token::A.record(), Token::A.sign(b"k5r suspend", &object))];
    host.frame(hub, 1, SUSPENSION, &notice.encode());
    assert_eq!(host.node.counts().notices_acted, 1, "{:?}", host.alarms);
    let said = policies(&host);
    assert_eq!(said.len(), before + 1, "said again, once");
    let last = said.last().expect("a policy");
    assert_eq!(
        last.iter()
            .filter(|(_, suspended)| *suspended)
            .map(|(p, _)| *p)
            .collect::<Vec<_>>(),
        [bravo],
        "bravo stays in the list, marked"
    );
    // Sessions are still Forget's: bravo is out.
    assert_eq!(host.forgot, [bravo]);
}
