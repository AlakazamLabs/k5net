//! This machine's own device-key replacement (control §3.4, change `0x04`, draft 136;
//! interface v2.20): CN196's four cases on one real node, member `alpha` as M, the test
//! being its hub, the approvers and the signer.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use judge::timecase::Kc;
use judge::{CoSigner, Token, hybrid, signed_entry};
use k5control::apply::apply;
use k5control::entry::{Body, Change};
use k5control::file::Message;
use k5control::state::{Member, peer_id};
use k5node::{Answer, Command, FileId, Input, PeerId, Role, files};
use sim::setup::{disk, member, world};
use sim::{Host, P};

const SUBMIT: u8 = 0x17;
const ENTRY: u8 = 0x12;

struct T {
    kc: Kc,
    m: Host,
    me: PeerId,
}

impl T {
    /// M with `next` as its next device key's `peer_id`, started, with a session with
    /// its hub.
    fn new(next: Option<PeerId>) -> T {
        let kc = world(&["HUBS 1"]);
        let (hub, me) = (kc.hubs["ha"], member(&kc, "alpha"));
        let mut m = Host::new(Role::Member, me, disk(&kc, Some((1_000, 1_000))));
        m.device_seed = Some([0x26; 32]);
        m.next = next;
        m.start();
        m.session_up(hub, 1);
        m.sent.clear();
        T { kc, m, me }
    }

    fn alpha(&self) -> Member {
        self.kc
            .world
            .state
            .members
            .iter()
            .find(|m| m.peer_id == self.me)
            .expect("alpha")
            .clone()
    }

    /// The replacement of alpha's device key by the key of `seed`, approved by two
    /// tokens and co-signed; the world moves on to it.
    fn rekey(&mut self, seed: u8) -> (Vec<u8>, PeerId) {
        let device = hybrid(seed).public().clone();
        let mut record = self.alpha();
        record.device = device.clone();
        record.peer_id = peer_id(&P, &device);
        let new = record.peer_id;
        let change = Change::ReplaceMemberKey(self.me, Box::new(record));
        let state = self.kc.world.state.clone();
        let after = apply(&P, &state, &change).expect("the replacement applies");
        let last = self.kc.world.chain.last().expect("a chain");
        let (change_type, bytes) = change.encode();
        let body = Body {
            network_id: self.kc.world.chain[0].body.entry_id(&P),
            epoch: last.body.epoch + 1,
            prev: last.body.entry_id(&P),
            change_type,
            change: bytes,
            state_hash: after.hash(&P),
        };
        let signed = signed_entry(&state, body, &[Token::A, Token::B], None, CoSigner::Active);
        let bytes = signed.encode();
        self.kc.world.chain.push(signed);
        self.kc.world.state = after;
        (bytes, new)
    }

    fn give_entry(&mut self, bytes: &[u8]) {
        let messages = [Message {
            ctype: ENTRY,
            body: bytes.to_vec(),
        }];
        self.m.give(Input::Imported {
            id: 50,
            messages: &messages,
        });
    }

    fn said(&self) -> Vec<&String> {
        self.m
            .trace
            .iter()
            .filter(|t| t.starts_with("OwnDeviceReplaced"))
            .collect()
    }
}

fn hex8(id: &PeerId) -> String {
    id.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

fn first(host: &Host, what: &str) -> usize {
    host.trace
        .iter()
        .position(|t| t.starts_with(what))
        .unwrap_or_else(|| panic!("no {what} in {:?}", host.trace))
}

/// CN196 (a): the entry names M's next device key. Once the state that applied it is on
/// the disk, the node says so with the new `peer_id`, last of everything in that step,
/// and once.
#[test]
fn cn196a_the_entry_names_the_next_key_and_it_is_said_last() {
    let new = peer_id(&P, hybrid(0x30).public());
    let mut t = T::new(Some(new));
    let (bytes, named) = t.rekey(0x30);
    assert_eq!(named, new);
    let before = t.m.trace.len();
    t.give_entry(&bytes);
    assert_eq!(
        t.said(),
        vec![&format!("OwnDeviceReplaced {{ {} }}", hex8(&new))]
    );
    // From that step it is the new `peer_id` and every session it held is erased
    // (control §3.4): its hub is forgotten before the replacement is said, and nothing
    // is admitted, its own new `peer_id` included.
    let step = &t.m.trace[before..];
    let hub = t.kc.hubs["ha"];
    let forgot = step
        .iter()
        .position(|l| l.starts_with(&format!("Forget {{ peer: {} }}", hex8(&hub))))
        .unwrap_or_else(|| panic!("no Forget of its hub: {step:?}"));
    let said = step
        .iter()
        .position(|l| l.starts_with("OwnDeviceReplaced"))
        .expect("said");
    assert!(forgot < said, "{step:?}");
    assert!(
        !step.iter().any(|l| l.starts_with("Admit {")),
        "it admits no one from that step: {step:?}"
    );
    assert!(
        t.m.trace
            .last()
            .is_some_and(|l| l.starts_with("OwnDeviceReplaced")),
        "last in its step: {:?}",
        t.m.trace
    );
    assert!(
        first(&t.m, "Write {") < first(&t.m, "OwnDeviceReplaced"),
        "after the state's write"
    );
    t.m.tick(120);
    assert_eq!(t.said().len(), 1, "once");
}

/// CN196 (b): a stop in the step that applied it, before the daemon made the key its own:
/// the start that finds it so says it again, and admits no one: it is still the old
/// `peer_id`'s node, and that machine holds no session (control §3.4).
#[test]
fn cn196b_a_start_that_finds_it_says_it_and_admits_no_one() {
    let new = peer_id(&P, hybrid(0x30).public());
    let mut t = T::new(Some(new));
    let (bytes, _) = t.rekey(0x30);
    t.give_entry(&bytes);
    assert_eq!(t.said().len(), 1);
    t.m.trace.clear();
    t.m.crash();
    assert_eq!(t.said().len(), 1, "said at the start: {:?}", t.m.trace);
    assert!(
        !t.m.trace.iter().any(|l| l.starts_with("Admit {")),
        "no Admit at that start: {:?}",
        t.m.trace
    );
}

/// CN196 (c): the entry names a key M does not hold (another, or none given): M is
/// removed, with the alarm, and nothing is said of a replacement.
#[test]
fn cn196c_a_key_it_does_not_hold_removes_it_with_the_alarm() {
    for next in [Some(peer_id(&P, hybrid(0x30).public())), None] {
        let mut t = T::new(next);
        let (bytes, _) = t.rekey(0x31);
        t.give_entry(&bytes);
        assert!(
            t.said().is_empty(),
            "{next:?}: nothing said of a replacement"
        );
        assert!(
            t.m.alarms
                .iter()
                .any(|a| a.contains("a key this node was not given at its start")),
            "{next:?}: {:?}",
            t.m.alarms
        );
    }
}

/// CN196 (d): a binding of its own was pending. It ends with the old `peer_id`: its file
/// goes, nothing more is submitted, and the replacement is said.
#[test]
fn cn196d_a_pending_binding_ends_with_the_old_peer_id() {
    let new = peer_id(&P, hybrid(0x30).public());
    let mut t = T::new(Some(new));
    let (s, ek_s) = t.kc.world.key("kd");
    t.m.give(Input::Command {
        id: 5,
        cmd: Command::Rotate { s: &s, ek_s: &ek_s },
    });
    assert!(
        matches!(t.m.answers.last(), Some((5, Answer::Done(_)))),
        "{:?}",
        t.m.answers
    );
    assert!(
        t.m.files.contains_key(&FileId::Binding),
        "the binding is kept"
    );
    let (bytes, _) = t.rekey(0x30);
    t.m.sent.clear();
    t.give_entry(&bytes);
    assert_eq!(t.said().len(), 1);
    assert!(
        !t.m.files.contains_key(&FileId::Binding),
        "its file is gone"
    );
    t.m.tick(3_700);
    assert!(
        t.m.sent.iter().all(|(_, ctype, _)| *ctype != SUBMIT),
        "nothing more submitted"
    );
}

/// CN196 (d), after the switch: a binding file kept from before it (a stop before its
/// file went) was built for the old `peer_id`; the start under the new one drops it, and
/// submits nothing.
#[test]
fn a_binding_kept_for_the_old_peer_id_is_dropped_at_the_new_start() {
    let new = peer_id(&P, hybrid(0x30).public());
    let mut t = T::new(Some(new));
    let (s, ek_s) = t.kc.world.key("kd");
    t.m.give(Input::Command {
        id: 5,
        cmd: Command::Rotate { s: &s, ek_s: &ek_s },
    });
    let kept = t.m.files[&FileId::Binding].clone();
    let (bytes, _) = t.rekey(0x30);
    t.give_entry(&bytes);
    // The daemon made the next key its own; the old binding file is back, as a stop left it.
    t.m.files.insert(FileId::Binding, kept);
    t.m.me = new;
    t.m.next = None;
    t.m.crash();
    assert!(
        !t.m.files.contains_key(&FileId::Binding),
        "dropped at the start"
    );
    let hub = t.kc.hubs["ha"];
    t.m.session_up(hub, 2);
    t.m.sent.clear();
    t.m.tick(120);
    assert!(
        t.m.sent.iter().all(|(_, ctype, _)| *ctype != SUBMIT),
        "nothing submitted under the new peer_id"
    );
}

/// Said only once the state that applied it is on the disk: with the write held, not
/// before it lands.
#[test]
fn it_is_said_only_once_the_state_is_on_the_disk() {
    let new = peer_id(&P, hybrid(0x30).public());
    let mut t = T::new(Some(new));
    let (bytes, _) = t.rekey(0x30);
    t.m.hold_writes = true;
    t.give_entry(&bytes);
    assert!(t.said().is_empty(), "not before the state's write lands");
    t.m.hold_writes = false;
    t.m.land();
    assert_eq!(t.said().len(), 1, "said when it lands");
}

/// CN196 (d), after the switch, with no body built (the device key could not be had):
/// the kept binding names the old `peer_id`, and the start under the new one drops it.
#[test]
fn a_binding_kept_with_no_body_for_the_old_peer_id_is_dropped_at_the_new_start() {
    let new = peer_id(&P, hybrid(0x30).public());
    let mut t = T::new(Some(new));
    t.m.device_seed = None;
    let (s, ek_s) = t.kc.world.key("kd");
    t.m.give(Input::Command {
        id: 5,
        cmd: Command::Rotate { s: &s, ek_s: &ek_s },
    });
    let kept = t.m.files[&FileId::Binding].clone();
    let (bytes, _) = t.rekey(0x30);
    t.give_entry(&bytes);
    t.m.files.insert(FileId::Binding, kept);
    t.m.me = new;
    t.m.next = None;
    t.m.device_seed = Some([0x30; 32]);
    t.m.crash();
    assert!(
        !t.m.files.contains_key(&FileId::Binding),
        "dropped at the start"
    );
    let hub = t.kc.hubs["ha"];
    t.m.session_up(hub, 2);
    t.m.sent.clear();
    t.m.tick(120);
    assert!(
        t.m.sent.iter().all(|(_, ctype, _)| *ctype != SUBMIT),
        "no binding built or submitted under the new peer_id"
    );
}

/// Where in `host`'s trace `what` of `peer` is said (`Admit { peer: …` or
/// `Forget { peer: …`), after the trace's first `from` lines.
fn said_at(host: &Host, from: usize, what: &str, peer: &PeerId) -> usize {
    let want = format!("{what} {{ peer: {}", hex8(peer));
    from + host.trace[from..]
        .iter()
        .position(|t| t.starts_with(&want))
        .unwrap_or_else(|| panic!("no {want} in {:?}", &host.trace[from..]))
}

/// Interface v2.20: within a step, every `Forget` comes before any `Admit`. Another
/// machine (`bravo`) applies alpha's device-key replacement, whose new record has
/// alpha's static key and addresses under a new `peer_id`: the old `peer_id`'s `Forget`
/// is said before the new one's `Admit`, whether the new `peer_id` sorts below the old
/// one or above it.
#[test]
fn a_replacement_elsewhere_says_the_old_peer_ids_forget_before_the_new_ones_admit() {
    let old = {
        let kc = world(&["HUBS 1"]);
        member(&kc, "alpha")
    };
    let below = (0x30u8..=0xFF)
        .find(|s| peer_id(&P, hybrid(*s).public()) < old)
        .expect("a key whose peer_id sorts below alpha's");
    let above = (0x30u8..=0xFF)
        .find(|s| peer_id(&P, hybrid(*s).public()) > old)
        .expect("a key whose peer_id sorts above alpha's");
    for seed in [below, above] {
        let mut t = T::new(None);
        let (hub, bravo) = (t.kc.hubs["ha"], member(&t.kc, "bravo"));
        let mut b = Host::new(Role::Member, bravo, disk(&t.kc, Some((1_000, 1_000))));
        b.start();
        b.session_up(hub, 1);
        let (bytes, new) = t.rekey(seed);
        let from = b.trace.len();
        let messages = [Message {
            ctype: ENTRY,
            body: bytes.clone(),
        }];
        b.give(Input::Imported {
            id: 51,
            messages: &messages,
        });
        let forget = said_at(&b, from, "Forget", &old);
        let admit = said_at(&b, from, "Admit", &new);
        assert!(
            forget < admit,
            "the Forget first (new peer_id {} the old): {:?}",
            if new < old { "below" } else { "above" },
            &b.trace[from..]
        );
    }
}

/// Interface v2.20: a removal and an add that gives the removed member's addresses to
/// another machine, taken in one step (one import of both entries): the removed one's
/// `Forget` is said before the added one's `Admit`.
#[test]
fn a_removal_and_an_add_reusing_its_addresses_say_the_forget_first() {
    let mut t = T::new(None);
    let bravo = member(&t.kc, "bravo");
    let (v4, v6) = {
        let b =
            t.kc.world
                .state
                .members
                .iter()
                .find(|m| m.peer_id == bravo)
                .expect("bravo");
        (b.v4, b.v6)
    };
    let removal = entry(&mut t, &Change::Remove(bravo), &[Token::C]);
    let mut another = t.kc.world.member("delta", "kd");
    another.v4 = v4;
    another.v6 = v6;
    let delta = another.peer_id;
    let added = entry(
        &mut t,
        &Change::AddMember(Box::new(another)),
        &[Token::A, Token::B],
    );
    let from = t.m.trace.len();
    let messages = [
        Message {
            ctype: ENTRY,
            body: removal,
        },
        Message {
            ctype: ENTRY,
            body: added,
        },
    ];
    t.m.give(Input::Imported {
        id: 52,
        messages: &messages,
    });
    let forget = said_at(&t.m, from, "Forget", &bravo);
    let admit = said_at(&t.m, from, "Admit", &delta);
    assert!(forget < admit, "the Forget first: {:?}", &t.m.trace[from..]);
}

/// An entry of `change` on the world's head, approved by the tokens `by` (a removal takes
/// exactly the policy's one, a routine change its two) and co-signed; the world moves on
/// to it.
fn entry(t: &mut T, change: &Change, by: &[Token]) -> Vec<u8> {
    let state = t.kc.world.state.clone();
    let after = apply(&P, &state, change).expect("the change applies");
    let last = t.kc.world.chain.last().expect("a chain");
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id: t.kc.world.chain[0].body.entry_id(&P),
        epoch: last.body.epoch + 1,
        prev: last.body.entry_id(&P),
        change_type,
        change: bytes,
        state_hash: after.hash(&P),
    };
    let signed = signed_entry(&state, body, by, None, CoSigner::Active);
    let bytes = signed.encode();
    t.kc.world.chain.push(signed);
    t.kc.world.state = after;
    bytes
}

/// A `Binding` file in the form interface v2.19 wrote (no `peer_id`), made from a v2.20
/// one: its body without the first 16 bytes, sealed again (`version ‖ body ‖ HASH`).
fn v2_19_form(bytes: &[u8]) -> Vec<u8> {
    use k5p_crypto::Provider as _;
    let mut out = vec![bytes[0]];
    out.extend_from_slice(&bytes[1 + 16..bytes.len() - k5p_crypto::KEY_LEN]);
    let hash = P.hash(&[&out]);
    out.extend_from_slice(&hash);
    out
}

/// A binding a v2.19 machine kept, not built, across the upgrade: the first start reads
/// it as this machine's and writes it again in the v2.20 form with its `peer_id`, so a
/// later start under another `peer_id` (after a device-key replacement) drops it.
#[test]
fn a_v2_19_binding_is_pinned_to_the_peer_id_that_read_it() {
    let new = peer_id(&P, hybrid(0x30).public());
    let mut t = T::new(Some(new));
    let (s, ek_s) = t.kc.world.key("kd");
    let alpha = t.alpha();
    let unbuilt = files::Binding {
        peer_id: t.me,
        counter: alpha.counter + 1,
        s,
        ek_s,
        suites: alpha.suites,
        built: None,
        code: Some(7),
        // Waiting after a code: nothing is built or written at the start but the
        // rewrite itself.
        wait: files::Wait::Secs(3_000),
        sent_on: None,
        withdrawn: false,
    };
    t.m.files
        .insert(FileId::Binding, v2_19_form(&files::binding(&P, &unbuilt)));
    t.m.crash();
    let pinned = t.m.files[&FileId::Binding].clone();
    assert_eq!(
        files::read_binding(&P, &pinned)
            .expect("on the disk in the v2.20 form")
            .peer_id,
        t.me,
        "the reader's peer_id"
    );
    let (bytes, _) = t.rekey(0x30);
    t.give_entry(&bytes);
    // The daemon made the next key its own; the pinned file is back, as a stop left it.
    t.m.files.insert(FileId::Binding, pinned);
    t.m.me = new;
    t.m.next = None;
    t.m.crash();
    assert!(
        !t.m.files.contains_key(&FileId::Binding),
        "dropped at the start under another peer_id"
    );
}
