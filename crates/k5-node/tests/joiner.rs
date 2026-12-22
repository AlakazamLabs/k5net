//! Slice 6b: the joiner's side of a join, to the check code (control §9.2, K5P §4.9),
//! held to THE REFERENCE'S BYTES: the frames of its honest exchange
//! (`vectors/control/ref/spec-led/sl-cn16.json`), with its joiner's keys (device seed
//! 71…, X25519 secret 91…, ML-KEM seed A1…, suites 1), its `n_J` (2A…), CV8's code, and
//! the check code it shows at both ends.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use std::collections::BTreeMap;

use judge::json::{self, Json};
use judge::{hybrid, static_keys};
use k5control::entry::Change;
use k5control::frames::Frame;
use k5control::objects::{Invite, JoinLine};
use k5control::state::peer_id;
use k5node::{Answer, Command, Input, PeerId, Role, SessionKind};
use sim::{Host, P};

const J_HELLO: u8 = 0x20;
const J_NONCE: u8 = 0x21;
const J_REVEAL: u8 = 0x22;
const J_DONE: u8 = 0x23;
const J_REFUSED: u8 = 0x24;
const FRAMES: &str = "the honest exchange's frames (ctype, body)";

struct Ref {
    frames: Json,
    line: String,
    code: String,
    invite_id: [u8; 8],
}

fn reference() -> Ref {
    let case = json::vector("spec-led/sl-cn16");
    let cv8 = json::vector("tier1/cv8-invite");
    let inv1 = cv8
        .get("objects")
        .list()
        .iter()
        .find(|o| o.get("name").text() == "inv1")
        .expect("CV8's invite");
    let invite = Invite::decode(&inv1.get("invite").bytes()).expect("an invite");
    let frames = case.get(FRAMES).clone();
    let Ok(Frame::JNonce { hub, .. }) =
        Frame::decode(J_NONCE, &frames.get("J_NONCE (0x21)").bytes())
    else {
        panic!("the reference's J_NONCE decodes");
    };
    let Ok(Change::SetHub(hub)) = Change::decode(&P, 0x05, &hub) else {
        panic!("its hub record decodes");
    };
    let mut addr = [0u8; 16];
    addr[10..].copy_from_slice(&[0xff, 0xff, 198, 18, 0, 1]);
    let line = JoinLine {
        code: k5control::objects::normalize_code(cv8.get("code").text()).expect("CV8's code"),
        addr,
        port: 5000,
        hub_s: hub.s,
        network_id: invite.network_id,
    }
    .write();
    let codes = case.get("the honest check code (CLI, joiner)").list();
    Ref {
        frames,
        line,
        code: codes[1].text().to_string(),
        invite_id: invite.invite_id,
    }
}

/// The reference's joiner: a machine that has never joined, with its keys' public
/// parts given, a seed, and (for the reference's bytes) the reference's `n_J`.
fn joiner() -> Host {
    let device = hybrid(0x71);
    let me = peer_id(&P, device.public());
    let mut host = Host::new(Role::Member, me, BTreeMap::new());
    host.device_seed = Some([0x71; 32]);
    host.start();
    assert!(host.ready.is_none(), "it has never joined");
    let (s, ek_s) = static_keys(0x91, 0xA1);
    host.node.own_record(device.public().clone(), s, ek_s, 1);
    host.node.seed(&[9; 32]);
    host
}

fn join(host: &mut Host, line: &str) -> Answer {
    let before = host.answers.len();
    host.give(Input::Command {
        id: 1,
        cmd: Command::Join { line },
    });
    host.answers[before].1.clone()
}

fn principal(invite_id: [u8; 8]) -> PeerId {
    let mut peer = [0u8; 16];
    peer[..8].copy_from_slice(&invite_id);
    peer
}

fn session_up(host: &mut Host, peer: PeerId) {
    host.give(Input::SessionUp {
        peer,
        session: 5,
        kind: SessionKind::Join,
        roster: (0, [0; 8]),
        join: None,
    });
}

fn sent(host: &Host, ctype: u8) -> Vec<Vec<u8>> {
    host.sent
        .iter()
        .filter(|(_, c, _)| *c == ctype)
        .map(|(_, _, body)| body.clone())
        .collect()
}

fn status(host: &mut Host) -> String {
    let before = host.answers.len();
    host.give(Input::Command {
        id: 7,
        cmd: Command::Status,
    });
    match &host.answers[before].1 {
        Answer::Done(text) => text.clone(),
        other => panic!("no status: {other:?}"),
    }
}

#[test]
fn the_joiner_sends_the_references_frames_and_shows_its_check_code() {
    let r = reference();
    let mut host = joiner();
    host.node.next_nonce([0x2A; 32]);
    assert!(matches!(join(&mut host, &r.line), Answer::Done(_)));
    // The daemon is told to handshake as the invite's principal with the line's hub,
    // and the device key is asked for.
    assert!(
        host.trace.iter().any(|t| t.starts_with("JoinThrough")),
        "{:?}",
        host.trace
    );
    assert!(host.trace.iter().any(|t| t.contains("SignNow")));
    assert!(
        host.sent.is_empty(),
        "nothing is sent before the join session"
    );
    // The join session comes up: J_HELLO, the reference's bytes.
    let hub = principal(r.invite_id);
    session_up(&mut host, hub);
    let hello = sent(&host, J_HELLO);
    assert_eq!(hello.len(), 1);
    json::same("J_HELLO", &hello[0], r.frames.get("J_HELLO (0x20)"));
    // Again every second until J_NONCE comes (§9.2 step 1): the same bytes.
    host.tick(2);
    let hello = sent(&host, J_HELLO);
    assert_eq!(hello.len(), 3, "one a second");
    assert!(hello.iter().all(|h| h == &hello[0]));
    assert!(status(&mut host).contains("J_HELLO sent"));
    // J_NONCE: the commit is opened, and the code is the reference's.
    host.frame(hub, 5, J_NONCE, &r.frames.get("J_NONCE (0x21)").bytes());
    let reveal = sent(&host, J_REVEAL);
    assert_eq!(reveal.len(), 1);
    json::same("J_REVEAL", &reveal[0], r.frames.get("J_REVEAL (0x22)"));
    let text = status(&mut host);
    assert!(
        text.contains(&format!("CHECK CODE {}", r.code)),
        "the reference's code is {}: {text}",
        r.code
    );
    // No more J_HELLO; J_REVEAL has gone again at 1 and 3 seconds (control draft 96);
    // and a second J_NONCE changes nothing: no J_REVEAL is sent for it.
    host.tick(3);
    assert_eq!(sent(&host, J_HELLO).len(), 3);
    assert_eq!(sent(&host, J_REVEAL).len(), 3);
    host.frame(hub, 5, J_NONCE, &r.frames.get("J_NONCE (0x21)").bytes());
    assert_eq!(sent(&host, J_REVEAL).len(), 3);
    // J_DONE, with the add entry's epoch.
    host.frame(hub, 5, J_DONE, &r.frames.get("J_DONE (0x23)").bytes());
    assert!(status(&mut host).contains("added at epoch 9"));
}

/// Interface v2.16: `J_NONCE` brings the hub's record, and its list is said
/// (`JoinHub`) at once, long before step 8 (`TryAsMember`); a second `J_NONCE` says
/// nothing more.
#[test]
fn join_hub_is_said_at_j_nonce_with_the_hubs_list_before_step_8() {
    let r = reference();
    let mut host = joiner();
    host.node.next_nonce([0x2A; 32]);
    assert!(matches!(join(&mut host, &r.line), Answer::Done(_)));
    let hub = principal(r.invite_id);
    session_up(&mut host, hub);
    let said = |host: &Host| -> Vec<String> {
        host.trace
            .iter()
            .filter(|t| t.starts_with("JoinHub"))
            .cloned()
            .collect()
    };
    assert!(said(&host).is_empty(), "nothing before J_NONCE");
    let nonce = r.frames.get("J_NONCE (0x21)").bytes();
    host.frame(hub, 5, J_NONCE, &nonce);
    let Ok(Frame::JNonce { hub: record, .. }) = Frame::decode(J_NONCE, &nonce) else {
        panic!("the reference's J_NONCE");
    };
    let Ok(Change::SetHub(h)) = Change::decode(&P, 0x05, &record) else {
        panic!("the hub's record in it");
    };
    assert_eq!(
        said(&host),
        vec![format!("JoinHub {{ suites: {} }}", h.suites)]
    );
    assert!(!host.trace.iter().any(|t| t.starts_with("TryAsMember")));
    host.frame(hub, 5, J_NONCE, &nonce);
    assert_eq!(said(&host).len(), 1);
}

#[test]
fn a_hub_that_is_not_the_join_lines_stops_the_join_and_nothing_is_revealed() {
    // §9.2 step 3 gives the joiner the hub's own record; the line's `S` is what it
    // trusted. Another key: it stops, and its commit stays closed.
    let r = reference();
    let mut line = JoinLine::parse(&r.line).expect("the line");
    line.hub_s = [0x5C; 32];
    let mut host = joiner();
    host.node.next_nonce([0x2A; 32]);
    assert!(matches!(join(&mut host, &line.write()), Answer::Done(_)));
    let hub = principal(r.invite_id);
    session_up(&mut host, hub);
    host.frame(hub, 5, J_NONCE, &r.frames.get("J_NONCE (0x21)").bytes());
    assert!(sent(&host, J_REVEAL).is_empty());
    assert!(host.alarms.iter().any(|a| a.contains("join stopped")));
    assert!(status(&mut host).contains("not the join line's hub"));
    host.tick(3);
    assert_eq!(sent(&host, J_HELLO).len(), 1, "and it sends nothing more");
}

#[test]
fn each_refusal_of_the_hub_is_shown_by_its_code() {
    let r = reference();
    for (code, words) in [
        (1u8, "the issuer refused"),
        (2, "the invite ended"),
        (3, "the record is malformed"),
        (4, "not this invite"),
    ] {
        let mut host = joiner();
        assert!(matches!(join(&mut host, &r.line), Answer::Done(_)));
        let hub = principal(r.invite_id);
        session_up(&mut host, hub);
        host.frame(hub, 5, J_REFUSED, &[code]);
        let text = status(&mut host);
        assert!(
            text.contains(&format!("J_REFUSED code {code} ({words})")),
            "{text}"
        );
        let hellos = sent(&host, J_HELLO).len();
        host.tick(3);
        assert_eq!(
            sent(&host, J_HELLO).len(),
            hellos,
            "no J_HELLO after a refusal"
        );
    }
}

#[test]
fn what_the_node_must_be_given_before_a_join() {
    let r = reference();
    // No keys of its own.
    let mut host = Host::new(Role::Member, [7; 16], BTreeMap::new());
    host.start();
    host.node.seed(&[9; 32]);
    assert!(matches!(join(&mut host, &r.line), Answer::Refused(t) if t.contains("own keys")));
    // No fresh bytes.
    let mut host = joiner();
    let fresh = Host::new(Role::Member, host.me, BTreeMap::new());
    host.node = fresh.node;
    host.start();
    let (s, ek_s) = static_keys(0x91, 0xA1);
    host.node
        .own_record(hybrid(0x71).public().clone(), s, ek_s, 1);
    assert!(matches!(join(&mut host, &r.line), Answer::Refused(t) if t.contains("fresh bytes")));
    // Not a join line; and nothing was sent or asked for.
    let mut host = joiner();
    assert!(
        matches!(join(&mut host, "k5n2:nothing"), Answer::Refused(t) if t.contains("not a join line"))
    );
    assert!(
        !host
            .trace
            .iter()
            .any(|t| t.starts_with("JoinThrough") || t.contains("SignNow"))
    );
    // A second join while one is under way.
    assert!(matches!(join(&mut host, &r.line), Answer::Done(_)));
    assert!(matches!(join(&mut host, &r.line), Answer::Refused(t) if t.contains("under way")));
}

#[test]
fn a_device_key_that_is_not_the_records_stops_the_join() {
    let r = reference();
    let mut host = joiner();
    host.device_seed = Some([0x26; 32]);
    assert!(matches!(join(&mut host, &r.line), Answer::Done(_)));
    session_up(&mut host, principal(r.invite_id));
    assert!(
        sent(&host, J_HELLO).is_empty(),
        "no J_HELLO signed by another key"
    );
    assert!(status(&mut host).contains("not this machine's own"));
}

#[test]
fn two_joins_derive_two_nonces_from_one_seed() {
    // The seed and the counter (interface v2.12): no nonce repeats within a start, and
    // another seed gives others. Seen through J_HELLO's commit, which holds n_J.
    let r = reference();
    let hello = |seed: u8| {
        let mut host = joiner();
        host.node.seed(&[seed; 32]);
        assert!(matches!(join(&mut host, &r.line), Answer::Done(_)));
        session_up(&mut host, principal(r.invite_id));
        sent(&host, J_HELLO).remove(0)
    };
    assert_eq!(
        hello(9),
        hello(9),
        "the same seed and count: the same nonce"
    );
    assert_ne!(hello(9), hello(10));
}

// ---------------------------------------------------------------------------------
// SL-CN157 (control draft 82; rows CN157 and CN76's joiner half): the reference's
// five chains, served to this joiner entry by entry. For each: whether it joins, what
// is written, that nothing is held, and, where the join stops for a re-root above the
// issuer's head, that the reason says to ask for a new invite (the wording is each
// build's own, the case file says). R1 stands at the head's own epoch: a joiner that
// compared epochs would take it for "at or below".
// ---------------------------------------------------------------------------------

#[test]
fn sl_cn157_the_references_five_chains_at_a_joiner() {
    use k5control::entry::SignedEntry;
    use k5node::FileId;
    const ENTRY: u8 = 0x12;
    let case = json::vector("spec-led/sl-cn157");
    let (cv1, cv2) = (json::vector("tier1/cv1"), json::vector("tier1/cv2"));
    let object = |file: &Json, name: &str| -> Vec<u8> {
        file.get("objects")
            .list()
            .iter()
            .find(|o| o.get("name").text() == name)
            .unwrap_or_else(|| panic!("no object {name}"))
            .get("signed_entry")
            .bytes()
    };
    let cases = case.get("cases").list();
    assert_eq!(cases.len(), 5);
    let mut seen = Vec::new();
    // The entries of the chain before, for the last case: "H and the add as in the
    // chain before".
    let mut before: Option<&Json> = None;
    for c in cases {
        let what = c.get("chain").text().to_string();
        let r = reference();
        let mut host = joiner();
        host.node.next_nonce([0x2A; 32]);
        assert!(matches!(join(&mut host, &r.line), Answer::Done(_)));
        let hub = principal(r.invite_id);
        session_up(&mut host, hub);
        // J_NONCE is the reference's, with this chain's head as the issuer's.
        let head: [u8; 32] = c.get("issuer's head").array();
        let nonce = match Frame::decode(J_NONCE, &r.frames.get("J_NONCE (0x21)").bytes()) {
            Ok(Frame::JNonce {
                n_a,
                name,
                role,
                v4,
                v6,
                hub,
                ..
            }) => {
                Frame::JNonce {
                    n_a,
                    head,
                    name,
                    role,
                    v4,
                    v6,
                    hub,
                }
                .encode()
                .1
            }
            other => panic!("not a J_NONCE: {other:?}"),
        };
        host.frame(hub, 5, J_NONCE, &nonce);
        assert_eq!(sent(&host, J_REVEAL).len(), 1, "{what}: {:?}", host.alarms);
        // The chain, by the file's names: the tier 1 entries, and the new ones.
        let new = c.get("new entries (signed, hex)");
        let names: Vec<&str> = c.get("entries").text().split(' ').collect();
        let chain: Vec<Vec<u8>> = names
            .iter()
            .map(|name| match *name {
                "e0" => object(&cv1, "e0"),
                n if n.starts_with('e') => object(&cv2, n),
                n => match new.opt(n) {
                    Some(entry) => entry.bytes(),
                    None => before
                        .unwrap_or_else(|| panic!("{what}: no entry {n}"))
                        .get(n)
                        .bytes(),
                },
            })
            .collect();
        before = Some(new);
        let add = SignedEntry::decode(chain.last().expect("an add")).expect("it decodes");
        assert_eq!(*names.last().expect("a name"), "add");
        host.frame(hub, 5, J_DONE, &Frame::JDone(add.body.epoch).encode().1);
        for entry in &chain {
            host.frame(hub, 5, ENTRY, &Frame::Entry(entry.clone()).encode().1);
        }
        let text = status(&mut host);
        let theirs = c.get("mine");
        let joins = matches!(theirs.get("joins"), Json::Bool(true));
        assert!(matches!(theirs.get("joins"), Json::Bool(_)), "{what}");
        assert_eq!(host.ready.is_some(), joins, "{what}: {text}");
        // Written: every entry once step 7 passes, none when it stops.
        let written = theirs.get("written").number() as usize;
        match host.node.machine() {
            Some(machine) => {
                assert!(host.files.contains_key(&FileId::State), "{what}");
                assert_eq!(names.len(), written, "{what}: the file counts every entry");
                for entry in &chain {
                    let id = SignedEntry::decode(entry)
                        .expect("an entry")
                        .body
                        .entry_id(&P);
                    assert!(machine.log().holds(&id), "{what}");
                }
                assert!(machine.held().is_empty(), "{what}: nothing is held");
            }
            None => {
                assert_eq!(written, 0, "{what}");
                assert!(!host.files.contains_key(&FileId::State), "{what}");
                assert!(text.contains("join: stopped"), "{what}: {text}");
            }
        }
        assert!(
            theirs.get("held").list().is_empty(),
            "{what}: the file holds nothing"
        );
        // Where the reference stops for a re-root above the head, so does this node,
        // and its reason says to ask for a new invite; where the reference stops for
        // an entry that does not verify, this node does not give that reason.
        let above = match theirs.get("reason") {
            Json::Text(reason) => reason.contains("above the issuer's head"),
            Json::Null => false,
            other => panic!("{what}: a reason that is no text: {other:?}"),
        };
        assert_eq!(
            text.contains("a re-root above the issuer's head")
                && text.contains("ask for a new invite"),
            above,
            "{what}: {text}"
        );
        seen.push((what, joins, above));
    }
    let tally: Vec<(bool, bool)> = seen.iter().map(|(_, j, a)| (*j, *a)).collect();
    assert_eq!(
        tally,
        [
            (false, true),
            (false, true),
            (false, true),
            (true, false),
            (false, false)
        ],
        "three stop above the head, one joins, one is refused: {seen:?}"
    );
}

// ---------------------------------------------------------------------------------
// The reference's two records of a joiner's fetch (CN158; control drafts 83 to 85):
// `node-fetch` (130 entries and the add; one frame lost; a re-root R at its parent's
// epoch) and `node-fetch-big` (the same with R large, announced and fetched in
// parts). THE JOINER IS A REAL NODE. THE HUB IS THE RECORD'S: its lines ("> SEND fN
// hub joiner …", "> LOST fN") are taken from the record as they stand and its frames
// are made from the record's entries; so are its "> KEEP hub", "> RELEASE hub" and
// "> DROP hub" lines (what it does with an ask over its second's allowance). They
// are not written from a node of mine; `sl_cn160…` and `cn160…` in tests/big.rs
// hold my hub to that rule.
// Every other line beginning with ">" is written here FROM WHAT THE JOINER DID, and
// the whole must be the record's, one line for one.
//
// Time. The record counts milliseconds from J_DONE's sending ("AT <ms>"); a node
// counts whole seconds. At each "AT <ms>" line the joiner's clock is run to
// floor(ms / 1000) seconds after J_DONE was sent, and no further. So the record's
// "AT 7030" is the joiner's 7th second, and every line under an AT line happens in
// that second.
//
// What is read without its end: the remark in brackets that ends "JOIN joiner hub
// (…)", "> DROP joiner <entry> (…)" and "> IDLE joiner (…)": the reference's words.
// The number of bytes in "> JOINED joiner R (n bytes)" is compared.
// ---------------------------------------------------------------------------------

/// Frames in flight by number: a frame of the record's hub (its type, its body and
/// the entry it names), or `None` for one of the joiner's own.
type Flights = BTreeMap<usize, Option<(u8, Vec<u8>, String)>>;

fn fetch_record(name: &str, asks_wanted: usize) {
    use k5control::entry::SignedEntry;
    const GET_ENTRIES: u8 = 0x11;
    const ENTRY: u8 = 0x12;
    const ENTRY_BIG: u8 = 0x26;
    const PARTS: u8 = 0x27;
    let record = json::vector(name);
    let want: Vec<String> = record
        .get("log")
        .list()
        .iter()
        .map(|l| l.text().to_string())
        .collect();
    // The record's entries: bytes and id by name.
    let Json::Object(listed) = record.get("entries") else {
        panic!("entries");
    };
    let entries: BTreeMap<String, (Vec<u8>, [u8; 32])> = listed
        .iter()
        .map(|(name, e)| {
            let bytes = e.get("signed").bytes();
            let id = SignedEntry::decode(&bytes)
                .expect("an entry")
                .body
                .entry_id(&P);
            assert_eq!(id, e.get("entry_id").array::<32>(), "{name}");
            (name.clone(), (bytes, id))
        })
        .collect();
    let named = |id: &[u8; 32]| -> String {
        entries.iter().find(|(_, (_, i))| i == id).map_or_else(
            || "an entry the record has no name for".to_string(),
            |(n, _)| n.clone(),
        )
    };
    // The joiner, at its check code, with the issuer's head p129.
    let r = reference();
    let mut host = joiner();
    host.node.next_nonce([0x2A; 32]);
    assert!(matches!(join(&mut host, &r.line), Answer::Done(_)));
    let hub = principal(r.invite_id);
    session_up(&mut host, hub);
    let nonce = match Frame::decode(J_NONCE, &r.frames.get("J_NONCE (0x21)").bytes()) {
        Ok(Frame::JNonce {
            n_a,
            name,
            role,
            v4,
            v6,
            hub,
            ..
        }) => {
            Frame::JNonce {
                n_a,
                head: entries["p129"].1,
                name,
                role,
                v4,
                v6,
                hub,
            }
            .encode()
            .1
        }
        other => panic!("not a J_NONCE: {other:?}"),
    };
    host.frame(hub, 5, J_NONCE, &nonce);
    assert_eq!(sent(&host, J_REVEAL).len(), 1, "{:?}", host.alarms);
    host.sent.clear();

    // A frame of the record's hub, in flight: its type and body.
    let mut flight: Flights = BTreeMap::new();
    let mut got: Vec<String> = Vec::new();
    let (mut fid, mut second, mut asks) = (0usize, 0u64, 0usize);
    let taken_of = |host: &mut Host| -> Option<usize> {
        let text = status(host);
        text.find("fetching the log (").map(|i| {
            text[i + 18..]
                .split(' ')
                .next()
                .and_then(|n| n.parse().ok())
                .expect("a count")
        })
    };
    // What the joiner sent since it was last looked at, as lines.
    let sends = |host: &mut Host,
                 fid: &mut usize,
                 asks: &mut usize,
                 got: &mut Vec<String>,
                 flight: &mut Flights| {
        for (to, ctype, body) in std::mem::take(&mut host.sent) {
            assert_eq!(to, hub, "the joiner sends to its hub only");
            let words = match (ctype, Frame::decode(ctype, &body)) {
                (
                    GET_ENTRIES,
                    Ok(Frame::GetEntries {
                        from_epoch,
                        count,
                        want,
                    }),
                ) => {
                    assert_eq!(want, [0; 32]);
                    *asks += 1;
                    format!("GET_ENTRIES from_epoch={from_epoch} count={count} want=0")
                }
                (PARTS, Ok(Frame::GetPart { entry_id, offset })) => {
                    format!("GET_PART {} offset={offset}", named(&entry_id))
                }
                (other, _) => format!("a frame of type {other:#04x}"),
            };
            *fid += 1;
            got.push(format!("> SEND f{fid} joiner hub {words}"));
            // The joiner's own frames go to the record's hub: nothing to deliver to.
            flight.insert(*fid, None);
        }
    };
    for line in &want {
        if line.starts_with("JOIN joiner hub") {
            got.push(line.clone());
        } else if let Some(ms) = line.strip_prefix("AT ") {
            got.push(line.clone());
            let ms: u64 = ms.parse().expect("milliseconds");
            let to = ms / 1000;
            assert!(to >= second, "time runs forward");
            if to > second {
                host.tick(to - second);
                second = to;
                // An ask made by the clock alone: 5 seconds with nothing taken.
                if host.sent.iter().any(|(_, c, _)| *c == GET_ENTRIES) {
                    got.push("> IDLE joiner".to_string());
                }
                sends(&mut host, &mut fid, &mut asks, &mut got, &mut flight);
            }
        } else if let Some(rest) = line.strip_prefix("> SEND f") {
            let words: Vec<&str> = rest.split(' ').collect();
            if words[1] != "hub" {
                // The joiner's line: the replay has written it, or the logs differ.
                continue;
            }
            // The record's hub sends: its line as it stands, and its frame.
            fid += 1;
            assert_eq!(words[0].parse::<usize>().expect("a number"), fid, "{line}");
            got.push(line.clone());
            let frame = match words[3] {
                "J_DONE" => {
                    let epoch: u64 = words[4]
                        .strip_prefix("epoch=")
                        .expect("an epoch")
                        .parse()
                        .expect("a number");
                    (J_DONE, Frame::JDone(epoch).encode().1, String::new())
                }
                "ENTRY" => (
                    ENTRY,
                    Frame::Entry(entries[words[4]].0.clone()).encode().1,
                    words[4].to_string(),
                ),
                "ENTRY_BIG" => {
                    let (bytes, id) = &entries[words[4]];
                    (
                        ENTRY_BIG,
                        Frame::EntryBig {
                            entry_id: *id,
                            length: bytes.len() as u32,
                        }
                        .encode()
                        .1,
                        words[4].to_string(),
                    )
                }
                "ENTRY_PART" => {
                    let (bytes, id) = &entries[words[4]];
                    let offset: usize = words[5]
                        .strip_prefix("offset=")
                        .expect("an offset")
                        .parse()
                        .expect("a number");
                    let end = (offset + 32_768).min(bytes.len());
                    (
                        PARTS,
                        Frame::EntryPart {
                            entry_id: *id,
                            offset: offset as u32,
                            data: bytes[offset..end].to_vec(),
                        }
                        .encode()
                        .1,
                        words[4].to_string(),
                    )
                }
                other => panic!("a frame of the record's hub this replay does not know: {other}"),
            };
            flight.insert(fid, Some(frame));
        } else if line.starts_with("> KEEP hub ")
            || line.starts_with("> RELEASE hub ")
            || line.starts_with("> DROP hub ")
        {
            // The record's hub keeps an ask, sends what it kept, or drops an older
            // kept ask (control §8.2, draft 87): its line, as it stands.
            got.push(line.clone());
        } else if let Some(n) = line.strip_prefix("> LOST f") {
            got.push(line.clone());
            let n: usize = n.parse().expect("a number");
            assert!(matches!(flight.remove(&n), Some(Some(_))), "{line}");
        } else if let Some(n) = line.strip_prefix("DELIVER f") {
            got.push(line.clone());
            let n: usize = n.parse().expect("a number");
            let frame = flight
                .remove(&n)
                .unwrap_or_else(|| panic!("f{n} is not in flight; so far:\n{}", got.join("\n")));
            let Some((ctype, body, what)) = frame else {
                // One of the joiner's, arriving at the record's hub.
                continue;
            };
            let (before, was_ready) = (taken_of(&mut host), host.ready.is_some());
            host.frame(hub, 5, ctype, &body);
            let (after, is_ready) = (taken_of(&mut host), host.ready.is_some());
            let took = match (before, after) {
                (Some(b), Some(a)) => a > b,
                // The last entry: the fetch is over and the node runs.
                (Some(_), None) => is_ready && !was_ready,
                _ => false,
            };
            match ctype {
                ENTRY if took => got.push(format!("> APPLY joiner {what}")),
                ENTRY => got.push(format!("> DROP joiner {what}")),
                // An announcement that starts no fetch is dropped.
                ENTRY_BIG if !host.sent.iter().any(|(_, c, _)| *c == PARTS) => {
                    got.push(format!("> DROP joiner {what}"));
                }
                PARTS if took => {
                    got.push(format!(
                        "> JOINED joiner {what} ({} bytes)",
                        entries[&what].0.len()
                    ));
                    got.push(format!("> APPLY joiner {what}"));
                }
                _ => {}
            }
            if is_ready && !was_ready {
                got.push("> STEP7 joiner passes".to_string());
            }
            sends(&mut host, &mut fid, &mut asks, &mut got, &mut flight);
        } else if line.starts_with('>') {
            // The joiner's line: the replay has written it, or the logs differ.
        } else {
            panic!("a line of the record this replay does not know: {line}");
        }
    }
    let bare = |l: &String| -> String {
        if l.starts_with("JOIN joiner hub")
            || l.starts_with("> DROP joiner ")
            || l.starts_with("> IDLE joiner")
        {
            l.split(" (").next().expect("a line").to_string()
        } else {
            l.clone()
        }
    };
    let ours: Vec<String> = got.iter().map(bare).collect();
    let theirs: Vec<String> = want.iter().map(bare).collect();
    let at = ours
        .iter()
        .zip(&theirs)
        .position(|(a, b)| a != b)
        .unwrap_or(ours.len().min(theirs.len()));
    assert!(
        ours == theirs,
        "{name}: line {} of {} (mine {}) differs.\n  the record: {:?}\n  the joiner: {:?}\n\nMINE, 12 LINES ROUND IT:\n{}\n",
        at + 1,
        theirs.len(),
        ours.len(),
        theirs.get(at),
        ours.get(at),
        ours[at.saturating_sub(8)..(at + 4).min(ours.len())].join("\n")
    );
    // The end: its head is the add at epoch 129, with every entry on its chain; and
    // the number of asks is the record's.
    let log = host.node.machine().expect("running").log();
    assert_eq!((log.head(), log.head_epoch()), (entries["add"].1, 129));
    for (name, (_, id)) in &entries {
        assert!(log.holds(id), "{name}");
    }
    assert_eq!(entries.len(), 131);
    assert_eq!(asks, asks_wanted, "the record's count of asks");
}

#[test]
fn node_fetch_line_for_line_at_a_real_joiner() {
    fetch_record("node/node-fetch", 4);
}

#[test]
fn node_fetch_big_line_for_line_at_a_real_joiner() {
    fetch_record("node/node-fetch-big", 5);
}

/// CN39: the same fetch with a re-root of more than 300 KB (the reference's
/// `node-fetch-300k`, 687 lines): announced, fetched in parts under control draft 87's
/// allowance of 32 parts a second, and judged whole.
#[test]
fn node_fetch_300k_line_for_line_at_a_real_joiner() {
    fetch_record("node/node-fetch-300k", 5);
}

#[test]
fn cn162_a_join_session_that_ends_before_j_reveal_just_stops_the_join() {
    // Control §9.2 step 8 (draft 89): "Before `J_REVEAL` no add can exist … a join
    // session that ends then just stops the join, and the same join line may be used
    // again." No wait, and no handshake as a member.
    let r = reference();
    let mut host = joiner();
    assert!(matches!(join(&mut host, &r.line), Answer::Done(_)));
    let hub = principal(r.invite_id);
    session_up(&mut host, hub);
    assert_eq!(sent(&host, J_HELLO).len(), 1);
    host.give(Input::SessionDown {
        peer: hub,
        session: 5,
    });
    assert!(
        !host.trace.iter().any(|t| t.starts_with("TryAsMember")),
        "{:?}",
        host.trace
    );
    assert!(
        host.alarms
            .iter()
            .any(|a| a.contains("before the check code")),
        "{:?}",
        host.alarms
    );
    let hellos = sent(&host, J_HELLO).len();
    host.tick(700);
    assert_eq!(sent(&host, J_HELLO).len(), hellos, "it has stopped");
    assert!(!host.trace.iter().any(|t| t.starts_with("TryAsMember")));
    // The same line starts a new join.
    assert!(matches!(join(&mut host, &r.line), Answer::Done(_)));
    session_up(&mut host, hub);
    assert_eq!(sent(&host, J_HELLO).len(), hellos + 1);
}

// ---------------------------------------------------------------------------------
// The reference's record of a joiner that hears nothing (CN162; control draft 89,
// §9.2 step 8): `vectors/control/ref/node/node-join-silent.json`, its five cases at a
// REAL JOINER. The hub is the record's: its frames (J_NONCE, J_REFUSED, the log) are
// given by the test at the record's seconds.
//
// Each line of a case is "<t> > <what>", t in seconds of the joiner's clock from the
// start of the join session; the joiner's clock is run to t before the line is acted
// on. What each line is at the node:
// - `JOIN joiner hub`: `Command::Join` with the line, and the join session up; the
//   node sends J_HELLO (checked).
// - `SEND joiner hub J_REVEAL`: the reference's J_NONCE arrives; the node sends
//   J_REVEAL (checked).
// - `END join session (no J_DONE, no J_REFUSED)`, `RECV joiner J_REFUSED 2`: that
//   input; nothing has been forgotten before it.
// - `END join session (the joiner ends it: …)` and `FORGET joiner the join principal`
//   (the record remade at the reference's c28ad271): not inputs. The node has said
//   `Forget` for the join's principal, in this second and not before, once, and for
//   nothing else; the count of FORGET lines is the count of such `Forget`s.
// - `WAIT joiner from <t0> to <t1>`: the node tells its daemon `TryAsMember` for the
//   hub of J_NONCE's record, once, AT t0 AND NOT A SECOND EARLIER (checked both ways
//   where a clock begins the wait), and shows that it asks for the log.
// - `HANDSHAKE joiner hub as a member: no answer`: K5P's schedule of tries, which is
//   the daemon's and not the node's: NOT REPLAYED. The node said `TryAsMember` once
//   and has nothing more to do until a session comes.
// - `HANDSHAKE … answered; a restricted session (...)`: the member's session with the
//   hub comes up, of the kind the line states (control draft 144: a line that states
//   another fails the replay); the node asks for the log ON THAT SESSION (checked).
// - `FETCH joiner … step 7 passes`: the log e0 to e8 and the add are given on it; the
//   node runs (checked), with the add at its head.
// - `STOP joiner (600 further seconds …)`: a second before, the node still waits and
//   has forgotten only the join's principal (at the wait's start); at t it says `Forget`
//   for the hub and is no member.
// - `STOP joiner (before J_REVEAL …)`: the join is dropped with its alarm and no
//   `TryAsMember`; the next `JOIN` line starts a new join with the same line.
// The record's "wait from" is compared with the second the node said `TryAsMember`.
// The add is built here with the harness's test keys from the reference's J_HELLO
// record and J_NONCE fields; its `entry_id` must be the head node-join's heartbeat
// names (the reference's own add).
// ---------------------------------------------------------------------------------

/// What the hub of the reference's join serves, built from its vectors: the log e0 to
/// `e<upto>` and, on it, the joiner's add (built with the harness's test keys from the
/// reference's J_HELLO record and J_NONCE fields). With `upto` 8 that add is the
/// reference's own: its `entry_id` is the head node-join's heartbeat names (asserted).
/// With a smaller `upto` the chain holds the joiner's record and lacks the entries
/// after `e<upto>`, the issuer's head among them.
struct Served {
    log: Vec<Vec<u8>>,
    nonce: Vec<u8>,
    hub_id: PeerId,
    /// The add's id and epoch.
    head: [u8; 32],
    epoch: u64,
    /// The Ed25519 device key of the joiner's record, in hex.
    device: String,
}

fn served(r: &Ref, upto: usize) -> Served {
    use judge::{CoSigner, Token, signed_entry};
    use k5control::apply::apply;
    use k5control::entry::{Body, SignedEntry};
    use k5control::state::MEMBER_LEN;
    use k5roster::reroot::Machine;
    // The log the hub serves: e0 to e8, and the add.
    let (cv1, cv2) = (json::vector("tier1/cv1"), json::vector("tier1/cv2"));
    let entry_of = |file: &Json, name: &str| -> Vec<u8> {
        file.get("objects")
            .list()
            .iter()
            .find(|o| o.get("name").text() == name)
            .unwrap_or_else(|| panic!("no object {name}"))
            .get("signed_entry")
            .bytes()
    };
    let mut log: Vec<Vec<u8>> = vec![entry_of(&cv1, "e0")];
    for n in 1..=upto {
        log.push(entry_of(&cv2, &format!("e{n}")));
    }
    let chain: Vec<SignedEntry> = log
        .iter()
        .map(|b| SignedEntry::decode(b).expect("an entry"))
        .collect();
    let machine = Machine::start(&P, chain, None).expect("the reference's chain");
    let state = machine.log().state().clone();
    let nonce = r.frames.get("J_NONCE (0x21)").bytes();
    let Ok(Frame::JNonce {
        name,
        role,
        v4,
        v6,
        hub,
        ..
    }) = Frame::decode(J_NONCE, &nonce)
    else {
        panic!("the reference's J_NONCE");
    };
    let Ok(Change::SetHub(hub_record)) = Change::decode(&P, 0x05, &hub) else {
        panic!("its hub record");
    };
    let hub_id = hub_record.peer_id;
    let hello = r.frames.get("J_HELLO (0x20)").bytes();
    let Ok(Change::AddMember(mut completed)) = Change::decode(&P, 0x01, &hello[..MEMBER_LEN])
    else {
        panic!("the reference's J_HELLO record");
    };
    (completed.name, completed.role, completed.v4, completed.v6) = (name, role, v4, v6);
    let device: String = completed
        .device
        .ed
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let change = Change::AddMember(completed);
    let after = apply(&P, &state, &change).expect("the add applies");
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id: machine.log().network_id(),
        epoch: machine.log().head_epoch() + 1,
        prev: machine.log().head(),
        change_type,
        change: bytes,
        state_hash: after.hash(&P),
    };
    let add = signed_entry(&state, body, &[Token::A, Token::B], None, CoSigner::Active);
    let beat = k5control::objects::Heartbeat::decode(
        &json::vector("node/node-join").get("heartbeat").bytes(),
    )
    .expect("node-join's heartbeat");
    if upto == 8 {
        assert_eq!(add.body.entry_id(&P), beat.head, "the reference's own add");
    }
    log.push(add.encode());
    Served {
        log,
        nonce,
        hub_id,
        head: add.body.entry_id(&P),
        epoch: add.body.epoch,
        device,
    }
}

/// The kind of the member's session an answered try makes, as the record's line states
/// it (control draft 144, §9.2 step 8): `HANDSHAKE joiner hub as a member: answered; a
/// <kind> session (...)`. The records have only a restricted one (the joiner is behind
/// until it has the log); a line that says anything else is one this replay does not
/// know, and it fails.
fn member_session_kind(case: &str, what: &str) -> SessionKind {
    let rest = what
        .strip_prefix("HANDSHAKE joiner hub as a member: answered")
        .unwrap_or_else(|| panic!("{case}: not an answered try: {what}"));
    if rest.starts_with("; a restricted session (") {
        SessionKind::Restricted
    } else {
        panic!("{case}: the kind of the member's session is not one this replay knows: {what}")
    }
}

/// A joiner that has passed step 7 runs, and holds the member's session of step 8
/// (session 8 with the hub, in both replays) as the restricted one the record's line
/// states: a `PASS`, which a normal session carries and a restricted one does not
/// (control §8.1), is not carried on it, and counted so. Mutation caught: "the running
/// node holds the restricted member session of step 8 as a normal one".
fn holds_the_member_session_as_restricted(host: &mut Host, hub: PeerId, case: &str) {
    const PASS: u8 = 0x16;
    let before = host.node.counts().not_carried;
    host.frame(hub, 8, PASS, &[]);
    assert_eq!(
        host.node.counts().not_carried,
        before + 1,
        "{case}: the running node holds the member's session as a restricted one"
    );
}

/// The replays read the kind and nothing else as it: the line the records have gives a
/// restricted session, and a line with no kind (the records before control draft 144)
/// or with another kind fails.
#[test]
fn a_line_that_states_no_restricted_session_fails_the_replay() {
    assert!(matches!(
        member_session_kind(
            "a case",
            "HANDSHAKE joiner hub as a member: answered; a restricted session (the joiner is \
             behind: K5P §8.4)"
        ),
        SessionKind::Restricted
    ));
    for line in [
        "HANDSHAKE joiner hub as a member: answered",
        "HANDSHAKE joiner hub as a member: answered (the hub's state has the joiner)",
        "HANDSHAKE joiner hub as a member: answered; a normal session (the joiner is level)",
        "HANDSHAKE joiner hub as a member: answered; a restricted session",
        "HANDSHAKE joiner hub as a member: no answer",
    ] {
        assert!(
            std::panic::catch_unwind(|| member_session_kind("a case", line)).is_err(),
            "taken as a restricted session: {line}"
        );
    }
}

#[test]
fn node_join_silent_the_references_five_cases_at_a_real_joiner() {
    const GET_ENTRIES: u8 = 0x11;
    const ENTRY: u8 = 0x12;
    let record = json::vector("node/node-join-silent");
    let r = reference();
    let Served {
        log,
        nonce,
        hub_id,
        head,
        ..
    } = served(&r, 8);

    let tries = |host: &Host| {
        host.trace
            .iter()
            .filter(|t| t.starts_with("TryAsMember"))
            .count()
    };
    let Json::Object(cases) = record.get("cases") else {
        panic!("cases");
    };
    assert_eq!(cases.len(), 5);
    for (case, c) in cases {
        let mut host = joiner();
        host.node.next_nonce([0x2A; 32]);
        let join_peer = principal(r.invite_id);
        // The joiner's clock, in seconds from the start of the join session; the
        // second `TryAsMember` was said in; the member's session, once it is up.
        let (mut now, mut waited, mut member) = (0u64, None::<u64>, false);
        let (mut joins, mut forgets, mut reveals) = (0, 0, 0usize);
        let mut reveals_before = 0usize;
        for line in c.get("log").list() {
            let line = line.text().trim();
            // A remark of the record's, in brackets on a line of its own.
            if line.starts_with('(') {
                continue;
            }
            let (t, what) = line
                .split_once(" > ")
                .unwrap_or_else(|| panic!("{case}: {line}"));
            let t: u64 = t
                .trim()
                .parse()
                .unwrap_or_else(|_| panic!("{case}: {line}"));
            assert!(t >= now, "{case}: time runs forward: {line}");
            let before = tries(&host);
            if what.starts_with("WAIT joiner from ") && t > now {
                // A wait a clock begins: not a second early.
                host.tick(t - now - 1);
                assert_eq!(tries(&host), before, "{case}: not before {t}: {line}");
                assert!(host.forgot.is_empty(), "{case}: not before {t}: {line}");
                host.tick(1);
            } else if what.starts_with("STOP joiner (600 further seconds") {
                host.tick(t - now - 1);
                assert!(
                    status(&mut host).contains("asking for the log"),
                    "{case}: {line}"
                );
                assert_eq!(host.forgot, [join_peer], "{case}: {line}");
                host.tick(1);
            } else {
                host.tick(t - now);
            }
            now = t;
            if tries(&host) > before || waited.is_none() && tries(&host) == 1 {
                waited.get_or_insert(now);
            }
            if what.starts_with("JOIN joiner hub") {
                joins += 1;
                assert!(
                    matches!(join(&mut host, &r.line), Answer::Done(_)),
                    "{case}"
                );
                let hellos = sent(&host, J_HELLO).len();
                session_up(&mut host, join_peer);
                assert_eq!(sent(&host, J_HELLO).len(), hellos + 1, "{case}: J_HELLO");
            } else if what == "SEND joiner hub J_REVEAL" {
                host.frame(join_peer, 5, J_NONCE, &nonce);
                reveals = 1;
                assert_eq!(sent(&host, J_REVEAL).len(), 1, "{case}: J_REVEAL");
            } else if what.starts_with("SEND joiner hub J_REVEAL (again") {
                // Control draft 96: one more by this second, the same bytes.
                reveals += 1;
                let all = sent(&host, J_REVEAL);
                assert_eq!(all.len(), reveals, "{case}: {line}");
                assert!(all.iter().all(|b| b == &all[0]), "{case}: the same bytes");
            } else if what.starts_with("END join session (the joiner ends it") {
                // Not an input: the joiner's own doing as the wait begins. At the node
                // that is `Forget` for the join's principal, which the daemon answers
                // by erasing its sessions; nothing was forgotten before this second
                // (checked where the clock ran to it, and before a J_REFUSED).
                assert_eq!(host.forgot, [join_peer], "{case}: {line}");
            } else if what.starts_with("END join session") {
                assert!(host.forgot.is_empty(), "{case}: before {line}");
                host.give(Input::SessionDown {
                    peer: join_peer,
                    session: 5,
                });
            } else if what.starts_with("FORGET joiner the join principal") {
                // The record's line: said in this second, once, and for nothing else.
                assert_eq!(host.forgot, [join_peer], "{case}: {line}");
                forgets += 1;
            } else if what == "RECV joiner J_REFUSED 2" {
                assert!(host.forgot.is_empty(), "{case}: before {line}");
                host.frame(join_peer, 5, J_REFUSED, &[2]);
            } else if what.starts_with("WAIT joiner from ") {
                assert_eq!(tries(&host), 1, "{case}: TryAsMember, once: {line}");
                assert!(status(&mut host).contains("asking for the log"), "{case}");
            } else if what.starts_with("HANDSHAKE joiner hub as a member: no answer") {
                // K5P's tries: the daemon's, not the node's (header).
                assert_eq!(tries(&host), 1, "{case}: told once, and no more");
            } else if what.starts_with("HANDSHAKE joiner hub as a member: answered") {
                // What was sent so far is forgotten here: its J_REVEALs are counted first.
                reveals_before += sent(&host, J_REVEAL).len();
                host.sent.clear();
                host.give(Input::SessionUp {
                    peer: hub_id,
                    session: 8,
                    kind: member_session_kind(case, what),
                    roster: (0, [0; 8]),
                    join: None,
                });
                member = true;
                let asks: Vec<PeerId> = host
                    .sent
                    .iter()
                    .filter(|(_, ctype, _)| *ctype == GET_ENTRIES)
                    .map(|(to, _, _)| *to)
                    .collect();
                assert_eq!(asks, [hub_id], "{case}: asked on the member's session");
            } else if what.starts_with("FETCH joiner") {
                assert!(member, "{case}: a fetch with no member's session");
                for entry in &log {
                    host.frame(hub_id, 8, ENTRY, &Frame::Entry(entry.clone()).encode().1);
                }
                assert!(host.ready.is_some(), "{case}: {:?}", host.alarms);
                let joined = host.node.machine().expect("running").log();
                assert_eq!(joined.head(), head, "{case}: the add at its head");
                assert!(
                    !host.forgot.contains(&hub_id),
                    "{case}: the hub is not forgotten"
                );
                holds_the_member_session_as_restricted(&mut host, hub_id, case);
            } else if what.starts_with("STOP joiner (600 further seconds") {
                assert_eq!(
                    host.forgot,
                    [join_peer, hub_id],
                    "{case}: Forget for the hub it tried"
                );
                assert!(host.ready.is_none(), "{case}");
                assert!(status(&mut host).contains("refused"), "{case}");
            } else if what.starts_with("STOP joiner (before J_REVEAL") {
                assert_eq!(tries(&host), 0, "{case}: no member's handshake");
                assert!(
                    host.alarms
                        .iter()
                        .any(|a| a.contains("before the check code")),
                    "{case}: {:?}",
                    host.alarms
                );
            } else {
                panic!("{case}: a line this replay does not know: {line}");
            }
            if tries(&host) > before {
                waited.get_or_insert(now);
            }
        }
        // The record's "wait from", and its result.
        let theirs = match c.get("wait from") {
            Json::Null => None,
            other => Some(other.number()),
        };
        assert_eq!(waited, theirs, "{case}: the second the wait began");
        let result = c.get("result").text();
        assert_eq!(
            host.ready.is_some(),
            result.starts_with("joined at"),
            "{case}: {result}"
        );
        if case.contains("before J_REVEAL") {
            assert_eq!(joins, 2, "{case}: the same line started a new join");
        }
        // As many `J_REVEAL`s in the whole case as the record has lines for them.
        assert_eq!(
            reveals_before + sent(&host, J_REVEAL).len(),
            reveals,
            "{case}: the record's J_REVEAL lines"
        );
        // As many `Forget`s of the join's principal as the record has FORGET lines.
        assert_eq!(
            host.forgot.iter().filter(|p| **p == join_peer).count(),
            forgets,
            "{case}: the record's FORGET lines"
        );
    }
}

/// K5P draft 105 at a joiner (control §9.2 step 8). A joiner holds no roster, so it is
/// behind the hub, and its member's session with it comes up RESTRICTED: no pair-key
/// exchange runs in it until the joiner is level. The log is asked for on that session
/// and taken from it, and the join completes. The running node holds that session as a
/// restricted one (a frame it does not carry is dropped and counted there), and the
/// normal session that follows the exchange carries a member's frames like any other.
/// Mutations caught: "a restricted session is not taken as the member session of step
/// 8", "the running node holds the restricted member session of step 8 as a normal one".
#[test]
fn a_joiner_fetches_the_log_on_a_restricted_members_session_and_joins() {
    const GET_ENTRIES: u8 = 0x11;
    const ENTRY: u8 = 0x12;
    // `PASS`: carried on a normal session, not on a restricted one (control §8.1).
    const PASS: u8 = 0x16;
    let r = reference();
    let Served {
        log,
        nonce,
        hub_id,
        head,
        ..
    } = served(&r, 8);
    let join_peer = principal(r.invite_id);
    let mut host = joiner();
    host.node.next_nonce([0x2A; 32]);
    assert!(matches!(join(&mut host, &r.line), Answer::Done(_)));
    session_up(&mut host, join_peer);
    host.frame(join_peer, 5, J_NONCE, &nonce);
    assert_eq!(sent(&host, J_REVEAL).len(), 1);
    // The invite ends: step 8's wait begins, and the daemon is told to try the hub as a
    // member.
    host.tick(1);
    host.frame(join_peer, 5, J_REFUSED, &[2]);
    let tries = host
        .trace
        .iter()
        .filter(|t| t.starts_with("TryAsMember"))
        .count();
    assert_eq!(tries, 1, "the wait began");
    host.sent.clear();
    // The member's session comes up restricted: the log is asked for on it.
    host.give(Input::SessionUp {
        peer: hub_id,
        session: 8,
        kind: SessionKind::Restricted,
        roster: (0, [0; 8]),
        join: None,
    });
    let asks: Vec<PeerId> = host
        .sent
        .iter()
        .filter(|(_, ctype, _)| *ctype == GET_ENTRIES)
        .map(|(to, _, _)| *to)
        .collect();
    assert_eq!(asks, [hub_id], "asked on the restricted member's session");
    // The log arrives on it, and the join completes.
    for entry in &log {
        host.frame(hub_id, 8, ENTRY, &Frame::Entry(entry.clone()).encode().1);
    }
    assert!(
        host.ready.is_some(),
        "the join completes: {:?}",
        host.alarms
    );
    let joined = host.node.machine().expect("running").log();
    assert_eq!(joined.head(), head, "the add at its head");
    assert!(!host.forgot.contains(&hub_id), "the hub is not forgotten");
    // Running, it holds that session as the restricted one it is.
    let before = host.node.counts().not_carried;
    host.frame(hub_id, 8, PASS, &[]);
    assert_eq!(
        host.node.counts().not_carried,
        before + 1,
        "a restricted session does not carry it"
    );
    // The joiner is level, the exchange runs, and the normal session comes up.
    host.give(Input::SessionUp {
        peer: hub_id,
        session: 9,
        kind: SessionKind::Normal,
        roster: (0, [0; 8]),
        join: None,
    });
    host.give(Input::SessionDown {
        peer: hub_id,
        session: 8,
    });
    host.frame(hub_id, 9, PASS, &[]);
    assert_eq!(
        host.node.counts().not_carried,
        before + 1,
        "the normal session carries a member's frames"
    );
}

// ---------------------------------------------------------------------------------
// The reference's record of a joiner that is never answered (CN163; control draft 90,
// §9.2 step 1): `vectors/control/ref/node/node-join-unanswered.json`, its three cases
// at a REAL JOINER, line for line. Each line is "<t> > <what>", t in seconds of the
// joiner's clock from the start of its join handshake; the clock is run to t first.
// - `JOIN joiner hub`: `Command::Join` with the line. The session comes up in the
//   same second unless the next line is `UP join session`, which brings it up then.
// - `SEND joiner hub J_HELLO`: the node has sent exactly one more J_HELLO in this
//   second (the count is compared at every line, so one too many or too few fails).
// - `RECV joiner J_NONCE`: the reference's J_NONCE is given; `SEND … J_REVEAL`: sent.
// - `STOP joiner`: the alarm, no J_HELLO in this second, and none in 30 more.
// - `CLOCK joiner`: the clock only; still no J_HELLO and no stop.
// In every case: never a `TryAsMember`. The record's "J_HELLO sent" count is compared.
// ---------------------------------------------------------------------------------

#[test]
fn node_join_unanswered_line_for_line_at_a_real_joiner() {
    let record = json::vector("node/node-join-unanswered");
    let r = reference();
    let nonce = r.frames.get("J_NONCE (0x21)").bytes();
    let hub = principal(r.invite_id);
    let stopped = |host: &Host| host.alarms.iter().any(|a| a.contains("no answer in 600"));
    let Json::Object(cases) = record.get("cases") else {
        panic!("cases");
    };
    assert_eq!(cases.len(), 3);
    for (case, c) in cases {
        let mut host = joiner();
        host.node.next_nonce([0x2A; 32]);
        let lines: Vec<&str> = c
            .get("log")
            .list()
            .iter()
            .map(|l| l.text().trim())
            .collect();
        let (mut now, mut hellos, mut reveals) = (0u64, 0usize, 0usize);
        for (i, line) in lines.iter().enumerate() {
            let (t, what) = line
                .split_once(" > ")
                .unwrap_or_else(|| panic!("{case}: {line}"));
            let t: u64 = t
                .trim()
                .parse()
                .unwrap_or_else(|_| panic!("{case}: {line}"));
            assert!(t >= now, "{case}: {line}");
            // Every second on the way, the node sends what the record's lines say and
            // no more: the count is checked before the clock moves on.
            if t > now {
                assert_eq!(sent(&host, J_HELLO).len(), hellos, "{case}: before {line}");
                assert!(
                    t == now + 1
                        || what.starts_with("CLOCK")
                        || what.starts_with("SEND joiner hub J_REVEAL (again"),
                    "{case}: a gap at {line}"
                );
                // Nothing of the join is sent in a second the record has no line for.
                host.tick(t - now - 1);
                assert_eq!(sent(&host, J_HELLO).len(), hellos, "{case}: before {line}");
                assert_eq!(
                    sent(&host, J_REVEAL).len(),
                    reveals,
                    "{case}: before {line}"
                );
                host.tick(1);
                now = t;
            }
            if what.starts_with("JOIN joiner hub") {
                assert!(
                    matches!(join(&mut host, &r.line), Answer::Done(_)),
                    "{case}"
                );
                let late = lines
                    .get(i + 1)
                    .is_some_and(|l| l.contains("> UP join session"));
                if !late {
                    session_up(&mut host, hub);
                }
            } else if what.starts_with("UP join session") {
                assert_eq!(
                    sent(&host, J_HELLO).len(),
                    0,
                    "{case}: none before the session"
                );
                session_up(&mut host, hub);
            } else if what == "SEND joiner hub J_HELLO" {
                hellos += 1;
                assert_eq!(sent(&host, J_HELLO).len(), hellos, "{case}: {line}");
                assert!(!stopped(&host), "{case}: {line}");
            } else if what.starts_with("RECV joiner J_NONCE") {
                host.frame(hub, 5, J_NONCE, &nonce);
            } else if what == "SEND joiner hub J_REVEAL" {
                reveals = 1;
                assert_eq!(sent(&host, J_REVEAL).len(), 1, "{case}: {line}");
            } else if what.starts_with("SEND joiner hub J_REVEAL (again") {
                // Control draft 96: one more in this second, the same bytes.
                reveals += 1;
                let all = sent(&host, J_REVEAL);
                assert_eq!(all.len(), reveals, "{case}: {line}");
                assert!(all.iter().all(|b| b == &all[0]), "{case}: the same bytes");
            } else if what.starts_with("STOP joiner") {
                assert!(stopped(&host), "{case}: {line}: {:?}", host.alarms);
                assert_eq!(
                    sent(&host, J_HELLO).len(),
                    hellos,
                    "{case}: none at the stop"
                );
                host.tick(30);
                assert_eq!(sent(&host, J_HELLO).len(), hellos, "{case}: none after");
                assert_eq!(sent(&host, J_REVEAL).len(), 0, "{case}");
            } else if what.starts_with("CLOCK joiner") {
                assert_eq!(sent(&host, J_HELLO).len(), hellos, "{case}: {line}");
                assert_eq!(sent(&host, J_REVEAL).len(), reveals, "{case}: {line}");
                assert!(!stopped(&host), "{case}: {line}");
            } else {
                panic!("{case}: a line this replay does not know: {line}");
            }
        }
        let theirs = c.get("J_HELLO sent").text();
        assert!(
            theirs.starts_with(&format!("{hellos}, at ")),
            "{case}: {hellos} against {theirs}"
        );
        assert_eq!(
            stopped(&host),
            c.get("result").text().contains("stopped"),
            "{case}"
        );
        assert!(
            !host.trace.iter().any(|t| t.starts_with("TryAsMember")),
            "{case}"
        );
    }
}

// ---------------------------------------------------------------------------------
// A machine that has never joined asks for time while its join is under way (the
// daemon's). The harness's `tick` gives a `Tick` every second whatever the
// node asks for, which is how this was missed: here the clock is the DAEMON'S, a
// `Tick` only at the instant `next_deadline` names, as interface §2 says.
// ---------------------------------------------------------------------------------

/// `secs` seconds pass as at a daemon: a `Tick` is given only when the node's own
/// deadline has come. Returns how many were given.
fn daemon_clock(host: &mut Host, secs: u64) -> u64 {
    let (end, mut given) = (host.ms + secs * 1000, 0);
    while let Some(due) = host.node.next_deadline() {
        if due > end {
            break;
        }
        assert!(due > host.ms, "a deadline that is not in the future: {due}");
        host.ms = due;
        host.give(Input::Tick);
        given += 1;
    }
    host.ms = end;
    given
}

#[test]
fn a_joiner_asks_for_time_so_a_lost_j_hello_is_sent_again_and_its_limits_run() {
    let r = reference();
    let hub = principal(r.invite_id);
    // Before any join, a machine that is no member asks for no time.
    let mut host = joiner();
    assert_eq!(host.node.next_deadline(), None);
    assert!(matches!(join(&mut host, &r.line), Answer::Done(_)));
    session_up(&mut host, hub);
    assert_eq!(sent(&host, J_HELLO).len(), 1);
    // The first J_HELLO is lost. With the daemon's clock it goes again each second.
    assert!(host.node.next_deadline().is_some(), "a join asks for time");
    daemon_clock(&mut host, 3);
    assert_eq!(
        sent(&host, J_HELLO).len(),
        4,
        "resent at 1, 2 and 3 seconds"
    );
    // Never answered: control draft 90's stop comes by that clock too, and after it
    // the machine asks for no more time.
    daemon_clock(&mut host, 600);
    assert_eq!(sent(&host, J_HELLO).len(), 600, "0 to 599");
    assert!(
        host.alarms.iter().any(|a| a.contains("no answer in 600")),
        "{:?}",
        host.alarms
    );
    assert_eq!(host.node.next_deadline(), None, "the join is over");

    // After J_REVEAL, with the session up and silent: step 8's wait begins at 600
    // seconds and ends 600 later, by the node's own deadlines.
    let mut host = joiner();
    host.node.next_nonce([0x2A; 32]);
    assert!(matches!(join(&mut host, &r.line), Answer::Done(_)));
    session_up(&mut host, hub);
    host.frame(hub, 5, J_NONCE, &r.frames.get("J_NONCE (0x21)").bytes());
    assert_eq!(sent(&host, J_REVEAL).len(), 1);
    let tries = |host: &Host| {
        host.trace
            .iter()
            .filter(|t| t.starts_with("TryAsMember"))
            .count()
    };
    daemon_clock(&mut host, 599);
    assert_eq!(tries(&host), 0);
    daemon_clock(&mut host, 1);
    assert_eq!(tries(&host), 1, "the wait begins by the node's deadline");
    // In the wait it asks for nothing on the join session; once the member's session is
    // up it asks there, again and again, by its own deadlines.
    let asks = |host: &Host| host.sent.iter().filter(|(_, c, _)| *c == 0x11).count();
    daemon_clock(&mut host, 12);
    assert_eq!(asks(&host), 0, "nothing on the join session");
    host.give(Input::SessionUp {
        peer: served(&r, 8).hub_id,
        session: 8,
        kind: SessionKind::Normal,
        roster: (0, [0; 8]),
        join: None,
    });
    let before = asks(&host);
    assert_eq!(before, 1, "asked as the member's session came up");
    daemon_clock(&mut host, 12);
    assert!(asks(&host) >= before + 2, "{} then {}", before, asks(&host));
    daemon_clock(&mut host, 600);
    assert!(status(&mut host).contains("refused"), "the wait ended");
    assert_eq!(host.node.next_deadline(), None);
    // A join whose session is not up yet has nothing to resend and asks for nothing.
    let mut host = joiner();
    assert!(matches!(join(&mut host, &r.line), Answer::Done(_)));
    assert_eq!(host.node.next_deadline(), None);
}

// ---------------------------------------------------------------------------------
// The reference's record of a joiner whose join session ends after `J_DONE` (CN164;
// control draft 91, §9.2 step 8): `vectors/control/ref/node/node-join-past-done.json`,
// its four cases at a REAL JOINER. The hub is the record's: its frames are given by
// the test at the record's seconds. Each line is "<t> > <what>", t in seconds of the
// joiner's clock (the join starts at 0 here, J_DONE comes at 100); the clock is run to
// t first. What each line is at the node:
// - `RECV joiner J_DONE; GET_ENTRIES from_epoch 0 on the join session`: J_DONE is
//   given; the node asks for the log from epoch 0 on the join session (checked).
// - `APPLY joiner entries e0 .. e5 (6 of 10) on the join session`: those six entries
//   are given on the join session; `APPLY joiner nothing yet`: nothing.
// - `END join session`: that input. `WAIT joiner as a member until <t1>`: the node says
//   `TryAsMember` for the hub, once, in this second, and its status names <t1>.
// - `HANDSHAKE … no answer`: K5P's schedule, the daemon's: NOT REPLAYED (the node has
//   said `TryAsMember` once and says it no more: checked).
// - `HANDSHAKE … answered; a restricted session (...)`: the member's session comes up,
//   of the kind the line states (control draft 144).
// - `FETCH joiner on the member's session: GET_ENTRIES from entry 0; 10 entries`: the
//   node has asked on THAT session from epoch 0 (checked); the log is then given: the
//   ten entries, or, where the next line is `STOP joiner (step 7 fails…`, a chain that
//   holds the joiner's record and not the issuer's head.
// - `STEP7 joiner passes …; it is a member`: the node runs, the add at its head.
// - `STOP joiner (no log in 600 s: …)`: a second before, it still waits; at t it stops
//   with its own words, which name the record's name and its Ed25519 device public
//   key, in hex, as the record's line does (control draft 92; the record's key is also
//   compared with the key of this joiner's own member record, and never is a seed),
//   says `Forget` for the hub, and is no member.
// - `STOP joiner (step 7 fails on the member's session: the chain does not contain
//   head)`: stopped at once, for that reason, with no word about removing a record.
// The record's "waited from", "fetched from entry" and "result" are compared.
// THE FAILING CHAIN IS THIS TEST'S OWN: the record gives its result, not its bytes. It
// is e0 to e7 and the joiner's add built on e7 (nine entries where the record says
// ten): every signature good, the joiner's record in it, the issuer's head e8 not.
// ---------------------------------------------------------------------------------

#[test]
fn node_join_past_done_the_references_four_cases_at_a_real_joiner() {
    const GET_ENTRIES: u8 = 0x11;
    const ENTRY: u8 = 0x12;
    const J_DONE: u8 = 0x23;
    let record = json::vector("node/node-join-past-done");
    let r = reference();
    let good = served(&r, 8);
    let bad = served(&r, 7);
    assert_eq!((good.log.len(), bad.log.len()), (10, 9));
    let join_peer = principal(r.invite_id);
    let hub_id = good.hub_id;
    let tries = |host: &Host| {
        host.trace
            .iter()
            .filter(|t| t.starts_with("TryAsMember"))
            .count()
    };
    // The asks for the log sent since the last clearing: to whom, and from which epoch.
    let asks = |host: &Host| -> Vec<(PeerId, u64)> {
        host.sent
            .iter()
            .filter(|(_, ctype, _)| *ctype == GET_ENTRIES)
            .map(|(to, _, body)| {
                (
                    *to,
                    u64::from_le_bytes(body[..8].try_into().expect("from_epoch")),
                )
            })
            .collect()
    };
    let Json::Object(cases) = record.get("cases") else {
        panic!("cases");
    };
    assert_eq!(cases.len(), 4);
    for (case, c) in cases {
        let mut host = joiner();
        host.node.next_nonce([0x2A; 32]);
        assert!(
            matches!(join(&mut host, &r.line), Answer::Done(_)),
            "{case}"
        );
        session_up(&mut host, join_peer);
        host.frame(join_peer, 5, J_NONCE, &good.nonce);
        assert_eq!(sent(&host, J_REVEAL).len(), 1, "{case}: J_REVEAL");
        let lines: Vec<&str> = c
            .get("log")
            .list()
            .iter()
            .map(|l| l.text().trim())
            .collect();
        let (mut now, mut waited, mut fetched, mut joined_at) =
            (0u64, None::<u64>, None::<u64>, None::<u64>);
        let mut forgets = 0;
        for (i, line) in lines.iter().enumerate() {
            let (t, what) = line
                .split_once(" > ")
                .unwrap_or_else(|| panic!("{case}: {line}"));
            let t: u64 = t
                .trim()
                .parse()
                .unwrap_or_else(|_| panic!("{case}: {line}"));
            assert!(t >= now, "{case}: {line}");
            if what.starts_with("STOP joiner (no log in 600 s") {
                host.tick(t - now - 1);
                assert!(
                    status(&mut host).contains("asking for the log as a member"),
                    "{case}: a second before {line}"
                );
                assert_eq!(host.forgot, [join_peer], "{case}: {line}");
                host.tick(1);
            } else {
                host.tick(t - now);
            }
            now = t;
            if what.starts_with("RECV joiner J_DONE") {
                host.sent.clear();
                host.frame(join_peer, 5, J_DONE, &Frame::JDone(good.epoch).encode().1);
                assert_eq!(asks(&host), [(join_peer, 0)], "{case}: {line}");
            } else if what.starts_with("APPLY joiner entries e0 .. e5 (6 of 10)") {
                for entry in &good.log[..6] {
                    host.frame(join_peer, 5, ENTRY, &Frame::Entry(entry.clone()).encode().1);
                }
                assert!(host.ready.is_none(), "{case}: {line}");
            } else if what == "APPLY joiner nothing yet" {
            } else if what.starts_with("FORGET joiner the join principal") {
                // The record's line (remade at the reference's c28ad271): `Forget` for
                // the join's principal, said in this second, once, for nothing else.
                assert_eq!(host.forgot, [join_peer], "{case}: {line}");
                forgets += 1;
            } else if what.starts_with("END join session") {
                assert_eq!(tries(&host), 0, "{case}: before {line}");
                assert!(host.forgot.is_empty(), "{case}: before {line}");
                host.give(Input::SessionDown {
                    peer: join_peer,
                    session: 5,
                });
            } else if let Some(rest) = what.strip_prefix("WAIT joiner as a member until ") {
                let until = rest.split(' ').next().unwrap_or_default();
                assert_eq!(tries(&host), 1, "{case}: TryAsMember, once: {line}");
                waited = Some(now);
                let text = status(&mut host);
                assert!(
                    text.contains(&format!("as a member until second {until}")),
                    "{case}: {line}: {text}"
                );
            } else if what.starts_with("HANDSHAKE joiner hub as a member: no answer") {
                assert_eq!(tries(&host), 1, "{case}: told once, and no more");
            } else if what.starts_with("HANDSHAKE joiner hub as a member: answered") {
                host.sent.clear();
                host.give(Input::SessionUp {
                    peer: hub_id,
                    session: 8,
                    kind: member_session_kind(case, what),
                    roster: (0, [0; 8]),
                    join: None,
                });
            } else if what
                .starts_with("FETCH joiner on the member's session: GET_ENTRIES from entry 0")
            {
                assert_eq!(asks(&host), [(hub_id, 0)], "{case}: {line}");
                fetched = Some(0);
                let fails = lines
                    .get(i + 1)
                    .is_some_and(|l| l.contains("> STOP joiner (step 7 fails"));
                for entry in if fails { &bad.log } else { &good.log } {
                    host.frame(hub_id, 8, ENTRY, &Frame::Entry(entry.clone()).encode().1);
                }
            } else if what.starts_with("STEP7 joiner passes") {
                assert!(host.ready.is_some(), "{case}: {:?}", host.alarms);
                let log = host.node.machine().expect("running").log();
                assert_eq!(log.head(), good.head, "{case}: the add at its head");
                assert!(!host.forgot.contains(&hub_id), "{case}: the hub is kept");
                joined_at = Some(now);
                holds_the_member_session_as_restricted(&mut host, hub_id, case);
            } else if what.starts_with("STOP joiner (no log in 600 s") {
                let text = status(&mut host);
                // The record's own line names the record: 'name' and (device key hex).
                let name = what
                    .split('\'')
                    .nth(1)
                    .unwrap_or_else(|| panic!("{case}: {line}"));
                let key = what
                    .split("(Ed25519 device public key ")
                    .nth(1)
                    .and_then(|k| k.split(')').next())
                    .unwrap_or_else(|| panic!("{case}: {line}"));
                assert_eq!(key.len(), 64, "{case}: {line}");
                // The record's key is the public key its joiner's member record holds
                // (control draft 92), and this joiner is that joiner.
                assert_eq!(
                    key, good.device,
                    "{case}: the record's key is this record's"
                );
                for words in [
                    "join: stopped",
                    "The add very likely exists",
                    "an admin should remove the record",
                    name,
                    key,
                ] {
                    assert!(text.contains(words), "{case}: {words}: {text}");
                }
                assert_eq!(
                    host.forgot,
                    [join_peer, hub_id],
                    "{case}: Forget for the hub"
                );
                assert!(host.ready.is_none(), "{case}");
            } else if what.starts_with("STOP joiner (step 7 fails on the member's session") {
                let text = status(&mut host);
                assert!(text.contains("join: stopped"), "{case}: {text}");
                assert!(
                    text.contains("does not contain the issuer's head"),
                    "{case}: {text}"
                );
                assert!(!text.contains("an admin should remove"), "{case}: {text}");
                assert_eq!(host.forgot, [join_peer, hub_id], "{case}");
                assert!(host.ready.is_none(), "{case}");
            } else {
                panic!("{case}: a line this replay does not know: {line}");
            }
        }
        assert_eq!(
            Some(c.get("waited from").number()),
            waited,
            "{case}: waited from"
        );
        let theirs = match c.get("fetched from entry") {
            Json::Null => None,
            other => Some(other.number()),
        };
        assert_eq!(theirs, fetched, "{case}: fetched from entry");
        assert_eq!(
            host.forgot.iter().filter(|p| **p == join_peer).count(),
            forgets,
            "{case}: the record's FORGET lines"
        );
        let result = c.get("result").text();
        match result.strip_prefix("joined at ") {
            Some(at) => assert_eq!(
                joined_at.map(|t| t.to_string()).as_deref(),
                Some(at),
                "{case}"
            ),
            None => assert!(host.ready.is_none(), "{case}: {result}"),
        }
    }
}

/// CN166 (a) (control §9.2 step 4 and §8, draft 96): `J_REVEAL` is sent again 1, 2 and 4
/// seconds one after the other (at 1, 3 and 7 seconds), the same bytes, while neither
/// `J_DONE` nor `J_REFUSED` has come; and not after. With a `J_DONE` at 2 seconds, only
/// the one at 1 second.
#[test]
fn cn166_j_reveal_is_sent_again_at_1_2_and_4_seconds_until_the_joins_end_comes() {
    let r = reference();
    let hub = principal(r.invite_id);
    let revealed = || {
        let mut host = joiner();
        host.node.next_nonce([0x2A; 32]);
        assert!(matches!(join(&mut host, &r.line), Answer::Done(_)));
        session_up(&mut host, hub);
        host.frame(hub, 5, J_NONCE, &r.frames.get("J_NONCE (0x21)").bytes());
        assert_eq!(sent(&host, J_REVEAL).len(), 1);
        host
    };
    // Nothing answers: again at 1, 3 and 7 seconds, and then no more.
    let mut host = revealed();
    for (second, so_far) in [
        (1, 2),
        (2, 2),
        (3, 3),
        (4, 3),
        (5, 3),
        (6, 3),
        (7, 4),
        (8, 4),
    ] {
        host.tick(1);
        let reveals = sent(&host, J_REVEAL);
        assert_eq!(reveals.len(), so_far, "{second} s after it was first sent");
        assert!(reveals.iter().all(|b| b == &reveals[0]), "the same bytes");
    }
    host.tick(60);
    assert_eq!(
        sent(&host, J_REVEAL).len(),
        4,
        "three times again, and no more"
    );
    assert!(status(&mut host).contains("CHECK CODE"), "the join goes on");
    // A J_DONE at 2 seconds: only the one at 1 second.
    let mut host = revealed();
    host.tick(2);
    assert_eq!(sent(&host, J_REVEAL).len(), 2);
    host.frame(hub, 5, J_DONE, &r.frames.get("J_DONE (0x23)").bytes());
    host.tick(10);
    assert_eq!(sent(&host, J_REVEAL).len(), 2, "none after the join's end");
    // A J_REFUSED at once: none again.
    let mut host = revealed();
    host.frame(hub, 5, J_REFUSED, &[1]);
    host.tick(10);
    assert_eq!(sent(&host, J_REVEAL).len(), 1, "none after a refusal");
}

/// CN166 (a) on the reference's record (`vectors/control/ref/node/node-resends.json`;
/// control drafts 96 and 97): the seconds a real joiner sends `J_REVEAL`, with nothing
/// answering it and with a `J_DONE` two seconds after, against the record's
/// `J_REVEAL sent at`. The record's clock has the join session up at 0 s and J_NONCE at
/// 30 s. Its part at the CLI (a repeated `JOIN_WAITING` answered with the same
/// `JOIN_NONCE`, a repeated `JOIN_REVEAL` doing nothing) is the issuer's, in
/// `tests/join_ref.rs`; (b), the signer's `TIME`, is `tests/sigrec.rs`'s; (c), the
/// joiner's fetch, is `node_fetch_line_for_line_at_a_real_joiner` above.
#[test]
fn cn166_a_the_references_seconds_for_j_reveal_at_a_real_joiner() {
    let record = json::vector("node/node-resends");
    let part = record.get("(a) J_REVEAL");
    let r = reference();
    let hub = principal(r.invite_id);
    for (case, done_at) in [
        ("no J_DONE, no J_REFUSED", None),
        ("a J_DONE at t + 2 s", Some(32u64)),
    ] {
        let theirs: Vec<u64> = part
            .get(case)
            .get("J_REVEAL sent at")
            .list()
            .iter()
            .map(Json::number)
            .collect();
        let mut host = joiner();
        host.node.next_nonce([0x2A; 32]);
        assert!(
            matches!(join(&mut host, &r.line), Answer::Done(_)),
            "{case}"
        );
        session_up(&mut host, hub);
        let mut at: Vec<u64> = Vec::new();
        let mut seen = 0;
        for second in 0..=100u64 {
            if second > 0 {
                host.tick(1);
            }
            if second == 30 {
                host.frame(hub, 5, J_NONCE, &r.frames.get("J_NONCE (0x21)").bytes());
            }
            if done_at == Some(second) {
                host.frame(hub, 5, J_DONE, &r.frames.get("J_DONE (0x23)").bytes());
            }
            let now = sent(&host, J_REVEAL).len();
            at.extend(std::iter::repeat_n(second, now - seen));
            seen = now;
        }
        assert_eq!(at, theirs, "{case}: the seconds J_REVEAL was sent");
    }
}
