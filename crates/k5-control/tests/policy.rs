//! `may_talk` (policy §1) and §2's table, held to the reference's AV5
//! (`vectors/policy/ref/av5.json`): every ordered pair of §8's world. The file's
//! "more" worlds are the reference's own and are not read here.

mod common;

use common::Json;
use k5control::policy::{Row, may_talk, row};
use k5control::state::{RULE_LEN, Rule};

fn av5() -> Json {
    let path = format!(
        "{}/../../vectors/policy/ref/av5.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    Json::parse(&text)
}

/// A world of the file: each machine's name and `peer_id`, the members' roles, the
/// hubs, the rules by name, and the asking machine's carried-removal list.
struct World {
    members: Vec<(String, [u8; 16], u8)>,
    hubs: Vec<(String, [u8; 16])>,
    rules: Vec<(String, Rule)>,
    carried: Vec<[u8; 16]>,
}

fn pairs_of(json: &Json) -> &[(String, Json)] {
    match json {
        Json::Object(pairs) => pairs,
        other => panic!("not an object: {other:?}"),
    }
}

fn world(json: &Json) -> World {
    let members: Vec<(String, [u8; 16], u8)> = pairs_of(json.get("members"))
        .iter()
        .map(|(name, m)| {
            (
                name.clone(),
                m.get("peer_id").array(),
                m.get("role").number() as u8,
            )
        })
        .collect();
    let hubs = pairs_of(json.get("hubs"))
        .iter()
        .map(|(name, h)| (name.clone(), h.get("peer_id").array()))
        .collect();
    let rules = pairs_of(json.get("rules"))
        .iter()
        .map(|(name, r)| {
            let bytes = r.get("bytes").bytes();
            assert_eq!(bytes.len(), RULE_LEN, "{name}");
            let rule = Rule::from_bytes(&bytes)
                .unwrap_or_else(|| panic!("{name} is not a well-formed rule"));
            (name.clone(), rule)
        })
        .collect();
    let carried = json
        .get("carried-removal list (of the machine asking)")
        .list()
        .iter()
        .map(|name| {
            members
                .iter()
                .find(|(n, _, _)| n == name.text())
                .unwrap_or_else(|| panic!("no member {}", name.text()))
                .1
        })
        .collect();
    World {
        members,
        hubs,
        rules,
        carried,
    }
}

impl World {
    fn id(&self, name: &str) -> [u8; 16] {
        self.members
            .iter()
            .map(|(n, id, _)| (n, id))
            .chain(self.hubs.iter().map(|(n, id)| (n, id)))
            .find(|(n, _)| n.as_str() == name)
            .map(|(_, id)| *id)
            .unwrap_or_else(|| panic!("no machine {name}"))
    }

    fn role_of(&self, peer: &[u8; 16]) -> Option<u8> {
        if self.carried.contains(peer) {
            return None;
        }
        self.members
            .iter()
            .find(|(_, id, _)| id == peer)
            .map(|(_, _, role)| *role)
    }

    fn is_hub(&self, peer: &[u8; 16]) -> bool {
        self.hubs.iter().any(|(_, id)| id == peer)
    }
}

#[test]
fn av5_may_talk_and_the_row_of_section_2_for_every_ordered_pair() {
    let file = av5();
    assert_eq!(file.get("case").text(), "AV5");
    let w = world(file.get("world"));
    assert_eq!((w.members.len(), w.hubs.len(), w.rules.len()), (5, 1, 5));
    let all: Vec<Rule> = w.rules.iter().map(|(_, r)| *r).collect();
    let pairs = file.get("pairs").list();
    assert_eq!(pairs.len(), 36, "every ordered pair of six machines");
    let (mut yes, mut seen) = (0, Vec::new());
    for pair in pairs {
        let (na, nb) = (pair.get("a").text(), pair.get("b").text());
        let (a, b) = (w.id(na), w.id(nb));
        let want = match pair.get("may_talk") {
            Json::Bool(want) => *want,
            other => panic!("{na} {nb}: may_talk is {other:?}"),
        };
        let got = may_talk(&all, |p| w.role_of(p), &a, &b);
        assert_eq!(got, want, "may_talk({na}, {nb})");
        // The rules the file says connect the pair, each with its direction: each by
        // itself connects it, and no other rule does.
        if want {
            let named: Vec<&str> = pair.get("rules").list().iter().map(|r| r.text()).collect();
            assert!(!named.is_empty(), "{na} {nb}");
            for (name, rule) in &w.rules {
                let alone = may_talk(&[*rule], |p| w.role_of(p), &a, &b);
                let forward = format!("{name} {na}->{nb}");
                let back = format!("{name} {nb}->{na}");
                let listed = named.iter().any(|n| *n == forward || *n == back);
                assert_eq!(
                    alone, listed,
                    "{na} {nb}: {name} alone; the file: {named:?}"
                );
            }
            yes += 1;
        } else {
            assert!(pair.opt("rules").is_none(), "{na} {nb}");
            assert!(!pair.get("why false").list().is_empty(), "{na} {nb}");
        }
        // §2's row at a for a session with b, by the start of the file's sentence.
        let text = pair.get("§2 at a, for a session with b").text();
        let theirs = [
            ("no session with itself", Row::Itself),
            ("at a hub, admit is the control plane's answer alone", Row::AtHub),
            ("the peer is a hub: admit at most yes", Row::Hub),
            ("a member whose role is signer, or any member when this machine's role is signer: admit at most no", Row::Signer),
            ("a member, and may_talk(self, peer): admit at most yes", Row::MayTalk),
            ("any other member (no rule connects the two): admit at most no", Row::NoRule),
        ]
        .into_iter()
        .find(|(start, _)| text.starts_with(start))
        .unwrap_or_else(|| panic!("{na} {nb}: a row this test does not know: {text}"))
        .1;
        let mine = row(&all, |p| w.role_of(p), |p| w.is_hub(p), &a, &b);
        assert_eq!(mine, theirs, "§2 at {na} for {nb}");
        assert_eq!(
            mine.allows(),
            text.ends_with("yes") || mine == Row::AtHub,
            "{na} {nb}"
        );
        seen.push(mine);
    }
    // §8's own list: "true for A-B, A-C, A-E, B-C; false for every pair with D, and
    // for B-E, C-E": four pairs, each in both orders.
    assert_eq!(yes, 8);
    let count = |r: Row| seen.iter().filter(|s| **s == r).count();
    assert_eq!(
        [
            count(Row::Itself),
            count(Row::AtHub),
            count(Row::Hub),
            count(Row::Signer),
            count(Row::MayTalk),
            count(Row::NoRule)
        ],
        [6, 5, 5, 8, 8, 4]
    );
}

#[test]
fn a_member_on_the_carried_removal_list_a_stranger_and_a_hub_talk_to_no_one() {
    // This crate's own cases, from §1's text: "A rule naming a peer_id that is not a
    // member matches nothing"; roles are read from the WORKING state.
    let file = av5();
    let w = world(file.get("world"));
    let all: Vec<Rule> = w.rules.iter().map(|(_, r)| *r).collect();
    let (a, b, h) = (w.id("A"), w.id("B"), w.id("H"));
    assert!(may_talk(&all, |p| w.role_of(p), &a, &b));
    // A is on the asking machine's carried-removal list: no member of its working state.
    let gone = |p: &[u8; 16]| if p == &a { None } else { w.role_of(p) };
    assert!(!may_talk(&all, gone, &a, &b));
    assert!(!may_talk(&all, gone, &b, &a));
    // A stranger, and a hub.
    assert!(!may_talk(&all, |p| w.role_of(p), &a, &[0xEE; 16]));
    assert!(!may_talk(&all, |p| w.role_of(p), &a, &h));
    // No rules: nobody talks.
    assert!(!may_talk(&[], |p| w.role_of(p), &a, &b));
    // A kind-1 end names a role 1 to 4 only; a kind-2 end naming the signer's machine
    // matches nothing, whatever the other end is.
    let d = w.id("D");
    let to_signer = Rule {
        from_kind: 0,
        from: [0; 16],
        to_kind: 2,
        to: d,
        proto: 0,
        port_lo: 0,
        port_hi: 65535,
    };
    assert!(!may_talk(&[to_signer], |p| w.role_of(p), &a, &d));
    assert!(!may_talk(&[to_signer], |p| w.role_of(p), &d, &a));
}
