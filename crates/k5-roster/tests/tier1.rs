//! The tier 1 cases' `expect` lines (`vectors/control/tier1/cv*.json`), on the
//! reference's own bytes (`vectors/control/ref/tier1/`): what a machine does when it is
//! given each object. The bytes are decoded and compared elsewhere (`k5-control`'s
//! tests); here they are GIVEN to a machine and its answer is what the case says.
//!
//! Not here: CV8 (the invite at a hub: the join is not this crate's).

mod judge;

use judge::P;
use judge::json::{self, Json};
use k5control::entry::SignedEntry;
use k5control::file;
use k5control::state::State;
use k5roster::log::Outcome;
use k5roster::notice::Noted;
use k5roster::reroot::{Did, Machine, NotTaken};
use k5roster::time::Timed;

/// One named object of a reference file.
fn object<'a>(file: &'a Json, name: &str) -> &'a Json {
    file.get("objects")
        .list()
        .iter()
        .find(|o| o.get("name").text() == name)
        .unwrap_or_else(|| panic!("no object {name}"))
}

/// The reference's chain: CV1's e0, then CV2's e1 to e9, with the state after each.
struct Chain {
    entries: Vec<(Vec<u8>, [u8; 32], State)>,
}

impl Chain {
    fn new() -> Chain {
        let (cv1, cv2) = (json::vector("tier1/cv1"), json::vector("tier1/cv2"));
        let mut entries = Vec::new();
        for (file, name) in std::iter::once((&cv1, "e0".to_string()))
            .chain((1..=9).map(|n| (&cv2, format!("e{n}"))))
        {
            let o = object(file, &name);
            entries.push((
                o.get("signed_entry").bytes(),
                o.get("entry_id").array(),
                State::decode(&P, &o.get("state").bytes()).expect("the state after it"),
            ));
        }
        Chain { entries }
    }

    /// A machine that holds e0 to e`n`.
    fn machine_at(&self, n: usize) -> Machine {
        let chain = self.entries[..=n]
            .iter()
            .map(|(bytes, _, _)| SignedEntry::decode(bytes).expect("an entry"))
            .collect();
        Machine::start(&P, chain, None).expect("the reference's chain replays")
    }

    fn peer(&self, n: usize, name: &str) -> [u8; 16] {
        let mut wanted = [0u8; 32];
        wanted[..name.len()].copy_from_slice(name.as_bytes());
        self.entries[n]
            .2
            .members
            .iter()
            .find(|m| m.name == wanted)
            .unwrap_or_else(|| panic!("no member {name} after e{n}"))
            .peer_id
    }
}

#[test]
fn cv1_cv2_a_machine_at_e0_given_e1_to_e9_in_order() {
    let chain = Chain::new();
    let mut m = chain.machine_at(0);
    assert_eq!(m.log().head(), chain.entries[0].1, "CV1: head e0");
    assert_eq!(
        *m.log().state(),
        chain.entries[0].2,
        "CV1: the state as computed"
    );
    let bravo = chain.peer(1, "bravo");
    let charlie = chain.peer(1, "charlie");
    for n in 1..=9 {
        let (bytes, id, state) = &chain.entries[n];
        let did = m.give(&P, bytes);
        let accepted = match did.first() {
            Some(Did::Log(Outcome::Accept(got))) | Some(Did::Apply(got)) => got == id,
            _ => false,
        };
        assert!(accepted, "e{n}: {did:?}");
        assert_eq!(m.log().head(), *id, "e{n} is the head");
        assert_eq!(
            m.log().state(),
            state,
            "the state after e{n} is the reference's"
        );
        if n >= 2 {
            assert!(m.out().contains(&bravo), "after e2 bravo is in removed");
            assert!(!m.admitted().contains(&bravo), "and is not admitted");
        }
        if n >= 4 {
            assert!(
                m.out().contains(&charlie),
                "after e4 charlie's old peer_id is out"
            );
        }
    }
    assert_eq!(
        m.log().last_reroot(),
        chain.entries[9].1,
        "after e9 its base is e9"
    );
    // What it saved starts it again there.
    let saved = m.saved();
    let again = Machine::restore(&P, &saved, None).expect("restores");
    assert_eq!(again.log().head(), chain.entries[9].1);
}

#[test]
fn cv4_a_machine_at_e8_accepts_the_heartbeat() {
    let chain = Chain::new();
    let mut m = chain.machine_at(8);
    let hb1 = object(&json::vector("tier1/cv4"), "hb1")
        .get("heartbeat")
        .bytes();
    assert_eq!(m.give_heartbeat(&hb1), [Did::Timed(Timed::Accept(1000))]);
    assert_eq!(m.time().0, Some(1000), "top = 1000");
    assert!(m.lease_holds(600));
    // The same again: not above top.
    assert!(matches!(
        m.give_heartbeat(&hb1)[..],
        [Did::Timed(Timed::Refuse(_))]
    ));
}

#[test]
fn cv6_a_machine_at_e0_acts_on_both_notices() {
    let chain = Chain::new();
    let cv6 = json::vector("tier1/cv6");
    let mut m = chain.machine_at(0);
    let n1 = object(&cv6, "n1").get("notice").bytes();
    let n2 = object(&cv6, "n2").get("notice").bytes();
    assert!(matches!(
        m.give_notice(&P, &n1, Some(1))[..],
        [Did::Noted(Noted::Act(_))]
    ));
    assert!(m.out().contains(&chain.peer(0, "bravo")), "bravo is out");
    assert!(matches!(
        m.give_notice(&P, &n2, Some(1))[..],
        [Did::Noted(Noted::Act(_))]
    ));
    let hub = chain.entries[0].2.hubs[0].peer_id;
    assert!(m.out().contains(&hub), "the hub is out");
    assert_eq!(m.notices().len(), 2);
}

#[test]
fn cv7_charlies_machine_at_e8_accepts_the_pass_from_alpha() {
    let chain = Chain::new();
    let mut m = chain.machine_at(8);
    let p1 = object(&json::vector("tier1/cv7"), "p1").get("pass").bytes();
    let alpha = chain.peer(8, "alpha");
    let charlie = chain.peer(8, "charlie");
    let did = m.give_pass(&P, &charlie, &p1, &alpha);
    assert!(matches!(did[..], [Did::Noted(Noted::Passed(_))]), "{did:?}");
    assert_eq!(m.passed(), [alpha]);
    // Passed for 3,600 s.
    assert!(m.tick(3_599).is_empty());
    assert!(matches!(m.tick(1)[..], [Did::Noted(Noted::PassEnd(_))]));
}

#[test]
fn cv10_a_brand_new_signer_key_is_held_and_either_base_signer_key_objects() {
    let chain = Chain::new();
    let cv10 = json::vector("tier1/cv10");
    let rn = object(&cv10, "rn");
    let (bytes, id): (Vec<u8>, [u8; 32]) =
        (rn.get("signed_entry").bytes(), rn.get("entry_id").array());
    for name in ["o1", "o2"] {
        let mut m = chain.machine_at(8);
        assert_eq!(
            m.give(&P, &bytes),
            [Did::Hold(id, 86_400), Did::HeldAlarm(id)],
            "held for 86,400 seconds, with the alarm"
        );
        assert_eq!(m.log().head(), chain.entries[8].1, "it is not applied");
        // The objection with one bit of its entry_id changed: nothing changes.
        let flipped = object(
            &cv10,
            "o1 with bit 0 of entry_id's first byte flipped (byte 34)",
        )
        .get("objection")
        .bytes();
        assert_eq!(
            m.give_objection(&P, &flipped),
            [Did::NotTaken(NotTaken::Signature)]
        );
        assert_eq!(m.held(), [id]);
        let objection = object(&cv10, name).get("objection").bytes();
        assert_eq!(
            m.give_objection(&P, &objection),
            [Did::ObjectionKept(id), Did::Drop(id)],
            "{name} drops rn for good"
        );
        assert_eq!(m.dropped(), [id]);
        assert!(matches!(m.give(&P, &bytes)[..], [Did::Refuse(..)]));
    }
}

#[test]
fn cv17_the_two_vetoes_and_the_two_that_must_be_refused() {
    // The sequences with a held re-root are tier 2 (T2-KB-03 and its neighbours, whose
    // vetoes are these bytes' kind); here each object is given to a machine whose base
    // is entry 0.
    let chain = Chain::new();
    let cv17 = json::vector("tier1/cv17");
    let mut m = chain.machine_at(8);
    for name in ["v1", "v2"] {
        let did = m.give_veto(&P, &object(&cv17, name).get("veto").bytes());
        assert!(matches!(did[..], [Did::VetoKept(_)]), "{name}: {did:?}");
    }
    assert_eq!(m.vetoes().len(), 2, "both are saved");
    let mut m = chain.machine_at(8);
    let high_s = object(&cv17, "v2 with s replaced by n - s")
        .get("veto")
        .bytes();
    assert_eq!(
        m.give_veto(&P, &high_s),
        [Did::NotTaken(NotTaken::Signature)],
        "s in the upper half"
    );
    let own = object(
        &cv17,
        "v1 with vetoed = by = tokA's record, signed again by tokA over its own bytes",
    )
    .get("veto")
    .bytes();
    let did = m.give_veto(&P, &own);
    assert!(
        matches!(
            did[..],
            [Did::NotTaken(NotTaken::Malformed(_) | NotTaken::Keys)]
        ),
        "a key does not veto itself, refused before the signature: {did:?}"
    );
    assert!(m.vetoes().is_empty(), "nothing is saved");
}

/// Imports a file: reads it, puts a large entry back together, and gives each object
/// to the machine as a file's (no peer, no session).
fn import(m: &mut Machine, bytes: &[u8]) -> Vec<Did> {
    let messages = file::import(&P, file::read(bytes).expect("the file reads")).expect("it joins");
    let mut did = Vec::new();
    for message in messages {
        did.extend(match message.ctype {
            file::ENTRY => m.give(&P, &message.body),
            0x15 => m.give_notice(&P, &message.body, None),
            other => panic!("a ctype these files do not hold: {other:#x}"),
        });
    }
    did
}

#[test]
fn cv11_the_four_files_imported() {
    let chain = Chain::new();
    let cv11 = json::vector("tier1/cv11");
    let file_of = |name: &str| object(&cv11, name).get("file").bytes();
    // f1 at e0: e1 is accepted exactly as from a frame.
    let mut m = chain.machine_at(0);
    assert_eq!(
        import(&mut m, &file_of("f1")),
        [Did::Log(Outcome::Accept(chain.entries[1].1))]
    );
    // f2 at e0: n1 is acted on.
    let mut m = chain.machine_at(0);
    assert!(matches!(
        import(&mut m, &file_of("f2"))[..],
        [Did::Noted(Noted::Act(_))]
    ));
    // f3 at e8: the four segments are joined and the re-root applied. (The same bytes
    // cut into segments of 1,200 bytes are the codec's matter: the reference gives that
    // cut's checksum only, and `k5-control`'s tests read it; the machine is given the
    // same entry either way.)
    let big: [u8; 32] = object(&cv11, "big").get("entry_id").array();
    let mut m = chain.machine_at(8);
    assert_eq!(import(&mut m, &file_of("f3"))[0], Did::Apply(big));
    assert_eq!(m.log().last_reroot(), big);
    // f4 at e1: the ENTRY_BIG and its parts are joined, hash to the id, and the
    // re-root is applied at once (two tokens).
    let big4: [u8; 32] = object(&cv11, "big4").get("entry_id").array();
    let mut m = chain.machine_at(1);
    assert_eq!(import(&mut m, &file_of("f4"))[0], Did::Apply(big4));
    assert_eq!(m.log().head(), big4);
}
