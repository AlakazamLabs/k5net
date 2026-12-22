//! The re-root tool against the reference's records, as mirrored into this tree
//! (`vectors/control/ref/`). Each record's input is read first; where the tool can build
//! the record's world, what it builds is the record's, byte for byte (the tool is given
//! the record's random epoch bits); where it cannot, the test says so by name and count.
//!
//! - CV2 e9 (tier 1): a two-token re-root that lists tokD in place of tokC, on CV2's e8.
//!   The tool's body is the record's; its digest under `"k5r reroot"` is the record's; the
//!   record's signed entry is applied by a machine at e8.
//! - CV10's `rn` (a brand-new signer key: this tool does not BUILD that form) and CV11's
//!   re-root of 30 members: each body is shown whole by the approver's review on the
//!   machine at its head; `rn` is held as the record says; CV11's travels through a file.
//! - CV17's two vetoes: the tool's veto object for CV1's entry 0 as base is the record's
//!   bytes 0..134, its digest the record's, and a machine takes each record.
//! - Tier 2 KB (28 cases): every re-root of a case on CV2's e1 whose state differs from
//!   e1's only in what a plan names is built by the tool, byte for byte, with the
//!   record's epoch given whole (the cases' epochs are small, not of the tool's form:
//!   highest + 2^40 + a random part); the others are counted with the reason the tool
//!   cannot build them.

#[path = "policy_vectors/json.rs"]
mod json;

use std::path::{Path, PathBuf};

use json::Json;
use k5control::entry::{Body, Change, SignedEntry};
use k5control::objects::Veto;
use k5net_daemon::tools::reroot::{Edit, Screen, build, build_at, same_difference};
use k5net_daemon::tools::{approver::MAX_PROMPT, approver::Prepared};
use k5roster::approve::{Line, review};
use k5roster::reroot::{Did, Machine};

const P: k5p_crypto::RustCrypto = k5p_crypto::RustCrypto;

fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/control/ref")
}

fn read(rel: &str) -> Json {
    let path = vectors().join(rel);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    Json::parse(&text)
}

fn object<'a>(file: &'a Json, name: &str) -> &'a Json {
    file.get("objects")
        .list()
        .iter()
        .find(|o| o.get("name").text() == name)
        .unwrap_or_else(|| panic!("no object {name}"))
}

/// CV1's entry 0 and CV2's e1..e`n`, as signed entries.
fn chain(n: usize) -> Vec<SignedEntry> {
    let cv1 = read("tier1/cv1.json");
    let cv2 = read("tier1/cv2.json");
    let mut c = vec![SignedEntry::decode(&object(&cv1, "e0").get("signed_entry").bytes()).unwrap()];
    for i in 1..=n {
        let e = object(&cv2, &format!("e{i}"));
        c.push(SignedEntry::decode(&e.get("signed_entry").bytes()).unwrap());
    }
    c
}

fn machine(n: usize) -> Machine {
    Machine::start(&P, chain(n), None).expect("CV1's e0 and CV2's entries replay")
}

fn reroot_parts(body: &Body) -> (bool, u64, u64, usize, k5control::state::State) {
    match body.change(&P).expect("a re-root's change") {
        Change::Reroot {
            lower,
            time,
            base_epoch,
            vetoes,
            state,
        } => (lower, time, base_epoch, vetoes.len(), *state),
        other => panic!("not a re-root: {other:?}"),
    }
}

#[test]
fn cv2_e9_is_built_byte_for_byte() {
    let cv2 = read("tier1/cv2.json");
    let e9 = object(&cv2, "e9");
    let m = machine(8);
    let want = e9.get("body").bytes();
    let body = Body::decode(&want).unwrap();
    // The record's input: tokC dropped, tokD listed, time 1000, not lower, base_epoch 0.
    let order = |list: &str, key: &str| -> [u8; 34] {
        e9.opt(list)
            .unwrap_or_else(|| cv2.get(list))
            .list()
            .iter()
            .find(|k| k.get("key").text() == key)
            .unwrap()
            .get("key_record")
            .array()
    };
    let tok_c: [u8; 34] = cv2
        .get("admin_order")
        .list()
        .iter()
        .find(|k| k.get("key").text() == "tokC")
        .unwrap()
        .get("key_record")
        .array();
    let tok_d = order("admin_order_after", "tokD");
    let rc = e9.get("reroot_change");
    assert_eq!(rc.get("flags").number(), 0);
    assert_eq!(rc.get("base_epoch").number(), 0);
    let time = rc.get("time").number();
    let random = body.epoch - m.log().highest().0 - (1 << 40);
    let random = u32::try_from(random).expect("the record's random part is 32 bits");
    let edits = [Edit::DropKey(tok_c), Edit::AddKey(tok_d)];
    let built = build(&P, &m, &edits, time, false, random).expect("the tool builds it");
    assert_eq!(
        json::hex(&built.encode()),
        json::hex(&want),
        "the tool's body is not the record's"
    );
    let shown = review(&P, &m, &want, None).expect("offered");
    assert_eq!(shown.digest, e9.get("approval_digest").array::<32>());
    assert_eq!(e9.get("approval_digest_label").text(), "k5r reroot");
    same_difference(&edits, &shown).expect("the plan's difference is the review's");
    // The record's signed entry is applied by a machine at e8.
    let mut m = m;
    let did = m.give(&P, &e9.get("signed_entry").bytes());
    assert!(matches!(did.as_slice(), [Did::Apply(_), ..]), "{did:?}");
}

#[test]
fn cv10_and_cv11_are_shown_whole() {
    // CV10's rn: a brand-new signer key (this tool does not build that form): the screen
    // says the active key changes, from what to what, and the machine holds it.
    let cv10 = read("tier1/cv10.json");
    let rn = object(&cv10, "rn");
    let mut m = machine(8);
    let tokens = &m.log().state().admin.clone();
    let body = rn.get("body").bytes();
    let shown = review(&P, &m, &body, Some(&tokens[0])).expect("rn is offered");
    assert!(
        shown
            .warning
            .iter()
            .any(|l| matches!(l, Line::ActiveSigner { gen_after: 2, .. })),
        "{:?}",
        shown.warning
    );
    let b = Body::decode(&body).unwrap();
    let text = Screen::of(&P, &m, &b, &shown, "form").text();
    assert!(text.contains("CHANGES THE ACTIVE SIGNER KEY"), "{text}");
    let (prepared, _) = Prepared::reroot(&P, &m, &body, &tokens[0], "form").unwrap();
    assert_eq!(prepared.digest(), &rn.get("approval_digest").array::<32>());
    let did = m.give(&P, &rn.get("signed_entry").bytes());
    assert!(
        did.iter().any(|d| matches!(d, Did::Hold(_, 86_400))),
        "{did:?}"
    );

    // CV11's re-root of 30 members: shown whole on the screen, bounded in the prompt,
    // and carried through a file of four segments unchanged.
    let cv11 = read("tier1/cv11.json");
    let big = object(&cv11, "big");
    let m = machine(8);
    let body = big.get("body").bytes();
    let shown = review(&P, &m, &body, Some(&tokens[0])).expect("the big re-root is offered");
    let b = Body::decode(&body).unwrap();
    let screen = Screen::of(&P, &m, &b, &shown, "form");
    let added = screen
        .rest
        .iter()
        .filter(|l| l.starts_with("ADDS member"))
        .count();
    let (_, _, _, _, state) = reroot_parts(&b);
    let new_members = state
        .members
        .iter()
        .filter(|x| {
            !m.log()
                .state()
                .members
                .iter()
                .any(|o| o.peer_id == x.peer_id)
        })
        .count();
    assert_eq!(added, new_members, "every member it adds is on the screen");
    let (prepared, _) = Prepared::reroot(&P, &m, &body, &tokens[0], "form").unwrap();
    assert!(prepared.reason().chars().count() <= MAX_PROMPT);
    assert!(
        prepared.reason().contains("more, on the screen"),
        "{}",
        prepared.reason()
    );
    assert_eq!(prepared.digest(), &big.get("approval_digest").array::<32>());
    let signed = big.get("signed_entry").bytes();
    let messages = k5control::file::export_entry(&P, &signed).unwrap();
    let file = k5control::file::write(&messages).unwrap();
    let back = k5control::file::import(&P, k5control::file::read(&file).unwrap()).unwrap();
    assert_eq!(back.len(), 1);
    assert_eq!(back[0].body, signed, "the entry through a file");
}

#[test]
fn cv17_vetoes_are_built_as_the_record() {
    let cv17 = read("tier1/cv17.json");
    let m = machine(0);
    assert_eq!(
        json::hex(&m.log().last_reroot()),
        cv17.get("base").get("entry_id").text()
    );
    for name in ["v1", "v2"] {
        let o = object(&cv17, name);
        let vetoed: [u8; 34] = o.get("vetoed_record").array();
        let by: [u8; 34] = o.get("by_record").array();
        let v = Veto {
            network_id: m.log().network_id(),
            base: m.log().last_reroot(),
            vetoed,
            by,
            sig: [0; 64],
        };
        assert_eq!(
            json::hex(&v.signed_part()),
            o.get("bytes_0_134").text(),
            "{name}: the tool's veto object"
        );
        let (prepared, _) = Prepared::veto(&P, &m, &v.signed_part(), &by).expect("offered");
        assert_eq!(prepared.digest(), &o.get("digest").array::<32>(), "{name}");
        // The vetoed key's own device is not offered it.
        assert!(
            Prepared::veto(&P, &m, &v.signed_part(), &vetoed).is_err(),
            "{name}"
        );
        let mut taker = machine(0);
        let did = taker.give_veto(&P, &o.get("veto").bytes());
        assert!(
            did.iter().any(|d| matches!(d, Did::VetoKept(_))),
            "{name}: {did:?}"
        );
    }
}

/// What a plan would need to say to make `new` from `own`, or why no plan can.
fn plan_for(
    own: &k5control::state::State,
    new: &k5control::state::State,
) -> Result<Vec<Edit>, &'static str> {
    let mut edits = Vec::new();
    for k in &own.admin {
        if !new.admin.contains(k) {
            edits.push(Edit::DropKey(*k));
        }
    }
    for k in &new.admin {
        if !own.admin.contains(k) {
            edits.push(Edit::AddKey(*k));
        }
    }
    if own.standby != new.standby {
        edits.push(Edit::Standby(new.standby.clone()));
    }
    if own.signer != new.signer || own.signer_gen != new.signer_gen {
        return Err("the active signer key changes");
    }
    if own.policy.routine_need != new.policy.routine_need {
        edits.push(Edit::RoutineNeed(new.policy.routine_need));
    }
    if own.policy.remove_need != new.policy.remove_need {
        edits.push(Edit::RemoveNeed(new.policy.remove_need));
    }
    if own.policy.hold_one != new.policy.hold_one {
        edits.push(Edit::HoldOne(new.policy.hold_one));
    }
    if own.policy.hold_with_recovery != new.policy.hold_with_recovery
        || own.policy.hold_recovery_alone != new.policy.hold_recovery_alone
    {
        return Err("a recovery key's hold changes");
    }
    if own.members.len() != new.members.len() {
        return Err("members are added or removed");
    }
    for (a, b) in own.members.iter().zip(&new.members) {
        let mut same = a.clone();
        same.role = b.role;
        if &same != b {
            return Err("a member's record changes past its role");
        }
        if a.role != b.role {
            edits.push(Edit::Role(a.name, b.role));
        }
    }
    if own.header != new.header
        || own.hubs != new.hubs
        || own.leases != new.leases
        || own.removed != new.removed
        || own.lifted != new.lifted
        || own.rules != new.rules
    {
        return Err("the prefixes, hubs, leases, lists or rules change");
    }
    if edits.is_empty() {
        return Err("no plan line: the state is the same");
    }
    Ok(edits)
}

#[test]
fn tier2_kb_reroots_on_cv2_e1_are_built_byte_for_byte() {
    let e1 = machine(1);
    let e1_id = e1.log().head();
    let mut built = 0;
    let mut not_buildable: Vec<String> = Vec::new();
    let mut seen = 0;
    let mut epoch_form = 0;
    let mut paths: Vec<PathBuf> = std::fs::read_dir(vectors().join("tier2-kb"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    paths.sort();
    assert_eq!(paths.len(), 28, "the 28 tier-2 KB cases are mirrored");
    for path in paths {
        let case = Json::parse(&std::fs::read_to_string(&path).unwrap());
        let name = case.get("case").text().to_string();
        for (oname, o) in case.get("objects").pairs() {
            if o.get("kind").text() != "re-root" {
                continue;
            }
            let entry = SignedEntry::decode(&o.get("signed_entry").bytes()).unwrap();
            if entry.body.entry_id(&P) == e1_id {
                continue; // the world's own e1
            }
            seen += 1;
            let at = format!("{name} {oname}");
            if entry.body.network_id != e1.log().network_id() || entry.body.prev != e1_id {
                not_buildable.push(format!("{at}: not on CV2's e1"));
                continue;
            }
            let Ok(Change::Reroot {
                lower,
                time,
                base_epoch,
                vetoes,
                state,
            }) = entry.body.change(&P)
            else {
                not_buildable.push(format!("{at}: its change does not decode"));
                continue;
            };
            if base_epoch != 0 || !vetoes.is_empty() {
                not_buildable.push(format!("{at}: a base_epoch or vetoes no machine at e1 has"));
                continue;
            }
            // The reference's tier-2 epochs are small, not the tool's highest + 2^40 +
            // a random part: the epoch is given as the record's (`build_at`).
            if entry.body.epoch >= e1.log().highest().0 + (1 << 40) {
                epoch_form += 1;
            }
            if let Err(why) = e1.judge_reroot_body(&P, &entry.body) {
                not_buildable.push(format!("{at}: a machine at e1 refuses its body ({why:?})"));
                continue;
            }
            let edits = match plan_for(e1.log().state(), &state) {
                Ok(e) => e,
                Err(why) => {
                    not_buildable.push(format!("{at}: {why}"));
                    continue;
                }
            };
            let body =
                build_at(&P, &e1, &edits, time, lower, entry.body.epoch).unwrap_or_else(|why| {
                    panic!("{at}: the tool refuses what the record built: {why}")
                });
            assert_eq!(
                json::hex(&body.encode()),
                json::hex(&entry.body.encode()),
                "{at}: the tool's body is not the record's"
            );
            built += 1;
        }
    }
    println!(
        "tier 2 KB: {seen} re-roots besides e1; {built} built byte for byte (the epoch given as \
         the record's; {epoch_form} of them of the tool's form); {} not buildable:",
        not_buildable.len()
    );
    for n in &not_buildable {
        println!("  {n}");
    }
    assert!(built > 0, "no re-root of the tier-2 KB cases was built");
}
