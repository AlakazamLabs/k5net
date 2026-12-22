//! The nineteen log cases (`vectors/control/tier2/t2-ka-*`): entries, forks and the
//! freeze. For each case the harness builds the real signed entries, gives them to
//! `k5roster::log::Log` as the case's events say, prints the log in the case's format,
//! and requires it to equal the case's own trace, line for line. The logs are also
//! written out (to `K5_ROSTER_LOGS`, if set) for the model's monitor to judge as an
//! outside program (`scripts/check.sh`).

mod judge;

use std::collections::BTreeMap;

use judge::json::{self, Json};
use judge::{CoSigner, P, Token, World, signed_entry, state_after, state_text_hash};
use k5control::entry::{Body, Change, SignedEntry};
use k5control::state::State;
use k5roster::log::{Log, Outcome};

/// One `DEF` of a case, built.
struct Built {
    entry: SignedEntry,
    bytes: Vec<u8>,
    /// The state after it, if its change applies (else the parent's).
    state: State,
}

struct Case {
    world: World,
    built: BTreeMap<String, Built>,
    /// The case's names for entry ids.
    ids: BTreeMap<[u8; 32], String>,
}

impl Case {
    /// Builds every `DEF` line in order. `base`: the entry a `BASE` line names, built
    /// as a re-root in place of the ordinary entry (or `e0`).
    fn new(definitions: &[String], base: &str) -> Case {
        let world = World::new();
        let mut case = Case {
            world,
            built: BTreeMap::new(),
            ids: BTreeMap::new(),
        };
        for line in definitions {
            let words: Vec<&str> = line.split(' ').collect();
            if words[0] != "DEF" {
                continue;
            }
            let (id, prev, epoch, change, flag) =
                (words[1], words[2], words[3], words[4], words[5]);
            if prev == "-" {
                // The starting state: CV2's e1, as the reference built it.
                let entry = case.world.chain[1].clone();
                let bytes = entry.encode();
                case.ids.insert(entry.body.entry_id(&P), id.to_string());
                let state = case.world.state.clone();
                case.built.insert(
                    id.to_string(),
                    Built {
                        entry,
                        bytes,
                        state,
                    },
                );
                continue;
            }
            let parent_id = case.built[prev].entry.body.entry_id(&P);
            let parent = case.built[prev].state.clone();
            // An epoch in a DEF line counts from e0 as 0; the real one is that + 1.
            let epoch: u64 = epoch.parse::<u64>().expect("an epoch") + 1;
            let (kind, what) = change.split_once(':').expect("a change");
            let mut device = None;
            let (change, tokens): (Change, &[Token]) = match kind {
                "add" => {
                    let (member, key) = what.split_once('=').expect("member=key");
                    let record = case.world.member(member, key);
                    (Change::AddMember(Box::new(record)), &[Token::A, Token::B])
                }
                "remove" => {
                    let id = case.world.id_in(&parent, what);
                    (Change::Remove(id), &[Token::C])
                }
                "bind" => {
                    let (member, key) = what.split_once('=').expect("member=key");
                    let id = case.world.id_in(&parent, member);
                    let current = parent
                        .members
                        .iter()
                        .find(|m| m.peer_id == id)
                        .expect("the member is in the parent's state");
                    let (s, ek_s) = case.world.key(key);
                    device = Some(case.world.device(member));
                    (
                        Change::Binding {
                            peer_id: id,
                            counter: current.counter + 1,
                            s,
                            ek_s,
                            suites: current.suites,
                        },
                        &[],
                    )
                }
                "rekey" => {
                    // `rekey:<m>=<m2>`: m's record with a new device key, and so a new
                    // peer_id, which the case names m2. Two tokens.
                    let (old, new) = what.split_once('=').expect("member=new name");
                    let id = case.world.id_in(&parent, old);
                    let mut record = parent
                        .members
                        .iter()
                        .find(|m| m.peer_id == id)
                        .expect("the member is in the parent's state")
                        .clone();
                    record.device = case.world.device(new).public().clone();
                    record.peer_id = k5control::state::peer_id(&P, &record.device);
                    case.world.names.insert(record.peer_id, new.to_string());
                    (
                        Change::ReplaceMemberKey(id, Box::new(record)),
                        &[Token::A, Token::B],
                    )
                }
                other => panic!("no change kind {other}"),
            };
            let after = state_after(&parent, &change);
            let network_id = case.world.chain[0].body.entry_id(&P);
            let entry = if id == base && base != "e0" {
                // A BASE other than e0: a two-token re-root in place of the entry, whose
                // state is the state the change gives (time 1000, base_epoch 0).
                let reroot = Change::Reroot {
                    lower: false,
                    time: 1000,
                    base_epoch: 0,
                    vetoes: Vec::new(),
                    state: Box::new(after.clone()),
                };
                let (change_type, bytes) = reroot.encode();
                let body = Body {
                    network_id,
                    epoch,
                    prev: parent_id,
                    change_type,
                    change: bytes,
                    state_hash: after.hash(&P),
                };
                reroot_entry(&parent, body)
            } else {
                let (change_type, bytes) = change.encode();
                let mut state_hash = after.hash(&P);
                if flag == "badhash" {
                    state_hash[0] ^= 1;
                }
                let body = Body {
                    network_id,
                    epoch,
                    prev: parent_id,
                    change_type,
                    change: bytes,
                    state_hash,
                };
                let cosigner = match flag {
                    "ok" | "badsig" | "badhash" => CoSigner::Active,
                    "standby" => CoSigner::Standby,
                    "oldgen" => CoSigner::Stranger,
                    "devkey" => CoSigner::AlphaDevice,
                    other => panic!("no flag {other}"),
                };
                let mut entry = signed_entry(&parent, body, tokens, device.as_ref(), cosigner);
                if flag == "badsig" {
                    // The lowest bit of the first byte of the co-signature's Ed25519 part.
                    entry.cosign.as_mut().expect("co-signed")[0] ^= 1;
                }
                entry
            };
            let bytes = entry.encode();
            case.ids.insert(entry.body.entry_id(&P), id.to_string());
            case.built.insert(
                id.to_string(),
                Built {
                    entry,
                    bytes,
                    state: after,
                },
            );
        }
        case
    }

    fn name(&self, id: &[u8; 32]) -> &str {
        self.ids.get(id).map(String::as_str).unwrap_or("?")
    }

    /// The closing STATE line: the head, the hash of its named members, frozen or not,
    /// and the named members it admits.
    fn state_line(&self, machine: &str, log: &Log) -> String {
        let (members, removed) = self.world.named(log.state());
        let out = log.removed_on_branches(&P);
        let mut admitted: Vec<String> = log
            .state()
            .members
            .iter()
            .filter(|m| !out.contains(&m.peer_id))
            .filter_map(|m| self.world.names.get(&m.peer_id).cloned())
            .collect();
        admitted.sort();
        format!(
            "> STATE {machine} {} {} {} {}",
            self.name(&log.head()),
            state_text_hash(&members, &removed),
            u8::from(log.frozen().is_some()),
            if admitted.is_empty() {
                "-".to_string()
            } else {
                admitted.join(",")
            }
        )
    }
}

/// A two-token re-root (tokA, tokB, 98-byte approvals in ascending order of key
/// record), co-signed by the active signer key.
fn reroot_entry(parent: &State, body: Body) -> SignedEntry {
    use k5control::entry::Approval;
    let bytes = body.encode();
    let mut approvals: Vec<([u8; 34], [u8; 64])> = [Token::A, Token::B]
        .iter()
        .map(|t| (t.record(), t.sign(body.approval_label(), &bytes)))
        .collect();
    approvals.sort();
    assert!(approvals.iter().all(|(r, _)| parent.admin.contains(r)));
    let mut entry = SignedEntry {
        body,
        approvals: approvals
            .into_iter()
            .map(|(record, sig)| Approval::Keyed(record, sig))
            .collect(),
        device_sig: None,
        cosign: None,
    };
    entry.cosign = Some(judge::hybrid_sign(
        &judge::hybrid(0x24),
        b"k5r cosign",
        &entry.cosign_object(),
    ));
    entry
}

fn lines(value: &Json) -> Vec<String> {
    value.list().iter().map(|l| l.text().to_string()).collect()
}

/// Runs one case and returns the log it wrote. With `restarts`, the machine is stopped
/// and started again from what it saved after every event at which it holds nothing in
/// memory only.
fn run(case_file: &Json, restarts: bool) -> Vec<String> {
    let definitions = lines(case_file.get("definitions"));
    let word = |start: &str, n: usize| -> String {
        definitions
            .iter()
            .find(|l| l.starts_with(start))
            .unwrap_or_else(|| panic!("no {start} line"))
            .split(' ')
            .nth(n)
            .expect("a word")
            .to_string()
    };
    let (base, start) = (word("BASE ", 2), word("START ", 2));
    let case = Case::new(&definitions, &base);

    // The machine begins holding the chain up to START: CV1's entry 0, then the case's
    // entries from e0 to START along their `prev`s.
    let mut held = vec![start.clone()];
    while held[held.len() - 1] != "e0" {
        let entry = &case.built[&held[held.len() - 1]].entry;
        held.push(case.name(&entry.body.prev).to_string());
    }
    let mut chain = vec![case.world.chain[0].clone()];
    chain.extend(held.iter().rev().map(|id| case.built[id].entry.clone()));
    let mut log = Log::start(&P, chain).expect("the held chain replays");

    let mut out = Vec::new();
    for event in lines(case_file.get("events")) {
        let words: Vec<&str> = event.split(' ').collect();
        let (machine, id) = (words[1], words[2]);
        let outcomes = match words[0] {
            "DELIVER" => log.give(&P, &case.built[id].bytes),
            "HEAD" => log.head_named(&case.built[id].entry.body.entry_id(&P)),
            other => panic!("no event {other}"),
        };
        // A delivery of an entry the machine already holds writes nothing at all.
        if matches!(outcomes[..], [Outcome::Held(_)]) {
            continue;
        }
        out.push(event.clone());
        for outcome in outcomes {
            out.push(match outcome {
                Outcome::Accept(id) => format!("> ACCEPT {machine} {}", case.name(&id)),
                Outcome::Keep(id) => format!("> KEEP {machine} {}", case.name(&id)),
                Outcome::Reject(id, _) => {
                    format!("> REJECT {machine} {}", id.map_or("?", |id| case.name(&id)))
                }
                Outcome::Want(id) => format!("> WANT {machine} {}", case.name(&id)),
                Outcome::Freeze(id) => format!("> FREEZE {machine} {}", case.name(&id)),
                Outcome::OldProof(id) => {
                    format!("> ALARM {machine} old-proof {}", case.name(&id))
                }
                Outcome::Held(_) => unreachable!("handled above"),
                // No log case reaches a limit of §4.1; if one did, the trace would differ.
                Outcome::NotKept(id, limit) => {
                    format!("> NOTKEPT {machine} {} {limit:?}", case.name(&id))
                }
                Outcome::Alarm(limit) => format!("> ALARM {machine} {limit:?}"),
                // Nor does one walk 64 steps in a round.
                Outcome::WantLater(id) => format!("> WANTLATER {machine} {}", case.name(&id)),
            });
        }
        out.push(case.state_line(machine, &log));
        if restarts && log.in_memory_only() == 0 {
            let saved = log.saved();
            log = Log::restore(&P, &saved).expect("what it saved restores");
            assert_eq!(log.saved(), saved, "restored, it would save the same again");
            assert_eq!(
                out[out.len() - 1],
                case.state_line(machine, &log),
                "the same state after a restart"
            );
        }
    }
    out
}

#[test]
fn the_log_cases_line_for_line() {
    let logs_dir = std::env::var_os("K5_ROSTER_LOGS");
    let mut failed = Vec::new();
    for n in 1..=19 {
        let name = format!("t2-ka-{n:02}");
        let case_file = json::case(&format!("tier2/{name}"));
        let got = run(&case_file, false);
        let want = lines(case_file.get("trace"));
        if let Some(dir) = &logs_dir {
            // For the monitor: the definitions, then the log.
            let mut text = lines(case_file.get("definitions")).join("\n");
            text.push('\n');
            text.push_str(&got.join("\n"));
            text.push('\n');
            let path = std::path::Path::new(dir).join(format!("{name}.log"));
            std::fs::write(&path, text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        }
        if got != want {
            let at = got
                .iter()
                .zip(&want)
                .position(|(a, b)| a != b)
                .unwrap_or(got.len().min(want.len()));
            failed.push(format!(
                "{name}: line {at}: wrote {:?}, the case has {:?}",
                got.get(at),
                want.get(at)
            ));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

#[test]
fn restarted_after_every_event_the_logs_are_the_same() {
    // What a machine saves is enough: stopped and started from it after each event, it
    // writes the same log to the end. (An event after which it holds walk-back entries
    // in memory only is not followed by a restart: those are lost by one, §4.1.)
    for n in 1..=19 {
        let case_file = json::case(&format!("tier2/t2-ka-{n:02}"));
        assert_eq!(
            run(&case_file, true),
            lines(case_file.get("trace")),
            "t2-ka-{n:02}"
        );
    }
}

#[test]
fn the_state_lines_hash_is_the_readmes() {
    // vectors/control/README.md gives this text and its hash.
    let members = [("alpha", "ka"), ("bravo", "kb"), ("charlie", "kc")]
        .map(|(n, k)| (n.to_string(), k.to_string()));
    assert_eq!(state_text_hash(&members, &[]), "3cddaa27");
}

#[test]
fn the_harness_signs_as_the_reference_does() {
    // CV2's e2 is a removal approved by tokC alone (P-256) and co-signed: built here
    // from its body, the signed entry must be the reference's, byte for byte. So the
    // harness's P-256 signing, its hybrid signing and its layout are the reference's.
    let cv2 = json::vector("tier1/cv2");
    let objects = cv2.get("objects").list();
    let e1 = State::decode(&P, &objects[0].get("state").bytes()).expect("e1");
    let want = objects[1].get("signed_entry").bytes();
    let body = Body::decode(&objects[1].get("body").bytes()).expect("e2's body");
    let made = signed_entry(&e1, body, &[Token::C], None, CoSigner::Active);
    assert_eq!(json::hex(&made.encode()), json::hex(&want));
    // And e1 itself: tokA and tokB (Ed25519), on CV1's state.
    let cv1 = json::vector("tier1/cv1");
    let e0 = State::decode(&P, &cv1.get("objects").list()[0].get("state").bytes()).expect("e0");
    let body = Body::decode(&objects[0].get("body").bytes()).expect("e1's body");
    let made = signed_entry(&e0, body, &[Token::A, Token::B], None, CoSigner::Active);
    assert_eq!(
        json::hex(&made.encode()),
        objects[0].get("signed_entry").text()
    );
}
