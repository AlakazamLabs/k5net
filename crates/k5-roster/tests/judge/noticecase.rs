//! One notice or pass case's world (`vectors/control/tier2/t2-kd-*`): its chain, its
//! signed notices, passes, heartbeats and entries. Shared by `k5-roster`'s notice tests
//! and by `k5-node`'s, which carry the same objects between nodes.

#![allow(unused_imports)]

use std::collections::BTreeMap;

use k5control::apply::apply;
use k5control::entry::{Approval, Body, Change, SignedEntry};
use k5control::objects::{Heartbeat, Notice, Pass};
use k5control::sig::HybridSecret;
use k5control::state::{Member, State, peer_id};
use k5p_crypto::Provider;
use k5roster::admit::Admit;
use k5roster::log::Outcome;
use k5roster::notice::{Noted, NoticeRefusal, PassRefusal};
use k5roster::reroot::{Did, Machine, Saved};

use super::json::{self, Json};
use super::{CoSigner, P, Token, World, hybrid, hybrid_sign, signed_entry};

pub fn token(name: &str) -> Token {
    match name {
        "tokA" => Token::A,
        "tokB" => Token::B,
        "tokC" => Token::C,
        "tokD" => Token::D,
        other => panic!("no token named {other}"),
    }
}

pub fn list(word: &str) -> Vec<&str> {
    if word == "-" {
        Vec::new()
    } else {
        word.split(',').collect()
    }
}

pub fn lines(value: &Json) -> Vec<String> {
    value.list().iter().map(|l| l.text().to_string()).collect()
}

pub fn name_bytes(name: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..name.len()].copy_from_slice(name.as_bytes());
    out
}

/// What kind of object a case's name stands for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Entry,
    Notice,
    Pass,
}

/// What the caller of a `Machine` keeps for the passes it holds as their holder
/// (control §10, "The holder's side"). `Machine` counts a held pass's seconds and judges
/// a file; when its state is written is its caller's business. A harness that drives a
/// `Machine` through a holder's case is that caller, and does what §10 asks of one: it
/// saves a pass's time when the file is taken and at each whole minute of the machine's
/// running time, a restart begins from what was saved, and at a start the sum with the
/// 60 seconds is saved before a pass is used. **It also saves it with every other write
/// of the state, as the node does** (a step in which what the machine saves changed: a
/// notice that comes into force, an entry, a pass let go): the write is of the whole
/// state, so it carries the time of each pass held as it stands. §10 says when a pass is
/// saved at the least and allows this (T2-KD-53).
#[derive(Default)]
pub struct Holder {
    /// Seconds of the machine's running time: its continuous clock since it last
    /// started.
    pub up: u64,
    /// The saved time of each pass it holds, by the pass's bytes: 0 when the file was
    /// taken, then what had run at the machine's last whole minute, or a start's sum.
    pub on_disk: BTreeMap<Vec<u8>, u64>,
}

impl Holder {
    /// "It saves the pass ... when it takes the file": nothing has run.
    pub fn took(&mut self, bytes: &[u8]) {
        self.on_disk.insert(bytes.to_vec(), 0);
    }

    /// Every pass the machine holds is saved with the time it has run now.
    pub fn save(&mut self, machine: &Machine) {
        self.on_disk = machine
            .saved()
            .own_passes
            .into_iter()
            .map(|own| (own.bytes, own.ran))
            .collect();
    }

    /// A step that was no tick has ended: if what the machine saves is no longer what it
    /// was before the step, the state is written, and the passes' time with it.
    pub fn wrote_if_changed(&mut self, before: &Saved, machine: &Machine) {
        if &machine.saved() != before {
            self.save(machine);
        }
    }

    /// One second has run; "it saves every pass it holds at each whole minute of its own
    /// running time".
    pub fn second(&mut self, machine: &Machine) {
        self.up += 1;
        if self.up.is_multiple_of(60) {
            self.save(machine);
        }
    }

    /// The process stops and starts: the machine that starts again from what was on the
    /// disk, where a held pass's time is what was last saved for it and not what has
    /// run. The start (draft 109): the 60 seconds are counted, and "before it presents
    /// anything and before any `admit` is answered, it ... saves the sum".
    pub fn restart(&mut self, machine: &Machine) -> Machine {
        let mut saved = machine.saved();
        for own in &mut saved.own_passes {
            own.ran = self.on_disk[&own.bytes];
        }
        let mut machine = Machine::restore(&P, &saved, None).expect("what it saved restores");
        self.up = 0;
        if machine.own_charge_unsaved() {
            assert!(
                machine.own_passes().is_empty() && machine.own_targets().is_empty(),
                "no pass is used before the start's sum is saved"
            );
            self.save(&machine);
            machine.own_charge_saved();
        }
        machine
    }
}

/// One case's world and objects, built.
pub struct Kd {
    pub world: World,
    /// Entry 0 up to the case's `e1`.
    pub chain: Vec<SignedEntry>,
    pub network: [u8; 32],
    pub states: BTreeMap<String, State>,
    /// A state's real epoch (an entry's own; for `e1` the head's) and, for a line the
    /// case calls a base, the epoch its lines count from.
    pub epochs: BTreeMap<String, u64>,
    pub line_epochs: BTreeMap<String, u64>,
    pub bytes: BTreeMap<String, Vec<u8>>,
    pub kinds: BTreeMap<String, Kind>,
    pub entry_ids: BTreeMap<String, [u8; 32]>,
    pub entry_names: BTreeMap<[u8; 32], String>,
    pub object_names: BTreeMap<[u8; 8], String>,
    /// Every peer the case names, with its `peer_id`.
    pub peers: BTreeMap<String, [u8; 16]>,
    pub me: [u8; 16],
}

impl Kd {
    /// A member the README's table gives by a seed pair repeated (the `w` members) or a
    /// byte repeated (`spare`).
    pub fn made_member(name: &str, role: u8, v4: u8, group: u16, seeds: [&[u8]; 3]) -> Member {
        let fill = |pattern: &[u8], len: usize| -> Vec<u8> {
            pattern.iter().copied().cycle().take(len).collect()
        };
        let device_seed: [u8; 32] = fill(seeds[0], 32).try_into().expect("32 bytes");
        let device = HybridSecret::from_seed(&P, &device_seed)
            .expect("a key pair")
            .public()
            .clone();
        let secret: [u8; 32] = fill(seeds[1], 32).try_into().expect("32 bytes");
        let kem_seed: [u8; 64] = fill(seeds[2], 64).try_into().expect("64 bytes");
        let mut v6 = [0u8; 16];
        v6[..6].copy_from_slice(&[0x20, 0x01, 0x00, 0x02, 0x00, 0x00]);
        v6[6..8].copy_from_slice(&group.to_be_bytes());
        v6[15] = 1;
        Member {
            peer_id: peer_id(&P, &device),
            name: name_bytes(name),
            role,
            v4: [198, 18, 0, v4],
            v6,
            device,
            s: P.dh_public(&secret),
            ek_s: Box::new(P.kem_keygen(&kem_seed).ek),
            counter: 0,
            suites: 1,
        }
    }

    /// An ordinary entry on `parent`, approved as the line says: each approver by its
    /// place in the parent's admin list (a key the list lacks: the first place past
    /// its end), in ascending order of place.
    pub fn entry(
        &self,
        parent: &State,
        prev: [u8; 32],
        epoch: u64,
        change: &Change,
        approvers: &[&str],
    ) -> SignedEntry {
        let after = apply(&P, parent, change).unwrap_or_else(|_| parent.clone());
        let (change_type, bytes) = change.encode();
        let body = Body {
            network_id: self.network,
            epoch,
            prev,
            change_type,
            change: bytes,
            state_hash: after.hash(&P),
        };
        let object = body.encode();
        let mut approvals: Vec<(u8, [u8; 64])> = approvers
            .iter()
            .map(|name| {
                let record = token(name).record();
                let index = parent
                    .admin
                    .iter()
                    .position(|r| r == &record)
                    .unwrap_or(parent.admin.len());
                (
                    u8::try_from(index).expect("a small list"),
                    token(name).sign(body.approval_label(), &object),
                )
            })
            .collect();
        approvals.sort_by_key(|(index, _)| *index);
        let mut entry = SignedEntry {
            body,
            approvals: approvals
                .into_iter()
                .map(|(index, sig)| Approval::Indexed(index, sig))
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

    pub fn new(case_id: &str, definitions: &[String]) -> Kd {
        let split =
            |line: &String| -> Vec<String> { line.split(' ').map(str::to_string).collect() };
        let first = split(
            definitions
                .iter()
                .find(|l| l.starts_with("ROOT "))
                .expect("a ROOT line"),
        );
        assert_eq!(
            (first[1].as_str(), first[2].as_str(), first[3].as_str()),
            ("e1", "0", "-")
        );
        let (remove_need, routine_need): (u8, u8) = (
            first[8].parse().expect("a need"),
            first[9].parse().expect("a need"),
        );
        let mut world = World::new();
        let (mut chain, mut state) = (world.chain.clone(), world.state.clone());
        if (remove_need, routine_need) != (1, 2) {
            // A second network: entry 0 is the world's with these two needs, and its e1
            // is CV2's e1 with exactly the approvals an add then takes. Entry 0 is
            // signed again by its three tokens and its signer: a machine judges an
            // entry 0 whole at every start.
            let mut birth = world.chain[0].clone();
            let Ok(Change::Birth(mut born)) = birth.body.change(&P) else {
                panic!("CV1's entry 0 is a birth");
            };
            born.policy.remove_need = remove_need;
            born.policy.routine_need = routine_need;
            born.well_formed(&P).expect("the second network's entry 0");
            birth.body.change = Change::Birth(born.clone()).encode().1;
            birth.body.state_hash = born.hash(&P);
            super::found(&mut birth, &born, |record, label, object| {
                [Token::A, Token::B, Token::C, Token::D]
                    .into_iter()
                    .find(|t| &t.record() == record)
                    .expect("a token of the first network")
                    .sign(label, object)
            });
            let network = birth.body.entry_id(&P);
            let old = &world.chain[1];
            let change = old.body.change(&P).expect("CV2's e1");
            let after = apply(&P, &born, &change).expect("CV2's e1 applies");
            let body = Body {
                network_id: network,
                epoch: 1,
                prev: network,
                change_type: old.body.change_type,
                change: old.body.change.clone(),
                state_hash: after.hash(&P),
            };
            let tokens: &[Token] = if routine_need == 1 {
                &[Token::A]
            } else {
                &[Token::A, Token::B]
            };
            let e1 = signed_entry(&born, body, tokens, None, CoSigner::Active);
            chain = vec![birth, e1];
            state = after;
        }
        let network = chain[0].body.entry_id(&P);
        let mut kd = Kd {
            world: World::new(),
            chain: Vec::new(),
            network,
            states: BTreeMap::new(),
            epochs: BTreeMap::new(),
            line_epochs: BTreeMap::new(),
            bytes: BTreeMap::new(),
            kinds: BTreeMap::new(),
            entry_ids: BTreeMap::new(),
            entry_names: BTreeMap::new(),
            object_names: BTreeMap::new(),
            peers: BTreeMap::new(),
            me: [0; 16],
        };
        // The members a first ROOT line names beyond the world's own: added one entry
        // each, by tokA and tokB, in the line's order.
        let mut extra: Vec<Member> = Vec::new();
        for peer in list(&first[5]) {
            let (name, role) = peer.split_once('=').expect("peer=role");
            if let Some(digits) = name.strip_prefix('w') {
                let i: u8 = digits.parse().expect("w and two digits");
                extra.push(Kd::made_member(
                    name,
                    2,
                    150 + i,
                    0x200 + u16::from(i),
                    [&[0xD1, i], &[0xD2, i], &[0xD3, i]],
                ));
            } else if name == "spare" {
                assert_eq!(role, "signer");
                extra.push(Kd::made_member(
                    name,
                    5,
                    30,
                    0x30,
                    [&[0x7A], &[0x9A], &[0xAA]],
                ));
            }
        }
        for member in extra {
            assert_eq!(
                routine_need, 2,
                "the worlds with added members take two tokens"
            );
            let last = chain.last().expect("a chain");
            let change = Change::AddMember(Box::new(member));
            let entry = kd.entry(
                &state,
                last.body.entry_id(&P),
                last.body.epoch + 1,
                &change,
                &["tokA", "tokB"],
            );
            state = apply(&P, &state, &change).expect("the member is added");
            chain.push(entry);
        }
        // `RULE <from> <to>` lines: one entry after the world's own (0x06, set rules, by
        // tokA and tokB) that sets the rules to the world's and, for each line, one rule
        // from that member to that member, protocol 0, ports 0 to 65535. The case's e1 is
        // the state after that entry, and every re-root state the case defines is built
        // from it, so it carries the same rules (the README's row).
        let rule_lines: Vec<Vec<String>> = definitions
            .iter()
            .filter(|l| l.starts_with("RULE "))
            .map(split)
            .collect();
        if !rule_lines.is_empty() {
            let id_named = |name: &str| {
                state
                    .members
                    .iter()
                    .find(|m| m.name == name_bytes(name))
                    .unwrap_or_else(|| panic!("RULE names {name}, which is no member"))
                    .peer_id
            };
            let mut rules = state.rules.clone();
            for words in &rule_lines {
                rules.push(k5control::state::Rule {
                    from_kind: 2,
                    from: id_named(&words[1]),
                    to_kind: 2,
                    to: id_named(&words[2]),
                    proto: 0,
                    port_lo: 0,
                    port_hi: 65535,
                });
            }
            let last = chain.last().expect("a chain");
            let change = Change::SetRules(rules);
            let entry = kd.entry(
                &state,
                last.body.entry_id(&P),
                last.body.epoch + 1,
                &change,
                &["tokA", "tokB"],
            );
            state = apply(&P, &state, &change).expect("the rules are set");
            chain.push(entry);
        }
        // The names of the case's peers.
        for member in &state.members {
            let name: Vec<u8> = member
                .name
                .iter()
                .copied()
                .take_while(|b| *b != 0)
                .collect();
            let name = String::from_utf8(name).expect("an ASCII name");
            kd.peers.insert(name, member.peer_id);
        }
        let signer_machine = state
            .members
            .iter()
            .find(|m| m.role == 5 && m.name != name_bytes("spare"))
            .expect("the signer's machine is a member");
        kd.peers
            .insert("signer".to_string(), signer_machine.peer_id);
        kd.peers.insert("hub".to_string(), state.hubs[0].peer_id);
        for peer in list(&first[5]) {
            let (name, _) = peer.split_once('=').expect("peer=role");
            assert!(kd.peers.contains_key(name), "the world has no peer {name}");
        }
        kd.me = kd.peers["charlie"];
        let last = chain.last().expect("a chain");
        let e1_id = last.body.entry_id(&P);
        kd.epochs.insert("e1".to_string(), last.body.epoch);
        kd.line_epochs.insert("e1".to_string(), 0);
        kd.states.insert("e1".to_string(), state.clone());
        kd.entry_ids.insert("e1".to_string(), e1_id);
        // A machine with no re-root names entry 0 as its last: the cases call that e1.
        kd.entry_names.insert(network, "e1".to_string());
        kd.entry_names.insert(e1_id, "e1".to_string());
        world.state = state;
        kd.world = world;
        kd.chain = chain;
        // Each definition is built once what it stands on is built.
        let mut waiting: Vec<Vec<String>> = definitions
            .iter()
            .map(split)
            .filter(|w| !(w[0] == "ROOT" && w[1] == "e1") && w[0] != "MACHINE")
            .collect();
        while !waiting.is_empty() {
            let before = waiting.len();
            // A pass is built after every re-root: one of a re-root's epoch stands on it.
            let roots_wait = waiting.iter().any(|words| words[0] == "ROOT");
            waiting.retain(|words| (words[0] == "PASS" && roots_wait) || !kd.build(case_id, words));
            assert!(
                waiting.len() < before,
                "a definition stands on nothing built"
            );
        }
        // Two re-roots whose lines differ only in their names (the README's row): `rb`
        // is the one whose entry_id is the higher.
        let twins = ["ROOT ra ", "ROOT rb "]
            .iter()
            .all(|start| definitions.iter().any(|l| l.starts_with(start)));
        if twins
            && let (Some(ra), Some(rb)) = (
                kd.entry_ids.get("ra").copied(),
                kd.entry_ids.get("rb").copied(),
            )
            && ra > rb
        {
            let a = kd.bytes.remove("ra").expect("ra");
            let b = kd.bytes.remove("rb").expect("rb");
            kd.bytes.insert("ra".to_string(), b);
            kd.bytes.insert("rb".to_string(), a);
            let a = kd.states.remove("ra").expect("ra");
            let b = kd.states.remove("rb").expect("rb");
            kd.states.insert("ra".to_string(), b);
            kd.states.insert("rb".to_string(), a);
            kd.entry_ids.insert("ra".to_string(), rb);
            kd.entry_ids.insert("rb".to_string(), ra);
            kd.entry_names.insert(rb, "ra".to_string());
            kd.entry_names.insert(ra, "rb".to_string());
        }
        kd
    }

    /// A notice's or a pass's id: what the case's note fixes, or the first 8 bytes of
    /// `HASH("<case id>/<object name>")`.
    pub fn object_id(case_id: &str, name: &str) -> [u8; 8] {
        let fixed: Option<u8> = match (case_id, name) {
            ("T2-KD-11", "n-61") => Some(0x61),
            ("T2-KD-11", "n-62") => Some(0x62),
            ("T2-KD-28", "n0") | ("T2-KD-34", "n1") => Some(0x01),
            ("T2-KD-28", "nh") => Some(0x02),
            ("T2-KD-26", q) if q.starts_with('q') => {
                Some(q[1..].parse().expect("q and two digits"))
            }
            _ => None,
        };
        match fixed {
            Some(byte) => [byte; 8],
            None => {
                let hash = P.hash(&[format!("{case_id}/{name}").as_bytes()]);
                hash[..8].try_into().expect("8 bytes")
            }
        }
    }

    /// Builds one definition line; false if what it stands on is not built yet.
    pub fn build(&mut self, case_id: &str, words: &[String]) -> bool {
        let name = words[1].clone();
        match words[0].as_str() {
            "ROOT" => {
                let base = &words[3];
                let Some(mut state) = self.states.get(base).cloned() else {
                    return false;
                };
                let mut admin: Vec<[u8; 34]> =
                    list(&words[4]).iter().map(|k| token(k).record()).collect();
                admin.sort();
                state.admin = admin;
                assert!(
                    list(&words[6]).is_empty(),
                    "no case's re-root lists a removed peer"
                );
                let mut lifted: Vec<[u8; 8]> = list(&words[7])
                    .iter()
                    .map(|n| Kd::object_id(case_id, n))
                    .collect();
                lifted.sort_unstable();
                state.lifted = lifted;
                state.policy.remove_need = words[8].parse().expect("a need");
                state.policy.routine_need = words[9].parse().expect("a need");
                state
                    .well_formed(&P)
                    .expect("a re-root's state is well formed");
                let epoch: u64 = words[2].parse().expect("an epoch");
                let change = Change::Reroot {
                    lower: false,
                    // The second of two re-roots that are the same but for their names
                    // differs in `time` (the README's row).
                    time: if name == "rb" { 1001 } else { 1000 },
                    base_epoch: self.line_epochs[base],
                    vetoes: Vec::new(),
                    state: Box::new(state.clone()),
                };
                let (change_type, bytes) = change.encode();
                let body = Body {
                    network_id: self.network,
                    epoch,
                    prev: self.entry_ids[base],
                    change_type,
                    change: bytes,
                    state_hash: state.hash(&P),
                };
                let object = body.encode();
                let mut approvals: Vec<([u8; 34], [u8; 64])> = list(&words[10])
                    .iter()
                    .map(|k| {
                        (
                            token(k).record(),
                            token(k).sign(body.approval_label(), &object),
                        )
                    })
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
                self.states.insert(name.clone(), state);
                self.epochs.insert(name.clone(), epoch);
                self.line_epochs.insert(name.clone(), epoch);
                self.put_entry(&name, &entry);
            }
            "REMOVE" | "LIFT" | "ADD" | "REKEY" => {
                let prev = &words[2];
                let Some(parent) = self.states.get(prev).cloned() else {
                    return false;
                };
                let (change, approvers) = match words[0].as_str() {
                    "REMOVE" => (Change::Remove(self.peers[&words[3]]), &words[4]),
                    "LIFT" => {
                        let mut ids: Vec<[u8; 8]> = list(&words[3])
                            .iter()
                            .map(|n| Kd::object_id(case_id, n))
                            .collect();
                        ids.sort_unstable();
                        (Change::Reinstate(ids), &words[4])
                    }
                    "ADD" => {
                        assert_eq!(words[4], "member");
                        let key = match words[3].as_str() {
                            "delta" => "kd",
                            "xray" => "kx",
                            other => panic!("no new peer {other}"),
                        };
                        let member = self.world.member(&words[3], key);
                        self.peers.insert(words[3].clone(), member.peer_id);
                        (Change::AddMember(Box::new(member)), &words[5])
                    }
                    _ => {
                        // `REKEY`: the old record with a new device key.
                        let old = self.peers[&words[3]];
                        let mut record = self.states["e1"]
                            .members
                            .iter()
                            .find(|m| m.peer_id == old)
                            .expect("the old peer is a member")
                            .clone();
                        record.device = self.world.device(&words[4]).public().clone();
                        record.peer_id = peer_id(&P, &record.device);
                        self.peers.insert(words[4].clone(), record.peer_id);
                        (Change::ReplaceMemberKey(old, Box::new(record)), &words[5])
                    }
                };
                let entry = self.entry(
                    &parent,
                    self.entry_ids[prev],
                    self.epochs[prev] + 1,
                    &change,
                    &list(approvers),
                );
                let after = apply(&P, &parent, &change).unwrap_or_else(|_| parent.clone());
                self.states.insert(name.clone(), after);
                self.epochs.insert(name.clone(), entry.body.epoch);
                self.put_entry(&name, &entry);
            }
            "NOTICE" => {
                let mut notice = Notice {
                    network_id: self.network,
                    notice_id: Kd::object_id(case_id, &name),
                    peer_id: self.peers[&words[2]],
                    epoch: words[3].parse().expect("an epoch"),
                    approvals: Vec::new(),
                };
                let object = notice.signed_part();
                let mut approvals: Vec<([u8; 34], [u8; 64])> = list(&words[4])
                    .iter()
                    .map(|k| (token(k).record(), token(k).sign(b"k5r suspend", &object)))
                    .collect();
                approvals.sort();
                notice.approvals = approvals;
                self.object_names.insert(notice.notice_id, name.clone());
                self.bytes.insert(name.clone(), notice.encode());
                self.kinds.insert(name, Kind::Notice);
            }
            "PASS" => {
                let epoch: u64 = words[2].parse().expect("an epoch");
                // A pass whose epoch is that of a re-root the case defines is made
                // after that re-root (the README's row): its `head` and its heartbeat
                // are the re-root's, and its approvals count places in the re-root's
                // admin list. Every other pass is made on `e1`.
                let on = self
                    .line_epochs
                    .iter()
                    .find(|(root, at)| root.as_str() != "e1" && **at == epoch)
                    .map_or_else(|| "e1".to_string(), |(root, _)| root.clone());
                let admin = &self.states[&on].admin;
                let head = self.entry_ids[&on];
                let mut beat = Heartbeat {
                    network_id: self.network,
                    signer_gen: 1,
                    issued: 1000,
                    epoch: self.epochs[&on],
                    head,
                    sig: Box::new([0; 3373]),
                };
                beat.sig = hybrid_sign(&hybrid(0x24), b"k5r heartbeat", &beat.signed_part());
                let mut targets: Vec<[u8; 16]> =
                    list(&words[5]).iter().map(|t| self.peers[*t]).collect();
                targets.sort_unstable();
                let mut pass = Pass {
                    network_id: self.network,
                    pass_id: Kd::object_id(case_id, &name),
                    epoch,
                    head,
                    holder: self.peers[&words[3]],
                    dur: words[6].parse().expect("seconds"),
                    targets,
                    heartbeat: beat,
                    approvals: [(0, [0; 64]); 2],
                };
                let object = pass.signed_part();
                let mut approvals: Vec<(u8, [u8; 64])> = list(&words[4])
                    .iter()
                    .map(|k| {
                        let record = token(k).record();
                        let index = admin
                            .iter()
                            .position(|r| r == &record)
                            .unwrap_or(admin.len());
                        (
                            u8::try_from(index).expect("a small list"),
                            token(k).sign(b"k5r pass", &object),
                        )
                    })
                    .collect();
                approvals.sort_by_key(|(index, _)| *index);
                let bytes = if let [one] = approvals[..] {
                    // One approval record where §10 fixes two: bytes that do not decode.
                    let mut bytes = object;
                    bytes.push(one.0);
                    bytes.extend_from_slice(&one.1);
                    bytes
                } else {
                    pass.approvals = [approvals[0], approvals[1]];
                    pass.encode()
                };
                self.object_names.insert(pass.pass_id, name.clone());
                self.bytes.insert(name.clone(), bytes);
                self.kinds.insert(name, Kind::Pass);
            }
            // Built with the world (`Kd::new`).
            "RULE" => {}
            other => panic!("no definition {other}"),
        }
        true
    }

    pub fn put_entry(&mut self, name: &str, entry: &SignedEntry) {
        let id = entry.body.entry_id(&P);
        self.bytes.insert(name.to_string(), entry.encode());
        self.kinds.insert(name.to_string(), Kind::Entry);
        self.entry_ids.insert(name.to_string(), id);
        self.entry_names.insert(id, name.to_string());
    }

    pub fn object(&self, id: &[u8; 8]) -> &str {
        self.object_names
            .get(id)
            .unwrap_or_else(|| panic!("an id the case does not name: {}", json::hex(id)))
    }

    /// A machine's answer lines for what it did with the object `given`.
    pub fn answers(&self, given: &str, did: &[Did]) -> Vec<String> {
        let mut out = Vec::new();
        let m = "charlie";
        for one in did {
            match one {
                Did::Log(Outcome::Accept(_)) => out.push(format!("> ACCEPT {m} {given}")),
                // A valid entry kept beside the chain; a second body for a position
                // freezes the machine, on that position's parent.
                Did::Log(Outcome::Keep(_)) => out.push(format!("> KEPT {m} {given}")),
                Did::Log(Outcome::Freeze(parent)) => {
                    out.push(format!("> FREEZE {m} {}", self.entry_names[parent]));
                }
                Did::Apply(_) => out.push(format!("> APPLY {m} {given}")),
                Did::Log(Outcome::Reject(..))
                | Did::Refuse(..)
                | Did::Noted(Noted::Refuse(..) | Noted::RefusePass(..)) => {
                    out.push(format!("> REFUSE {m} {given}"));
                }
                Did::Noted(Noted::Act(id)) => {
                    out.push(format!("> ACT {m} {}", self.object(id)));
                    // Owed after every ACT: a notice in force is passed on.
                    out.push(format!("> PASSON {m} {}", self.object(id)));
                }
                Did::Noted(Noted::Keep(id)) => out.push(format!("> KEEP {m} {}", self.object(id))),
                Did::Noted(Noted::DropKept(id)) => {
                    out.push(format!("> DROPKEPT {m} {}", self.object(id)));
                }
                Did::Noted(Noted::End(id)) => out.push(format!("> END {m} {}", self.object(id))),
                Did::Noted(Noted::KeyFull(key, id)) => {
                    let by = ["tokA", "tokB", "tokC", "tokD"]
                        .into_iter()
                        .find(|t| &token(t).record() == key)
                        .expect("a token of the cases");
                    out.push(format!("> ALARM {m} {by}"));
                    out.push(format!("> REFUSE {m} {}", self.object(id)));
                }
                Did::Noted(Noted::Passed(id)) => {
                    out.push(format!("> PASSED {m} {}", self.object(id)));
                }
                Did::Noted(Noted::PassEnd(id)) => {
                    out.push(format!("> PASSEND {m} {}", self.object(id)));
                }
                other => panic!("a line these cases have no word for: {other:?}"),
            }
        }
        out
    }

    /// Every peer the case names that the machine admits on no path, sorted by name.
    pub fn admits_nothing_from(&self, machine: &Machine) -> Vec<String> {
        let state = machine.log().state();
        let out = machine.out();
        let mut names: Vec<String> = self
            .peers
            .iter()
            .filter(|(_, id)| {
                let listed = state.members.iter().any(|m| &m.peer_id == *id)
                    || state.hubs.iter().any(|h| &h.peer_id == *id);
                !listed || out.contains(id)
            })
            .map(|(name, _)| name.clone())
            .collect();
        names.sort();
        names
    }

    pub fn out_line(&self, machine: &Machine) -> String {
        let names = self.admits_nothing_from(machine);
        let list = if names.is_empty() {
            "-".to_string()
        } else {
            names.join(",")
        };
        format!("> OUT charlie {list}")
    }

    /// The `> UNHELD` lines for the passes the machine has let go as their holder, in
    /// the order of their names.
    pub fn unheld(&self, machine: &mut Machine) -> Vec<String> {
        let mut names: Vec<&str> = machine
            .take_own_gone()
            .iter()
            .map(|(id, _)| self.object(id))
            .collect();
        names.sort_unstable();
        names
            .into_iter()
            .map(|name| format!("> UNHELD charlie {name}"))
            .collect()
    }

    /// Every peer the case names that a pass this machine holds names as a target and
    /// that `admit` gives the direct kind of path, sorted by name.
    pub fn open_to(&self, machine: &Machine) -> Vec<&str> {
        let targets = machine.own_targets();
        self.peers
            .iter()
            .filter(|(_, id)| {
                targets.contains(id)
                    && matches!(machine.admit(&self.me, id), Admit::Yes { direct: true, .. })
            })
            .map(|(name, _)| name.as_str())
            .collect()
    }

    /// The lines every step ends with: who is out and, on a step before or after which
    /// the machine holds a pass as its holder, the `> OPENTO` line.
    pub fn step_end(&self, machine: &Machine, held_before: bool) -> Vec<String> {
        let mut wrote = vec![self.out_line(machine)];
        if held_before || !machine.own_passes().is_empty() {
            let names = self.open_to(machine);
            let list = if names.is_empty() {
                "-".to_string()
            } else {
                names.join(",")
            };
            wrote.push(format!("> OPENTO charlie {list}"));
        }
        wrote
    }

    /// One second: the `TICK` line, the machine's answers, the passes it lets go, and
    /// the save of the minute (after them: a pass that is deleted is not saved).
    pub fn second(&self, machine: &mut Machine, holder: &mut Holder) -> Vec<String> {
        let held_before = !machine.own_passes().is_empty();
        let mut wrote = vec!["TICK charlie".to_string()];
        wrote.extend(self.answers("", &machine.tick(1)));
        let gone = self.unheld(machine);
        if !gone.is_empty() {
            // A pass let go is a write of the state: the others' time goes with it.
            holder.save(machine);
        }
        wrote.extend(gone);
        holder.second(machine);
        wrote.extend(self.step_end(machine, held_before));
        wrote
    }

    /// A pass in a file, at the machine that takes the file (§10): its answer line.
    pub fn take_file(&self, machine: &mut Machine, holder: &mut Holder, object: &str) -> String {
        let bytes = &self.bytes[object];
        match machine.take_own_pass(&P, &self.me, bytes) {
            Ok(id) => {
                holder.took(bytes);
                format!("> TAKEN charlie {}", self.object(&id))
            }
            Err(_) => format!("> REFUSE charlie {object}"),
        }
    }

    /// A new session with a peer: a `> PRESENT` line for each pass the machine holds
    /// that names the peer, in the order of the passes' names. There is no session with
    /// a peer it admits on no path, and then nothing is presented.
    pub fn present(&self, machine: &Machine, peer_name: &str) -> Vec<String> {
        let peer = self.peers[peer_name];
        if matches!(machine.admit(&self.me, &peer), Admit::No) {
            return Vec::new();
        }
        let mut names: Vec<&str> = machine
            .own_passes()
            .iter()
            .filter(|(_, targets, _)| targets.contains(&peer))
            .map(|(id, _, _)| self.object(id))
            .collect();
        names.sort_unstable();
        names
            .into_iter()
            .map(|name| format!("> PRESENT charlie {name} {peer_name}"))
            .collect()
    }
}
