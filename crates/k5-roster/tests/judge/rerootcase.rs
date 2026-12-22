//! One re-root case's world (`vectors/control/tier2/t2-kb-*`): its chain, its signed
//! re-roots, vetoes and objections, and its hubs. Shared by `k5-roster`'s re-root tests
//! and by `k5-node`'s, which carry the same objects between nodes.

#![allow(unused_imports)]

use std::collections::BTreeMap;

use ed25519_dalek::Signer as _;
use k5control::apply::apply;
use k5control::entry::{Approval, Body, CarriedVeto, Change, SignedEntry};
use k5control::objects::{Objection, Veto};
use k5control::sig::{HybridSecret, token_digest};
use k5control::state::{Hub, Malformed, Member, State, peer_id};
use k5roster::log::Outcome;
use k5roster::reroot::{Did, Machine, NotTaken, Refusal};

use super::json::{self, Json};
use super::{CoSigner, P, Token, World, hybrid, hybrid_sign, signed_entry, static_keys};

/// The key record of a case's admin key: `t1` to `t4` are the tokens of `inputs.json`;
/// the others are Ed25519 TEST keys of one byte repeated (the README's table).
pub fn other_key(name: &str) -> Option<(u8, u8)> {
    Some(match name {
        "t5" => (0x15, 1),
        "t6" => (0x16, 1),
        "t7" => (0x17, 1),
        "t8" => (0x18, 1),
        "t9" => (0x19, 1),
        "tx" => (0x3F, 1),
        "rk" => (0x3A, 3),
        _ => return None,
    })
}

pub fn token(name: &str) -> Token {
    match name {
        "t1" => Token::A,
        "t2" => Token::B,
        "t3" => Token::C,
        "t4" => Token::D,
        other => panic!("no admin key named {other}"),
    }
}

pub fn key_record(name: &str) -> [u8; 34] {
    let Some((seed, alg)) = other_key(name) else {
        return token(name).record();
    };
    let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let mut record = [0u8; 34];
    record[0] = alg;
    record[1..33].copy_from_slice(&key.verifying_key().to_bytes());
    record
}

pub fn key_sign(name: &str, label: &[u8], object: &[u8]) -> [u8; 64] {
    let Some((seed, _)) = other_key(name) else {
        return token(name).sign(label, object);
    };
    let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    key.sign(&token_digest(&P, label, object)).to_bytes()
}

/// A case's signer key (the README's table).
pub fn signer(name: &str) -> HybridSecret {
    hybrid(match name {
        "s1" => 0x24,
        "s2" => 0x25,
        "s3" => 0x43,
        "s5" => 0x45,
        "s6" => 0x44,
        "n1" => 0x4A,
        "n2" => 0x4B,
        other => panic!("no signer key named {other}"),
    })
}

pub fn member_name(letter: &str) -> &'static str {
    match letter {
        "a" => "alpha",
        "b" => "bravo",
        "c" => "charlie",
        "d" => "delta",
        other => panic!("no member {other}"),
    }
}

pub fn lines(value: &Json) -> Vec<String> {
    value.list().iter().map(|l| l.text().to_string()).collect()
}

/// One case's world and objects, built.
pub struct Kb {
    pub world: World,
    /// Entry 0 up to the case's `e0`.
    pub chain: Vec<SignedEntry>,
    pub network: [u8; 32],
    pub states: BTreeMap<String, State>,
    pub bytes: BTreeMap<String, Vec<u8>>,
    pub id_of: BTreeMap<String, [u8; 32]>,
    pub names: BTreeMap<[u8; 32], String>,
    /// The hubs by the case's names (`h1` alone when the case names none).
    pub hubs: Vec<(String, [u8; 16])>,
    pub hostile: Vec<String>,
    /// Whether the case's `DEF` lines give members (then `ADMIT` lines are written).
    pub members: bool,
    /// `CARRIES <re-root> <key@by,...>`: the vetoes a re-root's change lists.
    pub carries: BTreeMap<String, Vec<CarriedVeto>>,
}

impl Kb {
    pub fn new(definitions: &[String]) -> Kb {
        let words_of = |start: &str| -> Option<Vec<String>> {
            definitions
                .iter()
                .find(|l| l.starts_with(start))
                .map(|l| l.split(' ').map(str::to_string).collect())
        };
        let e0 = words_of("DEF e0 ").expect("a DEF e0 line");
        assert_eq!(
            (e0[3].as_str(), e0[4].as_str(), e0[6].as_str()),
            ("-", "s1", "s1,s2")
        );
        let forms = words_of("FORMS ");
        let hublist = words_of("HUBLIST ");
        let mut world = World::new();
        let (mut chain, mut state) = (world.chain.clone(), world.state.clone());
        if e0[5] != "t1,t2,t3" || forms.is_some() {
            // A second network: entry 0 is the world's with this admin list and these
            // holds, signed again by every token it lists and by its signer (a machine
            // judges an entry 0 whole at every start), and its e1 is CV2's e1 by t1
            // and t2.
            let mut birth = world.chain[0].clone();
            let Ok(Change::Birth(mut born)) = birth.body.change(&P) else {
                panic!("CV1's entry 0 is a birth");
            };
            let mut admin: Vec<[u8; 34]> = e0[5].split(',').map(key_record).collect();
            admin.sort();
            born.admin = admin;
            let has = |form: &str| {
                forms
                    .as_ref()
                    .is_some_and(|f| f[1..].iter().any(|w| w == form))
            };
            born.policy.hold_one = if forms.is_none() || has("one") {
                86_400
            } else {
                0
            };
            born.policy.hold_with_recovery = if has("with") { 86_400 } else { 0 };
            born.policy.hold_recovery_alone = if has("alone") { 86_400 } else { 0 };
            born.well_formed(&P)
                .expect("the second network's entry 0 is well formed");
            birth.body.change = Change::Birth(born.clone()).encode().1;
            birth.body.state_hash = born.hash(&P);
            let names: Vec<&str> = e0[5].split(',').collect();
            super::found(&mut birth, &born, |record, label, object| {
                let name = names
                    .iter()
                    .find(|n| &key_record(n) == record)
                    .expect("a key of the case's admin list");
                key_sign(name, label, object)
            });
            let network = birth.body.entry_id(&P);
            let first = &world.chain[1];
            let change = first.body.change(&P).expect("CV2's e1");
            let after = apply(&P, &born, &change).expect("CV2's e1 applies");
            let body = Body {
                network_id: network,
                epoch: 1,
                prev: network,
                change_type: first.body.change_type,
                change: first.body.change.clone(),
                state_hash: after.hash(&P),
            };
            let e1 = signed_entry(&born, body, &[Token::A, Token::B], None, CoSigner::Active);
            chain = vec![birth, e1];
            state = after;
        }
        let network = chain[0].body.entry_id(&P);
        let mut hubs = vec![("h1".to_string(), state.hubs[0].peer_id)];
        if let Some(list) = &hublist {
            assert_eq!(list[1..], ["h1", "h2", "h3"]);
            for n in 2u8..=3 {
                // The signer cases' second and third hubs (the README's table).
                let device = hybrid(0xD0 + n).public().clone();
                let (s, ek_s) = static_keys(0xE0 + n, 0xF0 + n);
                let mut addr6 = [0u8; 16];
                addr6[..8].copy_from_slice(&[0x20, 0x01, 0, 0x02, 0, 0, 0xff, 0xff]);
                addr6[15] = n;
                let hub = Hub {
                    peer_id: peer_id(&P, &device),
                    device,
                    s,
                    ek_s,
                    counter: 0,
                    suites: 1,
                    addr4: [198, 19, 0, n],
                    port4: 5000,
                    addr6,
                    port6: 5000,
                };
                hubs.push((format!("h{n}"), hub.peer_id));
                let change = Change::SetHub(Box::new(hub));
                let after = apply(&P, &state, &change).expect("the hub is added");
                let last = chain.last().expect("a chain");
                let (change_type, bytes) = change.encode();
                let body = Body {
                    network_id: network,
                    epoch: last.body.epoch + 1,
                    prev: last.body.entry_id(&P),
                    change_type,
                    change: bytes,
                    state_hash: after.hash(&P),
                };
                chain.push(signed_entry(
                    &state,
                    body,
                    &[Token::A, Token::B],
                    None,
                    CoSigner::Active,
                ));
                state = after;
            }
        }
        let hostile = words_of("HOSTILE ")
            .map(|w| w[1..].to_vec())
            .unwrap_or_default();
        let last = chain.last().expect("a chain");
        let e0_id = last.body.entry_id(&P);
        world.state = state.clone();
        let mut kb = Kb {
            world,
            network,
            states: BTreeMap::from([("e0".to_string(), state)]),
            bytes: BTreeMap::from([("e0".to_string(), last.encode())]),
            id_of: BTreeMap::from([("e0".to_string(), e0_id)]),
            // A machine with no re-root names entry 0 as its last: the cases call that
            // `e0` too.
            names: BTreeMap::from([(network, "e0".to_string()), (e0_id, "e0".to_string())]),
            chain,
            hubs,
            hostile,
            members: e0.len() > 8,
            carries: BTreeMap::new(),
        };
        for line in definitions {
            let words: Vec<&str> = line.split(' ').collect();
            if words[0] == "CARRIES" {
                let mut list: Vec<CarriedVeto> = words[2]
                    .split(',')
                    .map(|pair| {
                        let (vetoed, by) = pair.split_once('@').expect("key@by");
                        CarriedVeto {
                            vetoed: key_record(vetoed),
                            by: key_record(by),
                        }
                    })
                    .collect();
                list.sort_by_key(|v| v.vetoed);
                kb.carries.insert(words[1].to_string(), list);
            }
        }
        // Each definition is built once what it stands on is built.
        let mut waiting: Vec<(usize, Vec<String>)> = Vec::new();
        let mut ords = 0;
        for line in definitions {
            let words: Vec<String> = line.split(' ').map(str::to_string).collect();
            match words[0].as_str() {
                "DEF" if words[1] != "e0" => waiting.push((0, words)),
                "ORD" => {
                    ords += 1;
                    waiting.push((ords, words));
                }
                _ => {}
            }
        }
        while !waiting.is_empty() {
            let before = waiting.len();
            waiting.retain(|(n, words)| !kb.build(*n, words));
            assert!(
                waiting.len() < before,
                "a definition stands on nothing built"
            );
        }
        kb
    }

    /// Builds one `DEF` (a re-root) or `ORD` line; false if its `prev` is not built yet.
    pub fn build(&mut self, ord: usize, words: &[String]) -> bool {
        let name = words[1].clone();
        let entry = if words[0] == "ORD" {
            let Some(parent) = self.states.get(&words[2]).cloned() else {
                return false;
            };
            assert_eq!(
                words[4], "s1",
                "an ORD entry is co-signed by the active key"
            );
            let (change, tokens): (Change, &[Token]) = match words.get(5) {
                // `c=c2`: c's device key is replaced; the new identity is c2. Two tokens.
                Some(rekey) if rekey.contains('=') => {
                    assert_eq!(rekey, "c=c2", "the one key replacement these cases have");
                    let record = self.charlie2(&parent);
                    let old = self.world.id_in(&parent, "charlie");
                    (
                        Change::ReplaceMemberKey(old, Box::new(record)),
                        &[Token::A, Token::B],
                    )
                }
                Some(member) => (
                    Change::Remove(self.world.id_in(&parent, member_name(member))),
                    &[Token::C],
                ),
                None => {
                    let mut leases = parent.leases;
                    leases[3] = 600 + u32::try_from(ord).expect("a small count");
                    (Change::SetLeases(leases), &[Token::A, Token::B])
                }
            };
            let after = apply(&P, &parent, &change).expect("the change applies");
            let (change_type, bytes) = change.encode();
            let body = Body {
                network_id: self.network,
                epoch: 1 + words[3].parse::<u64>().expect("an epoch"),
                prev: self.id_of[&words[2]],
                change_type,
                change: bytes,
                state_hash: after.hash(&P),
            };
            self.states.insert(name.clone(), after);
            signed_entry(&parent, body, tokens, None, CoSigner::Active)
        } else {
            let prev = match words.get(7).map(String::as_str) {
                Some("-") | None => "e0",
                Some(prev) => prev,
            };
            let Some(mut state) = self.states.get(prev).cloned() else {
                return false;
            };
            let mut admin: Vec<[u8; 34]> = words[5].split(',').map(key_record).collect();
            admin.sort();
            state.admin = admin;
            let keys: Vec<&str> = words[6].split(',').collect();
            let active = signer(keys[0]).public().clone();
            if active != state.signer {
                state.signer_gen += 1;
            }
            state.signer = active;
            state.standby = signer(keys[1]).public().clone();
            if !words[5].split(',').any(|k| k == "rk") {
                state.policy.hold_one = 86_400;
                state.policy.hold_with_recovery = 0;
                state.policy.hold_recovery_alone = 0;
            }
            if let Some(members) = words.get(8) {
                // The state lists exactly the named members the line gives (the members
                // the cases never name are left as they are).
                let mut listed = Vec::new();
                for letter in members.split(',') {
                    let member = if letter == "c2" {
                        let first = self.states["e0"].clone();
                        self.charlie2(&first)
                    } else {
                        self.world.member(member_name(letter), "kd")
                    };
                    listed.push(member.peer_id);
                    state.removed.retain(|id| id != &member.peer_id);
                    if !state.members.iter().any(|m| m.peer_id == member.peer_id) {
                        state.members.push(member);
                    }
                }
                let named = &self.world.names;
                state
                    .members
                    .retain(|m| !named.contains_key(&m.peer_id) || listed.contains(&m.peer_id));
                state.members.sort_by_key(|m| m.peer_id);
            }
            state
                .well_formed(&P)
                .expect("a re-root's state is well formed");
            let change = Change::Reroot {
                lower: false,
                time: 1000,
                base_epoch: 0,
                vetoes: self.carries.get(&name).cloned().unwrap_or_default(),
                state: Box::new(state.clone()),
            };
            let (change_type, bytes) = change.encode();
            let body = Body {
                network_id: self.network,
                epoch: 1 + words[2].parse::<u64>().expect("an epoch"),
                prev: self.id_of[prev],
                change_type,
                change: bytes,
                state_hash: state.hash(&P),
            };
            let object = body.encode();
            let mut approvals: Vec<([u8; 34], [u8; 64])> = words[3]
                .split(',')
                .map(|k| (key_record(k), key_sign(k, body.approval_label(), &object)))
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
                &signer(&words[4]),
                b"k5r cosign",
                &entry.cosign_object(),
            ));
            self.states.insert(name.clone(), state);
            entry
        };
        let id = entry.body.entry_id(&P);
        self.bytes.insert(name.clone(), entry.encode());
        self.id_of.insert(name.clone(), id);
        self.names.insert(id, name);
        true
    }

    /// `c2`: charlie's record with the replacement device key of `inputs.json`
    /// (`dev_charlie2`, seed 2E), and so a new `peer_id`.
    pub fn charlie2(&mut self, state: &State) -> Member {
        let old = self.world.id_in(state, "charlie");
        let mut record = state
            .members
            .iter()
            .find(|m| m.peer_id == old)
            .expect("charlie is a member")
            .clone();
        record.device = hybrid(0x2E).public().clone();
        record.peer_id = peer_id(&P, &record.device);
        self.world
            .names
            .insert(record.peer_id, "charlie2".to_string());
        record
    }

    /// `<key>@<base>@<by>`: a veto. A base that is no re-root (`e0`) is entry 0.
    pub fn veto(&self, text: &str) -> Vec<u8> {
        let parts: Vec<&str> = text.split('@').collect();
        let base = if parts[1] == "e0" {
            self.network
        } else {
            self.id_of[parts[1]]
        };
        let mut veto = Veto {
            network_id: self.network,
            base,
            vetoed: key_record(parts[0]),
            by: key_record(parts[2]),
            sig: [0; 64],
        };
        veto.sig = key_sign(parts[2], b"k5r object", &veto.signed_part());
        veto.encode()
    }

    /// An objection to the held re-root `id` by a signer key (version 2, control draft
    /// 65): it carries, and marks, the two key records that approved that re-root.
    pub fn objection(&self, id: &str, key: &HybridSecret) -> Vec<u8> {
        let entry = SignedEntry::decode(&self.bytes[id]).expect("the case's re-root");
        let keys: Vec<[u8; 34]> = entry
            .approvals
            .iter()
            .map(|approval| match approval {
                Approval::Keyed(record, _) => *record,
                Approval::Indexed(..) => panic!("a re-root's approvals carry their key records"),
            })
            .collect();
        assert_eq!(
            keys.len(),
            2,
            "an objection is to a re-root two tokens approved"
        );
        self.objection_marking(id, [keys[0], keys[1]], key)
    }

    /// An objection that names `id` and marks these two key records (in ascending
    /// order), whatever approved `id`.
    pub fn objection_marking(
        &self,
        id: &str,
        mut keys: [[u8; 34]; 2],
        key: &HybridSecret,
    ) -> Vec<u8> {
        keys.sort_unstable();
        let mut objection = Objection {
            network_id: self.network,
            entry_id: self.id_of.get(id).copied().unwrap_or([0xEE; 32]),
            keys,
            signer_ed: key.public().ed,
            sig: Box::new([0; 3373]),
        };
        objection.sig = hybrid_sign(key, b"k5r object", &objection.signed_part());
        objection.encode()
    }

    pub fn name(&self, id: &[u8; 32]) -> &str {
        self.names
            .get(id)
            .unwrap_or_else(|| panic!("an id the case does not name: {}", json::hex(id)))
    }

    /// A machine's answer lines for what it did.
    pub fn answers(&self, m: &str, did: &[Did]) -> Vec<String> {
        let mut out = Vec::new();
        for one in did {
            let line = match one {
                Did::Log(Outcome::Accept(id)) => format!("> ACCEPT {m} {}", self.name(id)),
                Did::Log(Outcome::Reject(Some(id), _)) | Did::Refuse(Some(id), _) => {
                    format!("> REFUSE {m} {}", self.name(id))
                }
                Did::Apply(id) => format!("> APPLY {m} {}", self.name(id)),
                Did::Hold(id, hold) => {
                    assert_eq!(*hold, 86_400, "every hold of these cases");
                    format!("> HOLD {m} {}", self.name(id))
                }
                Did::HeldAlarm(id) => format!("> ALARM {m} held {}", self.name(id)),
                Did::Drop(id) => format!("> DROP {m} {}", self.name(id)),
                Did::Conflict(id) => format!("> ALARM {m} conflict {}", self.name(id)),
                Did::Unfetched(id) => format!("> UNFETCHED {m} {}", self.name(id)),
                Did::VetoKept(_) | Did::ObjectionKept(_) | Did::NotTaken(_) => continue,
                other => panic!("{m}: a line these cases have no word for: {other:?}"),
            };
            out.push(line);
        }
        out
    }

    pub fn admit(&self, m: &str, machine: &Machine) -> String {
        let mut names: Vec<&str> = machine
            .admitted()
            .iter()
            .filter_map(|id| self.world.names.get(id))
            .map(|name| if name == "charlie2" { "c2" } else { &name[..1] })
            .collect();
        names.sort_unstable();
        let list = if names.is_empty() {
            "-".to_string()
        } else {
            names.join(",")
        };
        format!("> ADMIT {m} {list}")
    }
}
