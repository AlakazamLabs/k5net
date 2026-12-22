//! The world of a signer case (`vectors/control/tier2/t2-ks-*`), built from the case's
//! own definitions with k5-roster's harness and its fixed TEST keys: the chain up to
//! `p0`, every body the case names (as submitted and as co-signed), the hubs and what
//! each does, and the `TIME` reports. Used by k5-signer's driver of those cases and by
//! k5-node's, which gives the same events to a node.

#![allow(dead_code, unused_imports)]

pub use std::collections::BTreeMap;

pub use crate::judge::json::{self, Json};
pub use crate::judge::{CoSigner, P, Token, World, hybrid, hybrid_sign, signed_entry, static_keys};
pub use k5control::apply::apply;
pub use k5control::entry::{Approval, Body, CarriedVeto, Change, SignedEntry};
pub use k5control::objects::{Heartbeat, Veto};
pub use k5control::sig::{FreshBytes, HybridSecret};
pub use k5control::state::{Hub, Member, State, peer_id};
pub use k5roster::log::Outcome;
pub use k5roster::reroot::{Did, Machine};
pub use k5signer::{Code, Event, Records, Signer, Via};

/// The vectors' ML-DSA `rnd`: 32 zero bytes. A TEST source; a signer's is the
/// operating system's.
pub struct Zeros;

impl FreshBytes for Zeros {
    fn fill(&mut self, out: &mut [u8; 32]) {
        *out = [0; 32];
    }
}

/// The token that vetoes `name` in these cases: token B, or token A for B itself.
pub fn vetoer(name: &str) -> Token {
    if name == "tokB" { Token::A } else { Token::B }
}

/// The veto of `name` as a re-root's change lists it.
pub fn carried(name: &str) -> CarriedVeto {
    CarriedVeto {
        vetoed: token(name).record(),
        by: vetoer(name).record(),
    }
}

/// A notice id by its name in a case: the name's bytes, zero-padded to 8.
pub fn lift_id(name: &str) -> [u8; 8] {
    let mut id = [0u8; 8];
    id[..name.len()].copy_from_slice(name.as_bytes());
    id
}

pub fn token(name: &str) -> Token {
    match name {
        "tokA" => Token::A,
        "tokB" => Token::B,
        "tokC" => Token::C,
        "tokD" => Token::D,
        other => panic!("no token named {other}"),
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

/// One body of a case.
pub struct BodyOf {
    /// As it is submitted: no co-signature.
    pub submitted: Vec<u8>,
    /// Co-signed by the active signer key: what a hub that holds it delivers.
    pub cosigned: Vec<u8>,
    pub id: [u8; 32],
}

/// One case's world and objects, built.
pub struct Ks {
    /// Entry 0 up to `p0`.
    pub chain: Vec<SignedEntry>,
    pub network: [u8; 32],
    pub p0: [u8; 32],
    pub p0_epoch: u64,
    pub time: u64,
    /// `ABSENCE <seconds>`: the signer's setting `longest_absence` in this case.
    pub absence: Option<u64>,
    pub bodies: BTreeMap<String, BodyOf>,
    pub names: BTreeMap<[u8; 32], String>,
    /// The true chain above `p0`, in order.
    pub truth: Vec<String>,
    /// Each hub: its name, its `peer_id`, and what it does.
    pub hubs: Vec<(String, [u8; 16], String)>,
    /// The held re-roots each hub gives.
    pub hub_held: BTreeMap<String, Vec<String>>,
    /// Each hub's `TIME` report: the key, `issued` and `est`.
    pub reports: BTreeMap<String, (String, u64, u64)>,
    /// The state and the epoch at `p0` and at each body.
    pub states: BTreeMap<String, (State, u64)>,
}

impl Ks {
    pub fn new(definitions: &[String]) -> Ks {
        let world = World::new();
        let network = world.chain[0].body.entry_id(&P);
        let (mut chain, mut state) = (world.chain.clone(), world.state.clone());
        let add = |chain: &mut Vec<SignedEntry>, state: &mut State, change: Change| {
            let after = apply(&P, state, &change).expect("the change applies");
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
                state,
                body,
                &[Token::A, Token::B],
                None,
                CoSigner::Active,
            ));
            *state = after;
        };
        // Eight ordinary members, m01 to m08.
        for i in 1u8..=8 {
            let device = hybrid(0xA0 + i).public().clone();
            let (s, ek_s) = static_keys(0xB0 + i, 0xC0 + i);
            let mut v6 = [0u8; 16];
            v6[..6].copy_from_slice(&[0x20, 0x01, 0x00, 0x02, 0x00, 0x00]);
            v6[6..8].copy_from_slice(&(0x100 + u16::from(i)).to_be_bytes());
            v6[15] = 1;
            let member = Member {
                peer_id: peer_id(&P, &device),
                name: name_bytes(&format!("m{i:02}")),
                role: 2,
                v4: [198, 18, 0, 100 + i],
                v6,
                device,
                s,
                ek_s,
                counter: 0,
                suites: 1,
            };
            add(&mut chain, &mut state, Change::AddMember(Box::new(member)));
        }
        // The hubs: the first named is the world's; the others are added in order.
        let mut hubs: Vec<(String, [u8; 16], String)> = Vec::new();
        for line in definitions {
            let words: Vec<&str> = line.split(' ').collect();
            if words[0] != "HUB" {
                continue;
            }
            let id = if hubs.is_empty() {
                state.hubs[0].peer_id
            } else {
                let n = u8::try_from(hubs.len()).expect("a few hubs") + 1;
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
                let id = hub.peer_id;
                add(&mut chain, &mut state, Change::SetHub(Box::new(hub)));
                id
            };
            hubs.push((words[1].to_string(), id, words[2].to_string()));
        }
        // `LIFTED <id,...>`: the state at p0 has those ids in its lifted list, put there
        // by one reinstate (`0x08`) that is the last entry before p0.
        for line in definitions {
            if let Some(ids) = line.strip_prefix("LIFTED ") {
                let ids = ids.split(',').map(lift_id).collect();
                add(&mut chain, &mut state, Change::Reinstate(ids));
            }
        }
        let last = chain.last().expect("a chain");
        let p0 = last.body.entry_id(&P);
        let mut ks = Ks {
            network,
            p0,
            p0_epoch: last.body.epoch,
            time: 0,
            absence: None,
            bodies: BTreeMap::new(),
            names: BTreeMap::from([(p0, "p0".to_string())]),
            truth: Vec::new(),
            hubs,
            hub_held: BTreeMap::new(),
            reports: BTreeMap::new(),
            states: BTreeMap::new(),
            chain,
        };
        // The state and epoch at each body, for what is built on it.
        let mut at: BTreeMap<String, (State, u64)> =
            BTreeMap::from([("p0".to_string(), (state, ks.p0_epoch))]);
        let (mut ords, mut reroots, mut removed) = (0u32, 0u64, 0u8);
        let mut binds = 0u8;
        let mut member_binds = 0u8;
        for line in definitions {
            let words: Vec<&str> = line.split(' ').collect();
            match words[0] {
                "SIGNER" => {
                    assert_eq!((words[1], words[3]), ("p0", "s1"));
                    ks.time = words[2].parse().expect("a time");
                }
                "ABSENCE" => ks.absence = Some(words[1].parse().expect("seconds")),
                "TRUE" => ks.truth.push(words[1].to_string()),
                "HUBHELD" => ks
                    .hub_held
                    .entry(words[1].to_string())
                    .or_default()
                    .push(words[2].to_string()),
                "REPORTDEF" => {
                    ks.reports.insert(
                        words[1].to_string(),
                        (
                            words[2].to_string(),
                            words[3].parse().expect("issued"),
                            words[4].parse().expect("est"),
                        ),
                    );
                }
                "BODY" => {
                    let (name, prev, kind, key) = (words[1], words[2], words[3], words[4]);
                    let (parent, parent_epoch) = at[prev].clone();
                    let prev_id = if prev == "p0" {
                        ks.p0
                    } else {
                        ks.bodies[prev].id
                    };
                    let epoch: u64;
                    let after: State;
                    match kind {
                        "ord" | "remove1" => {
                            let (the_change, tokens) = if kind == "ord" {
                                ords += 1;
                                let mut leases = parent.leases;
                                leases[3] = 600 + ords;
                                (Change::SetLeases(leases), vec![Token::A, Token::B])
                            } else {
                                // The lowest-numbered of m01 to m08 that no earlier
                                // BODY line of the case removes.
                                removed += 1;
                                let target = parent
                                    .members
                                    .iter()
                                    .find(|m| m.name == name_bytes(&format!("m{removed:02}")))
                                    .expect("the member is there")
                                    .peer_id;
                                (Change::Remove(target), vec![token(key)])
                            };
                            after = apply(&P, &parent, &the_change).expect("the change applies");
                            epoch = parent_epoch + 1;
                            let (change_type, bytes) = the_change.encode();
                            let body = Body {
                                network_id: ks.network,
                                epoch,
                                prev: prev_id,
                                change_type,
                                change: bytes,
                                state_hash: after.hash(&P),
                            };
                            let cosigned =
                                signed_entry(&parent, body, &tokens, None, CoSigner::Active);
                            ks.put(name, cosigned);
                        }
                        "bindhub" => {
                            // A binding (`0x03`) of the hub the line names, signed by
                            // that hub's device key, with no approval. The hub is one
                            // the case added (not its first, whose device key is the
                            // world's): its device key is seed 0xD0 + its place among
                            // the HUB lines; the new static keys are seeds 0x60 + k and
                            // 0x70 + k for the case's k-th such line.
                            binds += 1;
                            let place = ks
                                .hubs
                                .iter()
                                .position(|(hub, _, _)| hub == key)
                                .expect("a hub of the case");
                            assert!(place > 0, "the case binds a hub it added itself");
                            let id = ks.hubs[place].1;
                            let device = hybrid(0xD0 + u8::try_from(place).expect("a few") + 1);
                            let hub = parent
                                .hubs
                                .iter()
                                .find(|h| h.peer_id == id)
                                .expect("the hub is in the state");
                            let (s, ek_s) = static_keys(0x60 + binds, 0x70 + binds);
                            let the_change = Change::Binding {
                                peer_id: id,
                                counter: hub.counter + 1,
                                s,
                                ek_s,
                                suites: hub.suites,
                            };
                            after = apply(&P, &parent, &the_change).expect("the binding applies");
                            epoch = parent_epoch + 1;
                            let (change_type, bytes) = the_change.encode();
                            let body = Body {
                                network_id: ks.network,
                                epoch,
                                prev: prev_id,
                                change_type,
                                change: bytes,
                                state_hash: after.hash(&P),
                            };
                            let entry =
                                signed_entry(&parent, body, &[], Some(&device), CoSigner::Active);
                            ks.put(name, entry);
                        }
                        "bind" => {
                            // A binding (`0x03`) of the member the line names (`m01`
                            // to `m08`), signed by that member's device key (seed
                            // 0xA0 + its number), with no approval. Its new static keys are seeds
                            // 0x60 + k and 0x70 + k for the case's k-th `bind` line, k
                            // from 1, counted apart from the `bindhub` lines.
                            member_binds += 1;
                            let number: u8 = key
                                .strip_prefix("m0")
                                .and_then(|n| n.parse().ok())
                                .expect("m01 to m08");
                            let device = hybrid(0xA0 + number);
                            let member = parent
                                .members
                                .iter()
                                .find(|m| m.name == name_bytes(key))
                                .expect("the member is in the state");
                            let (s, ek_s) = static_keys(0x60 + member_binds, 0x70 + member_binds);
                            let the_change = Change::Binding {
                                peer_id: member.peer_id,
                                counter: member.counter + 1,
                                s,
                                ek_s,
                                suites: member.suites,
                            };
                            after = apply(&P, &parent, &the_change).expect("the binding applies");
                            epoch = parent_epoch + 1;
                            let (change_type, bytes) = the_change.encode();
                            let body = Body {
                                network_id: ks.network,
                                epoch,
                                prev: prev_id,
                                change_type,
                                change: bytes,
                                state_hash: after.hash(&P),
                            };
                            let entry =
                                signed_entry(&parent, body, &[], Some(&device), CoSigner::Active);
                            ks.put(name, entry);
                        }
                        "rr2" | "rrh" => {
                            reroots += 1;
                            epoch = (1u64 << 40) + reroots;
                            // The vetoes its change lists (the line's sixth word):
                            // each by the token the case's VETO lines use.
                            let mut vetoes: Vec<CarriedVeto> = words
                                .get(5)
                                .filter(|keys| **keys != "-")
                                .map(|keys| keys.split(',').map(carried).collect())
                                .unwrap_or_default();
                            vetoes.sort_by_key(|v| v.vetoed);
                            // Its state is its parent's, with exactly the lifted ids
                            // the line's seventh word lists (none if it has none).
                            let mut parent = parent.clone();
                            parent.lifted = words
                                .get(6)
                                .map(|ids| ids.split(',').map(lift_id).collect())
                                .unwrap_or_default();
                            parent.lifted.sort_unstable();
                            after = parent.clone();
                            let change = Change::Reroot {
                                lower: false,
                                time: 1000,
                                base_epoch: 0,
                                vetoes,
                                state: Box::new(parent.clone()),
                            };
                            let (change_type, bytes) = change.encode();
                            let body = Body {
                                network_id: ks.network,
                                epoch,
                                prev: prev_id,
                                change_type,
                                change: bytes,
                                state_hash: parent.hash(&P),
                            };
                            let object = body.encode();
                            let keys: Vec<&str> = if kind == "rr2" {
                                vec!["tokA", "tokB"]
                            } else {
                                vec![key]
                            };
                            let mut signed: Vec<([u8; 34], [u8; 64])> = keys
                                .iter()
                                .map(|k| {
                                    (
                                        token(k).record(),
                                        token(k).sign(body.approval_label(), &object),
                                    )
                                })
                                .collect();
                            signed.sort();
                            let approvals = signed
                                .into_iter()
                                .map(|(record, sig)| Approval::Keyed(record, sig))
                                .collect();
                            let mut entry = SignedEntry {
                                body,
                                approvals,
                                device_sig: None,
                                cosign: None,
                            };
                            entry.cosign = Some(hybrid_sign(
                                &hybrid(0x24),
                                b"k5r cosign",
                                &entry.cosign_object(),
                            ));
                            ks.put(name, entry);
                        }
                        other => panic!("no body kind {other}"),
                    }
                    at.insert(name.to_string(), (after, epoch));
                }
                "HUB" | "NHUBS" | "LIFTED" => {}
                other => panic!("no definition {other}"),
            }
        }
        ks.states = at;
        ks
    }

    pub fn put(&mut self, name: &str, cosigned: SignedEntry) {
        let id = cosigned.body.entry_id(&P);
        let mut submitted = cosigned.clone();
        submitted.cosign = None;
        self.names.insert(id, name.to_string());
        self.bodies.insert(
            name.to_string(),
            BodyOf {
                submitted: submitted.encode(),
                cosigned: cosigned.encode(),
                id,
            },
        );
    }

    pub fn name(&self, id: &[u8; 32]) -> &str {
        self.names
            .get(id)
            .unwrap_or_else(|| panic!("an id the case does not name: {}", json::hex(id)))
    }

    pub fn hub(&self, name: &str) -> &(String, [u8; 16], String) {
        self.hubs
            .iter()
            .find(|(n, _, _)| n == name)
            .unwrap_or_else(|| panic!("no hub {name}"))
    }

    /// The answer lines for what the signer did by itself.
    pub fn lines(&self, events: &[Event]) -> Vec<String> {
        let mut out = Vec::new();
        for event in events {
            match event {
                Event::Machine(Did::Hold(id, _)) => out.push(format!("> HOLD {}", self.name(id))),
                Event::Machine(Did::Apply(id) | Did::Log(Outcome::Accept(id))) => {
                    out.push(format!("> APPLY {}", self.name(id)));
                }
                Event::CaughtUp => out.push("> CAUGHTUP".to_string()),
                Event::Heartbeat(_) => out.push("> HEARTBEAT".to_string()),
                Event::Ignore(hub) => {
                    let name = &self
                        .hubs
                        .iter()
                        .find(|(_, id, _)| id == hub)
                        .expect("a hub")
                        .0;
                    out.push(format!("> IGNORE {name}"));
                }
                Event::TimeSet(t) => out.push(format!("> TIMESET {t}")),
                Event::Machine(_) => {}
            }
        }
        out
    }
}
