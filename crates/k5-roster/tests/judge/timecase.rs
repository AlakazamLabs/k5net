//! One time case's world (`vectors/control/tier2/t2-kc-*`): its hub list, its signed
//! heartbeats and re-roots, and how its machine starts. Shared by `k5-roster`'s time
//! tests and by `k5-node`'s, which run the same cases.

use std::collections::BTreeMap;

use k5control::apply::apply;
use k5control::entry::{Approval, Body, Change, SignedEntry};
use k5control::objects::Heartbeat;
use k5control::state::{Hub, peer_id};

use super::{CoSigner, P, Token, World, hybrid, hybrid_sign, signed_entry, static_keys};

/// A case's signer key: its seed and the `signer_gen` it is presented with.
pub fn signer(name: &str) -> (u8, u32) {
    match name {
        "s1" => (0x24, 1),
        "s2" => (0x25, 2),
        // A key that used to be the signer: the standby's seed, generation 0.
        "s0" => (0x25, 0),
        other => panic!("no signer key named {other}"),
    }
}

/// One case's objects, built.
pub struct Kc {
    pub world: World,
    /// Each object's bytes, and whether it is a heartbeat.
    pub objects: BTreeMap<String, (Vec<u8>, bool)>,
    pub lease: u64,
    /// The machine's saved `top` and `est` at the start; `None`: it has just joined.
    pub start: Option<(u64, u64)>,
    /// The hubs of the machine's list by their case names (`ha`, `hb`, `hc`).
    pub hubs: BTreeMap<String, [u8; 16]>,
}

impl Kc {
    pub fn new(definitions: &[String]) -> Kc {
        let world = World::new();
        let network = world.chain[0].body.entry_id(&P);
        // The machine's head, and the entry below it on its chain.
        let mut head = world.chain[1].body.entry_id(&P);
        let mut below = network;
        let mut kc = Kc {
            world,
            objects: BTreeMap::new(),
            lease: 86_400,
            start: None,
            hubs: BTreeMap::new(),
        };
        for line in definitions {
            let words: Vec<&str> = line.split(' ').collect();
            match words[0] {
                "LEASEFOR" => kc.lease = words[1].parse().expect("seconds"),
                "HUBS" => {
                    // The world has one hub. Each further one is added by an entry of
                    // its own (two tokens, co-signed), so the hub list is the state's.
                    assert!(kc.objects.is_empty(), "HUBS comes before the objects");
                    let n: u8 = words[1].parse().expect("a count");
                    assert!((1..=3).contains(&n), "one to three hubs");
                    let mut state = kc.world.state.clone();
                    for k in 2..=n {
                        let device = hybrid(0xD0 + k).public().clone();
                        let (s, ek_s) = static_keys(0xE0 + k, 0xF0 + k);
                        let mut addr6 = [0u8; 16];
                        addr6[..8].copy_from_slice(&[0x20, 0x01, 0, 0x02, 0, 0, 0xff, 0xff]);
                        addr6[15] = k;
                        let hub = Hub {
                            peer_id: peer_id(&P, &device),
                            device,
                            s,
                            ek_s,
                            counter: 0,
                            suites: 1,
                            addr4: [198, 19, 0, k],
                            port4: 5000,
                            addr6,
                            port6: 5000,
                        };
                        let change = Change::SetHub(Box::new(hub));
                        let after = apply(&P, &state, &change).expect("the hub is added");
                        let last = kc.world.chain.last().expect("a chain");
                        let (change_type, bytes) = change.encode();
                        let body = Body {
                            network_id: network,
                            epoch: last.body.epoch + 1,
                            prev: last.body.entry_id(&P),
                            change_type,
                            change: bytes,
                            state_hash: after.hash(&P),
                        };
                        let entry = signed_entry(
                            &state,
                            body,
                            &[Token::A, Token::B],
                            None,
                            CoSigner::Active,
                        );
                        below = head;
                        head = entry.body.entry_id(&P);
                        kc.world.chain.push(entry);
                        state = after;
                    }
                    assert_eq!(state.hubs.len(), usize::from(n));
                    for (name, hub) in ["ha", "hb", "hc"].iter().zip(&state.hubs) {
                        kc.hubs.insert(name.to_string(), hub.peer_id);
                    }
                    kc.world.state = state;
                }
                "HB" => {
                    let (seed, signer_gen) = signer(words[2]);
                    let mut beat = Heartbeat {
                        network_id: network,
                        signer_gen,
                        issued: words[3].parse().expect("issued"),
                        epoch: words[4].parse().expect("an epoch"),
                        head: match words[5] {
                            "on" => head,
                            // As good, and so another heartbeat of the same `issued`.
                            "below" => below,
                            "off" => [0xEE; 32],
                            other => panic!("no head {other}"),
                        },
                        sig: Box::new([0; 3373]),
                    };
                    beat.sig = hybrid_sign(&hybrid(seed), b"k5r heartbeat", &beat.signed_part());
                    kc.objects
                        .insert(words[1].to_string(), (beat.encode(), true));
                }
                "RR" => {
                    // On the machine's head by tokA and tokB: the state there with s2
                    // as the active signer, gen 2, and a new standby (seed 2A).
                    assert_eq!(words[5], "s2");
                    let mut state = kc.world.state.clone();
                    state.signer = hybrid(0x25).public().clone();
                    state.signer_gen = 2;
                    state.standby = hybrid(0x2A).public().clone();
                    state
                        .well_formed(&P)
                        .expect("a re-root's state is well formed");
                    let change = Change::Reroot {
                        lower: words[4] == "1",
                        time: words[3].parse().expect("a time"),
                        base_epoch: 0,
                        vetoes: Vec::new(),
                        state: Box::new(state.clone()),
                    };
                    let (change_type, bytes) = change.encode();
                    let body = Body {
                        network_id: network,
                        epoch: words[2].parse().expect("an epoch"),
                        prev: head,
                        change_type,
                        change: bytes,
                        state_hash: state.hash(&P),
                    };
                    let object = body.encode();
                    let mut approvals: Vec<([u8; 34], [u8; 64])> = [Token::A, Token::B]
                        .iter()
                        .map(|t| (t.record(), t.sign(body.approval_label(), &object)))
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
                    // Co-signed by the base's standby key, which it makes active.
                    entry.cosign = Some(hybrid_sign(
                        &hybrid(0x25),
                        b"k5r cosign",
                        &entry.cosign_object(),
                    ));
                    kc.objects
                        .insert(words[1].to_string(), (entry.encode(), false));
                }
                "MACHINE" => {
                    assert_eq!((words[1], words[2]), ("M", "s1"));
                    kc.start = match words[3] {
                        "saved" => Some((
                            words[4].parse().expect("top"),
                            words[5].parse().expect("est"),
                        )),
                        "joined" => None,
                        other => panic!("no start {other}"),
                    };
                }
                other => panic!("no definition {other}"),
            }
        }
        kc
    }
}
