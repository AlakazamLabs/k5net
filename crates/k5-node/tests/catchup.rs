//! Slice 2a: `HEAD`, catching up in order, `GET_ENTRIES` (control §4.1 step 1, §8.1,
//! §8.2), on the simulated network: real nodes, each with a disk in memory, and frames
//! carried between them by the test.
//!
//! No record of the reference stands behind these yet (it is making node-level records
//! of a catch-up): each case here is this crate's own reading of the spec.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use std::collections::BTreeSet;

use judge::timecase::Kc;
use judge::{CoSigner, Token, hybrid, hybrid_sign, signed_entry};
use k5control::apply::apply;
use k5control::entry::{Body, Change};
use k5control::file::{self, Message};
use k5control::frames::Frame;
use k5node::{Answer, Command, ExportKind, Input, PeerId, Role};
use sim::setup::{disk, member, started, world};
use sim::{Host, P};

const HEAD: u8 = 0x10;
const GET_ENTRIES: u8 = 0x11;
const ENTRY: u8 = 0x12;

/// `n` more entries on the world's chain, each a change of the leases by the number of
/// tokens the state asks for a routine change. Returns their bytes, in order.
fn extend(kc: &mut Kc, n: usize) -> Vec<Vec<u8>> {
    let mut made = Vec::new();
    for _ in 0..n {
        let last = kc.world.chain.last().expect("a chain");
        let mut leases = kc.world.state.leases;
        leases[0] = if leases[0] >= 100_000 {
            3_600
        } else {
            leases[0] + 1
        };
        let change = Change::SetLeases(leases);
        let after = apply(&P, &kc.world.state, &change).expect("the leases change");
        let (change_type, bytes) = change.encode();
        let body = Body {
            network_id: kc.world.chain[0].body.entry_id(&P),
            epoch: last.body.epoch + 1,
            prev: last.body.entry_id(&P),
            change_type,
            change: bytes,
            state_hash: after.hash(&P),
        };
        let need = usize::from(kc.world.state.policy.routine_need);
        let tokens = [Token::C, Token::A, Token::B];
        let entry = signed_entry(
            &kc.world.state,
            body,
            &tokens[..need],
            None,
            CoSigner::Active,
        );
        made.push(entry.encode());
        kc.world.chain.push(entry);
        kc.world.state = after;
    }
    made
}

fn head_of(host: &Host) -> (u64, [u8; 32]) {
    let log = host.node.machine().expect("a running node").log();
    (log.head_epoch(), log.head())
}

/// Machines and the sessions between them. A frame is carried at once; a machine that
/// is `deaf` is sent to and hears nothing.
struct Net {
    hosts: Vec<Host>,
    links: BTreeSet<(usize, usize)>,
    deaf: BTreeSet<usize>,
    /// Every frame carried: from, to, its type.
    carried: Vec<(usize, usize, u8)>,
}

impl Net {
    fn new(hosts: Vec<Host>) -> Net {
        Net {
            hosts,
            links: BTreeSet::new(),
            deaf: BTreeSet::new(),
            carried: Vec::new(),
        }
    }

    fn at(&self, peer: &PeerId) -> usize {
        self.hosts
            .iter()
            .position(|h| &h.me == peer)
            .expect("a machine of the network")
    }

    /// A session between two machines; `payload`: each is told the other's epoch as a
    /// handshake payload would (otherwise 0, and only the `HEAD`s tell).
    fn connect(&mut self, a: usize, b: usize, payload: bool) {
        self.links.insert((a.min(b), a.max(b)));
        let (ea, eb) = (head_of(&self.hosts[a]).0, head_of(&self.hosts[b]).0);
        let (ia, ib) = (self.hosts[a].me, self.hosts[b].me);
        self.hosts[a].session_up_at(ib, 1, if payload { eb } else { 0 });
        self.hosts[b].session_up_at(ia, 1, if payload { ea } else { 0 });
        self.run();
    }

    fn disconnect(&mut self, a: usize, b: usize) {
        self.links.remove(&(a.min(b), a.max(b)));
        let (ia, ib) = (self.hosts[a].me, self.hosts[b].me);
        self.hosts[a].session_down(ib, 1);
        self.hosts[b].session_down(ia, 1);
    }

    /// Carries frames until nobody has one to send.
    fn run(&mut self) {
        for _ in 0..10_000 {
            let mut moved = false;
            for from in 0..self.hosts.len() {
                for (peer, ctype, body) in std::mem::take(&mut self.hosts[from].sent) {
                    let to = self.at(&peer);
                    moved = true;
                    if !self.links.contains(&(from.min(to), from.max(to)))
                        || self.deaf.contains(&to)
                    {
                        continue;
                    }
                    self.carried.push((from, to, ctype));
                    let me = self.hosts[from].me;
                    self.hosts[to].frame(me, 1, ctype, &body);
                }
            }
            if !moved {
                return;
            }
        }
        panic!("the machines never stop talking");
    }

    /// Seconds pass on every machine, one at a time, frames carried after each.
    fn tick(&mut self, secs: u64) {
        for _ in 0..secs {
            for host in &mut self.hosts {
                host.tick(1);
            }
            self.run();
        }
    }

    fn count(&self, from: usize, to: usize, ctype: u8) -> usize {
        self.carried
            .iter()
            .filter(|c| **c == (from, to, ctype))
            .count()
    }
}

/// A world with two hubs and its members; a hub at the head after `ahead` more
/// entries, and `alpha` as it was before them. Returns the net (the hub 0, alpha 1),
/// the world and the new entries.
fn hub_ahead_of_alpha(ahead: usize) -> (Net, Kc, Vec<Vec<u8>>) {
    let mut kc = world(&["HUBS 2"]);
    let old = disk(&kc, None);
    let entries = extend(&mut kc, ahead);
    let hub = started(Role::Hub, kc.hubs["ha"], disk(&kc, None));
    let alpha = started(Role::Member, member(&kc, "alpha"), old);
    (Net::new(vec![hub, alpha]), kc, entries)
}

#[test]
fn a_member_behind_catches_up_when_the_handshake_shows_a_higher_epoch() {
    let (mut net, _, entries) = hub_ahead_of_alpha(5);
    let before = head_of(&net.hosts[1]);
    net.connect(0, 1, true);
    assert_eq!(head_of(&net.hosts[1]), head_of(&net.hosts[0]));
    assert_eq!(head_of(&net.hosts[1]).0, before.0 + 5);
    let counts = net.hosts[1].node.counts();
    assert_eq!(counts.entries_applied, 5);
    assert_eq!(counts.asks_sent, 1, "one GET_ENTRIES was enough");
    assert_eq!(net.count(1, 0, GET_ENTRIES), 1);
    assert_eq!(net.count(0, 1, ENTRY), entries.len());
    // Both sent a HEAD when the session came up, and alpha one more when it was Synced
    // again (control §8.2, draft 58).
    assert_eq!((net.count(0, 1, HEAD), net.count(1, 0, HEAD)), (1, 2));
    // The catch-up is over: time passes and nothing more is asked.
    net.tick(20);
    assert_eq!(net.hosts[1].node.counts().asks_sent, 1);
    assert_eq!(net.hosts[1].node.counts().asks_abandoned, 0);
    // The hub was asked nothing it had to hold back, and gave five entries.
    let hub = net.hosts[0].node.counts();
    assert_eq!((hub.entries_given, hub.answers_held_back), (5, 0));
}

#[test]
fn a_member_behind_catches_up_from_the_head_frames_alone() {
    let (mut net, _, _) = hub_ahead_of_alpha(3);
    // No payload: only the HEAD says the hub is ahead.
    net.connect(0, 1, false);
    assert_eq!(head_of(&net.hosts[1]), head_of(&net.hosts[0]));
    assert_eq!(net.hosts[1].node.counts().heads_in, 1);
    assert_eq!(net.hosts[1].node.counts().entries_applied, 3);
    // And the hub, which is ahead, asks alpha for nothing.
    assert_eq!(net.hosts[0].node.counts().asks_sent, 0);
}

#[test]
fn two_hundred_entries_come_in_batches_of_sixty_four() {
    let (mut net, _, _) = hub_ahead_of_alpha(200);
    net.connect(0, 1, true);
    // The first ask brought 64.
    assert_eq!(net.hosts[1].node.counts().entries_applied, 64);
    let mut seconds = 0;
    while head_of(&net.hosts[1]) != head_of(&net.hosts[0]) {
        net.tick(1);
        seconds += 1;
        assert!(seconds < 10, "the catch-up does not end");
    }
    let counts = net.hosts[1].node.counts();
    assert_eq!(counts.entries_applied, 200);
    assert_eq!(counts.asks_sent, 4, "64, 64, 64 and 8");
    assert_eq!(seconds, 3, "a new ask each second while more is owed");
    net.tick(20);
    assert_eq!(net.hosts[1].node.counts().asks_sent, 4);
}

#[test]
fn entries_that_arrive_while_a_write_is_out_wait_and_are_applied_in_order() {
    let (mut net, _, _) = hub_ahead_of_alpha(10);
    let target = head_of(&net.hosts[0]);
    net.hosts[1].hold_writes = true;
    net.connect(0, 1, true);
    // All ten arrived; the first is applied and its state is not on disk, so nothing
    // has been said of it and the other nine wait.
    assert_eq!(net.count(0, 1, ENTRY), 10);
    assert_eq!(net.hosts[1].node.counts().entries_applied, 1);
    let mut lands = 0;
    while !net.hosts[1].held.is_empty() {
        net.hosts[1].land();
        lands += 1;
        assert!(lands < 50, "the writes never end");
    }
    assert_eq!(head_of(&net.hosts[1]), target);
    let counts = net.hosts[1].node.counts();
    assert_eq!((counts.entries_applied, counts.queue_full), (10, 0));
    assert_eq!(counts.entries_refused, 0);
}

#[test]
fn a_crash_between_two_state_writes_loses_nothing_that_was_said() {
    let (mut net, _, _) = hub_ahead_of_alpha(10);
    let target = head_of(&net.hosts[0]);
    let before = head_of(&net.hosts[1]);
    net.hosts[1].hold_writes = true;
    net.connect(0, 1, true);
    // One write lands (the first entry's state), the second entry's is out: a crash.
    net.hosts[1].land();
    net.hosts[1].crash();
    net.disconnect(0, 1);
    net.hosts[1].hold_writes = false;
    let after = head_of(&net.hosts[1]);
    assert!(
        after.0 > before.0 && after.0 < target.0,
        "it restarts between the two: {after:?}"
    );
    // It comes back and catches up on the rest.
    net.connect(0, 1, true);
    assert_eq!(head_of(&net.hosts[1]), target);
}

#[test]
fn three_machines_catch_up_whatever_the_order_their_sessions_come_up_in() {
    // Who is ahead: the hub (0), or one member (1).
    for ahead in [0usize, 1] {
        let orders = [
            [(0, 1), (0, 2), (1, 2)],
            [(0, 1), (1, 2), (0, 2)],
            [(0, 2), (0, 1), (1, 2)],
            [(0, 2), (1, 2), (0, 1)],
            [(1, 2), (0, 1), (0, 2)],
            [(1, 2), (0, 2), (0, 1)],
        ];
        for order in orders {
            for payload in [true, false] {
                let mut kc = world(&["HUBS 2"]);
                let old = disk(&kc, None);
                let ids = [kc.hubs["ha"], member(&kc, "alpha"), member(&kc, "charlie")];
                extend(&mut kc, 6);
                let new = disk(&kc, None);
                let roles = [Role::Hub, Role::Member, Role::Member];
                let hosts = (0..3)
                    .map(|i| {
                        let files = if i == ahead { new.clone() } else { old.clone() };
                        started(roles[i], ids[i], files)
                    })
                    .collect();
                let mut net = Net::new(hosts);
                let target = head_of(&net.hosts[ahead]);
                for (a, b) in order {
                    net.connect(a, b, payload);
                    net.tick(3);
                }
                // A session between two members exchanges no HEAD again; with a hub one
                // does, each minute, so whoever is still behind hears of it then.
                net.tick(120);
                for (i, host) in net.hosts.iter().enumerate() {
                    assert_eq!(
                        head_of(host),
                        target,
                        "machine {i} is behind: ahead {ahead}, order {order:?}, payload {payload}"
                    );
                    assert_eq!(host.node.counts().entries_refused, 0);
                }
            }
        }
    }
}

#[test]
fn a_sender_not_yet_asked_that_shows_a_higher_epoch_during_a_catch_up_is_asked_too() {
    let mut kc = world(&["HUBS 2"]);
    let old = disk(&kc, None);
    extend(&mut kc, 5);
    let new = disk(&kc, None);
    let ha = started(Role::Hub, kc.hubs["ha"], new.clone());
    let hb = started(Role::Hub, kc.hubs["hb"], new);
    let alpha = started(Role::Member, member(&kc, "alpha"), old.clone());
    let charlie = started(Role::Member, member(&kc, "charlie"), old);
    let mut net = Net::new(vec![ha, hb, alpha, charlie]);
    // The first hub hears nothing: alpha's ask of it is not answered.
    net.deaf.insert(0);
    net.connect(0, 2, true);
    assert_eq!(net.hosts[2].node.counts().asks_sent, 1);
    assert_eq!(net.hosts[2].node.counts().entries_applied, 0);
    // A member that shows nothing above alpha's head comes up: it is not asked.
    net.connect(3, 2, true);
    assert_eq!(net.count(2, 3, GET_ENTRIES), 0);
    // The other hub comes up and shows a higher epoch while alpha is Behind: asked too,
    // once, and alpha catches up from it.
    net.connect(1, 2, true);
    assert_eq!(head_of(&net.hosts[2]), head_of(&net.hosts[1]));
    assert_eq!(net.count(2, 1, GET_ENTRIES), 1);
    // Synced again, alpha sent one HEAD to every session (two at the sessions' starts,
    // one now); charlie, whose only session is alpha, asked on it and caught up, though
    // alpha passed on nothing it applied while Behind.
    assert_eq!(net.count(2, 3, HEAD), 2);
    assert_eq!(net.count(2, 3, ENTRY), 5, "charlie's ask was answered");
    assert_eq!(net.hosts[2].node.counts().entries_given, 5);
    assert_eq!(head_of(&net.hosts[3]), head_of(&net.hosts[1]));
}

#[test]
fn an_entry_that_arrives_before_its_parent_is_kept_and_its_parent_asked_for_by_name() {
    let (mut net, _, entries) = hub_ahead_of_alpha(3);
    let hub = net.hosts[0].me;
    let target = head_of(&net.hosts[0]);
    let alpha = &mut net.hosts[1];
    alpha.session_up_at(hub, 7, target.0);
    alpha.sent.clear();
    // The first, then the third before the second.
    alpha.frame(hub, 7, ENTRY, &entries[0]);
    alpha.frame(hub, 7, ENTRY, &entries[2]);
    let asks: Vec<Frame> = alpha
        .sent
        .iter()
        .filter(|(_, ctype, _)| *ctype == GET_ENTRIES)
        .map(|(_, _, body)| Frame::decode(GET_ENTRIES, body).expect("a GET_ENTRIES"))
        .collect();
    let second = k5control::entry::SignedEntry::decode(&entries[1])
        .expect("an entry")
        .body
        .entry_id(&P);
    assert_eq!(
        asks,
        [Frame::GetEntries {
            from_epoch: 0,
            count: 1,
            want: second
        }]
    );
    assert_eq!(alpha.node.counts().walk_asks, 1);
    assert_eq!(alpha.node.counts().entries_applied, 1);
    // The second arrives: it and the third are applied, in order, and it is Synced.
    alpha.frame(hub, 7, ENTRY, &entries[1]);
    assert_eq!(head_of(alpha), target);
    assert_eq!(alpha.node.counts().entries_applied, 3);
    assert_eq!(alpha.node.counts().entries_refused, 0);
}

#[test]
fn what_a_peer_gave_in_a_walk_is_dropped_when_its_last_session_ends() {
    // Control §4.1: "A walk has ended without a proof … when the peer's session ends",
    // and entries fetched in a walk "are dropped if the walk ends without a proof".
    let (mut net, _, entries) = hub_ahead_of_alpha(4);
    let hub = net.hosts[0].me;
    let alpha = &mut net.hosts[1];
    alpha.session_up_at(hub, 7, 0);
    alpha.session_up_at(hub, 8, 0);
    // The fourth and the third, before their parents: kept in memory only.
    alpha.frame(hub, 7, ENTRY, &entries[3]);
    alpha.frame(hub, 7, ENTRY, &entries[2]);
    let in_memory = |alpha: &Host| {
        let machine = alpha.node.machine().expect("a running node");
        machine.log().in_memory_only()
    };
    assert_eq!(in_memory(alpha), 2);
    // One of its two sessions ends: the peer is still there.
    alpha.session_down(hub, 7);
    assert_eq!(in_memory(alpha), 2);
    // Its last session ends: the walk has ended, and what it gave is dropped.
    alpha.session_down(hub, 8);
    assert_eq!(in_memory(alpha), 0);
    assert_eq!(alpha.node.counts().walk_dropped, 2);
}

#[test]
fn a_walks_ask_that_was_put_off_goes_out_in_the_peers_next_round() {
    // Control §4.1: 64 steps a round; past them an entry is kept and "the ask for its
    // parent waits for that peer's next round", 60 seconds from the round's first step.
    let (mut net, _, entries) = hub_ahead_of_alpha(70);
    let hub = net.hosts[0].me;
    let alpha = &mut net.hosts[1];
    alpha.session_up_at(hub, 7, 0);
    alpha.sent.clear();
    let by_name = |alpha: &Host| -> Vec<[u8; 32]> {
        alpha
            .sent
            .iter()
            .filter(|(_, ctype, _)| *ctype == GET_ENTRIES)
            .filter_map(|(_, _, body)| {
                match Frame::decode(GET_ENTRIES, body).expect("a GET_ENTRIES") {
                    Frame::GetEntries {
                        from_epoch: 0,
                        count: 1,
                        want,
                    } => Some(want),
                    _ => None,
                }
            })
            .collect()
    };
    // From the tip down to the second entry, within the session's verifications: 20,
    // a second, 20, a second, 20, a second, 9.
    let mut given = 0;
    for entry in entries[1..].iter().rev() {
        if given > 0 && given % 20 == 0 {
            alpha.tick(1);
        }
        alpha.frame(hub, 7, ENTRY, entry);
        given += 1;
    }
    assert_eq!(given, 69);
    assert_eq!(alpha.node.counts().walk_asks, 64);
    assert_eq!(by_name(alpha).len(), 64);
    // 59 seconds after the round's first step: still 64.
    alpha.tick(56);
    assert_eq!(alpha.node.counts().walk_asks, 64);
    // 60: the next round, and the one parent still lacked is asked for.
    alpha.tick(1);
    assert_eq!(alpha.node.counts().walk_asks, 65);
    let first = k5control::entry::SignedEntry::decode(&entries[0])
        .expect("an entry")
        .body
        .entry_id(&P);
    assert_eq!(by_name(alpha).last(), Some(&first));
    // It arrives: the whole branch is applied, in order.
    alpha.frame(hub, 7, ENTRY, &entries[0]);
    assert_eq!(head_of(alpha), head_of(&net.hosts[0]));
}

#[test]
fn a_peer_that_answers_nothing_is_asked_four_times_and_then_left_until_the_next_trigger() {
    let (mut net, _, _) = hub_ahead_of_alpha(5);
    // The hub is sent to and hears nothing; what it sends still arrives.
    net.deaf.insert(0);
    net.connect(0, 1, true);
    let asks = |net: &Net| net.hosts[1].node.counts().asks_sent;
    assert_eq!(asks(&net), 1);
    // Again after 1 s, 2 s more and 4 s more.
    let mut seen = vec![];
    for second in 1..=20 {
        net.tick(1);
        if asks(&net) as usize > seen.len() + 1 {
            seen.push(second);
        }
    }
    assert_eq!(seen, [1, 3, 7]);
    assert_eq!(asks(&net), 4);
    assert_eq!(net.hosts[1].node.counts().asks_abandoned, 1);
    // Nothing more until the next trigger: the hub's HEAD of the minute.
    net.tick(39);
    assert_eq!(asks(&net), 4);
    net.deaf.clear();
    net.tick(1);
    assert_eq!(asks(&net), 5, "the HEAD at 60 s started a new catch-up");
    assert_eq!(head_of(&net.hosts[1]), head_of(&net.hosts[0]));
}

#[test]
fn get_entries_is_answered_by_position_and_by_name_and_a_count_of_0_with_nothing() {
    let (mut net, kc, entries) = hub_ahead_of_alpha(100);
    let alpha = net.hosts[1].me;
    let hub = &mut net.hosts[0];
    hub.session_up(alpha, 7);
    hub.sent.clear();
    let ask = |from_epoch: u64, count: u16, want: [u8; 32]| {
        Frame::GetEntries {
            from_epoch,
            count,
            want,
        }
        .encode()
        .1
    };
    let given = |hub: &mut Host| -> Vec<Vec<u8>> {
        std::mem::take(&mut hub.sent)
            .into_iter()
            .map(|(to, ctype, body)| {
                assert_eq!((to, ctype), (alpha, ENTRY));
                body
            })
            .collect()
    };
    let chain: Vec<Vec<u8>> = kc.world.chain.iter().map(|e| e.encode()).collect();
    // By position, from entry 0: the chain's first 64, in order.
    hub.frame(alpha, 7, GET_ENTRIES, &ask(0, 64, [0; 32]));
    assert_eq!(given(hub), chain[..64]);
    // The session's 64 of this second are used: nothing more, and it is counted.
    hub.frame(alpha, 7, GET_ENTRIES, &ask(0, 64, [0; 32]));
    assert!(given(hub).is_empty());
    assert_eq!(hub.node.counts().answers_held_back, 1);
    // Another session of the same peer has its own.
    hub.session_up(alpha, 8);
    hub.sent.clear();
    let first_new = kc.world.chain[chain.len() - entries.len()].body.epoch;
    hub.frame(alpha, 8, GET_ENTRIES, &ask(first_new, 3, [0; 32]));
    assert_eq!(given(hub), entries[..3]);
    // CN160 (control §8.2, draft 87): that ask was not dropped. When the next second
    // begins the hub sends the 64 it was for.
    let entries_to_alpha = |hub: &mut Host| -> Vec<Vec<u8>> {
        std::mem::take(&mut hub.sent)
            .into_iter()
            .filter(|(to, ctype, _)| (*to, *ctype) == (alpha, ENTRY))
            .map(|(_, _, body)| body)
            .collect()
    };
    hub.sent.clear();
    hub.tick(1);
    assert_eq!(entries_to_alpha(hub), chain[..64]);
    // That used this second's 64. Two more asks in it: the first is dropped, the newer
    // is the one kept and answered.
    let at = |n: usize| kc.world.chain[n].body.epoch;
    hub.frame(alpha, 7, GET_ENTRIES, &ask(at(2), 2, [0; 32]));
    hub.frame(alpha, 7, GET_ENTRIES, &ask(at(7), 2, [0; 32]));
    assert!(entries_to_alpha(hub).is_empty());
    hub.tick(1);
    assert_eq!(entries_to_alpha(hub), chain[7..9]);
    // An ask for 64 when 40 of the second are left: 40 at once, 24 at the next second.
    hub.tick(1);
    hub.sent.clear();
    hub.frame(alpha, 7, GET_ENTRIES, &ask(0, 24, [0; 32]));
    assert_eq!(entries_to_alpha(hub), chain[..24]);
    hub.frame(alpha, 7, GET_ENTRIES, &ask(0, 64, [0; 32]));
    assert_eq!(entries_to_alpha(hub), chain[..40]);
    hub.tick(1);
    assert_eq!(entries_to_alpha(hub), chain[40..64]);
    // A session that ends takes its kept ask with it.
    hub.tick(1);
    hub.sent.clear();
    hub.frame(alpha, 7, GET_ENTRIES, &ask(0, 64, [0; 32]));
    hub.frame(alpha, 7, GET_ENTRIES, &ask(0, 64, [0; 32]));
    hub.session_down(alpha, 7);
    hub.session_up(alpha, 7);
    hub.sent.clear();
    hub.tick(1);
    assert!(
        entries_to_alpha(hub).is_empty(),
        "nothing for a session that is gone"
    );
    // A second later: by name. With no name and a count of 0 the spec's words give
    // "the next 0 entries": nothing (control §8.1 defines no other meaning).
    hub.tick(1);
    hub.sent.clear();
    let wanted = kc.world.chain[40].body.entry_id(&P);
    hub.frame(alpha, 7, GET_ENTRIES, &ask(0, 1, wanted));
    assert_eq!(given(hub), [chain[40].clone()]);
    hub.sent.clear();
    hub.frame(alpha, 7, GET_ENTRIES, &ask(0, 0, [0; 32]));
    assert!(given(hub).is_empty());
    // A name it does not hold: nothing.
    hub.frame(alpha, 7, GET_ENTRIES, &ask(0, 1, [0xEE; 32]));
    assert!(given(hub).is_empty());
    // Past the head: nothing.
    hub.frame(alpha, 7, GET_ENTRIES, &ask(u64::MAX >> 2, 64, [0; 32]));
    assert!(given(hub).is_empty());
    // A count above 64 is malformed.
    let malformed = hub.node.counts().malformed;
    hub.frame(alpha, 7, GET_ENTRIES, &ask(0, 65, [0; 32]));
    assert!(given(hub).is_empty());
    assert_eq!(hub.node.counts().malformed, malformed + 1);
}

#[test]
fn a_session_may_cause_twenty_verifications_a_second_forty_deep() {
    let (mut net, _, entries) = hub_ahead_of_alpha(100);
    let hub = net.hosts[0].me;
    let alpha = &mut net.hosts[1];
    alpha.session_up(hub, 7);
    // Entries nobody asked for and that are not the next on the chain: each would be
    // judged, so each is on the session's account. 40 are let through, the rest dropped.
    for entry in &entries[1..51] {
        alpha.frame(hub, 7, ENTRY, entry);
    }
    assert_eq!(alpha.node.counts().over_bucket, 10);
    // A second later 20 more are let through.
    alpha.tick(1);
    for entry in &entries[51..81] {
        alpha.frame(hub, 7, ENTRY, entry);
    }
    assert_eq!(alpha.node.counts().over_bucket, 20);
    // Another session has its own bucket.
    alpha.session_up(hub, 8);
    alpha.frame(hub, 8, ENTRY, &entries[90]);
    assert_eq!(alpha.node.counts().over_bucket, 20);
    assert_eq!(alpha.node.counts().entries_applied, 0);
}

/// Two different entries on the world's head, each passing every step: the two halves of
/// a fork proof, in ascending order of `entry_id`.
fn two_on_the_head(kc: &Kc) -> (Vec<u8>, Vec<u8>) {
    let last = kc.world.chain.last().expect("a chain");
    let mut halves: Vec<([u8; 32], Vec<u8>)> = [1u32, 2]
        .iter()
        .map(|more| {
            let mut leases = kc.world.state.leases;
            leases[0] += more;
            let change = Change::SetLeases(leases);
            let after = apply(&P, &kc.world.state, &change).expect("the leases change");
            let (change_type, bytes) = change.encode();
            let body = Body {
                network_id: kc.world.chain[0].body.entry_id(&P),
                epoch: last.body.epoch + 1,
                prev: last.body.entry_id(&P),
                change_type,
                change: bytes,
                state_hash: after.hash(&P),
            };
            let need = usize::from(kc.world.state.policy.routine_need);
            let tokens = [Token::C, Token::A, Token::B];
            let entry = signed_entry(
                &kc.world.state,
                body,
                &tokens[..need],
                None,
                CoSigner::Active,
            );
            (entry.body.entry_id(&P), entry.encode())
        })
        .collect();
    halves.sort();
    let second = halves.pop().expect("two").1;
    (halves.pop().expect("two").1, second)
}

#[test]
fn a_fork_proof_freezes_the_machine_and_goes_back_out_to_every_session() {
    const FORK_PROOF: u8 = 0x14;
    let kc = world(&["HUBS 2"]);
    let (first, second) = two_on_the_head(&kc);
    let (ha, hb) = (kc.hubs["ha"], kc.hubs["hb"]);
    let mut alpha = started(Role::Member, member(&kc, "alpha"), disk(&kc, None));
    let head = head_of(&alpha);
    alpha.session_up(ha, 1);
    alpha.session_up(hb, 2);
    alpha.sent.clear();
    let proof = |a: &[u8], b: &[u8]| Frame::ForkProof(a.to_vec(), b.to_vec()).encode().1;
    // The halves in the other order: malformed (control §8.1, draft 58), and nothing moves.
    let malformed = alpha.node.counts().malformed;
    alpha.frame(ha, 1, FORK_PROOF, &proof(&second, &first));
    assert_eq!(alpha.node.counts().malformed, malformed + 1);
    assert_eq!(alpha.node.counts().freezes, 0);
    assert!(alpha.sent.is_empty() && alpha.alarms.is_empty());
    // In order: both halves are on its head, so both are kept, neither is accepted, and
    // it freezes with its head where it was.
    alpha.frame(ha, 1, FORK_PROOF, &proof(&first, &second));
    assert_eq!(alpha.node.counts().freezes, 1);
    assert_eq!(head_of(&alpha), head, "its head did not move");
    assert_eq!(alpha.node.counts().entries_applied, 0);
    let log = alpha.node.machine().expect("running").log();
    assert_eq!(log.frozen(), Some(head.1));
    assert!(
        alpha.alarms.iter().any(|a| a.contains("fork")),
        "{:?}",
        alpha.alarms
    );
    // Frozen(true), once, beside the alarm (control §4.2 L253).
    assert_eq!(alpha.frozen, [true]);
    // The proof goes to every session, the one it came on too, the same two halves.
    let sent: Vec<(PeerId, Vec<u8>)> = alpha
        .sent
        .iter()
        .filter(|(_, ctype, _)| *ctype == FORK_PROOF)
        .map(|(to, _, body)| (*to, body.clone()))
        .collect();
    assert_eq!(
        sent,
        [(ha, proof(&first, &second)), (hb, proof(&first, &second))]
    );
    // The same proof again: both halves are held, nothing is verified and nothing sent.
    alpha.sent.clear();
    let held = alpha.node.counts().entries_held;
    alpha.frame(hb, 2, FORK_PROOF, &proof(&first, &second));
    assert_eq!(alpha.node.counts().entries_held, held + 2);
    assert!(alpha.sent.is_empty());
    assert_eq!(alpha.frozen, [true], "no change, nothing raised again");
    // A new session while frozen is given its HEAD (frozen) and the proof.
    let bravo = member(&kc, "bravo");
    alpha.session_up(bravo, 3);
    let types: Vec<u8> = alpha.sent.iter().map(|(_, ctype, _)| *ctype).collect();
    assert_eq!(types, [HEAD, FORK_PROOF]);
    assert!(matches!(
        Frame::decode(HEAD, &alpha.sent[0].2),
        Ok(Frame::Head { frozen: true, .. })
    ));
    // Frozen, it takes at most 64 ENTRY frames a second on a session.
    for _ in 0..70 {
        alpha.frame(ha, 1, ENTRY, &first);
    }
    assert_eq!(alpha.node.counts().frozen_limited, 6);
    alpha.tick(1);
    alpha.frame(ha, 1, ENTRY, &first);
    assert_eq!(alpha.node.counts().frozen_limited, 6);
    // And a higher epoch shown does not make it Behind: it asks by position for nothing.
    alpha.sent.clear();
    alpha.session_up_at(member(&kc, "charlie"), 4, head.0 + 9);
    assert_eq!(alpha.node.behind_of(), None);
    assert!(alpha.sent.iter().all(|(_, ctype, _)| *ctype != GET_ENTRIES));
    // It is saved frozen: a restart is frozen before anything arrives.
    alpha.crash();
    assert_eq!(
        alpha.node.machine().expect("running").log().frozen(),
        Some(head.1)
    );
}

/// CN180 (control draft 123, §4.2 "A freeze is saved"): a machine frozen by a
/// `FORK_PROOF` restarts from what it saved. It is frozen as it was, on the same head,
/// with the same log (the proof's two entries kept beside the chain, the carried
/// removals); it raises the fork alarm again; a new session is given its `HEAD`, which
/// says frozen, and the proof; and an ordinary entry that extends its head is still not
/// applied. Then (control draft 125, §4.2 L253, CN180 L1010) a re-root on that head that
/// passes §4.3 ends the freeze: `Frozen(false)`, once; and a restart after it raises
/// neither the alarm nor `Frozen(true)`.
/// Mutations caught: "the freeze is not saved with the log", "a machine that starts
/// frozen raises no alarm", "Frozen(true) never raised", "a start counted as frozen
/// before it", "Frozen(false) never raised".
#[test]
fn cn180_a_frozen_machine_that_restarts_is_frozen_as_it_was() {
    const FORK_PROOF: u8 = 0x14;
    let kc = world(&["HUBS 2"]);
    let (first, second) = two_on_the_head(&kc);
    let ha = kc.hubs["ha"];
    let mut alpha = started(Role::Member, member(&kc, "alpha"), disk(&kc, None));
    let head = head_of(&alpha);
    alpha.session_up(ha, 1);
    let proof = Frame::ForkProof(first.clone(), second.clone()).encode().1;
    alpha.frame(ha, 1, FORK_PROOF, &proof);
    assert_eq!(alpha.node.counts().freezes, 1);
    let saved = alpha.node.machine().expect("running").log().saved();
    assert_eq!(saved.frozen, Some(head.1), "it saves that it is frozen");
    assert_eq!(saved.kept.len(), 2, "and the proof's two entries");
    assert_eq!(alpha.frozen, [true]);
    // The process dies and starts again from the disk.
    alpha.alarms.clear();
    alpha.frozen.clear();
    alpha.crash();
    assert!(
        alpha.ready.is_some(),
        "it starts from what it saved: {:?}",
        alpha.alarms
    );
    assert_eq!(alpha.frozen, [true], "started frozen: Frozen(true), once");
    assert!(
        alpha.alarms.iter().any(|a| a.contains("fork")),
        "started frozen, it raises the fork alarm again: {:?}",
        alpha.alarms
    );
    let log = alpha.node.machine().expect("running").log();
    assert_eq!(log.frozen(), Some(head.1), "frozen as it was");
    assert!(
        log.saved() == saved,
        "the same chain, kept entries and carried removals"
    );
    assert_eq!(head_of(&alpha), head, "on the same head");
    // A new session is given its HEAD (frozen) and the proof, the same two halves.
    alpha.sent.clear();
    let bravo = member(&kc, "bravo");
    alpha.session_up(bravo, 3);
    let types: Vec<u8> = alpha.sent.iter().map(|(_, ctype, _)| *ctype).collect();
    assert_eq!(types, [HEAD, FORK_PROOF]);
    assert!(matches!(
        Frame::decode(HEAD, &alpha.sent[0].2),
        Ok(Frame::Head { frozen: true, .. })
    ));
    assert_eq!(
        alpha.sent[1].2, proof,
        "the proof it held before the restart"
    );
    // An ordinary entry that extends its head, valid in every step: not applied.
    alpha.frame(bravo, 3, ENTRY, &first);
    assert_eq!(alpha.node.counts().entries_applied, 0);
    assert_eq!(head_of(&alpha), head, "its head did not move");
    assert_eq!(
        alpha.node.machine().expect("running").log().frozen(),
        Some(head.1)
    );
    assert_eq!(alpha.frozen, [true], "nothing changed");
    // A re-root on that head, by two tokens: applied, the freeze ends, Frozen(false).
    let state = kc.world.state.clone();
    let reroot = reroot_on_head(&kc, &[Token::A, Token::B], &state, 1000);
    let reroot_id = reroot.body.entry_id(&P);
    alpha.frame(bravo, 3, ENTRY, &reroot.encode());
    let log = alpha.node.machine().expect("running").log();
    assert_eq!(log.last_reroot(), reroot_id, "the re-root is applied");
    assert_eq!(log.frozen(), None, "the freeze ended");
    assert_eq!(alpha.frozen, [true, false], "Frozen(false), once");
    // A restart after it: not frozen, and neither the alarm nor Frozen(true).
    alpha.alarms.clear();
    alpha.frozen.clear();
    alpha.crash();
    assert!(alpha.ready.is_some(), "{:?}", alpha.alarms);
    assert_eq!(alpha.node.machine().expect("running").log().frozen(), None);
    assert!(
        !alpha.alarms.iter().any(|a| a.contains("fork")),
        "no fork alarm after the re-root: {:?}",
        alpha.alarms
    );
    assert!(alpha.frozen.is_empty(), "{:?}", alpha.frozen);
}

/// The epoch of the last re-root (or entry 0) of the world's chain.
fn base_epoch_of(kc: &Kc) -> u64 {
    kc.world
        .chain
        .iter()
        .rev()
        .find(|e| {
            matches!(
                e.body.change(&P),
                Ok(Change::Birth(_) | Change::Reroot { .. })
            )
        })
        .map_or(0, |e| e.body.epoch)
}

/// A re-root on the world's last entry with `state`, approved by `tokens` (by key record,
/// as a re-root's approvals are) and co-signed by the active signer key, at `time`.
fn reroot_on_head(
    kc: &Kc,
    tokens: &[Token],
    state: &k5control::state::State,
    time: u64,
) -> k5control::entry::SignedEntry {
    use k5control::entry::{Approval, SignedEntry};
    let last = kc.world.chain.last().expect("a chain");
    let (change_type, bytes) = Change::Reroot {
        lower: false,
        time,
        base_epoch: base_epoch_of(kc),
        vetoes: Vec::new(),
        state: Box::new(state.clone()),
    }
    .encode();
    let body = Body {
        network_id: kc.world.chain[0].body.entry_id(&P),
        epoch: last.body.epoch + 1000,
        prev: last.body.entry_id(&P),
        change_type,
        change: bytes,
        state_hash: state.hash(&P),
    };
    let object = body.encode();
    let mut approvals: Vec<([u8; 34], [u8; 64])> = tokens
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
    entry.cosign = Some(hybrid_sign(
        &hybrid(0x24),
        b"k5r cosign",
        &entry.cosign_object(),
    ));
    entry
}

/// A held re-root ends a freeze at its hold's end (control §4.3, §4.2 L253): the
/// network's only hub, frozen by a fork proof from a file, holds a re-root by one token
/// (its base allows that, held 7 days); at the hold's end it is applied, the freeze
/// ends, and `Frozen(false)` is raised in that step, which is the clock's, not an
/// entry's arrival.
/// Mutation caught: "the hold's end not compared" (Frozen compared after the clock's
/// step only).
#[test]
fn a_held_reroot_ends_a_freeze_at_its_holds_end_and_says_so() {
    const FORK_PROOF: u8 = 0x14;
    const HOLD: u32 = 604_800;
    let mut kc = world(&["HUBS 1"]);
    // The base allows a re-root by one token, held 7 days: a two-token re-root says so.
    let mut state = kc.world.state.clone();
    state.policy.hold_one = HOLD;
    let allow = reroot_on_head(&kc, &[Token::A, Token::B], &state, 1000);
    kc.world.chain.push(allow);
    kc.world.state = state.clone();
    let (first, second) = two_on_the_head(&kc);
    let hub = kc.hubs["ha"];
    let mut only = started(Role::Hub, hub, disk(&kc, None));
    assert!(only.ready.is_some(), "{:?}", only.alarms);
    let proof = Frame::ForkProof(first, second).encode().1;
    let answer = import(
        &mut only,
        &[Message {
            ctype: FORK_PROOF,
            body: proof,
        }],
    );
    assert_eq!(
        answer,
        Answer::Done("1: a fork proof: the log is frozen until a re-root".into())
    );
    assert_eq!(only.frozen, [true]);
    let held = reroot_on_head(&kc, &[Token::A], &state, 2000);
    let held_id = held.body.entry_id(&P);
    let answer = import(&mut only, &[entry_message(&held.encode())]);
    assert!(
        matches!(&answer, Answer::Done(t) if t.contains("held")),
        "{answer:?}"
    );
    assert!(
        only.node
            .machine()
            .expect("running")
            .log()
            .frozen()
            .is_some()
    );
    assert_eq!(only.frozen, [true], "held: still frozen");
    // One second before the hold's end: still frozen. At it: applied, and Frozen(false).
    // The seconds pass on a running daemon: a longer gap between two ticks is a sleep
    // (the node's `SLEPT_SECS`), which a test asks for by name.
    only.tick(u64::from(HOLD) - 1);
    assert_eq!(only.frozen, [true]);
    only.tick(2);
    let log = only.node.machine().expect("running").log();
    assert_eq!(log.last_reroot(), held_id, "applied at its hold's end");
    assert_eq!(log.frozen(), None);
    assert_eq!(only.frozen, [true, false]);
}

// --------------------------------------------------------------------------------
// Slice 2e: files (control §5.1)
// --------------------------------------------------------------------------------

/// The node is given a file's messages, as the daemon gives them; returns its answer.
fn import(host: &mut Host, messages: &[Message]) -> Answer {
    host.answers.clear();
    host.give(Input::Imported { id: 77, messages });
    assert_eq!(host.answers.len(), 1, "answered in the same call");
    assert_eq!(host.answers[0].0, 77);
    host.answers[0].1.clone()
}

fn entry_message(bytes: &[u8]) -> Message {
    Message {
        ctype: ENTRY,
        body: bytes.to_vec(),
    }
}

#[test]
fn a_node_is_caught_up_from_a_file_alone_and_passes_on_what_it_applied() {
    let (mut net, kc, entries) = hub_ahead_of_alpha(5);
    let target = head_of(&net.hosts[0]);
    let alpha = &mut net.hosts[1];
    // A session with a peer that shows nothing: the file is all it learns from. (bravo,
    // a member a rule connects alpha with: a node takes no session with another.)
    let other = member(&kc, "bravo");
    alpha.session_up_at(other, 3, 0);
    alpha.sent.clear();
    // The file is read back from its bytes, as the daemon does.
    let messages: Vec<Message> = entries.iter().map(|e| entry_message(e)).collect();
    let bytes = file::write(&messages).expect("a file");
    let read = file::read(&bytes).expect("it reads");
    let answer = import(alpha, &read);
    assert_eq!(
        answer,
        Answer::Done("1: applied\n2: applied\n3: applied\n4: applied\n5: applied".into())
    );
    assert_eq!(head_of(alpha), target);
    // Not Behind, so what it applied is passed on, once, in order, when it is saved.
    let passed: Vec<&Vec<u8>> = alpha
        .sent
        .iter()
        .filter(|(peer, ctype, _)| *peer == other && *ctype == ENTRY)
        .map(|(_, _, body)| body)
        .collect();
    assert_eq!(passed, entries.iter().collect::<Vec<_>>());
    // It is on disk; and nothing was asked of anyone (a file has no peer).
    alpha.crash();
    assert_eq!(head_of(alpha), target);
    assert_eq!(alpha.node.counts().walk_asks, 0);
    // The same file again: it holds them all.
    let again = import(alpha, &read);
    assert!(
        matches!(&again, Answer::Done(text) if text.lines().all(|l| l.ends_with("held already")))
    );
}

#[test]
fn a_file_out_of_order_keeps_what_has_no_parent_and_applies_it_when_the_parent_comes() {
    let (mut net, _, entries) = hub_ahead_of_alpha(3);
    let target = head_of(&net.hosts[0]);
    let hub = net.hosts[0].me;
    let alpha = &mut net.hosts[1];
    alpha.session_up_at(hub, 1, 0);
    alpha.sent.clear();
    // The third, the first, the second.
    let messages = [
        entry_message(&entries[2]),
        entry_message(&entries[0]),
        entry_message(&entries[1]),
    ];
    let answer = import(alpha, &messages);
    assert_eq!(
        answer,
        Answer::Done(
            "1: kept in memory only: its parent is not held, import that first\n2: applied\n3: applied"
                .into()
        )
    );
    assert_eq!(
        head_of(alpha),
        target,
        "the third was applied with the second"
    );
    // Nobody was asked for a parent: the entry came from no peer.
    assert_eq!(alpha.node.counts().walk_asks, 0);
    assert!(!alpha.sent.iter().any(|(_, ctype, _)| *ctype == GET_ENTRIES));
}

#[test]
fn a_file_with_a_fork_proof_freezes_the_machine_and_the_proof_goes_out() {
    const FORK_PROOF: u8 = 0x14;
    let kc = world(&["HUBS 2"]);
    let (first, second) = two_on_the_head(&kc);
    let ha = kc.hubs["ha"];
    let mut alpha = started(Role::Member, member(&kc, "alpha"), disk(&kc, None));
    let head = head_of(&alpha);
    alpha.session_up(ha, 1);
    alpha.sent.clear();
    let (ctype, body) = Frame::ForkProof(first.clone(), second.clone()).encode();
    let answer = import(
        &mut alpha,
        &[Message {
            ctype,
            body: body.clone(),
        }],
    );
    assert_eq!(
        answer,
        Answer::Done("1: a fork proof: the log is frozen until a re-root".into())
    );
    assert_eq!(alpha.node.counts().freezes, 1);
    assert_eq!(head_of(&alpha), head);
    assert!(alpha.sent.contains(&(ha, FORK_PROOF, body)));
    // A message that is no frame of a file's kinds is said, and the rest is taken.
    let answer = import(
        &mut alpha,
        &[Message {
            ctype: HEAD,
            body: vec![0; 89],
        }],
    );
    assert_eq!(
        answer,
        Answer::Done("1: not taken from a file by this build".into())
    );
}

#[test]
fn an_entry_is_exported_as_a_file_that_another_node_imports() {
    let (mut net, _, entries) = hub_ahead_of_alpha(1);
    let target = head_of(&net.hosts[0]);
    let export = |host: &mut Host, kind: ExportKind, id: &[u8]| -> Answer {
        host.answers.clear();
        host.give(Input::Command {
            id: 5,
            cmd: Command::Export { kind, id },
        });
        host.answers[0].1.clone()
    };
    let Answer::File { bytes, .. } = export(&mut net.hosts[0], ExportKind::Entry, &target.1) else {
        panic!("a file");
    };
    let read = file::read(&bytes).expect("it reads");
    assert_eq!(read, [entry_message(&entries[0])]);
    assert_eq!(
        import(&mut net.hosts[1], &read),
        Answer::Done("1: applied".into())
    );
    assert_eq!(head_of(&net.hosts[1]), target);
    // One it does not hold, and an id of the wrong length: refused, in words.
    assert!(matches!(
        export(&mut net.hosts[0], ExportKind::Entry, &[9; 32]),
        Answer::Refused(_)
    ));
    assert!(matches!(
        export(&mut net.hosts[0], ExportKind::Entry, &[9; 31]),
        Answer::Refused(_)
    ));
}

/// A removal of `peer` and a lease change, both on the head: a fork, in ascending order
/// of `entry_id`.
fn a_removal_and_another_on_the_head(kc: &Kc, peer: PeerId) -> (Vec<u8>, Vec<u8>) {
    let last = kc.world.chain.last().expect("a chain");
    let mut leases = kc.world.state.leases;
    leases[0] += 1;
    let need = usize::from(kc.world.state.policy.routine_need);
    let tokens = [Token::C, Token::A, Token::B];
    let changes = [
        (Change::Remove(peer), &tokens[..1]),
        (Change::SetLeases(leases), &tokens[..need]),
    ];
    let mut halves: Vec<([u8; 32], Vec<u8>)> = changes
        .into_iter()
        .map(|(change, by)| {
            let after = apply(&P, &kc.world.state, &change).expect("the change applies");
            let (change_type, bytes) = change.encode();
            let body = Body {
                network_id: kc.world.chain[0].body.entry_id(&P),
                epoch: last.body.epoch + 1,
                prev: last.body.entry_id(&P),
                change_type,
                change: bytes,
                state_hash: after.hash(&P),
            };
            let entry = signed_entry(&kc.world.state, body, by, None, CoSigner::Active);
            (entry.body.entry_id(&P), entry.encode())
        })
        .collect();
    halves.sort();
    let second = halves.pop().expect("two").1;
    (halves.pop().expect("two").1, second)
}

/// The last `Policy` the node gave: its rules and its members, as counts.
fn policy_said(host: &Host) -> (usize, usize) {
    let line = host
        .trace
        .iter()
        .rev()
        .find(|t| t.starts_with("Policy"))
        .expect("a policy was said");
    let numbers: Vec<usize> = line
        .split(|c: char| !c.is_ascii_digit())
        .filter(|w| !w.is_empty())
        .map(|w| w.parse().expect("a count"))
        .collect();
    (numbers[0], numbers[1])
}

#[test]
fn a_member_a_branch_removes_is_not_in_the_policy_the_daemon_is_given() {
    // Policy §1: "Roles and `peer_id`s are read from the machine's working state"
    // (control §4.2: the state at its head, with every member that any valid entry it
    // holds on any branch removes treated as removed). Interface v2.9.
    const FORK_PROOF: u8 = 0x14;
    let kc = world(&["HUBS 2"]);
    let (bravo, ha) = (member(&kc, "bravo"), kc.hubs["ha"]);
    let (first, second) = a_removal_and_another_on_the_head(&kc, bravo);
    let mut alpha = started(Role::Member, member(&kc, "alpha"), disk(&kc, None));
    let head = head_of(&alpha);
    let (rules, members) = policy_said(&alpha);
    assert_eq!(
        members,
        kc.world.state.members.len(),
        "every member of the head's state, while nothing is carried"
    );
    alpha.session_up(ha, 1);
    let said = alpha
        .trace
        .iter()
        .filter(|t| t.starts_with("Policy"))
        .count();
    let proof = Frame::ForkProof(first, second).encode().1;
    alpha.frame(ha, 1, FORK_PROOF, &proof);
    // Frozen, its head where it was: the removal is kept beside its chain, and the
    // member it removes is on the carried-removal list.
    assert_eq!(alpha.node.counts().freezes, 1);
    assert_eq!(head_of(&alpha), head);
    let log = alpha.node.machine().expect("running").log();
    assert!(log.carried_removals().contains(&bravo));
    assert!(
        log.state().members.iter().any(|m| m.peer_id == bravo),
        "the state at its head still lists it"
    );
    // The policy is said again, without that member; the rules are those of its head.
    assert_eq!(
        alpha
            .trace
            .iter()
            .filter(|t| t.starts_with("Policy"))
            .count(),
        said + 1,
        "said again, once"
    );
    assert_eq!(policy_said(&alpha), (rules, members - 1));
}
