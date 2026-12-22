//! `admit` (§6.3 rules 4 to 6, §6.4): the spec's table of lease states, row by row, on
//! the pure function; the list of what changed; and a machine's own `admit`, from its
//! state, its clock and the notices it holds.

mod judge;

use judge::{P, Token, World, hybrid, hybrid_sign};
use k5control::objects::{Heartbeat, Notice};
use k5roster::admit::{Admit, Facts, Listed, PathKind, admit, changes, pair_lease};
use k5roster::reroot::Machine;

/// An ordinary member whose leases both hold, at a machine that is not a hub.
const FRESH: Facts = Facts {
    listed: Some(Listed::Member(2)),
    removed: false,
    suspended: false,
    passed: false,
    i_am_hub: false,
    direct_lease: true,
    relayed_lease: true,
};

const BOTH: Admit = Admit::Yes {
    direct: true,
    relayed: true,
};

#[test]
fn the_lease_states_of_section_6_4_row_by_row() {
    // "NoHeartbeat (after start): control-only": no lease holds until a heartbeat is
    // accepted (§6.3 rule 4); the session is still made (rule 5).
    let no_heartbeat = Facts {
        direct_lease: false,
        relayed_lease: false,
        ..FRESH
    };
    assert_eq!(
        admit(&no_heartbeat),
        Admit::Yes {
            direct: false,
            relayed: false
        }
    );
    assert!(admit(&no_heartbeat).session());
    // "NoHeartbeat | H accepted and the lease holds | Fresh".
    assert_eq!(admit(&FRESH), BOTH);
    // "Fresh | the lease stops holding | Expired: control-only on that kind of path":
    // the direct lease (a role's) can be out while the relayed one (7 days) holds.
    let expired_direct = Facts {
        direct_lease: false,
        ..FRESH
    };
    let a = admit(&expired_direct);
    assert_eq!(
        a,
        Admit::Yes {
            direct: false,
            relayed: true
        }
    );
    assert!(!a.data_on(PathKind::Direct) && a.data_on(PathKind::Relayed));
    // "Expired, NoHeartbeat | a valid pass for X | Passed: data moves again": §10, on
    // direct paths; the relayed lease is as it was.
    for relayed_lease in [false, true] {
        let passed = Facts {
            direct_lease: false,
            relayed_lease,
            passed: true,
            ..FRESH
        };
        assert_eq!(
            admit(&passed),
            Admit::Yes {
                direct: true,
                relayed: relayed_lease
            }
        );
    }
    // "Passed | the pass ends | Expired" and "Passed | H accepted and the lease holds |
    // Fresh" are the rows above with `passed` false again.
    // "any | X removed or suspended | gone: ... admit no": on every path at once,
    // whatever the leases and whatever pass it holds.
    for gone in [
        Facts {
            removed: true,
            ..FRESH
        },
        Facts {
            suspended: true,
            ..FRESH
        },
        Facts {
            removed: true,
            passed: true,
            ..FRESH
        },
        Facts {
            suspended: true,
            passed: true,
            ..FRESH
        },
        Facts {
            listed: None,
            ..FRESH
        },
    ] {
        assert_eq!(admit(&gone), Admit::No, "{gone:?}");
        assert!(!admit(&gone).session());
    }
}

#[test]
fn the_door_is_at_hubs_only_and_never_for_a_removed_machine() {
    // §7: "One door stays open, at hubs only. A hub answers a handshake from a suspended
    // member (not a removed one) with a control-only session."
    let suspended_at_hub = Facts {
        suspended: true,
        i_am_hub: true,
        ..FRESH
    };
    assert_eq!(admit(&suspended_at_hub), Admit::Door);
    assert!(admit(&suspended_at_hub).session());
    assert!(!admit(&suspended_at_hub).data_on(PathKind::Direct));
    assert!(!admit(&suspended_at_hub).data_on(PathKind::Relayed));
    assert_eq!(
        admit(&Facts {
            removed: true,
            ..suspended_at_hub
        }),
        Admit::No
    );
}

#[test]
fn a_hubs_own_session_is_never_leased() {
    // §6.3 rule 6, at both ends: a member's session with a hub, and a hub's with a
    // member, whatever the leases say (a machine that restarted must reach a hub to get
    // its first heartbeat).
    let no_lease = Facts {
        direct_lease: false,
        relayed_lease: false,
        ..FRESH
    };
    assert_eq!(
        admit(&Facts {
            listed: Some(Listed::Hub),
            ..no_lease
        }),
        BOTH
    );
    assert_eq!(
        admit(&Facts {
            i_am_hub: true,
            ..no_lease
        }),
        BOTH
    );
    // A hub that is removed is gone like anyone.
    assert_eq!(
        admit(&Facts {
            listed: Some(Listed::Hub),
            removed: true,
            ..no_lease
        }),
        Admit::No
    );
}

#[test]
fn only_what_changed_is_listed() {
    let (a, b, c, d) = ([1u8; 16], [2u8; 16], [3u8; 16], [4u8; 16]);
    let control_only = Admit::Yes {
        direct: false,
        relayed: false,
    };
    let before = [(a, BOTH), (b, BOTH), (c, control_only)];
    // a is as it was; b's leases ran out; c is no longer listed; d is new.
    let after = [(a, BOTH), (b, control_only), (d, BOTH)];
    assert_eq!(
        changes(&before, &after),
        [(b, control_only), (c, Admit::No), (d, BOTH)]
    );
    assert!(changes(&after, &after).is_empty());
    // A peer that was already `No` and is no longer listed is no change.
    assert!(changes(&[(a, Admit::No)], &[]).is_empty());
}

/// A heartbeat of the active signer key on the machine's head.
fn heartbeat(machine: &Machine, issued: u64) -> Vec<u8> {
    let mut beat = Heartbeat {
        network_id: machine.log().network_id(),
        signer_gen: machine.log().state().signer_gen,
        issued,
        epoch: machine.log().head_epoch(),
        head: machine.log().head(),
        sig: Box::new([0; 3373]),
    };
    beat.sig = hybrid_sign(&hybrid(0x24), b"k5r heartbeat", &beat.signed_part());
    beat.encode()
}

/// A suspension notice against `peer`, approved by tokA and tokB.
fn notice(machine: &Machine, peer: [u8; 16]) -> Vec<u8> {
    let mut notice = Notice {
        network_id: machine.log().network_id(),
        notice_id: [0x77; 8],
        peer_id: peer,
        epoch: machine.log().last_reroot_epoch(),
        approvals: Vec::new(),
    };
    let object = notice.signed_part();
    notice.approvals = [Token::A, Token::B]
        .iter()
        .map(|t| (t.record(), t.sign(b"k5r suspend", &object)))
        .collect();
    notice.approvals.sort();
    notice.encode()
}

#[test]
fn a_machine_admits_from_its_state_its_clock_and_its_notices() {
    let world = World::new();
    let mut m = Machine::start(&P, world.chain.clone(), None).expect("a machine");
    let state = m.log().state().clone();
    // This machine is one its state does not list as a member: it "uses `lease(role of
    // X)` alone" (§6.3 rule 4).
    let me = [0xE1; 16];
    assert!(state.members.iter().all(|x| x.peer_id != me));
    let alpha = world.id_in(&state, "alpha");
    let bravo = world.id_in(&state, "bravo");
    let role = state
        .members
        .iter()
        .find(|x| x.peer_id == alpha)
        .expect("alpha")
        .role;
    let direct = u64::from(state.leases[usize::from(role) - 1]);
    let relayed = u64::from(state.leases[5]);
    assert!(
        direct < relayed,
        "the case needs the direct lease to end first"
    );
    let control_only = Admit::Yes {
        direct: false,
        relayed: false,
    };
    // After a start, before any heartbeat: a session, and no data on either kind.
    assert_eq!(m.admit(&me, &alpha), control_only);
    // Someone its state does not list.
    assert_eq!(m.admit(&me, &[0xEE; 16]), Admit::No);
    // A hub's own session is never leased.
    for hub in &state.hubs {
        assert_eq!(m.admit(&me, &hub.peer_id), BOTH);
    }
    // A heartbeat is accepted: both leases hold.
    let did = m.give_heartbeat(&heartbeat(&m, 5_000));
    assert_eq!(m.admit(&me, &alpha), BOTH, "after the heartbeat: {did:?}");
    let before = m.admissions(&me);
    assert!(before.contains(&(alpha, BOTH)));
    // Exactly the direct lease later it still holds; one second more and it is out,
    // and the relayed lease is not.
    m.tick(direct);
    assert_eq!(m.admit(&me, &alpha), BOTH);
    m.tick(1);
    let direct_out = Admit::Yes {
        direct: false,
        relayed: true,
    };
    assert_eq!(m.admit(&me, &alpha), direct_out);
    assert!(changes(&before, &m.admissions(&me)).contains(&(alpha, direct_out)));
    // A second heartbeat brings it back.
    m.give_heartbeat(&heartbeat(&m, 5_000 + direct + 1));
    assert_eq!(m.admit(&me, &alpha), BOTH);
    // Past the relayed lease too.
    m.tick(relayed + 1);
    assert_eq!(m.admit(&me, &alpha), control_only);
    // A suspension: no session at an ordinary machine, the door at a hub.
    let did = m.give_notice(&P, &notice(&m, bravo), None);
    assert_eq!(m.admit(&me, &bravo), Admit::No, "suspended: {did:?}");
    let mut hub = Machine::start(&P, world.chain.clone(), Some([0xAA; 16])).expect("a hub");
    // A hub's sessions are not leased, with no heartbeat at all.
    assert_eq!(hub.admit(&[0xAA; 16], &alpha), BOTH);
    let did = hub.give_notice(&P, &notice(&hub, bravo), None);
    assert_eq!(
        hub.admit(&[0xAA; 16], &bravo),
        Admit::Door,
        "suspended at a hub: {did:?}"
    );
    assert_eq!(hub.admit(&[0xAA; 16], &alpha), BOTH);
}

/// §6.3 rule 4 (draft 108), on the function: "the smaller of `lease(role of X)` and
/// `lease(the machine's own role)`".
#[test]
fn the_pairs_lease_is_the_smaller_of_the_two_roles() {
    // The values a network is born with (§3.5).
    let born = [86_400, 86_400, 86_400, 900, 86_400, 604_800];
    // A member of role 4 and one of role 1: 900 at both ends.
    assert_eq!(pair_lease(&born, 1, Some(4)), Some(900));
    assert_eq!(pair_lease(&born, 4, Some(1)), Some(900));
    // Two of role 1; two of role 4.
    assert_eq!(pair_lease(&born, 1, Some(1)), Some(86_400));
    assert_eq!(pair_lease(&born, 4, Some(4)), Some(900));
    // Every pair of roles gets one number, whichever end asks.
    let all = [100, 200, 300, 400, 500, 604_800];
    for a in 1..=5u8 {
        for b in 1..=5u8 {
            let want = all[usize::from(a) - 1].min(all[usize::from(b) - 1]);
            assert_eq!(pair_lease(&all, a, Some(b)), Some(want), "{a} and {b}");
            assert_eq!(pair_lease(&all, b, Some(a)), Some(want), "{b} and {a}");
        }
    }
    // The relayed-path value, the sixth, is never a role's.
    assert_eq!(pair_lease(&all, 6, Some(1)), None);
    assert_eq!(pair_lease(&all, 0, Some(1)), None);
    // A machine its state does not list as a member "uses `lease(role of X)` alone".
    assert_eq!(pair_lease(&all, 5, None), Some(500));
    assert_eq!(pair_lease(&all, 1, None), Some(100));
}

/// CN173, at a machine: the world's charlie is of role 4 (900 seconds) and its alpha
/// and bravo of roles 1 and 2 (86,400 each). "At `A` the direct lease for `B` holds
/// while `est − top ≤ 900` and is out at 901, exactly as `B`'s for `A` is."
#[test]
fn cn173_both_ends_of_a_pair_lose_the_direct_lease_together() {
    let world = World::new();
    let state = Machine::start(&P, world.chain.clone(), None)
        .expect("a machine")
        .log()
        .state()
        .clone();
    let (alpha, bravo, charlie) = (
        world.id_in(&state, "alpha"),
        world.id_in(&state, "bravo"),
        world.id_in(&state, "charlie"),
    );
    let role = |id: [u8; 16]| {
        state
            .members
            .iter()
            .find(|x| x.peer_id == id)
            .expect("a member")
            .role
    };
    assert_eq!((role(alpha), role(bravo), role(charlie)), (1, 2, 4));
    assert_eq!(state.leases, [86_400, 86_400, 86_400, 900, 86_400, 604_800]);
    let direct_out = Admit::Yes {
        direct: false,
        relayed: true,
    };
    let control_only = Admit::Yes {
        direct: false,
        relayed: false,
    };
    // One machine, asked as each member in turn: the clock is one, so "clocks that
    // agree" is exact.
    let mut m = Machine::start(&P, world.chain.clone(), None).expect("a machine");
    m.give_heartbeat(&heartbeat(&m, 5_000));
    // (a) charlie (role 4) and alpha (role 1).
    m.tick(900);
    assert_eq!(
        m.admit(&charlie, &alpha),
        BOTH,
        "at 900, charlie's for alpha"
    );
    assert_eq!(
        m.admit(&alpha, &charlie),
        BOTH,
        "at 900, alpha's for charlie"
    );
    m.tick(1);
    assert_eq!(
        m.admit(&charlie, &alpha),
        direct_out,
        "at 901 charlie's lease for alpha is out: alpha's 86,400 keeps nothing open"
    );
    assert_eq!(m.admit(&alpha, &charlie), direct_out, "exactly as alpha's");
    // (b) alpha and bravo, of roles 1 and 2: to 86,400.
    assert_eq!(m.admit(&alpha, &bravo), BOTH);
    assert_eq!(m.admit(&bravo, &alpha), BOTH);
    // (c) a member and a hub: no lease at either end, at any `est`.
    let hub = state.hubs[0].peer_id;
    assert_eq!(m.admit(&charlie, &hub), BOTH);
    m.tick(86_400 - 901);
    assert_eq!(m.admit(&alpha, &bravo), BOTH, "at 86,400");
    assert_eq!(m.admit(&bravo, &alpha), BOTH, "at 86,400");
    m.tick(1);
    assert_eq!(m.admit(&alpha, &bravo), direct_out, "at 86,401");
    assert_eq!(m.admit(&bravo, &alpha), direct_out, "at 86,401");
    assert_eq!(m.admit(&charlie, &alpha), direct_out);
    // Both relayed leases hold to 604,800; from 604,801 each session is control-only.
    m.tick(604_800 - 86_401);
    assert_eq!(m.admit(&charlie, &alpha), direct_out, "at 604,800");
    m.tick(1);
    assert_eq!(m.admit(&charlie, &alpha), control_only, "at 604,801");
    assert_eq!(m.admit(&alpha, &charlie), control_only, "at 604,801");
    assert_eq!(
        m.admit(&charlie, &hub),
        BOTH,
        "a hub's session is never leased"
    );
}
