//! Which control frames each kind of session may carry (`k5p::ctypes`): every row of the
//! table, and for each kind of session what it must refuse.

use k5p::ctypes::*;

fn carried(carrier: Carrier, with_hub: bool) -> Vec<u8> {
    (0..=255u8)
        .filter(|c| allowed(carrier, with_hub, false, Direction::In, *c))
        .collect()
}

fn range(a: u8, b: u8) -> Vec<u8> {
    (a..=b).collect()
}

/// The frames the control spec marks as allowed on a restricted or control-only
/// session, PASS apart.
fn catch_up() -> Vec<u8> {
    vec![
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x1A, 0x25, 0x26, 0x27, 0x2B,
    ]
}

/// The invite frames control §8.1 marks "R/C no": INVITE_RESULT, INVITE_SIGN,
/// INVITE_SIGNED and INVITE_END.
fn invite_frames() -> [u8; 4] {
    [0x28, 0x29, 0x2A, 0x2C]
}

fn sorted(mut v: Vec<u8>) -> Vec<u8> {
    v.sort_unstable();
    v
}

#[test]
fn a_restricted_session_carries_pair_key_and_catch_up_frames_and_no_more() {
    let want = sorted([range(0x01, 0x06), catch_up()].concat());
    assert_eq!(carried(Carrier::Restricted, false), want);
    // With a hub, the candidate list as well (it must learn where to send).
    let want = sorted([range(0x01, 0x06), catch_up(), vec![0x30, 0x31]].concat());
    assert_eq!(carried(Carrier::Restricted, true), want);
    // Each of these is refused: a pass, a submission, an invite, the issuer's join
    // frames, the joiner's frames, a report, a relay request, and the invite's result,
    // co-signature and withdrawal.
    for ctype in [
        0x16u8, 0x17, 0x18, 0x19, 0x1B, 0x1E, 0x1F, 0x20, 0x24, 0x33, 0x38, 0x3C, 0x28, 0x29, 0x2A,
        0x2C,
    ] {
        for with_hub in [false, true] {
            for direction in [Direction::In, Direction::Out] {
                assert!(
                    !allowed(Carrier::Restricted, with_hub, with_hub, direction, ctype),
                    "{ctype:#04x}"
                );
            }
        }
    }
    // Two members on a restricted session exchange no candidate lists.
    assert!(!allowed(
        Carrier::Restricted,
        false,
        false,
        Direction::Out,
        0x30
    ));
    assert!(!allowed(
        Carrier::Restricted,
        false,
        false,
        Direction::In,
        0x31
    ));
}

#[test]
fn a_control_only_session_carries_the_same_and_a_pass() {
    let want = sorted([range(0x01, 0x06), catch_up(), vec![0x16]].concat());
    assert_eq!(carried(Carrier::ControlOnly, false), want);
    let want = sorted([range(0x01, 0x06), catch_up(), vec![0x16, 0x30, 0x31]].concat());
    assert_eq!(carried(Carrier::ControlOnly, true), want);
    for ctype in [0x17u8, 0x19, 0x1B, 0x20, 0x33, 0x38, 0x28, 0x29, 0x2A, 0x2C] {
        assert!(
            !allowed(Carrier::ControlOnly, true, false, Direction::In, ctype),
            "{ctype:#04x}"
        );
    }
}

/// Every `ctype` a join session carries from the joiner to the hub, and from the hub
/// to the joiner, judged at both ends: what the sender may send must be what the
/// receiver takes.
fn join_carried(carrier: Carrier) -> (Vec<u8>, Vec<u8>) {
    let way = |i_am_hub: bool, direction: Direction| -> Vec<u8> {
        (0..=255u8)
            .filter(|c| allowed(carrier, true, i_am_hub, direction, *c))
            .collect()
    };
    let (up, down) = (way(false, Direction::Out), way(true, Direction::Out));
    assert_eq!(
        way(true, Direction::In),
        up,
        "{carrier:?}: the hub takes what a joiner sends"
    );
    assert_eq!(
        way(false, Direction::In),
        down,
        "{carrier:?}: the joiner takes what a hub sends"
    );
    (up, down)
}

#[test]
fn a_join_session_carries_the_joiners_frames_the_candidate_list_and_the_roster_after_j_done() {
    // K5P §4.9 (draft 61; row N62). A join session is always with a hub. Before J_DONE:
    // from the joiner J_HELLO and J_REVEAL; from the hub J_NONCE, J_DONE and J_REFUSED;
    // CAND and CAND_ACK either way. Nothing else, and none of these the other way.
    assert_eq!(
        join_carried(Carrier::Join),
        (
            vec![0x20, 0x22, 0x30, 0x31],
            vec![0x21, 0x23, 0x24, 0x30, 0x31]
        )
    );
    // After J_DONE, also: GET_ENTRIES from the joiner; ENTRY, HEARTBEAT and ENTRY_BIG
    // from the hub; GET_PART/ENTRY_PART either way.
    assert_eq!(
        join_carried(Carrier::JoinDone),
        (
            vec![0x11, 0x20, 0x22, 0x27, 0x30, 0x31],
            vec![0x12, 0x13, 0x21, 0x23, 0x24, 0x26, 0x27, 0x30, 0x31]
        )
    );
    // "A joiner to which no J_DONE was delivered takes no 0x12", and a hub that has
    // sent none takes no 0x11.
    assert!(!allowed(Carrier::Join, true, false, Direction::In, 0x12));
    assert!(!allowed(Carrier::Join, true, true, Direction::In, 0x11));
    // After it: a hub asks a joiner for no entries, and a joiner pushes none at a hub.
    assert!(!allowed(
        Carrier::JoinDone,
        true,
        true,
        Direction::Out,
        0x11
    ));
    assert!(!allowed(Carrier::JoinDone, true, true, Direction::In, 0x12));
    assert!(!allowed(Carrier::JoinDone, true, true, Direction::In, 0x13));
    assert!(!allowed(Carrier::JoinDone, true, true, Direction::In, 0x26));
    // Nothing else: no pair-key frame, no HEAD, no notice, no pass, no objection, none of
    // the issuer's frames, no GET_HELD and no HELD_END, none of the invite's frames, no
    // report, no relay request.
    for ctype in [
        0x01u8, 0x05, 0x10, 0x14, 0x15, 0x16, 0x17, 0x1A, 0x1B, 0x25, 0x2B, 0x28, 0x29, 0x2A, 0x2C,
        0x33, 0x38,
    ] {
        for direction in [Direction::In, Direction::Out] {
            for carrier in [Carrier::Join, Carrier::JoinDone] {
                for i_am_hub in [false, true] {
                    assert!(
                        !allowed(carrier, true, i_am_hub, direction, ctype),
                        "{ctype:#04x} on {carrier:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn a_normal_session_carries_everything_defined_but_the_joiners_frames() {
    let all: Vec<u8> = (0..=255u8).filter(|c| is_defined(*c)).collect();
    let members: Vec<u8> = all
        .iter()
        .copied()
        .filter(|c| !(0x20..=0x24).contains(c) && !(0x38..=0x3C).contains(c))
        .collect();
    assert_eq!(carried(Carrier::Normal, false), members);
    // Relay frames travel only between a peer and a hub.
    let with_hub: Vec<u8> = all
        .iter()
        .copied()
        .filter(|c| !(0x20..=0x24).contains(c))
        .collect();
    assert_eq!(carried(Carrier::Normal, true), with_hub);
    assert!(
        !allowed(Carrier::Normal, false, false, Direction::In, 0x39),
        "a grant from a member"
    );
}

#[test]
fn the_suspended_members_door_takes_five_frames_in_and_sends_eight() {
    let hub_accepts: Vec<u8> = (0..=255u8)
        .filter(|c| allowed(Carrier::SuspendedDoor, true, true, Direction::In, *c))
        .collect();
    assert_eq!(
        hub_accepts,
        vec![0x15, 0x1A, 0x25, 0x27, 0x30],
        "SUSPENSION, OBJECTION, GET_HELD, GET_PART, CAND"
    );
    let hub_sends: Vec<u8> = (0..=255u8)
        .filter(|c| allowed(Carrier::SuspendedDoor, true, true, Direction::Out, *c))
        .collect();
    assert_eq!(
        hub_sends,
        vec![0x10, 0x12, 0x15, 0x1A, 0x26, 0x27, 0x2B, 0x31],
        "HEAD, ENTRY, the notice, OBJECTION, ENTRY_BIG, ENTRY_PART, HELD_END, CAND_ACK"
    );
    // The suspended member sees the same door from the other side.
    let member_sends: Vec<u8> = (0..=255u8)
        .filter(|c| allowed(Carrier::SuspendedDoor, true, false, Direction::Out, *c))
        .collect();
    let member_accepts: Vec<u8> = (0..=255u8)
        .filter(|c| allowed(Carrier::SuspendedDoor, true, false, Direction::In, *c))
        .collect();
    // Mirrored, with one frame more (K5P §2, draft 72): the member's end also sends a
    // request for entries, which no hub's end of the door takes.
    assert_eq!(member_sends, vec![0x11, 0x15, 0x1A, 0x25, 0x27, 0x30]);
    assert_eq!(
        member_sends
            .iter()
            .copied()
            .filter(|c| *c != 0x11)
            .collect::<Vec<u8>>(),
        hub_accepts
    );
    assert_eq!(member_accepts, hub_sends);
    assert!(!allowed(
        Carrier::SuspendedDoor,
        true,
        true,
        Direction::Out,
        0x11
    ));
    assert!(!allowed(
        Carrier::SuspendedDoor,
        true,
        false,
        Direction::In,
        0x11
    ));
    // Refused at the hub: pair-key frames, a pass, a heartbeat, entries asked for, an
    // acknowledgement of a list (a hub sends none), a relay request, a HELD_END (the hub
    // sends those), and the invite's frames.
    for ctype in [
        0x01u8, 0x03, 0x05, 0x10, 0x11, 0x12, 0x13, 0x16, 0x17, 0x26, 0x31, 0x38, 0x2B, 0x28, 0x29,
        0x2A, 0x2C,
    ] {
        assert!(
            !allowed(Carrier::SuspendedDoor, true, true, Direction::In, ctype),
            "{ctype:#04x}"
        );
    }
}

#[test]
fn an_undefined_ctype_travels_nowhere() {
    let undefined = [
        0x00u8, 0x07, 0x0F, 0x2D, 0x2F, 0x32, 0x34, 0x37, 0x3D, 0x3F, 0x40, 0x4F, 0x50, 0xFF,
    ];
    for ctype in undefined {
        assert!(!is_defined(ctype), "{ctype:#04x}");
        assert!(describe(ctype).is_none());
        for carrier in [
            Carrier::Normal,
            Carrier::Restricted,
            Carrier::ControlOnly,
            Carrier::Join,
            Carrier::JoinDone,
            Carrier::SuspendedDoor,
        ] {
            for direction in [Direction::In, Direction::Out] {
                assert!(
                    !allowed(carrier, true, true, direction, ctype),
                    "{ctype:#04x} on {carrier:?}"
                );
            }
        }
    }
    // Every defined one has a name and says where its rule is written.
    for ctype in (0..=255u8).filter(|c| is_defined(*c)) {
        let (name, cite) = describe(ctype).expect("described");
        assert!(!name.is_empty() && cite.contains('§'), "{ctype:#04x}");
    }
    assert_eq!(
        (0..=255u8).filter(|c| is_defined(*c)).count(),
        6 + 16 + 5 + 3 + 5 + 2 + 1 + 5
    );
}

#[test]
fn the_invite_frames_travel_on_a_normal_session_only_and_held_end_where_get_held_does() {
    for ctype in invite_frames() {
        for with_hub in [false, true] {
            for direction in [Direction::In, Direction::Out] {
                assert!(
                    allowed(Carrier::Normal, with_hub, with_hub, direction, ctype),
                    "{ctype:#04x}"
                );
                for carrier in [Carrier::Restricted, Carrier::ControlOnly, Carrier::Join] {
                    assert!(
                        !allowed(carrier, with_hub, with_hub, direction, ctype),
                        "{ctype:#04x} on {carrier:?}"
                    );
                }
                for i_am_hub in [false, true] {
                    assert!(
                        !allowed(Carrier::SuspendedDoor, true, i_am_hub, direction, ctype),
                        "{ctype:#04x} at the door"
                    );
                }
            }
        }
    }
    let names: Vec<&str> = [0x28u8, 0x29, 0x2A, 0x2B, 0x2C]
        .iter()
        .map(|c| describe(*c).expect("defined").0)
        .collect();
    assert_eq!(
        names,
        [
            "INVITE_RESULT",
            "INVITE_SIGN",
            "INVITE_SIGNED",
            "HELD_END",
            "INVITE_END"
        ]
    );
    // HELD_END: on every session but a join session, and at the door from the hub only.
    for direction in [Direction::In, Direction::Out] {
        for carrier in [Carrier::Normal, Carrier::Restricted, Carrier::ControlOnly] {
            assert!(
                allowed(carrier, false, false, direction, 0x2B),
                "{carrier:?}"
            );
        }
        assert!(!allowed(Carrier::Join, true, true, direction, 0x2B));
    }
    assert!(allowed(
        Carrier::SuspendedDoor,
        true,
        true,
        Direction::Out,
        0x2B
    ));
    assert!(!allowed(
        Carrier::SuspendedDoor,
        true,
        true,
        Direction::In,
        0x2B
    ));
    assert!(allowed(
        Carrier::SuspendedDoor,
        true,
        false,
        Direction::In,
        0x2B
    ));
    assert!(!allowed(
        Carrier::SuspendedDoor,
        true,
        false,
        Direction::Out,
        0x2B
    ));
}

/// `tests/spec-ctypes.txt`, which `tests/spec_ctypes.py` writes from the spec files:
/// (value, name, places).
fn spec_ctypes() -> Vec<(u8, String, Vec<String>)> {
    let dir = env!("CARGO_MANIFEST_DIR");
    let path = format!("{dir}/tests/spec-ctypes.txt");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields.len(), 3, "{line:?}");
        let value = fields[0]
            .strip_prefix("0x")
            .and_then(|h| u8::from_str_radix(h, 16).ok())
            .unwrap_or_else(|| panic!("{line:?}"));
        let places = fields[2].split("; ").map(str::to_owned).collect();
        out.push((value, fields[1].to_owned(), places));
    }
    out
}

#[test]
fn the_list_of_ctypes_is_what_the_spec_files_define_now() {
    // The list is checked in; the script writes it again from spec/ and fails on any
    // difference, so a frame a later draft adds fails here until the list is renewed.
    let dir = env!("CARGO_MANIFEST_DIR");
    let script = format!("{dir}/tests/spec_ctypes.py");
    let run = std::process::Command::new("python3")
        .arg("-I")
        .arg(&script)
        .arg("--check")
        .output()
        .unwrap_or_else(|e| panic!("python3 is needed to run {script}: {e}"));
    assert!(
        run.status.success(),
        "{script} --check failed:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn every_ctype_the_specs_define_has_a_row_and_every_row_a_spec_line() {
    let listed = spec_ctypes();
    assert!(listed.len() > 40, "the list was read: {}", listed.len());
    let in_list: Vec<u8> = listed.iter().map(|(v, _, _)| *v).collect();
    let in_table: Vec<u8> = (0..=255u8).filter(|c| is_defined(*c)).collect();
    let missing: Vec<String> = listed
        .iter()
        .filter(|(v, _, _)| !is_defined(*v))
        .map(|(v, name, places)| format!("{v:#04x} {name} ({})", places.join("; ")))
        .collect();
    assert!(
        missing.is_empty(),
        "defined in the specs, no row: {missing:?}"
    );
    let unlisted: Vec<String> = in_table
        .iter()
        .filter(|c| !in_list.contains(c))
        .map(|c| format!("{c:#04x} {:?}", describe(*c)))
        .collect();
    assert!(unlisted.is_empty(), "a row no spec defines: {unlisted:?}");
    // Each row's citation names a place that defines the frame.
    for (value, name, places) in &listed {
        let (_, cite) = describe(*value).expect("defined");
        assert!(
            places.iter().any(|p| cite.contains(p.as_str())),
            "{value:#04x} {name}: the row cites {cite:?}, the specs define it in {places:?}"
        );
    }
}
