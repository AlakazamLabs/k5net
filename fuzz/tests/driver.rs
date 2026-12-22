//! The driver must be able to fail: each of its oracles is shown a target that breaks
//! it. Without these a clean run would say nothing.

use std::time::Duration;

use k5p_fuzz::mutate::Shape;
use k5p_fuzz::{Target, alloc, driver};

#[global_allocator]
static ALLOCATOR: alloc::Counting = alloc::Counting;

const SHAPE: Shape = Shape {
    fields: &[(0, 1), (1, 1), (2, 2)],
    lengths: &[4, 8, 0],
    max_len: 64,
};

fn toy(run: fn(&[u8]), max_alloc: usize) -> Target {
    Target {
        name: "toy",
        what: "a target that is wrong on purpose",
        run,
        seeds: || vec![vec![0u8; 8]],
        shape: SHAPE,
        max_alloc,
    }
}

#[test]
fn a_planted_panic_is_found_and_its_input_replays() {
    let target = toy(
        |d| assert!(!(d.len() >= 2 && d[0] == 0x80 && d[1] != 0), "planted"),
        0,
    );
    let report = driver::fuzz(&target, 7, Duration::from_secs(20));
    let (why, input) = report
        .failure
        .expect("the planted panic is found within 20 s");
    assert!(why.contains("planted"), "{why}");
    assert!(input.len() >= 2 && input[0] == 0x80 && input[1] != 0);
    // The reported input is the failing input.
    assert!(driver::run_one(&target, &input).is_err());
    assert!(driver::run_one(&target, &[0u8; 8]).is_ok());
}

#[test]
fn an_allocation_past_the_bound_fails_and_one_within_it_passes() {
    let greedy: fn(&[u8]) = |d| {
        let v = vec![0u8; 100_000 + d.len()];
        std::hint::black_box(&v);
    };
    assert!(
        driver::run_one(&toy(greedy, 1_000), &[1, 2, 3])
            .expect_err("100 kB against a bound of 1 kB")
            .contains("allocated")
    );
    assert!(driver::run_one(&toy(greedy, 1_000_000), &[1, 2, 3]).is_ok());
    // A target that allocates nothing passes a bound of zero.
    assert!(
        driver::run_one(
            &toy(
                |d| {
                    std::hint::black_box(d.len());
                },
                0
            ),
            &[1, 2, 3]
        )
        .is_ok()
    );
}

/// An input that keeps its thread busy past the limit fails. It spins until its own
/// thread has used 200 ms of CPU time more than the limit, however long that takes on a
/// crowded host (at most a minute of wall time, else the test itself fails).
#[test]
fn an_input_busy_past_the_limit_fails() {
    let busy: fn(&[u8]) = |_| {
        let start = driver::thread_cpu();
        let give_up = std::time::Instant::now() + Duration::from_secs(60);
        while driver::thread_cpu() - start < driver::SLOW + Duration::from_millis(200) {
            assert!(
                std::time::Instant::now() < give_up,
                "the thread's CPU clock did not pass the limit in a minute"
            );
            std::hint::black_box(0u64.wrapping_add(1));
        }
    };
    let why = driver::run_one(&toy(busy, usize::MAX), &[]).expect_err("busier than the limit");
    assert!(why.contains("slow") && why.contains("CPU time"), "{why}");
}

/// An input that only waits is not slow, however long it waits: the limit is held to
/// the thread's CPU time, which a host crowded with other threads does not stretch. The
/// wall time is still reported. Measured in wall time, this input fails.
#[test]
fn an_input_that_only_waits_three_seconds_is_not_slow() {
    let waits: fn(&[u8]) = |_| std::thread::sleep(Duration::from_secs(3));
    let ran = driver::run_one(&toy(waits, usize::MAX), &[])
        .unwrap_or_else(|why| panic!("a wait is not CPU time: {why}"));
    assert!(ran.wall >= Duration::from_secs(3), "{ran:?}");
    assert!(ran.cpu < driver::SLOW, "{ran:?}");
    assert!(ran.cpu < ran.wall, "{ran:?}");
}

/// A failure says which oracle it broke: a target's own, named in its message, or the
/// driver's.
#[test]
fn a_failure_names_its_oracle() {
    assert_eq!(
        driver::oracle("panic: oracle=cpu Inits: 38µs of CPU a datagram"),
        "cpu"
    );
    assert_eq!(driver::oracle("panic: oracle=tables: {}"), "tables");
    assert_eq!(driver::oracle("slow: 3s of CPU time"), "slow");
    assert_eq!(driver::oracle("allocated 9 bytes, the bound is 8"), "alloc");
    assert_eq!(driver::oracle("panic: index out of bounds"), "assert");
}

#[test]
fn a_run_is_reproducible_from_its_seed() {
    // The same seed makes the same inputs: a target that records what it saw sees the
    // same first inputs twice. (Recorded through a thread-local, since `run` is a fn.)
    use std::cell::RefCell;
    thread_local! { static SEEN: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) }; }
    let record: fn(&[u8]) = |d| {
        SEEN.with(|s| {
            let mut s = s.borrow_mut();
            if s.len() < 200 {
                s.push(d.to_vec());
            }
        })
    };
    // Allocation is not what this test is about.
    let target = toy(record, usize::MAX);
    let mut runs = Vec::new();
    for _ in 0..2 {
        SEEN.with(|s| s.borrow_mut().clear());
        let _ = driver::fuzz(&target, 99, Duration::from_millis(50));
        runs.push(SEEN.with(|s| s.borrow().clone()));
    }
    assert_eq!(runs[0].len(), 200);
    assert_eq!(runs[0], runs[1]);
    assert!(
        runs[0].iter().any(|i| i != &vec![0u8; 8]),
        "inputs are mutated"
    );
}

/// The kept corpus (`--corpus`): an input that first reaches a mark is written there,
/// and the next run reads it back as a seed; one that reaches nothing new is not kept.
#[test]
fn the_kept_corpus_holds_the_first_input_to_reach_a_mark_and_is_read_back() {
    use k5p_fuzz::reach::{self, Reached};
    // A mark only a mutated input reaches (the seed is all zeros), and one the seed
    // reaches already.
    let marking: fn(&[u8]) = |d| {
        reach::hit(Reached::Joined);
        if d.first().is_some_and(|b| *b != 0) {
            reach::hit(Reached::SeenAgain);
        }
    };
    let target = toy(marking, usize::MAX);
    let mut n = [0u8; 8];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut n))
        .expect("random bytes for a scratch name");
    let dir = std::env::temp_dir().join(format!(
        "k5p-fuzz-corpus-{}",
        n.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ));
    let first = driver::fuzz_with(&target, 5, Duration::from_millis(200), Some(&dir));
    assert!(first.failure.is_none());
    assert_eq!(first.corpus_in, 0, "nothing to read on a first run");
    assert_eq!(first.corpus_out, 1, "one input reached the one new mark");
    let kept = driver::corpus_read(&dir, "toy");
    assert_eq!(kept.len(), 1);
    assert!(kept[0][0] != 0, "the kept input is the one that reached it");
    // Another target's name reads none of it.
    assert!(driver::corpus_read(&dir, "other").is_empty());
    let second = driver::fuzz_with(&target, 5, Duration::from_millis(200), Some(&dir));
    assert_eq!(second.corpus_in, 1, "the kept input is read back");
    assert_eq!(
        second.corpus_out, 0,
        "the seeds and the corpus reached every mark"
    );
    std::fs::remove_dir_all(&dir).expect("the scratch corpus");
}

/// The long-lived flood targets' seeds fill tables of 65,536 entries a piece at a time,
/// and each piece must stay well inside the driver's limit wherever the tests run, not
/// just inside it: at most half of [`driver::SLOW`] of CPU time (this build is the
/// unoptimized one, the slowest place they run).
fn flood_seed_headroom(name: &str, i: usize, cpu: Duration) {
    println!("{name} seed {i}: {} ms of CPU", cpu.as_millis());
    assert!(
        cpu <= driver::SLOW / 2,
        "{name}: seed {i} took {cpu:?} of CPU, more than half the driver's limit of {:?}",
        driver::SLOW
    );
}

/// The seeds of the state-machine targets get past what those targets are for. A
/// target whose seeds never establish a session, join a message or deliver a packet
/// would run clean and prove nothing.
#[test]
fn the_seeds_reach_what_the_targets_are_for() {
    use k5p_fuzz::reach::{self, Reached};
    let targets = k5p_fuzz::targets();
    let wanted: Vec<(&str, &[Reached])> = vec![
        (
            "initiator",
            &[
                Reached::InitiatorConf,
                Reached::InitiatorCookie,
                Reached::InitiatorRefused,
                Reached::InitiatorOtherBiscuit,
            ],
        ),
        (
            "responder",
            &[
                Reached::Resp,
                Reached::CookieReply,
                Reached::ResponderSession,
                Reached::FragmentedInit,
            ],
        ),
        ("reassembler", &[Reached::Joined, Reached::SeenAgain]),
        (
            "rx_stack",
            &[
                Reached::FloodFull,
                Reached::FloodExpired,
                Reached::FloodHonest,
                Reached::FloodHonestIp,
            ],
        ),
        (
            "lane_handles",
            &[
                Reached::HandleIp,
                Reached::HandleToEndpoint,
                Reached::HandleBlock,
                Reached::HandleBlockRefused,
            ],
        ),
        (
            "lane",
            &[
                Reached::LaneAccepted,
                Reached::LanePhase,
                Reached::LaneForgery,
            ],
        ),
        (
            "session_receive",
            &[
                Reached::SessionControl,
                Reached::SessionIp,
                Reached::SessionRefused,
            ],
        ),
        (
            "endpoint_pair",
            &[Reached::PairIp, Reached::PairControl, Reached::PairDropped],
        ),
        (
            "vnet_split",
            &[
                Reached::SplitWhole,
                Reached::SplitChecksum,
                Reached::SplitTcp,
                Reached::SplitUdp,
                Reached::SplitRefused,
            ],
        ),
        (
            "coalesce",
            &[
                Reached::Coalesced,
                Reached::CoalesceAlone,
                Reached::CoalesceRefused,
            ],
        ),
        (
            "path_manager",
            &[
                Reached::PathValidated,
                Reached::PathSuspect,
                Reached::PathAnswered,
                Reached::PathRefused,
                Reached::PathBudget,
                Reached::PathOwnRefused,
                Reached::PathLaneRecords,
            ],
        ),
        (
            "bsd_frames",
            &[
                Reached::UtunPacket,
                Reached::UtunRefused,
                Reached::AddrDecoded,
                Reached::AddrRefused,
            ],
        ),
        (
            "route_msgs",
            &[
                Reached::NetlinkRoute,
                Reached::NetlinkAddr,
                Reached::NetlinkRefused,
                Reached::PfRoute,
                Reached::PfAddr,
                Reached::PfRefused,
                Reached::NetlinkSkipped,
                Reached::PfSkipped,
            ],
        ),
        (
            "traffic",
            &[
                Reached::TrafficLatency,
                Reached::TrafficPaced,
                Reached::TrafficDropped,
                Reached::TrafficEvicted,
                Reached::TrafficEcnChanged,
            ],
        ),
    ];
    // Target 20, the data loop, and 25 to 27, the daemon's parsers, are Linux and macOS
    // only.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let wanted = {
        let mut w = wanted;
        w.push((
            "daemon_config",
            &[Reached::ConfigParsed, Reached::ConfigRefused],
        ));
        w.push((
            "control_proto",
            &[
                Reached::CtlFrame,
                Reached::CtlRequest,
                Reached::CtlRefused,
                Reached::CtlResponse,
                Reached::CtlArgs,
            ],
        ));
        w.push((
            "http_head",
            &[
                Reached::HttpHead,
                Reached::HttpRefused,
                Reached::HttpIncomplete,
            ],
        ));
        w.push((
            "dataplane_receive",
            &[
                Reached::DataplaneWritten,
                Reached::DataplaneCoalesced,
                Reached::DataplaneDropped,
                Reached::DataplaneProbe,
                Reached::DataplanePaths,
                Reached::DataplaneLane,
            ],
        ));
        w
    };
    for (name, reached) in wanted {
        let target = targets.iter().find(|t| t.name == name).expect("the target");
        reach::reset();
        for (i, seed) in (target.seeds)().iter().enumerate() {
            let ran = driver::run_one(target, seed)
                .unwrap_or_else(|why| panic!("{name}: a seed fails: {why}"));
            if name == "rx_stack" {
                flood_seed_headroom(name, i, ran.cpu);
            }
        }
        for what in reached {
            assert!(
                reach::count(*what) > 0,
                "{name}: its seeds never reached {what:?}"
            );
        }
    }
    // The control plane's targets (29 to 35, everywhere): their seeds decode, apply and
    // verify, so a clean run is not clean for having refused everything.
    for (name, reached) in [
        ("control_state", &[Reached::ControlState][..]),
        (
            "control_entry",
            &[Reached::ControlEntry, Reached::ControlChange],
        ),
        ("control_objects", &[Reached::ControlObject]),
        ("control_file", &[Reached::ControlFile]),
        ("control_frames", &[Reached::ControlFrame]),
        (
            "roster_machine",
            &[Reached::RosterAnswered, Reached::RosterMoved],
        ),
        ("roster_fetch", &[Reached::RosterFetchTaken]),
        ("signer_submit", &[Reached::SignerCosigned]),
        (
            "relay_envelope",
            &[
                Reached::RelayEnvelope,
                Reached::RelayRefused,
                Reached::RelayFrame,
                Reached::RelayForwarded,
            ],
        ),
        (
            "policy_form",
            &[
                Reached::PolicyPass,
                Reached::PolicyRefused,
                Reached::PolicyFormDrop,
                Reached::PolicyFragmentPassed,
            ],
        ),
        ("control_apply", &[Reached::ControlApplied]),
        (
            "control_mldsa_differential",
            &[Reached::ControlMldsaAccepted],
        ),
        (
            "control_token_differential",
            &[Reached::ControlTokenEd25519, Reached::ControlTokenP256],
        ),
    ] {
        let target = targets.iter().find(|t| t.name == name).expect("the target");
        reach::reset();
        for seed in (target.seeds)() {
            driver::run_one(target, &seed)
                .unwrap_or_else(|why| panic!("{name}: a seed fails: {why}"));
        }
        for what in reached {
            assert!(
                reach::count(*what) > 0,
                "{name}: its seeds never reached {what:?}"
            );
        }
    }
    // The long-lived data loop under floods (43, Linux and macOS): its seeds fill its
    // tables and time empties them.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let target = targets
            .iter()
            .find(|t| t.name == "rx_daemon")
            .expect("the target");
        reach::reset();
        for (i, seed) in (target.seeds)().iter().enumerate() {
            let ran = driver::run_one(target, seed)
                .unwrap_or_else(|why| panic!("rx_daemon: a seed fails: {why}"));
            flood_seed_headroom("rx_daemon", i, ran.cpu);
        }
        // The honest member is served under the flood (the receive-path review's N5).
        for what in [
            Reached::FloodFull,
            Reached::FloodExpired,
            Reached::FloodHonest,
            Reached::FloodHonestIp,
        ] {
            assert!(
                reach::count(what) > 0,
                "rx_daemon: its seeds never reached {what:?}"
            );
        }
    }
    // Target 20, the data loop, is Linux and macOS only; target 21 is the path manager,
    // 22 the macOS byte layouts, 23 the routing messages and 24 the traffic sender
    // (everywhere); 25 to 27 the daemon's configuration, control protocol and HTTP
    // parsers (Linux and macOS); 28 the lane handles and blocks (everywhere); and the
    // roster machine, the fetch bookkeeping and the signer (everywhere); 40 the relay and
    // 41 the packet policy (everywhere); 42 the receive stack under floods (everywhere)
    // and 43 the data loop under floods (Linux and macOS); 44 the Enclave helper's frame
    // (everywhere).
    assert_eq!(
        targets.len(),
        if cfg!(any(target_os = "linux", target_os = "macos")) {
            44
        } else {
            39
        }
    );
}

/// The ten inputs on which the reassembler target's own check was wrong (it matched each
/// index to the longest piece ever given; the reassembly keeps the first). They run clean.
#[test]
fn the_reassembler_inputs_that_misled_the_check_run_clean() {
    const INPUTS: [&str; 10] = [
        "000001000200000000000000000000000000000000000a001111111111111111111111111111111111111111111111111111111111110000010002360a012222222222222222222222222222222222222222222222222222222222220000010002010a01222222222222222222222222222222222222222222222222222222222222",
        "00000100020000000000000000000a0011111111111111111111011111111111111111111111111111111111111100000100c3000a012222222222222222222222222222222222222222222222222222222222220000010002010a01222222222222222222222222222222222222222222222222222222222222",
        "00000100020000000000000000000a001111111111111111111111111111111111911111111111111111111111110000010802000a012222222222222222222222222222222222222222222222222222222222220000010002010a01222222222222222222222222222222222222222222222222222222222222",
        "00000100020000000000000000000a00111111111111116a3e3761a5c595fb2920251111111111111111111111110000010002000a012222222222222222222222222222222222222222222222222222222222220000010002010a01222222222222222222222222222222222222222222222222222222222222",
        "00000100020000000000000000000ac51111111111111111111111111111111111111111111111111111111111110000010002000a012222222222222222222222222222222222222222222222222222222222220000010002010a01222222222222222222222222222222222222222222222222222222222222",
        "0000010002000000111111111111111111111111117f111111111111111111111111111111110000010002010a012222222222222222222222222222111111110000010002010a000001222222220000010002010a01222222222222222222222222222222222222222222222222222222222222",
        "00000100020000070000000000000a001111111111111111111111111111111111111111111111111111111111110000010002000a012222222222222222222222222222222222222222222222222222222222220000010002010a01222222222222222222222222222222222222222222222222222222222222",
        "00020000020101010101010101010101020002000400040000010101010101010101010101020002000400040000000000000000002000000002000200de020400020202020202020202020202",
        "00020100020000000000000000000a0011111111119111111111111111111111111111111111111111111111111180000100027e0a012222222222222222222222222222222222222222222222222222222222220000010002010a01222222222222222222222222222222222222222222222222222222222222",
        "100001000200000000000000000000000000000000000a001111111111111111111111111111111111111111111111111111111111110000010002000a012222222222222222222222222222222222222222222222222222222222220000010002010a01222222222222222222222222222222222222222222222222222222222222",
    ];
    let targets = k5p_fuzz::targets();
    let target = targets
        .iter()
        .find(|t| t.name == "reassembler")
        .expect("the reassembler target");
    for hex in INPUTS {
        let bytes: Vec<u8> = (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex"))
            .collect();
        if let Err(why) = driver::run_one(target, &bytes) {
            panic!("{hex}: {why}");
        }
    }
}
