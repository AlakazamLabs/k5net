//! The mutational driver: seeds, stacked mutations, and three oracles besides the
//! target's own assertions (no panic, no slow input, no allocation past the bound).
//!
//! "Slow" is measured in the CPU time of the thread that runs the input
//! (`CLOCK_THREAD_CPUTIME_ID`), not in wall time. `k5p-fuzz all` runs every target at
//! once, each on its own thread, so in a job given four CPUs some forty threads share
//! them, and an input's wall time is many times its CPU time (on one Linux node, 834 ms
//! of wall time for 34 ms of CPU). Wall time measured the host's crowding, not the
//! code. Like the allocation count (`alloc`), the CPU time is the running thread's: no
//! target starts a thread of its own (the data loop's helper threads are off,
//! `Settings::helpers` 0), and one that did would have that thread's work counted
//! nowhere. A target that waits (a sleep, a blocking read) is not slow by this measure;
//! where a target waits on something, it bounds the wait itself (the data loop target's
//! 5 s deadline for its datagrams). Both times are reported.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::time::{Duration, Instant};

use crate::rng::Rng;
use crate::{Target, alloc, mutate};

/// An input that takes more of its thread's CPU time than this fails.
pub const SLOW: Duration = Duration::from_secs(2);
/// How many recent inputs are kept to mutate further.
const POOL: usize = 64;

/// What one run of one target did.
pub struct Report {
    /// The target's name.
    pub name: &'static str,
    /// Inputs run.
    pub runs: u64,
    /// Seeds it started from.
    pub seeds: usize,
    /// The slowest input, in its thread's CPU time (what [`SLOW`] is held to).
    pub slowest: Duration,
    /// The slowest input in wall time (not always the same input).
    pub slowest_wall: Duration,
    /// The most bytes one input made it allocate.
    pub most_alloc: usize,
    /// What the target reached, by name (see `reach`); empty for a parser.
    pub reached: String,
    /// The first failure, if any: why, and the input.
    pub failure: Option<(String, Vec<u8>)>,
    /// Inputs read from the kept corpus and run as seeds ([`fuzz_with`]).
    pub corpus_in: usize,
    /// Inputs written to the kept corpus: each reached a mark no input before it had.
    pub corpus_out: usize,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// What one clean input took.
#[derive(Clone, Copy, Debug)]
pub struct Ran {
    /// The CPU time of the thread that ran it.
    pub cpu: Duration,
    /// Its wall time.
    pub wall: Duration,
    /// The bytes it made the code under test allocate.
    pub allocated: usize,
}

/// The CPU time the calling thread has used (`CLOCK_THREAD_CPUTIME_ID`). Panics if the
/// clock can't be read: a slow check that silently read zero would pass everything.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn thread_cpu() -> Duration {
    let mut ts = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: `ts` is valid for writes of one `timespec` for the whole call, and
    // `CLOCK_THREAD_CPUTIME_ID` is a clock Linux and macOS define.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, ts.as_mut_ptr()) };
    assert_eq!(
        rc,
        0,
        "clock_gettime(CLOCK_THREAD_CPUTIME_ID): {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: `clock_gettime` returned 0, so it wrote the whole `timespec`.
    let ts = unsafe { ts.assume_init() };
    Duration::new(
        u64::try_from(ts.tv_sec).expect("a thread's CPU time is not negative"),
        u32::try_from(ts.tv_nsec).expect("nanoseconds below one second"),
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
compile_error!("the slow check reads the thread's CPU clock, on Linux and macOS only");

/// Runs one input through a target with every oracle. `Err` says why it failed.
pub fn run_one(target: &Target, input: &[u8]) -> Result<Ran, String> {
    alloc::reset();
    let start = Instant::now();
    let cpu_start = thread_cpu();
    let outcome = catch_unwind(AssertUnwindSafe(|| (target.run)(input)));
    let cpu = thread_cpu().saturating_sub(cpu_start);
    let wall = start.elapsed();
    let allocated = alloc::taken();
    if let Err(panic) = outcome {
        let why = panic
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).to_string()))
            .unwrap_or_else(|| "a panic with no message".to_string());
        return Err(format!("panic: {why}"));
    }
    if cpu > SLOW {
        return Err(format!("slow: {cpu:?} of CPU time ({wall:?} of wall time)"));
    }
    if allocated > target.max_alloc {
        return Err(format!(
            "allocated {allocated} bytes, the bound is {}",
            target.max_alloc
        ));
    }
    Ok(Ran {
        cpu,
        wall,
        allocated,
    })
}

/// Fuzzes one target for `budget`, from `seed`. Every seed is run unmutated first.
pub fn fuzz(target: &Target, seed: u64, budget: Duration) -> Report {
    fuzz_with(target, seed, budget, None)
}

/// The kept corpus's file for `input` of `target`: its name and a hash of its bytes
/// (FNV-1a, 64 bits), so the same input is kept once.
fn corpus_name(target: &str, input: &[u8]) -> String {
    let h = input.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    format!("{target}-{h:016x}.bin")
}

/// The kept corpus of `target` in `dir`: every `<target>-*.bin`, by name. A directory
/// that is not there yet holds none; one that can't be read is a failure (a run that
/// silently left its corpus out would not be the run it says).
pub fn corpus_read(dir: &Path, target: &str) -> Vec<Vec<u8>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => panic!("the corpus {}: {e}", dir.display()),
    };
    let prefix = format!("{target}-");
    let mut names: Vec<_> = entries
        .map(|e| e.expect("a corpus entry").path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&prefix) && n.ends_with(".bin"))
        })
        .collect();
    names.sort();
    names
        .iter()
        .map(|p| std::fs::read(p).unwrap_or_else(|e| panic!("{}: {e}", p.display())))
        .collect()
}

/// [`fuzz`], with a kept corpus in `corpus`: its inputs of this target are run as
/// seeds after the target's own, and every input that reaches a mark (`reach`) no input
/// of this run had reached before is written there. The driver is not coverage-guided,
/// so the marks are all it can choose by: the corpus keeps, for each mark, the first
/// input of each run that reached it.
pub fn fuzz_with(target: &Target, seed: u64, budget: Duration, corpus: Option<&Path>) -> Report {
    let mut seeds = (target.seeds)();
    assert!(!seeds.is_empty(), "{}: no seeds", target.name);
    let own = seeds.len();
    if let Some(dir) = corpus {
        seeds.extend(corpus_read(dir, target.name));
    }
    let mut report = Report {
        name: target.name,
        runs: 0,
        seeds: own,
        slowest: Duration::ZERO,
        slowest_wall: Duration::ZERO,
        most_alloc: 0,
        reached: String::new(),
        failure: None,
        corpus_in: seeds.len() - own,
        corpus_out: 0,
    };
    crate::reach::reset();
    let note = |report: &mut Report, input: &[u8]| -> bool {
        report.runs += 1;
        match run_one(target, input) {
            Ok(ran) => {
                report.slowest = report.slowest.max(ran.cpu);
                report.slowest_wall = report.slowest_wall.max(ran.wall);
                report.most_alloc = report.most_alloc.max(ran.allocated);
                true
            }
            Err(why) => {
                report.failure = Some((why, input.to_vec()));
                false
            }
        }
    };
    for s in &seeds {
        if !note(&mut report, s) {
            report.reached = crate::reach::summary();
            return report;
        }
    }
    // What the seeds (and the corpus read) reached: an input is kept only for more.
    let mut marks = crate::reach::mask();
    let mut rng = Rng::new(seed);
    let mut pool: Vec<Vec<u8>> = Vec::with_capacity(POOL);
    let end = Instant::now() + budget;
    while Instant::now() < end {
        for _ in 0..256 {
            // Start from a seed, or from a recent input (so mutations pile up).
            let mut input = if !pool.is_empty() && rng.one_in(3) {
                pool[rng.below(pool.len())].clone()
            } else {
                seeds[rng.below(seeds.len())].clone()
            };
            let other = &seeds[rng.below(seeds.len())];
            for _ in 0..1 + rng.below(6) {
                mutate::once(&mut rng, &mut input, other, &target.shape);
            }
            if !note(&mut report, &input) {
                report.reached = crate::reach::summary();
                return report;
            }
            if let Some(dir) = corpus {
                let now = crate::reach::mask();
                if now & !marks != 0 {
                    marks |= now;
                    std::fs::create_dir_all(dir)
                        .unwrap_or_else(|e| panic!("the corpus {}: {e}", dir.display()));
                    let path = dir.join(corpus_name(target.name, &input));
                    std::fs::write(&path, &input)
                        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                    report.corpus_out += 1;
                }
            }
            if pool.len() < POOL {
                pool.push(input);
            } else {
                let at = rng.below(POOL);
                pool[at] = input;
            }
        }
    }
    report.reached = crate::reach::summary();
    report
}

/// Which oracle a failure broke: the driver's own (`slow`, `alloc`, or `assert` for a
/// panic), or the one a target names in its message as `oracle=<name>`.
pub fn oracle(why: &str) -> String {
    if let Some(at) = why.find("oracle=") {
        return why[at + "oracle=".len()..]
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_end_matches(':')
            .to_string();
    }
    if why.starts_with("slow") {
        "slow".to_string()
    } else if why.starts_with("allocated") {
        "alloc".to_string()
    } else {
        "assert".to_string()
    }
}

/// Prints a report in one line, and the failing input in hex if there is one. A failure
/// puts the oracle it broke and why on that line too, so the line alone says why.
pub fn print(report: &Report, seed: u64, secs: u64) {
    let failed = report
        .failure
        .as_ref()
        .map(|(why, _)| format!(" oracle={} why={why}", oracle(why)))
        .unwrap_or_default();
    println!(
        "fuzz target={} seed={seed} seconds={secs} seeds={} corpus_in={} corpus_out={} runs={} slowest_us={} slowest_wall_us={} most_alloc={} reached=[{}] result={}{failed}",
        report.name,
        report.seeds,
        report.corpus_in,
        report.corpus_out,
        report.runs,
        report.slowest.as_micros(),
        report.slowest_wall.as_micros(),
        report.most_alloc,
        report.reached,
        if report.failure.is_some() {
            "FAILED"
        } else {
            "clean"
        },
    );
    if let Some((why, input)) = &report.failure {
        println!("fuzz target={} failure: {why}", report.name);
        println!(
            "fuzz target={} input ({} bytes): {}",
            report.name,
            input.len(),
            hex(input)
        );
    }
}
