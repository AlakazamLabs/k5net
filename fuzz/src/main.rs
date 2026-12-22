//! `k5p-fuzz <target[,target…]|all> [--seconds N] [--seed S] [--threads T] [--out DIR] [--corpus DIR] [--replay HEX]`
//!
//! Runs the mutational driver. With `all`, or a comma-separated list of targets, each
//! chosen target runs at once, on its own thread, for N seconds. With `--threads T` a single target runs on T threads with
//! different seeds. A failing input is printed in hex and, with `--out`, written to
//! `DIR/<target>-<seed>.bin`. With `--corpus DIR`, a kept corpus (`driver::fuzz_with`):
//! its inputs are run as seeds, and each input that first reaches a mark is written
//! there. Exits non-zero if any target fails or no target matched.

use std::time::Duration;

use k5p_fuzz::{alloc, driver, targets};

#[global_allocator]
static ALLOCATOR: alloc::Counting = alloc::Counting;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let which = args.first().cloned().unwrap_or_else(|| {
        eprintln!("usage: k5p-fuzz <target[,target…]|all|list> [--seconds N] [--seed S] [--threads T] [--out DIR] [--corpus DIR] [--replay HEX]");
        std::process::exit(2);
    });
    let all = targets();
    if which == "list" {
        for t in &all {
            println!("{:<24} {}", t.name, t.what);
        }
        return;
    }
    let secs: u64 = arg(&args, "--seconds").map_or(30, |s| s.parse().expect("--seconds N"));
    let seed: u64 = arg(&args, "--seed").map_or(1, |s| s.parse().expect("--seed S"));
    let threads: u64 = arg(&args, "--threads").map_or(1, |s| s.parse().expect("--threads T"));
    let out = arg(&args, "--out");
    let corpus = arg(&args, "--corpus").map(std::path::PathBuf::from);
    let chosen: Vec<&k5p_fuzz::Target> = all
        .iter()
        .filter(|t| which == "all" || which.split(',').any(|w| w == t.name))
        .collect();
    if chosen.is_empty() {
        eprintln!("no target named {which}");
        std::process::exit(2);
    }
    if let Some(hex) = arg(&args, "--replay") {
        let bytes: Vec<u8> = (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex"))
            .collect();
        for t in &chosen {
            match driver::run_one(t, &bytes) {
                Ok(_) => println!("fuzz target={} replay: clean", t.name),
                Err(why) => {
                    println!("fuzz target={} replay: FAILED: {why}", t.name);
                    std::process::exit(1);
                }
            }
        }
        return;
    }
    // A panic inside a target is caught and reported with its input; the default hook's
    // own message for each would only be noise.
    std::panic::set_hook(Box::new(|_| {}));
    let budget = Duration::from_secs(secs);
    let mut failed = false;
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for t in &chosen {
            for n in 0..threads {
                let s = seed.wrapping_add(n.wrapping_mul(0x9E37_79B9));
                let corpus = corpus.as_deref();
                handles.push((
                    s,
                    scope.spawn(move || driver::fuzz_with(t, s, budget, corpus)),
                ));
            }
        }
        for (s, h) in handles {
            let report = h.join().expect("a fuzz thread");
            driver::print(&report, s, secs);
            if let Some((_, input)) = &report.failure {
                failed = true;
                if let Some(dir) = &out {
                    std::fs::create_dir_all(dir).expect("the output directory");
                    let path = format!("{dir}/{}-{s}.bin", report.name);
                    std::fs::write(&path, input).expect("writing the failing input");
                    println!("fuzz target={} written: {path}", report.name);
                }
            }
        }
    });
    if failed {
        std::process::exit(1);
    }
}
