//! Phase-0 AEAD benchmark for K5P (which AEAD provider ships). Never shipped.
//!
//! Every run: print the hardware and build, run the correctness checks (known
//! answers, cross-provider agreement, rejection), then time seal and open
//! single-threaded and print a table, the Q1 line, CSV and JSON.
//! Any correctness failure exits non-zero before any timing.

mod check;
mod harness;
mod hw;
mod kat;
mod kex;
mod output;
mod providers;

use std::process::ExitCode;

const USAGE: &str = "\
usage: cipher-bench [options]
  --label NAME       label for this build/run in the CSV and JSON (default: unlabelled)
  --check-only       run the correctness checks and print fingerprints, then stop
  --only TEXT        time only providers or suites whose name contains TEXT (repeatable;
                     the checks always cover everything in the build)
  --sizes A,B,...    plaintext sizes in bytes (default 64,576,1408,8192)
  --rounds N         timed rounds per measurement (default 15)
  --round-ms F       target length of one round in ms (default 100)
  --warmup-ms F      warm-up per measurement in ms (default 300)
  --quick            3 rounds of 10 ms, 20 ms warm-up: a smoke test, not a result
  --kex              time X25519 and the whole K5P handshake through k5-p-crypto's
                     providers instead of the AEADs (after the AEAD checks)";

struct Args {
    label: String,
    check_only: bool,
    kex: bool,
    only: Vec<String>,
    cfg: harness::Cfg,
}

fn num<T: std::str::FromStr>(v: Option<String>, flag: &str) -> Result<T, String> {
    let v = v.ok_or_else(|| format!("{flag} needs a value"))?;
    v.parse::<T>()
        .map_err(|_| format!("{flag}: cannot parse {v:?}"))
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        label: "unlabelled".into(),
        check_only: false,
        kex: false,
        only: Vec::new(),
        cfg: harness::Cfg {
            sizes: vec![64, 576, 1408, 8192],
            rounds: 15,
            round_ms: 100.0,
            warmup_ms: 300.0,
        },
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--label" => a.label = it.next().ok_or("--label needs a value")?,
            "--check-only" => a.check_only = true,
            "--kex" => a.kex = true,
            "--only" => a.only.push(it.next().ok_or("--only needs a value")?),
            "--sizes" => {
                let v = it.next().ok_or("--sizes needs a value")?;
                a.cfg.sizes = v
                    .split(',')
                    .map(|s| {
                        s.trim()
                            .parse::<usize>()
                            .map_err(|_| format!("--sizes: cannot parse {s:?}"))
                    })
                    .collect::<Result<_, _>>()?;
            }
            "--rounds" => a.cfg.rounds = num(it.next(), "--rounds")?,
            "--round-ms" => a.cfg.round_ms = num(it.next(), "--round-ms")?,
            "--warmup-ms" => a.cfg.warmup_ms = num(it.next(), "--warmup-ms")?,
            "--quick" => {
                a.cfg.rounds = 3;
                a.cfg.round_ms = 10.0;
                a.cfg.warmup_ms = 20.0;
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    if a.cfg.rounds == 0 || a.cfg.sizes.is_empty() || a.cfg.sizes.contains(&0) {
        return Err("--rounds must be > 0 and --sizes must be non-empty and non-zero".into());
    }
    if !(a.cfg.round_ms > 0.0 && a.cfg.warmup_ms >= 0.0) {
        return Err("--round-ms must be > 0 and --warmup-ms >= 0".into());
    }
    Ok(a)
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    let hw_info = hw::collect();
    let build_info = hw::build();
    println!("cipher-bench run: {}", args.label);
    output::print_info("hardware", &hw_info);
    output::print_info("build", &build_info);

    let entries = providers::all();
    println!("== providers in this build");
    for e in &entries {
        println!("  {:<11} {:<18} {}", e.provider, e.suite.name(), e.build);
    }

    let summary = match check::run(&entries) {
        Ok(s) => s,
        Err(fails) => {
            for f in &fails {
                eprintln!("CHECK FAILED: {f}");
            }
            eprintln!("{} correctness failure(s); no timings taken", fails.len());
            println!("CHECKS FAILED: {} failure(s)", fails.len());
            return ExitCode::from(1);
        }
    };
    println!(
        "CHECKS PASSED: {} known-answer, {} seal agreements, {} cross-opens, {} rejections",
        summary.kat, summary.agree, summary.open, summary.reject
    );
    let fingerprints: Vec<(String, String)> = summary
        .fingerprints
        .iter()
        .map(|(s, f)| (s.name().to_string(), format!("{f:016x}")))
        .collect();
    for (s, f) in &fingerprints {
        println!("FINGERPRINT {s} {f}");
    }
    if args.check_only {
        return ExitCode::SUCCESS;
    }
    if args.kex {
        let rows = kex::run(&args.cfg);
        kex::print(&rows);
        println!("load_at_end: {}", hw::loadavg());
        return ExitCode::SUCCESS;
    }

    let selected: Vec<&providers::Entry> = entries
        .iter()
        .filter(|e| {
            args.only.is_empty()
                || args
                    .only
                    .iter()
                    .any(|o| e.provider.contains(o.as_str()) || e.suite.name().contains(o.as_str()))
        })
        .collect();
    if selected.is_empty() {
        eprintln!("error: --only matched no provider or suite");
        return ExitCode::from(2);
    }

    let mut rows = harness::bench_copy(&args.cfg);
    for e in selected {
        eprintln!("timing {} {}", e.provider, e.suite.name());
        rows.extend((e.bench)(&args.cfg));
    }
    let load_end = hw::loadavg();

    output::print_table(&rows);
    let q = output::q1(&rows);
    output::print_q1(&q);
    println!("load_at_end: {load_end}");
    output::print_csv(&args.label, &rows);
    output::print_json(
        &args.label,
        &hw_info,
        &build_info,
        &fingerprints,
        &q,
        &rows,
        &load_end,
    );
    ExitCode::SUCCESS
}
