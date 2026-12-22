//! The `k5net` binary: the k5net daemon (`k5net run`) and its command line (`k5net
//! status`, `ping`, `doctor`, …, the same as `k5net-ctl`). See `k5net_daemon::run`.
//!
//! > Experimental. K5P is a new protocol that has not had an outside security review.
//! > Don't rely on it to protect anything that matters until it has.

#![forbid(unsafe_code)]

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(k5net_daemon::run::main(&args));
}
