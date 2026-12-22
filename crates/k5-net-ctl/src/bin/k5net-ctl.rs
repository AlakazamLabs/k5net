//! `k5net-ctl`: the k5net daemon's command line, over its root-only control socket. See
//! `k5net_ctl::cli::USAGE`.

#![forbid(unsafe_code)]

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = k5net_ctl::cli::run(&args, &mut std::io::stdout(), &mut std::io::stderr());
    std::process::exit(code);
}
