//! Phase-0 spike (§15 phase 0): what can k5net's Linux data path
//! use on a typical compute node? TUN with IFF_VNET_HDR and TUNSETOFFLOAD,
//! UDP GSO/GRO, sendmmsg/recvmmsg, and an indicative TUN -> UDP loop.
//!
//! It runs only inside a fresh user + network namespace (`run.sh` starts it
//! under `unshare --user --map-root-user --net`) and refuses to start
//! otherwise. Every device and socket it makes dies with the process.
//!
//! Exit status: 0 = every result consistent with expectations; 1 = something
//! unexpected (each `UNEXPECTED:` line says what); 2 = refused to start.

mod bench;
mod pkt;
mod probes;
mod sys;

use std::fs;

#[derive(Default)]
pub struct Report {
    rows: Vec<[String; 4]>,
    unexpected: Vec<String>,
}

impl Report {
    pub fn row(&mut self, area: &str, feature: &str, accepted: &str, detail: &str) {
        println!("ROW | {area} | {feature} | {accepted} | {detail}");
        self.rows
            .push([area.into(), feature.into(), accepted.into(), detail.into()]);
    }
    pub fn unexpected(&mut self, what: String) {
        println!("UNEXPECTED: {what}");
        self.unexpected.push(what);
    }
}

/// Refuse to run anywhere but a fresh network namespace we are root in.
fn guard() -> Result<(), String> {
    let host = std::env::var("K5_HOST_NETNS")
        .map_err(|_| "K5_HOST_NETNS is not set: start this through run.sh".to_string())?;
    let me = fs::read_link("/proc/self/ns/net")
        .map_err(|e| format!("readlink /proc/self/ns/net: {e}"))?;
    let me = me.to_string_lossy().into_owned();
    if me == host {
        return Err(format!("still in the host network namespace ({me})"));
    }
    let dev = fs::read_to_string("/proc/self/net/dev")
        .map_err(|e| format!("read /proc/self/net/dev: {e}"))?;
    let ifs: Vec<&str> = dev
        .lines()
        .skip(2)
        .filter_map(|l| l.split(':').next())
        .map(str::trim)
        .collect();
    if ifs != ["lo"] {
        return Err(format!(
            "interfaces {ifs:?} present: not a fresh network namespace"
        ));
    }
    let uid = unsafe { libc::getuid() };
    if uid != 0 {
        return Err(format!("uid {uid}, not root in the user namespace"));
    }
    println!(
        "== namespace: netns {me} (host {host}), only lo present, uid 0 in the user namespace"
    );
    Ok(())
}

fn kernel_version(release: &str) -> (u32, u32) {
    let mut it = release
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .map(|s| s.parse().unwrap_or(0));
    (it.next().unwrap_or(0), it.next().unwrap_or(0))
}

fn main() {
    let no_bench = std::env::args().any(|a| a == "--no-bench");
    if let Err(e) = guard() {
        eprintln!("REFUSING TO RUN: {e}");
        std::process::exit(2);
    }
    let (sys, release, version, machine) = sys::uname();
    let kv = kernel_version(&release);
    let distro = fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("PRETTY_NAME=")
                    .map(|v| v.trim_matches('"').to_string())
            })
        })
        .unwrap_or_else(|| "unknown".into());
    let cpu = fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("model name")
                    .map(|v| v.trim_start_matches([' ', '\t', ':']).to_string())
            })
        })
        .unwrap_or_else(|| "unknown".into());
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(0);
    println!("== host: {sys} {release} ({machine}); {distro}; kernel build {version}");
    println!("== cpu: {cpu}; {cpus} CPUs available to this job");

    let mut rep = Report::default();
    rep.row(
        "Host",
        "kernel",
        &release,
        &format!("parsed {}.{}; {sys} {machine}; {distro}", kv.0, kv.1),
    );
    let caps = probes::run_all(&mut rep, kv);
    if no_bench {
    } else if caps.tun {
        bench::run_all(&mut rep, caps.uso);
    } else {
        rep.row(
            "Bench",
            "TUN -> UDP loop",
            "skipped",
            "no usable TUN device in this job",
        );
    }

    println!("=== BEGIN TABLE ===");
    println!("| Area | Feature | Accepted? | Exact result |");
    println!("|---|---|---|---|");
    for [a, f, ok, d] in &rep.rows {
        println!("| {a} | {f} | {ok} | {} |", d.replace('|', "\\|"));
    }
    println!("=== END TABLE ===");
    if rep.unexpected.is_empty() {
        println!(
            "== RESULT: all {} rows consistent with expectations",
            rep.rows.len()
        );
    } else {
        println!("== RESULT: {} unexpected result(s):", rep.unexpected.len());
        for u in &rep.unexpected {
            println!("  - {u}");
        }
        std::process::exit(1);
    }
}
