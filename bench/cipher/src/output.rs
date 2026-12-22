//! Human table, the Q1 line, and machine-readable CSV and JSON between markers.

use crate::harness::Row;
use crate::hw::Info;

pub fn print_info(title: &str, info: &Info) {
    println!("== {title}");
    for (k, v) in info {
        println!("  {k}: {v}");
    }
}

pub fn print_table(rows: &[Row]) {
    println!();
    println!(
        "{:<11} {:<18} {:<5} {:>6} {:>9} {:>19} {:>11} {:>9}",
        "provider", "suite", "op", "bytes", "GB/s med", "GB/s min-max", "ns/pkt med", "ops/round"
    );
    for r in rows {
        let med = r.median_ns();
        println!(
            "{:<11} {:<18} {:<5} {:>6} {:>9.3} {:>9.3}-{:<9.3} {:>11.1} {:>9}",
            r.provider,
            r.suite,
            r.op,
            r.size,
            r.gbps(med),
            r.gbps(r.max_ns()),
            r.gbps(r.min_ns()),
            med,
            r.ops_per_round
        );
    }
    println!();
}

/// Q1 rule input: pure Rust (rustcrypto) against the fastest provider,
/// AES-256-GCM at 1408 bytes. "Within 15%" means rustcrypto >= 0.85 x fastest.
pub struct Q1 {
    pub op: &'static str,
    pub rust_gbps: f64,
    pub best_provider: &'static str,
    pub best_gbps: f64,
}

impl Q1 {
    pub fn ratio(&self) -> f64 {
        self.rust_gbps / self.best_gbps
    }
    pub fn within(&self) -> bool {
        self.ratio() >= 0.85
    }
}

pub fn q1(rows: &[Row]) -> Vec<Q1> {
    let mut out = Vec::new();
    for op in ["seal", "open"] {
        let cands: Vec<&Row> = rows
            .iter()
            .filter(|r| r.suite == "aes-256-gcm" && r.size == 1408 && r.op == op)
            .collect();
        let Some(rust) = cands.iter().find(|r| r.provider == "rustcrypto") else {
            continue;
        };
        let best = cands
            .iter()
            .max_by(|a, b| {
                a.gbps(a.median_ns())
                    .partial_cmp(&b.gbps(b.median_ns()))
                    .expect("finite")
            })
            .expect("non-empty");
        if cands.len() < 2 {
            continue;
        }
        out.push(Q1 {
            op,
            rust_gbps: rust.gbps(rust.median_ns()),
            best_provider: best.provider,
            best_gbps: best.gbps(best.median_ns()),
        });
    }
    out
}

pub fn print_q1(q: &[Q1]) {
    for x in q {
        println!(
            "Q1 aes-256-gcm 1408 B {}: rustcrypto {:.3} GB/s, fastest {} {:.3} GB/s, rustcrypto at {:.1}% of fastest -> {}",
            x.op,
            x.rust_gbps,
            x.best_provider,
            x.best_gbps,
            100.0 * x.ratio(),
            if x.within() {
                "within 15%"
            } else {
                "NOT within 15%"
            }
        );
    }
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub fn print_csv(label: &str, rows: &[Row]) {
    println!("=== BEGIN CSV {label} ===");
    println!(
        "label,provider,build,suite,op,bytes,rounds,ops_per_round,ns_median,ns_min,ns_max,gbps_median,gbps_min,gbps_max"
    );
    for r in rows {
        let med = r.median_ns();
        println!(
            "{},{},{},{},{},{},{},{},{:.2},{:.2},{:.2},{:.4},{:.4},{:.4}",
            csv_field(label),
            r.provider,
            csv_field(r.build),
            r.suite,
            r.op,
            r.size,
            r.ns.len(),
            r.ops_per_round,
            med,
            r.min_ns(),
            r.max_ns(),
            r.gbps(med),
            r.gbps(r.max_ns()),
            r.gbps(r.min_ns())
        );
    }
    println!("=== END CSV {label} ===");
}

fn js(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn js_obj(info: &Info) -> String {
    let parts: Vec<String> = info
        .iter()
        .map(|(k, v)| format!("{}:{}", js(k), js(v)))
        .collect();
    format!("{{{}}}", parts.join(","))
}

pub fn print_json(
    label: &str,
    hw: &Info,
    build: &Info,
    fingerprints: &[(String, String)],
    q: &[Q1],
    rows: &[Row],
    load_end: &str,
) {
    println!("=== BEGIN JSON {label} ===");
    let fps: Vec<String> = fingerprints
        .iter()
        .map(|(s, f)| format!("{}:{}", js(s), js(f)))
        .collect();
    let q1s: Vec<String> = q
        .iter()
        .map(|x| {
            format!(
                "{{\"op\":{},\"rustcrypto_gbps\":{:.4},\"fastest_provider\":{},\"fastest_gbps\":{:.4},\"ratio\":{:.4},\"within_15pct\":{}}}",
                js(x.op),
                x.rust_gbps,
                js(x.best_provider),
                x.best_gbps,
                x.ratio(),
                x.within()
            )
        })
        .collect();
    let rs: Vec<String> = rows
        .iter()
        .map(|r| {
            let med = r.median_ns();
            let ns: Vec<String> = r.ns.iter().map(|x| format!("{x:.2}")).collect();
            format!(
                "{{\"provider\":{},\"build\":{},\"suite\":{},\"op\":{},\"bytes\":{},\"ops_per_round\":{},\"ns_median\":{:.2},\"ns_min\":{:.2},\"ns_max\":{:.2},\"gbps_median\":{:.4},\"gbps_min\":{:.4},\"gbps_max\":{:.4},\"ns_rounds\":[{}]}}",
                js(r.provider),
                js(r.build),
                js(r.suite),
                js(r.op),
                r.size,
                r.ops_per_round,
                med,
                r.min_ns(),
                r.max_ns(),
                r.gbps(med),
                r.gbps(r.max_ns()),
                r.gbps(r.min_ns()),
                ns.join(",")
            )
        })
        .collect();
    println!(
        "{{\"label\":{},\"hardware\":{},\"build\":{},\"load_at_end\":{},\"fingerprints\":{{{}}},\"q1\":[{}],\"results\":[{}]}}",
        js(label),
        js_obj(hw),
        js_obj(build),
        js(load_end),
        fps.join(","),
        q1s.join(","),
        rs.join(",")
    );
    println!("=== END JSON {label} ===");
}
