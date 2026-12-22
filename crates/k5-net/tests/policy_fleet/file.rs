//! The fleet's starting policy as the tests read it: dist/v0.1/fleet-policy.conf with
//! its commented service rows filled in with the oracle's sample port and uncommented,
//! read by network.conf's own reader (`tools::network::rules_of_file`).

#![allow(dead_code)]

/// The shipped file.
pub const SHIPPED: &str = include_str!("../../../../dist/v0.1/fleet-policy.conf");

/// The tests' copy: each `# rule … <PORT>` line uncommented with `port` in place.
pub fn filled(port: u16) -> String {
    SHIPPED
        .lines()
        .map(|l| match l.strip_prefix("# rule ") {
            Some(rest) if rest.contains("<PORT>") => {
                format!("rule {}", rest.replace("<PORT>", &port.to_string()))
            }
            _ => l.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The tests' copy's rules, as a roster holds them (control §3.6).
pub fn rules(port: u16) -> Vec<k5control::state::Rule> {
    k5net_daemon::tools::network::rules_of_file(
        "fleet-policy.conf (the tests' copy)",
        &filled(port),
        &[],
    )
    .expect("the tests' copy reads")
}
