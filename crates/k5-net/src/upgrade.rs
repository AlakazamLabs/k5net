//! Upgrade with rollback (milestone 6): what "healthy" means after a switch,
//! and the watcher that judges it, commits, or rolls back by itself.
//!
//! Both are pure: the watcher is given what it observed at each look ([`Look`]) and the
//! time, and says what to do ([`Action`]). The program that switches the binary and
//! restarts the service runs them (it is the part that touches install paths).
//!
//! **Healthy** is judged against a baseline taken before the switch: only what held
//! before must hold after ([`judge`]). Every role: the process runs and its control plane
//! is running; the roster's epoch is not below the baseline's; no new freeze or re-root
//! conflict; no doctor failure the baseline did not have; no "no longer the signer"
//! alarm. A member: its tunnel up, a normal session with a hub, a heartbeat accepted, and
//! `top` not below the baseline's. A hub: a session with a member or another hub. The
//! signer (no tunnel): caught up, a heartbeat signed since its start, and its signer key
//! the active one.
//!
//! **The watcher** ([`Watcher`]): healthy within the limit (120 s; 180 s for the signer,
//! whose first heartbeat waits for its catch-up) commits. Not healthy by then, or the new
//! process restarted twice (a crash loop), rolls back to the previous version, unless the
//! previous version cannot read what is on disk now (then nothing is rolled back: it is
//! said, and left to a person). The rolled-back version is judged the same way; if it is
//! not healthy either, the watcher stops there and says so: it never loops.

/// The machine's role, for the judge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// A member (an admin's machine included).
    Member,
    /// A hub.
    Hub,
    /// The signer (`tunnel off`).
    Signer,
}

/// What a look at the machine shows: from its control socket's status and doctor, and
/// on the signer from `key --signer --check`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    /// The control socket answered, and the control plane is running (not starting,
    /// not stopped by an alarm).
    pub running: bool,
    /// The tunnel is up (the interface and routes); a signer has none.
    pub tunnel_on: bool,
    /// The roster's epoch it holds.
    pub roster_epoch: u64,
    /// The log is frozen by a fork proof.
    pub frozen: bool,
    /// Two re-roots compete (the conflict alarm).
    pub reroot_conflict: bool,
    /// Doctor's failed checks, by their words.
    pub doctor_fails: Vec<String>,
    /// The control plane's alarms, by their words.
    pub alarms: Vec<String>,
    /// Normal sessions with hubs.
    pub hub_sessions: usize,
    /// Sessions with members (a hub's).
    pub member_sessions: usize,
    /// A heartbeat accepted since the start.
    pub heartbeat_fresh: bool,
    /// The lease clock's `top`.
    pub top: u64,
    /// The signer: caught up since its start.
    pub signer_caught_up: bool,
    /// The signer: heartbeats signed since its start.
    pub heartbeats_signed: u64,
    /// The signer: its signer key opens and is the active one (`key --signer --check`).
    pub signer_key_active: bool,
}

impl Facts {
    /// The facts as lines (`name value`; a list one line per item), as the upgrade keeps
    /// the baseline for its watcher.
    pub fn encode(&self) -> String {
        let mut t = String::new();
        let b = |x: bool| if x { "yes" } else { "no" };
        for (k, v) in [
            ("running", b(self.running)),
            ("tunnel-on", b(self.tunnel_on)),
            ("frozen", b(self.frozen)),
            ("reroot-conflict", b(self.reroot_conflict)),
            ("heartbeat-fresh", b(self.heartbeat_fresh)),
            ("signer-caught-up", b(self.signer_caught_up)),
            ("signer-key-active", b(self.signer_key_active)),
        ] {
            t.push_str(&format!("{k} {v}\n"));
        }
        for (k, v) in [
            ("roster-epoch", self.roster_epoch),
            ("hub-sessions", self.hub_sessions as u64),
            ("member-sessions", self.member_sessions as u64),
            ("top", self.top),
            ("heartbeats-signed", self.heartbeats_signed),
        ] {
            t.push_str(&format!("{k} {v}\n"));
        }
        for f in &self.doctor_fails {
            t.push_str(&format!("doctor-fail {}\n", f.replace('\n', " ")));
        }
        for a in &self.alarms {
            t.push_str(&format!("alarm {}\n", a.replace('\n', " ")));
        }
        t
    }

    /// Reads [`encode`](Self::encode)'s lines; an unknown line is refused.
    pub fn decode(text: &str) -> Result<Facts, String> {
        let mut f = Facts::default();
        for line in text.lines() {
            let (k, v) = line.split_once(' ').unwrap_or((line, ""));
            let yes = || match v {
                "yes" => Ok(true),
                "no" => Ok(false),
                _ => Err(format!("`{line}`")),
            };
            let n = || v.parse::<u64>().map_err(|_| format!("`{line}`"));
            match k {
                "running" => f.running = yes()?,
                "tunnel-on" => f.tunnel_on = yes()?,
                "frozen" => f.frozen = yes()?,
                "reroot-conflict" => f.reroot_conflict = yes()?,
                "heartbeat-fresh" => f.heartbeat_fresh = yes()?,
                "signer-caught-up" => f.signer_caught_up = yes()?,
                "signer-key-active" => f.signer_key_active = yes()?,
                "roster-epoch" => f.roster_epoch = n()?,
                "hub-sessions" => f.hub_sessions = n()? as usize,
                "member-sessions" => f.member_sessions = n()? as usize,
                "top" => f.top = n()?,
                "heartbeats-signed" => f.heartbeats_signed = n()?,
                "doctor-fail" => f.doctor_fails.push(v.to_string()),
                "alarm" => f.alarms.push(v.to_string()),
                _ => return Err(format!("`{line}`: not a baseline line")),
            }
        }
        Ok(f)
    }
}

/// The alarm that says a machine is no longer the signer (k5-node's words).
pub const NOT_SIGNER: &str = "no longer the signer";

/// The number after `what` in `text`, up to the first non-digit.
fn number_after(text: &str, what: &str) -> Option<u64> {
    let at = text.find(what)? + what.len();
    let digits: String = text[at..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

/// The facts of a look, from what `k5net doctor`, `k5net status` and `k5net node-status`
/// print (each as the daemon writes it: `doctor`'s `<state> <name> <detail>` lines;
/// `status`'s head line, its `peer <id>` and `  session <kind>,` lines and its
/// `  alarm:` lines; the node's status with its `hub head <id>` lines, `top Some(…)`,
/// the heartbeat's word, `caught up:` and the counts), and on the signer whether
/// `k5net key --signer --check` passed.
pub fn read_facts(doctor: &str, status: &str, node_status: &str, signer_key_active: bool) -> Facts {
    let mut f = Facts {
        signer_key_active,
        ..Facts::default()
    };
    for line in doctor.lines() {
        let mut w = line.split_whitespace();
        let (Some(state), Some(name)) = (w.next(), w.next()) else {
            continue;
        };
        let detail = w.collect::<Vec<_>>().join(" ");
        if state == "fail" {
            f.doctor_fails.push(format!("{name} {detail}"));
        }
        if name == "roster" {
            f.running = state != "fail" && detail.starts_with("ready");
            f.roster_epoch = number_after(&detail, "epoch ").unwrap_or(0);
        }
    }
    f.frozen =
        status.contains("FROZEN by a fork proof") || doctor.contains("FROZEN by a fork proof");
    f.tunnel_on = status.starts_with("up ");
    for line in status.lines() {
        if let Some(a) = line.trim_start().strip_prefix("alarm: ") {
            f.alarms.push(a.to_string());
        }
    }
    f.reroot_conflict = f.alarms.iter().any(|a| a.starts_with("a re-root conflict"));
    let hubs: Vec<&str> = node_status
        .lines()
        .filter_map(|l| l.strip_prefix("hub head "))
        .filter_map(|l| l.split(' ').next())
        .collect();
    let mut peer: Option<&str> = None;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("peer ") {
            peer = rest.split_whitespace().next();
        } else if let (Some(id), Some(rest)) = (peer, line.strip_prefix("  session ")) {
            let kind = rest.split(',').next().unwrap_or("none");
            if hubs.contains(&id) {
                if kind == "normal" {
                    f.hub_sessions += 1;
                }
            } else if kind != "none" {
                f.member_sessions += 1;
            }
            peer = None;
        }
    }
    f.heartbeat_fresh =
        node_status.contains("Fresh by a heartbeat") || node_status.contains("Fresh by a re-arm");
    f.top = number_after(node_status, "top Some(").unwrap_or(0);
    f.signer_caught_up = node_status.contains("caught up: true");
    f.heartbeats_signed = number_after(node_status, "heartbeats_signed: ").unwrap_or(0);
    f
}

/// What [`judge`] finds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Everything that held before holds.
    Healthy,
    /// Not yet: what does not hold, in words.
    NotYet(Vec<String>),
}

/// Whether `now` is healthy for a machine of `role`, against the baseline `before`.
pub fn judge(role: Role, before: &Facts, now: &Facts) -> Verdict {
    let mut not = Vec::new();
    let mut need = |ok: bool, what: &str| {
        if !ok {
            not.push(what.to_string());
        }
    };
    need(now.running, "the control plane is not running");
    need(
        now.roster_epoch >= before.roster_epoch,
        "the roster's epoch is below the one before the upgrade",
    );
    need(
        !now.frozen || before.frozen,
        "the log is frozen, and was not before",
    );
    need(
        !now.reroot_conflict || before.reroot_conflict,
        "a re-root conflict, not there before",
    );
    for f in &now.doctor_fails {
        need(
            before.doctor_fails.contains(f),
            &format!("doctor fails a check it passed before: {f}"),
        );
    }
    need(
        !now.alarms.iter().any(|a| a.contains(NOT_SIGNER))
            || before.alarms.iter().any(|a| a.contains(NOT_SIGNER)),
        "the alarm \"no longer the signer\"",
    );
    match role {
        Role::Member => {
            need(now.tunnel_on || !before.tunnel_on, "the tunnel is not up");
            need(
                now.hub_sessions > 0 || before.hub_sessions == 0,
                "no normal session with a hub",
            );
            need(
                now.heartbeat_fresh || !before.heartbeat_fresh,
                "no heartbeat accepted since the start",
            );
            need(
                now.top >= before.top,
                "the lease clock's top is below the one before",
            );
        }
        Role::Hub => {
            need(now.tunnel_on || !before.tunnel_on, "the tunnel is not up");
            need(
                now.member_sessions + now.hub_sessions > 0
                    || before.member_sessions + before.hub_sessions == 0,
                "no session with a member or another hub",
            );
        }
        Role::Signer => {
            need(now.signer_caught_up, "the signer has not caught up");
            need(
                now.heartbeats_signed > 0,
                "the signer has signed no heartbeat since its start",
            );
            need(
                now.signer_key_active,
                "the signer key does not open, or is not the active one",
            );
            need(
                now.hub_sessions > 0 || before.hub_sessions == 0,
                "no normal session with a hub",
            );
        }
    }
    if not.is_empty() {
        return Verdict::Healthy;
    }
    Verdict::NotYet(not)
}

/// The limit, in seconds, for a machine of `role` to be healthy after a switch.
pub fn limit(role: Role) -> u64 {
    match role {
        Role::Signer => 180,
        Role::Member | Role::Hub => 120,
    }
}

/// Restarts of the new process that make a crash loop.
pub const CRASH_LOOP: u32 = 2;

/// One look at the machine, at a time in seconds since the switch began.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Look {
    /// Seconds since the version being judged was started.
    pub secs: u64,
    /// Times its process restarted since it was started.
    pub restarts: u32,
    /// What it shows, if its control socket answered.
    pub facts: Option<Facts>,
}

/// What the watcher says to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Look again.
    Wait,
    /// The new version is healthy: keep it (the previous one is kept as the one to roll
    /// back to).
    Commit,
    /// Switch back to the previous version and restart it; then look again.
    RollBack(String),
    /// Done, with the outcome in words (said, and logged).
    Done(Outcome),
}

/// How an upgrade ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The new version runs, healthy.
    Committed,
    /// The new version was not healthy; the previous one runs again, healthy.
    RolledBack(String),
    /// The new version was not healthy, and the previous one cannot read what is on disk
    /// now: nothing was rolled back; a person decides.
    NotRolledBack(String),
    /// The previous version, rolled back to, is not healthy either: the watcher stopped.
    RollbackFailed(String),
}

/// The watcher's state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Watcher {
    role: Role,
    before: Facts,
    /// Why a rollback cannot run (the previous version does not read what is on disk),
    /// if so.
    no_rollback: Option<String>,
    /// Judging the rolled-back version, and why it was rolled back.
    rolled_back: Option<String>,
    /// Over.
    done: bool,
}

impl Watcher {
    /// A watcher for a machine of `role`, its baseline `before`; `no_rollback` says why the
    /// previous version may not run again, if it may not ([`crate::release::rollback_reads`],
    /// or a release marked "no automatic rollback").
    pub fn new(role: Role, before: Facts, no_rollback: Option<String>) -> Watcher {
        Watcher {
            role,
            before,
            no_rollback,
            rolled_back: None,
            done: false,
        }
    }

    /// The next action, after a look.
    pub fn step(&mut self, look: &Look) -> Action {
        if self.done {
            return Action::Wait;
        }
        let verdict = look
            .facts
            .as_ref()
            .map(|f| judge(self.role, &self.before, f));
        let failed = if look.restarts >= CRASH_LOOP {
            Some(format!(
                "its process restarted {} times (a crash loop)",
                look.restarts
            ))
        } else if verdict == Some(Verdict::Healthy) {
            None
        } else if look.secs >= limit(self.role) {
            Some(match verdict {
                Some(Verdict::NotYet(why)) => format!(
                    "not healthy within {} s: {}",
                    limit(self.role),
                    why.join("; ")
                ),
                _ => format!(
                    "its control socket did not answer within {} s",
                    limit(self.role)
                ),
            })
        } else {
            return Action::Wait;
        };
        match (failed, self.rolled_back.take()) {
            (None, None) => {
                self.done = true;
                Action::Commit
            }
            (None, Some(why)) => {
                self.done = true;
                Action::Done(Outcome::RolledBack(why))
            }
            (Some(why), None) => {
                if let Some(reason) = &self.no_rollback {
                    self.done = true;
                    return Action::Done(Outcome::NotRolledBack(format!(
                        "the new version: {why}; and {reason}"
                    )));
                }
                self.rolled_back = Some(why.clone());
                Action::RollBack(why)
            }
            (Some(why), Some(first)) => {
                self.done = true;
                Action::Done(Outcome::RollbackFailed(format!(
                    "the new version: {first}; the previous one, rolled back to: {why}"
                )))
            }
        }
    }
}

#[cfg(test)]
mod tests;
