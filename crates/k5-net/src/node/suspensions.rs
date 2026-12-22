//! What this machine's status says of each suspension in force (control §7: "A machine's
//! status shows every suspension in force: the machine, the notice id, which token key
//! signed it, and how long ago it arrived").
//!
//! The node holds the notices; the control thread keeps what the node doesn't: when each
//! arrived here, and the peers a session of this daemon has carried it to. [`Tracker`]
//! looks after every input, and works only when something about a suspension changed.
//!
//! **When it arrived** is this machine's wall clock, for a person to read, and decides
//! nothing. It is kept across a restart in [`ARRIVED_FILE`] (a line for each notice in
//! force: its id and the seconds since 1970). A notice the state already held at a start
//! and that file does not name has no known arrival, and the status says so.
//!
//! **Whom it was given to** counts the peers a `SUSPENSION` frame went to since this
//! daemon started. K5P does not acknowledge a control frame, so this is what was sent,
//! never what was received.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use k5control::state::KEY_RECORD_LEN;
use k5net_ctl::json::Json;
use k5p_crypto::Provider;
use k5roster::reroot::Machine;

use super::{ControlNode, PeerId, disk};
use crate::tools::{listed_key_fp, name_text, role_name};
use crate::{hex, log};

/// `ctype` of a suspension notice in a frame and a file (control §8.1).
pub const SUSPENSION: u8 = 0x15;

/// The arrivals' file in the state directory.
pub const ARRIVED_FILE: &str = "suspensions-arrived";

/// A notice's own id.
pub type NoticeId = [u8; 8];

/// An approval key that signed a notice, as this machine's roster lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedBy {
    /// Its place among the approval keys, from 1.
    pub key: usize,
    /// How many approval keys the roster lists.
    pub of: usize,
    /// Its fingerprint, as every screen shows it.
    pub fingerprint: String,
}

/// One suspension in force at this machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suspension {
    /// The machine that is cut off.
    pub peer: PeerId,
    /// Its name in the roster (a hub has none).
    pub name: Option<String>,
    /// Its role (control §3.3), if it is a member.
    pub role: Option<u8>,
    /// Whether it is a hub.
    pub hub: bool,
    /// The notice.
    pub notice: NoticeId,
    /// The approval keys that signed it.
    pub signed_by: Vec<SignedBy>,
    /// When it arrived here, in seconds since 1970; `None`: before this daemon started,
    /// and no more is known.
    pub arrived: Option<u64>,
    /// The hubs this daemon has given it to since it started.
    pub given_hubs: usize,
    /// The other machines it has given it to since it started.
    pub given_others: usize,
    /// Other good notices against the same machine that were seen here: another machine
    /// may hold one of them in force.
    pub others: Vec<NoticeId>,
}

/// Seconds since 1970 by this machine's wall clock.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Suspension {
    /// How long ago it arrived, in seconds, at `now` (seconds since 1970).
    pub fn arrived_s(&self, now: u64) -> Option<u64> {
        self.arrived.map(|at| now.saturating_sub(at))
    }

    /// The machine in words: its name, role and whole `peer_id`.
    pub fn who(&self) -> String {
        match (&self.name, self.role) {
            (Some(n), Some(r)) => {
                format!("{n} ({}, peer {})", role_name(r), hex::encode(&self.peer))
            }
            _ if self.hub => format!("hub {}", hex::encode(&self.peer)),
            _ => format!("peer {}", hex::encode(&self.peer)),
        }
    }

    /// The status's line for it. `k5net suspend` and `k5net reinstate` read it back
    /// ([`given_in`], [`notices_in`]).
    pub fn words(&self, now: u64) -> String {
        let by: Vec<String> = self
            .signed_by
            .iter()
            .map(|b| {
                format!(
                    "approval key {} of {} (fingerprint {})",
                    b.key, b.of, b.fingerprint
                )
            })
            .collect();
        let mut t = format!(
            "SUSPENDED: {}: notice {}, signed by {}, {}; {GIVEN}{} hub(s) and {} other machine(s) \
             since this daemon started",
            self.who(),
            hex::encode(&self.notice),
            by.join(" and "),
            match self.arrived_s(now) {
                Some(s) => format!("arrived {s} s ago"),
                None => "arrived before this daemon started".into(),
            },
            self.given_hubs,
            self.given_others
        );
        if !self.others.is_empty() {
            let ids: Vec<String> = self.others.iter().map(|i| hex::encode(i)).collect();
            let _ = write!(t, "{OTHERS}{}", ids.join(", "));
        }
        t
    }

    /// The same as a JSON object.
    pub fn json(&self, j: &mut Json, now: u64) {
        j.begin_object()
            .key("peer_id")
            .str(&hex::encode(&self.peer))
            .key("name")
            .str(self.name.as_deref().unwrap_or("unknown"))
            .key("role")
            .str(match (self.role, self.hub) {
                (Some(r), _) => role_name(r),
                (None, true) => "hub",
                (None, false) => "unknown",
            })
            .key("notice_id")
            .str(&hex::encode(&self.notice))
            .key("signed_by")
            .begin_array();
        for b in &self.signed_by {
            j.begin_object()
                .key("key")
                .num(b.key as u64)
                .key("of")
                .num(b.of as u64)
                .key("fingerprint")
                .str(&b.fingerprint)
                .end_object();
        }
        j.end_array().key("arrived_s");
        match self.arrived_s(now) {
            Some(s) => j.num(s),
            None => j.str("unknown"),
        };
        j.key("given_to")
            .begin_object()
            .key("hubs")
            .num(self.given_hubs as u64)
            .key("others")
            .num(self.given_others as u64)
            .end_object()
            .key("other_notices")
            .begin_array();
        for id in &self.others {
            j.str(&hex::encode(id));
        }
        j.end_array().end_object();
    }
}

const GIVEN: &str = "given to ";
const OTHERS: &str = "; other notices against it seen here: ";

fn number(text: &str) -> Option<usize> {
    let end = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    text[..end].parse().ok()
}

/// From a status: the hubs and the other machines the notice `id` has been given to
/// ([`Suspension::words`]); `None` if the status names no such suspension.
pub fn given_in(status: &str, id: &NoticeId) -> Option<(usize, usize)> {
    let mark = format!(": notice {},", hex::encode(id));
    let line = status
        .lines()
        .find(|l| l.trim_start().starts_with("SUSPENDED: ") && l.contains(&mark))?;
    let rest = &line[line.find(GIVEN)? + GIVEN.len()..];
    let others = &rest[rest.find(" and ")? + " and ".len()..];
    Some((number(rest)?, number(others)?))
}

/// From a status: every notice known there against `peer`, the one in force first, then
/// the others seen.
pub fn notices_in(status: &str, peer: &PeerId) -> Vec<NoticeId> {
    let mark = hex::encode(peer);
    let mut ids = Vec::new();
    for line in status.lines() {
        let Some((who, rest)) = line
            .trim_start()
            .strip_prefix("SUSPENDED: ")
            .and_then(|l| l.split_once(": notice "))
        else {
            continue;
        };
        if !who.contains(&mark) {
            continue;
        }
        ids.extend(rest.get(..16).and_then(hex::decode::<8>));
        if let Some((_, others)) = rest.split_once(OTHERS) {
            ids.extend(others.split(", ").filter_map(hex::decode::<8>));
        }
    }
    ids
}

/// What decides whether the suspensions are read again: the head, the notices in force
/// and the others seen.
type Seen = ([u8; 32], Vec<(NoticeId, Vec<NoticeId>)>);

/// Keeps what the status says of the suspensions in force (module documentation).
pub struct Tracker {
    dir: PathBuf,
    /// A roster has been seen since this start: a notice that appears after that has just
    /// arrived.
    started: bool,
    arrived: BTreeMap<NoticeId, u64>,
    given: BTreeMap<NoticeId, BTreeSet<PeerId>>,
    seen: Option<Seen>,
    given_moved: bool,
}

/// The arrivals the file in `dir` names: nothing if there is none, and one that does not
/// read says so in the log.
fn load(dir: &Path) -> BTreeMap<NoticeId, u64> {
    let unread = |why: &str| {
        log::warn("suspensions-arrived-unread", &[("why", &why)]);
        BTreeMap::new()
    };
    match std::fs::read_to_string(dir.join(ARRIVED_FILE)) {
        Ok(text) => {
            let read: Option<BTreeMap<NoticeId, u64>> = text
                .lines()
                .map(|l| {
                    let (id, at) = l.split_once(' ')?;
                    Some((hex::decode::<8>(id)?, at.parse().ok()?))
                })
                .collect();
            read.unwrap_or_else(|| unread("a line is not `<notice id> <seconds>`"))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
        Err(e) => unread(&e.to_string()),
    }
}

impl Tracker {
    /// The tracker of the state directory `dir`.
    pub fn new(dir: &Path) -> Tracker {
        Tracker {
            dir: dir.to_path_buf(),
            started: false,
            arrived: load(dir),
            given: BTreeMap::new(),
            seen: None,
            given_moved: false,
        }
    }

    /// A `SUSPENSION` frame with this body went out to `peer`.
    pub fn given(&mut self, peer: &PeerId, body: &[u8]) {
        // The notice's id: after the type, the version and the network (control §7).
        let Some(id) = body.get(34..42).and_then(|b| <NoticeId>::try_from(b).ok()) else {
            return;
        };
        self.given_moved |= self.given.entry(id).or_default().insert(*peer);
    }

    /// After an input: the suspensions in force, if anything about them changed.
    pub fn step<P: Provider, N: ControlNode>(
        &mut self,
        p: &P,
        node: &N,
        now: u64,
    ) -> Option<Vec<Suspension>> {
        let machine = node.roster_machine()?;
        let notices = machine.notices();
        if notices.is_empty() && self.seen.as_ref().is_none_or(|(_, n)| n.is_empty()) {
            self.started = true;
            return None;
        }
        let seen: Seen = (
            machine.log().head(),
            notices
                .iter()
                .map(|n| (n.notice_id, node.other_notices(&n.peer_id)))
                .collect(),
        );
        if self.seen.as_ref() == Some(&seen) && !std::mem::take(&mut self.given_moved) {
            return None;
        }
        let in_force: Vec<NoticeId> = seen.1.iter().map(|(id, _)| *id).collect();
        let before = self.arrived.clone();
        let was: Vec<NoticeId> = self
            .seen
            .iter()
            .flat_map(|(_, n)| n.iter().map(|(id, _)| *id))
            .collect();
        for n in notices {
            if self.started && !was.contains(&n.notice_id) {
                self.arrived.insert(n.notice_id, now);
                let keys: Vec<String> = signed_by(p, machine, n)
                    .into_iter()
                    .map(|b| b.fingerprint)
                    .collect();
                let keys = keys.join(",");
                log::warn(
                    "suspension",
                    &[
                        ("peer", &hex::encode(&n.peer_id)),
                        ("notice", &hex::encode(&n.notice_id)),
                        ("signed_by", &keys),
                    ],
                );
            }
        }
        for id in was.iter().filter(|id| !in_force.contains(id)) {
            log::info("suspension-ended", &[("notice", &hex::encode(id))]);
        }
        self.started = true;
        self.arrived.retain(|id, _| in_force.contains(id));
        self.given.retain(|id, _| in_force.contains(id));
        self.seen = Some(seen);
        if self.arrived != before {
            self.save();
        }
        let state = machine.log().state();
        let list = notices
            .iter()
            .map(|n| {
                let member = state.members.iter().find(|m| m.peer_id == n.peer_id);
                let is_hub = |id: &PeerId| state.hubs.iter().any(|h| &h.peer_id == id);
                let given = self.given.get(&n.notice_id);
                let given_hubs = given.map_or(0, |g| g.iter().filter(|p| is_hub(p)).count());
                Suspension {
                    peer: n.peer_id,
                    name: member.map(|m| name_text(&m.name)),
                    role: member.map(|m| m.role),
                    hub: is_hub(&n.peer_id),
                    notice: n.notice_id,
                    signed_by: signed_by(p, machine, n),
                    arrived: self.arrived.get(&n.notice_id).copied(),
                    given_hubs,
                    given_others: given.map_or(0, BTreeSet::len) - given_hubs,
                    others: node.other_notices(&n.peer_id),
                }
            })
            .collect();
        Some(list)
    }

    /// The file says the arrivals of the notices in force; with none it goes.
    fn save(&self) {
        let r = if self.arrived.is_empty() {
            match std::fs::remove_file(self.dir.join(ARRIVED_FILE)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            }
        } else {
            let text: String = self
                .arrived
                .iter()
                .map(|(id, at)| format!("{} {at}\n", hex::encode(id)))
                .collect();
            disk::atomic_write(&self.dir, ARRIVED_FILE, text.as_bytes())
        };
        if let Err(e) = r {
            log::warn("suspensions-arrived-unwritten", &[("why", &e.to_string())]);
        }
    }
}

/// The keys that signed `notice`, as `machine`'s roster lists them.
fn signed_by<P: Provider>(
    p: &P,
    machine: &Machine,
    notice: &k5control::objects::Notice,
) -> Vec<SignedBy> {
    let log = machine.log();
    let admin = &log.state().admin;
    let place = |key: &[u8; KEY_RECORD_LEN]| admin.iter().position(|k| k == key);
    notice
        .approvals
        .iter()
        .map(|(key, _)| SignedBy {
            key: place(key).map_or(0, |i| i + 1),
            of: admin.len(),
            fingerprint: listed_key_fp(p, log, key),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one() -> Suspension {
        Suspension {
            peer: [0xab; 16],
            name: Some("laptop-1".into()),
            role: Some(4),
            hub: false,
            notice: [0x11; 8],
            signed_by: vec![SignedBy {
                key: 1,
                of: 2,
                fingerprint: "aaaa-bbbb".into(),
            }],
            arrived: Some(100),
            given_hubs: 2,
            given_others: 13,
            others: vec![[0x22; 8], [0x33; 8]],
        }
    }

    /// The line names the machine, the notice, the key and the age, and is read back by
    /// the two tools that need it: for that notice and that machine alone.
    #[test]
    fn the_status_line_says_it_and_reads_back() {
        let s = one();
        let line = format!("up 3s\n  {}\n  alarm: x\n", s.words(160));
        assert!(
            line.contains(&format!(
                "SUSPENDED: laptop-1 (laptop, peer {}): notice 1111111111111111, signed by \
                 approval key 1 of 2 (fingerprint aaaa-bbbb), arrived 60 s ago; given to 2 \
                 hub(s) and 13 other machine(s)",
                "ab".repeat(16)
            )),
            "{line}"
        );
        assert_eq!(given_in(&line, &[0x11; 8]), Some((2, 13)));
        assert_eq!(given_in(&line, &[0x22; 8]), None);
        assert_eq!(
            notices_in(&line, &[0xab; 16]),
            [[0x11; 8], [0x22; 8], [0x33; 8]]
        );
        assert!(notices_in(&line, &[0xac; 16]).is_empty());
        let mut hub = one();
        (hub.name, hub.role, hub.hub, hub.arrived) = (None, None, true, None);
        hub.others.clear();
        let line = hub.words(160);
        assert!(line.contains(&format!("SUSPENDED: hub {}: ", "ab".repeat(16))));
        assert!(
            line.contains("arrived before this daemon started"),
            "{line}"
        );
        assert_eq!(notices_in(&line, &[0xab; 16]), [[0x11; 8]]);
    }

    /// The arrivals' file: read back, a broken one counted as none, and gone with the
    /// last notice.
    #[test]
    fn the_arrivals_are_kept_in_a_file() {
        let mut n = [0u8; 4];
        crate::random::os_random(&mut n).unwrap();
        let d = std::env::temp_dir().join(format!("k5arrived-{}", hex::encode(&n)));
        std::fs::create_dir_all(&d).unwrap();
        let mut t = Tracker::new(&d);
        assert!(t.arrived.is_empty());
        t.arrived.insert([7; 8], 1234);
        t.save();
        assert_eq!(Tracker::new(&d).arrived, t.arrived);
        t.arrived.clear();
        t.save();
        assert!(!d.join(ARRIVED_FILE).exists());
        std::fs::write(d.join(ARRIVED_FILE), "not a line\n").unwrap();
        assert!(Tracker::new(&d).arrived.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }
}
