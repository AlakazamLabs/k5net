//! The node-network rows: several real nodes on one clock, replaying the reference's
//! records under `vectors/control/ref/node/` line for line (the grammar is in
//! `vectors/control/README.md`).
//!
//! CN136 (control draft 55): a site's power is cut while the signer is silent. Two hubs
//! and a member start again together; each hub hands the member the heartbeat it SAVED,
//! and the member is re-armed. In half (b) one hub lost its record in the cut.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use std::collections::BTreeMap;

use judge::json::{self, Json};
use judge::timecase::Kc;
use k5node::files::{read_est, read_top};
use k5node::{FileId, PeerId, Role};
use sim::setup::{disk, member, started, world};
use sim::{Host, P};

const HEARTBEAT: u8 = 0x13;
const NAMES: [&str; 3] = ["ha", "hb", "M"];

struct Net {
    kc: Kc,
    hosts: BTreeMap<&'static str, Host>,
    ids: BTreeMap<&'static str, PeerId>,
    signer: PeerId,
    /// The sessions that are up, as (a, b) with a before b in `NAMES`.
    sessions: Vec<(&'static str, &'static str)>,
    /// Whether each hub's session with the signer is up.
    with_signer: Vec<&'static str>,
    log: Vec<String>,
}

fn name(of: &str) -> &'static str {
    NAMES
        .iter()
        .copied()
        .find(|n| *n == of)
        .unwrap_or_else(|| panic!("no machine {of}"))
}

impl Net {
    /// Two hubs and the member `alpha` as `M`, each started with `top` and `est` 900.
    fn new() -> Net {
        let kc = world(&["HUBS 2", "HB h1000 s1 1000 0 on", "HB h1100 s1 1100 0 on"]);
        let ids = BTreeMap::from([
            ("ha", kc.hubs["ha"]),
            ("hb", kc.hubs["hb"]),
            ("M", member(&kc, "alpha")),
        ]);
        let signer = kc
            .world
            .state
            .members
            .iter()
            .find(|m| m.role == 5)
            .expect("the signer's machine is a member")
            .peer_id;
        let mut hosts = BTreeMap::new();
        for who in NAMES {
            let role = if who == "M" { Role::Member } else { Role::Hub };
            let host = started(role, ids[who], disk(&kc, Some((900, 900))));
            assert!(host.ready.is_some(), "{who}: {:?}", host.alarms);
            hosts.insert(who, host);
        }
        let mut net = Net {
            kc,
            hosts,
            ids,
            signer,
            sessions: Vec::new(),
            with_signer: Vec::new(),
            log: Vec::new(),
        };
        // From the beginning each hub has a session with the member.
        for hub in ["ha", "hb"] {
            net.connect(hub, "M");
        }
        for host in net.hosts.values_mut() {
            host.sent.clear();
        }
        net
    }

    fn host(&mut self, who: &str) -> &mut Host {
        self.hosts.get_mut(who).expect("a machine")
    }

    /// The name of a heartbeat's bytes.
    fn named(&self, bytes: &[u8]) -> &'static str {
        ["h1000", "h1100", "held"]
            .into_iter()
            .find(|n| self.kc.objects.get(*n).is_some_and(|(b, _)| b == bytes))
            .unwrap_or("the heartbeat it started with")
    }

    /// A session between two machines comes up at both.
    fn connect(&mut self, a: &'static str, b: &'static str) {
        let (ia, ib) = (self.ids[a], self.ids[b]);
        self.host(a).session_up(ib, 1);
        self.host(b).session_up(ia, 1);
        self.sessions.push((a, b));
    }

    /// `from` hands `to` a heartbeat on their session: what `to` did with it.
    fn hand(&mut self, from: &str, to: &str, bytes: &[u8]) -> &'static str {
        let from = self.ids[from];
        let host = self.host(to);
        let before = host.node.counts();
        host.frame(from, 1, HEARTBEAT, bytes);
        let after = host.node.counts();
        if after.heartbeats_accepted > before.heartbeats_accepted {
            "ACCEPT"
        } else if after.rearms > before.rearms {
            "REARM"
        } else {
            assert!(
                after.heartbeats_refused > before.heartbeats_refused,
                "{after:?}"
            );
            "REFUSE"
        }
    }

    /// Takes the heartbeat `from` has asked to send to `to`, if any.
    fn take_send(&mut self, from: &str, to: &str) -> Option<Vec<u8>> {
        let to = self.ids[to];
        let sent = &mut self.host(from).sent;
        let at = sent
            .iter()
            .position(|(peer, ctype, _)| *peer == to && *ctype == HEARTBEAT)?;
        Some(sent.remove(at).2)
    }

    /// After every event: each machine's time, then the member's lease.
    fn status(&mut self) {
        for who in NAMES {
            let (top, est) = self.hosts[who].node.time();
            self.log.push(format!(
                "> TIME {who} {} {}",
                top.unwrap_or(0),
                est.unwrap_or(0)
            ));
        }
        let lease = self.hosts["M"].node.lease_holds(86_400);
        self.log
            .push(format!("> LEASE M {}", if lease { "yes" } else { "no" }));
    }

    /// One event of the record.
    fn event(&mut self, line: &str) {
        self.log.push(line.to_string());
        let words: Vec<&str> = line.split(' ').collect();
        match words[0] {
            "SIGNER" => {
                let hub = name(words[1]);
                if !self.with_signer.contains(&hub) {
                    let signer = self.signer;
                    self.host(hub).session_up(signer, 2);
                    self.with_signer.push(hub);
                }
                let bytes = self.kc.objects[words[2]].0.clone();
                let signer = self.signer;
                let host = self.host(hub);
                let before = host.node.counts();
                host.frame(signer, 2, HEARTBEAT, &bytes);
                let accepted = host.node.counts().heartbeats_accepted > before.heartbeats_accepted;
                self.log.push(format!(
                    "> {} {hub} {}",
                    if accepted { "ACCEPT" } else { "REFUSE" },
                    words[2]
                ));
            }
            "HUBGIVE" => {
                // The hub pushes what it accepted: the node asked for exactly this send.
                let hub = name(words[3]);
                let bytes = self
                    .take_send(hub, "M")
                    .unwrap_or_else(|| panic!("{hub} has nothing to hand M at {line:?}"));
                assert_eq!(self.named(&bytes), words[2], "{line}");
                let did = self.hand(hub, "M", &bytes);
                self.log.push(format!("> {did} M {}", words[2]));
            }
            "TICKS" => {
                let n: u64 = words[1].parse().expect("a count");
                for host in self.hosts.values_mut() {
                    host.tick(n);
                }
            }
            "CUT" => {
                // Every machine stops and starts at the same instant.
                for who in NAMES {
                    self.host(who).crash();
                    assert!(self.hosts[who].ready.is_some(), "{who}");
                }
                self.sessions.clear();
                self.with_signer.clear();
            }
            "LOSE" => {
                // Right after the cut: the machine's one record of the heartbeat, `top`
                // and the flag was lost in it, and it started without it. The cut's own
                // lines show it before that is known; from here it has started from
                // what is left on its disk.
                let who = name(words[1]);
                self.host(who).files.remove(&FileId::Top);
                self.host(who).crash();
                assert!(self.hosts[who].ready.is_some(), "{who}");
            }
            "SESSION" => {
                let (hub, m) = (name(words[1]), name(words[2]));
                for who in [hub, m] {
                    self.host(who).sent.clear();
                }
                self.connect(hub, m);
                // What each side hands the other was decided as its session came up.
                let from_hub = self.take_send(hub, m);
                let from_m = self.take_send(m, hub);
                for (from, to, bytes) in [(hub, m, from_hub), (m, hub, from_m)] {
                    match bytes {
                        Some(bytes) => {
                            let what = self.named(&bytes);
                            self.log.push(format!("> HAND {from} {to} {what}"));
                            let did = self.hand(from, to, &bytes);
                            self.log.push(format!("> {did} {to} {what}"));
                        }
                        None => self.log.push(format!("> HAND {from} {to} nothing")),
                    }
                }
            }
            other => panic!("no event {other}"),
        }
        self.status();
    }
}

fn replay(half: &Json) -> Net {
    let want: Vec<String> = half
        .get("log")
        .list()
        .iter()
        .map(|l| l.text().to_string())
        .collect();
    let events: Vec<&String> = want.iter().filter(|l| !l.starts_with('>')).collect();
    let mut net = Net::new();
    for event in events {
        net.event(event);
    }
    let at = net
        .log
        .iter()
        .zip(&want)
        .position(|(a, b)| a != b)
        .unwrap_or(net.log.len().min(want.len()));
    assert!(
        net.log == want,
        "line {at}: the nodes wrote {:?}, the record has {:?} (after {:?})",
        net.log.get(at),
        want.get(at),
        at.checked_sub(1).and_then(|b| net.log.get(b)),
    );
    // Where each machine ends, and what is on its disk.
    let end = half.get("at the end");
    for who in NAMES {
        let want = end.get(who);
        let host = &net.hosts[who];
        let top = host
            .files
            .get(&FileId::Top)
            .map(|b| read_top(&P, b).expect("its file"));
        let holds = match top.as_ref().and_then(|t| t.heartbeat.as_deref()) {
            Some(bytes) => net.named(bytes),
            None => "nothing",
        };
        let saved_est = host
            .files
            .get(&FileId::Est)
            .map(|b| read_est(&P, b).expect("its file"));
        assert_eq!(
            (
                host.node.time(),
                saved_est,
                holds,
                top.is_some_and(|t| t.heartbeat.is_some()),
            ),
            (
                (
                    Some(want.get("top").number()),
                    Some(want.get("est").number())
                ),
                Some(want.get("saved est").number()),
                want.get("holds").text(),
                matches!(want.get("rule 7's flag"), Json::Bool(true)),
            ),
            "{who} at the end"
        );
    }
    let m = end.get("M");
    assert_eq!(
        net.hosts["M"].node.lease_holds(86_400),
        matches!(m.get("lease holds"), Json::Bool(true))
    );
    assert_eq!(
        net.hosts["M"].node.machine().expect("running").rearmed(),
        matches!(m.get("re-armed"), Json::Bool(true))
    );
    net
}

#[test]
fn cn136_a_site_cut_the_member_is_re_armed_from_what_the_hubs_saved() {
    let record = json::vector("node/cn136-site-cut");
    assert_eq!(record.get("row").text(), "CN136");
    let net = replay(record.get("(a) every machine keeps its heartbeat"));
    assert_eq!(net.hosts["M"].node.counts().rearms, 1);
}

#[test]
fn cn136_b_a_hub_that_lost_its_record_hands_nothing_and_the_member_waits_for_the_signer() {
    let record = json::vector("node/cn136-site-cut");
    let net = replay(record.get("(b) hb's saved heartbeat lost"));
    assert_eq!(net.hosts["M"].node.counts().rearms, 0);
}
