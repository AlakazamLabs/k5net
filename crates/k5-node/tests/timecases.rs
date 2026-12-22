//! The twenty-five tier-2 time cases (`vectors/control/tier2/t2-kc-*`), run THROUGH the
//! node: a heartbeat is a frame (`GIVE` from a member that is no hub, `HUBGIVE` on that
//! hub's session), a re-root is an `ENTRY` frame, `TICKS` are the clock, `SETTLE` is the
//! operator's command, and `RESTART` is a crash and a start from the simulated disk.
//! The log must be the case's own trace, line for line, and the node must end where the
//! case says. So the node adds nothing to and takes nothing from what `k5-roster` does.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use judge::json::{self, Json};
use judge::timecase::Kc;
use k5node::{Answer, Command, Input, PeerId, Role};
use sim::Host;

fn lines(value: &Json) -> Vec<String> {
    value.list().iter().map(|l| l.text().to_string()).collect()
}

/// The machine under test is the member `alpha`; a heartbeat by `GIVE` comes from the
/// member `bravo`.
struct Run {
    kc: Kc,
    host: Host,
    bravo: PeerId,
    next_command: u64,
}

impl Run {
    fn new(definitions: &[String]) -> Run {
        let kc = Kc::new(definitions);
        let me = kc.world.id_in(&kc.world.state, "alpha");
        let bravo = kc.world.id_in(&kc.world.state, "bravo");
        let disk = sim::setup::disk(&kc, kc.start);
        let mut run = Run {
            kc,
            host: Host::new(Role::Member, me, disk),
            bravo,
            next_command: 0,
        };
        run.host.start();
        run.sessions();
        run
    }

    /// A session with every hub and with `bravo`.
    fn sessions(&mut self) {
        assert!(self.host.ready.is_some(), "{:?}", self.host.alarms);
        let hubs: Vec<PeerId> = self.kc.hubs.values().copied().collect();
        for (n, hub) in hubs.into_iter().enumerate() {
            self.host.session_up(hub, 10 + n as u32);
        }
        self.host.session_up(self.bravo, 1);
    }

    fn session_of(&self, hub: &str) -> (PeerId, u32) {
        let at = self
            .kc
            .hubs
            .keys()
            .position(|name| name == hub)
            .expect("a hub of the case");
        (self.kc.hubs[hub], 10 + at as u32)
    }

    /// The two lines after every event.
    fn status(&self) -> [String; 2] {
        let (top, est) = self.host.node.time();
        [
            format!("> TIME M {} {}", top.unwrap_or(0), est.unwrap_or(0)),
            format!(
                "> LEASE M {}",
                if self.host.node.lease_holds(self.kc.lease) {
                    "yes"
                } else {
                    "no"
                }
            ),
        ]
    }

    /// One event of the case: the lines it writes, before the status.
    fn event(&mut self, words: &[&str]) -> Vec<String> {
        let before = self.host.node.counts();
        match words[0] {
            "GIVE" | "HUBGIVE" => {
                let (bytes, heartbeat) = self.kc.objects[words[1]].clone();
                let (from, session, line) = if words[0] == "HUBGIVE" {
                    let (hub, session) = self.session_of(words[2]);
                    (hub, session, format!("HUBGIVE M {} {}", words[1], words[2]))
                } else {
                    (self.bravo, 1, format!("GIVE M {}", words[1]))
                };
                self.host
                    .frame(from, session, if heartbeat { 0x13 } else { 0x12 }, &bytes);
                let after = self.host.node.counts();
                let did = if after.heartbeats_accepted > before.heartbeats_accepted {
                    "ACCEPT"
                } else if after.rearms > before.rearms {
                    "REARM"
                } else if after.entries_applied > before.entries_applied {
                    "APPLY"
                } else {
                    assert!(
                        after.heartbeats_refused > before.heartbeats_refused
                            || after.entries_refused > before.entries_refused,
                        "{} was neither taken nor refused: {after:?}",
                        words[1]
                    );
                    "REFUSE"
                };
                vec![line, format!("> {did} M {}", words[1])]
            }
            "SETTLE" => {
                self.next_command += 1;
                let id = self.next_command;
                let confirm = self.host.node.time().0;
                self.host.give(Input::Command {
                    id,
                    cmd: Command::TimeSettle { confirm },
                });
                let answer = self
                    .host
                    .answers
                    .iter()
                    .rev()
                    .find(|(n, _)| *n == id)
                    .expect("an answer");
                let line = match &answer.1 {
                    Answer::Done(_) => "> SETTLED M",
                    Answer::Refused(_) => "> REFUSE M settle",
                    other => panic!("{other:?}"),
                };
                vec!["SETTLE M".to_string(), line.to_string()]
            }
            "RESTART" => {
                // `RESTART lost` (control draft 56): the record of the heartbeat, `top`
                // and the flag, which is the node's one `Top` file, is lost at the start.
                let lost = words.get(1) == Some(&"lost");
                if lost {
                    self.host.files.remove(&k5node::FileId::Top);
                }
                self.host.crash();
                self.sessions();
                vec![if lost { "RESTART M lost" } else { "RESTART M" }.to_string()]
            }
            other => panic!("no event {other}"),
        }
    }
}

/// Runs a case's events through the node: the log it writes, and the run.
fn replay(definitions: &[String], events: &[String]) -> (Vec<String>, Run) {
    let mut run = Run::new(definitions);
    let mut wrote: Vec<String> = Vec::new();
    for event in events {
        let words: Vec<&str> = event.split(' ').collect();
        if words[0] == "TICKS" {
            run.host.tick(words[1].parse().expect("a count"));
            wrote.push(format!(
                "# {} TICK lines (one a second), each followed by its > lines; after the last:",
                words[1]
            ));
        } else {
            wrote.extend(run.event(&words));
        }
        wrote.extend(run.status());
    }
    (wrote, run)
}

/// The first line at which two logs part.
fn parting(wrote: &[String], want: &[String]) -> String {
    let at = wrote
        .iter()
        .zip(want)
        .position(|(a, b)| a != b)
        .unwrap_or(wrote.len().min(want.len()));
    format!(
        "line {at}: the node wrote {:?}, the record has {:?} (after {:?})",
        wrote.get(at),
        want.get(at),
        at.checked_sub(1).and_then(|b| wrote.get(b)),
    )
}

#[test]
fn cn138_the_references_record_of_a_lost_record_through_the_node() {
    // The reference's own record of CN138 (control draft 56): a one-machine time case
    // with the event `RESTART lost`. A raise of 10,000; a crash 30 seconds later with
    // the record of the heartbeat, `top` and the flag lost; an older heartbeat refused.
    let record = json::vector("node/cn138-lost-record");
    assert_eq!(record.get("row").text(), "CN138");
    let (wrote, run) = replay(
        &lines(record.get("definitions")),
        &lines(record.get("events")),
    );
    let want = lines(record.get("log, TICK runs summarised as in the time cases"));
    assert!(wrote == want, "{}", parting(&wrote, &want));
    let end = record.get("at the end");
    assert_eq!(
        (
            run.host.node.time(),
            run.host.node.lease_holds(run.kc.lease)
        ),
        (
            (Some(end.get("top").number()), Some(end.get("est").number())),
            matches!(end.get("lease holds"), Json::Bool(true))
        )
    );
}

#[test]
fn the_time_cases_through_the_node_line_for_line() {
    let mut failed = Vec::new();
    for n in 1..=25 {
        let name = format!("t2-kc-{n:02}");
        let case_file = json::case(&format!("tier2/{name}"));
        let (wrote, run) = replay(
            &lines(case_file.get("definitions")),
            &lines(case_file.get("events")),
        );
        let want = lines(case_file.get("trace"));
        if wrote != want {
            let at = wrote
                .iter()
                .zip(&want)
                .position(|(a, b)| a != b)
                .unwrap_or(wrote.len().min(want.len()));
            failed.push(format!(
                "{name}: line {at}: the node wrote {:?}, the case has {:?} (after {:?}); alarms {:?}",
                wrote.get(at),
                want.get(at),
                at.checked_sub(1).and_then(|b| wrote.get(b)),
                run.host.alarms,
            ));
            continue;
        }
        let end = case_file.get("at the end");
        let (top, est) = run.host.node.time();
        let got = (
            top.unwrap_or(0),
            est.unwrap_or(0),
            run.host.node.lease_holds(run.kc.lease),
        );
        let want = (
            end.get("top").number(),
            end.get("est").number(),
            matches!(end.get("lease holds"), Json::Bool(true)),
        );
        if got != want {
            failed.push(format!("{name}: it ends {got:?}, the case has {want:?}"));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
