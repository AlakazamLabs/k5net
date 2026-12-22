//! One path manager driven by hand, for the vector and negative tests.

#![allow(dead_code)]

use k5net_path::addr::Addr;
use k5net_path::model::Rng;
use k5net_path::wire::{self, Cand, Probe, Record};
use k5net_path::*;

/// The peer of the tests.
pub const PEER: PeerId = [2; 16];
/// Its session.
pub const S: u32 = 0x10;
/// A hub.
pub const HUB: PeerId = [9; 16];
/// The machine's lane-0 address.
pub fn me() -> Addr {
    Addr::v4([198, 18, 0, 1], 5000)
}
/// The peer's address.
pub fn them() -> Addr {
    Addr::v4([198, 18, 0, 2], 5000)
}
/// The machine's lane-0 local.
pub const L0: LocalId = LocalId(1);

pub fn local(id: u16, lane: u8, addr: Addr) -> Local {
    Local {
        id: LocalId(id),
        lane,
        addr,
        prefix: if addr.is_v4() { 120 } else { 64 },
        kind: IfaceKind::Normal,
    }
}

pub fn host(lane: u8, addr: Addr) -> Record {
    Record {
        kind: 1,
        lane,
        addr,
    }
}

pub fn reflexive(lane: u8, addr: Addr) -> Record {
    Record {
        kind: 2,
        lane,
        addr,
    }
}

/// A machine.
pub struct M {
    pub pm: PathManager,
    pub rng: Rng,
    pub now: u64,
}

/// A probe request seen in the actions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Req {
    pub peer: PeerId,
    pub session: u32,
    pub via: Via,
    pub token: [u8; 8],
    pub tag: [u8; 4],
    pub len: usize,
    pub df: Df,
    pub at: u64,
}

impl M {
    pub fn new(cfg: Config) -> M {
        M {
            pm: PathManager::new(cfg),
            rng: Rng(7),
            now: 0,
        }
    }

    /// A member with one lane-0 address, knowing PEER.
    pub fn member() -> M {
        let mut m = M::new(Config::default());
        m.ev(Input::Locals(&[local(1, 0, me())]));
        m.peer(PEER, false, &[]);
        m
    }

    pub fn ev(&mut self, i: Input<'_>) -> Vec<Action> {
        let mut out = Vec::new();
        self.pm.handle(i, self.now, &mut self.rng, &mut out);
        out
    }

    pub fn peer(&mut self, id: PeerId, hub: bool, roster: &[Addr]) -> Vec<Action> {
        self.ev(Input::PeerUp {
            peer: id,
            hub,
            roster,
            hint: None,
        })
    }

    pub fn up(&mut self, peer: PeerId, session: u32, kind: SessionKind, lanes: u8) -> Vec<Action> {
        self.ev(Input::SessionUp {
            peer,
            session,
            kind,
            lanes,
        })
    }

    pub fn cand(
        &mut self,
        peer: PeerId,
        session: u32,
        generation: u32,
        records: &[Record],
    ) -> Vec<Action> {
        let body = Cand {
            generation,
            records: records.to_vec(),
        }
        .to_bytes()
        .expect("at most 32");
        self.ev(Input::Control {
            peer,
            session,
            ctype: wire::CTYPE_CAND,
            body: &body,
        })
    }

    /// Runs every deadline up to `t`, keeping the session's traffic alive if `traffic`
    /// (an IP packet from `peer` every 10 seconds on `via`), and returns the actions.
    pub fn run(&mut self, t: u64) -> Vec<Action> {
        let mut all = Vec::new();
        while let Some(d) = self.pm.next_deadline(self.now) {
            if d > t {
                break;
            }
            self.now = self.now.max(d);
            let mut out = Vec::new();
            self.pm.tick(self.now, &mut self.rng, &mut out);
            all.extend(out);
            assert!(
                self.pm.next_deadline(self.now).is_none_or(|x| x > self.now),
                "a deadline at {} that tick does not act on",
                self.now
            );
        }
        self.now = self.now.max(t);
        all
    }

    /// An IP packet from `peer` on session `session`, which makes traffic (§6).
    pub fn ip_in(&mut self, peer: PeerId, session: u32, via: Via) -> Vec<Action> {
        self.ev(Input::Packet {
            peer,
            session,
            lane: 0,
            via,
            len: 132,
            what: Carried::Ip,
        })
    }

    /// Answers request `r` as the peer would, from where it was sent, seeing `observed`.
    pub fn answer(&mut self, r: &Req, observed: Addr) -> Vec<Action> {
        let pt = Probe::Response {
            token: r.token,
            tag: r.tag,
            observed,
            req_len: (r.len + 32) as u16,
        }
        .to_vec();
        self.ev(Input::Probe {
            peer: r.peer,
            session: r.session,
            lane: 0,
            via: r.via,
            len: 80,
            plaintext: &pt,
        })
    }

    /// Validates the path to `remote` from L0 for `peer` under `session`: runs until its
    /// request goes, and answers it.
    pub fn validate(&mut self, peer: PeerId, session: u32, remote: Addr) {
        let via = Via::Direct { local: L0, remote };
        for _ in 0..100 {
            let acts = self.run(self.now + 100);
            if let Some(r) = requests(&acts)
                .into_iter()
                .find(|r| r.peer == peer && r.via == via && r.session == session)
            {
                self.now += 10;
                self.answer(&r, me());
                return;
            }
        }
        panic!("no request to {remote:?}");
    }

    /// Runs to `until` in 50 ms steps, answering each request for which `answer` gives
    /// an `observed` address, at once, as a live peer would; and the requests those
    /// answers lead to. Returns every action.
    pub fn run_live(&mut self, until: u64, answer: impl Fn(&Req) -> Option<Addr>) -> Vec<Action> {
        let mut all = Vec::new();
        while self.now < until {
            let t = (self.now + 50).min(until);
            let mut acts = self.run(t);
            while !acts.is_empty() {
                let mut more = Vec::new();
                for r in requests(&acts) {
                    if let Some(observed) = answer(&r) {
                        more.extend(self.answer(&r, observed));
                    }
                }
                all.append(&mut acts);
                acts = more;
            }
        }
        all
    }

    pub fn view(&self, peer: &PeerId, via: Via) -> Option<PathView> {
        self.pm
            .paths(peer, self.now)
            .into_iter()
            .find(|v| v.via == via)
    }
}

/// The probe requests among some actions.
pub fn requests(acts: &[Action]) -> Vec<Req> {
    acts.iter()
        .filter_map(|a| match a {
            Action::SendProbe {
                peer,
                session,
                via,
                df,
                probe: Probe::Request { token, tag, len },
                ..
            } => Some(Req {
                peer: *peer,
                session: *session,
                via: *via,
                token: *token,
                tag: *tag,
                len: *len,
                df: *df,
                at: 0,
            }),
            _ => None,
        })
        .collect()
}

/// The probe responses among some actions: (via, observed, req_len).
pub fn responses(acts: &[Action]) -> Vec<(Via, Addr, u16)> {
    acts.iter()
        .filter_map(|a| match a {
            Action::SendProbe {
                via,
                probe: Probe::Response {
                    observed, req_len, ..
                },
                ..
            } => Some((*via, *observed, *req_len)),
            _ => None,
        })
        .collect()
}

/// The control messages among some actions: (session, ctype, body).
pub fn controls(acts: &[Action]) -> Vec<(u32, u8, Vec<u8>)> {
    acts.iter()
        .filter_map(|a| match a {
            Action::SendControl {
                session,
                ctype,
                body,
                ..
            } => Some((*session, *ctype, body.clone())),
            _ => None,
        })
        .collect()
}

pub fn direct(remote: Addr) -> Via {
    Via::Direct { local: L0, remote }
}
