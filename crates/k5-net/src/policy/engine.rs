//! One machine's packet policy, as §3 orders it: the form (§3.1), then the flow (§3.2),
//! with the fragment table (§4.3), the refusal log and the counters (§6). The data loop
//! calls [`Engine::check`] on every packet it takes out of a session with a peer and on
//! every packet it puts into one (`crate::dataplane`); its tests follow §8's cases.
//!
//! **Allocation.** A packet of a flow already in the table allocates nothing. What can
//! allocate is a peer's first entry in a table (its counters, its share of the flow
//! table), the growth of a table to a size it has not had before, and the working state's
//! change ([`Engine::set_rules`]). The counters by reason are a fixed array, and
//! [`Engine::sweep`] removes dead entries in place.

use std::collections::HashMap;

use super::flow::{End, FlowKey, FlowProto, FlowTable, Limits, Refused, Seg, Stepped};
use super::form::{self, Addrs, Dir, Drop, Packet, Proto, Upper};
use super::frag::{FragKey, FragRefused, FragTable};
use super::refusal::{Reason, Refusal, RefusalLog};
use super::{Kind, PeerId, Rules};

/// What the engine said of a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// It passes.
    Pass,
    /// It is dropped, for this reason.
    Drop(Why),
}

/// How a packet passed (§3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum By {
    /// A rule matched the end that sent it (§3.2 step 3): it made the entry (`entry`), or
    /// made that end an opener of the entry there was.
    Rule {
        /// The end whose packet it was.
        end: End,
        /// Whether it made the entry.
        entry: bool,
    },
    /// It belongs to a flow in the table, and its end may send it there (§3.2 step 2).
    Flow,
    /// An ICMP error quoting a packet of a flow of this peer (§3.2 step 1).
    Error,
    /// A later fragment, by the fragment table (§4.3).
    Fragment,
}

/// Why a packet was dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// The session's peer, or this machine, is not a member of the working state.
    NotMember,
    /// §3.1.
    Form(Drop),
    /// §3.2 step 3: no flow, and no rule, while `may_talk` is true for the two machines
    /// (or a packet that end may not send on its flow). Recorded "no rule" (§6).
    NoRule,
    /// §3.2 step 3: no flow, and `may_talk` is false for the two machines (§1): recorded
    /// "the peer may not talk", not "no rule" (§6, policy draft 7).
    MayNotTalk,
    /// §3.2 step 1: an ICMP error that quotes no packet of a flow of this peer.
    ErrorNoFlow,
    /// §4.1: the peer's share of the flow table is full.
    TableFull,
    /// §3.2 step 3: an echo reply that step 2 did not pass, because it belongs to no
    /// flow or because the end that opened its flow sent it (it can't open one).
    /// Counted, not recorded, not answered (the authors' rulings;
    /// policy draft 6).
    CannotOpen,
    /// §4.3: a later fragment with no entry, below `hdr_end`, or whose flow is gone.
    Fragment(FragRefused),
}

impl Why {
    /// Whether §3.2 answers the refused packet with ICMP "administratively prohibited"
    /// (at most 10 a second per peer, which the data loop counts): a refusal of step 3,
    /// whichever its reason, "no rule" or "the peer may not talk".
    pub fn answered(self) -> bool {
        matches!(self, Why::NoRule | Why::MayNotTalk)
    }
}

/// What was dropped, per peer (§6).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerCounts {
    /// By §3.1, by reason, in [`Drop::ALL`]'s order ([`PeerCounts::form_of`]).
    pub form: [u64; Drop::ALL.len()],
    /// By §3.2 (no rule, an ICMP error of no flow, a later fragment refused).
    pub flow: u64,
    /// Flows refused for a full table.
    pub table_full: u64,
    /// Packets on a session whose peer is no member the rules know, or is suspended, or
    /// at a machine that is itself no member (a hub, §3: "on a session with a hub there
    /// are no such packets").
    pub not_member: u64,
}

impl PeerCounts {
    /// The §3.1 drops for one reason.
    pub fn form_of(&self, d: Drop) -> u64 {
        Drop::ALL
            .iter()
            .position(|x| *x == d)
            .map_or(0, |i| self.form[i])
    }

    /// Every packet dropped, for whatever reason.
    pub fn dropped(&self) -> u64 {
        self.form.iter().sum::<u64>() + self.flow + self.table_full + self.not_member
    }

    /// Each reason with packets dropped for it, by name (§6's counters, as the status and
    /// the metrics show them): §3.1's by [`Drop::name`], then `flow` (§3.2), `table_full`
    /// and `not_member`.
    pub fn by_reason(&self) -> Vec<(&'static str, u64)> {
        Drop::ALL
            .iter()
            .map(|d| (d.name(), self.form_of(*d)))
            .chain([
                ("flow", self.flow),
                ("table_full", self.table_full),
                ("not_member", self.not_member),
            ])
            .filter(|(_, n)| *n > 0)
            .collect()
    }
}

/// A record's protocol and ports for a packet refused before §3.1 or in it: neither
/// (policy draft 9, §6: "a record carries the protocol and the ports only of a packet that
/// passed §3.1"). The record's 0 is "not read" (`refusal::Refusal`).
pub const UNREAD: (u8, (u16, u16)) = (0, (0, 0));

/// A record's protocol and ports for a packet that passed §3.1: TCP's and UDP's ports, an
/// echo's identifier in both.
fn fields(p: &Packet) -> (u8, (u16, u16)) {
    match p.upper {
        Upper::Tcp { ports, .. } => (6, (ports.src, ports.dst)),
        Upper::Udp { ports } => (17, (ports.src, ports.dst)),
        Upper::Echo { id, .. } => (Proto::Icmp.number(p.v6()), (id, id)),
        _ => (p.proto.map_or(0, |x| x.number(p.v6())), (0, 0)),
    }
}

/// The engine of one machine.
#[derive(Clone, Debug, Default)]
pub struct Engine {
    me: PeerId,
    /// This machine as the rules know it (kept with them, not looked up per packet).
    mine: Option<super::Member>,
    rules: Rules,
    flows: FlowTable,
    frags: FragTable,
    log: RefusalLog,
    counts: HashMap<PeerId, PeerCounts>,
}

impl Engine {
    /// The engine of the machine `me`, with no rules yet (everything is refused).
    pub fn new(me: PeerId, limits: Limits) -> Engine {
        Engine {
            me,
            flows: FlowTable::new(limits),
            ..Engine::default()
        }
    }

    /// The working state changed (§4.2): the new rules and members; every flow is checked
    /// again opener by opener, every entry of a peer that is no longer a member (or is
    /// suspended) goes, and so do the fragment entries of every flow that went.
    pub fn set_rules(&mut self, rules: Rules, now: u64) {
        self.rules = rules;
        self.mine = self.rules.member(&self.me).copied();
        let rules = &self.rules;
        let me = self.me;
        self.flows
            .recheck(&|k, end| rules.allows_end(&me, k, end), &|p| {
                rules.member(p).is_some_and(|m| !m.suspended)
            });
        let flows = &self.flows;
        self.frags.retain(now, &|f| flows.get(f, now).is_some());
    }

    /// The rules in force.
    pub fn rules(&self) -> &Rules {
        &self.rules
    }

    /// The refusal log.
    pub fn log(&self) -> &RefusalLog {
        &self.log
    }

    /// A peer's counters.
    pub fn counts(&self, peer: &PeerId) -> Option<&PeerCounts> {
        self.counts.get(peer)
    }

    /// The flow table.
    pub fn flows(&self) -> &FlowTable {
        &self.flows
    }

    /// The fragment table.
    pub fn frags(&self) -> &FragTable {
        &self.frags
    }

    /// Every peer's counters.
    pub fn all_counts(&self) -> impl Iterator<Item = (&PeerId, &PeerCounts)> {
        self.counts.iter()
    }

    /// Removes the flow and fragment entries dead at `now`, in place (no allocation): the
    /// tables otherwise drop a dead entry only when its key is met again or a limit is
    /// reached.
    pub fn sweep(&mut self, now: u64) {
        self.flows.sweep(now);
        let flows = &self.flows;
        self.frags.retain(now, &|f| flows.get(f, now).is_some());
    }

    /// One refusal for the log, with the protocol and ports `fields` gives ([`UNREAD`] for
    /// a packet that did not pass §3.1: policy draft 9, §6).
    fn refuse(
        &mut self,
        now: u64,
        peer: &PeerId,
        dir: Dir,
        fields: (u8, (u16, u16)),
        reason: Reason,
    ) {
        let (proto, ports) = fields;
        self.log.record(Refusal {
            at_ms: now,
            peer: *peer,
            proto,
            ports,
            dir,
            reason,
        });
    }

    /// §3 for one packet's plaintext on the normal session with `peer`, going `dir`, at
    /// `now` (milliseconds).
    pub fn check(&mut self, now: u64, peer: &PeerId, dir: Dir, pkt: &[u8]) -> Verdict {
        match self.check_by(now, peer, dir, pkt) {
            Ok(_) => Verdict::Pass,
            Err(why) => Verdict::Drop(why),
        }
    }

    /// [`Engine::check`], saying how a packet that passes passed.
    pub fn check_by(&mut self, now: u64, peer: &PeerId, dir: Dir, pkt: &[u8]) -> Result<By, Why> {
        // A hub, a machine outside the working state, or a suspended member (§4.2, AN11)
        // has no packets here; nor has this machine if it is no member itself (a hub), or
        // is suspended (policy draft 9, §3: "the session's peer, or this machine itself, is
        // no member of the working state that may send packets"). Such a packet is not
        // parsed, and its record carries no protocol and no ports.
        let (Some(pm), Some(mm)) = (
            self.rules.member(peer).filter(|m| !m.suspended),
            self.mine.as_ref().filter(|m| !m.suspended),
        ) else {
            self.counts.entry(*peer).or_default().not_member += 1;
            self.refuse(now, peer, dir, UNREAD, Reason::NotMember);
            return Err(Why::NotMember);
        };
        let addrs = Addrs {
            peer_v4: pm.v4,
            peer_v6: pm.v6,
            my_v4: mm.v4,
            my_v6: mm.v6,
        };
        let p = match form::parse(pkt, dir, &addrs) {
            Ok(p) => p,
            Err(d) => {
                if let Some(i) = Drop::ALL.iter().position(|x| *x == d) {
                    self.counts.entry(*peer).or_default().form[i] += 1;
                }
                let reason = match d {
                    Drop::BadSource => Some(Reason::BadSource),
                    Drop::BadDestination => Some(Reason::BadDestination),
                    Drop::NotCarried => Some(Reason::NotCarried),
                    _ => None,
                };
                if let Some(r) = reason {
                    self.refuse(now, peer, dir, UNREAD, r);
                }
                return Err(Why::Form(d));
            }
        };
        let fkey = p.frag.map(|f| FragKey {
            peer: *peer,
            src: p.src,
            dst: p.dst,
            id: f.id,
            v4_proto: f.v4_proto,
        });
        // A later fragment: the fragment table alone.
        if p.upper == Upper::Later {
            let refused = match (fkey, p.frag) {
                (Some(k), Some(f)) => match self.frags.later(&k, f.offset, now) {
                    Ok(flow) if self.flows.get(&flow, now).is_some() => None,
                    Ok(_) => Some(FragRefused::FlowGone),
                    Err(e) => Some(e),
                },
                _ => Some(FragRefused::NoEntry),
            };
            let Some(r) = refused else {
                return Ok(By::Fragment);
            };
            self.counts.entry(*peer).or_default().flow += 1;
            return Err(Why::Fragment(r));
        }
        let from = match dir {
            Dir::In => End::Peer,
            Dir::Out => End::Me,
        };
        // §3.2 step 1: an ICMP error passes only on a flow of this peer, quoting a packet
        // the receiving end of the error sent to the other end. It never opens one.
        if let Upper::Error { quoted } = p.upper {
            let flow = quoted.and_then(|q| {
                let proto = match q.proto {
                    Proto::Tcp => FlowProto::Tcp,
                    Proto::Udp => FlowProto::Udp,
                    Proto::Icmp => FlowProto::Echo,
                };
                // In: the quoted packet went from this machine to the peer; out, the mirror.
                let (mine, theirs) = match dir {
                    Dir::In => ((q.src, q.ports.src), (q.dst, q.ports.dst)),
                    Dir::Out => ((q.dst, q.ports.dst), (q.src, q.ports.src)),
                };
                let k = FlowKey {
                    peer: *peer,
                    proto,
                    peer_addr: theirs.0,
                    peer_port: theirs.1,
                    my_addr: mine.0,
                    my_port: mine.1,
                };
                self.flows.get(&k, now).map(|_| k)
            });
            return match flow {
                Some(k) => {
                    self.made_fragment(&p, fkey, k, now);
                    Ok(By::Error)
                }
                None => {
                    self.counts.entry(*peer).or_default().flow += 1;
                    Err(Why::ErrorNoFlow)
                }
            };
        }
        let (proto, seg, src_port, dst_port) = match p.upper {
            Upper::Tcp { ports, flags } => (FlowProto::Tcp, Seg::Tcp(flags), ports.src, ports.dst),
            Upper::Udp { ports } => (FlowProto::Udp, Seg::Udp, ports.src, ports.dst),
            Upper::Echo { request, id } => (
                FlowProto::Echo,
                if request {
                    Seg::EchoRequest
                } else {
                    Seg::EchoReply
                },
                id,
                id,
            ),
            Upper::Error { .. } | Upper::Later => return Err(Why::NoRule),
        };
        let (peer_end, my_end) = match dir {
            Dir::In => ((p.src, src_port), (p.dst, dst_port)),
            Dir::Out => ((p.dst, dst_port), (p.src, src_port)),
        };
        let key = FlowKey {
            peer: *peer,
            proto,
            peer_addr: peer_end.0,
            peer_port: peer_end.1,
            my_addr: my_end.0,
            my_port: my_end.1,
        };
        let rules = &self.rules;
        let me = self.me;
        match self
            .flows
            .step(key, from, seg, now, &|end| rules.allows_end(&me, &key, end))
        {
            Ok(stepped) => {
                self.made_fragment(&p, fkey, key, now);
                Ok(match stepped {
                    Stepped::Flow => By::Flow,
                    Stepped::Opener => By::Rule {
                        end: from,
                        entry: false,
                    },
                    Stepped::Entry => By::Rule {
                        end: from,
                        entry: true,
                    },
                })
            }
            Err(Refused::NoRule) => {
                self.counts.entry(*peer).or_default().flow += 1;
                // §3.2 step 3 and §6: "the peer may not talk" when `may_talk(F, T)` is
                // false (it is symmetric), "no rule" when it is true.
                let (why, reason) = if self.rules.may_talk(peer, &self.me) {
                    (Why::NoRule, Reason::NoRule)
                } else {
                    (Why::MayNotTalk, Reason::MayNotTalk)
                };
                self.refuse(now, peer, dir, fields(&p), reason);
                Err(why)
            }
            Err(Refused::CannotOpen) => {
                self.counts.entry(*peer).or_default().flow += 1;
                Err(Why::CannotOpen)
            }
            Err(Refused::TableFull) => {
                self.counts.entry(*peer).or_default().table_full += 1;
                self.refuse(now, peer, dir, fields(&p), Reason::TableFull);
                Err(Why::TableFull)
            }
        }
    }

    fn made_fragment(&mut self, p: &Packet, fkey: Option<FragKey>, flow: FlowKey, now: u64) {
        if p.first_fragment()
            && let Some(k) = fkey
        {
            self.frags.insert(k, flow, p.hdr_end, now);
        }
    }
}

impl Rules {
    /// Whether a rule lets `end` of the flow `k` open it to the other end, at the machine
    /// `me` (§1): the destination port is the other end's.
    pub fn allows_end(&self, me: &PeerId, k: &FlowKey, end: End) -> bool {
        let (f, t, dport) = match end {
            End::Peer => (&k.peer, me, k.my_port),
            End::Me => (me, &k.peer, k.peer_port),
        };
        let kind = match k.proto {
            FlowProto::Tcp => Kind::Tcp(dport),
            FlowProto::Udp => Kind::Udp(dport),
            FlowProto::Echo => Kind::Echo,
        };
        self.allows(f, t, kind)
    }
}

#[cfg(test)]
mod tests {
    use super::super::Party;
    use super::super::form::tcp::{ACK, SYN};
    use super::super::form::tests::{A4, A6, B4, B6, C4, icmp, ip4, ip6, tcp, udp};
    use super::super::tests::{A, B, C, D, H, fixed, rule};
    use super::*;

    fn engine(me: PeerId) -> Engine {
        let mut e = Engine::new(me, Limits::default());
        e.set_rules(fixed(), 0);
        e
    }

    const PASS: Verdict = Verdict::Pass;

    fn drop(w: Why) -> Verdict {
        Verdict::Drop(w)
    }

    /// AV1 at B: A's SYN to 22 passes and makes the entry; B's SYN+ACK passes as a reply.
    /// AN1: C to B, TCP 22: dropped, with a refusal record "no rule". AN2: B's sender check.
    #[test]
    fn av1_an1_an2() {
        let mut b = engine(B);
        assert_eq!(
            b.check(0, &A, Dir::In, &ip4(A4, B4, 6, 0, &tcp(40000, 22, SYN))),
            PASS
        );
        assert_eq!(
            b.check(
                1,
                &A,
                Dir::Out,
                &ip4(B4, A4, 6, 0, &tcp(22, 40000, SYN | ACK))
            ),
            PASS
        );
        assert_eq!(b.flows().len(), 1);
        assert_eq!(
            b.check(2, &C, Dir::In, &ip4(C4, B4, 6, 0, &tcp(40000, 22, SYN))),
            drop(Why::NoRule)
        );
        let last = b.log().iter().last().copied().unwrap();
        assert_eq!(
            (last.peer, last.proto, last.ports, last.dir, last.reason),
            (C, 6, (40000, 22), Dir::In, Reason::NoRule)
        );
        // AN2: B to A, SYN to 22: rules run one way; dropped at B's sender check and at A.
        assert_eq!(
            b.check(3, &A, Dir::Out, &ip4(B4, A4, 6, 0, &tcp(40001, 22, SYN))),
            drop(Why::NoRule)
        );
        let mut a = engine(A);
        assert_eq!(
            a.check(3, &B, Dir::In, &ip4(B4, A4, 6, 0, &tcp(40001, 22, SYN))),
            drop(Why::NoRule)
        );
        assert_eq!(b.counts(&A).unwrap().flow, 1);
        assert_eq!(b.counts(&C).unwrap().flow, 1);
    }

    /// AV2, AV3, AV4, AV7, AV11 pass at the receiver; AN19's echo under R5 doesn't.
    #[test]
    fn av_positive() {
        let mut b = engine(B);
        assert_eq!(
            b.check(0, &C, Dir::In, &ip4(C4, B4, 6, 0, &tcp(1, 443, SYN))),
            PASS
        );
        assert_eq!(
            b.check(0, &A, Dir::In, &ip4(A4, B4, 1, 0, &icmp(8, 9, &[]))),
            PASS
        );
        assert_eq!(
            b.check(1, &A, Dir::Out, &ip4(B4, A4, 1, 0, &icmp(0, 9, &[]))),
            PASS
        );
        assert_eq!(
            b.check(0, &A, Dir::In, &ip4(A4, B4, 17, 0, &udp(1, 5005, 0))),
            PASS
        );
        let mut dopt = vec![6, 0, 0, 0, 0, 0, 0, 0];
        dopt.extend_from_slice(&tcp(2, 22, SYN));
        assert_eq!(b.check(0, &A, Dir::In, &ip6(A6, B6, 60, &dopt)), PASS);
        assert_eq!(
            b.check(0, &C, Dir::In, &ip4(C4, B4, 6, 0, &tcp(3, 8443, SYN))),
            PASS
        );
        assert_eq!(
            b.check(0, &C, Dir::In, &ip4(C4, B4, 17, 0, &udp(3, 8443, 0))),
            PASS
        );
        assert_eq!(
            b.check(0, &C, Dir::In, &ip4(C4, B4, 1, 0, &icmp(8, 9, &[]))),
            drop(Why::NoRule)
        );
        assert_eq!(
            b.check(0, &C, Dir::In, &ip4(C4, B4, 132, 0, &tcp(3, 8443, SYN))),
            drop(Why::Form(Drop::NotCarried))
        );
        assert_eq!(b.log().iter().last().unwrap().reason, Reason::NotCarried);
    }

    /// AV6: an ICMP "port unreachable" from B quoting AV4's packet passes at A with no
    /// entry. AN15: one quoting no flow; one from C quoting B's flow with A.
    #[test]
    fn av6_an15_icmp_errors() {
        let mut a = engine(A);
        let av4 = ip4(A4, B4, 17, 0, &udp(40000, 5005, 0));
        assert_eq!(a.check(0, &B, Dir::Out, &av4), PASS);
        let before = a.flows().len();
        let err = ip4(B4, A4, 1, 0, &icmp(3, 0, &av4[..28]));
        assert_eq!(a.check(1, &B, Dir::In, &err), PASS);
        assert_eq!(a.flows().len(), before, "an error makes no entry");
        let none = ip4(
            B4,
            A4,
            1,
            0,
            &icmp(3, 0, &ip4(A4, B4, 17, 0, &udp(40001, 5005, 0))),
        );
        assert_eq!(a.check(2, &B, Dir::In, &none), drop(Why::ErrorNoFlow));
        // At B, its flow with A exists; C's error quoting it is dropped.
        let mut b = engine(B);
        assert_eq!(b.check(0, &A, Dir::In, &av4), PASS);
        let from_c = ip4(
            C4,
            B4,
            1,
            0,
            &icmp(3, 4, &ip4(B4, A4, 17, 0, &udp(5005, 40000, 0))),
        );
        assert_eq!(b.check(1, &C, Dir::In, &from_c), drop(Why::ErrorNoFlow));
        assert_eq!(b.flows().len(), 1, "B's flow with A untouched");
    }

    /// §3.2 step 1 going out (the mirror of AV6): B's own stack answers A's datagram on
    /// AV4's flow with "port unreachable"; it passes B's sender check with no entry made.
    /// An error out that quotes a packet of no flow, or quotes B's own packet as if A had
    /// sent it, is dropped: an error never opens a flow.
    #[test]
    fn an_icmp_error_going_out() {
        let mut b = engine(B);
        let av4 = ip4(A4, B4, 17, 0, &udp(40000, 5005, 0));
        assert_eq!(b.check(0, &A, Dir::In, &av4), PASS);
        let flows = b.flows().len();
        let err = ip4(B4, A4, 1, 0, &icmp(3, 3, &av4[..28]));
        assert_eq!(b.check(1, &A, Dir::Out, &err), PASS);
        assert_eq!(b.flows().len(), flows, "an error makes no entry");
        let none = ip4(A4, B4, 17, 0, &udp(40001, 5005, 0));
        assert_eq!(
            b.check(
                2,
                &A,
                Dir::Out,
                &ip4(B4, A4, 1, 0, &icmp(3, 3, &none[..28]))
            ),
            drop(Why::ErrorNoFlow)
        );
        let own = ip4(B4, A4, 17, 0, &udp(5005, 40000, 0));
        assert_eq!(
            b.check(3, &A, Dir::Out, &ip4(B4, A4, 1, 0, &icmp(3, 3, &own[..28]))),
            drop(Why::ErrorNoFlow)
        );
        assert_eq!(b.flows().len(), flows);
    }

    /// §6: what §3.1 drops is counted per peer by reason, and recorded in the refusal log
    /// with §6's reasons where it has one (bad source, bad destination, not a carried
    /// protocol); a malformed packet is counted and not recorded.
    #[test]
    fn form_drops_are_counted_by_reason() {
        let mut b = engine(B);
        let t = tcp(1, 22, SYN);
        let cases = [
            (
                ip4(C4, B4, 6, 0, &t),
                Drop::BadSource,
                Some(Reason::BadSource),
            ),
            (
                ip4(A4, C4, 6, 0, &t),
                Drop::BadDestination,
                Some(Reason::BadDestination),
            ),
            (
                ip4(A4, B4, 47, 0, &[0; 8]),
                Drop::NotCarried,
                Some(Reason::NotCarried),
            ),
            (ip4(A4, B4, 6, 0, &[0, 1]), Drop::UpperShort, None),
        ];
        for (k, (pkt, d, reason)) in cases.iter().enumerate() {
            let logged = b.log().len();
            assert_eq!(b.check(k as u64, &A, Dir::In, pkt), drop(Why::Form(*d)));
            assert_eq!(b.counts(&A).unwrap().form_of(*d), 1, "{d:?}");
            match reason {
                Some(r) => {
                    let last = b.log().iter().last().copied().unwrap();
                    assert_eq!((last.peer, last.dir, last.reason), (A, Dir::In, *r));
                    assert_eq!(b.log().len(), logged + 1);
                }
                None => assert_eq!(b.log().len(), logged, "{d:?} is not recorded"),
            }
        }
        assert_eq!(b.counts(&A).unwrap().dropped(), 4);
        assert!(b.counts(&C).is_none(), "counted against the session's peer");
    }

    /// As ruled: an echo reply that belongs to no flow is
    /// dropped and counted, with no refusal record (and so no answer, which the data loop
    /// gives only for "no rule"); an echo request from the end that did not open the
    /// flow is still "no rule", recorded.
    #[test]
    fn an_echo_reply_of_no_flow_is_counted_only() {
        let mut b = engine(B);
        let logged = b.log().len();
        assert_eq!(
            b.check(0, &A, Dir::In, &ip4(A4, B4, 1, 0, &icmp(0, 7, &[]))),
            drop(Why::CannotOpen)
        );
        assert_eq!(
            b.check(0, &A, Dir::Out, &ip4(B4, A4, 1, 0, &icmp(0, 8, &[]))),
            drop(Why::CannotOpen)
        );
        assert_eq!(b.log().len(), logged, "no refusal record");
        assert_eq!(b.counts(&A).unwrap().flow, 2, "counted");
        assert!(b.flows().is_empty());
        // A pings B (R3); B may not ping A on that flow: "no rule", recorded.
        assert_eq!(
            b.check(1, &A, Dir::In, &ip4(A4, B4, 1, 0, &icmp(8, 9, &[]))),
            PASS
        );
        assert_eq!(
            b.check(2, &A, Dir::Out, &ip4(B4, A4, 1, 0, &icmp(8, 9, &[]))),
            drop(Why::NoRule)
        );
        let last = b.log().iter().last().copied().unwrap();
        assert_eq!((last.dir, last.reason), (Dir::Out, Reason::NoRule));
    }

    /// As ruled (policy draft 6, §3.2 step 3): an echo reply sent
    /// by the end that OPENED its echo flow belongs to the flow and may not be sent on it
    /// (§4.1: a reply only from the other end). It is the reply-of-no-flow's outcome:
    /// dropped and counted, with no refusal record and so no answer. Checked at both
    /// ends: A opened the flow under R3; A's reply on it is refused going out at A and
    /// coming in at B. Under the mutation "an echo reply from the opener is recorded as
    /// no rule" (the reply check in `FlowTable::step`'s existing-entry branch taken out)
    /// this test fails, as does `flow.rs`'s `av3_an21_echo`.
    #[test]
    fn q_pol_1_an_echo_reply_from_the_opener_is_counted_only() {
        let mut b = engine(B);
        let mut a = engine(A);
        // A pings B (R3: role 1 to any, ICMP echo): the flow is open at both ends.
        assert_eq!(
            a.check(0, &B, Dir::Out, &ip4(A4, B4, 1, 0, &icmp(8, 9, &[]))),
            PASS
        );
        assert_eq!(
            b.check(0, &A, Dir::In, &ip4(A4, B4, 1, 0, &icmp(8, 9, &[]))),
            PASS
        );
        let (logged_a, logged_b) = (a.log().len(), b.log().len());
        // A, the opener, sends an echo REPLY on its own flow.
        assert_eq!(
            a.check(1, &B, Dir::Out, &ip4(A4, B4, 1, 0, &icmp(0, 9, &[]))),
            drop(Why::CannotOpen),
            "at the opener's own sender check"
        );
        assert_eq!(
            b.check(1, &A, Dir::In, &ip4(A4, B4, 1, 0, &icmp(0, 9, &[]))),
            drop(Why::CannotOpen),
            "at the receiver"
        );
        assert_eq!(a.log().len(), logged_a, "no refusal record at A");
        assert_eq!(b.log().len(), logged_b, "no refusal record at B");
        assert_eq!(a.counts(&B).unwrap().flow, 1, "counted at A");
        assert_eq!(b.counts(&A).unwrap().flow, 1, "counted at B");
        // The flow is untouched: B's reply still passes at both ends.
        assert_eq!(
            b.check(2, &A, Dir::Out, &ip4(B4, A4, 1, 0, &icmp(0, 9, &[]))),
            PASS
        );
        assert_eq!(
            a.check(2, &B, Dir::In, &ip4(B4, A4, 1, 0, &icmp(0, 9, &[]))),
            PASS
        );
    }

    /// AV10: a 3,000-byte UDP answer from B on AV4's flow, in three fragments: all pass, in
    /// order and with the last first. AN7: a later fragment with no entry, one 11 seconds
    /// after its first.
    #[test]
    fn av10_an7_fragments() {
        for order in [[1usize, 2], [2, 1]] {
            let mut a = engine(A);
            assert_eq!(
                a.check(0, &B, Dir::Out, &ip4(A4, B4, 17, 0, &udp(40000, 5005, 0))),
                PASS
            );
            let first = ip4(B4, A4, 17, 0x2000, &udp(5005, 40000, 1472));
            let mid = ip4(B4, A4, 17, 0x2000 | 185, &[0; 1480]);
            let last = ip4(B4, A4, 17, 370, &[0; 40]);
            assert_eq!(a.check(1, &B, Dir::In, &first), PASS);
            for i in order {
                let f = if i == 1 { &mid } else { &last };
                assert_eq!(a.check(2, &B, Dir::In, f), PASS);
            }
            assert_eq!(
                a.check(11_001, &B, Dir::In, &last),
                drop(Why::Fragment(FragRefused::NoEntry))
            );
        }
        let mut a = engine(A);
        let stray = ip4(B4, A4, 17, 185, &[0; 8]);
        assert_eq!(
            a.check(0, &B, Dir::In, &stray),
            drop(Why::Fragment(FragRefused::NoEntry))
        );
    }

    /// AN10: a new state removes R1: the entry goes when the state is applied; the next
    /// segment either way is dropped; a fragment of that flow is dropped. AN11: A
    /// suspended. AN20: the signer's machine.
    #[test]
    fn an10_an11_an20() {
        let mut b = engine(B);
        assert_eq!(
            b.check(0, &A, Dir::In, &ip4(A4, B4, 6, 0, &tcp(40000, 22, SYN))),
            PASS
        );
        assert_eq!(
            b.check(
                1,
                &A,
                Dir::Out,
                &ip4(B4, A4, 6, 0, &tcp(22, 40000, SYN | ACK))
            ),
            PASS
        );
        let mut first = tcp(40000, 22, ACK);
        first.extend_from_slice(&[0; 1460]);
        assert_eq!(
            b.check(2, &A, Dir::In, &ip4(A4, B4, 6, 0x2000, &first)),
            PASS
        );
        let mut no_r1 = fixed();
        no_r1.rules.remove(0);
        b.set_rules(no_r1, 3);
        assert!(b.flows().is_empty());
        assert_eq!(
            b.check(4, &A, Dir::In, &ip4(A4, B4, 6, 0, &tcp(40000, 22, ACK))),
            drop(Why::NoRule)
        );
        assert_eq!(
            b.check(4, &A, Dir::Out, &ip4(B4, A4, 6, 0, &tcp(22, 40000, ACK))),
            drop(Why::NoRule)
        );
        assert_eq!(
            b.check(4, &A, Dir::In, &ip4(A4, B4, 6, 185, &[0; 8])),
            drop(Why::Fragment(FragRefused::NoEntry))
        );
        // AN11.
        let mut b = engine(B);
        assert_eq!(
            b.check(0, &A, Dir::In, &ip4(A4, B4, 6, 0, &tcp(40000, 22, SYN))),
            PASS
        );
        let mut suspended = fixed();
        if let Some(m) = suspended.members.get_mut(&A) {
            m.suspended = true;
        }
        b.set_rules(suspended, 1);
        assert!(b.flows().is_empty());
        // AN20: any to any, every protocol: nothing to or from D, and the reason is "the
        // peer may not talk" (policy draft 7, §3.2 step 3), answered like "no rule".
        let mut any = fixed();
        any.rules = vec![rule(Party::Any, Party::Any, 0, 0, u16::MAX)];
        let mut a = engine(A);
        a.set_rules(any.clone(), 0);
        let d4 = [198, 18, 0, 92];
        assert_eq!(
            a.check(0, &D, Dir::Out, &ip4(A4, d4, 6, 0, &tcp(1, 22, SYN))),
            drop(Why::MayNotTalk)
        );
        let mut b = engine(B);
        b.set_rules(any, 0);
        assert_eq!(
            b.check(0, &D, Dir::In, &ip4(d4, B4, 6, 0, &tcp(1, 443, SYN))),
            drop(Why::MayNotTalk)
        );
        let last = b.log().iter().last().copied().unwrap();
        assert_eq!((last.peer, last.reason), (D, Reason::MayNotTalk));
        assert!(Why::MayNotTalk.answered() && Why::NoRule.answered());
        assert!(!Why::CannotOpen.answered() && !Why::ErrorNoFlow.answered());
    }

    /// A hub, or anyone not a member, has no packets (§3; AN18): dropped, "not a member".
    #[test]
    fn an18_not_a_member() {
        let mut b = engine(B);
        assert_eq!(
            b.check(0, &H, Dir::In, &ip4([0; 4], B4, 6, 0, &tcp(1, 22, SYN))),
            drop(Why::NotMember)
        );
        assert_eq!(b.log().iter().last().unwrap().reason, Reason::NotMember);
        // A machine that is no member of its own state passes nothing.
        let mut x = Engine::new([0x99; 16], Limits::default());
        x.set_rules(fixed(), 0);
        assert_eq!(
            x.check(0, &A, Dir::In, &ip4(A4, B4, 6, 0, &tcp(1, 22, SYN))),
            drop(Why::NotMember)
        );
    }

    /// AN12 through the engine: the 8,193rd flow from A is dropped, C's are unaffected.
    #[test]
    fn an12_table_full() {
        let mut b = engine(B);
        for p in 0..8_192u16 {
            assert_eq!(
                b.check(0, &A, Dir::In, &ip4(A4, B4, 17, 0, &udp(p, 5005, 0))),
                PASS
            );
        }
        assert_eq!(
            b.check(0, &A, Dir::In, &ip4(A4, B4, 17, 0, &udp(9_000, 5005, 0))),
            drop(Why::TableFull)
        );
        assert_eq!(b.counts(&A).unwrap().table_full, 1);
        assert_eq!(
            b.check(0, &C, Dir::In, &ip4(C4, B4, 6, 0, &tcp(1, 443, SYN))),
            PASS
        );
    }
}
