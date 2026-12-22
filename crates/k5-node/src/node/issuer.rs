//! The issuer's side of a join (control §9.1, §9.2): slices 6d and 6e.
//!
//! The issuer is a member with the admin role, running. Its operator's tool makes the
//! code, has a token approve the invite and the signer co-sign it, and gives the node:
//! the invite's `check_key` ([`Node::check_key`]; no hub ever has it), and then the
//! invite with its `join_psk` (`Command::IssueInvite`), which the node sends to its
//! hubs. When a joiner comes, the hub sends `JOIN_WAITING`: the node checks the device
//! signature ITSELF, answers `JOIN_NONCE` with a fresh `n_A` and its head, and on
//! `JOIN_REVEAL` checks that the commit opens. It then shows the check code in its
//! status. The operator's answer (`Command::JoinDecision`) goes out as `JOIN_DECISION`,
//! and on a yes the node builds the add entry's body "from the invite it issued and
//! the record it checked, never from anything the hub says the record is"; the tool
//! has it approved and gives it back by `Publish` (`SUBMIT`), and the node passes on
//! for that member only the body it built.

use k5control::frames::J_HELLO_LEN;
use k5control::objects::{CheckInputs, check_code, check_commit};
use k5control::state::Member;

use super::*;

/// An invite this machine issued.
pub(super) struct Issued {
    invite: Invite,
    check_key: Secret,
    /// Each hub's `INVITE_RESULT`, the last one.
    results: Vec<(PeerId, u8)>,
    /// It was withdrawn (`INVITE_END` sent).
    withdrawn: bool,
    /// The hubs its `INVITE` was sent to more than once (control §8): a 5 from one of
    /// them answers a repeat, whichever answer came first, and is taken as held.
    repeated: Vec<PeerId>,
    join: Option<Joined>,
}

/// The one join on an invite ("The CLI answers one `JOIN_WAITING` per invite").
struct Joined {
    hub: PeerId,
    /// The `J_HELLO` body as the hub passed it on.
    hello: Vec<u8>,
    proposed: Member,
    from: ([u8; 16], u16),
    n_a: [u8; 32],
    head: [u8; 32],
    /// The check code, once the commit has opened.
    code: Option<u32>,
    /// The decision sent: yes or no.
    decided: Option<bool>,
    /// The add entry's `entry_id`, built at a yes.
    add: Option<[u8; 32]>,
}

/// The most invites an issuer's node remembers; the oldest goes first.
const MAX_ISSUED: usize = 64;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl Node {
    /// The `check_key` of an invite this machine is about to issue (interface v2.13),
    /// given by the operator's tool before `Command::IssueInvite`: the check code is
    /// keyed with it (control §9.1), and the invite and its `join_psk` do not give it.
    pub fn check_key(&mut self, invite_id: [u8; 8], check_key: &[u8; 32]) {
        self.check_keys.retain(|(id, _)| id != &invite_id);
        if self.check_keys.len() >= MAX_ISSUED {
            self.check_keys.remove(0);
        }
        self.check_keys
            .push((invite_id, Zeroizing::new(*check_key)));
    }

    /// `Command::IssueInvite`: the invite goes to every hub this machine has a session
    /// with (control §9.1), and is remembered for the join that follows.
    pub(super) fn issue_command(
        &mut self,
        invite: &[u8],
        join_psk: &Secret,
        out: &mut Vec<Effect>,
    ) -> Answer {
        if self.role == Role::Hub || self.role == Role::Signer {
            return Answer::Refused("an invite is issued from an admin member's machine".into());
        }
        let Ok(decoded) = Invite::decode(invite) else {
            return Answer::Refused("malformed: not an invite of 3,607 bytes".into());
        };
        if decoded.issuer != self.me {
            return Answer::Refused("the invite names another machine as its issuer".into());
        }
        // The check key: one the tool has just given, or the one this node already
        // holds for this invite (an invite sent again, after a hub refused it or after
        // it was withdrawn, needs no second giving).
        let given = self
            .check_keys
            .iter()
            .position(|(id, _)| id == &decoded.invite_id);
        let kept = self
            .issued
            .iter()
            .find(|i| i.invite.invite_id == decoded.invite_id)
            .map(|i| i.check_key.clone());
        if given.is_none() && kept.is_none() {
            return Answer::Refused(
                "the invite's check key was not given to the node: the check code could not be computed".into(),
            );
        }
        let hubs = self.toward_signer();
        if hubs.is_empty() {
            return Answer::Refused("not sent: no session with a hub".into());
        }
        let check_key = match (given, kept) {
            (Some(at), _) => self.check_keys.remove(at).1,
            (None, Some(key)) => key,
            (None, None) => unreachable!("refused above"),
        };
        let (ctype, body) = Frame::Invite {
            invite: invite.to_vec(),
            join_psk: **join_psk,
        }
        .encode();
        // An `INVITE` or an `INVITE_END` of this id that was out is this one's now.
        self.again_done(AgainOf::Invite(decoded.invite_id), None);
        self.again_done(AgainOf::InviteEnd(decoded.invite_id), None);
        for peer in &hubs {
            self.again_add(AgainOf::Invite(decoded.invite_id), *peer, ctype, &body);
            out.push(Effect::Send {
                peer: *peer,
                ctype,
                body: body.clone(),
            });
        }
        self.issued
            .retain(|i| i.invite.invite_id != decoded.invite_id);
        if self.issued.len() >= MAX_ISSUED {
            self.issued.remove(0);
        }
        self.issued.push(Issued {
            invite: decoded,
            check_key,
            results: Vec::new(),
            withdrawn: false,
            repeated: Vec::new(),
            join: None,
        });
        out.push(Effect::Status(self.status()));
        Answer::Done(format!(
            "the invite is sent to {} hub(s); their answers will be in the status",
            hubs.len()
        ))
    }

    /// The operator withdraws an invite this machine issued (`INVITE_END`, control
    /// §9.1 "Withdrawing"): to every hub it has a session with.
    pub(super) fn withdraw(&mut self, body: &[u8], out: &mut Vec<Effect>) -> &'static str {
        let Ok(Frame::InviteEnd { invite_id }) = Frame::decode(INVITE_END, body) else {
            return "malformed";
        };
        let Some(issued) = self
            .issued
            .iter_mut()
            .find(|i| i.invite.invite_id == invite_id)
        else {
            return "not sent: this machine issued no invite with that id";
        };
        issued.withdrawn = true;
        let hubs = self.toward_signer();
        if hubs.is_empty() {
            return "not sent: no session with a hub";
        }
        // The invite is not sent again once it is withdrawn; its end is.
        self.again_done(AgainOf::Invite(invite_id), None);
        for peer in hubs {
            self.again_add(AgainOf::InviteEnd(invite_id), peer, INVITE_END, body);
            out.push(Effect::Send {
                peer,
                ctype: INVITE_END,
                body: body.to_vec(),
            });
        }
        "sent to the hubs; their answers will be in the status"
    }

    /// A hub's `INVITE_RESULT` for an invite this machine issued or withdrew.
    pub(super) fn invite_result_in(&mut self, peer: PeerId, body: &[u8], out: &mut Vec<Effect>) {
        let Ok(Frame::InviteResult { invite_id, code }) = Frame::decode(INVITE_RESULT, body) else {
            self.counts.malformed += 1;
            return;
        };
        if !self.toward_signer().contains(&peer) {
            self.counts.results_dropped += 1;
            return;
        }
        // That hub has answered: neither frame goes to it again. A hub that holds the
        // invite answers a REPEAT of it with code 5 ("this `nonce` is held"): in answer
        // to a repeat of this machine's own `INVITE` that is "held" (control §8, draft
        // 97), and is recorded as the code of the invite it holds, 0. That holds whenever
        // the 5 comes, after the 0 that answered the first copy too (draft 111, CN176):
        // so the hubs the `INVITE` was sent to again are remembered with the invite, not
        // only while a repeat is out. A second 7 (`INVITE_END`'s repeat) is the same code
        // again and changes nothing.
        let repeated_now = self
            .again_done(AgainOf::Invite(invite_id), Some(peer))
            .is_some_and(|tries| tries > 0);
        self.again_done(AgainOf::InviteEnd(invite_id), Some(peer));
        let Some(issued) = self
            .issued
            .iter_mut()
            .find(|i| i.invite.invite_id == invite_id)
        else {
            self.counts.results_dropped += 1;
            return;
        };
        if repeated_now && !issued.repeated.contains(&peer) {
            issued.repeated.push(peer);
        }
        let code = if code == 5 && issued.repeated.contains(&peer) {
            0
        } else {
            code
        };
        // "Taken as held" never undoes a withdrawal (draft 113, CN177): once that hub has
        // answered the `INVITE_END` 7, a late answer to a copy of the `INVITE` sent
        // before it, a 5 or a 0, changes nothing.
        let ended = issued
            .results
            .iter()
            .any(|(hub, c)| hub == &peer && *c == 7);
        if ended && matches!(code, 0 | 5) {
            return;
        }
        issued.results.retain(|(hub, _)| hub != &peer);
        issued.results.push((peer, code));
        out.push(Effect::Status(self.status()));
    }

    /// `JOIN_DECISION` to the hub of a join.
    fn decide(hub: PeerId, invite_id: [u8; 8], yes: bool, out: &mut Vec<Effect>) {
        let (ctype, body) = Frame::JoinDecision { invite_id, yes }.encode();
        out.push(Effect::Send {
            peer: hub,
            ctype,
            body,
        });
    }

    /// `JOIN_WAITING` (control §9.2 step 3): "The issuer's CLI checks the device
    /// signature itself, then sends `JOIN_NONCE` … The CLI answers one `JOIN_WAITING`
    /// per invite. A second one for the same `invite_id`, with a different record or
    /// commit, raises an alarm and the CLI sends `JOIN_DECISION` no."
    pub(super) fn join_waiting_in<P: Provider>(
        &mut self,
        p: &P,
        peer: PeerId,
        body: &[u8],
        out: &mut Vec<Effect>,
    ) {
        let Ok(Frame::JoinWaiting {
            invite_id,
            hello,
            addr,
            port,
        }) = Frame::decode(JOIN_WAITING, body)
        else {
            self.counts.malformed += 1;
            return;
        };
        if !self.toward_signer().contains(&peer) {
            self.counts.join_dropped += 1;
            return;
        }
        let head = self.machine.as_ref().map(|m| m.log().head());
        let Some(at) = self
            .issued
            .iter()
            .position(|i| i.invite.invite_id == invite_id && !i.withdrawn)
        else {
            self.counts.join_dropped += 1;
            return;
        };
        if let Some(join) = &self.issued[at].join {
            if join.hello == hello && join.hub == peer && join.decided.is_none() {
                // The same one again: the same answer.
                let (ctype, body) = Frame::JoinNonce {
                    invite_id,
                    n_a: join.n_a,
                    head: join.head,
                }
                .encode();
                out.push(Effect::Send { peer, ctype, body });
            } else if join.decided.is_none() {
                self.issued[at].join.as_mut().expect("just seen").decided = Some(false);
                Self::decide(peer, invite_id, false, out);
                out.push(Effect::Alarm(Alarm::Other(format!(
                    "a second JOIN_WAITING for the invite {} with another record or commit: the join is refused",
                    hex(&invite_id)
                ))));
                out.push(Effect::Status(self.status()));
            } else {
                self.counts.join_dropped += 1;
            }
            return;
        }
        // The proposed record: its fields the invite fills are zero, its `peer_id` is
        // its device key's, and the device key signed
        // `invite_id ‖ network_id ‖ proposed record ‖ commit`.
        let network_id = self.issued[at].invite.network_id;
        let proposed = (hello.len() == J_HELLO_LEN)
            .then(|| Change::decode(p, 0x01, &hello[..MEMBER_LEN]).ok())
            .flatten()
            .and_then(|change| match change {
                Change::AddMember(record) => Some(*record),
                _ => None,
            })
            .filter(|record| {
                let mut signature = [0u8; HYBRID_SIG_LEN];
                signature.copy_from_slice(&hello[MEMBER_LEN + 32..]);
                let signed = [&invite_id[..], &network_id[..], &hello[..MEMBER_LEN + 32]].concat();
                record.name == [0; 32]
                    && record.role == 0
                    && record.v4 == [0; 4]
                    && record.v6 == [0; 16]
                    && record.counter == 0
                    && peer_id(p, &record.device) == record.peer_id
                    && hybrid_verify(&record.device, b"k5r join", &signed, &signature).is_ok()
            });
        let (Some(proposed), Some(head)) = (proposed, head) else {
            Self::decide(peer, invite_id, false, out);
            out.push(Effect::Alarm(Alarm::Other(format!(
                "the hub passed on a join for the invite {} whose record or device signature does not check: refused",
                hex(&invite_id)
            ))));
            return;
        };
        let Some(n_a) = self.fresh(p, b"k5n join n_A") else {
            Self::decide(peer, invite_id, false, out);
            out.push(Effect::Alarm(Alarm::Other(
                "a join was refused: the node was given no fresh bytes after its start".into(),
            )));
            return;
        };
        let (ctype, nonce) = Frame::JoinNonce {
            invite_id,
            n_a,
            head,
        }
        .encode();
        out.push(Effect::Send {
            peer,
            ctype,
            body: nonce,
        });
        self.issued[at].join = Some(Joined {
            hub: peer,
            hello,
            proposed,
            from: (addr, port),
            n_a,
            head,
            code: None,
            decided: None,
            add: None,
        });
        out.push(Effect::Status(self.status()));
    }

    /// `JOIN_REVEAL` (step 4): the commit must open, or the join is refused. Then the
    /// completed record, from this machine's own invite, and the check code (step 5).
    pub(super) fn join_reveal_in<P: Provider>(
        &mut self,
        p: &P,
        peer: PeerId,
        body: &[u8],
        out: &mut Vec<Effect>,
    ) {
        let Ok(Frame::JoinReveal { invite_id, n_j }) = Frame::decode(JOIN_REVEAL, body) else {
            self.counts.malformed += 1;
            return;
        };
        let Some(issued) = self
            .issued
            .iter_mut()
            .find(|i| i.invite.invite_id == invite_id)
        else {
            self.counts.join_dropped += 1;
            return;
        };
        let Some(join) = issued
            .join
            .as_mut()
            .filter(|j| j.hub == peer && j.code.is_none() && j.decided.is_none())
        else {
            self.counts.join_dropped += 1;
            return;
        };
        let record = &join.hello[..MEMBER_LEN];
        if check_commit(p, &n_j, record)[..] != join.hello[MEMBER_LEN..MEMBER_LEN + 32] {
            join.decided = Some(false);
            Self::decide(peer, invite_id, false, out);
            out.push(Effect::Alarm(Alarm::Other(format!(
                "the commit of the join on the invite {} does not open: refused",
                hex(&invite_id)
            ))));
            out.push(Effect::Status(self.status()));
            return;
        }
        let completed = completed(&join.proposed, &issued.invite);
        join.code = Some(check_code(
            p,
            &issued.check_key,
            &CheckInputs {
                network_id: &issued.invite.network_id,
                invite_id: &invite_id,
                n_j: &n_j,
                n_a: &join.n_a,
                head: &join.head,
                completed_record: &Change::AddMember(Box::new(completed)).encode().1,
            },
        ));
        out.push(Effect::Status(self.status()));
    }

    /// `Command::JoinDecision` (steps 5 and 6): the operator compared the screens.
    /// `JOIN_DECISION` goes to the hub at once; on a yes the add entry's body is built
    /// from this machine's own invite and the record whose commit opened, and is the
    /// command's answer, for the operator's tool to have approved.
    pub(super) fn join_decision_command<P: Provider>(
        &mut self,
        p: &P,
        invite_id: [u8; 8],
        yes: bool,
        out: &mut Vec<Effect>,
    ) -> Answer {
        let Some(machine) = self.machine.as_deref() else {
            return Answer::Refused("not running".into());
        };
        let log = machine.log();
        let (state, head, epoch, network_id) = (
            log.state().clone(),
            log.head(),
            log.head_epoch(),
            log.network_id(),
        );
        let Some(issued) = self
            .issued
            .iter_mut()
            .find(|i| i.invite.invite_id == invite_id)
        else {
            return Answer::Refused("this machine issued no invite with that id".into());
        };
        let Some(join) = issued.join.as_mut() else {
            return Answer::Refused("nobody has joined on that invite yet".into());
        };
        if join.decided.is_some() {
            return Answer::Refused("that join is decided already".into());
        }
        if join.code.is_none() {
            return Answer::Refused(
                "there is no check code yet: the joiner has not opened its commit".into(),
            );
        }
        join.decided = Some(yes);
        Self::decide(join.hub, invite_id, yes, out);
        if !yes {
            out.push(Effect::Status(self.status()));
            return Answer::Done("the join is refused; the hub tells the joiner".into());
        }
        let change = Change::AddMember(Box::new(completed(&join.proposed, &issued.invite)));
        let Ok(after) = apply(p, &state, &change) else {
            out.push(Effect::Status(self.status()));
            return Answer::Refused(
                "the hub was told yes, and the add entry cannot be built on this machine's head: the record does not apply to its state".into(),
            );
        };
        let (change_type, bytes) = change.encode();
        let entry = SignedEntry {
            body: k5control::entry::Body {
                network_id,
                epoch: epoch + 1,
                prev: head,
                change_type,
                change: bytes,
                state_hash: after.hash(p),
            },
            approvals: Vec::new(),
            device_sig: None,
            cosign: None,
        };
        join.add = Some(entry.body.entry_id(p));
        out.push(Effect::Status(self.status()));
        Answer::File {
            bytes: entry.encode(),
            text: "the hub is told yes. This is the add entry, with no approval yet: have it approved and publish it (SUBMIT) within the invite's 600 seconds".into(),
        }
    }

    /// Whether a `SUBMIT` this machine's operator publishes may go: an entry that adds
    /// a machine whose join this node decided must be the body the node built ("never
    /// from anything the hub says the record is").
    pub(super) fn own_add_allowed<P: Provider>(&self, p: &P, entry: &SignedEntry) -> bool {
        let Ok(Change::AddMember(added)) = entry.body.change(p) else {
            return true;
        };
        let id = entry.body.entry_id(p);
        self.issued
            .iter()
            .filter_map(|i| i.join.as_ref())
            .filter(|j| j.proposed.peer_id == added.peer_id)
            .all(|j| j.add == Some(id))
    }

    /// The issuer's invites, in words, for the status.
    pub(super) fn issuer_status(&self) -> String {
        let mut text = String::new();
        for issued in &self.issued {
            let id = hex(&issued.invite.invite_id);
            let hubs: Vec<String> = issued
                .results
                .iter()
                .map(|(hub, code)| format!("{} code {code}", hex(&hub[..4])))
                .collect();
            text.push_str(&format!(
                "; invite {id}{}: hubs [{}]",
                if issued.withdrawn { " (withdrawn)" } else { "" },
                hubs.join(", ")
            ));
            if let Some(join) = &issued.join {
                let mut v4 = [0u8; 4];
                v4.copy_from_slice(&join.from.0[12..]);
                let from = if join.from.0[..10] == [0; 10] && join.from.0[10..12] == [0xff, 0xff] {
                    core::net::SocketAddr::from((v4, join.from.1))
                } else {
                    core::net::SocketAddr::from((join.from.0, join.from.1))
                };
                text.push_str(&match (join.code, join.decided) {
                    (_, Some(true)) => format!("; a join from {from}: accepted"),
                    (_, Some(false)) => format!("; a join from {from}: refused"),
                    (Some(code), None) => format!(
                        "; a join from {from}: CHECK CODE {code:06}: compare it with the joiner's screen, then decide"
                    ),
                    (None, None) => format!("; a join from {from}: waiting for the joiner"),
                });
            }
        }
        text
    }
}

/// The completed record: the proposed one with the invite's `name`, `role`, `v4`, `v6`.
fn completed(proposed: &Member, invite: &Invite) -> Member {
    let mut record = proposed.clone();
    (record.name, record.role, record.v4, record.v6) =
        (invite.name, invite.role, invite.v4, invite.v6);
    record
}
