//! This machine's own binding (control §3.4, change `0x03`; draft 133; interface v2.19).
//!
//! The daemon makes new static keys, keeps them on disk beside the current ones, and
//! gives their public halves (`Command::Rotate`). The node keeps what the body says
//! (the `counter`, `S`, `ekS` and `suites`), builds the body on the head it holds, has
//! the device key sign it (the `SignNow { with: Device }` lending, as the joiner's
//! record is signed), saves it (`FileId::Binding`) and submits it toward the signer.
//! It submits again by the answer it had: code 1, built again on its head at once if
//! the head has moved, else when it next moves or 60 seconds after the answer; 7, 9
//! and 10, again after 3,600 seconds; 8, and no answer after §8's repeats, every 60
//! seconds; 2, 3 and 4, an alarm and built again when the head next moves. Whenever the
//! head has moved since the body was built, the next submission is built on the new
//! head and signed again. The waits are kept in the file with what is left of them.
//!
//! A pending binding ends in one of three ways only: it is applied (`OwnBinding`), the
//! operator withdraws it (`Command::RotateCancel`), or the machine is no longer in its
//! roster. The machine never gives one up by itself.

use k5control::entry::Body;
use k5control::sig::{HybridSecret, Rnd};
use k5control::state::HybridPublic;
use k5p_crypto::KEM_EK_LEN;

use super::*;
use crate::files::{Binding, Wait};

/// Seconds: the wait after no answer, after code 8, and code 1's longest.
const AGAIN_SOON: u64 = 60;
/// Seconds: the wait after codes 7, 9 and 10.
const AGAIN_LATE: u64 = 3_600;

/// A binding of this machine's own that is pending.
pub(super) struct Pending {
    /// What the file keeps.
    pub(super) kept: Binding,
    /// The `entry_id` of `kept.built`.
    built_id: Option<[u8; 32]>,
    /// A body built on the head and waiting for the device key.
    signing: Option<Body>,
    /// The write of the file a submission waits for.
    saving: Option<WriteId>,
    /// An answer changed what the file keeps, and it is not written yet.
    dirty: bool,
    /// The head the body was last built on, or tried on: a wait for the head to move
    /// ends when it differs. A build that fails waits for the next head and never runs
    /// again on the same one.
    tried_on: Option<[u8; 32]>,
    /// "Not submitted" has been said since the last submission that went: said once
    /// while no hub is reachable, not every 60 seconds.
    unsent_said: bool,
    /// A withdrawal whose mark is being written: the command's number, answered when
    /// that write lands.
    cancel_wait: Option<(u64, WriteId)>,
}

/// A machine's record as a binding reads it: its device key, `S`, `ekS`, `counter` and
/// `suites`.
type OwnRecord<'a> = (
    &'a HybridPublic,
    &'a [u8; 32],
    &'a [u8; KEM_EK_LEN],
    u64,
    u8,
);

/// This machine's own record in `state`, whether it is a member or a hub.
fn own_record<'a>(state: &'a State, me: &PeerId) -> Option<OwnRecord<'a>> {
    if let Some(m) = state.members.iter().find(|m| &m.peer_id == me) {
        return Some((&m.device, &m.s, &*m.ek_s, m.counter, m.suites));
    }
    state
        .hubs
        .iter()
        .find(|h| &h.peer_id == me)
        .map(|h| (&h.device, &h.s, &*h.ek_s, h.counter, h.suites))
}

impl Node {
    /// `Command::Rotate`: a binding for these new keys begins. It is built, signed,
    /// saved and submitted from the step's end ([`Node::binding_step`]).
    pub(super) fn rotate_command<P: Provider>(
        &mut self,
        p: &P,
        s: &[u8; 32],
        ek_s: &[u8; KEM_EK_LEN],
        out: &mut Vec<Effect>,
    ) -> Answer {
        if let Some(pending) = &self.binding {
            return Answer::Refused(format!(
                "a binding is pending (counter {}): one at a time (control 3.4); it ends when it is applied, or withdraw it with k5net rotate --cancel",
                pending.kept.counter
            ));
        }
        let Some(machine) = self
            .machine
            .as_ref()
            .filter(|_| self.stage == Stage::Running)
        else {
            return Answer::Refused("this machine has not joined a network".into());
        };
        let Some((_, old_s, old_ek, counter, suites)) = own_record(machine.log().state(), &self.me)
        else {
            return Answer::Refused("this machine is not in its roster".into());
        };
        if old_s == s || old_ek == ek_s {
            return Answer::Refused(
                "a new key is the one the roster already names for this machine: nothing begins"
                    .into(),
            );
        }
        let Some(counter) = counter.checked_add(1) else {
            return Answer::Refused("this machine's binding counter can go no higher".into());
        };
        // The binding as it would be built now: a key another record names, or anything
        // else the state refuses, is refused at once.
        let change = Change::Binding {
            peer_id: self.me,
            counter,
            s: *s,
            ek_s: Box::new(*ek_s),
            suites,
        };
        if let Err(why) = apply(p, machine.log().state(), &change) {
            return Answer::Refused(format!(
                "these keys can't be bound on this machine's head ({why:?}): nothing begins"
            ));
        }
        self.binding = Some(Pending {
            kept: Binding {
                peer_id: self.me,
                counter,
                s: *s,
                ek_s: Box::new(*ek_s),
                suites,
                built: None,
                code: None,
                wait: Wait::Now,
                sent_on: None,
                withdrawn: false,
            },
            built_id: None,
            signing: None,
            saving: None,
            dirty: false,
            tried_on: None,
            unsent_said: false,
            cancel_wait: None,
        });
        self.write_binding(p, out);
        out.push(Effect::Status(self.status()));
        Answer::Done(format!(
            "a binding is pending: counter {counter}; it is built on this machine's head, signed with its device key, saved and submitted, and its answers are in the status"
        ))
    }

    /// `Command::RotateCancel` (draft 134): from now nothing is submitted, and the mark
    /// is written with the body. The answer (`Done`) is given when that write has
    /// landed, so a stop after the operator read it can't submit again; in that same
    /// step, if no live body was sent, the binding is over (`OwnBindingOver`). Else the
    /// keys go when the head moves past the body ([`Node::binding_ended`]). `None`: the
    /// answer is owed.
    pub(super) fn rotate_cancel<P: Provider>(
        &mut self,
        p: &P,
        id: u64,
        out: &mut Vec<Effect>,
    ) -> Option<Answer> {
        let Some(pending) = self.binding.as_mut() else {
            return Some(Answer::Refused("no binding is pending".into()));
        };
        let counter = pending.kept.counter;
        if pending.kept.withdrawn {
            return Some(Answer::Refused(format!(
                "binding counter {counter} is withdrawn already: it ends when its body can no longer be applied"
            )));
        }
        pending.kept.withdrawn = true;
        // A body waiting for the device key is not signed: the lending signs nothing.
        pending.signing = None;
        if let Some(built) = pending.built_id {
            self.again_done(AgainOf::Request(RequestId::Entry(built)), None);
        }
        let what = self.write_binding(p, out);
        if let Some(pending) = self.binding.as_mut() {
            pending.cancel_wait = Some((id, what));
        }
        out.push(Effect::Status(self.status()));
        None
    }

    /// The withdrawn mark is on the disk: the withdrawal's answer, and if no live body
    /// was sent, its end.
    fn cancel_landed(&mut self, id: u64, out: &mut Vec<Effect>) {
        let head = self.machine.as_ref().map(|m| m.log().head());
        let Some(pending) = &self.binding else {
            return;
        };
        let counter = pending.kept.counter;
        let live = pending.kept.sent_on.is_some() && pending.kept.sent_on == head;
        let text = if live {
            format!(
                "binding counter {counter} is withdrawn: nothing more is submitted; a body of it that was sent can still be co-signed while the head is the one it was built on, so its new keys are kept until the head moves past it, and erased then (unless it is applied first: then the rotation has happened)"
            )
        } else {
            format!(
                "binding counter {counter} is withdrawn; no body of it was submitted on this head, so it is over: its new keys are erased now"
            )
        };
        out.push(Effect::Answer {
            id,
            answer: Answer::Done(text),
        });
        if !live {
            self.binding_over(out);
        }
    }

    /// A withdrawn binding is over without being applied: the daemon erases its keys
    /// (`OwnBindingOver`), and then the file goes.
    fn binding_over(&mut self, out: &mut Vec<Effect>) {
        let Some(pending) = self.binding.take() else {
            return;
        };
        out.push(Effect::OwnBindingOver { s: pending.kept.s });
        self.delete_binding(out);
        out.push(Effect::Status(self.status()));
    }

    /// The device key is lent: the body waiting for it is signed, saved, and then
    /// submitted. Returns whether the lending was the binding's.
    pub(super) fn binding_sign<P: Provider>(
        &mut self,
        p: &P,
        key: &Key<'_>,
        fresh: &mut dyn FreshBytes,
        out: &mut Vec<Effect>,
    ) -> bool {
        let Key::Device(lent) = key else {
            return false;
        };
        if self.binding_asks == 0 {
            return false;
        }
        self.binding_asks -= 1;
        // Withdrawn or applied since it was asked for: nothing is signed.
        let Some(body) = self.binding.as_mut().and_then(|b| b.signing.take()) else {
            return true;
        };
        let device = self
            .machine
            .as_ref()
            .and_then(|m| own_record(m.log().state(), &self.me).map(|r| r.0.clone()));
        let seed: Option<[u8; 32]> = lent.bytes().try_into().ok();
        let sig = seed
            .and_then(|seed| HybridSecret::from_seed(p, &seed).ok())
            // Its own device key, or every machine would reject the entry (§2.2).
            .filter(|secret| Some(secret.public()) == device.as_ref())
            .and_then(|secret| {
                secret
                    .sign(b"k5r device", &body.encode(), Rnd::fresh(&mut Fresh(fresh)))
                    .ok()
            });
        let Some(sig) = sig else {
            self.binding_unsigned(
                p,
                "the device key lent is not the one this machine's record names",
                out,
            );
            return true;
        };
        let id = body.entry_id(p);
        let entry = SignedEntry {
            body,
            approvals: Vec::new(),
            device_sig: Some(sig),
            cosign: None,
        };
        if let Some(pending) = self.binding.as_mut() {
            pending.kept.built = Some(entry.encode());
            pending.built_id = Some(id);
            pending.kept.wait = Wait::Now;
        }
        let what = self.write_binding(p, out);
        if let Some(pending) = self.binding.as_mut() {
            pending.saving = Some(what);
        }
        true
    }

    /// The daemon could not lend the device key the binding waits for. Returns whether
    /// it was the binding's.
    pub(super) fn binding_sign_failed<P: Provider>(
        &mut self,
        p: &P,
        out: &mut Vec<Effect>,
    ) -> bool {
        if self.binding_asks == 0 {
            return false;
        }
        self.binding_asks -= 1;
        if self
            .binding
            .as_mut()
            .and_then(|b| b.signing.take())
            .is_some()
        {
            self.binding_unsigned(p, "the device key could not be lent", out);
        }
        true
    }

    /// Nothing was signed: tried again in 60 seconds, with the alarm.
    fn binding_unsigned<P: Provider>(&mut self, p: &P, why: &str, out: &mut Vec<Effect>) {
        if let Some(pending) = self.binding.as_mut() {
            pending.kept.wait = Wait::Secs(AGAIN_SOON);
        }
        out.push(Effect::Alarm(Alarm::Other(format!(
            "this machine's binding was not signed: {why}; it is built and signed again in 60 seconds"
        ))));
        self.write_binding(p, out);
        out.push(Effect::Status(self.status()));
    }

    /// A write of the `Binding` file has landed.
    pub(super) fn binding_written(&mut self, what: WriteId, out: &mut Vec<Effect>) {
        if let Some(pending) = self.binding.as_mut()
            && pending.saving.is_some_and(|w| what >= w)
        {
            pending.saving = None;
        }
        let landed = self
            .binding
            .as_mut()
            .and_then(|b| b.cancel_wait.take_if(|(_, w)| what >= *w));
        if let Some((id, _)) = landed {
            self.cancel_landed(id, out);
        }
    }

    /// A `SUBMIT_RESULT` for a request of this machine's own: the next wait, if it
    /// answers the binding's body (control §3.4, draft 133). The file is written at the
    /// step's end.
    pub(super) fn binding_result(&mut self, id: [u8; 32], code: u8, out: &mut Vec<Effect>) {
        let Some(pending) = self.binding.as_mut().filter(|b| b.built_id == Some(id)) else {
            return;
        };
        pending.kept.code = Some(code);
        pending.kept.wait = match code {
            0 => Wait::Cosigned,
            1 => Wait::Head(Some(AGAIN_SOON)),
            7 | 9 | 10 => Wait::Secs(AGAIN_LATE),
            8 => Wait::Secs(AGAIN_SOON),
            // 2, 3 and 4: the body is wrong where it stands; and a code control §8.1
            // does not list is taken as one of them: those bytes do not go again.
            _ => {
                out.push(Effect::Alarm(Alarm::Other(format!(
                    "this machine's binding was refused with code {code}: it is not sent again, and it is built again when the head moves"
                ))));
                Wait::Head(None)
            }
        };
        pending.dirty = true;
        out.push(Effect::Status(self.status()));
    }

    /// The clock ran `step` seconds: the wait runs. A wait for an answer runs only once
    /// none of the body's repeats (control §8) is still out.
    pub(super) fn binding_tick(&mut self, step: u64) {
        let Some(pending) = self.binding.as_mut() else {
            return;
        };
        let out_still = pending.built_id.is_some_and(|id| {
            self.agains
                .iter()
                .any(|a| a.what == AgainOf::Request(RequestId::Entry(id)))
        });
        match &mut pending.kept.wait {
            Wait::Answer(left) if !out_still => *left = left.saturating_sub(step),
            Wait::Secs(left) | Wait::Head(Some(left)) => *left = left.saturating_sub(step),
            _ => {}
        }
    }

    /// Seconds until the binding's wait ends by the clock, if it runs.
    pub(super) fn binding_due_in(&self) -> Option<u64> {
        let pending = self.binding.as_ref().filter(|b| !b.kept.withdrawn)?;
        match pending.kept.wait {
            Wait::Answer(left) | Wait::Secs(left) | Wait::Head(Some(left)) => Some(left),
            Wait::Now | Wait::Head(None) | Wait::Cosigned => None,
        }
    }

    /// Whether a wait runs by the clock, so that what is left of it is saved.
    pub(super) fn binding_counting(&self) -> bool {
        self.binding_due_in().is_some()
    }

    /// Whether the pending binding has ended by the state on the disk: applied
    /// (`OwnBinding`, said before the file is deleted, so a stop between the two leaves
    /// the file and the next start says it again), or the machine gone from its roster
    /// (its keys go as a removed machine's do). Called at each step's end, and at a
    /// start before that step's `Admit`s.
    pub(super) fn binding_ended(&mut self, out: &mut Vec<Effect>) -> bool {
        let (Some(machine), Some(pending)) = (&self.machine, &self.binding) else {
            return false;
        };
        let log = machine.log();
        let own =
            own_record(log.state(), &self.me).map(|(_, s, ek, counter, _)| (*s, *ek, counter));
        // A withdrawal whose answer is owed (its mark not on the disk yet) is answered here
        // if the binding ends another way first: none is left unanswered.
        let owed = pending.cancel_wait.map(|(id, _)| id);
        let counter_was = pending.kept.counter;
        let built_id = pending.built_id;
        match own {
            None => {
                // Gone from the roster: nothing more of it goes, §8's repeats included.
                if let Some(id) = built_id {
                    self.again_done(AgainOf::Request(RequestId::Entry(id)), None);
                }
                self.binding = None;
                self.delete_binding(out);
                if let Some(id) = owed {
                    out.push(Effect::Answer {
                        id,
                        answer: Answer::Done(format!(
                            "binding counter {counter_was} is gone with this machine: it is no longer in its roster, and its keys go as a removed machine's do"
                        )),
                    });
                }
                out.push(Effect::Status(self.status()));
                true
            }
            Some((s, ek, counter))
                if s == pending.kept.s
                    && ek == *pending.kept.ek_s
                    && counter == pending.kept.counter =>
            {
                let epoch = pending
                    .kept
                    .built
                    .as_deref()
                    .and_then(|b| SignedEntry::decode(b).ok())
                    .map_or(log.head_epoch(), |e| e.body.epoch);
                self.binding = None;
                out.push(Effect::OwnBinding { epoch, s });
                if let Some(id) = owed {
                    out.push(Effect::Answer {
                        id,
                        answer: Answer::Done(format!(
                            "binding counter {counter_was} was applied before the withdrawal was on the disk: the rotation has happened, and nothing is erased"
                        )),
                    });
                }
                self.delete_binding(out);
                out.push(Effect::Status(self.status()));
                true
            }
            // Withdrawn, and the head is no longer the one a body of it was sent on, by an
            // entry that is not the binding or by a re-root: it can no longer be applied.
            // (Once the mark is on the disk: before that, the withdrawal's own answer
            // has not been given, and a stop would find no mark.)
            Some(_)
                if pending.kept.withdrawn
                    && pending.cancel_wait.is_none()
                    && pending.kept.sent_on != Some(log.head()) =>
            {
                self.binding_over(out);
                true
            }
            Some(_) => false,
        }
    }

    /// At the end of each step, once the state is on the disk: the binding is applied,
    /// or the machine is gone from its roster; else, if its wait is over, it is built
    /// and signed again or submitted.
    pub(super) fn binding_step<P: Provider>(&mut self, p: &P, out: &mut Vec<Effect>) {
        if self.binding.as_ref().is_some_and(|b| b.dirty) {
            self.write_binding(p, out);
        }
        if self.binding.is_none() || self.stage != Stage::Running || self.state_waits.is_some() {
            return;
        }
        if self.binding_ended(out) || self.binding.as_ref().is_some_and(|b| b.kept.withdrawn) {
            return;
        }
        let Some(machine) = &self.machine else {
            return;
        };
        let log = machine.log();
        let (head, head_epoch, network_id) = (log.head(), log.head_epoch(), log.network_id());
        let Some(pending) = self.binding.as_mut() else {
            return;
        };
        let built = pending
            .kept
            .built
            .as_deref()
            .and_then(|b| SignedEntry::decode(b).ok());
        if pending.signing.is_some() {
            return;
        }
        let moved = pending.tried_on != Some(head);
        let due = match pending.kept.wait {
            Wait::Now => true,
            Wait::Answer(left) | Wait::Secs(left) => left == 0,
            Wait::Head(Some(left)) => moved || left == 0,
            Wait::Head(None) => moved,
            // SUBMIT_RESULT is not signed (a hub may forge a code 0), and a re-root may
            // close the position: a body applies only on the head it was built on, so
            // once the head has moved and it is not applied, it is built again as after
            // code 1.
            Wait::Cosigned => moved,
        };
        if !due {
            return;
        }
        // Whenever the head has moved since the body was built (or none was), and after
        // code 1, the next submission is built on the head and signed again.
        let built_on = built.as_ref().map(|e| e.body.prev);
        if built_on != Some(head) || matches!(pending.kept.wait, Wait::Head(_)) {
            pending.tried_on = Some(head);
            let change = Change::Binding {
                peer_id: self.me,
                counter: pending.kept.counter,
                s: pending.kept.s,
                ek_s: pending.kept.ek_s.clone(),
                suites: pending.kept.suites,
            };
            let Some(machine) = &self.machine else {
                return;
            };
            let after = match apply(p, machine.log().state(), &change) {
                Ok(after) => after,
                Err(why) => {
                    pending.kept.wait = Wait::Head(None);
                    out.push(Effect::Alarm(Alarm::Other(format!(
                        "this machine's binding cannot be built on its head ({why:?}): it is built again when the head moves"
                    ))));
                    self.write_binding(p, out);
                    out.push(Effect::Status(self.status()));
                    return;
                }
            };
            let (change_type, bytes) = change.encode();
            pending.signing = Some(Body {
                network_id,
                epoch: head_epoch + 1,
                prev: head,
                change_type,
                change: bytes,
                state_hash: after.hash(p),
            });
            self.binding_asks += 1;
            out.push(Effect::SignNow {
                with: KeyKind::Device,
            });
            return;
        }
        // Built on this head, signed, and on the disk: submitted.
        if pending.saving.is_some() {
            return;
        }
        let (Some(bytes), Some(id)) = (pending.kept.built.clone(), pending.built_id) else {
            return;
        };
        pending.kept.wait = Wait::Answer(AGAIN_SOON);
        pending.kept.code = None;
        let said = if self.role == Role::Signer {
            // As from any machine (control §5.1): subject to the not-caught-up check, so
            // a signer that is behind answers its own binding code 8.
            self.submit_in(p, bytes, id, Via::Network, None, out)
        } else {
            self.request(p, SUBMIT, &bytes, None, out)
        };
        self.counts.bindings_submitted += 1;
        let unsent = said.starts_with("not sent") || said.starts_with("refused");
        // It has left the machine: while the head is this one, it can be co-signed.
        if !unsent && let Some(b) = self.binding.as_mut() {
            b.kept.sent_on = b
                .kept
                .built
                .as_deref()
                .and_then(|e| SignedEntry::decode(e).ok())
                .map(|e| e.body.prev);
        }
        let say = self
            .binding
            .as_mut()
            .is_some_and(|b| unsent && !std::mem::replace(&mut b.unsent_said, true));
        if !unsent && let Some(b) = self.binding.as_mut() {
            b.unsent_said = false;
        }
        if say {
            out.push(Effect::Alarm(Alarm::Other(format!(
                "this machine's binding was not submitted ({said}): again every 60 seconds, said once until one goes"
            ))));
        }
        self.write_binding(p, out);
        out.push(Effect::Status(self.status()));
    }

    /// The `Binding` file as kept now.
    pub(super) fn write_binding<P: Provider>(&mut self, p: &P, out: &mut Vec<Effect>) -> WriteId {
        match &mut self.binding {
            Some(pending) => {
                pending.dirty = false;
                let bytes = files::binding(p, &pending.kept);
                self.write(FileId::Binding, bytes, out)
            }
            None => self.next_write_of(FileId::Binding),
        }
    }

    fn delete_binding(&mut self, out: &mut Vec<Effect>) {
        let what = self.next_write_of(FileId::Binding);
        self.again.remove(&FileId::Binding);
        out.push(Effect::Delete {
            what,
            file: FileId::Binding,
        });
    }

    /// At a start: the kept binding, if there is one, is pending again with the wait
    /// it had. Whether it was applied meanwhile is [`Node::binding_step`]'s to see.
    pub(super) fn binding_restore<P: Provider>(
        &mut self,
        p: &P,
        read: Option<Result<Vec<u8>, Missing>>,
        out: &mut Vec<Effect>,
    ) {
        let me = self.me;
        let Some((kept, v2_19)) = Self::time_file(
            FileId::Binding,
            read,
            |b| files::read_binding_at(p, b, &me),
            out,
        ) else {
            return;
        };
        let built = kept
            .built
            .as_deref()
            .and_then(|b| SignedEntry::decode(b).ok());
        // A binding for another `peer_id`, built or not, ended with that machine's device
        // key (control §3.4, draft 136): a stop before its file went leaves it; it goes now.
        if kept.peer_id != self.me {
            self.delete_binding(out);
            return;
        }
        let built_id = built.as_ref().map(|e| e.body.entry_id(p));
        let tried_on = built.map(|e| e.body.prev);
        self.binding = Some(Pending {
            kept,
            built_id,
            signing: None,
            saving: None,
            dirty: false,
            tried_on,
            unsent_said: false,
            cancel_wait: None,
        });
        // A file in the form interface v2.19 wrote: written again in the v2.20 form at
        // once, its `peer_id` pinned at the upgrade (a later start under another drops it).
        if v2_19 {
            self.write_binding(p, out);
        }
    }

    /// The status's line for a pending binding.
    pub(super) fn binding_status(&self) -> String {
        let Some(pending) = &self.binding else {
            return String::new();
        };
        let k = &pending.kept;
        let now = if k.withdrawn {
            "withdrawn: nothing is submitted; its new keys are kept until its body can no longer be applied".to_string()
        } else if pending.signing.is_some() {
            "waiting for the device key".to_string()
        } else {
            match k.wait {
                Wait::Now => "to be submitted".to_string(),
                Wait::Answer(left) => format!("submitted, no answer yet (again in {left} s)"),
                Wait::Secs(left) if k.code == Some(7) => {
                    format!("waits on a limit (code 7): again in {left} s")
                }
                Wait::Secs(left) => format!("again in {left} s"),
                Wait::Head(Some(left)) => {
                    format!("built again when the head moves, or in {left} s")
                }
                Wait::Head(None) => "built again when the head moves".to_string(),
                Wait::Cosigned => "co-signed: waits to be applied".to_string(),
            }
        };
        let code = k.code.map_or_else(|| "none".into(), |c| c.to_string());
        format!(
            "\nbinding counter {} pending: {now}; last answer {code}; entry {}",
            k.counter,
            pending
                .built_id
                .map_or_else(|| "not built".into(), |id| hex_of(&id))
        )
    }
}
