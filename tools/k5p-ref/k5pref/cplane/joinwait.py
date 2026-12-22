"""A joiner that hears nothing (control draft 89, §9.2 step 8, L661) and record CN162.

"Hears nothing" is: after the joiner has sent J_REVEAL, its join session ends, or 600 seconds of its own clock pass, with
no J_DONE and no J_REFUSED. The 600 further seconds of step 8 count from that moment; so do they from a J_REFUSED 2. In
them the joiner asks by a member's handshake with the line's hub (its own static keys, the hub record J_NONCE gave it),
and when that succeeds (it is in the roster) it fetches as step 7 says. Before J_REVEAL no add can exist: a join session
that ends then just stops the join, and the same join line may be used again.

The member's handshake is tried on K5P §9.1's schedule (give-up at 5 s; the next attempt after 1 s, doubling, at most 8 s
while it holds no session with the hub), with the random 0-25 % taken as 0. Each rule is a method of its own, so a test
can put a mutation in place of each."""

import json
import os
from collections import OrderedDict

from . import entry as E
from .joinreroot import joiner_verify
from .tier1 import H

WAIT_S = 600
REVEAL_RESENDS = (1, 3, 7)              # control draft 96, §9.2 step 4: J_REVEAL again 1, 2 and 4 s apart (§8)
SILENCE_S = 600
NO_ROSTER_EPOCH = 0                     # K5P §4.1 (draft 108): a machine that holds no roster shows roster_epoch 0


def member_session_kind(own_epoch, peer_epoch, pair_key_held):
    """§9.2 step 8 (control draft 144): the kind of the member's session a joiner's handshake makes. K5P §8.5: a pair
    with no pair key holds a restricted session; K5P §8.4 (draft 105): a machine whose epoch is below the one its peer's
    handshake showed runs no pair-key exchange in it until it is level. A joiner holds no roster (epoch 0) and no pair
    key, and the hub that answers it holds the entry that added it: the session is restricted while the log is lacking."""
    if not pair_key_held or own_epoch < peer_epoch:
        return "restricted"
    return "normal"


def fetches_on(kind):
    """§9.2 step 8 (control draft 144) and §8.1: GET_ENTRIES and the entries (and a large one's parts) are allowed on a
    restricted session, so the joiner asks for the log and takes it on the member's session it holds, whatever its kind."""
    return kind in ("restricted", "normal", "control-only")


def answered_line(kind):
    """The line of a member's handshake that is answered, with the session's kind (control draft 144)."""
    why = " (the joiner is behind: K5P §8.4)" if kind == "restricted" else ""
    return "HANDSHAKE joiner hub as a member: answered; a %s session%s" % (kind, why)


def attempt_times(t0, until):
    """K5P §9.1 with no jitter: attempts at t0, then each give-up (5 s) plus a back-off of 1, 2, 4, 8, 8, ... s."""
    out, t, back = [], t0, 1
    while t < until:
        out.append(t)
        t += 5 + back
        back = min(back * 2, 8)
    return out


class JoinWait:
    def __init__(self, log, hub_admits_at, fetch, hub_epoch=None):
        """`hub_admits_at`: the time from which the hub's working state has the joiner as a member (None: never);
        `fetch()`: step 7's fetch and checks on a member session, returning whether it passes; `hub_epoch`: the roster
        epoch the hub shows in its handshake (its head holds the joiner's add)."""
        self.log, self.admits_at, self.fetch, self.hub_epoch = log, hub_admits_at, fetch, hub_epoch
        self.kind = None                        # the kind of the member's session, once a handshake is answered
        self.state = "joining"
        self.session_start = self.revealed_at = None
        self.wait_from = None
        self.result = None
        self.join_up = False                    # its join session is up
        self.reveal_due = []                    # §9.2 step 4 (draft 96): when J_REVEAL is next sent again

    def emit(self, t, *w):
        self.log.append("%5d > %s" % (t, " ".join(str(x) for x in w)))

    def start(self, t):
        self.session_start = t
        self.join_up = True
        self.emit(t, "JOIN joiner hub (J_HELLO on a join session, from the join line)")

    def reveal(self, t):
        self.revealed_at = t
        self.state = "revealed"
        self.emit(t, "SEND joiner hub J_REVEAL")
        self.reveal_due = [t + d for d in REVEAL_RESENDS]

    def reveal_resends(self, until, inclusive=False):
        """§9.2 step 4 (control draft 96): J_REVEAL is sent again 1, 3 and 7 s after it (gaps of 1, 2 and 4 s, §8), unless
        a J_DONE or a J_REFUSED has come; on the join session, so only while it is up. An answer in the same second comes
        first."""
        while self.reveal_due and (self.reveal_due[0] < until or (inclusive and self.reveal_due[0] <= until)):
            t = self.reveal_due.pop(0)
            if not (self.join_up and self.state == "revealed"):
                self.reveal_due = []
                break
            self.emit(t, "SEND joiner hub J_REVEAL (again: no J_DONE or J_REFUSED yet, §9.2 step 4)")

    def done(self, t):
        """A J_DONE (§9.2 step 6): the join's end has come; nothing more is resent."""
        self.reveal_resends(t)
        self.emit(t, "RECV joiner J_DONE")
        self.state, self.reveal_due = "done", []

    def silence_from(self):
        """600 s of its clock after J_REVEAL."""
        return self.revealed_at + SILENCE_S

    def ends_before_reveal_waits(self):
        """Before J_REVEAL no add can exist: the join just stops."""
        return False

    def session_ends(self, t):
        self.reveal_resends(t)
        self.join_up = False
        self.emit(t, "END join session (no J_DONE, no J_REFUSED)")
        if self.state == "joining":
            if self.ends_before_reveal_waits():
                self.begin_wait(t, "the session ended")
                return
            self.state, self.result = "stopped", "the join stopped before J_REVEAL: no wait, no member's handshake"
            self.emit(t, "STOP joiner (before J_REVEAL: no add can exist; the same join line may be used again)")
        elif self.state == "revealed":
            self.begin_wait(t, "hears nothing: the join session ended after J_REVEAL")

    def refused(self, t, code):
        self.reveal_resends(t)
        self.reveal_due = []
        self.emit(t, "RECV joiner J_REFUSED %d" % code)
        if code == 2 and self.state == "revealed":
            self.begin_wait(t, "J_REFUSED 2")
        else:
            self.state, self.result = "stopped", "refused %d" % code

    def begin_wait(self, t, why):
        self.state, self.wait_from = "waiting", t
        self.emit(t, "WAIT joiner from %d to %d (%s)" % (t, t + WAIT_S, why))
        self.forget_join(t)

    def forget_join(self, t):
        """§9.2 step 8 (the authors' ruling): when the wait begins the joiner forgets the join
        principal: a join session still up is ended, nothing of step 8 goes on a join session, and it asks only on a
        member's session from then (K5P §4.9 answers no new join handshake on an ended invite)."""
        if self.join_up:
            self.join_up = False
            self.emit(t, "END join session (the joiner ends it: step 8's wait begins)")
        self.emit(t, "FORGET joiner the join principal (no join handshake on this invite again; from now it asks only on "
                     "a member's session)")

    def ask(self, t):
        """One try in the wait: a member's handshake with the line's hub (its own static keys, the hub record J_NONCE
        gave it). The hub answers only a machine its working state admits."""
        if self.admits_at is not None and t >= self.admits_at:
            self.kind = member_session_kind(NO_ROSTER_EPOCH, self.hub_epoch, False)
            self.emit(t, answered_line(self.kind))
            return True
        self.emit(t, "HANDSHAKE joiner hub as a member: no answer (not a member at the hub); given up at %d" % (t + 5))
        return False

    def run(self, until):
        """The joiner's clock runs to `until`: silence after J_REVEAL starts the wait; the wait asks, and ends."""
        self.reveal_resends(until, inclusive=True)
        if self.state == "revealed" and self.silence_from() <= until:
            self.begin_wait(self.silence_from(), "hears nothing: 600 s of its clock after J_REVEAL")
        if self.state != "waiting":
            return
        for t in attempt_times(self.wait_from, self.wait_from + WAIT_S):
            if self.ask(t):
                if not fetches_on(self.kind):
                    continue
                ok = self.fetch()
                self.emit(t, "FETCH joiner (as step 7: GET_ENTRIES on the member session, the fetch of CN158): step 7 %s"
                          % ("passes" if ok else "fails"))
                self.state = "joined" if ok else "stopped"
                self.result = "joined at %d" % t if ok else "step 7 fails"
                return
        end = self.wait_from + WAIT_S
        self.state, self.result = "stopped", "no member: the 600 further seconds ran out"
        self.emit(end, "STOP joiner (600 further seconds with no answer: it is no member; it throws its keys away)")


def after_wait(x):
    """The line after the WAIT line."""
    i = next(k for k, l in enumerate(x.log) if " > WAIT joiner" in l)
    return x.log[i + 1].split(" > ", 1)[1]


def cn162(g, out):
    from .join import World as JoinWorld, honest_run
    W = JoinWorld(g, out)
    _frames, _cc, _cj, add, comp = honest_run(W)
    chain = [g.e0] + [g.chain["e%d" % i][0] for i in range(1, 9)] + [add]
    labels = ["e%d" % i for i in range(9)] + ["add"]

    def fetch():
        r = joiner_verify(W.nid, W.hub_record.S, comp, W.head, chain, labels)
        return r["joins"]

    cases = OrderedDict()

    def case(name, script, admits_at, expect):
        log = []
        jw = JoinWait(log, admits_at, fetch, add.body.epoch)
        for t, ev, *a in script:
            getattr(jw, ev)(t, *a)
        jw.run(10000)
        if admits_at is not None:
            log.append("(the hub accepted the add at %d: from then its state has the joiner)" % admits_at)
        cases[name] = OrderedDict([("expect", expect), ("log", log), ("result", jw.result),
                                   ("wait from", jw.wait_from)])
        return jw

    a = case("the session ends after J_REVEAL; the add is signed in the wait",
             [(0, "start"), (30, "reveal"), (100, "session_ends")], 250,
             "the wait from 100 to 700: member's handshakes; the add signed at 250; the next try is answered; it fetches, "
             "passes step 7 and joins")
    first = next(t for t in attempt_times(100, 700) if t >= 250)
    assert a.wait_from == 100 and a.state == "joined" and a.result == "joined at %d" % first, a.result
    b = case("the session up and silent", [(0, "start"), (30, "reveal")], 700,
             "no J_DONE or J_REFUSED: the wait begins 600 s after J_REVEAL, at 630; the add at 700; joined")
    assert b.wait_from == 630 and b.state == "joined", (b.wait_from, b.result)
    c = case("no add ever", [(0, "start"), (30, "reveal"), (100, "session_ends")], None,
             "the wait from 100 to 700, no answer: it stops and is no member")
    assert c.wait_from == 100 and c.state == "stopped" and c.result.startswith("no member")
    d = case("the session ends before J_REVEAL", [(0, "start"), (20, "session_ends"), (40, "start")], None,
             "no wait, no member's handshake; the join stops, and the same line starts a new join (J_HELLO at 40)")
    assert d.wait_from is None and not [l for l in d.log if "HANDSHAKE" in l or "WAIT" in l]
    assert any(l.endswith("JOIN joiner hub (J_HELLO on a join session, from the join line)") and l.strip().startswith("40")
               for l in d.log)
    e = case("J_REFUSED 2 after J_REVEAL", [(0, "start"), (30, "reveal"), (200, "refused", 2)], 300,
             "the wait from 200, as for silence; the add at 300; joined")
    assert e.wait_from == 200 and e.state == "joined"
    for x in (a, b, c, e):
        # §9.2 step 4 (control draft 96): J_REVEAL again at 31, 33 and 37 s, the join session up and nothing answered
        assert [int(l.split(">")[0]) for l in x.log if "J_REVEAL (again" in l] == [31, 33, 37], x.log
    for x in (a, b, e):
        # control draft 144: the member's session is restricted, and the joiner fetches on it
        hs = [l.split(" > ", 1)[1] for l in x.log if "HANDSHAKE joiner hub as a member: answered" in l]
        assert hs == ["HANDSHAKE joiner hub as a member: answered; a restricted session (the joiner is behind: K5P §8.4)"], x.log
        i = next(k for k, l in enumerate(x.log) if "as a member: answered" in l)
        assert x.log[i + 1].split(" > ", 1)[1].startswith("FETCH joiner"), x.log
    for x in (a, b, c, e):
        assert all("HANDSHAKE joiner hub as a member" in l for l in x.log if "HANDSHAKE" in l)
        assert not [l for l in x.log if "GET_ENTRIES on the join session" in l]
        # the join principal forgotten as the wait begins; a join session still up is ended there, by the joiner
        i = next(k for k, l in enumerate(x.log) if " > WAIT joiner" in l)
        after = [l.split(" > ", 1)[1] for l in x.log[i + 1:i + 3]]
        assert after[-1].startswith("FORGET joiner the join principal") or after[0].startswith("FORGET"), x.log
        assert not x.join_up and sum(1 for l in x.log if " > FORGET joiner" in l) == 1, x.log
    for x in (b, e):
        assert after_wait(x) == "END join session (the joiner ends it: step 8's wait begins)", x.log
    assert not [l for l in d.log if "FORGET" in l]
    return OrderedDict([
        ("record", "node-join-silent"), ("rows", "CN162 (control drafts 89, 96 and 144, §9.2 steps 8 and 4)"),
        ("world", "CV8's: the joiner of SL-CN16's honest exchange, its completed record, and the tier 1 chain e0..e8 and the "
                  "add (join.py); step 7 is run on that chain when the member's handshake is answered"),
        ("what", "a joiner that hears nothing: after J_REVEAL the session ends with nothing, or stays up silent 600 s; the "
                 "joiner waits 600 further seconds, asking by a member's handshake with the line's hub, and joins if the add "
                 "is signed in that time, or stops and is no member. Before J_REVEAL a session that ends just stops the "
                 "join. J_REFUSED 2 after J_REVEAL: the wait, as for silence"),
        ("grammar", OrderedDict([
            ("<t> > ...", "a line of the joiner, at t seconds of its own clock (the join session starts at 0)"),
            ("JOIN joiner hub (...)", "a join session from the join line"),
            ("SEND joiner hub J_REVEAL", "§9.2 step 4"),
            ("SEND joiner hub J_REVEAL (again: ...)", "§9.2 step 4 (control draft 96): sent again 1, 3 and 7 s after the "
                                                      "first, unless a J_DONE or J_REFUSED has come, while the session is up"),
            ("END join session", "the join session ends with no J_DONE and no J_REFUSED"),
            ("WAIT joiner from <t0> to <t1> (why)", "step 8's 600 further seconds"),
            ("END join session (the joiner ends it: ...)", "a join session still up when the wait begins: the joiner ends it"),
            ("FORGET joiner the join principal (...)", "as the wait begins: no join handshake on this invite again; it asks "
                                                       "only on a member's session"),
            ("HANDSHAKE joiner hub as a member: ...", "one try of a member's handshake (K5P §9.1's schedule, no jitter)"),
            ("HANDSHAKE joiner hub as a member: answered; a <kind> session (...)",
             "the try that is answered, and the kind of the member's session it makes: restricted, for the joiner "
             "is behind (control draft 144, §9.2 step 8; K5P §8.4 and §8.5)"),
            ("FETCH joiner (...)", "step 7's fetch and checks on the member session, which is that restricted session"),
            ("STOP joiner (...)", "the join ends")])),
        ("readings", ["the member's handshake is tried on K5P §9.1's schedule with the random 0-25 % taken as 0: tries at "
                      "+0, 6, 13, 22, 35 s, then every 13 s (a give-up at 5 s, then 8 s at most while no session is held)",
                      "the joiner shows roster epoch 0 (it holds no roster, K5P §4.1, draft 108) and holds no pair key, and "
                      "the hub shows the epoch of its head, the add: the member's session is restricted (K5P §8.5) and no "
                      "exchange runs in it while the joiner is behind (K5P §8.4); the joiner asks for the log on it "
                      "(control draft 144)",
                      "a try is answered once the hub's working state has the joiner as a member; the fetch itself is "
                      "CN158's record, and here only its result (step 7 over e0..e8 and the add) is shown",
                      "a new join on the same line, after a stop before J_REVEAL, begins with a new join session",
                      "when step 8's wait begins the joiner forgets the join principal and ends a join session that is "
                      "still up (the session up and silent; J_REFUSED 2): nothing of step 8 goes on a join session (the "
                      "scientist's ruling of a daemon question, relayed by K5net)"]),
        ("cases", cases)])


def main(out_dir, g=None, out=None):
    if g is None:
        from .tier1 import Gen
        here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        g = Gen(os.path.join(here, "cases", "control"))
        out = g.run()
    rec = cn162(g, out)
    with open(os.path.join(out_dir, "node-join-silent.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return [(k, v["result"]) for k, v in rec["cases"].items()]


# ---------------------------------------------------------------- CN163: a joiner that is never answered (draft 90)

HELLO_LIMIT_S = 600


class HelloPhase(JoinWait):
    """§9.2 step 1 (control draft 90): with the join session up and no J_NONCE, the joiner sends J_HELLO every second; at
    600 s of its own clock after its first J_HELLO on that session it sends no more and the join stops: no wait and no
    member's handshake (step 8 is for after J_REVEAL). A J_NONCE taken before then ends the count."""

    def hello_limit(self):
        return HELLO_LIMIT_S

    def hello_anchor(self):
        """From its first J_HELLO on that session."""
        return self.first_hello

    def hello_stop(self, t):
        self.state, self.result = "stopped", "never answered: the join stopped at %d" % t
        self.emit(t, "STOP joiner (%d s after its first J_HELLO with no J_NONCE: no wait, no member's handshake; a new "
                     "join wants a new invite)" % self.hello_limit())

    def run_hello(self, session_up, nonce_at, until):
        """The handshake started at `self.session_start`; the join session is up at `session_up`; the first J_HELLO goes
        then and one a second after it. `nonce_at`: when a J_NONCE arrives (after that second's J_HELLO), or None."""
        self.first_hello = session_up
        if session_up != self.session_start:
            self.emit(session_up, "UP join session (the handshake's INIT was lost; its resend at 1 s was answered)")
        t = session_up
        while t <= until and self.state == "joining":
            limit = self.hello_limit()
            if limit is not None and t >= self.hello_anchor() + limit:
                self.hello_stop(t)
                break
            self.emit(t, "SEND joiner hub J_HELLO")
            if nonce_at is not None and t == nonce_at:
                self.emit(t, "RECV joiner J_NONCE (taken: the 600 s no longer count)")
                self.state = "nonce"
                self.reveal(t)
                self.result = "the join goes on: J_REVEAL at %d" % t
                break
            t += 1
        if self.state == "stopped":
            self.after_stop(t)
        elif self.state == "revealed":
            self.run(until)                              # step 8's 600 s after J_REVEAL lie beyond `until` here
            self.emit(until, "CLOCK joiner (nothing more: no J_HELLO, no stop)")

    def after_stop(self, t):
        """Nothing follows a stop before J_REVEAL."""


def cn163():
    cases = OrderedDict()

    def case(name, start, up, nonce_at, until, expect):
        log = []
        h = HelloPhase(log, None, lambda: False)
        h.start(start)
        h.run_hello(up, nonce_at, until)
        hellos = [int(l.split(">")[0]) for l in log if l.endswith("SEND joiner hub J_HELLO")]
        cases[name] = OrderedDict([("expect", expect), ("J_HELLO sent", "%d, at %d to %d" % (len(hellos), hellos[0],
                                                                                              hellos[-1])),
                                   ("result", h.result), ("log", log)])
        return h, hellos, log

    a, ha, la = case("never answered", 0, 0, None, 700,
                     "J_HELLO every second, the last at 599; none at 600, and the join stops: no wait, no member's handshake")
    assert ha == list(range(0, 600)) and a.state == "stopped" and a.result.endswith("at 600")
    assert not [l for l in la if "WAIT" in l or "HANDSHAKE" in l]
    b, hb, lb = case("a J_NONCE at 599 s", 0, 0, 599, 700,
                     "the J_NONCE at 599 is taken: the join goes on (J_REVEAL), and nothing stops it at 600")
    assert hb == list(range(0, 600)) and b.state == "revealed" and not [l for l in lb if "STOP" in l or "WAIT" in l]
    assert lb[-1] == "  700 > CLOCK joiner (nothing more: no J_HELLO, no stop)"
    assert [int(l.split(">")[0]) for l in lb if "J_REVEAL (again" in l] == [600, 602, 606], lb     # draft 96
    c, hc, lc = case("the session up a second after its handshake began", 0, 1, None, 700,
                     "the first J_HELLO at 1 (the INIT's resend was answered): the last at 600, and the stop at 601, 600 s "
                     "after the first J_HELLO, not after the session's start")
    assert hc == list(range(1, 601)) and c.result.endswith("at 601")
    return OrderedDict([
        ("record", "node-join-unanswered"), ("rows", "CN163 (control drafts 90 and 96, §9.2 steps 1 and 4)"),
        ("what", "a joiner that is never answered: with the join session up and no J_NONCE it sends J_HELLO every second; "
                 "600 s of its own clock after its first J_HELLO it sends no more and the join stops, with no wait and no "
                 "member's handshake. A J_NONCE at 599 s is taken and the join goes on. When the session comes up a second "
                 "after its handshake began, the 600 s count from the first J_HELLO"),
        ("grammar", OrderedDict([
            ("<t> > ...", "a line of the joiner at t seconds of its own clock (its join handshake begins at 0)"),
            ("JOIN joiner hub (...)", "the join handshake begins (K5P §4.9)"),
            ("UP join session (...)", "the join session comes up later than the handshake began"),
            ("SEND joiner hub J_HELLO", "a J_HELLO; the first goes as the session is up, then one each second"),
            ("RECV joiner J_NONCE (...)", "a J_NONCE arrives (after that second's J_HELLO) and is taken"),
            ("SEND joiner hub J_REVEAL", "§9.2 step 4: the join goes on"),
            ("SEND joiner hub J_REVEAL (again: ...)", "§9.2 step 4 (control draft 96): sent again 1, 3 and 7 s after the "
                                                      "first, unless a J_DONE or J_REFUSED has come"),
            ("STOP joiner (...)", "the join stops")])),
        ("readings", ["a J_NONCE that arrives in a second comes after that second's J_HELLO, so a J_NONCE at 599 follows "
                      "the J_HELLO at 599",
                      "in the first two cases the join session is up at 0, as its handshake begins, so the session's start and "
                      "the first J_HELLO are the same second; the third case has the session up at 1"]),
        ("cases", cases)])


def main_cn163(out_dir):
    rec = cn163()
    with open(os.path.join(out_dir, "node-join-unanswered.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return [(k, v["J_HELLO sent"], v["result"]) for k, v in rec["cases"].items()]
