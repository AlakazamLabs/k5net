"""Control drafts 133 and 134, rows CN192 to CN195: a binding that is refused, a submitted key given up only on a word, a
withdrawn rotation that ends when its body can no longer be applied, and an answer of 0 that no entry follows (§3.4, "A
binding that is refused, and a new key that is never applied" and "Withdrawing a rotation"; §5.1's codes; §8's repeats).

Member M holds the head E5 and its static keys K (s, S). It makes new static keys K' and submits its binding B (0x03):
its record's counter plus one, K', built on the head it holds and signed with its device key; a hub carries it to the
signer and the answer back, and the signer's entry to M, each in the second it is sent (the entry first, §5.1). The hubs'
HEADs reach the signer every 60 s from 0 s. One clock counts for M and for the signer, 0 at M's first submission. The
signer answers by §5.1 and §8.1: the same body again, 0 with its stored co-signature; 8 when it has had no HEAD in 150 s;
1 when the body is not the next after its head; 7 when M's last binding it co-signed is younger than 3,600 s (with an
alarm at its console); and otherwise it co-signs. M applies B when the entry reaches it; an answer of 0 applies nothing.
CN192: (a) the signer's head is E6, which M has not applied: code 1; a hub gives M E6 at 10 s. (b) M's last binding was
co-signed 1,000 s before: code 7. (c) the signer has had no HEAD for 151 s: code 8; a hub's HEAD reaches the signer at
30 s, and the HEADs come every 60 s from then.
CN193: M's binding is refused with code 7 at 0 s, as in CN192 (b). (a) M stops 3,000 s after the answer and starts again
100 s later. (b) at 100 s the operator's command at M withdraws the rotation, M's head still E5; M asks for another
rotation at 50 s and at 101 s; at 200 s a hub gives M E6, another machine's entry. (c) at 100 s M accepts an entry that
removes it.
CN194: (a) M makes K' at 0 s, but its device key cannot be had, so no body is signed or submitted; the operator withdraws
the rotation at 10 s. (b) M submits B at 0 s; the signer co-signs it, and no answer reaches M, nor any answer to §8's
repeats; the operator withdraws the rotation at 30 s, and at 40 s a hub gives M the co-signed B. (c) as (b) to the
withdrawal; at 35 s the operator asks for a second rotation, with other keys; nothing reaches M after. (d) as (b) to the
withdrawal; nothing reaches M after; M stops at 31 s and starts again at 41 s, its head still E5.
CN195: M submits B at 0 s; a hub answers SUBMIT_RESULT 0 for it and never passes the SUBMIT on. At 100 s the signer has
co-signed E6, another machine's entry, and a hub gives it to M."""

import json
import os
from collections import OrderedDict

AGAIN = {1: 60, 7: 3600, 8: 60, 9: 3600, 10: 3600}     # §3.4: how long after the answer it submits again
REPEATS = (1, 3, 7)                                       # §8: a request with no answer, again at 1, 3 and 7 s
NO_ANSWER = 60                                            # §3.4: no answer at all after §8's repeats: again 60 s later
FRESH, LIMIT, KEEP_OLD = 150, 3600, 86400


class Body:
    def __init__(self, n, prev, counter):
        self.name = "B%d" % n                     # each build is signed again: other bytes
        self.prev, self.counter = prev, counter

    def show(self):
        return "%s (on %s, counter %d, K')" % (self.name, self.prev, self.counter)


class Signer:
    def __init__(self, W, chain, last_binding_at, last_head_at):
        self.W, self.chain = W, list(chain)
        self.last_binding_at, self.last_head_at = last_binding_at, last_head_at
        self.alarms = []

    def head_from_hub(self):
        self.last_head_at = self.W.t
        self.W.line("signer", "HEAD from a hub")

    def submit(self, body):
        t = self.W.t
        if body.name in self.chain:
            return 0                              # §5.1: the same body again: 0 and the stored co-signature
        if self.last_head_at is None or t - self.last_head_at > FRESH:
            return 8
        if body.prev != self.chain[-1]:
            return 1
        if self.last_binding_at is not None and t - self.last_binding_at < LIMIT:
            self.alarms.append(t)
            self.W.line("signer", "ALARM a second binding of M's inside 3,600 s")
            return 7
        self.chain.append(body.name)
        self.last_binding_at = t
        self.W.line("signer", "co-signs", body.name)
        return 0


class Member:
    """M's binding rules (§3.4). Each is a method of its own, so a test can put a mutation in its place."""

    def __init__(self, W, chain, counter):
        self.W, self.chain, self.counter = W, list(chain), counter
        self.new = None                           # K', kept on disk beside K while its rotation lasts
        self.old_until = None                     # after applying: K kept until this second
        self.pending = None                       # the rotation: body, answer, due, repeats, withdrawn, submitted_on
        self.builds = 0
        self.up, self.removed = True, False
        self.applied_at = None
        self.alarms = []
        self.saved_run = None                     # at a stop: how much of the wait has run
        self.submissions = []                     # [t, body, SUBMIT_RESULT or "no answer"(, "a repeat, §8")]

    def line(self, *w):
        self.W.line("M", *w)

    # ---- the rules
    def wait_for(self, code):
        """§3.4: how long after this answer it submits again (None: it does not resend these bytes)."""
        return AGAIN.get(code)

    def rebuild_on_head_move(self, code):
        """Codes 1, 2, 3 and 4, and (draft 134) 0: built again on the new head, at once, when the head moves to an entry
        that is not its binding."""
        return code in (0, 1, 2, 3, 4)

    def rebuild_if_moved(self):
        """Whenever the head has moved since the body was built, the next submission is built on it and signed again."""
        b = self.pending["body"]
        if b.prev != self.chain[-1]:
            self.build()

    def wait_after_restart(self, ran, wait):
        """The wait is kept with the body across a restart, with how much of it has run."""
        return wait - ran

    def initiates_with(self):
        """It initiates with the old key until it has applied the binding."""
        return "K'" if self.applied_at is not None else "K"

    def answers_to(self):
        """From its first submission it answers an INIT addressed to either key, while K' is held."""
        if self.removed:
            return []
        keys = ["K"] if self.applied_at is None or self.W.t < self.old_until else []
        if self.new is not None:
            keys.append("K'")
        return keys

    def may_still_apply(self):
        """Draft 134: a body that has left the machine can be co-signed while the head it was built on is the head; so a
        withdrawn rotation keeps K' while a body built on the head M holds has been submitted."""
        return self.chain[-1] in self.pending["submitted_on"]

    def withdraw(self):
        """The operator's command (draft 134): at once, nothing more is submitted and the body is marked withdrawn; K'
        is erased when the body can no longer be applied."""
        p = self.pending
        if p is None:
            return
        p["withdrawn"], p["due"], p["repeats"] = True, None, []
        self.line("the operator withdraws the rotation: nothing more is submitted; "
                  + ("the body is marked withdrawn" if p["body"] is not None else "no body was built"))
        if not self.may_still_apply():
            self.end_withdrawn("no body built on %s was submitted" % self.chain[-1])
        else:
            self.line("K' is kept: a body built on %s was submitted and can still be co-signed" % self.chain[-1])

    def end_withdrawn(self, why):
        self.new, self.pending = None, None
        self.line("the withdrawn rotation ends (%s): K' erased, an INIT to K' no longer answered, the body dropped" % why)

    # ---- events
    def rotate(self, device_key=True):
        if self.pending is not None or self.removed:
            self.line("a rotation asked: refused (a rotation has not ended; one at a time)")
            return False
        self.new = "K'"
        self.line("makes K' and keeps it on disk beside K")
        self.pending = {"body": None, "answer": None, "answered": None, "due": None, "repeats": [],
                        "withdrawn": False, "submitted_on": set()}
        if not device_key:
            self.line("its device key cannot be had: no body is signed or submitted")
            return True
        self.build()
        self.submit()
        return True

    def may_rotate(self):
        return self.pending is None and not self.removed

    def build(self):
        self.builds += 1
        self.pending["body"] = Body(self.builds, self.chain[-1], self.counter + 1)
        self.line("builds", self.pending["body"].show(), "and signs it with its device key")

    def submit(self, repeat=False):
        p = self.pending
        if p is None or p["withdrawn"] or not self.up:
            return
        if not repeat:
            self.rebuild_if_moved()
        b = p["body"]
        p["submitted_on"].add(b.prev)
        code = self.W.carry(b)
        self.submissions.append([self.W.t, b.show(), "no answer" if code is None else code]
                                + (["a repeat (§8)"] if repeat else []))
        self.line("submits", b.name, "(again, the same bytes, §8)" if repeat else "",
                  ": no answer reaches it" if code is None else ": SUBMIT_RESULT %d" % code)
        if self.pending is not p:
            return                                # the entry reached it first: applied
        if code is None:
            if not repeat:
                p["repeats"] = [self.W.t + r for r in REPEATS]
                p["due"] = p["repeats"][-1] + NO_ANSWER
            return
        p["answer"], p["answered"], p["due"], p["repeats"] = code, self.W.t, None, []
        if code == 0:
            self.line("submits nothing more while its head is", b.prev, "(an answer of 0 ends nothing by itself)")
            return
        if code in (2, 3, 4):
            self.alarms.append([self.W.t, code])
            self.line("ALARM: its binding is refused with code", code)
        if code == 1 and b.prev != self.chain[-1] and self.rebuild_on_head_move(code):
            self.build()
            return self.submit()
        wait = self.wait_for(code)
        if wait is not None:
            p["due"] = self.W.t + wait
            self.line("submits again at", p["due"], "s" + (" (its binding waits on a limit)" if code == 7 else ""))

    def apply(self, b):
        self.chain.append(b.name)
        self.applied_at = self.W.t
        self.old_until = self.W.t + KEEP_OLD
        withdrawn = self.pending["withdrawn"]
        self.pending = None
        self.line("applies", b.name, ": K' is its key; K kept until", self.old_until, "s"
                  + ("; the rotation has happened, and the withdrawal erases nothing" if withdrawn else ""))

    def entry(self, name, prev):
        """An entry reaches M: its own binding (any body it built) is applied; another moves its head."""
        p = self.pending
        if p is not None and p["body"] is not None and name.startswith("B") and prev == self.chain[-1]:
            return self.apply(Body(int(name[1:]), prev, self.counter + 1))
        self.chain.append(name)
        self.line("applies", name, "(another machine's entry, from a hub)")
        if p is None:
            return
        if p["withdrawn"]:
            if not self.may_still_apply():
                self.end_withdrawn("its head is no longer the head its body was built on")
            return
        if p["answer"] is not None and self.rebuild_on_head_move(p["answer"]):
            self.build()
            self.submit()

    def second(self):
        p = self.pending
        if not self.up or p is None or p["withdrawn"]:
            return
        if p["repeats"] and self.W.t >= p["repeats"][0]:
            p["repeats"].pop(0)
            return self.submit(repeat=True)
        if p["due"] is not None and self.W.t >= p["due"]:
            self.submit()

    def stop(self):
        p = self.pending
        if p is not None and p["due"] is not None:
            self.saved_run = (self.W.t - p["answered"], p["due"] - p["answered"])
        self.up = False
        self.line("stops (the body, K', the answer%s and how much of any wait has run are on its disk)"
                  % (", the withdrawn mark" if p is not None and p["withdrawn"] else ""))

    def start(self):
        self.up = True
        p = self.pending
        if p is not None and self.saved_run is not None and not p["withdrawn"]:
            ran, wait = self.saved_run
            p["due"] = self.W.t + self.wait_after_restart(ran, wait)
            p["answered"] = p["due"] - wait
            self.line("starts: holds K and K' and the body;", ran, "s of the wait have run: submits at", p["due"], "s")
        elif p is not None:
            self.line("starts: holds K and K' and the body%s" % (", marked withdrawn" if p["withdrawn"] else ""))

    def removed_by_entry(self):
        self.removed = True
        self.new, self.pending = None, None
        self.line("accepts an entry that removes it: its keys go as a removed machine's; nothing more is submitted")


class World:
    def __init__(self, m_chain, s_chain, last_binding_at, last_head_at, member_cls=Member, heads_from=0,
                 answers_lost=False, entry_at=0, hub_swallows_first=False):
        self.t = 0
        self.heads_from = heads_from              # hubs' HEADs reach the signer every 60 s from this second (§4.1)
        self.answers_lost = answers_lost          # no SUBMIT_RESULT reaches M
        self.entry_at = entry_at                  # the second the signer's entry reaches M (0: when co-signed; None: never)
        self.hub_swallows_first = hub_swallows_first
        self.lines, self.probes = [], []
        self.signer = Signer(self, s_chain, last_binding_at, last_head_at)
        self.M = member_cls(self, m_chain, 4)
        self.events = {}
        self.entry_sent = False

    def at(self, t, fn):
        self.events.setdefault(t, []).append(fn)

    def line(self, who, *w):
        self.lines.append([self.t, who] + [str(x) for x in w if x != ""])

    def carry(self, b):
        """A hub carries M's SUBMIT to the signer and the answer back. Returns the code that reaches M, or None."""
        if self.hub_swallows_first:
            self.hub_swallows_first = False
            self.line("hub", "answers SUBMIT_RESULT 0 for", b.name, "and never passes the SUBMIT on")
            return 0
        code = self.signer.submit(b)
        if code == 0 and not self.entry_sent and b.name == self.signer.chain[-1]:
            self.entry_sent = True
            if self.entry_at == 0:
                self.M.entry(b.name, b.prev)
            elif self.entry_at is not None:
                self.at(self.entry_at, lambda: self.M.entry(b.name, b.prev))
        return None if self.answers_lost else code

    def probe(self):
        M = self.M
        self.probes.append([self.t, M.answers_to(), M.initiates_with() if not M.removed else None])

    def may(self):
        self.line("M", "may a new rotation begin:", self.M.may_rotate())

    def run(self, until, probes=()):
        for t in range(0, until + 1):
            self.t = t
            for fn in self.events.get(t, []):
                fn()
            if t >= self.heads_from and (t - self.heads_from) % 60 == 0:
                self.signer.last_head_at = t
            self.M.second()
            if t in probes:
                self.probe()

    def record(self):
        M = self.M
        return OrderedDict([
            ("submissions (t, body, SUBMIT_RESULT)", M.submissions),
            ("M applied its binding at", M.applied_at),
            ("its old keys kept until", M.old_until),
            ("INIT answered for, and the key it initiates with (t, keys, initiates with)", self.probes),
            ("the signer's alarms (t)", self.signer.alarms),
            ("M's chain from E5", M.chain),
            ("lines (t, who, what)", self.lines),
        ])


PROBES = (0, 5, 9, 10, 11, 59, 60, 61, 3599, 3600, 3601)


def cn192_run(case, cls=Member):
    if case == "a":
        W = World(["E5"], ["E5", "E6"], None, 0, cls)
        W.at(10, lambda: W.M.entry("E6", "E5"))
    elif case == "b":
        W = World(["E5"], ["E5"], -1000, 0, cls)
    else:
        W = World(["E5"], ["E5"], None, -151, cls, heads_from=30)
        W.at(30, W.signer.head_from_hub)
    W.at(0, W.probe)
    W.at(0, W.M.rotate)
    W.run(3700 if case == "b" else 200, PROBES)
    return W.record()


def check_192(x, case):
    sub = x["submissions (t, body, SUBMIT_RESULT)"]
    if case == "a":
        assert sub == [[0, "B1 (on E5, counter 5, K')", 1], [10, "B2 (on E6, counter 5, K')", 0]], sub
        assert x["M applied its binding at"] == 10 and x["its old keys kept until"] == 10 + KEEP_OLD, x
    elif case == "b":
        assert sub == [[0, "B1 (on E5, counter 5, K')", 7], [3600, "B1 (on E5, counter 5, K')", 0]], sub
        assert x["the signer's alarms (t)"] == [0], x
        assert x["M applied its binding at"] == 3600, x
    else:
        assert sub == [[0, "B1 (on E5, counter 5, K')", 8], [60, "B1 (on E5, counter 5, K')", 0]], sub
        assert x["M applied its binding at"] == 60, x
    applied = x["M applied its binding at"]
    pr = x["INIT answered for, and the key it initiates with (t, keys, initiates with)"]
    before = [p for p in pr if p[0] < applied]
    assert before and all(p[1] == ["K", "K'"] and p[2] == "K" for p in before[1:]), pr   # from its first submission
    assert pr[0] == [0, ["K"], "K"], pr                                                   # before it
    assert all(p[1] == ["K", "K'"] and p[2] == "K'" for p in pr if p[0] >= applied), pr


def cn193_run(case, cls=Member):
    W = World(["E5"], ["E5"], -1000, 0, cls)
    W.at(0, W.M.rotate)
    if case == "a":
        W.at(3000, W.M.stop)
        W.at(3100, W.M.start)
        probes = (2999, 3101, 3699, 3700)
    elif case == "b":
        W.at(50, W.M.rotate)
        W.at(100, W.M.withdraw)
        W.at(101, W.may)
        W.at(101, W.M.rotate)
        W.at(200, lambda: W.M.entry("E6", "E5"))
        W.at(201, W.may)
        probes = (99, 101, 199, 201, 3600)
    else:
        W.at(100, W.M.removed_by_entry)
        probes = (99, 101, 3600)
    W.run(3800, probes)
    return W.record()


def lines_of(x):
    return [l[2:] for l in x["lines (t, who, what)"]]


def at(x, t, *what):
    return [t, "M"] + list(what) in x["lines (t, who, what)"]


REFUSED = "a rotation asked: refused (a rotation has not ended; one at a time)"


def check_193(x, case):
    sub = x["submissions (t, body, SUBMIT_RESULT)"]
    pr = x["INIT answered for, and the key it initiates with (t, keys, initiates with)"]
    if case == "a":
        assert sub == [[0, "B1 (on E5, counter 5, K')", 7], [3700, "B1 (on E5, counter 5, K')", 0]], sub
        assert [3101, ["K", "K'"], "K"] in pr, pr
    elif case == "b":
        # draft 134: from the command nothing more is submitted and a new rotation is refused; K' is kept and
        # answered; when E6 is applied K' is erased, an INIT to it dropped, and a new rotation can begin
        assert sub == [[0, "B1 (on E5, counter 5, K')", 7]], sub
        assert [101, ["K", "K'"], "K"] in pr and [199, ["K", "K'"], "K"] in pr, pr
        assert [201, ["K"], "K"] in pr and [3600, ["K"], "K"] in pr, pr
        assert at(x, 50, REFUSED) and at(x, 101, REFUSED), x
        assert at(x, 101, "may a new rotation begin:", "False") and at(x, 201, "may a new rotation begin:", "True"), x
    else:
        assert sub == [[0, "B1 (on E5, counter 5, K')", 7]], sub
        assert [101, [], None] in pr, pr
    assert x["M applied its binding at"] in ((3700,) if case == "a" else (None,)), x


def cn194_run(case, cls=Member):
    if case == "a":
        W = World(["E5"], ["E5"], None, 0, cls)
        W.at(0, lambda: W.M.rotate(device_key=False))
        W.at(10, W.M.withdraw)
        W.at(10, W.may)
        probes = (5, 10, 11)
        until = 200
    else:
        W = World(["E5"], ["E5"], None, 0, cls, answers_lost=True, entry_at=40 if case == "b" else None)
        W.at(0, W.M.rotate)
        W.at(30, W.M.withdraw)
        if case == "b":
            W.at(41, W.may)
            probes = (29, 31, 39, 40, 41)
        elif case == "c":
            W.at(35, lambda: W.M.rotate())
            probes = (29, 31, 36, 200)
        else:
            W.at(31, W.M.stop)
            W.at(41, W.M.start)
            W.at(100, lambda: W.M.rotate())
            probes = (29, 42, 200)
        until = 200
    W.at(0, W.probe)
    W.run(until, probes)
    return W.record()


def check_194(x, case):
    sub = x["submissions (t, body, SUBMIT_RESULT)"]
    pr = x["INIT answered for, and the key it initiates with (t, keys, initiates with)"]
    if case == "a":
        assert sub == [], sub
        assert [10, ["K"], "K"] in pr and [5, ["K", "K'"], "K"] in pr, pr       # erased at once
        assert at(x, 10, "may a new rotation begin:", "True"), x
        return
    # (b), (c), (d): B1 at 0 s, its answer lost, and §8's repeats at 1, 3 and 7 s; nothing after the withdrawal
    assert [s[0] for s in sub] == [0, 1, 3, 7] and all(s[2] == "no answer" for s in sub), sub
    assert all(s[1] == "B1 (on E5, counter 5, K')" for s in sub), sub
    assert [29, ["K", "K'"], "K"] in pr, pr
    if case in ("b", "c"):
        assert [31, ["K", "K'"], "K"] in pr, pr                 # withdrawn, and K' kept: B1 can still be co-signed
    if case == "b":
        assert x["M applied its binding at"] == 40 and x["its old keys kept until"] == 40 + KEEP_OLD, x
        assert [40, ["K", "K'"], "K'"] in pr and [41, ["K", "K'"], "K'"] in pr, pr
        assert at(x, 41, "may a new rotation begin:", "True"), x
        assert not [l for l in lines_of(x) if "erased" in " ".join(l)], x       # the withdrawal erased nothing
    elif case == "c":
        assert at(x, 35, REFUSED), x
        assert x["M applied its binding at"] is None and [200, ["K", "K'"], "K"] in pr, pr
    else:
        assert [42, ["K", "K'"], "K"] in pr and [200, ["K", "K'"], "K"] in pr, pr
        assert at(x, 100, REFUSED), x
        assert x["M applied its binding at"] is None, x


def cn195_run(cls=Member):
    W = World(["E5"], ["E5"], None, 0, cls, hub_swallows_first=True)
    W.at(0, W.M.rotate)
    W.at(100, lambda: (W.signer.chain.append("E6"), W.line("signer", "has co-signed E6 (another machine's entry)"),
                       W.M.entry("E6", "E5")))
    W.run(200, (0, 99, 100, 101))
    return W.record()


def check_195(x):
    sub = x["submissions (t, body, SUBMIT_RESULT)"]
    assert sub == [[0, "B1 (on E5, counter 5, K')", 0], [100, "B2 (on E6, counter 5, K')", 0]], sub
    assert x["M applied its binding at"] == 100, x
    assert x["M's chain from E5"] == ["E5", "E6", "B2"], x


REQUIRED = OrderedDict([
    ("CN192", "(a) when M has applied E6 it builds B again on E6 with the same keys and the same counter, signs it again and "
              "submits it; it is co-signed, M applies it, and M's 86,400 seconds begin then. (b) M submits the same body "
              "3,600 seconds after the answer and it is co-signed; M submits nothing in between, and the signer's alarm "
              "is raised once. (c) M submits the same body again 60 seconds after the answer, and it is co-signed. In "
              "each, from its first submission M answers an INIT addressed to either key, and it initiates with the old "
              "key until it has applied the binding"),
    ("CN193", "(a) after the restart M still holds the new keys and the body and answers an INIT addressed to either key; "
              "it submits again when the 3,600 seconds have run on its clock, 600 seconds after its start. (b) from the "
              "command M submits nothing more, and a new rotation is refused; it still holds the new keys and answers an "
              "INIT addressed to either key. When it applies E6 the new private keys are erased, an INIT addressed to the "
              "new key is dropped from then, and a new rotation can begin. (c) M's keys go as a removed machine's, and "
              "nothing is submitted"),
    ("CN194", "(a) the new private keys are erased at once, and a new rotation can begin at once. (b) M sends no SUBMIT "
              "after the withdrawal. It applies B: the new keys are its keys, its 86,400 seconds begin then and it keeps "
              "the old keys for them; nothing is erased by the withdrawal, and a new rotation can begin. (c) refused: the "
              "first has not ended. (d) after the restart M still holds the new keys, answers an INIT addressed to either "
              "key, submits nothing, and refuses a new rotation"),
    ("CN195", "until E6, M submits nothing more. When it has applied E6 it builds B again on E6 with the same keys and the "
              "same counter, signs it again and submits it; it is co-signed and M applies it"),
])

READINGS = [
    "The records are of names, not bytes: the rows ask when M builds, signs and submits, and what it answers, not what "
    "the bytes are. A body built again is signed again: B2 is other bytes than B1 with the same keys and counter",
    "M's record's counter is 4, so B's is 5. The signer checks the same body again first (0, its stored co-signature, "
    "§5.1), then 8, then 1, then the binding limit 7, as each case needs only one of them (§5.1's order has 8 before "
    "1); its alarm for a second binding inside 3,600 s is raised on each such refusal (§5.1)",
    "A co-signed entry goes to every hub first and then the SUBMIT_RESULT (§5.1), so where both reach M in one second "
    "the entry comes first and M applies B before the answer",
    "CN193 (a): 'restarts 3,000 seconds after the answer, having been off for 100 seconds' is read as: M stops 3,000 s "
    "after the answer, with 3,000 s of its wait run, and starts 100 s later, at 3,100 s; the time off does not count, so "
    "the 600 s left run from its start and it submits at 3,700 s, as the row says",
    "CN194 (b) to (d): with no answer, the SUBMIT is sent again by §8 at 1, 3 and 7 s, the same bytes, each co-signed "
    "already and answered 0 with the stored co-signature, and each answer lost; after them §3.4's 'no answer at all' "
    "would submit again 60 s later, at 67 s, which the withdrawal at 30 s stops. In (c) and (d) the co-signed B never "
    "reaches M within the run, as the rows have nothing reach it",
    "INIT answering and the key M initiates with are sampled at the seconds listed; K is kept 86,400 s after the binding "
    "is applied (§3.4). After a removal M answers no INIT and initiates with nothing",
    "Each case runs to 200 s, or to 3,700 s (CN192 (b)) and 3,800 s (CN193), so a submission the rules forbid would show",
]


def _what(row):
    doc = __doc__.split("\n\n", 1)[1]
    head = doc.split("CN192:")[0]
    rows = ("CN192:", "CN193:", "CN194:", "CN195:")
    i = rows.index(row + ":")
    part = doc.split(row + ":")[1]
    if i + 1 < len(rows):
        part = part.split(rows[i + 1])[0]
    return " ".join((head + row + ":" + part).split())


def _record(name, row, title, runs):
    return OrderedDict([("record", name), ("rows", "%s (%s)" % (row, title)), ("what", _what(row)),
                        ("required", REQUIRED[row]), ("readings", READINGS), ("cases", runs)])


def _cases(run, check, keys):
    cases = OrderedDict()
    for k in keys:
        x = run(k)
        check(x, k)
        cases["(%s)" % k] = x
    return cases


def cn192():
    return _record("node-binding-refused", "CN192", "control draft 133, §3.4 'A binding that is refused'",
                   _cases(cn192_run, check_192, "abc"))


def cn193():
    return _record("node-binding-given-up-on-a-word", "CN193",
                   "control drafts 133 and 134, §3.4 'a new key that is never applied', 'Withdrawing a rotation'",
                   _cases(cn193_run, check_193, "abc"))


def cn194():
    return _record("node-rotation-withdrawn", "CN194", "control draft 134, §3.4 'Withdrawing a rotation'",
                   _cases(cn194_run, check_194, "abcd"))


def cn195():
    x = cn195_run()
    check_195(x)
    return _record("node-binding-answer-without-entry", "CN195", "control draft 134, §3.4 'Code 0'",
                   OrderedDict([("the run", x)]))


def write(out_dir, rec):
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, rec["record"] + ".json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return rec["record"]


def main(out_dir):
    return [write(out_dir, r()) for r in (cn192, cn193, cn194, cn195)]
