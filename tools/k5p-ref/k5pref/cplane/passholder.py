"""A pass at its holder (control drafts 88 and 108, §10 "The holder's side"; §5.1 L335; C13) and record CN161.

The admin's tool gives a pass to its holder as a file. A machine takes a pass from a file only if it is that pass's holder;
on every other machine a pass in a file is refused. The file's one message must be a pass that decodes (its target list
strictly ascending with it), of this network, with its own peer_id as holder. Then (control draft 108) the holder judges
it as a target does, by every step that does not need a target, in a target's order: step 8 on its own list of pass ids
seen (with the 16-pass limit, before any signature), step 2 (head on its own chain: it has nobody to fetch from), step 3
(two approvals under two different tokens of its working state), step 4 read for itself, step 6 (the epoch of its last
re-root) and step 7 (the embedded heartbeat and the pass's age). A pass it refuses is neither held nor presented, the
refusal is counted and the line names the step; the id of a pass it takes is saved in its list. It then presents the pass:
- to its targets and to no one else: a PASS frame on every session it has with a machine the pass names, and on no other;
- at once on each such session that is up, and on each new session with a target while it holds the pass; never twice on
  one session;
- it saves the pass, with how much of its time has run, when it takes the file and on every minute of its running time
  (the authors' ruling: the seconds since its own start, as est is saved): a restart keeps it, and the sessions after the
  restart are new;
- (control draft 109) at a start, before it presents anything, it adds 60 to each pass's saved time, saves the sum, and
  deletes a pass whose time has then run: a restart shortens a hold by more than 0 and at most 60 seconds;
- it holds the pass until dur seconds of its own continuous clock have run since it took the file (off time does not
  count; each start counts 60), or it accepts a re-root; then it deletes it;
- it holds at most 16 passes;
- (draft 108) while it holds the pass its lease state for each target the pass names is Passed, on direct paths, unless
  that target is removed or suspended in its working state (then admit is no, pass or no pass).

Each rule is a method of its own, so a test can put a mutation in place of each. The targets are the KD machine
(machine.py), which judges a PASS by §10's steps 1 to 8; the holder's own judging uses its own KD machine's state."""

from ..wire import rep
from .. import stated as ST
import json
import os
from collections import OrderedDict

from . import entry as E
from . import objects as O
from .machine import Machine, PASS_IDS, WEEK
from .state import Malformed
from .tier1 import H, sign_entry
from .tier2 import World2, TOP

MAX_PASSES = 16
SAVE_EVERY = 60
START_COUNT = 60                 # control draft 109: a start counts 60 seconds against every pass held


class Holder:
    """One machine's holder side. `send(session, pass bytes, label)` puts a PASS frame on a session."""

    def __init__(self, name, my_pid, network_id, log, send, kd):
        """kd: the machine's own KD machine (machine.py): its chain, working state, re-roots and top."""
        self.name, self.my_pid, self.network_id, self.log, self.send = name, my_pid, network_id, log, send
        self.kd = kd
        self.refused = OrderedDict()     # step -> how many files it refused there (counted)
        self.passes = OrderedDict()      # label -> {"b", "targets", "dur", "run", "presented": set of sessions}
        self.sessions = OrderedDict()    # session -> peer_id (the sessions up now)
        self.disk = OrderedDict()        # label -> (bytes, run) as saved
        self.up = 0                      # its running time: seconds since its own start (K5net: the save's minute)

    def emit(self, *w):
        self.log.append("> " + " ".join(str(x) for x in w))

    # ---- taking a file
    def is_holder(self, d):
        return d["holder"] == self.my_pid

    def take_file(self, b, label):
        try:
            d = O.pass_decode(b)
        except Malformed as e:
            return self.refuse(label, "the file", "(not a pass that decodes: %s)" % e)
        if d["network_id"] != self.network_id:
            return self.refuse(label, "the file", "(another network)")
        if not self.is_holder(d):
            return self.refuse(label, "the file", "(a pass in a file at a machine that is not its holder)")
        for step, check in (("8", self.step8), ("2", self.step2), ("3", self.step3), ("4", self.step4),
                            ("6", self.step6), ("7", self.step7)):
            why = check(d, b)
            if why is not None:
                return self.refuse(label, step, why)
        self.add_seen(d["pass_id"])
        self.passes[label] = {"b": bytes(b), "targets": set(d["targets"]), "dur": d["dur"], "run": 0, "presented": set()}
        self.emit("TAKE FILE", self.name, label, "(holder; dur %d)" % d["dur"])
        self.save()
        self.present_all()
        return True

    def refuse(self, label, step, why):
        """Neither held nor presented; counted, and the line names the step; no id is saved."""
        self.refused[step] = self.refused.get(step, 0) + 1
        self.emit("REFUSE FILE", self.name, label, why)
        return False

    # ---- control draft 108: the holder judges the pass by every step that does not need a target
    def step8(self, d, b):
        """Its own list, before any signature; the 16-pass limit is judged with it."""
        seen = self.seen_list()
        if d["pass_id"] in seen or len(seen) >= PASS_IDS:
            return "(§10 step 8: its pass_id is in %s's list of pass ids seen, or the list is full)" % self.name
        if len(self.passes) >= MAX_PASSES:
            return "(§10 step 8: it holds 16 passes)"
        return None

    def step2(self, d, b):
        if d["head"] not in self.kd.chain:
            return "(§10 step 2: its head is not on %s's chain; a holder has nobody to fetch from)" % self.name
        return None

    def step3(self, d, b):
        if not O.pass_check_approvals(self.kd.state, b):
            return "(§10 step 3: not two approvals under two different tokens of its working state)"
        return None

    def step4(self, d, b):
        st = self.kd.state
        if st.member(self.my_pid) is None or not self.kd.admitted(self.my_pid):
            return "(§10 step 4, read for itself: not a member of its working state, or removed, or a notice against it)"
        return None

    def step6(self, d, b):
        if d["epoch"] != self.kd.reroot_epoch:
            return "(§10 step 6: its epoch is not that of %s's last re-root)" % self.name
        return None

    def step7(self, d, b):
        m = self.kd
        h = O.heartbeat_check(d["heartbeat"], self.network_id, m.state.signer_gen, m.state.active)
        if h is None or h["head"] not in m.chain or h["epoch"] < m.time_epoch or h["issued"] + WEEK < m.top:
            return "(§10 step 7: its heartbeat, or the pass is too old)"
        return None

    # ---- control draft 108: the holder's own side
    def lease_state(self, peer):
        """§6.4: Passed, on direct paths, for a target of a pass it holds; None when no pass it holds names the peer (the
        state is then what its heartbeats give). A target removed or suspended in its working state: gone (admit no)."""
        if not any(peer in p["targets"] for p in self.passes.values()):
            return None
        return "Passed" if self.kd.admitted(peer) else "gone"

    # ---- presenting
    def presents_to(self, p, peer):
        """Targets only."""
        return peer in p["targets"]

    def already(self, p, session):
        """Never twice on one session."""
        return session in p["presented"]

    def present_all(self):
        for label, p in self.passes.items():
            for s, peer in self.sessions.items():
                if self.presents_to(p, peer) and not self.already(p, s):
                    p["presented"].add(s)
                    self.send(s, p["b"], label)

    def session_up(self, session, peer):
        self.sessions[session] = peer
        self.present_all()

    def session_down(self, session):
        self.sessions.pop(session, None)

    # ---- saving, time, restart
    def save(self):
        self.disk = OrderedDict((k, (p["b"], p["run"])) for k, p in self.passes.items())

    def minute(self):
        """the authors' ruling: "again every 60 seconds" is on the machine's running minute, the seconds since
        its own start, as est and a held re-root are saved; not 60 seconds from when the pass was taken."""
        return self.up % SAVE_EVERY == 0

    def runs(self, seconds):
        """Its continuous clock runs `seconds`, one at a time: saves on its running minute; a pass whose dur has run is
        deleted."""
        for _ in range(seconds):
            self.up += 1
            for label in list(self.passes):
                p = self.passes[label]
                p["run"] += 1
                if p["run"] >= p["dur"]:
                    del self.passes[label]
                    self.emit("GONE", self.name, label, "(dur %d s of its clock have run: deleted)" % p["dur"])
                    self.save()
            if self.minute():
                self.save()

    def off_time(self, run, off):
        """What a restart sets a pass's run to after `off` seconds powered off: off time does not count."""
        return run

    def save_at_start(self):
        """Draft 109: the sum is saved at the start, so a holder stopped again before its next save never starts from the
        same number twice."""
        self.save()

    def start_count(self, run):
        """Control draft 109: at a start it adds 60 to the saved time of each pass it holds."""
        return run + START_COUNT

    def restart(self, off):
        """Powered off for `off` seconds and started again, with no session up: its running time begins again (a new
        minute). Before it presents anything, each pass's saved time plus 60 (draft 109; off time is not counted), the
        sum saved; a pass whose time has then run is deleted."""
        self.sessions = OrderedDict()
        self.passes = OrderedDict()
        self.up = 0
        for label, (b, run) in self.disk.items():
            d = O.pass_decode(b)
            r = self.start_count(self.off_time(run, off))
            if r >= d["dur"]:
                self.emit("GONE", self.name, label, "(at the start: %d saved and 60 counted, its dur %d has run)"
                          % (run, d["dur"]))
                continue
            self.passes[label] = {"b": b, "targets": set(d["targets"]), "dur": d["dur"], "run": r, "presented": set()}
        self.save_at_start()
        self.emit("RESTART", self.name, "(off %d s; it holds %s)" % (off, ", ".join(self.passes) or "nothing"))

    def accept_reroot(self, label):
        """Step 6 then refuses every pass: it deletes them. (§10 step 8's list is emptied by the machine itself when it
        applies the re-root: machine.py.)"""
        for p in list(self.passes):
            self.emit("DROP", self.name, p, "(a re-root accepted: %s)" % label)
        self.passes = OrderedDict()
        self.save()

    # ---- §10 step 8: ONE list of pass ids seen per machine, the target side's and the
    # holder side's together; saved to disk as each id is added (a restart keeps it); emptied when the machine applies a
    # re-root; its 1,024 counts both
    def seen_list(self):
        return self.kd.pass_seen

    def add_seen(self, pass_id):
        self.kd.pass_seen.add(pass_id)


# ---------------------------------------------------------------- the records

class PassSite:
    """Sessions with ids (s1, s2, ...), PASS frames numbered and delivered at once to the KD machine at the other end."""

    def __init__(self):
        self.log, self.n, self.s = [], 0, 0
        self.ends = {}

    def new_session(self, a, b):
        self.s += 1
        sid = "s%d" % self.s
        self.ends[sid] = (a, b)
        self.log.append("SESSION %s %s %s" % (sid, a, b))
        return sid


def _world(g, large):
    return World2(g, 1, 2, large=large)


def _pass(W, g, pid_byte, holder, targets, dur=3600):
    head = W.chain[-1][0]
    hb = O.heartbeat(g.w.hybrids["signer_active"], W.network_id, W.state1.signer_gen, TOP, 0, head)
    return O.make_pass(W.state1, [g.w.tokens["tokA"], g.w.tokens["tokB"]], network_id=W.network_id,
                       pass_id=rep(pid_byte, 8), epoch=0, head=head, holder=W.pids[holder], dur=dur,
                       targets=sorted(W.pids[t] for t in targets), hb=hb)[0]


R1_EPOCH = (1 << 40) + 1


def _reroot(W):
    """r1: a re-root above the head, its state the working state's, approved by tokA and tokB and co-signed."""
    rr = E.Reroot(0, 1200, 0, W.state1, [])
    body = E.Body(W.network_id, R1_EPOCH, W.chain[-1][0], E.REROOT, rr.encode(), rr.state.hash())
    se, _rec = sign_entry(W.w, W.state1, body, ["tokA", "tokB"])
    return E.SignedEntry.decode(se.encode())


def _machines(W, names, site, log=None):
    pid_name = {pid: n for n, pid in W.pids.items()}
    ms = {}
    for n in names:
        m = Machine(n, W.network_id, W.chain, W.state1, W.state0, TOP, pid_name, site.log if log is None else log)
        m.my_pid = W.pids[n]
        ms[n] = m
    return ms


def cn161(g):
    """CN161, in the large world (CV2's e1 and w01..w70, the KD cases' large network): B is alpha (role 1, which the one
    rule, role 1 -> any, connects with every member), T1 bravo, T2 charlie, X w01. p names T1 and T2, dur 3,600."""
    W = _world(g, True)
    site = PassSite()
    names = {"B": "alpha", "T1": "bravo", "T2": "charlie", "X": "w01"}
    ms = _machines(W, ["bravo", "charlie", "w01"], site)
    label_of = {}

    def deliver(sid, b, label):
        a, peer = site.ends[sid]
        to = peer if a == "alpha" else a
        site.n += 1
        site.log.append("> SEND f%d alpha %s PASS %s (on %s)" % (site.n, to, label, sid))
        ms[to].give_pass(b, W.pids["alpha"], label)
    kd_log = []                                   # alpha's own KD machine: what it judges the files by (draft 108)
    kd = _machines(W, ["alpha"], site, kd_log)["alpha"]
    B = Holder("alpha", W.pids["alpha"], W.network_id, site.log, deliver, kd)
    p = _pass(W, g, 0x71, "alpha", ["bravo", "charlie"])
    s1 = site.new_session("alpha", "bravo")
    B.session_up(s1, W.pids["bravo"])
    s2 = site.new_session("alpha", "w01")
    B.session_up(s2, W.pids["w01"])
    site.log.append("FILE alpha p (a pass for the holder alpha, targets bravo and charlie, dur 3,600 s, tokA and tokB)")
    B.take_file(p, "p")
    site.log.append("RUN alpha 100 s")
    B.runs(100)
    s3 = site.new_session("alpha", "charlie")
    B.session_up(s3, W.pids["charlie"])
    site.log.append("RUN alpha 100 s")
    B.runs(100)
    s4 = site.new_session("alpha", "bravo")
    B.session_up(s4, W.pids["bravo"])
    q = _pass(W, g, 0x72, "alpha", ["charlie"])
    site.log.append("FILE alpha q (a second pass for alpha, target charlie): every session that has had p is sent nothing "
                    "again")
    B.take_file(q, "q")
    site.log.append("RUN alpha 790 s")
    B.runs(790)                                   # 990 s run; saved at 960
    B.restart(5000)
    after_start = OrderedDict((k, x["run"]) for k, x in B.passes.items())
    assert after_start == OrderedDict([("p", 1020), ("q", 820)]), after_start     # 960 and 760 saved, 60 for the start
    s5 = site.new_session("alpha", "bravo")
    B.session_up(s5, W.pids["bravo"])
    s6 = site.new_session("alpha", "charlie")
    B.session_up(s6, W.pids["charlie"])
    site.log.append("RUN alpha 2640 s")
    B.runs(2640)                                  # 1,020 + 2,580 = 3,600: p's dur has run 2,580 s into the run
    s7 = site.new_session("alpha", "bravo")
    B.session_up(s7, W.pids["bravo"])
    on_disk_after = list(B.disk)
    for sid in (s5, s6, s7):
        site.log.append("END %s" % sid)
        B.session_down(sid)
    # the same file at T1 and at X
    Tb = Holder("bravo", W.pids["bravo"], W.network_id, site.log, deliver, ms["bravo"])
    Tx = Holder("w01", W.pids["w01"], W.network_id, site.log, deliver, ms["w01"])
    site.log.append("FILE bravo p")
    Tb.take_file(p, "p")
    site.log.append("FILE w01 p")
    Tx.take_file(p, "p")
    # a re-root while it holds passes; the 17 files come before it (control draft 108: alpha judges a file's epoch, step 6)
    r = _pass(W, g, 0x73, "alpha", ["bravo"])
    site.log.append("FILE alpha r (a pass for alpha, target bravo)")
    B.take_file(r, "r")
    site.log.append("FILE alpha x01..x17 (17 passes for alpha, each target bravo; alpha holds q and r, and no session "
                    "with bravo is up)")
    for i in range(1, 18):
        B.take_file(_pass(W, g, 0x80 + i, "alpha", ["bravo"]), "x%02d" % i)
    held_before = list(B.passes)
    site.log.append("REROOT alpha r1 (alpha accepts a re-root)")
    kd.give_entry(_reroot(W).encode(), "r1")
    assert kd.reroot_epoch == R1_EPOCH, kd_log
    B.accept_reroot("r1")
    s8 = site.new_session("alpha", "bravo")
    B.session_up(s8, W.pids["bravo"])
    y = _pass(W, g, 0x74, "alpha", ["bravo"])
    site.log.append("FILE alpha y (a pass for alpha, target bravo, of the epoch before r1)")
    B.take_file(y, "y")

    log = site.log
    sends = [l for l in log if l.startswith("> SEND")]
    on = lambda label, sid: [l for l in sends if l.endswith("PASS %s (on %s)" % (label, sid))]
    assert len(on("p", s1)) == 1 and not [l for l in sends if "(on %s)" % s2 in l], "targets only: T1, not X"
    assert len(on("p", s3)) == 1 and len(on("p", s4)) == 1, "T2's later session, and a second session with T1: once each"
    assert all(len(on(lb, s)) <= 1 for lb in ("p", "q") for s in (s1, s2, s3, s4, s5, s6, s7, s8)), "never twice"
    assert len(on("q", s3)) == 1 and not on("q", s1) and not on("q", s4)
    assert "> RESTART alpha (off 5000 s; it holds p, q)" in log
    assert len(on("p", s5)) == 1 and len(on("p", s6)) == 1, "after the restart, presented again on the new sessions"
    assert "> REFUSE bravo p" in log and "> REFUSE charlie p" in log, "a target that honoured it refuses the repeat"
    step8 = "§10 step 8: pass_id seen, or the list is full: dropped before any signature"
    assert [w for _i, what, w in ms["bravo"].why if what == "p"] == [step8, step8]     # s4 and s5
    assert [w for _i, what, w in ms["charlie"].why if what in ("p", "q")] == [step8, step8]   # s6: p and q
    assert "> GONE alpha p (dur 3600 s of its clock have run: deleted)" in log and "p" not in on_disk_after
    i7, j7 = log.index("SESSION %s alpha bravo" % s7), log.index("END %s" % s5)
    assert not [l for l in log[i7:j7] if l.startswith("> SEND")], "after dur: nothing presented"
    assert log.count("> REFUSE FILE bravo p (a pass in a file at a machine that is not its holder)") == 1
    assert log.count("> REFUSE FILE w01 p (a pass in a file at a machine that is not its holder)") == 1
    assert "> DROP alpha r (a re-root accepted: r1)" in log and not [l for l in sends if " PASS r " in l]
    xs = ["x%02d" % i for i in range(1, 15)]
    assert held_before == ["q", "r"] + xs, held_before                 # 16 held: q, r, x01..x14
    for i in range(15, 18):                                           # the 17th pass at a holder of 16, and after it
        assert "> REFUSE FILE alpha x%02d (§10 step 8: it holds 16 passes)" % i in log
    assert all("> DROP alpha %s (a re-root accepted: r1)" % x in log for x in xs)
    assert not [l for l in sends if " PASS x" in l], "no session with bravo was up while it held them"
    i8 = log.index("SESSION %s alpha bravo" % s8)
    assert not [l for l in log[i8:] if l.startswith("> SEND")], "after the re-root: nothing presented"
    assert "> REFUSE FILE alpha y (§10 step 6: its epoch is not that of alpha's last re-root)" in log
    assert B.refused == OrderedDict([("8", 3), ("6", 1)]), B.refused
    assert len(B.passes) == 0 and list(B.disk) == []
    end = OrderedDict([("alpha (B)", OrderedDict([("holds", list(B.passes)), ("on its disk", list(B.disk))]))] +
                      [(n, OrderedDict([("passes honoured", [H(k) for k in m.passes])])) for n, m in ms.items()])
    return OrderedDict([
        ("record", "node-pass-holder"), ("rows", "CN161 (control drafts 88, 108, 109 and 110, §10 \"The holder's side\")"),
        ("who", OrderedDict([("B", "alpha, role 1 (the holder)"), ("T1", "bravo, role 2"), ("T2", "charlie, role 4"),
                             ("X", "w01, role 2 (a member the pass does not name)")])),
        ("world", "the KD cases' large network: CV2's e1, then w01..w70 (one 0x01 each, tokA and tokB); its one rule, "
                  "role 1 -> any (TCP 22), connects alpha with every member"),
        ("what", "B takes p (targets T1 and T2, dur 3,600 s) from a file with sessions up with T1 and X: a PASS goes to T1 "
                 "and none to X. T2's session comes up later: presented once. A second session with T1: presented once. A "
                 "second pass q (target T2) is taken: q goes to T2's session, and no session that had p is sent p again. B "
                 "runs to 990 s and restarts after 5,000 s off: it holds p and q, each with what it saved at 960 s of its "
                 "running time and 60 counted for the start (control draft 109: p 1,020 s, q 820 s), and presents "
                 "them on the new sessions; T1 and T2 refuse the repeats at step 8. When 3,600 s of p's time have run on "
                 "B's clock (2,580 s into the next run, the off time not counted and the start counted as 60) p is gone, "
                 "from its disk too, and a new session with T1 is presented nothing. The sessions end. The same file at T1 and at "
                 "X: refused. B takes r (target T1, no session up). B is given 17 more passes (x01 to x17, target T1) while it holds q "
                 "and r: it takes x01 to x14, so that it holds 16, and refuses x15, the 17th, and the two after it (§10's "
                 "16, judged with step 8, before any signature, and counted as a refusal at step 8: draft 110). B accepts a re-root r1: everything it holds is dropped, "
                 "and a new session with T1 is presented nothing. A pass of the epoch before r1 is then refused at B "
                 "(control draft 108: the holder judges step 6)"),
        (ST.KEY, ST.given(*([("%s's pass_id (8 bytes)" % n, rep(b, 8)) for n, b in (("p", 0x71), ("q", 0x72), ("r", 0x73), ("y", 0x74))]
                            + [("x%02d's pass_id (8 bytes)" % i, rep(0x80 + i, 8)) for i in range(1, 18)]))),
        ("grammar", OrderedDict([
            ("SESSION <sid> <a> <b>", "a session between a and b, with an id"),
            ("END <sid>", "that session ends"),
            ("FILE <machine> <pass>", "the pass in a file at that machine (§5.1)"),
            ("> TAKE FILE / > REFUSE FILE <machine> <pass> (why)", "the holder's side: taken, or refused (control "
             "draft 108: the step that refused it)"),
            ("> SEND <fid> alpha <to> PASS <pass> (on <sid>)", "the holder presents it on that session; delivered at once"),
            ("> PASSED / > REFUSE <machine> <pass>", "the target's KD machine (§10 steps 1 to 8)"),
            ("RUN alpha <n> s", "the holder's continuous clock runs n seconds (saved on every minute of its running "
             "time)"),
            ("> RESTART alpha (off n s; it holds ...)", "a restart after n seconds powered off; what it holds"),
            ("> GONE / > DROP alpha <pass> (why)", "deleted: dur has run, or a re-root"),
            ("REROOT alpha <r>", "alpha accepts a re-root")])),
        ("readings", ["a pass is saved when it is taken and on every minute of the holder's running time (the seconds "
                      "since its own start; K5net's ruling); at a start its run is what was last saved plus 60 (control "
                      "draft 109), so a restart shortens it by more than 0 and at most 60 s; off time is never counted",
                      "a PASS frame is delivered at once to the target's KD machine; sessions here carry only PASS"]),
        ("passes", OrderedDict([("p", H(p)), ("q", H(q)), ("r", H(r)), ("y", H(y))])),
        ("refusals counted at alpha, by step", B.refused),
        ("time run of each pass held after the restart's start (s)", after_start), ("log", log), ("at the end", end)])


def main(out_dir, g=None):
    if g is None:
        from .tier1 import Gen
        here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        g = Gen(os.path.join(here, "cases", "control"))
        g.run()
    rec = cn161(g)
    with open(os.path.join(out_dir, "node-pass-holder.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return rec["at the end"]["alpha (B)"]
