"""Control draft 108, row CN174: a pass at its holder opens the holder's side (§10, "The holder's side"; §6.4), as a node
record.

The signer and every hub are silent. H (bravo, role 2) and T (alpha, role 1) are members of CV2's e1 that hold a pair
key, a direct path (H at 198.18.0.1:51820, T at 198.18.0.2:51820) and a control-only session (T starts its handshake at
0 s), and at each both leases for the other are out. H is given at 10 s a file with a pass that names H as holder and T
as its one target, dur 3,600, valid at both (its heartbeat issued at top, 1,000,000, at each). H and T each have an IP
packet for the other at 11 s; T has one at 3,605 s and both at 3,607, 3,610 (T after H's step) and 3,611 s. (d) The file
of (a) is given to H again at 20 s, while it holds the pass, and at 3,615 s, after it has deleted it. (b) In a run of its
own, H is given in turn: a pass with one approval, as CN12's (its second by a key not in the admin list); one whose two
approvals are by one token; one whose head is not on H's chain; one whose epoch is not that of H's last re-root; one
whose targets are not in ascending order. (c) In runs of their own: an old pass, its heartbeat's issued 604,801 below H's
top; and one at 604,800 below. (e) In a run of its own: H takes the file 120 seconds after its start (a whole number
of minutes), restarts 630 seconds after taking it (its last save at 600 seconds of the pass's time) and starts again at
once; a new session with T comes up. (f) As (a) to 11 s; at 20 s a notice against T comes into
force at H.

The K5P side is the reference's clocked machines (k5pref.clock; every packet takes 1 ms; H is the machine that takes its
turn first at an instant); the paths side is k5pref.pathsm (a sender's IP goes on its direct path only while its lease
state for the peer is Passed there, paths §5); the control side is the KD machine (machine.py) at each end and the holder
(passholder.Holder) at H. Each end's state for the other is §6.4's: Passed while H holds the pass (at H) or while T's
accepted pass runs (at T, dur from its acceptance), gone while a notice against the other is in force there, else Expired;
admit is yes on direct paths when Passed, no when gone, else control-only (K5P draft 80, §2). The PASS frame goes on the
session K5P §5 names for control frames."""

from .. import stated as ST
from ..wire import rep
import json
import os
from collections import OrderedDict

from .. import handgiven as HG
from .. import pathsm as PM
from ..n69n70 import keyed_sim
from ..n84 import answer
from ..wire import T_DATA
from . import objects as O
from .machine import Machine
from .passholder import Holder
from .rc import PASS
from .tier1 import H as HX
from .tier2 import World2

LAT = 0.001
TOPX = 1000000
DUR = 3600
WEEK = 604800
HOLDER, TARGET = "bravo", "alpha"
H_ADDR, T_ADDR = ("198.18.0.1", 51820), ("198.18.0.2", 51820)


def world(g):
    return World2(g, 1, 2)


def kd_of(W, name, log):
    names = {pid: n for n, pid in W.pids.items()}
    m = Machine(name, W.network_id, W.chain, W.state1, W.state0, TOPX, names, log)
    m.my_pid = W.pids[name]
    return m


def make(W, pid_byte, toks=("tokA", "tokB"), epoch=0, head=None, targets=(TARGET,), issued=TOPX, descending=False, dur=DUR):
    """A pass for the holder H, built byte by byte as tier 2's PASS lines are (a key not in the admin list takes index
    n_admin, README row 105)."""
    head = W.chain[-1][0] if head is None else head
    hb = O.heartbeat(W.w.hybrids["signer_active"], W.network_id, W.state1.signer_gen, issued, 0, W.chain[-1][0])
    tl = sorted(W.pids[t] for t in targets)
    u = O.pass_unsigned(network_id=W.network_id, pass_id=rep(pid_byte, 8), epoch=epoch, head=head,
                        holder=W.pids[HOLDER], dur=dur, targets=tl, hb=hb)
    if descending:                                 # pass_unsigned sorts them: the target list put in reverse by hand
        n = len(tl)
        u = u[:103] + b"".join(tl[::-1]) + u[103 + 16 * n:]
    dg = O.token_digest(b"k5r pass", u)
    idx = lambda t: W.state1.key_index(t.record) if t.record in W.state1.admin else len(W.state1.admin)
    apps = sorted((idx(W.w.tokens[t]), W.w.tokens[t].sign_digest(dg)) for t in toks)
    return u + b"".join(bytes([i]) + s for i, s in apps)


def h_state(holder, kd, peer):
    """§6.4 at H for T: gone while a notice against T is in force at H; Passed while H holds a pass naming T; else
    Expired (both leases out: the signer and every hub are silent)."""
    if not kd.admitted(peer):
        return "gone"
    return holder.lease_state(peer) or "Expired"


def t_state(kd, peer, t):
    """§6.4 at T for H: Passed while an accepted pass of H's runs (dur from its acceptance)."""
    if not kd.admitted(peer):
        return "gone"
    return "Passed" if any(h == peer and end - t > 1e-9 for h, end in kd.passes.values()) else "Expired"


def admit_of(state):
    """Passed: yes on direct paths (the relayed lease stays out); gone: no; Expired: control-only."""
    return "no" if state == "gone" else answer(state == "Passed", False)


class End:
    """One end's paths layer and its answer to K5P (§9.3)."""

    def __init__(self, name, k, peer, my_addr, peer_addr, state):
        self.name, self.k, self.peer, self.state = name, k, peer, state
        self.lines = []
        self.pm = PM.Machine(name, [my_addr[0]], log=self.lines, rand=lambda n: ST.state("%s's random bytes (%d bytes)" % (name, n), rep(0x41, n)) if n >= ST.MIN_LEN else rep(0x41, n))
        self.direct = self.pm.create(0, peer, "pair", "direct", peer_addr, 0, "a candidate record", rank=1)
        self.pm.validate(0, self.direct)
        self.pm.leases[peer] = {"direct": False, "relayed": False}
        self.last = "control-only"
        self.k.resp.roster.entries[self.k.peer.peer_id].admit_answer = "control-only"
        self.changes = [[0.0, "Expired", "control-only"]]
        self.no_ip = []

    def update(self, t):
        s = self.state(t)
        self.pm.leases[self.peer] = {"direct": s == "Passed", "relayed": False}
        a = admit_of(s)
        if a == self.last:
            return []
        self.last = a
        self.changes.append([t, s, a])
        if a == "no":
            return self.k.peer_suspended(t)
        self.k.resp.roster.entries[self.k.peer.peer_id].admit_answer = a
        return self.k.admit_changed(a, t)

    def ip(self, t):
        out = self.update(t)
        p = self.pm.choose_for_data(t, self.peer)
        if p is None:
            self.no_ip.append(t)
            self.lines.append("%7d > %s NO IP for %s (no path whose lease state allows data)" % (t * 1000, self.name,
                                                                                               self.peer))
            return out
        assert self.pm.send(t, p, "data")
        return out + self.k.send_ip(t)


def ip_trace(sim):
    out = []
    for e in sim.trace:
        if e["what"] == "IP packet":
            fate = "lost" if e["lost"] else e.get("dropped at the receiver", "delivered")
            out.append([e["t"], "H" if e["from"] == "A" else "T", fate])
    return out


def kinds(m):
    return [[s.local_index.hex(), s.kind, s.established_at, bool(getattr(s, "admit_limited", False)), s.erased]
            for s in sorted(m.sessions.values(), key=lambda s: s.established_at if s.established_at is not None else -1)]


HAND = "frames given by hand (taken out into the record's input)"


def k5p_run(g, notice_at=None, until=3616.0):
    """(a) and (d), or (f) with notice_at."""
    W = world(g)
    klog = []
    kd_h, kd_t = kd_of(W, HOLDER, klog), kd_of(W, TARGET, klog)
    h_pid, t_pid = W.pids[HOLDER], W.pids[TARGET]
    sim, A, B, _I = keyed_sim(latency=LAT)
    now = [0.0]
    out_q = []
    pres = []
    hand = []

    def present(s, b, label):
        """The holder presents a pass: its PASS frame, given to H's K5P machine on the session §5 picks."""
        pres.append([now[0], label, s])
        hand.append(HG.given(now[0], "H (its holder presents the pass %s)" % label, PASS, b, "the session K5P §5 picks",
                             note="the pass p, as the holder holds it"))
        out_q.extend(A.send_control([(PASS, b)], now[0]))
    holder = Holder(HOLDER, h_pid, W.network_id, klog, present, kd_h)
    clock = {"last": 0}

    def tick(t):
        n = int(round(t)) - clock["last"]
        if n > 0:
            holder.runs(n)
            clock["last"] += n

    h = End("H", A, "T", H_ADDR, T_ADDR, lambda t: h_state(holder, kd_h, t_pid))
    tt = End("T", B, "H", T_ADDR, H_ADDR, lambda t: t_state(kd_t, h_pid, t))
    p = make(W, 0x91)
    seen = OrderedDict()

    def flush():
        o = list(out_q)
        del out_q[:]
        return o

    sim.at(0.0, "B", lambda t: B.start_hs(t, "by hand (CN174)"))

    def take(t):
        now[0] = t
        tick(t)
        holder.session_up("the K5P session with T", t_pid)
        klog.append("FILE %s p (t=%g)" % (HOLDER, t))
        holder.take_file(p, "p")
        o = flush() + h.update(t)
        seen["at H after the step of 10 s: state for T, admit(T), its sessions with T (index, kind, Established, "
             "treated as restricted, erased)"] = [h_state(holder, kd_h, t_pid), h.last, kinds(A)]
        return o
    sim.at(10.0, "A", take)

    def accept(t):
        got = [x for x in B.events if x.startswith("t=%g " % t) and " got control frame 0x%02x on " % PASS in x]
        assert got, B.events[-5:]
        kd_t.now = t
        kd_t.give_pass(p, h_pid, "p")
        o = tt.update(t)
        seen["at T at %g s: the PASS frame got on, its state for H, admit(H)" % t] = [got[0].split(" on ")[-1],
                                                                                      t_state(kd_t, h_pid, t), tt.last]
        return o
    sim.at(10.0 + LAT, "B", accept)
    for t in (11.0,):
        sim.at(t, "A", h.ip)
        sim.at(t, "B", tt.ip)
    if notice_at is None:
        def again(t):
            now[0] = t
            tick(t)
            klog.append("FILE %s p again (t=%g)" % (HOLDER, t))
            holder.take_file(p, "p")
            return flush() + h.update(t)
        sim.at(20.0, "A", again)
        sim.at(3605.0, "B", tt.ip)
        for t in (3607.0, 3610.0, 3611.0):
            sim.at(t, "A", lambda t: (tick(t), h.ip(t))[1])
            sim.at(t, "B", tt.ip)
        sim.at(3610.0 + LAT, "B", tt.update)
        sim.at(3615.0, "A", again)
    else:
        def notice(t):
            nb, _d = O.notice([W.w.tokens["tokA"]], W.network_id, rep(0x92, 8), t_pid, 0)
            klog.append("NOTICE against %s at %s (t=%g)" % (TARGET, HOLDER, t))
            kd_h.give_notice(nb, "a session", "n1")
            assert not kd_h.admitted(t_pid), klog
            return h.update(t)
        sim.at(notice_at, "A", notice)
        sim.at(notice_at + 1, "A", h.ip)
    sim.run(until)
    if notice_at is not None:
        held_after = list(holder.passes)
        tick(10.0 + DUR)
        seen[ST.KEY] = ST.given(("the notice's notice_id (8 bytes)", rep(0x92, 8)))
        seen["at H, the pass held after the notice, and at 3,610 s"] = [held_after, list(holder.passes)]
    seen["H's state for T, as it changed (t, state, admit)"] = h.changes
    seen["T's state for H, as it changed (t, state, admit)"] = tt.changes
    seen["PASS frames H sent (t, pass, on)"] = pres
    seen["IP packets (t, from, fate at the other end)"] = ip_trace(sim)
    seen["NO IP (t): at H, at T"] = [h.no_ip, tt.no_ip]
    seen["H's paths: leases for T at the end (direct, relayed), relayed paths"] = [
        [h.pm.leases["T"]["direct"], h.pm.leases["T"]["relayed"]], [x.id for x in h.pm.paths.values() if x.kind == "relayed"]]
    seen["T's paths: leases for H at the end (direct, relayed), relayed paths"] = [
        [tt.pm.leases["H"]["direct"], tt.pm.leases["H"]["relayed"]],
        [x.id for x in tt.pm.paths.values() if x.kind == "relayed"]]
    seen["H's sessions with T at the end"] = kinds(A)
    seen["T's sessions with H at the end"] = kinds(B)
    seen["H's pair key with T at the end"] = A.store.current is not None
    seen["refusals counted at H, by step"] = holder.refused
    seen["H's list of pass ids seen"] = sorted(x.hex() for x in holder.seen_list())
    seen["control lines"] = klog
    seen["K5P lines at H"] = A.events
    seen["paths lines at H"], seen["paths lines at T"] = h.lines, tt.lines
    seen[HAND] = hand
    return seen


def control_holder(g):
    W = world(g)
    log = []
    kd_h = kd_of(W, HOLDER, log)
    sent = []
    holder = Holder(HOLDER, W.pids[HOLDER], W.network_id, log, lambda s, b, label: sent.append([s, label]), kd_h)
    holder.session_up("s1", W.pids[TARGET])
    return W, log, kd_h, holder, sent


def case_b(g):
    W, log, kd_h, holder, sent = control_holder(g)
    files = [("b1", make(W, 0xB1, toks=("tokA", "tokD")), "one approval, as CN12's (its second by tokD, not in the admin "
                                                           "list)"),
             ("b2", make(W, 0xB2, toks=("tokA", "tokA")), "two approvals by one token (tokA)"),
             ("b3", make(W, 0xB3, head=rep(0x77, 32)), "its head is not on H's chain"),
             ("b4", make(W, 0xB4, epoch=5), "its epoch (5) is not that of H's last re-root (0)"),
             ("b5", make(W, 0xB5, targets=(TARGET, "charlie"), descending=True), "its targets not in ascending order")]
    out = OrderedDict()
    for label, b, what in files:
        log.append("FILE %s %s (%s)" % (HOLDER, label, what))
        took = holder.take_file(b, label)
        out[label] = OrderedDict([("what", what), ("taken", took), ("line", log[-1]),
                                  ("H's state for T after it", h_state(holder, kd_h, W.pids[TARGET])),
                                  ("pass", HX(b))])
    return OrderedDict([("files", out), ("held", list(holder.passes)), ("presented", sent),
                        ("refusals counted at H, by step", holder.refused),
                        ("H's list of pass ids seen", sorted(x.hex() for x in holder.seen_list())), ("lines", log)])


def case_c(g):
    out = OrderedDict()
    for label, below in (("c1", WEEK + 1), ("c2", WEEK)):
        W, log, kd_h, holder, sent = control_holder(g)
        b = make(W, 0xC0 + below - WEEK, issued=TOPX - below)
        log.append("FILE %s %s (its heartbeat issued %d below H's top)" % (HOLDER, label, below))
        took = holder.take_file(b, label)
        out[label] = OrderedDict([("issued below H's top", below), ("taken", took), ("line", log[-1]),
                                  ("H's state for T after it", h_state(holder, kd_h, W.pids[TARGET])),
                                  ("presented", sent), ("refusals counted at H, by step", holder.refused),
                                  ("pass", HX(b))])
    return out


def case_e(g):
    W, log, kd_h, holder, sent = control_holder(g)
    kd_t = kd_of(W, TARGET, log)
    h_pid, t_pid = W.pids[HOLDER], W.pids[TARGET]
    holder.send = lambda s, b, label: (sent.append([s, label]), log.append("> SEND %s PASS %s (on %s)" % (HOLDER, label, s)),
                                       kd_t.give_pass(b, h_pid, label))
    p = make(W, 0x91)
    log.append("RUN %s 120 s (from its start)" % HOLDER)
    holder.runs(120)
    log.append("FILE %s p (at 0 s, 120 s after its start)" % HOLDER)
    holder.take_file(p, "p")
    states = OrderedDict([("at 0 s", h_state(holder, kd_h, t_pid))])
    log.append("RUN %s 630 s" % HOLDER)
    holder.runs(630)
    saved = [r for _b, r in holder.disk.values()]
    holder.restart(0)
    states["at the start after the restart (630 s)"] = h_state(holder, kd_h, t_pid)
    run_after = [p_["run"] for p_ in holder.passes.values()]
    on_disk = [r for _b, r in holder.disk.values()]
    holder.session_up("s2", t_pid)
    log.append("RUN %s 2939 s" % HOLDER)
    holder.runs(2939)
    states["at 3,569 s"] = h_state(holder, kd_h, t_pid)
    log.append("RUN %s 1 s" % HOLDER)
    holder.runs(1)
    states["at 3,570 s"] = h_state(holder, kd_h, t_pid)
    t_end = [end for _h, end in kd_t.passes.values()]
    return OrderedDict([
        ("H's state for T", states), ("the pass's time on H's disk before the restart", saved),
        ("the pass's run after the start", run_after), ("on H's disk after the start, before it presents", on_disk),
        ("presented (on, pass)", sent),
        ("T's state for H: at 3,599 s, at 3,600 s", [t_state(kd_t, h_pid, 3599), t_state(kd_t, h_pid, 3600)]),
        ("T's pass ends at (s)", t_end), ("lines", log)])


def cn174(g):
    a = k5p_run(g)
    b = case_b(g)
    c = case_c(g)
    e = case_e(g)
    f = k5p_run(g, notice_at=20.0, until=25.0)
    check(a, b, c, e, f)
    hand = ([OrderedDict(list(x.items()) + [("case", "(a) and (d)")]) for x in a.pop(HAND)]
            + [OrderedDict(list(x.items()) + [("case", "(f)")]) for x in f.pop(HAND)])
    return OrderedDict([
        ("record", "node-pass-holder-side"),
        ("rows", "CN174 (control drafts 108, 109, 110 and 112, §10 \"The holder's side\", §6.4; paths draft 24, §5)"),
        ("what", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        (HG.KEY, hand),
        ("readings", ["T's state for H is Passed from the step it accepts the pass (10.001 s) for dur seconds, so it ends "
                      "1 ms after H's: T's IP packet of 3,610 s, sent in that millisecond, is the one dropped at H",
                      "T's session of 0 s is past REJECT_AFTER at 3,605 s: its IP packet then starts a handshake (K5P §9.1) "
                      "and the packets of 3,607 s go on the new session, normal at both ends",
                      "(b)'s two approvals by one token, and its targets out of order, do not decode (§10's layout, draft "
                      "38): refused before any step, and counted as the file's (control draft 112)"]),
        ("(a) and (d)", a), ("(b)", b), ("(c)", c), ("(e)", e), ("(f)", f)])


def check(a, b, c, e, f):
    k10 = "at H after the step of 10 s: state for T, admit(T), its sessions with T (index, kind, Established, " \
          "treated as restricted, erased)"
    st, adm, ss = a[k10]
    assert st == "Passed" and adm == "yes" and [s[1] for s in ss if not s[4]] == ["normal"], a[k10]
    assert a["at T at 10.001 s: the PASS frame got on, its state for H, admit(H)"][1:] == ["Passed", "yes"], a
    assert a["PASS frames H sent (t, pass, on)"] == [[10.0, "p", "the K5P session with T"]], a
    ips = a["IP packets (t, from, fate at the other end)"]
    assert [x for x in ips if x[0] == 11.0] == [[11.0, "H", "delivered"], [11.0, "T", "delivered"]], a
    assert [x[1:] for x in ips if 3607.0 <= x[0] < 3610.0] == [["H", "delivered"], ["T", "delivered"]], a
    late = [x for x in ips if x[0] >= 3610.0]
    assert len(late) == 1 and late[0][:2] == [3610.0, "T"] and late[0][2].startswith("6/limited"), a
    assert a["NO IP (t): at H, at T"] == [[3610.0, 3611.0], [3611.0]], a
    assert a["H's state for T, as it changed (t, state, admit)"] == [[0.0, "Expired", "control-only"],
                                                                     [10.0, "Passed", "yes"],
                                                                     [3610.0, "Expired", "control-only"]], a
    assert a["T's state for H, as it changed (t, state, admit)"] == [[0.0, "Expired", "control-only"],
                                                                     [10.001, "Passed", "yes"],
                                                                     [3610.001, "Expired", "control-only"]], a
    for who in ("H's", "T's"):
        k = "%s paths: leases for %s at the end (direct, relayed), relayed paths" % (who, "T" if who == "H's" else "H")
        assert a[k] == [[False, False], []], a
    lines = a["control lines"]
    assert lines.count("> TAKE FILE bravo p (holder; dur 3600)") == 1, lines
    step8 = "> REFUSE FILE bravo p (§10 step 8: its pass_id is in bravo's list of pass ids seen, or the list is full)"
    assert lines.count(step8) == 2 and "> GONE bravo p (dur 3600 s of its clock have run: deleted)" in lines, lines
    assert lines.index("> GONE bravo p (dur 3600 s of its clock have run: deleted)") < lines.index(
        "FILE bravo p again (t=3615)"), lines
    assert a["refusals counted at H, by step"] == {"8": 2}, a
    # (b)
    assert [v["taken"] for v in b["files"].values()] == [False] * 5 and b["held"] == [] and b["presented"] == [], b
    assert all(v["H's state for T after it"] == "Expired" for v in b["files"].values()), b
    assert b["H's list of pass ids seen"] == [], b
    assert b["refusals counted at H, by step"] == {"3": 1, "the file": 2, "2": 1, "6": 1}, b
    # (c)
    assert c["c1"]["taken"] is False and c["c1"]["refusals counted at H, by step"] == {"7": 1}, c
    assert c["c1"]["H's state for T after it"] == "Expired" and c["c1"]["presented"] == [], c
    assert c["c2"]["taken"] is True and c["c2"]["H's state for T after it"] == "Passed", c
    # (e)
    assert e["H's state for T"] == OrderedDict([("at 0 s", "Passed"), ("at the start after the restart (630 s)", "Passed"),
                                                ("at 3,569 s", "Passed"), ("at 3,570 s", "Expired")]), e
    assert e["the pass's time on H's disk before the restart"] == [600], e
    assert e["the pass's run after the start"] == [660] and e["on H's disk after the start, before it presents"] == [660], e
    assert e["presented (on, pass)"] == [["s1", "p"], ["s2", "p"]], e
    assert "> PASSED alpha p" in e["lines"] and "> REFUSE alpha p" in e["lines"], e
    assert e["T's state for H: at 3,599 s, at 3,600 s"] == ["Passed", "Expired"] and e["T's pass ends at (s)"] == [3600], e
    # (f)
    assert f["H's state for T, as it changed (t, state, admit)"][-1] == [20.0, "gone", "no"], f
    assert f["H's sessions with T at the end"] and all(s[4] for s in f["H's sessions with T at the end"]), f
    assert f["H's pair key with T at the end"] is False, f
    assert f["NO IP (t): at H, at T"][0] == [21.0], f
    assert f["at H, the pass held after the notice, and at 3,610 s"] == [["p"], []], f
    assert not [x for x in f["IP packets (t, from, fate at the other end)"] if x[0] > 20.0], f


def main(out_dir, g=None):
    if g is None:
        from .tier1 import Gen
        here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        g = Gen(os.path.join(here, "cases", "control"))
        g.run()
    rec = HG.checked("CN174", lambda: cn174(g))
    with open(os.path.join(out_dir, "node-pass-holder-side.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return rec["(a) and (d)"]["H's state for T, as it changed (t, state, admit)"]
