"""Control drafts 103, 114 and 115, row CN171: a suspended machine and the members that are not hubs (§7, §6.4), as a node
record.

M holds a normal session and a pair key with a hub H, and a normal session, a pair key and a hint with a member P that
is not a hub (V1, V8 and V2 at 0 s with each; every packet takes 1 ms); P is Fresh at M. At 5 s a notice against M is
given to M as a file (§5.1), and to no other machine. At 10 s M has an IP packet for P, and P starts a handshake with M.
At 30 s M applies a reinstate that lists the notice. At 31 s M has an IP packet for P again.

With H (draft 114; §7, "Behind the door a machine carries notices"; CN172 (a)): at 5 s M passes the notice against
itself on to H on the session it holds (K5P §5's), and starts a handshake with H at once, the first time it sends H that
notice. The notice is a SUSPENSION frame (0x15) whose body is a stand-in naming M (the K5P machine reads none of it, as in
CN172). H lacks it, acts on it (K5P §2: every session with M erased, the pair key kept) and answers the handshake with
the door. Draft 115: the session of 0 s is still M's current session, so 15 s after the notice went on it DEAD_AFTER
has M handshake with H again (K5P §5); that door session takes the place of the one of 5 s.

The K5P side is the reference's clocked machines (k5pref.clock), one per peer as the reference has them: M toward H and
M toward P are two machines, each told of the notice at 5 s and of its end at 30 s. The hint is paths' Hint
(k5pref.pathsrest), written at 0 s. The lease state per peer is §6.4's table, driven here by the heartbeats M accepts
(est is M's clock in seconds, top the issued time of the newest heartbeat accepted, the direct-path lease 60 s, §6.3
rule 4: it holds while est - top <= 60). Two runs: (i) M accepted a heartbeat issued at 0 s at 1 s, so at 30 s the lease
still holds; (ii) the heartbeat M accepted at 1 s was issued at -35 s, so the lease still holds at 25 s and is out at
26 s, while P is gone, and none is accepted after (a heartbeat does not pass M's door, K5P §2)."""

import json
import os
from collections import OrderedDict

from .. import clock as CK
from .. import handgiven as HG
from .. import pathsrest as PR
from .. import vectors as V
from ..wire import T_FRAG, T_INIT
from .cn172 import NOTICE, against, body

LAT = 0.001
PASS_ON = True              # §7 (draft 104): M passes the notice against itself on to H (mutation: False, draft 103's row)
HANDSHAKE_AT_ONCE = True    # §7 (draft 104): and starts a handshake with H at once (mutation: False)
ROLE_LEASE = {"M": 60, "P": 86400}  # each one's role's direct-path lease, seconds (60: §3.5's minimum)


def pair_lease(own, peer):
    """Control draft 108, §6.3 rule 4: the direct-path lease for a peer is the smaller of lease(role of the peer) and
    lease(the machine's own role)."""
    return min(ROLE_LEASE[own], ROLE_LEASE[peer])


LEASE = pair_lease("M", "P")       # M's direct-path lease for P: 60 s
P_ADDR = ("198.51.100.20", 51820)


class LeaseTable:
    """§6.4 for one peer X and the direct path: NoHeartbeat, Fresh, Expired (Passed needs a pass: not here), and gone,
    by X's suspension or (draft 103) by this machine's own."""

    def __init__(self, log):
        self.log = log
        self.state = "NoHeartbeat"
        self.last_hb = None           # (accepted at, issued): the newest heartbeat accepted
        self.saved = None

    def holds(self, est):
        return self.last_hb is not None and est - self.last_hb[1] <= LEASE

    def from_heartbeats(self, est):
        """The state the table gives from the heartbeats this machine has accepted."""
        if self.last_hb is None:
            return "NoHeartbeat"
        return "Fresh" if self.holds(est) else "Expired"

    def hb_accepted(self, t, issued):
        self.last_hb = (t, issued)
        if self.state != "gone" and self.holds(t):
            self.state = "Fresh"
        self.log.append("%5.3f > HEARTBEAT accepted, issued %g: P is %s" % (t, issued, self.state))

    def tick(self, t):
        if self.state == "Fresh" and not self.holds(t):
            self.state = "Expired"
            self.log.append("%5.3f > the lease stops holding: P is Expired" % t)

    def own_suspension(self, t):
        """Draft 103, §6.4: a notice against this machine is in force at it and X is not a hub: gone, admit no."""
        self.saved = self.state
        self.state = "gone"
        self.log.append("%5.3f > a notice against M is in force at M: P is gone (admit no)" % t)

    def back(self, t):
        """The notice ends at this machine: X is back, in the state the heartbeats this machine has accepted give."""
        self.state = self.from_heartbeats(t)
        self.log.append("%5.3f > the notice ends at M: P is back, %s" % (t, self.state))

    def admit(self):
        return {"gone": "no", "Fresh": "yes"}.get(self.state, "control-only")


def world(hub):
    sim = CK.Sim(latency=LAT)
    A, B = sim.A, sim.B
    I, R = V.identities()
    A.resp.roster = V.roster_of(I, R, hub=R) if hub else V.roster_of(I, R)
    B.resp.roster = V.roster_of(I, R, hub=R) if hub else V.roster_of(I, R)
    B.resp.is_hub = hub
    CK.start_v1(sim)
    return sim, A, B


def is_init(pkt):
    """An INIT, whole or as fragments (after a cookie reply marks the path small, §9.1)."""
    return pkt[0] == T_INIT or (pkt[0] == T_FRAG and pkt[2] == T_INIT)


def first_normal(m):
    return min((s for s in m.sessions.values() if s.kind == "normal" and s.established_at < 1.0),
               key=lambda s: s.established_at)


def run(issued_at_1s):
    log = []
    lease = LeaseTable(log)
    hint_log = []
    hint = PR.Hint(hint_log)
    hint.state(0, P_ADDR, "Probing", "Validated")            # the hint for P, written when its path was Validated
    simh, MH, H = world(True)
    simp, MP, P = world(False)
    seen = {}

    def at5p(t):
        lease.own_suspension(t)
        out = MP.learns_suspended(t)                         # K5P draft 75: sessions and pair key with P erased
        hint.self_suspended(int(t * 1000), peer_is_hub=False)   # paths draft 22: the hint goes with the pair key
        seen["at 5 s with P"] = OrderedDict([
            ("M's sessions with P live", len(MP.live())), ("M's pair key with P", MP.store.current is not None),
            ("M's hint for P", "%s:%d" % hint.addr if hint.addr else None), ("admit(P) at M", lease.admit())])
        return out

    def at30p(t):
        lease.back(t)
        out = MP.member_suspension_ended(t)                  # nothing owed to P: no handshake because of it
        seen["at 30 s with P"] = OrderedDict([
            ("P's state at M", lease.state), ("admit(P) at M", lease.admit()),
            ("M's sessions with P live", len(MP.live())), ("M's pair key with P", MP.store.current is not None),
            ("M's hint for P", "%s:%d" % hint.addr if hint.addr else None)])
        return out

    simp.at(1.0, "A", lambda t: (lease.hb_accepted(t, issued_at_1s), [])[1])
    simp.at(2.0, "A", lambda t: (seen.__setitem__("P at M at 2 s", lease.state), [])[1])
    for t in range(2, 30):
        simp.at(float(t), "A", lambda t: (lease.tick(t), [])[1])
    simp.at(5.0, "A", at5p)
    simp.at(10.0, "A", lambda t: MP.send_ip(t))
    simp.at(10.0, "B", lambda t: P.start_hs(t, "by hand (CN171: P starts)"))
    simp.at(30.0, "A", at30p)
    simp.at(31.0, "A", lambda t: MP.send_ip(t))
    simp.run(32.0)
    orig_h_rx = H.receive
    h_did = []

    def h_receive(desc, pkt, now, src=None):
        n = len(H.delivered)
        out = orig_h_rx(desc, pkt, now, src)
        for idx, kind, pt in H.delivered[n:]:
            if kind == "control" and against(pt) == "M" and not H.sessions[idx].erased:
                H.peer_suspended(now)                       # K5P §2: H lacked it: every session with M erased, the key kept
                h_did.append([round(now, 3), idx.hex(), "H acts on the notice against M: the session it came on erased"])
        return out
    H.receive = h_receive

    def at5h(t):
        out = MH.learns_suspended(t)                        # K5P §2 (draft 75): M's end of each session is the door's
        s0 = MH.control_session()                           # K5P §5: the session the notice goes on
        seen["at 5 s with H: the notice passed on (t, M's index)"] = [None, None]
        if PASS_ON:
            out += MH._send([(s0, NOTICE, body("M"))], t)
            seen["at 5 s with H: the notice passed on (t, M's index)"] = [t, s0.local_index.hex()]
        if HANDSHAKE_AT_ONCE:
            out += MH.start_hs(t, "control draft 104 (§7): its own notice sent to H")
        return out

    simh.at(5.0, "A", at5h)

    def at29h(t):
        def h_end(x):
            e = H.sessions.get(x.remote_index)
            return [e.kind, not e.erased] if e is not None else [None, False]
        seen["at 29 s with H"] = OrderedDict([
            ("M's sessions with H (index, kind at M, Established at, live at M, H's end: kind, live)",
             [[x.local_index.hex(), x.kind, round(x.established_at, 3), not x.erased] + h_end(x)
              for x in sorted(MH.sessions.values(), key=lambda x: x.est_order) if x.established_at is not None]),
            ("the session M's frames go on (K5P §5)", MH.control_session().local_index.hex()),
            ("M's pair key with H", MH.store.current is not None)])
        return []
    def at19h(t):
        sd = MH.control_session()
        seen["at 19 s with H: the session M's frames go on (index, kind at M, Established at)"] = [
            sd.local_index.hex(), sd.kind, round(sd.established_at, 3)]
        return []
    simh.at(19.0, "A", at19h)
    simh.at(29.0, "A", at29h)
    simh.at(30.0, "A", lambda t: MH.member_suspension_ended(t))
    simh.run(32.0)
    sh = first_normal(MH)
    h_live_30 = [s.local_index.hex() for s in MH.sessions.values() if not s.erased and s.established_at is not None
                 and s.established_at < 30.0]
    after = [s for s in MP.sessions.values() if s.established_at >= 30.0]
    p_inits = [e["t"] for e in simp.trace if e["from"] == "B" and is_init(e["packet"]) and 10.0 <= e["t"] < 30.0]
    return OrderedDict([
        ("P at M at 2 s", seen["P at M at 2 s"]),
        ("at 5 s, with P", seen["at 5 s with P"]),
        ("at 5 s, with H: the notice passed on (t, M's index)", seen["at 5 s with H: the notice passed on (t, M's index)"]),
        ("what H did", h_did),
        ("at 19 s, with H: the session M's frames go on (index, kind at M, Established at)",
         seen["at 19 s with H: the session M's frames go on (index, kind at M, Established at)"]),
        ("at 29 s, with H", seen["at 29 s with H"]),
        ("at 10 s: what M sent P (t, what)", [[e["t"], e["what"]] for e in simp.trace if e["from"] == "A" and
                                              10.0 <= e["t"] < 30.0]),
        ("at 10 s to 30 s: P's INITs (t sent) and how M took each", [
            [e["t"], e.get("dropped at the receiver", "fragment kept" if e["packet"][0] == T_FRAG else "answered")]
            for e in simp.trace
            if e["from"] == "B" and is_init(e["packet"]) and 10.0 <= e["t"] < 30.0]),
        ("at 30 s, with P", seen["at 30 s with P"]),
        ("at 30 s, with H: M's sessions made before 30 s still live", h_live_30),
        ("M's INITs to H (t)", [e["t"] for e in simh.trace if e["from"] == "A" and e["packet"][0] == T_INIT
                                and e["t"] >= 1.0]),
        ("from 31 s: M's first session with P after the notice (made at, kind at M)",
         [[round(s.established_at, 3), s.kind] for s in sorted(after, key=lambda s: s.established_at)][:1]),
        ("M's INITs to P from 30 s (t)", [e["t"] for e in simp.trace if e["from"] == "A" and e["packet"][0] == T_INIT
                                          and e["t"] >= 30.0]),
        ("P's INITs from 10 s to 30 s", len(p_inits)),
        ("lease lines", log), ("hint lines", hint_log),
    ])


def check(r, back_state):
    a5 = r["at 5 s, with P"]
    assert a5 == OrderedDict([("M's sessions with P live", 0), ("M's pair key with P", False), ("M's hint for P", None),
                              ("admit(P) at M", "no")]), r
    assert r["P at M at 2 s"] == "Fresh", r
    a5h = r["at 5 s, with H: the notice passed on (t, M's index)"]
    assert a5h[0] == 5.0, r
    assert len(r["what H did"]) == 1 and r["what H did"][0][0] == 5.001, r              # H acts once, a ms later
    h29 = r["at 29 s, with H"]
    ss = h29["M's sessions with H (index, kind at M, Established at, live at M, H's end: kind, live)"]
    old = [x for x in ss if x[1] == "normal" and x[2] < 1.0]
    assert len(old) == 1 and old[0][3] is True and old[0][5] is False, r       # 0 s: M's end stays, no other end (5.001)
    doors = [x for x in ss if x[1] == "control-only" and x[4] == "control-only"]
    # K5P §5 (L422, L412): the session of 0 s is still M's current normal session;
    # the SUSPENSION M sent on it at 5 s is never answered, so DEAD_AFTER fires on it at 20 s and M makes a second door
    # session, which takes the control-only slot at both ends (the door session of 5 s is erased then); M's frames go
    # on it, Established last
    assert [round(x[2]) for x in doors] == [5, 20], r
    assert [x[3] for x in doors] == [False, True] and [x[5] for x in doors] == [False, True], r
    assert h29["the session M's frames go on (K5P §5)"] == doors[-1][0], r
    h19 = r["at 19 s, with H: the session M's frames go on (index, kind at M, Established at)"]
    assert h19 == [doors[0][0], "control-only", doors[0][2]], r                 # until 20 s, the door session of 5 s
    assert h29["M's pair key with H"] is True, r
    # N79: a cookie request names no principal (K5P §4.7) and is answered with a cookie reply
    sent = r["at 10 s: what M sent P (t, what)"]
    assert sent and all(x[1] == "cookie reply" for x in sent), r
    took = r["at 10 s to 30 s: P's INITs (t sent) and how M took each"]
    assert took and took[0][0] == 10.0, r
    assert all(str(x[1]).startswith("2/suspended") or x[1] == "fragment kept" for x in took), r
    assert len([x for x in took if str(x[1]).startswith("2/suspended")]) >= 2, r
    a30 = r["at 30 s, with P"]
    assert a30["P's state at M"] == back_state and a30["M's sessions with P live"] == 0, r
    assert a30["M's pair key with P"] is False and a30["M's hint for P"] is None, r
    assert r["at 30 s, with H: M's sessions made before 30 s still live"] == [], r
    assert r["M's INITs to H (t)"] == [5.0, 20.0, 30.0], r      # 5 s: §7 (draft 104); 20 s: DEAD_AFTER; 30 s: K5P §2
    assert r["M's INITs to P from 30 s (t)"][:1] == [31.0], r                       # when M next has something for P
    first = r["from 31 s: M's first session with P after the notice (made at, kind at M)"]
    assert first and first[0][1] == "restricted", r                                 # first contact: no pair key named


def cn171():
    i, ii = run(0.0), run(-35.0)
    check(i, "Fresh")
    check(ii, "Expired")
    return OrderedDict([
        ("record", "node-own-suspension"), ("rows", "CN171 (control drafts 103, 114 and 115, §6.4, §7; K5P draft 75 N79, §5; paths draft 22)"),
        ("what", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        (HG.KEY, [HG.given(5.0, "M", NOTICE, body("M"), "the session K5P §5 picks (M's with H)", case=c,
                           note="a stand-in for the notice against M, passed on to H") for c in ("(i)", "(ii)")]),
        ("required", "at 5 s P is gone at M: sessions, pair key and hint for P erased, admit(P) no. M's pair key with "
                     "H is kept; M passes the notice on to H on the session it holds and starts a handshake with H at "
                     "once; H, which lacked the notice, acts on it, erases its end of that session and answers the "
                     "handshake with the door, and from then what M holds with H is that session, until 20 s: M's session of 0 s "
                     "is still its current session and has no other end, and the notice went on it at 5 s, so at 20 s "
                     "DEAD_AFTER has M start a handshake with H again (K5P §5); H answers with the door, and from then "
                     "what M holds with H is the door session of 20 s, which took the place of the one of 5 s. At 10 s M starts no handshake with P and answers none of P's INITs (a cookie "
                     "request gets its cookie reply, K5P §4.7). At 30 s P is back "
                     "at M with no session, no pair key and no hint, in the state the heartbeats M has accepted give "
                     "((i) Fresh, (ii) Expired: the lease still held at 25 s and was out at 26 s); M erases its sessions with H and "
                     "starts a handshake with H. At 31 s M's handshake with P is a first contact (restricted)"),
        ("readings", ["K5P §5's DEAD_AFTER (CQ-114-1, ruled by K5net: this reading stands): it applies to the current "
                      "session only (K5P L422), and a normal session that came under the door's limits is a normal "
                      "session (L412), so the session of 0 s stays M's current normal session, and the SUSPENSION M sends on it at 5 s is the first non-empty packet since one "
                      "last authenticated there. H erased its end at 5.001 s, so nothing authenticates on it again, "
                      "DEAD_AFTER fires at 20 s and M starts a handshake, which H answers with the door: M's INITs to H "
                      "are at 5, 20 and 30 s. The door session of 20 s takes the control-only slot at both ends, so the one "
                      "of 5 s is erased at 20.004 s; at 29 s M holds the session of 0 s (no other end) and the door "
                      "session of 20 s, which carries its frames (Established last, K5P §5). The row's 'from then what M "
                      "holds with H is that session' holds from 5 s to 20 s"]),
        ("(i) the lease holds at 30 s", i), ("(ii) the lease out from 26 s", ii),
    ])


def main(out_dir):
    rec = HG.checked("CN171", cn171)
    with open(os.path.join(out_dir, "node-own-suspension.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return [rec["(i) the lease holds at 30 s"]["at 30 s, with P"]["P's state at M"],
            rec["(ii) the lease out from 26 s"]["at 30 s, with P"]["P's state at M"]]
