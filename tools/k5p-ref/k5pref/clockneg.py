"""K5P drafts 52 and 53 (§10, L661, rows L772 and L775-L777): N34 (a), N42, N43 and N44 on the clock.

A stepped record holds no state a clocked machine could not reach. These four spanned time with a packet left
unanswered past DEAD_AFTER, or an empty packet owed by KEEPALIVE_AFTER, so they run on the clock of §10 (clock.py),
as N34 (d) does, and each ends at a stated instant. Every packet the real machines send is in the trace. An attacker's
packets, and what a machine sends back to it, are in the trace as from or to "impostor"; the attacker answers nothing.
"""

from collections import OrderedDict

from . import fixtures as F
from . import stated as ST
from . import handgiven as HG
from . import pairkey as PKM
from .clock import Sim, start_v1, summary, check_v8_bytes, check_v2_bytes
from .control import split
from .deadsession import IMPOSTOR_ADDR, hs_starts
from .handshake import Identity, Initiator
from .primitives import KEM_encaps
from .scenarios import hs_inputs, ex_inputs, keys_view
from .wire import rep

END = {"N34 (a)": 70.0, "N42": 120.0, "N43": 320.0, "N44": 145.0}


class Attacker:
    """Holds a victim's X25519 static key and nothing else (not its pair key, not its ML-KEM key), and sends from its
    own address. Each handshake it opens takes the next number of §10's pattern, as every handshake of a run does."""

    def __init__(self, sim, victim, target, addr=IMPOSTOR_ADDR):
        self.me = Identity(s=victim.s, kem_seed=ST.state(ST.IMPOSTOR_SEED, rep(0x3E, 64)), ed_pub=victim.ed_pub, mldsa_pub=victim.mldsa_pub)
        self.sim, self.target, self.addr = sim, target, addr
        self.opened = []                 # (t, handshake k, the attacker's session, the target's session)
        self.msg_no = {}
        self.hand = []                   # every frame it sends, for the record's input (HG.KEY)

    def _rec(self, t, frm, what, pkt):
        to = self.target.name if frm == "impostor" else "impostor"
        self.sim.trace.append(OrderedDict([("t", t), ("from", frm), ("to", to), ("what", what), ("lost", False),
                                           ("packet", pkt)]))

    def _out(self, out):
        """What the target sends: on the attacker's session to the attacker (Sim.sinks), on a real one to the peer."""
        for d, p in out:
            self.sim.send(self.target.name, d, p, self.sim.t)

    def open(self, now):
        """A restricted handshake at the target (INIT, RESP, CONF, ACK). Returns the attacker's session."""
        sim, T = self.sim, self.target
        k = sim.hs_for_new(None)
        inp = hs_inputs(k)
        sim.sinks[inp["index_i"]] = "impostor"
        ini = Initiator(suite=2, network_id=F.network_id, me=self.me, S_r=T.me.S, e_i=inp["e_i"],
                        kem_seed=inp["kem_seed"], sender_index=inp["index_i"], roster_epoch=F.roster_epoch,
                        roster_head=F.roster_head, lanes_offered=2)
        init = ini.init_packet()
        self._rec(now, "impostor", "INIT (handshake %d)" % k, init)
        (d, resp), = T.receive("INIT", init, now, src=self.addr)
        self._rec(now, T.name, d, resp)
        sess, conf = ini.process_resp(resp)
        assert sess.kind == "restricted"
        self._rec(now, "impostor", "CONF (handshake %d)" % k, conf)
        out = T.receive("CONF", conf, now, src=self.addr)
        ini.on_session_packet(out[0][1], now)
        self._out(out)
        self.opened.append((now, k, sess, T.sessions[inp["index_r"]]))
        return sess

    def frame(self, sess, ctype, body, now, what):
        n = self.msg_no.get(id(sess), 0)
        self.msg_no[id(sess)] = n + 1
        k = next(o[1] for o in self.opened if o[2] is sess)
        self.hand.append(HG.given(now, "the attacker", ctype, body, "its restricted session at %s (handshake %d)"
                                  % (self.target.name, k), msg_no=n))
        pkt = sess.seal(split(ctype, n, body)[0], lane=0)
        self._rec(now, "impostor", what, pkt)
        out = self.target.receive(what, pkt, now, src=self.addr)
        self._out(out)
        return out


def _fired(m, word):
    return [t for t, w in m.fired if word in w]


# ------------------------------------------------------------------ N34 (a)

def n34a():
    """After V1, V8 and V2 (t = 0), an attacker holding only B's X25519 key opens a restricted session at A at 10, 20, 30 and
    40 s and on each sends a PK1, then a PK3 with a wrong tag. At 60 s R (B) is asked for a refresh by hand."""
    sim = Sim()
    start_v1(sim)
    A, B = sim.A, sim.B
    att = Attacker(sim, B.me, A)
    rounds = (10.0, 20.0, 30.0, 40.0)

    def round_(now):
        s = att.open(now)
        x = sim.next_ex
        sim.next_ex += 1
        xin = ex_inputs(x)
        sim.ex_by_xid[xin["xid"]] = x
        ct, _ss = KEM_encaps(A.me.ekS, xin["m_R"])
        assert att.frame(s, PKM.PK1, xin["xid"] + ct, now, "PK1 (exchange %d)" % x) == []
        assert att.frame(s, PKM.PK3, xin["xid"] + bytes(32), now, "PK3 (wrong tag)") == []
        assert A.current is v2 and PKM.counts(v2) and A.pk.state == "Idle"
        return []
    for t in rounds:
        sim.at(t, "A", round_)
    sim.at(60.0, "B", lambda t: B.ask_refresh(t))
    sim.run(5.0)
    v2 = A.current
    k8 = A.store.current
    sim.run(END["N34 (a)"])
    check_v8_bytes(sim)
    check_v2_bytes(sim)
    pings = [(e["t"], e["from"], e["to"]) for e in sim.trace if e["what"] == "PK_PING"]
    assert pings == [(10.0, "A", "B"), (30.0, "A", "B")], pings
    ka = [(e["t"], e["from"], e["to"]) for e in sim.trace if e["what"] == "keepalive"]
    assert ka == [(20.0, "B", "A"), (40.0, "B", "A"), (50.0, "A", "impostor"), (70.0, "B", "A")], ka
    assert A.pk.ignored == 8 and not A.alarms
    assert not _fired(A, "DEAD_AFTER") and not _fired(B, "DEAD_AFTER")
    assert A.current is v2 and not v2.erased and not v2.dead_fired
    pk = [(e["t"], e["what"]) for e in sim.trace if e["t"] >= 60.0 and e["what"] in ("PK1", "PK2", "PK3", "PK_ACK")]
    assert pk == [(60.0, "PK1"), (60.0, "PK2"), (60.0, "PK3"), (60.0, "PK_ACK")], pk
    assert A.store.current == B.store.current and A.store.previous == k8
    out = OrderedDict([
        ("id", "N34 (a)"),
        ("what", "after V1, V8 and V2 (t = 0) an attacker holding only B's X25519 key, sending from 198.18.0.66 port 40000, opens a "
                 "restricted session at A (O) at 10, 20, 30 and 40 s and on each sends a PK1 (the next exchange of §10's pattern), "
                 "then a PK3 with a wrong tag (32 zero bytes). At 60 s R (B) is asked for a refresh by hand. Run to t = %g s"
                 % END["N34 (a)"]),
        (HG.KEY, att.hand),
        ("required", "the normal session stays current: when one of the attacker's sessions becomes Established and no packet of "
                     "this machine's is unanswered on the normal session, it sends a PK_PING there (§8.5); the real peer's empty "
                     "packet answers it within KEEPALIVE_AFTER, and the session never looks dead; the real pair's refresh still runs"),
        ("observed", "A ignored all 8 attacker frames (§8.4: a PK1 or PK3 on a restricted session while a normal one counts): no "
                     "state change, no alarm. At 10 s the first attacker session became Established beside V2's session, with "
                     "nothing unanswered there: A sent a PK_PING on V2's session, and B's KEEPALIVE_AFTER answered it at 20 s. At "
                     "20 s A, which acts first at an instant (§10), opened the second attacker session while that PK_PING was still "
                     "unanswered, so it sent none (B's empty packet came later in the same instant). At 30 s A sent a PK_PING again "
                     "and B answered at 40 s; at 40 s, as at 20 s, none. DEAD_AFTER never fired on either side. Each attacker "
                     "session erased the one before in the same slot (§5) before its KEEPALIVE_AFTER came due; the last one owed "
                     "the attacker an empty packet at 50 s, sent to its address. At 60 s B's refresh (exchange 6) ran on V2's "
                     "session and committed"),
        ("PK_PING", pings),
        ("empty packets (KEEPALIVE_AFTER)", ka)])
    out.update(summary(sim))
    return out


# ------------------------------------------------------------------ N44

def n44():
    """After V1, V8 and V2 (t = 0): R (B) Idle, V2's session quiet. An attacker holding only A's X25519 key opens a
    restricted session at B at 10 s and sends PK_REQ on it at 10, 70 and 130 s."""
    sim = Sim()
    start_v1(sim)
    A, B = sim.A, sim.B
    att = Attacker(sim, A.me, B)
    held = {}

    def first(now):
        held["s"] = att.open(now)
        return req(now)

    def req(now):
        assert att.frame(held["s"], PKM.PK_REQ, b"", now, "PK_REQ") == []
        assert B.pk.state == "Idle" and B.pk.x is None
        return []
    sim.at(10.0, "B", first)
    sim.at(70.0, "B", req)
    sim.at(130.0, "B", req)
    sim.run(END["N44"])
    check_v8_bytes(sim)
    check_v2_bytes(sim)
    v2 = B.current
    pings = [(e["t"], e["from"], e["to"]) for e in sim.trace if e["what"] == "PK_PING"]
    assert pings == [(10.0, "B", "A")], pings
    ka = [(e["t"], e["from"], e["to"]) for e in sim.trace if e["what"] == "keepalive"]
    assert ka == [(20.0, "A", "B"), (20.0, "B", "impostor"), (80.0, "B", "impostor"), (140.0, "B", "impostor")], ka
    sent_by_b = [e["what"] for e in sim.trace if e["from"] == "B" and e["to"] == "impostor"]
    assert sent_by_b == ["RESP", "ACK", "keepalive", "keepalive", "keepalive"], sent_by_b
    assert not [e for e in sim.trace if e["t"] >= 5.0 and e["what"].split(" ")[0] in ("PK1", "PK2", "PK3", "PK_ACK")]
    assert B.pk.state == "Idle" and not _fired(A, "DEAD_AFTER") and not _fired(B, "DEAD_AFTER")
    assert v2.kind == "normal" and PKM.counts(v2) and A.current.th == v2.th
    out = OrderedDict([
        ("id", "N44"),
        ("what", "after V1, V8 and V2 (t = 0) R (B) is Idle and V2's session is quiet. An attacker holding only A's X25519 key, "
                 "sending from 198.18.0.66 port 40000, opens a restricted session at B at 10 s and sends PK_REQ on it at 10, 70 "
                 "and 130 s (once a minute). Run to t = %g s" % END["N44"]),
        (HG.KEY, att.hand),
        ("required", "each PK_REQ is ignored and no exchange starts, in any session. R sends a PK_PING on the normal session when "
                     "the attacker's session becomes Established (§8.5), O's empty packet answers it, and R answers the attacker's "
                     "PK_REQ with nothing but the empty packet KEEPALIVE_AFTER owes on that session"),
        ("observed", "at 10 s the attacker's session became Established beside V2's session, which counts and had nothing "
                     "unanswered: B sent a PK_PING on V2's session, and A's KEEPALIVE_AFTER answered it at 20 s. Each PK_REQ was "
                     "ignored (§8.4: R ignores PK_REQ on a restricted session while a normal one counts); B stayed Idle and no "
                     "exchange began. To the attacker B sent the handshake's RESP and ACK, then only the empty packet "
                     "KEEPALIVE_AFTER owes, 10 s after each PK_REQ (20, 80 and 140 s). DEAD_AFTER never fired on either side"),
        ("PK_PING", pings),
        ("empty packets (KEEPALIVE_AFTER)", ka)])
    out.update(summary(sim))
    return out


# ------------------------------------------------------------------ N43

N43_EX, N43_DOWN = 10.0, 300.0


def n43():
    """After V1, V8 and V2 (t = 0), R (B) starts exchange 2 by hand at 10 s; PK1 and PK2 arrive. The path is down, in both
    directions, from the moment R has PK2 (its PK3 is the first packet lost) until 5 minutes later (310 s). At 310 s R is
    asked for a handshake by hand, as the row says (draft 53; as V16)."""
    t0, t1 = N43_EX, N43_EX + N43_DOWN
    sim = Sim()
    start_v1(sim, lose=lambda t, frm, d: (t == t0 and frm == "B" and d == "PK3") or t0 < t < t1)
    A, B = sim.A, sim.B
    sim.at(t0, "B", lambda t: B.ask_refresh(t))
    sim.at(t1, "B", lambda t: B.start_hs(t, "by hand (N43)"))
    seen = {}

    def look(t):
        seen["A"] = (A.pk.state, A.store.pending[1] if A.store.pending else None)
        seen["B"] = (B.pk.state, B.pk.kept_pk3 is not None)
        seen["sessions"] = [s for m in (A, B) for s in m.live()]
        return []
    sim.at(t1 - 0.001, "A", look)
    sim.run(5.0)
    v2 = A.current
    k8 = A.store.current
    sim.run(END["N43"])
    check_v8_bytes(sim)
    check_v2_bytes(sim)
    pk2 = [e["t"] for e in sim.trace if e["from"] == "A" and e["what"] == "PK2" and e["t"] >= t0]
    assert pk2 == [t0, t0 + 0.5, t0 + 1.5, t0 + 3.5, t0 + 7.5, t0 + 15.5, t0 + 23.5], pk2
    new = A.store.current
    assert seen["A"] == ("AwaitPK3", new[1]) and seen["B"] == ("Done", True), seen
    assert seen["sessions"] == [], seen["sessions"]                  # every session ended at its REJECT_AFTER
    assert v2.erased and ("t=180", "REJECT_AFTER: session %s erased" % v2.local_index.hex()) in [
        ("t=%g" % t, w) for t, w in A.fired]
    assert [t for t, w in A.fired if w.startswith("DEAD_AFTER on")] == [25.0]
    assert [t for t, w in B.fired if w.startswith("DEAD_AFTER on")] == [25.0]
    assert not [e for e in sim.trace if 180.0 <= e["t"] < t1 and e["what"].startswith("INIT")]
    after = [(e["t"], e["from"], e["what"]) for e in sim.trace if e["t"] >= t1]
    assert [w.split(" (")[0] for _t, _f, w in after[:6]] == ["INIT", "RESP", "CONF", "ACK", "PK3", "PK_ACK"], after
    assert all(t == t1 for t, _f, _w in after[:6])
    arrived = after[4][0]
    assert A.store.current == B.store.current == new and new != k8 and A.store.previous == k8
    assert A.pk.state == "Idle" and B.pk.state == "Idle"
    out = OrderedDict([
        ("id", "N43"),
        ("what", "after V1, V8 and V2 (t = 0) R (B) starts exchange 2 by hand at %g s on V2's normal session; PK1 and PK2 arrive. "
                 "The path is down, in both directions, from that instant (R's PK3 is the first packet lost) until 5 minutes later, "
                 "%g s. At %g s R is asked for a handshake by hand (as in V16). Run to t = %g s" % (t0, t1, t1, END["N43"])),
        ("required", "O keeps its pending key (630 s, §8.4). The first handshake after the path is back gives a normal session under "
                     "the key both still hold, R in Done resends its kept PK3 on it, and O commits: a PK3 that arrives 5 minutes "
                     "after PK2 was last sent"),
        ("observed", "O sent PK2 at %g s and resent it until 30 s after the exchange began (the last at %g s), all lost; each side's "
                     "DEAD_AFTER fired at 25 s and its handshakes and the back-off's retries were lost; every session ended at its "
                     "REJECT_AFTER (V2's at 180 s), after which neither side started a handshake (it had nothing to send). Just before "
                     "%g s A (O) was in AwaitPK3 holding exchange 2's key as pending, and B (R) in Done holding its PK3. R's handshake "
                     "at %g s named its previous key (V8's), which O holds as current: a normal session. R resent the kept PK3 on it "
                     "and O committed (PK_ACK): the PK3 arrived at %g s, %g s after O's first PK2 and %g s after its last"
                     % (t0, pk2[-1], t1, t1, arrived, arrived - t0, arrived - pk2[-1])),
        ("PK2 sent by O (t)", pk2)])
    out.update(summary(sim))
    return out


# ------------------------------------------------------------------ N42 (draft 53's row)

N42_LOSS = (2.0, 102.0)
N42_ROUNDS = (3.0, 33.0, 63.0, 93.0)


def _kid(v):
    return v[1].hex()[:16] if v else None


def n42():
    """After V1, V8 and V2 (t = 0), R (B) starts exchange 2 by hand at 2 s on V2's session; every PK3 B sends from 2 s to
    102 s is lost. An attacker holding only A's X25519 key opens a restricted session at B at 3, 33, 63 and 93 s and sends
    PK_REQ on the first and the third."""
    sim = Sim()
    start_v1(sim)
    A, B = sim.A, sim.B
    l0, l1 = N42_LOSS
    sim.lose = lambda t, frm, d: frm == "B" and d.startswith("PK3") and l0 <= t < l1
    sim.at(2.0, "B", lambda t: B.ask_refresh(t))
    att = Attacker(sim, A.me, B)
    for j, t in enumerate(N42_ROUNDS):
        def go(now, j=j):
            sess = att.open(now)
            if j % 2 == 0:
                assert att.frame(sess, PKM.PK_REQ, b"", now, "PK_REQ") == []
            return []
        sim.at(t, "B", go)
    sim.run(1.0)
    k8 = B.store.current
    # the run in steps of 0.5 s (the same trace as one run: tests/test_clockneg.py), so the keys can be read as they move
    timeline, last, x = [], None, 1.0
    while x < END["N42"]:
        x = round(x + 0.5, 3)
        sim.run(x)
        row = (B.pk.state, _kid(B.store.current), _kid(B.store.previous), A.pk.state, _kid(A.store.current),
               _kid(A.store.pending))
        if row != last:
            timeline.append(OrderedDict(zip(("by t", "B (R) state", "B current", "B previous", "A (O) state", "A current",
                                             "A pending"), (x,) + row)))
            last = row
    check_v8_bytes(sim)
    check_v2_bytes(sim)
    tr = sim.trace
    # R in Done to 47 s, handing its kept PK3 to the normal sessions of 17 s (A's DEAD_AFTER) and 32 s (its own)
    lost3 = [e["t"] for e in tr if e["from"] == "B" and e["what"] == "PK3" and e["lost"] and e["t"] < 47.0]
    assert 17.0 in lost3 and 32.0 in lost3, lost3
    # K5P draft 78: nothing is sent on a previous session. V2's session is previous at both ends from 17 s, so A's PK2
    # is sent there no more, and B's PK3 of 17 s, lost, is answered by nothing until B's own trigger at 47 s
    pk_14_47 = [(e["t"], e["from"], e["what"]) for e in tr if 14.0 <= e["t"] < 47.0 and e["what"] in (
        "PK1", "PK2", "PK3", "PK_ACK", "PK_REQ") and e["from"] in ("A", "B")]
    assert pk_14_47 == [(17.0, "B", "PK3"), (32.0, "B", "PK3")], pk_14_47
    # 47 s: B's DEAD_AFTER with the attacker's 33 s session Established is a trigger; its PK1 goes to the attacker
    assert any(ev.startswith("t=47 ") and "a trigger (§8.4)" in ev for ev in B.events)
    to_att = [(e["t"], e["what"]) for e in tr if e["from"] == "B" and e["to"] == "impostor"]
    pk1_att = [t for t, w in to_att if w == "PK1"]
    assert pk1_att == [47.0], to_att
    assert {w for _t, w in to_att} <= {"RESP", "ACK", "keepalive", "PK1"}, to_att        # PK_REQ: answered with nothing else
    assert not [e for e in tr if e["from"] == "impostor" and e["what"] not in (
        "PK_REQ",) and not e["what"].startswith(("INIT", "CONF"))]                       # the attacker sends no PK2
    att_sess = {k: ts for (t, k, _a, ts) in att.opened}
    assert all(ts.erased for ts in att_sess.values())
    # the attacker's 33 s session is erased at 47 s by B's next normal session; the real exchange runs in it
    real47 = [(e["from"], e["what"]) for e in tr if e["t"] == 47.0 and e["to"] != "impostor" and e["what"] in
              ("PK1", "PK2", "PK3")]
    assert real47 == [("B", "PK1"), ("A", "PK2"), ("B", "PK3")], real47
    # no key the attacker took part in is stored: every key either side held came from an exchange O answered
    assert [ev.split(" ")[0] for ev in B.events if "got PK_REQ" in ev and ev.endswith("ignored")] == ["t=3", "t=63"]
    assert ("t=68", "AwaitAck 5 s: handshake 9 given up; back-off 2 s") in [("t=%g" % t, w) for t, w in A.fired]
    assert [e.get("dropped at the receiver", "")[:5] for e in tr if e["t"] >= 63.0 and e["what"].startswith("CONF")
            and e["from"] == "A" and e["t"] < 68.0] == ["4.5/5"] * 5
    stored = {r[k] for r in timeline for k in ("B current", "B previous", "A current", "A pending")} - {None}
    assert len(stored) == 5, stored          # V8's, then exchanges 2, 4, 5 and 6: each made with O's PK2
    # after the loss ends: the same current key at both machines, R Idle
    end = timeline[-1]
    assert end["B current"] == end["A current"] and end["B (R) state"] == "Idle" and end["A (O) state"] == "Idle", end
    # 93 s: the attacker's session replaces the one B committed on (a trigger); B starts on its own 92.5 s session, the
    # one Established first among those it holds (§8.4 L532, draft 55), with the real A; the §8.5 handshake heals it
    at93 = [(e["from"], e["to"], e["what"], e["packet"][4:8].hex()) for e in tr if e["t"] == 93.0 and e["what"] in (
        "PK1", "PK2", "PK3", "PK_ACK") or (e["t"] == 93.0 and e["what"].startswith("INIT (handshake 19"))]
    assert at93 == [("A", "B", "PK2", "adadadad"), ("B", "A", "PK3", "9d9d9d9d"),      # exchange 5's resend, its PK3 lost
                    ("B", "A", "PK1", "b1b1b1b1"), ("A", "B", "PK2", "a1a1a1a1"), ("B", "A", "PK3", "b1b1b1b1"),
                    ("B", "A", "INIT (handshake 19)", "a3a3a3a3"),
                    ("A", "B", "PK_ACK", "a3a3a3a3")], at93
    assert any(ev.startswith("t=93 ") and "INIT (handshake 19, §8.5)" in ev for ev in B.events)
    assert end["by t"] == 93.0, end
    assert [e for e in tr if e["what"] == "PK_ACK" and e["t"] > 0.2] == [e for e in tr if e["t"] == 93.0 and e["what"] == "PK_ACK"]
    assert A.store.current == B.store.current and A.store.current != k8
    out = OrderedDict([
        ("id", "N42"),
        ("what", "after V1, V8 and V2 (t = 0) R (B) starts exchange 2 by hand at 2 s on V2's normal session; every PK3 B sends "
                 "from 2 s to 102 s is lost (100 s). An attacker holding only A's X25519 key, sending from 198.18.0.66 port 40000, "
                 "opens a restricted session at B at 3, 33, 63 and 93 s and sends PK_REQ on the first and the third. Run to t = %g s"
                 % END["N42"]),
        (HG.KEY, att.hand),
        ("required", "R stays in Done, handing its kept PK3 to each new normal session, until its normal session is dead while an "
                     "attacker's session is Established. That moment is a trigger (§8.4): R erases its kept PK3 and its PK1 goes on "
                     "the attacker's session. The exchange cannot commit there (§8.6); the attacker's session is erased when R next "
                     "has a normal session (§8.5), or by the exchange's 30 s, and R's pending trigger then starts a real exchange "
                     "with O. The attacker's PK_REQ is ignored throughout. No key the attacker took part in is ever stored; after "
                     "the loss ends both machines hold the same current key and R is Idle"),
        ("observed", "exchange 2 committed at B at 2 s and B was in Done; A held its key as pending. A's DEAD_AFTER (17 s) and B's "
                     "(32 s) each gave a normal session under V8's key, and B handed the kept PK3 to each (lost); the attacker's "
                     "3 s session was erased by the first. V2's session was previous at both ends from 17 s, and nothing "
                     "was sent on it after (K5P draft 78): A's PK2 went there no more, so no PK2 drew another PK3. At 47 s B's DEAD_AFTER fired on the 32 s session while the attacker's "
                     "33 s session was Established: a trigger. B erased its kept PK3 and its PK1 went to the attacker (no answer). "
                     "B's DEAD_AFTER handshake completed normal in the same instant and erased the attacker's session, and B's "
                     "pending trigger started the real exchange 4 in it. A answered, displacing its pending key; B committed, "
                     "dropping V8's key, and its PK3 was lost. From then no key was named by one machine and held by the other: "
                     "every handshake was restricted (A's at 62, 70, 74 and 82 s; B's at 85.5, 86.5, 88.5 and 92.5 s). At 85.5 s B's "
                     "normal session was dead while A's restricted session of 82 s was Established: a trigger again, and exchange 5 "
                     "ran there with A (PK3 lost). At 93 s the attacker's session replaced, in its slot, that restricted session, "
                     "which B had committed on: a trigger. B held two restricted sessions, its own of 92.5 s (handshake 17) and "
                     "the attacker's, and started exchange 6 on the one Established first, its own (§8.4 L532, draft 55), with "
                     "A. A answered; B committed (its PK3 lost) and, as the initiator of that session, started the §8.5 handshake "
                     "at once, naming the new key (§8.4). A used it as pending and the CONF committed it; A sent PK_ACK and B "
                     "was Idle. So the pair healed at 93 s, before the loss ended, by an exchange on a restricted session R "
                     "itself initiated (§8.4, 'A dead session does not count'). "
                     "Both PK_REQs were ignored. To the attacker B sent only the handshakes' RESP and ACK, the empty packets "
                     "KEEPALIVE_AFTER owed, and the PK1 of exchange 3, which it could not answer. At 63 s the attacker's "
                     "handshake, at the same principal as A's handshake 9, completed between A's RESP and CONF, and B dropped "
                     "A's CONF and its resends (§4.5 step 5: the biscuit_no is no longer above last_used); A gave that "
                     "handshake up"),
        ("keys as they moved (pair_key_id, first 8 bytes)", timeline)])
    out.update(summary(sim))
    return out


def clocked():
    return OrderedDict([
        ("what", "K5P drafts 52 and 53 (§10): a stepped record holds no state a clocked machine could not reach, so N34 (a), N42, N43 and "
                 "N44 run on the clock of §10, as the other clocked negatives do. An attacker's packets, and what a machine sends "
                 "back to it, are in each trace as from or to \"impostor\"; the attacker answers nothing"),
        ("N34 (a)", n34a()), ("N42", n42()), ("N43", n43()), ("N44", n44())])


SETS = [("n34a-n42-n43-n44-clocked", clocked)]
