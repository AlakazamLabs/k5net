"""Draft 36: a dead normal session (§8.4 "A dead session does not count") and the
back-off after a restricted completion (§9.1). N34 (d), N34b (a), N47 and N48; and
N49 (draft 37): R in Done names the new key while its exchange committed on a
restricted session, in every handshake, not only the one §8.5 starts.

These four need DEAD_AFTER and the back-off running, so they run on the clock of
§10 (clock.py), as N45 and N46 do; each ends at a stated instant. Every packet the
real machines send is in the trace. An impostor's packets, and what the machine
sends back to it, are in the trace as from or to "impostor".
"""

from collections import OrderedDict

from . import fixtures as F
from . import stated as ST
from . import handgiven as HG
from . import pairkey as PKM
from .clock import Sim, TMachine, start_v1, summary, check_v8_bytes, check_v2_bytes, DEAD_AFTER
from .control import split
from .handshake import Identity, Initiator, open_biscuit, open_cookie_reply, cookie_value
from .mstime import ms
from .primitives import KEM_encaps
from .scenarios import hs_inputs, ex_inputs, keys_view, sessions_view
from .wire import parse_addr, rep

END = {"N34 (d)": 105.0, "N34b": 45.0, "N47": 46.0, "N49": 52.0, "N48": 210.0, "N59 (a)": 45.0, "N59 (b)": 45.0,
       "N60": 50.0}
IMPOSTOR_ADDR = (parse_addr("198.18.0.66"), 40000)


def reimage(sim, name, kept_key=None):
    """`name` restarts without its pair keys: a new process with the same roster identity,
    no keys, no sessions (a reimage). Done between two runs of the clock. §10 (draft 52): a new
    process takes the restart values, bk 5C... and rk 5B..., biscuit_no from 1, and keeps
    nothing of the first process's memory."""
    old = sim.m[name]
    new = TMachine(name, old.me, old.peer, old.resp.roster, addr=old.addr, sim=sim, bk=F.restart_bk, rk=F.restart_rk)
    new.peer_addr = old.peer_addr
    sim.m[name] = new
    setattr(sim, name, new)
    sim.queue = [q for q in sim.queue if q[2] != name]
    if kept_key is not None:
        # a restart that kept its stored pair key (§8: keys on disk stay): a new process all the same (§10)
        new.store.current = kept_key
        new.pk.process_restarted()                  # §8.4: the first session after a restart refreshes
        new.log("t=%g" % (sim.t / 1000.0), "restarted, its pair key kept: a new process (bk %s, rk %s, biscuit_no from 1)"
                % (F.restart_bk.hex()[:8], F.restart_rk.hex()[:8]))
        return new
    new.log("t=%g" % (sim.t / 1000.0), "restarted without its pair keys (a reimage): a new process (bk %s, rk %s, "
            "biscuit_no from 1)" % (F.restart_bk.hex()[:8], F.restart_rk.hex()[:8]))
    return new


def check_new_process(sim, name, since, need=True):
    """§10 (draft 52): the reimaged machine is a new process. Every CONF sent to it from `since` carries a biscuit that
    opens under bk 5C... and not 12..., numbered from 1; every cookie reply it sends is made under rk 5B... for the
    requester's address. Returns (biscuit numbers, cookie replies checked). need=False: a run in which the new process may make nothing
    the trace shows (N59 under K5P draft 91)."""
    nos, cookies = [], 0
    for i, e in enumerate(sim.trace):
        if e["t"] < since or e["lost"]:
            continue
        pkt = e["packet"]
        if e["to"] == name and pkt[0] == 0x04:
            b = pkt[16:168]
            assert open_biscuit(F.restart_bk, pkt[1], b) is not None, "a biscuit not under the new process's bk"
            assert open_biscuit(F.bk, pkt[1], b) is None
            nos.append(int.from_bytes(b[:8], "little"))
        if e["from"] == name and pkt[0] == 0x03 and e["what"] == "cookie reply":
            req = next(x["packet"] for x in reversed(sim.trace[:i]) if x["to"] == name and x["packet"][0] == 0x07)
            m = sim.m[name]
            c = open_cookie_reply(pkt, m.me.S, req[-16:])
            assert c == cookie_value(F.restart_rk, m.peer_addr[0], m.peer_addr[1]), "a cookie not under the new rk"
            cookies += 1
    assert nos or cookies or not need, "nothing the new process made is in the trace"
    assert not nos or (nos[0] == 1 and nos == sorted(nos)), nos
    return nos, cookies


class ClockImpostor:
    """Holds a victim's X25519 static key and nothing else (not its pair key, not its
    ML-KEM key), and sends from its own address. Its handshake and exchange take the
    next numbers of §10's pattern (as every handshake and exchange of a run does)."""

    def __init__(self, sim, victim, target, addr=IMPOSTOR_ADDR):
        self.me = Identity(s=victim.s, kem_seed=ST.state(ST.IMPOSTOR_SEED, rep(0x3E, 64)), ed_pub=victim.ed_pub, mldsa_pub=victim.mldsa_pub)
        self.sim, self.target, self.addr = sim, target, addr
        self.rounds = []
        self.hand = []                   # every frame it sends, for the record's input (HG.KEY)

    def _rec(self, t, frm, what, pkt, note=None):
        to = self.target.name if frm == "impostor" else "impostor"
        e = OrderedDict([("t", t), ("from", frm), ("to", to), ("what", what), ("lost", False), ("packet", pkt)])
        if note:
            e["note"] = note
        self.sim.trace.append(e)

    def round(self, now):
        """A restricted handshake at the target, then a PK1 and a PK3 with a wrong tag
        (32 zero bytes: it can't compute tag_R without the victim's ML-KEM key)."""
        sim, T = self.sim, self.target
        k = sim.hs_for_new(None)
        inp = hs_inputs(k)
        ini = Initiator(suite=2, network_id=F.network_id, me=self.me, S_r=T.me.S, e_i=inp["e_i"],
                        kem_seed=inp["kem_seed"], sender_index=inp["index_i"], roster_epoch=F.roster_epoch,
                        roster_head=F.roster_head, lanes_offered=2)
        init = ini.init_packet()
        self._rec(now, "impostor", "INIT (handshake %d)" % k, init)
        (d, resp), = T.receive("INIT", init, now, src=self.addr)
        self._rec(now, T.name, d, resp)
        sess, conf = ini.process_resp(resp)
        assert sess.kind == "restricted"
        self._rec(now, "impostor", "CONF", conf)
        out = T.receive("CONF", conf, now, src=self.addr)
        for d, p in out:
            self._rec(now, T.name, d, p)
        ini.on_session_packet(out[0][1], now)
        x = sim.next_ex
        sim.next_ex += 1
        xin = ex_inputs(x)
        sim.ex_by_xid[xin["xid"]] = x
        ct, _ss = KEM_encaps(T.me.ekS, xin["m_R"])
        on = "its restricted session at %s (handshake %d)" % (T.name, k)
        self.hand.append(HG.given(now, "the impostor", PKM.PK1, xin["xid"] + ct, on, msg_no=0))
        pk1 = sess.seal(split(PKM.PK1, 0, xin["xid"] + ct)[0], lane=0)
        self._rec(now, "impostor", "PK1 (exchange %d)" % x, pk1)
        before = keys_view(T)
        r1 = T.receive("PK1", pk1, now, src=self.addr)
        for d, p in r1:
            self._rec(now, T.name, d, p)
        pending = T.store.pending
        self.hand.append(HG.given(now, "the impostor", PKM.PK3, xin["xid"] + bytes(32), on, msg_no=1))
        pk3 = sess.seal(split(PKM.PK3, 1, xin["xid"] + bytes(32))[0], lane=0)
        self._rec(now, "impostor", "PK3 (wrong tag)", pk3)
        r3 = T.receive("PK3", pk3, now, src=self.addr)
        for d, p in r3:
            self._rec(now, T.name, d, p)
        self.rounds.append(OrderedDict([("t", now), ("handshake", k), ("exchange", x),
                                        ("answered PK1 with", [d for d, _p in r1]),
                                        ("pending after PK1", pending[1] if pending else None),
                                        ("answered PK3 with", [d for d, _p in r3]),
                                        ("restricted session erased", sess_erased(T, inp["index_r"])),
                                        ("keys before", before), ("keys after", keys_view(T))]))
        return []


def sess_erased(m, idx):
    s = m.sessions.get(idx)
    return s is not None and s.erased


def hs_starts(m):
    """(t, handshake, reason) of every handshake machine m started."""
    out = []
    for ev in m.events:
        if " INIT (handshake " in ev:
            t, rest = ev.split(" ", 1)
            k = int(rest.split("handshake ")[1].split(",")[0])
            out.append((float(t[2:]), k, rest.split(", ", 1)[1].split(")")[0]))
    return out


# ------------------------------------------------------------------ N34 (d)

def n34d():
    """As N34 (a), with A's normal session dead: the path A-B is down from 10 s, A sends an
    IP packet at 10 s, DEAD_AFTER fires at 25 s. An impostor holding B's X25519 key opens a
    restricted session at A every 10 s from 33 s (four times) and sends PK1, then PK3 with a
    wrong tag. The path is back at 100 s and R (B) is asked for a refresh by hand."""
    sim = Sim()
    start_v1(sim)
    A, B = sim.A, sim.B
    sim.down.append((10.0, 100.0))
    sim.at(10.0, "A", lambda t: A._seal(A.current, F.ip_packet, t, "IP packet"))
    imp = ClockImpostor(sim, B.me, A)
    rounds = (33.0, 43.0, 53.0, 63.0)
    for t in rounds:
        sim.at(t, "A", imp.round)
    snap = {}

    def look(t):
        snap["v2"] = A.current
        snap["dead"] = A.current.dead_fired
        snap["keys"] = keys_view(A)
        return []
    sim.at(32.0, "A", look)
    sim.at(100.0, "B", lambda t: B.ask_refresh(t))
    sim.run(END["N34 (d)"])
    check_v8_bytes(sim)
    check_v2_bytes(sim)
    v2 = snap["v2"]
    assert v2.kind == "normal" and snap["dead"], "A's normal session should be dead by 32 s"
    for r in imp.rounds:
        assert r["answered PK1 with"] == ["PK2"] and r["pending after PK1"] is not None
        assert r["answered PK3 with"] == [] and r["restricted session erased"]
        kb, ka = r["keys before"], r["keys after"]
        assert (kb["current"], kb["previous"]) == (ka["current"], ka["previous"]) == (snap["keys"]["current"], snap["keys"]["previous"])
        assert ka["pending"] is None and ka["state"] == "Idle"
    assert len([a for a in A.alarms if a[0] == "wrong pair-key tag"]) == 4
    from .scenarios import tag_key
    assert A.ignore_until.get(tag_key(IMPOSTOR_ADDR)) == 63.0 + 60.0
    assert A.current is v2 and not v2.erased and not v2.dead_fired
    # the real refresh, at 100 s on the session that was dead
    after = [e["what"] for e in sim.trace if e["t"] >= 100.0 and e["what"] in ("PK1", "PK2", "PK3", "PK_ACK")]
    assert after == ["PK1", "PK2", "PK3", "PK_ACK"], after
    assert A.store.current == B.store.current and A.store.current[1] != snap["keys"]["current"]
    assert A.store.previous[1] == snap["keys"]["current"]
    out = OrderedDict([
        ("id", "N34 (d)"),
        ("what", "after V1, V8 and V2 (t = 0) the path A-B is down from 10 s to 100 s; A sends §10's IP packet on its current session "
                 "(V2's) at 10 s, so DEAD_AFTER fires at 25 s and A's handshakes under it and the back-off are lost. An impostor holding "
                 "only B's X25519 key, sending from %s port %d, opens a restricted session at A at 33, 43, 53 and 63 s and on each sends "
                 "a PK1 (the next exchange of §10's pattern), then a PK3 with a wrong tag (32 zero bytes). At 100 s the path is back and "
                 "R (B) is asked for a refresh by hand. Run to t = %g s" % ("198.18.0.66", 40000, END["N34 (d)"])),
        (HG.KEY, imp.hand),
        ("required", "the attacker's PK1 is taken and answered with PK2; its PK3 has a wrong tag (§8.6); the stored current and previous "
                     "keys are untouched, and the session is still current; the real pair's refresh still runs"),
        ("observed", "each PK1 taken (A's V2 session is dead and doesn't count, §8.4 draft 36) and answered with PK2, the pending key "
                     "made; each PK3 a wrong tag: the restricted session erased, an alarm, the pending key erased, A Idle; A's current "
                     "and previous keys never moved; V2's session stayed current. The fourth wrong tag within 60 s (63 s) has §8.6 ignore "
                     "pair-key frames from the impostor's address until 123 s. At 100 s B's PK1 authenticates on V2's session, which "
                     "counts again, and the refresh commits on it"),
        ("impostor rounds", imp.rounds)])
    out.update(summary(sim))
    return out


# ------------------------------------------------------------------ N34b (drafts 50, 51: one case)

def pk_pings(sim, frm=None):
    return [(e["t"], e["from"]) for e in sim.trace if e["what"] == "PK_PING" and (frm is None or e["from"] == frm)]


def n34b():
    """B (R) is reimaged at 5 s; at 10 s it handshakes restricted, by hand. A (O) still holds V2's normal session,
    which counts and on which nothing is unanswered: A sends a PK_PING on it (§8.5); DEAD_AFTER fires 15 s later."""
    sim = Sim()
    start_v1(sim)
    sim.run(5.0)
    A = sim.A
    stale = A.current
    B = reimage(sim, "B")
    sim.at(10.0, "B", lambda t: B.start_hs(t, "by hand (N34b)"))
    seen = {}

    def look(t):
        seen["ignored"] = getattr(A.pk, "ignored", 0)
        seen["B state"] = B.pk.state
        seen["dead"] = stale.dead_fired
        return []
    sim.at(24.0, "A", look)
    sim.run(END["N34b"])
    check_v8_bytes(sim)
    check_v2_bytes(sim)
    check_new_process(sim, "B", 5.0)
    assert pk_pings(sim) == [(10.0, "A")], pk_pings(sim)
    assert seen["ignored"] >= 1 and seen["B state"] == "AwaitPK2" and not seen["dead"], seen
    assert ("t=25", "timer: DEAD_AFTER on %s" % stale.local_index.hex()) == tuple(
        next(ev for ev in A.events if "DEAD_AFTER on" in ev).split(" ", 1)), A.events
    pk = [(e["t"], e["from"], e["what"]) for e in sim.trace if e["t"] >= 25.0 and e["what"] in ("PK1", "PK2", "PK3", "PK_ACK")]
    assert [w for _t, _f, w in pk] == ["PK1", "PK2", "PK3", "PK_ACK"], pk
    t_take = pk[0][0]
    assert A.store.current == B.store.current and A.pk.state == "Idle" and B.pk.state == "Idle"
    assert A.current is not stale and A.current.kind == "normal" and A.current.th == B.current.th
    starts = [(t, r) for t, _k, r in hs_starts(B) if t >= 10.0]
    out = OrderedDict([
        ("id", "N34b"),
        ("what", "after V1, V8 and V2 (t = 0), B (R) restarts at 5 s without its pair keys and at 10 s starts a handshake by hand, "
                 "restricted (it names no key), and exchange 2 on it. A (O) still holds V2's normal session; nothing it sent there "
                 "is unanswered. Nothing else is given to either machine. Run to t = %g s" % END["N34b"]),
        ("required", "O ignores its PK1. When the restricted session becomes Established O sends a PK_PING on its normal session "
                     "(§8.5), unless one it sent earlier is still unanswered; 15 s after that packet the session is dead, R's next PK1 "
                     "resend is taken, the exchange commits, and the normal handshake follows. Nothing else is disturbed"),
        ("observed", "at 10 s the restricted session became Established at A beside V2's session, which counts: A sent a PK_PING on "
                     "V2's session (B, reimaged, holds no such session: no answer). A ignored exchange 2's PK1 and its resends to "
                     "24 s (%d frames). DEAD_AFTER fired on V2's session at 25 s, 15 s after the PK_PING; A's handshake under it "
                     "completed restricted (B holds no key), which is no trigger at A (O) and gives no PK_PING (V2's session is dead). "
                     "B's PK1 resend at %g s was taken (V2's session no longer counts), the exchange committed, and B, the initiator "
                     "of the restricted session it committed on, started the §8.5 handshake at once: a normal session at both ends"
                     % (seen["ignored"], t_take)),
        ("B's handshakes from 10 s (t, why)", starts)])
    out.update(summary(sim))
    return out


# ------------------------------------------------------------------ N59 (drafts 50, 51)

def _n59(await_pk2):
    """A (O) is reimaged at 5 s; B (R) still holds V2's normal session; every INIT B sends is lost (a hub's case). At
    10 s A starts a handshake by hand: restricted at both ends (A holds no key). In (b), B's refresh is started by hand at
    6 s on V2's session (its key 24 hours old) and its PK1 is never answered."""
    sim = Sim()
    start_v1(sim)
    sim.run(5.0)
    B = sim.B
    v2 = B.current
    k8 = B.store.current
    A = reimage(sim, "A")
    sim.lose = lambda t, frm, d: frm == "B" and d.startswith("INIT")
    if await_pk2:
        sim.at(6.0, "B", lambda t: B.ask_refresh(t))
    sim.at(10.0, "A", lambda t: A.start_hs(t, "by hand (N59)"))
    seen = {}

    def look(t):
        seen["B state"] = B.pk.state
        seen["B xid"] = B.pk.x["xid"] if B.pk.x else None
        return []
    sim.at(20.0, "B", look)
    sim.run(END["N59 (b)" if await_pk2 else "N59 (a)"])
    check_v8_bytes(sim)
    check_v2_bytes(sim)
    # K5P draft 91 (§9.1, L645): B's DEAD_AFTER handshake, whose INIT names the old key, is erased when the normal session
    # of A's §8.5 handshake is Established at B. Its 1 s resend and cookie request, the cookie reply A's new process made,
    # the path marked small, the fragments and the give-up of draft 90's run are gone: the new process makes nothing here
    _nos, cookies = check_new_process(sim, "A", 5.0, need=False)
    assert cookies == 0, cookies
    er = [ev for ev in B.events if "erased own handshake" in ev]
    assert len(er) == 1 and ("names %s," % k8[1].hex()) in er[0], er
    t_er = float(er[0].split(" ")[0][2:])
    assert ms(t_er) == ms(B.current.established_at), (er, B.current.established_at)
    # Sim() has no latency: the erasure is at the instant of the handshake's own INIT; nothing of it follows
    later = [(e["t"], e["what"]) for e in sim.trace if e["from"] == "B" and e["t"] > t_er
             and (e["what"].startswith(("INIT", "cookie")) or "frag" in e["what"].lower())]
    assert later == [], later
    assert [w for t, w in B.fired if "given up" in w and t >= 5.0] == [], B.fired
    assert not any("small" in ev for ev in B.events if ev.startswith("t=") and float(ev.split(" ")[0][2:]) >= 5.0), \
        "a path marked small"
    pk1 = [(e["t"], e["packet"]) for e in sim.trace if e["from"] == "B" and e["what"] == "PK1" and e["t"] >= 5.0]
    dead = [float(ev.split(" ")[0][2:]) for ev in B.events if "DEAD_AFTER on %s" % v2.local_index.hex() in ev]
    assert A.store.current == B.store.current and A.store.current != k8
    assert B.current is not v2 and B.current.kind == "normal" and A.current is not None and A.current.th == B.current.th
    assert A.pk.state == "Idle" and B.pk.state == "Idle"
    return sim, pk1, dead, seen, v2, (t_er, er[0])


def n59a():
    sim, pk1, dead, seen, v2, (t_er, er) = _n59(False)
    B = sim.B
    assert pk_pings(sim) == [(10.0, "B")], pk_pings(sim)
    assert dead == [25.0], dead
    assert seen["B state"] == "Idle" and [t for t, _p in pk1] == [25.0], [t for t, _p in pk1]
    assert any(ev.startswith("t=25 ") and "a trigger (§8.4)" in ev for ev in B.events)
    pk = [(e["t"], e["from"], e["what"]) for e in sim.trace if e["t"] >= 25.0 and e["what"] in ("PK1", "PK2", "PK3", "PK_ACK")]
    assert [w for _t, _f, w in pk] == ["PK1", "PK2", "PK3", "PK_ACK"], pk
    starts = [(t, r) for t, _k, r in hs_starts(sim.A) if t >= 10.0]
    assert starts[-1] == (25.0, "§8.5"), starts
    out = OrderedDict([
        ("id", "N59 (a)"),
        ("what", "after V1, V8 and V2 (t = 0), A (O) restarts at 5 s without its pair keys. B (R) still holds V2's normal session "
                 "and has sent nothing on it since; every INIT B sends is lost (a hub's case: its handshakes never arrive). At 10 s A "
                 "starts a handshake by hand; B answers it restricted (A names no key). Run to t = %g s" % END["N59 (a)"]),
        ("required", "when the restricted session becomes Established R sends a PK_PING on its normal session (§8.5); 15 s later that "
                     "session is dead and the restricted session is a trigger (§8.4): R's PK1 goes on it, the exchange commits, O's "
                     "handshake naming the new key follows and is normal"),
        ("observed", "at 10 s the restricted session became Established at B beside V2's session, which counts and had nothing "
                     "unanswered: B sent a PK_PING on it (A, reimaged, holds no such session: no answer). B started no exchange (V2's "
                     "session counts). DEAD_AFTER fired on V2's session at 25 s; B's handshake under it, naming the old key, was "
                     "lost. V2's session no longer counted while the restricted session was Established: the trigger's second form (§8.4, draft 50), and B's PK1 "
                     "went on the restricted session at 25 s; A answered, B committed and sent PK3, A committed; A, the restricted "
                     "session's initiator, started the §8.5 handshake at once, naming the new key: a normal session at both ends. When it became "
                     "Established at B (%g s) B erased its handshake under DEAD_AFTER, still in AwaitResp, whose INIT names the old "
                     "key (§9.1, K5P draft 91): no resend, no cookie request, no fragment and no give-up followed" % t_er),
        ("B's handshake under DEAD_AFTER, erased (K5P draft 91)", er),
        ("A's handshakes from 10 s (t, why)", starts)])
    out.update(summary(sim))
    return out


def n59b():
    sim, pk1, dead, seen, v2, (t_er, er) = _n59(True)
    B = sim.B
    assert pk_pings(sim) == [], pk_pings(sim)
    assert dead == [21.0], dead
    on_v2 = [t for t, _p in pk1 if t < 21.0]
    after = [t for t, _p in pk1 if t >= 21.0]
    assert on_v2[0] == 6.0 and after[0] == 21.0 and seen["B state"] == "AwaitPK2", ([t for t, _p in pk1], seen)
    assert sim.A.pk.last_committed_xid != seen["B xid"]              # the exchange that committed has a new xid
    pk = [(e["t"], e["from"], e["what"]) for e in sim.trace if e["t"] >= 21.0 and e["what"] in ("PK1", "PK2", "PK3", "PK_ACK")]
    assert [w for _t, _f, w in pk] == ["PK1", "PK2", "PK3", "PK_ACK"], pk
    starts = [(t, r) for t, _k, r in hs_starts(sim.A) if t >= 10.0]
    assert starts[-1] == (21.0, "§8.5"), starts
    out = OrderedDict([
        ("id", "N59 (b)"),
        ("what", "N59 (a), with B (R) in AwaitPK2 on V2's session: at 6 s B's refresh is started by hand (standing for its key "
                 "being 24 hours old) and exchange 2's PK1 goes on V2's session, where nothing answers it. At 10 s A starts a "
                 "handshake by hand; B answers it restricted. Run to t = %g s" % END["N59 (b)"]),
        ("required", "R sends no PK_PING (the 15 s already run from that PK1); when the session is dead R abandons that exchange and "
                     "starts a new one, a new xid, on the restricted session; it commits as in (a)"),
        ("observed", "B's PK1 at 6 s and its resends at %s s went unanswered on V2's session. At 10 s the restricted session became "
                     "Established at B: no PK_PING (the PK1 sent at 6 s is unanswered, so DEAD_AFTER's 15 s were running). "
                     "DEAD_AFTER fired on V2's session at 21 s; B's handshake under it, naming the old key, was lost. B, in AwaitPK2 on a normal session "
                     "that no longer counts, abandoned exchange 2 and began exchange 3 (a new xid) on the restricted session at 21 s "
                     "(§8.4's row, draft 50); it committed, and A started the §8.5 handshake at once: a normal session at both ends. When it became "
                     "Established at B (%g s) B erased its handshake under DEAD_AFTER, still in AwaitResp, whose INIT names the old "
                     "key (§9.1, K5P draft 91): no resend, no cookie request, no fragment and no give-up followed"
                     % (", ".join("%g" % t for t in on_v2[1:]), t_er)),
        ("B's handshake under DEAD_AFTER, erased (K5P draft 91)", er),
        ("B's PK1s (t)", [t for t, _p in pk1])])
    out.update(summary(sim))
    return out


def n59():
    return OrderedDict([
        ("id", "N59"),
        ("what", "K5P drafts 50 and 51: §8.4's restricted-session trigger in its second form (R's last normal session stops counting "
                 "while a restricted session is Established), §8.4's AwaitPK2 row for an exchange on a session that no longer counts, "
                 "and §8.5's PK_PING. Clocked runs (§10's clock rule), each from V1, V8 and V2 at t = 0 and to a stated end. Remade "
                 "under K5P draft 91 (§9.1, L645): R's handshake under DEAD_AFTER, whose INIT names the old key, is erased when the "
                 "normal session of O's §8.5 handshake is Established at R (K5P draft 92 names this record)"),
        ("N59 (a)", n59a()), ("N59 (b)", n59b())])


# ------------------------------------------------------------------ N47, N47b

def _n47_run(lose_commit):
    """A (O) is reimaged at 5 s; B (R) still holds V2's normal session and sends an IP
    packet on it at 20 s; DEAD_AFTER fires at 35 s. With `lose_commit`, every packet of
    the handshake §8.5 starts (handshake 4) and every PK3 are lost, so B stays in Done and
    A keeps the new key as pending; B's next handshake is the one the give-up owes (§9.1)."""
    sim = Sim()
    start_v1(sim)
    sim.run(5.0)
    B = sim.B
    stale = B.current
    k8 = B.store.current
    A = reimage(sim, "A")
    sim.at(20.0, "B", lambda t: B._seal(B.current, F.ip_packet, t, "IP packet"))
    seen = {}
    if lose_commit:
        sim.lose = lambda t, frm, d: frm == "B" and ("(handshake 4)" in d or d == "PK3")

        def look(t):
            seen["state"], seen["committed on"] = B.pk.state, B.pk.committed_on.kind
            seen["previous"] = B.store.previous[1]
            seen["A pending"] = A.store.pending[1] if A.store.pending else None
            seen["A state"] = A.pk.state
            return []
        sim.at(41.0, "B", look)
    sim.run(END["N49" if lose_commit else "N47"])
    check_v8_bytes(sim)
    check_v2_bytes(sim)
    check_new_process(sim, "A", 5.0)
    starts = hs_starts(B)
    assert B.current is not stale and B.current.kind == "normal" and A.current is not None and A.current.th == B.current.th
    assert A.store.current == B.store.current and A.store.current != k8
    assert B.store.previous is None and A.store.previous is None and B.pk.state == "Idle"
    # K5P draft 94 (§5 KEEP_PREVIOUS): V2's session, A's, replaced at B by B's own, waits until A sends something
    # non-empty on a newer normal session
    seen["V2's session at B at the end (index, previous from, waits, the peer's use of a newer one, erased, its "
         "KEEP_PREVIOUS end)"] = [stale.local_index.hex(), stale.prev_at, bool(getattr(stale, "waits", False)),
                                  getattr(stale, "seen_newer", None), stale.erased,
                                  [t for t, w in B.fired if "KEEP_PREVIOUS" in w and stale.local_index.hex() in w]]
    named = [bytes.fromhex(ev.rsplit("names ", 1)[1]) for ev in B.events if " INIT (handshake " in ev and float(ev.split(" ")[0][2:]) >= 35.0]
    return sim, starts, k8, named, seen


def n47():
    sim, starts, k8, named, seen = _n47_run(False)
    B = sim.B
    assert seen["V2's session at B at the end (index, previous from, waits, the peer's use of a newer one, erased, its KEEP_PREVIOUS end)"][1:] == [35.0, True, None, False, []], seen
    assert [(t, w) for t, _k, w in starts if t >= 35.0] == [(35.0, "DEAD_AFTER"), (35.0, "§8.5")], starts
    pk = [w for e in sim.trace if e["t"] >= 35.0 for w in [e["what"]] if w in ("PK1", "PK2", "PK3", "PK_ACK")]
    assert pk == ["PK1", "PK2", "PK3", "PK_ACK"]
    assert named == [k8[1], B.store.current[1]], named
    out = OrderedDict([
        ("id", "N47"),
        ("what", "after V1, V8 and V2 (t = 0), A (O) restarts at 5 s without its pair keys. B (R) still holds V2's normal session and "
                 "sends §10's IP packet on it at 20 s; nothing answers it (A has no such session). Run to t = %g s" % END["N47"]),
        ("required", "at DEAD_AFTER R's handshake completes restricted; that session is a trigger (R's normal session is dead, §8.4); "
                     "the exchange commits and the normal handshake follows"),
        ("observed", "DEAD_AFTER fired at 35 s; B's handshake (naming V8's key, which A no longer holds) completed restricted: a give-up "
                     "for the back-off (§9.1 draft 36), an attempt owed at 36 s. The restricted session was a trigger (V2's session is "
                     "dead and doesn't count) and B began exchange 2 on it; A, with no other session, answered; B committed, sent PK3 "
                     "and, as the session's initiator, started the §8.5 handshake at once, not held by the back-off. B is in Done and "
                     "its exchange committed on a restricted session, so it names the new key (draft 37, Q37); A committed on PK3 and "
                     "the handshake was normal. At 36 s the owed attempt found V2's session no longer current and started nothing "
                     "(Q38). V2's session is previous at B from 35 s and kept to the run's end: it is A's, replaced at B "
                     "by B's own, and A has sent nothing non-empty on a newer one (K5P draft 94; before it, it ended at "
                     "45 s)"),
        ("keys named by B's handshakes from 35 s", named),
        ("V2's session at B at the end (index, previous from, waits, the peer's use of a newer one, erased, its KEEP_PREVIOUS end)", seen["V2's session at B at the end (index, previous from, waits, the peer's use of a newer one, erased, its KEEP_PREVIOUS end)"])])
    out.update(summary(sim))
    return out


def n49():
    sim, starts, k8, named, seen = _n47_run(True)
    A, B = sim.A, sim.B
    new = B.store.current[1]
    assert [(t, w) for t, _k, w in starts if t >= 35.0] == [(35.0, "DEAD_AFTER"), (35.0, "§8.5"), (42.0, "DEAD_AFTER retry")], starts
    v2 = seen.pop("V2's session at B at the end (index, previous from, waits, the peer's use of a newer one, erased, its KEEP_PREVIOUS end)")
    assert v2[1:] == [42.0, True, 42.0, True, [52.0]], v2          # A's first non-empty packet on a newer session at 42 s: 10 s from it
    assert seen == {"state": "Done", "committed on": "restricted", "previous": k8[1], "A pending": new, "A state": "AwaitPK3"}, seen
    assert named == [k8[1], new, new], named
    assert any(
        "the CONF's biscuit names the pending key: committed" in ev and ev.startswith("t=42 ") for ev in A.events), A.events
    lost = [(e["t"], e["from"], e["what"]) for e in sim.trace if e["lost"]]
    out = OrderedDict([
        ("id", "N49"),
        ("what", "N47, with the handshake R (B) starts at the commit (§8.5, handshake 4 at 35 s) lost: its INIT, both resends and its "
                 "cookie request. Every PK3 B sends (the first, and those it sends again for A's PK2 resends) is lost too, so A (O) "
                 "keeps the new key as pending and B stays in Done. Run to t = %g s" % END["N49"]),
        ("required", "R is in Done, having committed on a restricted session; its next handshake, when the back-off of the give-up allows, "
                     "names the new key again (§8.4), O uses it as pending and commits on the CONF, and the session is normal"),
        ("observed", "handshake 4 named the new key and was given up at 40 s; V2's session was still current and dead, so the give-up "
                     "owed an attempt after the back-off: 2 s (the restricted completion at 35 s had doubled it), at 42 s. The attempt "
                     "the restricted completion owed at 36 s found handshake 4 under way and started nothing. At 41 s B was in Done "
                     "(committed on a restricted session; previous key V8's, which A doesn't hold) and A in AwaitPK3 holding the new key "
                     "as pending. Handshake 5 (42 s) named the new key; A used it as pending and committed on the CONF (PK_ACK on the "
                     "new session); the session is normal; B, a handshake having completed with the new key, is Idle with no previous "
                     "key. V2's session ended at KEEP_PREVIOUS (52 s)"),
        ("keys named by B's handshakes from 35 s", named),
        ("V2's session at B at the end (index, previous from, waits, the peer's use of a newer one, erased, its KEEP_PREVIOUS end)", v2),
        ("lost", lost)])
    out.update(summary(sim))
    return out


# ------------------------------------------------------------------ N48

def n48():
    """B (R) is reimaged at 5 s and every PK1 it sends is lost, so it answers every handshake
    restricted and never finishes an exchange. A (O) sends an IP packet on V2's session at
    10 s; DEAD_AFTER fires at 25 s."""
    sim = Sim()
    start_v1(sim)
    sim.run(5.0)
    A = sim.A
    v2 = A.current
    B = reimage(sim, "B")
    sim.lose = lambda t, frm, d: frm == "B" and d == "PK1"
    sim.at(10.0, "A", lambda t: A._seal(A.current, F.ip_packet, t, "IP packet"))
    sim.run(END["N48"])
    check_v8_bytes(sim)
    check_v2_bytes(sim)
    check_new_process(sim, "B", 5.0)
    starts = hs_starts(A)
    times = [t for t, _k, _r in starts if t >= 25.0]
    want = [25.0]
    w = 1.0
    while True:
        nxt = want[-1] + w
        if nxt >= v2.established_at + 180.0:
            break
        want.append(nxt)
        w = min(60.0, w * 2)
    assert times == want, (times, want)
    assert [r for t, _k, r in starts if t >= 25.0] == ["DEAD_AFTER"] + ["DEAD_AFTER retry"] * (len(want) - 1)
    assert v2.erased and A.current is None
    assert any(w_ == "back-off over; no retry (the session is erased or no longer looks dead)" and t == want[-1] + 60.0
               for t, w_ in A.fired), A.fired
    restricted = [e for e in sim.trace if e["what"].startswith("INIT")]
    # §8.5 (K5P draft 56): A's restricted sessions beside the dead V2 end 45 s after each was made (one that a newer one
    # replaced in its slot before that ends then). K5P draft 103 (§8.5 L609): B's end, its only session with A, is erased
    # 15 s after the PK1 it sent at once on it, which nothing answers (every PK1 is lost), unless the next restricted
    # session replaces it first; R never reaches its 30 s
    ra_a = [t for t, w_ in A.fired if w_.startswith("RESTRICTED_AFTER")]
    assert ra_a == [133.0, 193.0], ra_a
    assert not [w_ for _t, w_ in B.fired if w_.startswith("RESTRICTED_AFTER")]
    assert not [w_ for _t, w_ in A.fired if w_.startswith("DEAD_AFTER: restricted session")], A.fired   # A sends nothing there
    b_erased = [t for t, w_ in B.fired if w_.startswith("DEAD_AFTER: restricted session")]
    made = [t for t, _k, _r in starts if t >= 25.0]
    owed = [t + DEAD_AFTER for t, nxt in zip(made, made[1:] + [None]) if nxt is None or nxt - t > DEAD_AFTER]
    assert b_erased == owed == [55.0, 71.0, 103.0, 163.0], (b_erased, owed)
    assert not [w_ for _t, w_ in B.fired if "AwaitPK2 -> Idle" in w_], B.fired
    out = OrderedDict([
        ("id", "N48"),
        ("what", "after V1, V8 and V2 (t = 0), B (R) restarts at 5 s without its pair keys, and every PK1 it sends is lost: it answers "
                 "every handshake restricted (it holds no key) and never finishes an exchange. A (O) sends §10's IP packet on V2's "
                 "session at 10 s; nothing answers it. Run to t = %g s" % END["N48"]),
        ("required", "A's attempts start at DEAD_AFTER and then 1 s, 2 s, 4 s … 60 s after each restricted completion (§9.1; the jitter "
                     "byte 0x00), until the session's REJECT_AFTER; not at every timer pass"),
        ("observed", "A's handshakes started at %s s (DEAD_AFTER, then the back-off's attempts); each completed restricted at the "
                     "instant it started (no latency) and counted as a give-up, so the waits were 1, 2, 4, 8, 16, 32 and 60 s. V2's "
                     "session ended at REJECT_AFTER (180 s); the attempt owed at %g s found it erased and started nothing. B began "
                     "an exchange on each restricted session it was given (each new one replaced the last in its slot, which abandons "
                     "the exchange in it, §8.4). K5P draft 56 (RESTRICTED_AFTER, §8.5): at A the restricted session of 88 s, "
                     "its only session that counted beside the dead V2, was erased at 133 s, and the one of 148 s at 193 s, 45 s "
                     "after each. K5P draft 103 (DEAD_AFTER on a restricted only-session, §8.5): at B each ended 15 s after the PK1 it "
                     "sent at once on it, which nothing answered, unless the next one had replaced it first: the sessions of 40, "
                     "56, 88 and 148 s at 55, 71, 103 and 163 s, the exchange in each abandoned with its trigger pending (§8.4); "
                     "R never reached its 30 s" % (
                         ", ".join("%g" % t for t in times), want[-1] + 60.0)),
        ("A's handshakes (t, handshake, why)", starts)])
    out.update(summary(sim))
    return out


def dead_session():
    return OrderedDict([
        ("id", "N34 (d), N34b, N47, N48, N49"),
        ("what", "drafts 36 and 37: a normal session DEAD_AFTER has fired on, with nothing authenticated since, does not count for §8.4's "
                 "tests (§8.4); a handshake that completes restricted counts as a give-up for §9.1's back-off. Clocked runs (§10's "
                 "clock rule, as N45 and N46), each from V1, V8 and V2 at t = 0 and to a stated end. Handshakes and exchanges take "
                 "§10's pattern in the order they are started, the impostor's included"),
        ("N34 (d)", n34d()), ("N34b", n34b()), ("N47", n47()), ("N48", n48()), ("N49", n49())])


# ------------------------------------------------------------------ N50 (draft 39)

N50_END, N50_CUT = 460.0, (60.0, 400.0)


def n50():
    """After V1, V8 and V2 (t = 0), each machine is given §10's IP packet once a second from 1 s to
    459 s (A on each whole second, B half a second later); every datagram sent from 60 s until
    400 s is lost, both ways. With no session the packet is dropped and a handshake starts if
    the back-off allows (§9.1)."""
    sim = Sim()
    start_v1(sim)
    A, B = sim.A, sim.B
    for i in range(1, 460):
        sim.at(float(i), "A", lambda t: sim.A.send_ip(t))
        sim.at(i + 0.5, "B", lambda t: sim.B.send_ip(t))
    lo, hi = N50_CUT
    sim.lose = lambda t, frm, d: lo <= t < hi
    sim.run(N50_END)
    check_v8_bytes(sim)
    check_v2_bytes(sim)
    rec = OrderedDict()
    for m in (A, B):
        st = hs_starts(m)
        erased = [t for t, w in m.fired if w.startswith("REJECT_AFTER")]
        gu = [t for t, w in m.fired if "given up" in w]
        starts = [t for t, _k, _w in st if t > 1.0]
        waits = []                                  # (give-up, next start, wait)
        for g in gu:
            nxt = [t for t in starts if t > g]
            if nxt and nxt[0] < hi + 14.0:
                waits.append((g, nxt[0], round(nxt[0] - g, 3)))
        normal = [s_ for s_ in m.sessions.values() if s_.kind == "normal" and getattr(s_, "established_at", 0) >= hi]
        first_after = min(s_.established_at for s_ in normal) if normal else None
        # the required result, checked
        assert len(erased) == 1 and erased[0] == 180.0, erased
        before = [w for g, n, w in waits if n <= erased[0]]
        after = [(g, n, w) for g, n, w in waits if g > erased[0]]
        assert before == [1.0, 2.0, 4.0, 8.0, 16.0, 32.0], waits
        assert after and all(w == 8.0 for _g, _n, w in after), after
        assert first_after is not None and first_after <= hi + 14.0, first_after
        cut = [ev for ev in m.events if "the last session is erased" in ev]
        rec[m.name] = OrderedDict([("handshakes (t, handshake, why)", st), ("give-ups", gu),
                                   ("waits (give-up, next start, wait)", waits),
                                   ("REJECT_AFTER erasures", erased), ("the cut", cut),
                                   ("first normal session Established after %g s" % hi, first_after)])
    assert rec["A"]["the cut"] == ["t=180 the last session is erased: the wait until t=233 is cut to t=188"], rec["A"]["the cut"]
    assert rec["B"]["the cut"] == ["t=180 the last session is erased: the wait until t=232.5 is cut to t=188"], rec["B"]["the cut"]
    rk = [(m.name, t) for m in (A, B) for t, _k, w in hs_starts(m) if w == "rekey"]
    assert rk == [("A", 131.0), ("A", 168.0), ("B", 167.5)], rk
    # §9.1 (draft 41): the standing want: B's attempts start when its wait ends, on the whole second
    bw = [t for t, _k, w in hs_starts(B) if t > 180.0]
    assert bw == [188.0 + 13.0 * i for i in range(18)], bw
    assert all(w == "standing want" for t, _k, w in hs_starts(B) if t > 180.0)
    out = OrderedDict([
        ("id", "N50"),
        ("what", "after V1, V8 and V2 (t = 0), each machine is given §10's IP packet to send once a second from t = 1 s to 459 s (A, "
                 "V1's initiator, on each whole second; B half a second later); with no session the packet is dropped and a handshake "
                 "starts if the back-off allows. Every datagram sent at %g s <= t < %g s is lost, in both directions. Run to t = %g s"
                 % (lo, hi, N50_END)),
        ("required", "both normal sessions are erased at their REJECT_AFTER (180 s after they were made); before that each side's "
                     "attempts are DEAD_AFTER's, with waits doubling to 60 s; after it no session exists and each side's waits after a "
                     "give-up are at most 8 s (§9.1, draft 39; the jitter byte 0x00); when the path is back at %g s a normal session "
                     "exists on both sides within 14 s" % hi),
        ("observed", "both normal sessions (V2's) were erased at REJECT_AFTER, 180 s; A's IP packet given at 180.0 s, before "
                     "the timer pass, was not sent: from that instant nothing is sent or accepted on the session (K5net's ruling "
                     "Q41 for draft 40), and the back-off held the next attempt. Before that each side's attempts came at "
                     "DEAD_AFTER (A 75 s, B 74.5 s) and then after waits of 1, 2, 4, 8, 16 and 32 s from each give-up. Three of them "
                     "(A at 131 s and 168 s, B at 167.5 s) were started by REKEY_AFTER: §10's IP packet given at that instant comes "
                     "before the timers (§10), found the session older than REKEY_AFTER, and the back-off allowed an attempt then; "
                     "the attempt the back-off owed at the same instant found that handshake under way and started nothing. The wait "
                     "running at 180 s (A: 60 s, to 233 s; B: to 232.5 s) was cut to 8 s, to 188 s, when the last session was "
                     "erased. From then on no session existed: each IP packet was dropped, and the first one (A's at 180.0 s, B's at "
                     "180.5 s) set a standing want (§9.1, draft 41), so each side's attempts started at the instant its wait ended: "
                     "188 s, 201 s, ... 396 s, on both sides. B's were started by the want's timer; A's, at the same instants, by "
                     "the IP packet given to it then, which §10 takes before the timers. Every wait after a give-up was 8 s (the "
                     "doubling itself had reached 60 s and was kept). At 400 s each side had an attempt under way (from 396 s), "
                     "given up at 401 s; at 409 s both sides' next attempts started together (A's INIT first; B answered it, then "
                     "its own want started handshake 52) and both completed at once: a normal session on both sides at 409 s, 9 s "
                     "after the path came back"),
        ("per machine", rec)])
    out.update(summary(sim))
    return out


# ------------------------------------------------------------------ N60 (K5P draft 56): RESTRICTED_AFTER

def _n60_run(case):
    """O (A) has lost its pair keys (a reimage) and R (B) holds no session with it: R restarted (a new process, its pair
    key kept: V8's); a hub's case, it starts no handshake. O is given §10's IP packet once a second from t = 0. (a) every
    PK2 is lost until t = 40 s; (b) every PK3 is."""
    pre = Sim()
    start_v1(pre)
    pre.run(1.0)
    key = pre.B.store.current                       # V8's key, as R holds it
    sim = Sim()
    A = reimage(sim, "A")
    B = reimage(sim, "B", kept_key=key)             # R restarted, its pair key kept (the row)
    lost = "PK2" if case == "a" else "PK3"
    sim.lose = lambda t, frm, d: d.startswith(lost) and t < 40.0
    for sec_ in range(0, int(END["N60"]) + 1):
        sim.at(float(sec_), "A", lambda t: A.send_ip(t))
    sim.run(END["N60"])
    return sim


# K5P draft 103 (§8.5 L609, §5 DEAD_AFTER L432; row N60 L855): the instants each end erases its restricted only-session,
# 15 s after the first non-empty packet it sent there that nothing answered
N60_ERASED = {"a": {"A": [22.5, 45.5], "B": [15.0, 38.0]}, "b": {"A": [15.0, 31.0, 47.0], "B": []}}
N60_STARTS = {"a": [0.0, 23.0, 46.0], "b": [0.0, 16.0, 32.0, 48.0]}


def n60_erased(m):
    """(t) of every DEAD_AFTER erasure of a restricted only-session at m (draft 103)."""
    return [t for t, w in m.fired if w.startswith("DEAD_AFTER: restricted session")]


def _n60(case):
    sim = _n60_run(case)
    A, B = sim.A, sim.B
    check_new_process(sim, "B", 0.0)
    fired = lambda m, w: [t for t, x in m.fired if w in x]
    hs = hs_starts(A)
    starts = N60_STARTS[case]
    assert [(t, r) for t, _k, r in hs] == [(t, "something to send, no session") for t in starts] + [(starts[-1], "§8.5")], hs
    # since draft 103 each end erases 15 s after a packet of its own that nothing answered; neither waits for 30 s or 45 s
    assert n60_erased(A) == N60_ERASED[case]["A"], A.fired
    assert n60_erased(B) == N60_ERASED[case]["B"], B.fired
    assert not fired(A, "RESTRICTED_AFTER") and not fired(B, "RESTRICTED_AFTER"), (A.fired, B.fired)
    assert not fired(B, "AwaitPK2 -> Idle"), B.fired                       # R never reaches its 30 s
    # O's packets start nothing while a session exists; the first after each erasure starts a handshake
    dropped = [float(ev.split(" ")[0][2:]) for ev in A.events if "a session with the peer exists, so nothing starts" in ev]
    want = [float(x) for x in range(1, int(starts[-1]) + 1) if float(x) not in starts]
    assert dropped == want, dropped
    pk1_at_o = [e["t"] for e in sim.trace if e["from"] == "B" and e["what"] == "PK1" and not e["lost"]
                and "dropped at the receiver" not in e]
    pk2_at_r = [e["t"] for e in sim.trace if e["from"] == "A" and e["what"] == "PK2" and not e["lost"]
                and "dropped at the receiver" not in e]
    if case == "a":
        # R's PK1s reach O at 0, 0.5, 1.5, 3.5 and 7.5 s; O erases 15 s after the PK2 that answered the last
        assert pk1_at_o == [0.0, 0.5, 1.5, 3.5, 7.5, 23.0, 23.5, 24.5, 26.5, 30.5, 46.0], pk1_at_o
        assert len(sim.ex_by_xid) == 3, sim.ex_by_xid                       # a new xid at 23 s and at 46 s
    else:
        # O's PK2s reach R until 7.5 s; at R each new restricted session replaces the last before its own 15 s end
        assert [t for t in pk2_at_r if t < 16.0] == [0.0, 0.5, 1.5, 3.5, 7.5], pk2_at_r
        assert len(sim.ex_by_xid) == 4, sim.ex_by_xid                       # R's exchanges at 0, 16, 32 and 48 s
    # nothing is sent on an erased session: O's resends stop with its session (draft 103, §9.3)
    erased_at = N60_ERASED[case]["A"]
    pk2_sent = [e["t"] for e in sim.trace if e["from"] == "A" and e["what"] == "PK2"]
    assert not [t for t in pk2_sent if any(x <= t < y for x, y in zip(erased_at, starts[1:]))], pk2_sent
    pk = [(e["t"], e["from"], e["what"]) for e in sim.trace if e["t"] >= starts[-1] and e["what"] in ("PK1", "PK2", "PK3", "PK_ACK")]
    assert pk == [(starts[-1], "B", "PK1"), (starts[-1], "A", "PK2"), (starts[-1], "B", "PK3"), (starts[-1], "A", "PK_ACK")], pk
    assert A.store.current == B.store.current and A.pk.state == "Idle" and B.pk.state == "Idle"
    assert A.current.kind == "normal" and A.current.th == B.current.th and A.current.established_at < 50.0
    assert not [w for m in (A, B) for _t, w in m.fired if w.startswith("REJECT_AFTER")]
    return sim


N60_REQUIRED = (
    "Since draft 103 each end erases after 15 s in which nothing answered it (§8.5), and neither waits for 30 s or 45 s. "
    "(a) Nothing authenticates at R after its PK1 of 0 s: R erases its end at 15 s, its exchange abandoned and its "
    "trigger pending (§8.4). R's PK1s reach O at 0, 0.5, 1.5, 3.5 and 7.5 s; the PK2 O answers the last with is O's first "
    "packet that nothing answers, and O erases its end at 22.5 s and keeps its pending key. Until then O's packets start "
    "nothing (a session exists). O's packet at 23 s finds no session and starts a handshake, which completes restricted; "
    "that session is R's pending trigger: a PK1 with a new xid; O erases its pending key and answers. The same again: R "
    "erases at 38 s, and O at 45.5 s (R's last PK1 reached it at 30.5 s). O's packet at 46 s starts a handshake, which "
    "completes restricted; R's PK1 is answered, the exchange commits, and O's handshake naming the new key follows and "
    "is normal. (b) R commits at 0 s and stays in Done. Nothing authenticates at O after the PK1 it answered: O erases "
    "its end at 15 s and keeps its pending key (its PK2s reached R until 7.5 s). O's packet at 16 s starts a handshake, "
    "which completes restricted; at R that session takes the place of the first (§9.3: a newer restricted session in the "
    "same slot) and is a trigger: R erases its kept PK3 and starts a new exchange; O erases its pending key and answers; "
    "R commits, and its PK3 is lost. O erases that session at 31 s and the one its packet of 32 s makes at 47 s, each "
    "15 s after the PK2 it answered R's PK1 with; at R each is replaced by the next before its own 15 s end. O's packet "
    "at 48 s starts a handshake, which completes restricted; the exchange commits, the PK3 arriving, and the normal "
    "handshake follows. In both, no session of either machine lives to RESTRICTED_AFTER, and the pair has a normal "
    "session before 50 s")


def n60():
    out = OrderedDict([
        ("id", "N60"),
        ("what", "K5P draft 56, results rewritten by draft 103: an exchange that fails on a restricted session, on the "
                 "clock. O (A) has lost its pair keys (a reimage: a new process) and R (B) holds no session with it: R "
                 "restarted (a new process that kept its pair key, V8's; §10: bk 5C..., rk 5B..., biscuit_no from 1); a "
                 "hub's case, it starts no handshake. O is given §10's IP packet to send once a second, on each whole "
                 "second from t = 0. (a) every PK2 is lost until t = 40 s; (b) PK2 arrives and every PK3 is lost until "
                 "t = 40 s. Run to t = %g s" % END["N60"]),
        ("required", N60_REQUIRED),
        ("readings", ["O's packet given at the instant its end is erased comes before its timers of that instant (§10: an "
                      "instant's hand actions first); in this row no packet falls at such an instant (O's ends are at "
                      "15, 22.5, 31, 45.5 and 47 s; at 15, 31 and 47 s the packet of that second still finds the session "
                      "and starts nothing, and the next second's starts the handshake)",
                      "an IP packet given to a machine whose only session with the peer is restricted starts nothing: a session "
                      "exists, so it is no standing want (§9.1), and a restricted session carries no data (§6)",
                      "O's PK2 is sent again only in the session the PK1 came in (§8.4, draft 21 and 79); once that session "
                      "is erased (draft 103's 15 s) nothing goes on it (§9.3), so O's resends stop there, and O keeps its "
                      "pending key until a PK1 with a new xid comes"])])
    for case in ("a", "b"):
        sim = _n60(case)
        part = OrderedDict([("observed", (
            "R's PK1 went at 0 s and again at 0.5, 1.5, 3.5 and 7.5 s; O answered each with a PK2, every one lost. R erased "
            "its end at 15 s (DEAD_AFTER on its only session with O: nothing answered its PK1 of 0 s), abandoning the "
            "exchange with its trigger pending. O erased its end at 22.5 s, 15 s after its PK2 of 7.5 s, and kept its "
            "pending key; its packets of 1 to 22 s started nothing. Its packet of 23 s started handshake 2, restricted; R's "
            "PK1 (exchange 2, a new xid) went at once; O erased its pending key and answered, the PK2s lost. R erased at "
            "38 s, 15 s after its PK1 of 23 s; O at 45.5 s, 15 s after the PK2 that answered R's PK1 of 30.5 s. O's packet "
            "of 46 s started handshake 3, restricted; R's PK1 (exchange 3) was answered, the exchange committed and O's "
            "handshake 4, naming the new key, was normal at 46 s" if case == "a" else
            "R committed at 0 s and stayed in Done; O's PK2s of 0, 0.5, 1.5, 3.5 and 7.5 s reached R, each answered with "
            "the kept PK3, lost. O erased its end at 15 s, 15 s after its PK2 of 0 s, and kept its pending key; its "
            "packet of 16 s started handshake 2, restricted; at R it took the first session's slot and was a trigger: R "
            "erased its kept PK3 and began exchange 2; O erased its pending key and answered; R committed, its PK3s lost. "
            "O erased that session at 31 s and the one of 32 s (handshake 3, exchange 3) at 47 s, each 15 s after the PK2 "
            "that answered R's PK1; at R each was replaced by the next before its own 15 s end, and R erased nothing. O's "
            "packet of 48 s started handshake 4, restricted; exchange 4 committed, the PK3 arriving, and O's handshake 5, "
            "naming the new key, was normal at 48 s")),
            ("erasures (t), A (O)", n60_erased(sim.A)), ("erasures (t), B (R)", n60_erased(sim.B))])
        part.update(summary(sim))
        out["N60 (%s)" % case] = part
    return out


def long_cut():
    return OrderedDict([("id", "N50"),
                        ("what", "draft 39: with no session at all with the peer the back-off stops doubling at 8 s, and a longer "
                                 "wait running when the last session is erased is cut to 8 s (§9.1). A clocked run (§10's clock "
                                 "rule), from V1, V8 and V2 at t = 0"),
                        ("N50", n50())])


SETS = [("n34d-n34b-n47-n49-dead-session", dead_session), ("n50-long-cut", long_cut), ("n59-dead-current-session", n59),
        ("n60-restricted-after", n60)]
