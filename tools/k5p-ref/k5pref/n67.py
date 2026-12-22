"""K5P draft 65's row N67: an index already in use is drawn (§4, "unused locally"), on the clock of §10, the draws given
by hand.

(a) and (b) run after V1, V8 and V2 (all at t = 0). (c) adds a second initiator, C, a roster member driven by hand: its
INIT goes to B as a datagram, and its CONF to B's responder (the clocked machine has one peer, A; C's session is held by
B's responder, which is where §4.5 step 5 looks)."""

from collections import OrderedDict

from . import clock as CK
from . import stated as ST
from . import fixtures as F
from .handshake import Identity, Initiator
from .responder import RosterEntry
from .scenarios import hs_inputs
from .wire import Drop, rep, T_INIT, T_RESP

C_SRC = (F.parse_addr("198.18.0.3"), 40001)


def given_index_r(m, draws):
    """B's RESP sender_index draws, given by hand in order; every other value as §10 has it."""
    orig = m._rand
    q = list(draws)

    def r(label, n):
        if label == "index_r" and q:
            return q.pop(0)
        return orig(label, n)
    m._rand = r
    m.resp.rand = r
    return q


def sent(sim, frm, t=None, kind=None):
    return [e for e in sim.trace if e["from"] == frm and (t is None or e["t"] == t)
            and (kind is None or e["packet"][0] == kind)]


def part_a():
    """(a) A holds a session with index X (V2's); its handshake by hand at 1 s draws X and then Y."""
    sim = CK.Sim()
    CK.start_v1(sim)
    A, B = sim.A, sim.B
    X = hs_inputs(2)["index_i"]
    Y = hs_inputs(3)["index_i"]
    A._hs_inputs = lambda k: dict(hs_inputs(k), index_i=X) if k == 3 else hs_inputs(k)   # the handshake at 1 s
    A.index_draws = [Y]
    q = given_index_r(B, [])            # B's RESP index for it, given by hand too (so it never hangs on A's index)
    sim.at(1.0, "A", lambda t: (q.append(hs_inputs(3)["index_r"]), A.start_hs(t, "by hand (N67 a)"))[1])
    sim.run(2.0)
    held = A.sessions.get(X)
    inits = sent(sim, "A", 1.0, T_INIT)
    out = OrderedDict([
        ("A's session X", X.hex()), ("X live at A at 1 s", held is not None and held.established_at == 0.0),
        ("A's draws at 1 s", [X.hex(), Y.hex()]),
        ("INITs A sent at 1 s (sender_index)", [e["packet"][4:8].hex() for e in inits]),
        ("A's log", [e for e in A.events if "drawn again" in e]),
        ("sessions at A made after 1 s (local index)", sorted(s.local_index.hex() for s in A.sessions.values()
                                                              if getattr(s, "established_at", -1) >= 1.0)),
    ])
    assert held is not None and not held.erased, out
    assert out["INITs A sent at 1 s (sender_index)"] == [Y.hex()], out
    assert out["sessions at A made after 1 s (local index)"] == [Y.hex()], out
    assert not any(e["packet"][4:8] == X for e in sent(sim, "A", kind=T_INIT) if e["t"] >= 1.0), out
    return out


def part_b():
    """(b) B holds a session with index X (V2's) and draws X and then Y for the RESP to A's handshake at 1 s. Then the
    same with X the sender_index of B's own handshake in progress (B's INIT at 2 s is lost, so it waits in AwaitResp)."""
    sim = CK.Sim()
    CK.start_v1(sim)
    A, B = sim.A, sim.B
    X = hs_inputs(2)["index_r"]
    Y = hs_inputs(3)["index_r"]
    Xh = hs_inputs(4)["index_i"]        # B's own handshake at 2 s is the run's fourth
    Y2 = hs_inputs(5)["index_r"]
    q = given_index_r(B, [])
    sim.at(1.0, "A", lambda t: (q.extend([X, Y]), A.start_hs(t, "by hand (N67 b)"))[1])
    sim.at(2.0, "B", lambda t: B.start_hs(t, "by hand (N67 b, its own)"))
    sim.lose = lambda t, frm, d: frm == "B" and t == 2.0 and d.startswith("INIT")
    sim.at(2.001, "A", lambda t: (q.extend([Xh, Y2]), A.start_hs(t, "by hand (N67 b, second)"))[1])
    sim.run(2.5)
    resp1 = sent(sim, "B", 1.0, T_RESP)
    resp2 = sent(sim, "B", 2.001, T_RESP)
    own = sent(sim, "B", 2.0, T_INIT)
    out = OrderedDict([
        ("B's session X", X.hex()), ("B's draws at 1 s", [X.hex(), Y.hex()]),
        ("RESPs B sent at 1 s (sender_index)", [e["packet"][4:8].hex() for e in resp1]),
        ("B's own INIT at 2 s (sender_index, lost)", [e["packet"][4:8].hex() for e in own]),
        ("B's draws at 2.001 s", [Xh.hex(), Y2.hex()]),
        ("RESPs B sent at 2.001 s (sender_index)", [e["packet"][4:8].hex() for e in resp2]),
        ("drawn again at B's responder", [x.hex() for x in B.resp.index_redraws]),
        ("sessions at B made after 1 s (local index)", sorted(s.local_index.hex() for s in B.sessions.values()
                                                              if getattr(s, "established_at", -1) >= 1.0)),
    ])
    assert out["RESPs B sent at 1 s (sender_index)"] == [Y.hex()], out
    assert own and own[0]["packet"][4:8] == Xh, out
    assert out["RESPs B sent at 2.001 s (sender_index)"] == [Y2.hex()], out
    assert out["drawn again at B's responder"] == [X.hex(), Xh.hex()], out
    assert Y.hex() in out["sessions at B made after 1 s (local index)"] and Y2.hex() in out["sessions at B made after 1 s (local index)"], out
    assert not any(e["packet"][4:8] in (X, Xh) for e in sent(sim, "B", kind=T_RESP) if e["t"] >= 1.0), out
    return out


def part_c():
    """(c) B draws Z for the RESPs to C's INIT (0 s) and A's (10 ms), holding no session Z. C's CONF reaches B at 20 ms;
    A's, held on the path, at 50 ms."""
    sim = CK.Sim()
    A, B = sim.A, sim.B
    C = Identity(**ST.keys("C (a third member)", s=rep(0x3B, 32), kem_seed=rep(0x3C, 64), ed_pub=rep(0x3D, 32),
                           mldsa_pub=rep(0x3F, 1952)))
    B.resp.roster.add(RosterEntry(C, kind="member"))
    Z = hs_inputs(1)["index_r"]
    R2 = hs_inputs(2)["index_r"]
    q = given_index_r(B, [Z, Z, Z, R2])
    ci = hs_inputs(9)
    sim.hs_by_index[ci["index_i"]] = 9
    c_ini = Initiator(suite=2, network_id=F.network_id, me=C, S_r=B.me.S, e_i=ci["e_i"], kem_seed=ci["kem_seed"],
                      sender_index=ci["index_i"], roster_epoch=F.roster_epoch, roster_head=F.roster_head, lanes_offered=2)
    held = {}
    seen = OrderedDict()

    def c_init(t):
        (_d, resp), = B.receive("INIT", c_ini.init_packet(), t, src=C_SRC)
        seen["C's RESP (sender_index)"] = resp[4:8].hex()
        _sess, held["conf"] = c_ini.process_resp(resp)
        return []

    def c_conf(t):
        before = {i for i, s in B.resp.sessions.items() if not s.erased}
        B.resp.handle_conf(held["conf"], C_SRC, t)
        seen["sessions B's responder made on C's CONF"] = sorted(i.hex() for i, s in B.resp.sessions.items()
                                                                 if not s.erased and i not in before)
        return []
    sim.at(0.0, "B", c_init)
    sim.at(0.010, "A", lambda t: A.start_hs(t, "by hand (N67 c)"))
    sim.delay = lambda t, frm, d: 0.040 if frm == "A" and t == 0.010 and d.startswith("CONF") else 0.0
    sim.at(0.020, "B", c_conf)
    sim.at(0.5, "A", A.send_ip)             # §10's IP packet: with no session, a standing want (§9.1)
    sim.run(8.0)
    a_resp = [e for e in sim.trace if e["from"] == "B" and e["packet"][0] == T_RESP]
    a_conf = [e for e in sim.trace if e["from"] == "A" and e["what"].startswith("CONF")]
    a_inits = sent(sim, "A", kind=T_INIT)
    seen.update([
        ("RESPs B sent to A (t, sender_index)", [(e["t"], e["packet"][4:8].hex()) for e in a_resp]),
        ("A's CONFs (t, what happened at B)", [(e["t"], e.get("dropped at the receiver", "taken")) for e in a_conf]),
        ("A's INITs (t, sender_index)", [(e["t"], e["packet"][4:8].hex()) for e in a_inits]),
        ("drawn again at B's responder", [x.hex() for x in B.resp.index_redraws]),
        ("A's give-up", [w for _t, w in A.fired if "give" in w.lower() or "AwaitAck" in w]),
        ("sessions at A at the end (local index, remote index)", sorted((s.local_index.hex(), s.remote_index.hex())
                                                                        for s in A.live())),
        ("index_r draws left unused", [x.hex() for x in q]),
    ])
    first_conf = a_conf[0] if a_conf else {}
    assert seen["C's RESP (sender_index)"] == Z.hex(), seen
    assert seen["sessions B's responder made on C's CONF"] == [Z.hex()], seen
    assert a_resp and a_resp[0]["packet"][4:8] == Z and a_resp[0]["t"] == 0.010, seen
    assert first_conf.get("t") == 0.010 and str(first_conf.get("dropped at the receiver", "")).startswith("4.5/5"), seen
    first_hs = [e for e in a_conf if e["t"] < 5.01]          # the first handshake's CONF and its resends
    assert len(first_hs) == 5 and all(str(e.get("dropped at the receiver", "")).startswith("4.5/5") for e in first_hs), seen
    assert not any(s.remote_index == Z for s in A.live()), seen
    # the give-up at 5.01 s (AwaitAck), the back-off's 1 s, then the standing want's new INIT under a new index
    assert len(a_inits) >= 2 and a_inits[1]["t"] == 6.01 and a_inits[1]["packet"][4:8] != a_inits[0]["packet"][4:8], seen
    assert seen["drawn again at B's responder"] == [Z.hex()], seen
    assert seen["RESPs B sent to A (t, sender_index)"][1] == (6.01, R2.hex()), seen
    assert [x for x in seen["A's CONFs (t, what happened at B)"] if x[0] == 6.01][:1] == [(6.01, "taken")], seen
    assert A.live(), seen
    return seen


def part_d():
    """(d) A source that gives an index in use for every draw (K5P draft 66): after V1, V8 and V2, A holds a session
    with index X and starts a handshake by hand at 1 s; B holds one with index X' and answers A's INIT at 1.5 s. Each is
    given its X for the first draw and the 32 further ones, then an unused value it must never reach."""
    sim = CK.Sim()
    CK.start_v1(sim)
    A, B = sim.A, sim.B
    X, Xr = hs_inputs(2)["index_i"], hs_inputs(2)["index_r"]
    never_i, never_r = rep(0x7C, 4), rep(0x7D, 4)
    A._hs_inputs = lambda k: dict(hs_inputs(k), index_i=X) if k == 3 else hs_inputs(k)
    A.index_draws = [X] * 32 + [never_i]
    sim.hs_by_index[never_i] = 3         # so that B could answer an INIT under it (a mutant's), with §10's third inputs
    q = given_index_r(B, [])
    sim.at(1.0, "A", lambda t: A.start_hs(t, "by hand (N67 d, initiator)"))
    sim.at(1.5, "A", lambda t: (q.extend([Xr] * 33 + [never_r]), A.index_draws.clear(),
                                A.start_hs(t, "by hand (N67 d, responder)"))[2])
    sim.run(0.5)                         # V1, V8 and V2 at 0 s; the sessions X and X' exist from here
    sa, sb = A.sessions[X], B.sessions[Xr]
    before = {"A": (sa.established_at, sa.tx[0].counter, A.current is sa), "B": (sb.established_at, sb.rx[0].hi, B.current is sb)}
    sim.run(2.0)
    a_at_1 = sent(sim, "A", 1.0)
    b_at_15 = sent(sim, "B", 1.5)
    a_init_15 = sent(sim, "A", 1.5, T_INIT)
    out = OrderedDict([
        ("A's session X", X.hex()), ("datagrams A sent at 1 s", [e["packet"][:8].hex() for e in a_at_1]),
        ("A's alarms", [list(a) for a in A.alarms]), ("A's handshake after 1 s", A.hs.sender_index.hex() if A.hs else None),
        ("A's log", [e for e in A.events if "33 sender_index draws" in e]),
        ("B's session X'", Xr.hex()), ("A's INIT at 1.5 s (sender_index)", [e["packet"][4:8].hex() for e in a_init_15]),
        ("what happened to it at B", [e.get("dropped at the receiver", "taken") for e in a_init_15]),
        ("datagrams B sent at 1.5 s", [e["packet"][:8].hex() for e in b_at_15]),
        ("B's responder alarms", [list(a) for a in B.resp.alarms]),
        ("B's draws left (never reached)", [x.hex() for x in q]),
        ("the sessions X and X' after", OrderedDict([
            ("A", [sa.established_at, sa.tx[0].counter, A.current is sa, sa.erased]),
            ("B", [sb.established_at, sb.rx[0].hi, B.current is sb, sb.erased])])),
    ])
    assert a_at_1 == [], out
    assert len(A.alarms) == 1 and A.alarms[0][0] == "randomness source broken", out
    assert out["A's log"], out
    assert A.index_draws == [] and never_i not in [e["packet"][4:8] for e in sent(sim, "A", kind=T_INIT)], out
    assert len(a_init_15) == 1 and str(out["what happened to it at B"][0]).startswith("4/index"), out
    assert b_at_15 == [], out
    assert len(B.resp.alarms) == 1 and B.resp.alarms[0][0] == "randomness source broken", out
    assert [x.hex() for x in q] == [never_r.hex()], out
    assert not sa.erased and not sb.erased and A.current is sa and B.current is sb, out
    assert (sa.established_at, sa.tx[0].counter) == before["A"][:2] and (sb.established_at, sb.rx[0].hi) == before["B"][:2], out
    return out


def n67():
    return OrderedDict([
        ("id", "N67"), ("rows", "N67 (K5P drafts 65 and 66; §4: an index in use is drawn again, before the message is built, at "
                 "most 32 times more)"),
        ("input", "on the clock, the draws given by hand. (a) After V1, V8 and V2 at 0 s, A holds a session whose index is "
                  "X; at 1 s A starts a handshake by hand and draws X, then Y. (b) After V1, V8 and V2, B holds a session "
                  "whose index is X; A starts a handshake at 1 s and B draws X, then Y, for the RESP. Then B starts a "
                  "handshake at 2 s (its INIT is lost, so it waits for a RESP under its index X'), and A starts one at "
                  "2.001 s, for whose RESP B draws X', then Y'. (c) A second roster member, C, sends an INIT at 0 s and A "
                  "one at 10 ms; B draws Z for both RESPs, holding no session Z. C's CONF reaches B at 20 ms, A's (held "
                  "on the path) at 50 ms; at 0.5 s A is given §10's IP packet to send (a standing want, §9.1). Run to 8 s. (d) "
                  "(K5P draft 66) after V1, V8 and V2, A holds a session with index X and starts a handshake by hand at "
                  "1 s, given X for the first draw and 32 further ones (then an unused value); at 1.5 s A starts another, "
                  "and B, holding a session with index X', is given X' for its first draw and 32 further ones (then an "
                  "unused value). Run to 2 s"),
        ("required", "(a) the INIT is sent at once with sender_index Y; nothing is refused or put off; the session is made "
                     "under Y. (b) each RESP is sent with the second draw and the handshake completes; no RESP carries an "
                     "index in use, a live session's or the machine's own handshake's. (c) C's CONF creates a session with "
                     "index Z; A's is dropped at §4.5 step 5 and creates none (and so is each CONF resent); A's handshake "
                     "gives up and A starts again with a new INIT, whose RESP B builds under a new draw (Z is in use). (d) after the first draw and 32 more, A "
                     "sends no INIT and B sends no RESP and nothing else (B drops the INIT); each counts one "
                     "broken-source event and shows the alarm; neither reaches the 34th draw; the sessions X and X' "
                     "are untouched"),
        ("observed", OrderedDict([("(a)", part_a()), ("(b)", part_b()), ("(c)", part_c()), ("(d)", part_d())])),
    ])


def set_n67():
    return OrderedDict([("id", "N67"), ("what", "K5P drafts 65 and 66: an index already in use is drawn again, at "
                                                "most 32 times more"),
                        ("records", [n67()])])


SETS = [("n67-index-in-use", set_n67)]
