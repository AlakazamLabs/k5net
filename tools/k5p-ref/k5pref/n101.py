"""K5P draft 103's row N101 (§8.5, §5 DEAD_AFTER): a restricted only-session whose other end is gone, and one whose
peer is there and waits, on the clock of §10 (k5pref.clock).

In (a), (b) and (c) the pair has no pair key and no session (a fresh pair, as N58 (b)), and R's handshake at t = 0
is restricted: R (B, the lower peer_id) starts it by hand (§10), as N94's are. The machine that keeps its end is
given §10's IP packet to send once a second from 1 s (R in (a), O in (b) and (c)).
(a) O restarts (a new process, no session: N58's responder) in the instant the handshake completes at it, after its
    ACK.
(b) R restarts in the instant it sends its CONF, so the ACK finds no handshake at R; O is given one control frame to
    send in the instant the session becomes Established at it: a GET_HELD (0x25) with an empty body, which the K5P
    machines carry and do not read (N94's).
(c) As (b), and O is given no control frame.
(d) From V1, V8 and V2 at t = 0 (O, A, holds V2's normal session and has sent nothing on it), R loses its pair keys
    and its sessions (a reimage) in that instant; every INIT O sends is lost. R's handshake at t = 0, by hand, is
    restricted."""

from collections import OrderedDict

from . import fixtures as F
from . import handgiven as HG
from .clock import Sim, start_v1, summary, check_v8_bytes, check_v2_bytes
from .deadsession import reimage, hs_starts
from .wire import T_CONF, T_RESP

FRAME = 0x25
END = {"a": 17.0, "b": 17.0, "c": 47.0, "d": 16.0}


def _ip_each_second(sim, name, first, last):
    m = sim.m[name]
    for k in range(first, last + 1):
        sim.at(float(k), name, lambda now, m=m: m.send_ip(now))


def _restart_after(m, ptype, why):
    """m restarts (a new process: §10's restart bk and rk, no session) in the instant it has answered a packet of type
    ptype, after its answer: the answer is sent, then nothing of that process remains."""
    orig = m.receive
    done = []

    def hooked(desc, pkt, now, src=None):
        out = orig(desc, pkt, now, src)
        if pkt[0] == ptype and not done:
            done.append(now)
            m.restart_responder(now, F.restart_rk, F.restart_bk)
            m.log("t=%g" % now, "restarted %s (N101)" % why)
        return out
    m.receive = hooked
    return done


def _frame_at_established(m, did):
    """O is given one control frame in the instant a restricted session becomes Established at it."""
    orig = m._established
    given = []

    def hooked(sess, used, now):
        out = orig(sess, used, now)
        if sess.kind == "restricted" and not given:
            given.append(now)
            s = m.control_session()
            did.append([now, "%s is given a GET_HELD: it goes on %s" % (m.name, s.local_index.hex() if s else None)])
            HG_GIVEN.append(HG.given(now, m.name, FRAME, b"", "the restricted session Established at it", case="N101 (b)"))
            out = list(out) + [(s, FRAME, b"")]
        return out
    m._established = hooked


HG_GIVEN = []


def run(case):
    did = []
    if case == "d":
        sim = Sim()
        start_v1(sim)
        sim.run(0.0)                                   # V1, V8 and V2 at t = 0
        A = sim.A
        B = reimage(sim, "B")                          # R lost its pair keys and its sessions
        sim.lose = lambda t, frm, d: frm == "A" and d.startswith("INIT")
        sim.at(0.0, "B", lambda t: B.start_hs(t, "by hand"))
        sim.run(END[case])
        return sim, did
    sim = Sim()
    A, B = sim.A, sim.B
    sim.at(0.0, "B", lambda t: B.start_hs(t, "by hand"))
    if case == "a":
        did.append(["restart", _restart_after(A, T_CONF, "after its ACK: the handshake completed at it")])
        _ip_each_second(sim, "B", 1, int(END[case]))
    else:
        did.append(["restart", _restart_after(B, T_RESP, "after its CONF")])
        if case == "b":
            _frame_at_established(A, did)
        _ip_each_second(sim, "A", 1, int(END[case]))
    sim.run(END[case])
    return sim, did


def facts(sim):
    """The instants the row's results name, from the run."""
    out = OrderedDict()
    for m in (sim.A, sim.B):
        out["%s (%s): handshakes (t, handshake, why)" % (m.name, m.role)] = hs_starts(m)
        out["%s (%s): erasures (t, what)" % (m.name, m.role)] = [
            [round(t, 3), w] for t, w in m.fired if "erased" in w]
    out["pair-key frames (t, from, what, lost)"] = [
        [round(e["t"], 3), e["from"], e["what"], e["lost"]] + (["dropped: " + e["dropped at the receiver"]]
                                                                if "dropped at the receiver" in e else [])
        for e in sim.trace if e["what"].split(" ")[0] in ("PK1", "PK2", "PK3", "PK_ACK", "PK_PING", "PK_REQ")]
    out["empty packets (t, from)"] = [[round(e["t"], 3), e["from"]] for e in sim.trace if e["what"] == "keepalive"]
    out["sessions at the end"] = OrderedDict(
        (m.name, [[s.local_index.hex(), s.kind, getattr(s, "role", None), s.established_at, s.erased]
                  for s in sorted(m.sessions.values(), key=lambda s: s.est_order)
                  if getattr(s, "established_at", None) is not None]) for m in (sim.A, sim.B))
    out["keys at the end equal"] = sim.A.store.current == sim.B.store.current and sim.A.store.current is not None
    return out


def erased_by(m, what):
    return [round(t, 3) for t, w in m.fired if w.startswith(what)]


RUN = "DEAD_AFTER: restricted session"


def check(case, sim):
    A, B = sim.A, sim.B
    assert A.role == "O" and B.role == "R"
    pk = [(round(e["t"], 3), e["from"], e["what"], "dropped at the receiver" in e) for e in sim.trace
          if e["what"] in ("PK1", "PK2", "PK3", "PK_ACK", "PK_PING")]
    starts = lambda m: [(t, r) for t, _k, r in hs_starts(m)]
    assert not erased_by(A, "REJECT_AFTER") and not erased_by(B, "REJECT_AFTER")
    if case == "a":
        # R's PK1 at 0 s and again at 0.5, 1.5, 3.5 and 7.5 s; nothing answers; R erases at 15 s and starts nothing then
        assert [p for p in pk if p[0] < 16.0] == [(t, "B", "PK1", True) for t in (0.0, 0.5, 1.5, 3.5, 7.5)], pk
        assert erased_by(B, RUN) == [15.0] and not erased_by(A, RUN), (B.fired, A.fired)
        assert starts(B) == [(0.0, "by hand"), (16.0, "something to send, no session"), (16.0, "§8.5")], starts(B)
        assert not starts(A)
        m, at = B, 16.0
    elif case in ("b", "c"):
        assert [e["t"] for e in sim.trace if e["what"] == "ACK" and "dropped at the receiver" in e] == [0.0]
        if case == "b":
            # O's frame of 0 s is its first packet that nothing answers: O erases at 15 s
            frames = [(e["t"], e["from"]) for e in sim.trace if e["what"] == "0x25"]
            assert frames == [(0.0, "A")], frames
            assert erased_by(A, RUN) == [15.0] and not erased_by(A, "RESTRICTED_AFTER"), A.fired
            at = 16.0
        else:
            # O sends nothing non-empty on the session: no 15 s run; RESTRICTED_AFTER erases it at 45 s
            assert not [e for e in sim.trace if e["from"] == "A" and e["t"] < 46.0 and e["what"] not in ("RESP", "ACK")], \
                [e["what"] for e in sim.trace if e["from"] == "A"]
            assert erased_by(A, "RESTRICTED_AFTER") == [45.0] and not erased_by(A, RUN), A.fired
            at = 46.0
        assert not erased_by(B, RUN)
        assert starts(A) == [(at, "something to send, no session"), (at, "§8.5")], starts(A)
        assert starts(B) == [(0.0, "by hand")], starts(B)
        m = A
    else:
        # O's PK_PING on its normal session; it ignores R's PK1s until its normal session is dead (15 s)
        assert [p for p in pk if p[0] < 15.5] == [(0.0, "B", "PK1", False), (0.0, "A", "PK2", False), (0.0, "B", "PK3", False),
                                                  (0.0, "A", "PK_ACK", False), (0.0, "A", "PK_PING", True)] + \
            [(t, "B", "PK1", False) for t in (0.0, 0.5, 1.5, 3.5, 7.5)], pk
        assert A.pk.ignored == 5, A.pk.ignored
        ka = [(e["t"], e["from"]) for e in sim.trace if e["what"] == "keepalive"]
        assert ka == [(10.0, "A")], ka                 # the empty packet that ends R's 15 s
        assert erased_by(A, "DEAD_AFTER on") == [15.0], A.fired
        assert not erased_by(B, RUN) and not erased_by(A, RUN), (B.fired, A.fired)
        assert [p for p in pk if p[0] >= 15.5] == [(15.5, "B", "PK1", False), (15.5, "A", "PK2", False),
                                                   (15.5, "B", "PK3", False), (15.5, "A", "PK_ACK", False)], pk
        assert starts(B) == [(0.0, "by hand"), (15.5, "§8.5")], starts(B)
        m, at = B, 15.5
    # the exchange commits and the handshake naming the new key is normal
    assert A.store.current == B.store.current and A.store.current is not None
    assert m.current is not None and m.current.kind == "normal" and m.current.established_at == at, m.current
    assert A.current.th == B.current.th
    assert not erased_by(A, "RESTRICTED_AFTER") or case == "c"


REQUIRED = OrderedDict([
    ("(a)", "R's PK1 goes at 0 s and again at 0.5, 1.5, 3.5 and 7.5 s, and nothing answers. At 15 s R erases the session "
            "(DEAD_AFTER on its only session with O, §8.5): the exchange is abandoned and the trigger stays (§8.4). Nothing "
            "starts a handshake at that instant. R's packet at 16 s finds no session and starts one, which O answers "
            "restricted; the exchange commits on it, and R's handshake naming the new key follows and is normal"),
    ("(b)", "O's frame of 0 s is its first packet that nothing answers: at 15 s O erases the session. Its packet at 16 s "
            "starts a handshake; that session is a trigger at R, the exchange commits, and O's handshake naming the new key "
            "follows and is normal"),
    ("(c)", "O sends nothing non-empty on the session (its ACK is empty), so no 15 s run: the session is erased at 45 s "
            "(RESTRICTED_AFTER), and O's packet at 46 s starts the handshake; from there as (b)"),
    ("(d)", "O sends a PK_PING on its normal session when the restricted one becomes Established (§8.5), and ignores R's "
            "PK1 of 0, 0.5, 1.5, 3.5 and 7.5 s (§8.4). At 10 s O sends one empty packet on the restricted session "
            "(KEEPALIVE_AFTER, from the PK1 of 0 s). It ends R's 15 s, and R does not erase. At 15 s O's normal session is "
            "dead; R's PK1 of 15.5 s is taken, the exchange commits, and R's handshake naming the new key follows and is "
            "normal"),
    ("ends", "(a) and (b) end at 17 s, (c) at 47 s, (d) at 16 s")])

OBSERVED = OrderedDict([
    ("(a)", "handshake 1 (B's, by hand) completed restricted at 0 s; A restarted after its ACK. B's PK1 of 0, 0.5, 1.5, 3.5 "
            "and 7.5 s each reached A's new process and was dropped there (no session for its index). At 15 s B erased the "
            "session (DEAD_AFTER on its only session with A: nothing answered its PK1 of 0 s), abandoning exchange 1 with "
            "its trigger pending, and started nothing; its packets of 1 to 15 s had started nothing (a session existed). "
            "Its packet of 16 s started handshake 2, restricted; exchange 2 committed on it, and B's handshake 3, naming the "
            "new key, was normal at 16 s"),
    ("(b)", "B restarted after its CONF; A's session became Established: A sent its ACK and, in that instant, the GET_HELD "
            "on the session; B's new process dropped both (no session for the index). Nothing answered: at 15 s A erased the session (DEAD_AFTER on "
            "its only session with B, 15 s from the frame of 0 s); its packet of 15 s had still found it. A's packet of "
            "16 s started handshake 2, restricted; at B it was a trigger (B's restart), exchange 1 committed, and A's "
            "handshake 3, naming the new key, was normal at 16 s"),
    ("(c)", "as (b) to the ACK; A sent nothing non-empty on the session, so no 15 s run; RESTRICTED_AFTER erased it at 45 s "
            "and A's packet of 46 s started handshake 2; from there as (b), the normal session at 46 s"),
    ("(d)", "V1, V8 and V2 ran at 0 s (handshakes 1 and 2, exchange 1); B was reimaged. B's handshake 3 (by hand) completed "
            "restricted; A sent a PK_PING on V2's session (dropped at B: no session) and ignored B's PK1 of 0, 0.5, 1.5, 3.5 "
            "and 7.5 s (V2's session counted). At 10 s A sent one keepalive on the restricted session, which ended B's run. "
            "At 15 s DEAD_AFTER fired on V2's session at A; its handshake 4's INIT was lost. B's PK1 of 15.5 s was taken, "
            "exchange 2 committed, and B's handshake 5, naming the new key, was normal at 15.5 s (A's handshake 4, in "
            "AwaitResp, was abandoned at the CONF of B's handshake 5: A's peer_id is the greater, §5)")])


def n101():
    out = OrderedDict([
        ("id", "N101"),
        ("rows", "N101 (K5P draft 103; §8.5, §5 DEAD_AFTER: a restricted only-session is erased 15 s after a packet sent "
                 "on it that nothing answered)"),
        ("input", " ".join(__doc__.split("\n\n", 1)[1].split())),
        ("readings", ["R's handshake at t = 0 is started by hand (§10), as N94's: so it is not held by the back-off and "
                      "counts no give-up (§9.1)",
                      "(a) and (b): the restart is K5P §10's new process (bk 5C..., rk 5B..., biscuit_no from 1); the "
                      "handshake that completes at the restarting end gets its answer (O's ACK, R's CONF) out first",
                      "(d): the pair's history is V1, V8 and V2 at t = 0, so R's handshake is handshake 3 and its exchange "
                      "exchange 2 in §10's pattern; O's DEAD_AFTER handshake (4) is the INIT that is lost"]),
        ("required", REQUIRED)])
    HG_GIVEN[:] = []
    for case in ("a", "b", "c", "d"):
        sim, did = run(case)
        check(case, sim)
        part = OrderedDict([("observed", OBSERVED["(%s)" % case]), ("what was given", did[1:]), ("facts", facts(sim))])
        if case == "b":
            part[HG.KEY] = list(HG_GIVEN)
        part.update(summary(sim))
        out["N101 (%s)" % case] = part
    return out


SETS = [("n101-restricted-only-session", n101)]
