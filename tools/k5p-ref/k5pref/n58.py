"""N58 (K5P draft 48): a responder that restarts while the initiator holds its cookie, on a path marked small, on the
clock of §10. The initiator keeps its cookie and its small_path mark per responder address (§4.6, §4.8), here B's one
address 198.18.0.2:40000.

(a) From V1, V8 and V2 at t = 0 (a normal session). At 10 s A is given a cookie from B (under B's rk, as B's reply to a
cookie request would carry it) and A's path to B is marked small. At 40 s B restarts: a new rk, no session (the pair key,
on disk, stays); the cookie A holds is then 30 s old. At 41 s A sends §10's IP packet, which nothing answers.
(b) A fresh pair, no session. B restarted before t = 0 (its rk is the new one); A holds a cookie from before the restart
(received at -30 s, 30 s old at t = 0) and its path to B is marked small. At 0 s A has something to send.
"""

from collections import OrderedDict

from . import fixtures as F
from .clock import Sim, start_v1, summary, check_v8_bytes, check_v2_bytes, fmt_addr
from .handshake import cookie_value
from .wire import rep

NEW_RK = F.restart_rk           # §10 (draft 49; draft 52 for every new process): the restarted B's rk
NEW_BK = F.restart_bk           # §10: the restarted B's bk
END_A, END_B = 60.0, 8.0


def _cookie_old():
    return cookie_value(F.rk, F.src[0], F.src[1])        # B's cookie for A's address under B's rk before the restart


def n58a():
    sim = Sim()
    start_v1(sim)
    A, B = sim.A, sim.B

    def give(t):
        A.cookies[B.addr] = (_cookie_old(), t)
        A.small[B.addr] = t
        A.log("t=%g" % t, "by hand: holds a cookie for %s (received now) and the path to it is marked small" % fmt_addr(B.addr))
        return []
    sim.at(10.0, "A", give)
    sim.at(40.0, "B", lambda t: (B.restart_responder(t, NEW_RK, NEW_BK), [])[1])
    sim.at(41.0, "A", lambda t: A.send_ip(t))
    sim.run(END_A)
    check_v8_bytes(sim)
    check_v2_bytes(sim)
    tr = [e for e in sim.trace if e["t"] >= 41.0]
    ip = tr[0]
    assert ip["what"] == "IP packet" and "dropped at the receiver" in ip, ip
    after = [e for e in tr if e["from"] == "A" and e["t"] > 41.0]
    assert after[0]["t"] == 56.0 and after[0]["what"].startswith("cookie request"), after[:2]
    assert not any("INIT fragment" in e["what"] for e in after if e["t"] == 56.0 and e is not after[0] and
                   sim.trace.index(e) < sim.trace.index(next(x for x in sim.trace if x["what"] == "cookie reply")))
    assert any(e["what"].startswith("INIT fragment 0/2, transmission 0") for e in after)
    assert any(s.kind == "normal" and s.established_at >= 56.0 for s in A.live()) and A.cookies[B.addr][1] == 56.0
    # §8.4: B (R) restarted since the key was made, so the first session after the restart refreshes
    pk = [e["what"] for e in sim.trace if e["t"] == 56.0 and e["what"] in ("PK1", "PK2", "PK3", "PK_ACK")]
    assert pk == ["PK1", "PK2", "PK3", "PK_ACK"], pk
    v2_key = sim.A.store.previous
    assert A.store.current == B.store.current and A.store.current != v2_key and v2_key is not None
    out = OrderedDict([
        ("id", "N58 (a)"),
        ("what", "from V1, V8 and V2 at t = 0 (a normal session); at 10 s A holds a cookie from B (B's rk then, K5P §10's rk) "
                 "and its path to B is marked small; at 40 s B restarts (a new rk, no session; the pair key stays), when A's "
                 "cookie is 30 s old; at 41 s A sends §10's IP packet. Run to t = %g s" % END_A),
        ("fixed inputs", OrderedDict([
            ("before the restart", "K5P §10's: B's bk 12..., rk 13..., cookie nonce 14...; handshakes 1 and 2 as V1 and V2"),
            ("B's restart at 40 s", "a new process (§10, draft 49): bk 5C... (its first_no 1: biscuit_no starts at 1 again), rk 5B..., no previous "
                                    "bk or rk, no last_used, budgets, filter or reassembly; the pair key (on disk) kept; the "
                                    "pair-key machine's state in memory new, and with it the key's age: §8.4's restart "
                                    "trigger is pending"),
            ("exchange 2 (B's restart trigger)", "§10's inputs for exchange k = 2"),
            ("handshake 3 (A's DEAD_AFTER attempt)", "§10's inputs for handshake k = 3 (e_i 53..., ML-KEM seed 73..., initiator "
                                                     "index 93939393, e_r 63..., encapsulation randomness 83..., responder index "
                                                     "a3a3a3a3)"),
            ("B's cookie nonce after the restart", "14..., K5P §10's (the vectors' one cookie nonce)")])),
        ("provisional", OrderedDict([
                                     ("A's cookie and mark at 10 s", "given by hand: the cookie B's rk gives A's address "
                                      "(%s), as a cookie reply would carry it" % _cookie_old().hex())])),
        ("required", "15 s after that packet (DEAD_AFTER) the initiator forgets the cookie and sends a cookie request and no "
                     "fragment; the cookie reply; the INIT as fragments under the new cookie; the RESP; the session; and (§8.4: "
                     "the refresher restarted since the key was made) the exchange that follows it"),
        ("observed", "B dropped the IP packet at 41 s (no session). At 56 s A's DEAD_AFTER fired: A forgot the cookie for %s and "
                     "sent a cookie request and nothing else (the path is marked small, no cookie held). B's cookie reply, under "
                     "its new rk; A stored it and sent the INIT as two fragments; B joined them and answered with the RESP in "
                     "fragments; A sent CONF; B's ACK; a normal session at 56 s, named by V8's pair key. B is the pair's "
                     "refresher (R) and has restarted since that key was made, so the session is followed at once by an "
                     "exchange (§8.4's restart trigger: ages aren't saved): PK1, PK2, PK3, PK_ACK, with §10's inputs for "
                     "exchange k = 2. Both end on a new pair key (%s), V8's key previous" % (fmt_addr(B.addr), A.store.current[1].hex())),
        ("A's cookie for B at the end", OrderedDict([("cookie", A.cookies[B.addr][0].hex()), ("received at", A.cookies[B.addr][1]),
                                                     ("= MAC(new rk, A's address)",
                                                      A.cookies[B.addr][0] == cookie_value(NEW_RK, F.src[0], F.src[1]))]))])
    out.update(summary(sim))
    return out


def n58b():
    sim = Sim()
    A, B = sim.A, sim.B
    B.restart_responder(0.0, NEW_RK, NEW_BK)            # B restarted before t = 0: its process is the new one
    A.cookies[B.addr] = (_cookie_old(), -30.0)
    A.small[B.addr] = -30.0
    A.log("t=0", "holds a cookie for %s received at t=-30 (before B restarted) and the path to it is marked small"
          % fmt_addr(B.addr))
    sim.at(0.0, "A", lambda t: A.send_ip(t))
    sim.run(END_B)
    frags = [e for e in sim.trace if e["from"] == "A" and e["what"].startswith("INIT fragment") and e["t"] < 5.0]
    assert sorted({e["t"] for e in frags}) == [0.0, 1.0, 3.0], frags
    assert all("4.8/2" in e.get("dropped at the receiver", "") for e in frags), frags
    assert not any(e["from"] == "B" and e["t"] < 5.0 for e in sim.trace)
    creq = next((e for e in sim.trace if e["from"] == "A" and e["what"].startswith("cookie request")), None)
    assert creq is not None and creq["t"] == 6.0, "no cookie request after the give-up"
    assert any(s.established_at >= 6.0 for s in A.live())
    out = OrderedDict([
        ("id", "N58 (b)"),
        ("what", "no session. B restarted before t = 0 (its rk is the new one); A holds a cookie from B's rk before the restart, "
                 "received at -30 s (30 s old at t = 0), and its path to B is marked small. At 0 s A is given §10's IP packet "
                 "(something to send, no session: a standing want). Run to t = %g s" % END_B),
        ("fixed inputs", OrderedDict([
            ("B", "the process after its restart (§10, draft 49): bk 5C... (biscuit_no from 1), rk 5B..., cookie nonce 14... (K5P §10's)"),
            ("A's old cookie", "%s = MAC(13..., A's address): K5P §10's rk, B's before the restart" % _cookie_old().hex()),
            ("handshakes", "§10's inputs for handshakes k = 1 (the attempt given up), 2 (the next one) and 3 (§8.5's), the "
                           "exchange's for k = 1")])),
        ("required", "the INIT as fragments under the old cookie at 0 s, 1 s and 3 s, each dropped by the responder with no "
                     "answer; the give-up at 5 s, where the cookie is forgotten; the next attempt, when the back-off's wait ends, "
                     "is a cookie request, and the handshake completes"),
        ("observed", "A sent the INIT as fragments under the old cookie at 0 s (two, transmission 0), 1 s (two, transmission 1) "
                     "and 3 s (four, transmission 2); B dropped each at §4.8 step 2 (its fmac verifies under no cookie of B's rk) "
                     "and sent nothing. At 5 s the give-up: A forgot the cookie; the back-off's wait (1 s). At 6 s the standing "
                     "want started the next attempt: a cookie request and nothing else; B's cookie reply; the INIT as fragments "
                     "under the new cookie; the RESP in fragments; CONF; ACK. The session is restricted (A names no pair key: "
                     "a fresh pair), so §8.5's exchange follows")])
    out.update(summary(sim))
    return out


SETS = [("n58-cookie-after-restart", lambda: OrderedDict([("id", "N58"), ("N58 (a)", n58a()), ("N58 (b)", n58b())]))]
