"""K5P drafts 64 and 67: rows N65 (a replaced join session) and N66 (no join handshake after J_DONE), on the clock of §10.

A is the joiner (it holds §10's join line), B the hub holding the invite; every packet is delivered at the instant it is
sent. Join frames are opaque control frames here (K5P looks at their ctype only, §4.9); their bodies are the record's."""

from collections import OrderedDict

from . import clock as CK
from . import fixtures as F
from . import handgiven as HG
from .control import split
from .handshake import join_keys
from .responder import Invite
from .wire import Drop

J_HELLO, J_NONCE, J_DONE, GET_ENTRIES = 0x20, 0x21, 0x23, 0x11


def join_sim():
    sim = CK.Sim()
    A, B = sim.A, sim.B
    invite_id, join_psk = join_keys(F.network_id, F.join_code)
    B.resp.is_hub = True
    B.resp.invites[invite_id] = Invite(invite_id, join_psk)
    A.join_code = F.join_code
    sim.at(0.0, "A", lambda t: A.start_hs(t, "by hand (a join)"))
    return sim, A, B


def joins(m):
    return sorted((s for s in m.sessions.values() if s.kind == "join"), key=lambda s: s.established_at)


def send(m, ctype, body, which="newest"):
    """A join frame given to machine m at the instant: on its newest join session (each end's choice, draft 64), or on
    the first or the second it made when the record says so. With no live session there, or a frame the session does not
    carry, nothing is sent (the line says why)."""
    def go(t):
        if which == "newest":
            s = m.join_session()
        else:
            ss = joins(m)
            s = ss[{"first": 0, "second": 1}[which]] if len(ss) > {"first": 0, "second": 1}[which] else None
            s = s if s is not None and not s.erased else None
        if s is None:
            m.log("t=%g" % t, "a join frame 0x%02x not sent: no join session (§4.9)" % ctype)
            return []
        try:
            return m._send([(s, ctype, body)], t)
        except Drop as d:
            m.log("t=%g" % t, "a join frame 0x%02x not sent on %s: %s (counted)" % (ctype, s.local_index.hex(), d.step))
            return []
    return go


ON = {"newest": "the sender's newest join session (each end's choice, draft 64)",
      "first": "the first join session the sender made", "second": "the second join session the sender made"}


def give(sim, log, t, m, ctype, body, which="newest", **extra):
    """A join frame given to machine m by hand at t (send), listed in the record's input (log) with its body."""
    log.append(HG.given(t, m.name, ctype, body, ON[which], **extra))
    sim.at(t, m.name, send(m, ctype, body, which))


def inits(sim, name):
    return [e["t"] for e in sim.trace if e["from"] == name and e["what"].startswith("INIT")]


def label(ctype):
    return "0x%02x" % ctype            # the clocked machine names a frame that is not a pair-key frame by its ctype


def where(sim, frm, t, ctype):
    """(the receiver's index the packet carries, how the receiver dropped it or None) for each such frame sent."""
    return [(e["packet"][4:8].hex(), e.get("dropped at the receiver")) for e in sim.trace
            if e["from"] == frm and e["t"] == t and e["what"] == label(ctype)]


def erased_at(m, s):
    hit = [t for t, w in m.fired if s.local_index.hex() in w and ("erased" in w or "REJECT_AFTER" in w)]
    return hit[0] if hit else None


def n65():
    sim, A, B = join_sim()
    hand = []
    for t in (30.0, 60.0, 90.0):
        give(sim, hand, t, A, J_HELLO, b"hello")
    give(sim, hand, 125.0, B, J_NONCE, b"nonce-1", which="first")
    give(sim, hand, 129.0, B, J_NONCE, b"nonce-2", which="first")
    give(sim, hand, 150.0, B, J_NONCE, b"nonce-3")
    probe = {}

    def renewable(t):
        # §5 (draft 64): REKEY_AFTER is for the joiner's newest join session only: none for the first once replaced
        probe["t"] = t
        probe["REKEY_AFTER applies"] = A._rekeyable(joins(A)[0])
        return []
    sim.at(130.0, "A", renewable)
    sim.run(170.0)
    assert len(joins(A)) == 2 and len(joins(B)) == 2, (joins(A), joins(B))
    a1, a2 = joins(A)
    b1, b2 = joins(B)
    ka = [t for t, w in A.fired if w == "KEEPALIVE_AFTER on %s" % a1.local_index.hex()]
    ka_fate = [(e["t"], e.get("dropped at the receiver")) for e in sim.trace
               if e["from"] == "A" and e["t"] in ka and e["packet"][4:8] == a1.remote_index]
    out = OrderedDict([
        ("joiner's handshakes at", inits(sim, "A")), ("hub's handshakes", inits(sim, "B")),
        ("the joiner's timers that fired (t, what)", [[t, w] for t, w in A.fired if "REKEY" in w]),
        ("joiner's sessions", [a1.local_index.hex(), a2.local_index.hex()]),
        ("the first session became previous at (joiner, hub)", [a1.prev_at, b1.prev_at]),
        ("J_NONCE at 125 s, on (receiver index, dropped)", where(sim, "B", 125.0, J_NONCE)),
        ("J_NONCE at 129 s, on (receiver index, dropped)", where(sim, "B", 129.0, J_NONCE)),
        ("REKEY_AFTER applies to the joiner's first session (at 130 s)", probe["REKEY_AFTER applies"]),
        ("the first session erased at the hub at", erased_at(B, b1)),
        ("the joiner's keepalive on the first session at", ka),
        ("that keepalive at the hub (t, dropped)", ka_fate),
        ("the hub's count of packets for no session (t, index)", [(t, i.hex()) for t, i in B.no_session_drops]),
        ("the first session erased at the joiner at", erased_at(A, a1)),
        ("J_NONCE at 150 s, on", where(sim, "B", 150.0, J_NONCE)),
    ])
    # K5P draft 90 (L847): the joiner renews at 120 s with nothing to send (§5: a join session is a session with a hub)
    assert out["joiner's handshakes at"] == [0.0, 120.0] and out["hub's handshakes"] == [], out
    assert [f[0] for f in out["the joiner's timers that fired (t, what)"]] == [120.0], out
    assert out["the first session became previous at (joiner, hub)"] == [120.0, 120.0], out
    assert out["J_NONCE at 125 s, on (receiver index, dropped)"] == [(b1.remote_index.hex(), None)], out
    assert out["J_NONCE at 129 s, on (receiver index, dropped)"] == [(b1.remote_index.hex(), None)], out
    assert out["REKEY_AFTER applies to the joiner's first session (at 130 s)"] is False, out
    # §4.9 (draft 67): each end keeps the previous one by its own KEEP_PREVIOUS. At the hub nothing authenticated on
    # it after 120 s (what the hub sent does not count): gone at 130 s. At the joiner the frame of 129 s did: 139 s
    assert out["the first session erased at the hub at"] == 130.0, out
    assert ka == [135.0], out
    assert len(ka_fate) == 1 and ka_fate[0][1] is not None and ka_fate[0][1].split(" ")[0] in ("4.5/no-session", "9.3"), out
    assert out["the hub's count of packets for no session (t, index)"] == [(135.0, b1.local_index.hex())], out
    assert out["the first session erased at the joiner at"] == 139.0, out
    assert out["J_NONCE at 150 s, on"] == [(b2.remote_index.hex(), None)], out       # each end sends on the newest
    return OrderedDict([("id", "N65"), ("rows", "N65 (K5P drafts 64, 67 and 90; §4.9, §5: a replaced join session is a "
                                                "previous session, kept by each end's own KEEP_PREVIOUS)"),
                        ("input", "on the clock, every packet delivered at once: A, holding §10's join line, makes a join "
                                  "session with hub B at 0 s; A sends J_HELLO at 30, 60 and 90 s; B is made to send J_NONCE "
                                  "on the FIRST join session at 125 and 129 s, and one on its own choice of session at 150 s"),
                        (HG.KEY, hand),
                        ("required", "the joiner starts a join handshake at 120 s, with nothing to send (§5: a join session "
                                     "is a session with a hub), and a second join session is Established; the first is "
                                     "previous at each end from 120 s. The J_NONCE at 125 and 129 s are accepted on it at the "
                                     "joiner, which sends the empty packet it owes there at 135 s and starts no handshake for "
                                     "it, and erases it at 139 s (10 s after the frame of 129 s). The hub's end of the first "
                                     "session is erased at 130 s (nothing authenticated on it there after 120 s; what the hub "
                                     "itself sent does not count), so the empty packet of 135 s finds no session at the hub "
                                     "and is dropped and counted. The J_NONCE at 150 s goes on the second session. The hub "
                                     "starts no handshake at all"),
                        ("observed", out), ("trace", sim.trace),
                        ("events", OrderedDict([("A", A.events), ("B", B.events)]))])


INJECTED, INJECTED_NO = b"injected", 50       # N66 (b)'s frame forced onto the first session at 127 s


def n66():
    out = OrderedDict()
    hand = []
    # (a)
    sim, A, B = join_sim()
    give(sim, hand, 100.0, B, J_DONE, b"done", case="(a)")
    for k in range(9):
        give(sim, hand, 101.0 + 10 * k, A, GET_ENTRIES, b"get", case="(a)")
    sim.run(200.0)
    assert len(joins(A)) == 1, joins(A)
    (a1,) = joins(A)
    carried = [e["t"] for e in sim.trace if e["from"] == "A" and e["what"] == label(GET_ENTRIES)
               and "dropped at the receiver" not in e]
    out["(a)"] = OrderedDict([("joiner's handshakes at", inits(sim, "A")), ("GET_ENTRIES carried at", carried),
                              ("the session erased at the joiner at", erased_at(A, a1)),
                              ("at 181 s", [e for e in A.events if e.startswith("t=181 ")])])
    assert out["(a)"]["joiner's handshakes at"] == [0.0] and carried == [101.0 + 10 * k for k in range(8)], out
    assert out["(a)"]["the session erased at the joiner at"] == 180.0
    assert any("not sent: no join session" in e for e in out["(a)"]["at 181 s"]), out
    # (b)
    sim, A, B = join_sim()
    give(sim, hand, 125.0, B, J_DONE, b"done", case="(b)")
    give(sim, hand, 126.0, A, GET_ENTRIES, b"get-2", which="second", case="(b)")
    give(sim, hand, 126.0, A, GET_ENTRIES, b"get-1", which="first", case="(b)")
    holder = {}

    def inject(t):
        s = joins(A)[0]
        from .control import split
        holder["pkt"] = s.seal(split(GET_ENTRIES, INJECTED_NO, INJECTED)[0], lane=0, now=t, policy=False)
        return [("GET_ENTRIES (injected on the first session)", holder["pkt"])]
    sim.at(127.0, "A", inject)
    hand.append(HG.given(127.0, "A", GET_ENTRIES, INJECTED, "the first join session, sealed under it with no sender's check "
                         "(injected)", case="(b)", msg_no=INJECTED_NO,
                         frame=split(GET_ENTRIES, INJECTED_NO, INJECTED)[0]))
    give(sim, hand, 245.0, A, GET_ENTRIES, b"get-3", case="(b)")
    sim.run(250.0)
    assert len(joins(A)) == 2 and len(joins(B)) == 2, (joins(A), joins(B))
    a1, a2 = joins(A)
    b1, b2 = joins(B)
    done_on = where(sim, "B", 125.0, J_DONE)
    inj = [e.get("dropped at the receiver") for e in sim.trace if e["what"].startswith("GET_ENTRIES (injected")]
    carried = [(e["t"], e["packet"][4:8].hex()) for e in sim.trace if e["from"] == "A" and e["what"] == label(GET_ENTRIES)
               and "dropped at the receiver" not in e]
    out["(b)"] = OrderedDict([("joiner's handshakes at", inits(sim, "A")), ("J_DONE on", done_on),
                              ("GET_ENTRIES carried (t, receiver index)", carried),
                              ("the one on the first session at the joiner", [e for e in A.events if "0x11 not sent on" in e]),
                              ("the injected one at the hub", inj),
                              ("counted at the joiner's first session", list(a1.counted_drops))])
    # K5P draft 90 (L848): no J_DONE at 100 s, so the joiner renews its join session at 120 s with nothing to send
    assert out["(b)"]["joiner's handshakes at"] == [0.0, 120.0], out
    assert done_on == [(b2.remote_index.hex(), None)], out
    assert (126.0, b2.local_index.hex()) in carried and all(ix != b1.local_index.hex() for _t, ix in carried), out
    assert out["(b)"]["the one on the first session at the joiner"] and a1.counted_drops, out
    assert inj and inj[0] and inj[0].startswith("4.9/ctype"), out
    assert (245.0, b2.local_index.hex()) in carried
    return OrderedDict([("id", "N66"), ("rows", "N66 (K5P drafts 64 and 90; §4.9: no join handshake after J_DONE)"),
                        ("input", "on the clock. (a) A join session is made at 0 s; the hub sends J_DONE on it at 100 s; "
                                  "the joiner sends a GET_ENTRIES every 10 s from 101 s to 181 s. (b) As (a), but the "
                                  "hub sends no J_DONE at 100 s: the joiner renews its join session at 120 s, with nothing to "
                                  "send (§5), which makes a second join session first, and the hub sends J_DONE at 125 s; at 126 s the joiner sends a GET_ENTRIES on each of its two sessions; at 127 s one is "
                                  "injected on the first (sealed under it, as the joiner's own refused one would be); at 245 s "
                                  "the joiner sends one more (the second session 125 s old)"),
                        (HG.KEY, hand),
                        ("required", "(a) the joiner starts no handshake at 120 s or after, each GET_ENTRIES is carried on "
                                     "the one session until it is erased at 180 s, and the one given at 181 s is not sent (no "
                                     "join session). (b) the J_DONE goes on the second session; the GET_ENTRIES on the second "
                                     "is carried, the one on the first is dropped and counted at the joiner (not sent), and the "
                                     "injected one is dropped and counted at the hub; the joiner starts no handshake when the "
                                     "second session is 120 s old"),
                        ("observed", out)])


def set_n65_n66():
    return OrderedDict([("id", "N65, N66"), ("what", "K5P drafts 64 and 90: a replaced join session; no join handshake after J_DONE"),
                        ("records", [n65(), n66()])])


SETS = [("n65-n66-join-sessions", set_n65_n66)]
