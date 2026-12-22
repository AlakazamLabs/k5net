"""N57 (K5P draft 45): a session made before a suspension, at a hub, on the clock of §10.

B is a hub. From V1, V8 and V2 at t = 0 (A and B hold a pair key and V2's normal session), B learns
at 5 s that the member A is suspended (not removed): every session with A is erased there at once and
only the pair key is kept (§2). At 10 s A starts a handshake by hand naming the pair key; B answers it
with the door, a control-only session (§2's exception at a hub). On that session A sends a SUBMIT at
10.1 s and §10's IP packet at 10.2 s; B drops each and counts it.
"""

from collections import OrderedDict

from .control import split

from . import fixtures as F
from . import handgiven as HG
from . import vectors as V
from .clock import Sim, start_v1, summary, check_v8_bytes, check_v2_bytes

END = 11.0
SUBMIT = 0x17
SUBMIT_BODY = b"a SUBMIT stand-in: the door refuses it by its type, whatever its body"


def n57():
    sim = Sim()
    A, B = sim.A, sim.B
    I, R = V.identities()
    A.resp.roster = V.roster_of(I, R, hub=R)             # A's view: B is a hub
    B.resp.roster = V.roster_of(I, R, hub=R)
    B.resp.is_hub = True
    start_v1(sim)
    sim.at(5.0, "B", lambda t: B.peer_suspended(t))
    sim.at(10.0, "A", lambda t: A.start_hs(t, "by hand (N57)"))

    def a_submits(t):
        return A._send([(A.current, SUBMIT, SUBMIT_BODY)], t)

    def a_ip(t):
        return A._seal(A.current, F.ip_packet, t, "IP packet")
    sim.at(10.1, "A", a_submits)
    sim.at(10.2, "A", a_ip)
    sim.run(END)
    check_v8_bytes(sim)
    check_v2_bytes(sim)
    v2_at_b = next(x for x in B.sessions.values() if x.kind == "normal")
    door = [x for x in B.live() if x.kind == "control-only"]
    assert v2_at_b.erased and B.store.current is not None and B.store.current == A.store.current
    assert len(door) == 1 and not any(x.kind == "normal" for x in B.live()), [x.kind for x in B.live()]
    sub = [e for e in sim.trace if e["from"] == "A" and e["t"] == 10.1]
    ip = [e for e in sim.trace if e["from"] == "A" and e["t"] == 10.2]
    assert getattr(B, "door_drops", 0) == 1 and len(sub) == 1
    assert len(ip) == 1 and "6/limited" in ip[0].get("dropped at the receiver", ""), ip
    assert len(door[0].counted_drops) >= 1
    out = OrderedDict([
        ("id", "N57"),
        ("what", "B is a hub. After V1, V8 and V2 (t = 0), B learns at 5 s that the member A is suspended (not removed). At 10 s A "
                 "starts a handshake by hand naming the pair key; on the session it makes A sends a SUBMIT (ctype 0x17; its body a "
                 "stand-in, since the door refuses it by its type) at 10.1 s and §10's IP packet at 10.2 s. Run to t = %g s" % END),
        (HG.KEY, [HG.given(10.1, "A", SUBMIT, SUBMIT_BODY, "its session with B made at 10 s (the door at B)")]),
        ("required", "the normal session is erased at the hub the moment the suspension takes effect, and the pair key is kept; the "
                     "handshake is answered with a control-only session, the door, and the hub holds no normal session with that "
                     "member; the SUBMIT and the IP packet are each dropped and counted"),
        ("observed", "at 5 s B erased V2's normal session with A (%s) and kept the pair key (%s). A's handshake at 10 s named it; B's "
                     "admit said control-only (a suspended member, at a hub) and the session at B is control-only, the door (%s); B "
                     "holds no normal session with A. The SUBMIT at 10.1 s authenticated on the door and was dropped there by its "
                     "type (counted: %d). The IP packet at 10.2 s was dropped at %s (counted). A, not told of its suspension, "
                     "treats its new session as its current one"
                     % (v2_at_b.local_index.hex(), B.store.current[1].hex(), door[0].local_index.hex(), B.door_drops,
                        ip[0]["dropped at the receiver"])),
        ("door at B", OrderedDict([("index", door[0].local_index.hex()), ("kind", door[0].kind),
                                   ("frames dropped by type", B.door_drops),
                                   ("packets dropped and counted by the transport", len(door[0].counted_drops))]))])
    out.update(summary(sim))
    return out


def n57_frames():
    """N57's door, both ends (control §7 L482, §8.1's 0x27 row, row CN79b): as N57 to 10 s; then A learns at 10.1 s
    that it is suspended (as from the notice the hub sends on the door); A sends an ENTRY_PART (0x27 kind 1) at 10.2 s
    and a GET_ENTRIES (0x11) at 10.3 s; B sends a GET_PART (0x27 kind 0) at 10.4 s; and, to show what passes, A sends a
    GET_HELD (0x25) at 10.5 s and B a HEAD (0x10) at 10.6 s. Bodies are stand-ins of §8.1's lengths: the door decides
    by type and, for 0x27, by the kind byte."""
    sim = Sim()
    A, B = sim.A, sim.B
    I, R = V.identities()
    A.resp.roster = V.roster_of(I, R, hub=R)
    B.resp.roster = V.roster_of(I, R, hub=R)
    B.resp.is_hub = True
    start_v1(sim)
    sim.at(5.0, "B", lambda t: B.peer_suspended(t))
    sim.at(10.0, "A", lambda t: A.start_hs(t, "by hand (N57)"))
    sim.at(10.1, "A", lambda t: A.learns_suspended(t))
    door_b = lambda: next(x for x in B.live() if x.kind == "control-only")
    eid = bytes(32)
    sends = [(10.2, "A", 0x27, b"\x01" + eid + (0).to_bytes(4, "little") + b"\x00"),       # ENTRY_PART, kind 1
             (10.3, "A", 0x11, (0).to_bytes(8, "little") + (64).to_bytes(2, "little") + bytes(32)),   # GET_ENTRIES
             (10.4, "B", 0x27, b"\x00" + eid + (0).to_bytes(4, "little")),                  # GET_PART, kind 0
             (10.5, "A", 0x25, b""),                                                       # GET_HELD (passes)
             (10.6, "B", 0x10, bytes(8 + 32 + 32 + 8 + 8))]                                # HEAD (passes)
    refused = []

    def a_sends(tt, ct, body):
        """K5P draft 72: A's own end of the door refuses what the hub's end does not take (the ENTRY_PART). To test the
        hub's own check (CN79b), the frame is then put on the wire as a machine without that check would."""
        out = A._send([(A.current, ct, body)], tt)
        if out or ct == 0x11 or ct == 0x25:
            return out
        refused.append((tt, ct))
        n = A.msg_no.get(A.current.local_index, 0)
        A.msg_no[A.current.local_index] = n + 1
        return A._seal(A.current, split(ct, n, body)[0], tt, "0x%02x (refused at A, injected)" % ct)

    for t, who, ct, body in sends:
        if who == "A":
            sim.at(t, "A", lambda tt, ct=ct, body=body: a_sends(tt, ct, body))
        else:
            sim.at(t, "B", lambda tt, ct=ct, body=body: B._send([(door_b(), ct, body)], tt))
    sim.run(END)
    check_v8_bytes(sim)
    check_v2_bytes(sim)
    drops = lambda m: [e for e in m.events if "on the door" in e and "dropped" in e]
    taken = lambda m, ct: [e for e in m.events if ("got control frame 0x%02x" % ct) in e]
    assert [e.split()[0] for e in drops(B)] == ["t=10.2", "t=10.3"], drops(B)
    assert [e.split()[0] for e in drops(A)] == ["t=10.4"], drops(A)
    assert taken(B, 0x25) and taken(A, 0x10), (B.events[-6:], A.events[-6:])
    assert refused == [(10.2, 0x27)], refused                  # draft 72: the member's end refuses its ENTRY_PART
    out = OrderedDict([
        ("id", "N57 (the door's frames)"),
        ("what", "as N57 to 10 s (B a hub; A suspended at B from 5 s; A's handshake at 10 s answered with the door). At 10.1 s A "
                 "learns that it is suspended (as from the notice the hub sends on the door, control §7), so its session with B "
                 "is the door from its end too. A sends an ENTRY_PART (0x27, kind 1) at 10.2 s and a GET_ENTRIES (0x11) at 10.3 s; "
                 "B sends a GET_PART (0x27, kind 0) at 10.4 s; to show what passes, A sends a GET_HELD (0x25) at 10.5 s and B a "
                 "HEAD (0x10) at 10.6 s. Bodies are stand-ins of §8.1's lengths. Run to t = %g s" % END),
        (HG.KEY, [HG.given(t, who, ct, body, "A's session with B made at 10 s (the door at B)" if who == "A" else
                           "B's end of the door", note="refused at A by its own end of the door, then sealed on it by hand"
                           if (t, ct) in refused else "sent") for t, who, ct, body in sends]),
        ("required", "control §8.1's 0x27 row: at the suspended member's door, GET_PART from the suspended member, ENTRY_PART from "
                     "the hub; §7 L482 names what the hub accepts and sends there; CN79b: an ENTRY_PART sent by the suspended machine, "
                     "a GET_PART sent by the hub, and a GET_ENTRIES are each dropped. Each is dropped and counted"),
        ("observed", "at B (the hub) the ENTRY_PART (kind 1) and the GET_ENTRIES were each dropped on the door and counted (%d); at A "
                     "(the member) the hub's GET_PART (kind 0) was dropped and counted (%d). The GET_HELD was taken at B and the HEAD "
                     "at A. The checks read the reassembled frame: its type, and for 0x27 its first byte (kind)"
                     % (B.door_drops, A.door_drops)),
        ("refused at A by its own end of the door (K5P draft 72), then injected (t, ctype)",
         [[t, "0x%02x" % c] for t, c in refused]),
        ("dropped at B (the hub)", drops(B)), ("dropped at A (the member)", drops(A)),
        ("taken", taken(B, 0x25) + taken(A, 0x10))])
    out.update(summary(sim))
    return out


N5B_SENDS = [(0x1A, b"a veto stand-in: it proves itself by its signatures", "a veto (OBJECTION)"),
             (0x15, b"a notice stand-in: it proves itself by its signatures", "a suspension notice (SUSPENSION)"),
             (0x30, (1).to_bytes(4, "little") + bytes(4), "its candidate list (CAND, gen 1)"),
             (0x31, (1).to_bytes(4, "little"), "a CAND_ACK"),
             (0x11, (0).to_bytes(8, "little") + (64).to_bytes(2, "little") + bytes(32), "a GET_ENTRIES"),
             (SUBMIT, SUBMIT_BODY, "a SUBMIT"),
             (0x38, (1).to_bytes(4, "little") + bytes(16) + b"\x01" + bytes(3), "a relay request (RELAY_OPEN)")]


def n5b_door():
    """N5b (K5P draft 109): as N57 to 10 s, A not told of its suspension (its end is a normal session's). At 10.1 s A
    sends on its new session, one at a time 10 ms apart: a veto, a suspension notice, a CAND, a CAND_ACK, a GET_ENTRIES,
    a SUBMIT and a relay request (RELAY_OPEN), and at 10.2 s §10's IP packet. Bodies are stand-ins of their kinds: the
    door decides by type. B's paths machine is given the CAND it took as a list at its end of the door (paths §7.1)."""
    from . import pathsm as PM
    sim = Sim()
    A, B = sim.A, sim.B
    I, R = V.identities()
    A.resp.roster = V.roster_of(I, R, hub=R)
    B.resp.roster = V.roster_of(I, R, hub=R)
    B.resp.is_hub = True
    start_v1(sim)
    sim.at(5.0, "B", lambda t: B.peer_suspended(t))
    sim.at(10.0, "A", lambda t: A.start_hs(t, "by hand (N5b)"))
    at = [round(10.1 + 0.01 * i, 3) for i in range(len(N5B_SENDS))]
    for t, (ct, body, _w) in zip(at, N5B_SENDS):
        sim.at(t, "A", lambda tt, ct=ct, body=body: A._send([(A.current, ct, body)], tt))
    sim.at(10.2 if at[-1] < 10.2 else at[-1] + 0.01, "A", lambda t: A._seal(A.current, F.ip_packet, t, "IP packet"))
    sim.run(END)
    door = [x for x in B.live() if x.kind == "control-only"]
    assert len(door) == 1 and not any(x.kind == "normal" for x in B.live())
    taken = [int(e.split("got control frame 0x")[1][:2], 16) for e in B.events if "got control frame 0x" in e]
    dropped = [int(e.split("dropped control frame 0x")[1][:2], 16) for e in B.events
               if "dropped control frame 0x" in e and "on the door" in e]
    ip = [e for e in sim.trace if e["from"] == "A" and e["what"] == "IP packet"]
    hl = []
    h = PM.Machine("B", ["198.18.5.1"], log=hl)
    acked = h.on_cand(10.17, "A", "door", True, "door", 1, [], 1, door=True)
    names = {ct: w for ct, _b, w in N5B_SENDS}
    out = OrderedDict([
        ("id", "N5b (the door's frames, K5P draft 109)"),
        ("what", " ".join(n5b_door.__doc__.split())),
        (HG.KEY, [HG.given(t, "A", ct, body, "its session with B made at 10 s (the door at B)")
                  for t, (ct, body, _w) in zip(at, N5B_SENDS)]),
        ("required", "a control-only session; the first two accepted and passed on; the CAND accepted and acknowledged; "
                     "each of the others dropped and counted; it is sent the notice against it, HEAD, the answer to a "
                     "GET_HELD if it asks and the CAND_ACK, and nothing else"),
        ("the session at B", door[0].kind),
        ("taken at B (past the door)", [names[c] for c in taken]),
        ("dropped on the door and counted at B", [names[c] for c in dropped]),
        ("B's count of door drops", B.door_drops),
        ("the IP packet", ip[0].get("dropped at the receiver", "taken") + " (counted)" if ip else None),
        ("the CAND at B's paths machine (paths §7.1, the hub's end of the door)", acked),
        ("B's paths lines", hl),
        ("passed on", "the veto and the notice are the control plane's to pass on (control §7, node records); the K5P "
                      "machine delivers them"),
    ])
    assert [names[c] for c in taken] == [w for _c, _b, w in N5B_SENDS[:3]], out
    assert [names[c] for c in dropped] == [w for _c, _b, w in N5B_SENDS[3:]], out
    assert B.door_drops == 4 and ip and "6/limited" in ip[0].get("dropped at the receiver", ""), out
    assert acked == "applied" and any(" CAND_ACK 1 to A" in x for x in hl), out
    return out


SETS = [("n57-suspended-at-hub", lambda: OrderedDict([("id", "N57"), ("N57", n57()),
                                                      ("N57 (the door's frames)", n57_frames()),
                                                      ("N5b (the door's frames, K5P draft 109)", n5b_door())]))]
