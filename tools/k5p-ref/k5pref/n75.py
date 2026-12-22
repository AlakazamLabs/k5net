"""K5P drafts 72 and 76: row N75: the member's end of the door (§2), on the clock of §10.

Hub B and member A (M) hold a pair key (V1, V8 and V2 at 0 s); at 5 s M learns that a suspension against it is in force
(in (a) the hub suspends it at that instant too; in (b) the hub does not, the suspension having ended there); M
handshakes at 10 s, and still holds its normal session of 0 s (which the hub of (a) erased at 5 s). At 11 s M is given
GET_ENTRIES, GET_HELD and (K5P draft 109) a CAND to send, and K5P draft 76's §5 picks the session (the later of the
current normal session and the control-only one: the session made at 10 s); at 12 s the hub sends ENTRY, HEAD and a
CAND_ACK on its end of it, and in (b) HEARTBEAT, PK_REQ and a CAND (which no hub sends) too. Frame bodies are stand-ins
(the K5P machine reads none of them; the CAND is gen 1 with no record, the CAND_ACK gen 1); every packet takes 1 ms."""

from collections import OrderedDict

from . import clock as CK
from . import stated as ST
from .wire import rep
from . import handgiven as HG
from . import pairkey as PKM
from . import scenarios as SC
from . import vectors as V

LAT = 0.001
ENTRY, HEARTBEAT, GET_HELD, CAND, CAND_ACK = 0x12, 0x13, 0x25, 0x30, 0x31
CAND_BODY, CAND_ACK_BODY = (1).to_bytes(4, "little") + bytes(4), (1).to_bytes(4, "little")    # paths §7.1: gen 1, n 0
M_FRAMES = [(SC.GET_ENTRIES, b"\0" * 42), (GET_HELD, b""), (CAND, CAND_BODY)]   # M at 11 s, on the session §5 picks


def hub_frames(hub_suspends):
    """The hub's frames at 12 s, on its end of the session made at 10 s."""
    frames = [(ENTRY, b"entry"), (SC.HEAD, SC.head_body(rep(0x48, 32))), (CAND_ACK, CAND_ACK_BODY)]
    if not hub_suspends:
        frames += [(HEARTBEAT, b"beat"), (PKM.PK_REQ, b""), (CAND, CAND_BODY)]
    return frames


def hand():
    out = []
    for case, hs in (("(a)", True), ("(b)", False)):
        out += [HG.given(11.0, "A (M)", c, b, "the session K5P draft 76's §5 picks", case=case) for c, b in M_FRAMES]
        out += [HG.given(12.0, "B (the hub)", c, b, "the hub's end of the session made at 10 s", case=case)
                for c, b in hub_frames(hs)]
    return out


def run(hub_suspends):
    sim = CK.Sim(latency=LAT)
    A, B = sim.A, sim.B
    I, R = V.identities()
    A.resp.roster = V.roster_of(I, R, hub=R)
    B.resp.roster = V.roster_of(I, R, hub=R)
    B.resp.is_hub = True
    CK.start_v1(sim)
    if hub_suspends:
        sim.at(5.0, "B", lambda t: B.peer_suspended(t))
    sim.at(5.0, "A", lambda t: A.learns_suspended(t))
    sim.at(10.0, "A", lambda t: A.start_hs(t, "by hand (N75)"))
    made = {}

    def newest(m):
        s = max((x for x in m.live() if x.established_at >= 10.0), key=lambda x: x.established_at)
        made[m.name] = s
        return s

    def at11(t):
        newest(A)
        made["M's sessions with the hub at 11 s"] = [
            [s.local_index.hex(), s.kind, round(s.established_at, 3)] for s in sorted(A.live(), key=lambda s: s.established_at)]
        made["M's frames went on"] = A.control_session().local_index.hex()
        return A.send_control(M_FRAMES, t)     # K5P draft 76, §5
    sim.at(11.0, "A", at11)
    frames = hub_frames(hub_suspends)
    sim.at(12.0, "B", lambda t: B._send([(newest(B), c, b) for c, b in frames], t))
    sim.run(15.0)
    names = {SC.GET_ENTRIES: "GET_ENTRIES", GET_HELD: "GET_HELD", ENTRY: "ENTRY", SC.HEAD: "HEAD", HEARTBEAT: "HEARTBEAT",
             PKM.PK_REQ: "PK_REQ", CAND: "CAND", CAND_ACK: "CAND_ACK"}

    def took(m, t0, ctypes):
        out = OrderedDict()
        for c in ctypes:
            dropped = any(("dropped control frame 0x%02x on the door" % c) in e for e in m.events if e.startswith("t=%g" % t0))
            out[names[c]] = "dropped and counted (the door)" if dropped else "taken"
        return out
    sa, sb = made.get("A"), made.get("B")
    return OrderedDict([
        ("M's end: kind, the door's limits", [sa.kind, A._member_door(sa)]),
        ("the hub's end: kind, the door", [sb.kind, B._door(sb)]),
        ("at the hub, M's frames of 11 s (as they arrive, 11.001 s)", took(B, 11.001, [c for c, _b in M_FRAMES])),
        ("at M, the hub's frames of 12 s (12.001 s)", took(A, 12.001, [c for c, _b in frames])),
        ("door drops counted at the hub, at M", [getattr(B, "door_drops", 0), getattr(A, "door_drops", 0)]),
        ("M's refusals to send", getattr(A, "door_send_refusals", 0)),
        ("what M sent at 11 s", [e["what"] for e in sim.trace if e["from"] == "A" and e["t"] == 11.0]),
        ("M's sessions with the hub at 11 s (index, kind, Established at)", made["M's sessions with the hub at 11 s"]),
        ("the session M's frames of 11 s went on (draft 76, §5)", made["M's frames went on"]),
    ])


def older(out):
    """K5P draft 76 (N75): M also holds its normal session of 0 s, and its frames go on the session made at 10 s."""
    ss = out["M's sessions with the hub at 11 s (index, kind, Established at)"]
    assert [x[1] for x in ss] == ["normal", "control-only"] and ss[0][2] < 1.0 and ss[1][2] >= 10.0, out
    assert out["the session M's frames of 11 s went on (draft 76, §5)"] == ss[1][0], out


def n75_a():
    out = run(True)
    assert out["M's end: kind, the door's limits"] == ["control-only", True], out
    assert out["the hub's end: kind, the door"] == ["control-only", True], out
    assert out["what M sent at 11 s"] == ["0x11", "0x25", "0x30"], out
    older(out)
    assert out["at the hub, M's frames of 11 s (as they arrive, 11.001 s)"] == OrderedDict(
        [("GET_ENTRIES", "dropped and counted (the door)"), ("GET_HELD", "taken"), ("CAND", "taken")]), out
    assert list(out["at M, the hub's frames of 12 s (12.001 s)"].values()) == ["taken", "taken", "taken"], out
    assert out["door drops counted at the hub, at M"] == [1, 0], out
    return out


def n75_b():
    out = run(False)
    assert out["M's end: kind, the door's limits"] == ["control-only", True], out
    older(out)
    assert out["the hub's end: kind, the door"] == ["normal", False], out
    assert out["what M sent at 11 s"] == ["0x11", "0x25", "0x30"], out
    assert list(out["at the hub, M's frames of 11 s (as they arrive, 11.001 s)"].values()) == ["taken"] * 3, out
    assert out["at M, the hub's frames of 12 s (12.001 s)"] == OrderedDict(
        [("ENTRY", "taken"), ("HEAD", "taken"), ("CAND_ACK", "taken"), ("HEARTBEAT", "dropped and counted (the door)"),
         ("PK_REQ", "dropped and counted (the door)"), ("CAND", "dropped and counted (the door)")]), out
    assert out["door drops counted at the hub, at M"] == [0, 3], out
    return out


def set_n75():
    return OrderedDict([
        ("id", "N75"), ("what", "K5P draft 72: the member's end of the door"),
        ("records", [OrderedDict([("id", "N75"), ("rows", "N75 (K5P drafts 72, 76 and 109; §2, §5; control drafts 100 and 146, §7)"),
                                  ("input", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
                                  (HG.KEY, hand()),
                                  ("(a) the suspension in force at the hub", n75_a()),
                                  ("(b) not in force at the hub", n75_b())])]),
    ])


SETS = [("n75-door-member", set_n75)]
