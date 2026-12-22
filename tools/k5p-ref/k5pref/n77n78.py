"""K5P drafts 74 and 75: rows N77, N78 and N79: the door's limits on every session the member holds with a hub (§2, §9.3), on the
clock of §10.

Hub B and member A (M) hold a pair key and a normal session made at 0 s (V1, V8 and V2: the session of 0.006 s); no
suspension against M is in force at the hub. At 5 s M learns that a notice against it is in force. Every packet takes
1 ms. N77 (K5P draft 75's (a), draft 109's CAND and CAND_ACK): at 6 s M is given a GET_ENTRIES, a GET_HELD, a CAND, a
HEARTBEAT, a SUBMIT and a CAND_ACK to send on the session of 0 s, and the hub sends M a HEARTBEAT, a PK_REQ, a CAND
(which no hub sends), a HEAD, an ENTRY and a CAND_ACK on its end of it; at 7 s the hub starts a handshake with M. N78: at 8 s M starts a handshake with the hub; at
20 s the suspension ends at M; at 20.5 s the hub sends a HEAD on each session it still holds from before 20 s. Frame
bodies are stand-ins (the K5P machine reads none of them)."""

from collections import OrderedDict

from . import clock as CK
from . import stated as ST
from .wire import rep
from . import handgiven as HG
from . import scenarios as SC
from . import vectors as V
from .wire import T_INIT

LAT = 0.001
HEARTBEAT, GET_HELD, SUBMIT, ENTRY, PK_REQ, CAND, CAND_ACK = 0x13, 0x25, 0x17, 0x12, 0x04, 0x30, 0x31
NAMES = {SC.GET_ENTRIES: "GET_ENTRIES", GET_HELD: "GET_HELD", HEARTBEAT: "HEARTBEAT", SUBMIT: "SUBMIT", PK_REQ: "PK_REQ",
         SC.HEAD: "HEAD", ENTRY: "ENTRY", CAND: "CAND", CAND_ACK: "CAND_ACK"}
CAND_BODY, CAND_ACK_BODY = (1).to_bytes(4, "little") + bytes(4), (1).to_bytes(4, "little")    # paths §7.1: gen 1, n 0


def head_body():
    """A HEAD frame's body naming the head 48... (32 bytes), made where it is used (its frame is stated)."""
    return SC.head_body(rep(0x48, 32))


M_FRAMES = [(SC.GET_ENTRIES, b"\0" * 42), (GET_HELD, b""), (CAND, CAND_BODY), (HEARTBEAT, b"beat"), (SUBMIT, b"submit"),
            (CAND_ACK, CAND_ACK_BODY)]                                                                     # N77, M at 6 s


def hub_frames():
    return [(HEARTBEAT, b"beat"), (PK_REQ, b""), (CAND, CAND_BODY), (SC.HEAD, head_body()), (ENTRY, b"entry"),
            (CAND_ACK, CAND_ACK_BODY)]                                                                     # N77, the hub


def world():
    sim = CK.Sim(latency=LAT)
    A, B = sim.A, sim.B
    I, R = V.identities()
    A.resp.roster = V.roster_of(I, R, hub=R)
    B.resp.roster = V.roster_of(I, R, hub=R)
    B.resp.is_hub = True
    CK.start_v1(sim)
    sim.at(5.0, "A", lambda t: A.learns_suspended(t))
    return sim, A, B


def first_normal(m):
    return min((s for s in m.sessions.values() if s.kind == "normal" and s.established_at < 1.0),
               key=lambda s: s.established_at)


def n77():
    sim, A, B = world()
    made = {}
    m_frames, h_frames = M_FRAMES, hub_frames()

    def m_sends(t):
        sa = first_normal(A)
        made["M's refusals before"] = getattr(A, "door_send_refusals", 0)
        made["hub's deliveries before"] = len(B.delivered)
        return A._send([(sa, c, b) for c, b in m_frames], t)

    def hub_sends(t):
        sb = first_normal(B)
        made["hub's session of 0 s"] = sb
        made["M's deliveries before"] = len(A.delivered)
        return B._send([(sb, c, b) for c, b in h_frames], t)
    sim.at(6.0, "A", m_sends)
    sim.at(6.0, "B", hub_sends)
    sim.at(7.0, "B", lambda t: B.start_hs(t, "by hand (N77 (b): the hub starts)"))
    sim.run(9.0)
    sa, sb = first_normal(A), made["hub's session of 0 s"]

    def took(m, sess, frm):
        """What m took on sess at the instant (6.001 s), past the door's check: the machine's "got control frame 0x.."
        lines, and "got PK_REQ" for a pair-key frame (m.delivered lists every frame that authenticated)."""
        out = []
        for x in m.events:
            if not x.startswith("t=6.001 ") or sess.local_index.hex() not in x:
                continue
            if " got control frame 0x" in x:
                c = int(x.split(" got control frame 0x")[1][:2], 16)
                out.append(NAMES.get(c, "0x%02x" % c))
            elif " got PK_REQ on " in x:
                out.append("PK_REQ")
        return out
    door_drops = [x.split("dropped control frame ")[1].split()[0] for x in A.events
                  if x.startswith("t=6.001 ") and "on the door" in x and "dropped control frame" in x]
    new_a = [s for s in A.sessions.values() if s.established_at >= 7.0]
    new_b = [s for s in B.sessions.values() if s.established_at >= 7.0]
    a = OrderedDict([
        ("M's session of 0 s: its kind at M, its door's limits at M from 5 s", [sa.kind, A._member_door(sa)]),
        ("the hub's end of it: kind, the door", [sb.kind, B._door(sb)]),
        ("M was given (6 s)", [NAMES[c] for c, _b in m_frames]),
        ("M sent (6 s)", [e["what"] for e in sim.trace if e["from"] == "A" and e["t"] == 6.0]),
        ("M refused to send (counted)", getattr(A, "door_send_refusals", 0) - made["M's refusals before"]),
        ("the hub took (6.001 s)", took(B, sb, made["hub's deliveries before"])),
        ("the hub sent (6 s)", [NAMES[c] for c, _b in h_frames]),
        ("dropped and counted at M (6.001 s)", door_drops),
        ("delivered at M (6.001 s)", [x for x in took(A, sa, made["M's deliveries before"])]),
    ])
    assert a["M's session of 0 s: its kind at M, its door's limits at M from 5 s"] == ["normal", True], a
    assert a["the hub's end of it: kind, the door"] == ["normal", False], a
    assert len(a["M sent (6 s)"]) == 3 and a["M refused to send (counted)"] == 3, a      # GET_ENTRIES, GET_HELD, CAND only
    assert a["the hub took (6.001 s)"] == ["GET_ENTRIES", "GET_HELD", "CAND"], a
    assert a["dropped and counted at M (6.001 s)"] == ["0x13", "0x04", "0x30"], a             # HEARTBEAT, PK_REQ, CAND
    assert a["delivered at M (6.001 s)"] == ["HEAD", "ENTRY", "CAND_ACK"], a
    b = OrderedDict([
        ("the hub's handshake of 7 s: kind at M, at the hub", [[s.kind for s in new_a], [s.kind for s in new_b]]),
        ("its door's limits at M; made normal ever", [[A._member_door(s) for s in new_a],
                                                      [getattr(s, "by_lease", None) for s in new_a]]),
        ("started by", [e["from"] for e in sim.trace if e["packet"][0] == T_INIT and e["t"] >= 7.0]),
    ])
    assert b["the hub's handshake of 7 s: kind at M, at the hub"] == [["control-only"], ["normal"]], b
    assert b["its door's limits at M; made normal ever"] == [[True], [False]], b
    assert b["started by"] == ["B"], b
    return a, b


def n78():
    sim, A, B = world()
    sim.at(8.0, "A", lambda t: A.start_hs(t, "by hand (N78)"))
    sim.at(20.0, "A", lambda t: A.member_suspension_ended(t))
    before = {}

    def hub_heads(t):
        old = [s for s in B.live() if s.established_at < 20.0]
        before["hub's sessions from before 20 s"] = old
        return B._send([(s, SC.HEAD, head_body()) for s in old], t)
    sim.at(20.5, "B", hub_heads)
    sim.run(30.0)
    s0 = first_normal(A)
    s8 = next(s for s in A.sessions.values() if 8.0 <= s.established_at < 9.0)
    s8b = next(s for s in B.sessions.values() if 8.0 <= s.established_at < 9.0)
    new_a = [s for s in A.sessions.values() if s.established_at >= 20.0]
    new_b = [s for s in B.sessions.values() if s.established_at >= 20.0]
    old_idx = {s0.local_index, s8.local_index}
    after = [[e["t"], e["what"], e.get("dropped at the receiver", "authenticated")] for e in sim.trace
             if e["to"] == "A" and e["t"] >= 20.0 and e["packet"][0] == 0x06 and e["packet"][4:8] in old_idx]
    inits = [e["t"] for e in sim.trace if e["from"] == "A" and e["packet"][0] == T_INIT and e["t"] >= 20.0]
    earlier = {s.local_index for s in A.sessions.values() if s.established_at < 20.0} | \
              {s.local_index for s in B.sessions.values() if s.established_at < 20.0}
    out = OrderedDict([
        ("the session of 8 s: kind at M, at the hub", [s8.kind, s8b.kind]),
        ("M's sessions at 20 s: erased (of 0 s, of 8 s)", [s0.erased, s8.erased]),
        ("M's INITs from 20 s (t)", inits),
        ("the session made after: kind at M, at the hub", [[s.kind for s in new_a], [s.kind for s in new_b]]),
        ("its indexes new at each end", [s.local_index not in earlier for s in new_a + new_b]),
        ("packets to M on the erased sessions after 20 s (t, what, at M)", after),
    ])
    assert out["the session of 8 s: kind at M, at the hub"] == ["control-only", "normal"], out
    assert out["M's sessions at 20 s: erased (of 0 s, of 8 s)"] == [True, True], out
    assert out["M's INITs from 20 s (t)"] == [20.0], out
    assert out["the session made after: kind at M, at the hub"] == [["normal"], ["normal"]], out
    assert out["its indexes new at each end"] == [True, True], out
    assert after and all(not w.startswith("authenticated") for _t, _w, w in after), out
    return out


def hub_ip():
    """§6 (K5P draft 75, L440): no suspension; at 6 s M is given an IP packet for the hub, and the hub one for M. Neither
    is sent (refused at the sender, counted)."""
    sim = CK.Sim(latency=LAT)
    A, B = sim.A, sim.B
    I, R = V.identities()
    A.resp.roster = V.roster_of(I, R, hub=R)
    B.resp.roster = V.roster_of(I, R, hub=R)
    B.resp.is_hub = True
    CK.start_v1(sim)
    sim.at(6.0, "A", lambda t: A.send_ip(t))
    sim.at(6.0, "B", lambda t: B.send_ip(t))
    sim.run(7.0)
    out = OrderedDict([
        ("sent at 6 s (from, what)", [[e["from"], e["what"]] for e in sim.trace if e["t"] == 6.0]),
        ("refused at the sender (counted) at M, at the hub", [getattr(A, "hub_ip_refusals", 0),
                                                              getattr(B, "hub_ip_refusals", 0)]),
    ])
    assert out["sent at 6 s (from, what)"] == [] and out["refused at the sender (counted) at M, at the hub"] == [1, 1], out
    return out


def n79_world(hub):
    sim = CK.Sim(latency=LAT)
    A, B = sim.A, sim.B
    I, R = V.identities()
    A.resp.roster = V.roster_of(I, R, hub=R) if hub else V.roster_of(I, R)
    B.resp.roster = V.roster_of(I, R, hub=R) if hub else V.roster_of(I, R)
    B.resp.is_hub = hub
    CK.start_v1(sim)
    sim.at(5.0, "A", lambda t: A.learns_suspended(t))
    return sim, A, B


def n79():
    """M's machine toward the hub H and toward the member P, each on its own clock (the reference's machines are one
    per peer; M is A in both, H and P are B). V1, V8 and V2 at 0 s with each; at 5 s M learns that a notice against it is
    in force; at 6 s M is given an IP packet for P (and at 6.5 s M is asked by hand to handshake with P: §2 says it
    starts none); at 7 s P sends M one; at 8 s P starts a handshake with M."""
    simh, MH, H = n79_world(True)
    simh.run(10.0)
    simp, MP, P = n79_world(False)
    sim_p0 = {}
    sim_p0["P's session"] = None

    def p_sends(t):
        sim_p0["P's session"] = P.current
        return P.send_ip(t)
    simp.at(6.0, "A", lambda t: MP.send_ip(t))
    simp.at(6.5, "A", lambda t: MP.start_hs(t, "by hand (N79: M asked to handshake with P)"))
    simp.at(7.0, "B", p_sends)
    simp.at(8.0, "B", lambda t: P.start_hs(t, "by hand (N79: P starts)"))
    simp.run(10.0)
    sh = first_normal(MH)
    sp = first_normal(MP)
    to_m = [[e["t"], e["what"], e.get("dropped at the receiver", "taken")] for e in simp.trace
            if e["to"] == "A" and e["t"] >= 5.0]
    out = OrderedDict([
        ("with H at 10 s: M's session of 0 s live, under the door; M's pair key with H held",
         [not sh.erased, MH._member_door(sh), MH.store.current is not None]),
        ("with P: M's session of 0 s erased at (s)", [float(x.split()[0][2:]) for x in MP.events
                                                      if "erased the" in x and sp.local_index.hex() in x]),
        ("with P: M's pair key with P at 5 s on", MP.store.current),
        ("with P: what M sent from 5 s (t, what)", [[e["t"], e["what"]] for e in simp.trace
                                                     if e["from"] == "A" and e["t"] >= 5.0]),
        ("with P: what P sent M from 5 s (t sent, what, at M)", to_m),
        ("P at 10 s: its session of 0 s live; its pair key held", [not first_normal(P).erased,
                                                                   P.store.current is not None]),
    ])
    assert out["with H at 10 s: M's session of 0 s live, under the door; M's pair key with H held"] == [True, True, True], out
    assert out["with P: M's session of 0 s erased at (s)"] == [5.0] and out["with P: M's pair key with P at 5 s on"] is None, out
    # N79's clause: P's cookie request of 9 s is answered with a cookie reply (§4.7:
    # it names no principal); nothing else is sent
    creq = [x for x in to_m if x[1].startswith("cookie request")]
    assert len(creq) == 1 and creq[0][0] == 9.0 and creq[0][2] == "taken", out
    assert out["with P: what M sent from 5 s (t, what)"] == [[round(9.0 + LAT, 3), "cookie reply"]], out
    ip = [x for x in to_m if x[0] == 7.0]                                         # sent at 7 s (the trace's t)
    assert len(ip) == 1 and ip[0][2] != "taken", out                                # dropped: no session to open it on
    inits = [x for x in to_m if x[1].startswith("INIT") and " fragment " not in x[1]]
    assert [x[0] for x in inits] == [8.0, 9.0] and all(x[2].startswith("2/suspended") for x in inits), out
    # §9.1: the cookie answered P's request and nothing answered its INIT, so P sends the INIT as two fragments at once;
    # M takes the first and drops the INIT the second completes
    frags = [x for x in to_m if " fragment " in x[1]]
    assert [x[0] for x in frags] == [round(9.0 + 2 * LAT, 3)] * 2, out
    assert frags[0][2] == "taken" and frags[1][2].startswith("2/suspended"), out
    assert all(x[1].startswith(("INIT", "cookie request")) for x in to_m if x[0] >= 8.0), out
    assert out["P at 10 s: its session of 0 s live; its pair key held"] == [True, True], out
    return out


def set_n77_n78():
    a, b = n77()
    return OrderedDict([
        ("id", "N77-N79"), ("what", "K5P drafts 74 and 75: the door's limits on every session the member holds with a hub; a suspended member and the others"),
        ("records", [OrderedDict([("id", "N77"), ("rows", "N77 (K5P drafts 74, 75 and 109; §2)"),
                                  ("input", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
                                  (HG.KEY, [HG.given(6.0, "A (M)", c, b, "the session of 0 s") for c, b in M_FRAMES]
                                   + [HG.given(6.0, "B (the hub)", c, b, "its end of the session of 0 s") for c, b in hub_frames()]),
                                  ("(a) the session of 0 s under the door", a),
                                  ("(b) a handshake the hub starts", b)]),
                     OrderedDict([("id", "N78"), ("rows", "N78 (K5P draft 74; §2, §9.3)"),
                                  (HG.KEY, [HG.given(20.5, "B (the hub)", SC.HEAD, head_body(),
                                                     "each session the hub still holds from before 20 s")]),
                                  ("the end of the suspension at M", n78())]),
                     OrderedDict([("id", "N79"), ("rows", "N79 (K5P draft 75; §2, §9.3)"),
                                  ("input", " ".join(n79.__doc__.split())), ("record", n79())]),
                     OrderedDict([("id", "§6"), ("rows", "K5P draft 75, §6 L440: no IP sent on a session with a hub"),
                                  ("input", " ".join(hub_ip.__doc__.split())), ("record", hub_ip())])]),
    ])


SETS = [("n77-n79-door-and-members", set_n77_n78)]
