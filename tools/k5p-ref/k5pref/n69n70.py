"""K5P draft 69's rows N69 (a control-only session whose lease returns) and N70 (a session made behind the door is not
kept), on the clock of §10.

Every packet takes 1 ms here: at one instant A, V1's initiator, takes its turn before B (§10), so a packet A sends at an
instant would otherwise reach B before B's own hand action at that instant (B's lease returning, N69 (b); the
suspension ending at the hub, N70 (a)). The rows have them at the same instant with B's change first."""

from collections import OrderedDict

from . import clock as CK
from . import handgiven as HG
from . import vectors as V
from .pairkey import pair_key_id
from .scenarios import hs_inputs
from . import stated as ST
from .wire import rep, T_DATA, T_INIT

LAT = 0.001


def keyed_sim(latency=LAT):
    """A and B hold a pair key (the same, current, Idle) and no session; each has its own roster view."""
    sim = CK.Sim(latency=latency)
    A, B = sim.A, sim.B
    I, R = V.identities()
    A.resp.roster, B.resp.roster = V.roster_of(I, R), V.roster_of(I, R)
    key = ST.state(ST.STARTING_PAIR_KEY, rep(0x5A, 32))
    for m in (A, B):
        m.store.current = (key, pair_key_id(key))
        m.pk.state, m.pk.key_made_at = "Idle", 0.0
    return sim, A, B, I


def ips(m, idx):
    return [d for d in m.delivered if d[0] == idx and d[1] == "ip"]


def sent_by(sim, frm, t0, t1=None):
    return [(e["t"], e["what"]) for e in sim.trace if e["from"] == frm and t0 <= e["t"] and (t1 is None or e["t"] <= t1)]


def n69_ab():
    sim, A, B, I = keyed_sim()
    B.resp.roster.entries[I.peer_id].admit_answer = "control-only"      # B's lease for A is out; A's is not
    sim.at(0.0, "A", lambda t: A.start_hs(t, "by hand (N69)"))
    sim.at(1.0, "A", A.send_ip)

    kinds = {}

    def lease_back(t):
        kinds["before"] = [A.current.kind if A.current else None, B.slot["control-only"].kind if B.slot["control-only"] else None]
        B.resp.roster.entries[I.peer_id].admit_answer = "yes"
        out = B.admit_changed("yes", t)
        return out + B.send_ip(t)                                      # B's own IP packet, after the change
    sim.at(2.0, "B", lease_back)
    sim.at(2.0, "A", A.send_ip)
    sim.run(115.0)
    s0 = hs_inputs(1)
    a_idx, b_idx = s0["index_i"], s0["index_r"]
    a1 = [e.get("dropped at the receiver") for e in sim.trace if e["from"] == "A" and e["t"] == 1.0 and e["packet"][0] == T_DATA]
    out = OrderedDict([
        ("the session of 0 s (A's index, B's)", [a_idx.hex(), b_idx.hex()]),
        ("its kind at A and at B just before 2 s", kinds.get("before")),
        ("(a) A's IP packet at 1 s at B", a1),
        ("(b) IP delivered on the session of 0 s (at A, at B)", [len(ips(A, a_idx)), len(ips(B, b_idx))]),
        ("current at A and at B at the end", [A.current.local_index.hex() if A.current else None,
                                              B.current.local_index.hex() if B.current else None]),
        ("B's kind of it at the end", B.sessions[b_idx].kind),
        ("what B sent at 2 s (t, what)", [list(x) for x in sent_by(sim, "B", 2.0, 2.0)]),
        ("what B sent from 2 s to 115 s (t, what)", [list(x) for x in sent_by(sim, "B", 2.0, 115.0)]),
        ("what A sent from 2 s to 115 s (t, what)", [list(x) for x in sent_by(sim, "A", 2.0, 115.0)]),
        ("handshakes started (t, by)", [[e["t"], e["from"]] for e in sim.trace if e["packet"][0] == T_INIT]),
        ("B's log at 2 s", [x for x in B.events if x.startswith("t=2 ")]),
    ])
    assert out["its kind at A and at B just before 2 s"] == ["normal", "control-only"], out
    assert len(a1) == 1 and a1[0] is not None and a1[0].startswith("6/limited"), out
    assert out["(b) IP delivered on the session of 0 s (at A, at B)"] == [1, 1], out
    assert out["current at A and at B at the end"] == [a_idx.hex(), b_idx.hex()] and out["B's kind of it at the end"] == "normal", out
    assert [w for _t, w in sent_by(sim, "B", 2.0, 2.0)] == ["IP packet"], out       # no packet but its own IP, no handshake
    assert out["handshakes started (t, by)"] == [[0.0, "A"]], out                     # none before REKEY_AFTER
    # §5 KEEPALIVE_AFTER: the two IP packets cross at 2 s; each side owes an empty packet 10 s after the other's arrived
    for who in "BA":
        assert out["what %s sent from 2 s to 115 s (t, what)" % who] == [[2.0, "IP packet"], [12.001, "keepalive"]], out
    return out


def n69_c():
    sim = CK.Sim(latency=LAT)
    A, B = sim.A, sim.B
    I, R = V.identities()
    A.resp.roster, B.resp.roster = V.roster_of(I, R), V.roster_of(I, R)
    CK.start_v1(sim)                                                    # V1, V8 and V2: a normal session, a pair key
    T0 = 100.0                                                          # the row's 0 s; the normal session is 100 s old

    def lease_out(t):
        B.resp.roster.entries[I.peer_id].admit_answer = "control-only"
        return B.admit_changed("control-only", t)
    sim.at(50.0, "B", lease_out)
    sim.at(T0, "A", lambda t: A.start_hs(t, "by hand (N69 c)"))

    def lease_back(t):
        B.resp.roster.entries[I.peer_id].admit_answer = "yes"
        return B.admit_changed("yes", t) + B.send_ip(t)
    sim.at(T0 + 2, "B", lease_back)
    sim.at(T0 + 2, "A", A.send_ip)
    sim.run(T0 + 15)
    old_b = hs_inputs(2)["index_r"]
    new = [s for s in B.sessions.values() if getattr(s, "established_at", -1) >= T0]
    nb = new[0] if new else None
    out = OrderedDict([
        ("B's session of -100 s (V2's)", old_b.hex()),
        ("B's session of 0 s", nb.local_index.hex() if nb else None),
        ("V2's session at B: previous from (s after the row's 0)", (B.sessions[old_b].prev_at - T0)
         if getattr(B.sessions[old_b], "prev_at", None) is not None else None),
        ("IP at 2 s delivered at B on the session of 0 s", len(ips(B, nb.local_index)) if nb else 0),
        ("current at B at 2 s on", B.promoted_at[0][1].hex() if getattr(B, "promoted_at", None) else None),
    ])
    assert nb is not None and out["current at B at 2 s on"] == nb.local_index.hex(), out
    assert out["V2's session at B: previous from (s after the row's 0)"] == 2.0, out       # KEEP_PREVIOUS from 2 s
    assert out["IP at 2 s delivered at B on the session of 0 s"] == 1, out
    return out


def door_of(m):
    return max((x for x in m.live() if x.established_at >= 10.0), key=lambda x: x.established_at)


N70_GET_HELD = b""          # N70 (b)'s GET_HELD at 21 s: as the record states it


def n70(hub_ends, member_ends):
    """V1, V8, V2 at 0 s; the member A is suspended at both at 5 s; A handshakes at 10 s (the row's 0 s): the door."""
    sim = CK.Sim(latency=LAT)
    A, B = sim.A, sim.B
    I, R = V.identities()
    A.resp.roster = V.roster_of(I, R, hub=R)
    B.resp.roster = V.roster_of(I, R, hub=R)
    B.resp.is_hub = True
    CK.start_v1(sim)
    sim.at(5.0, "B", lambda t: B.peer_suspended(t))
    sim.at(5.0, "A", lambda t: A.learns_suspended(t))
    sim.at(10.0, "A", lambda t: A.start_hs(t, "by hand (N70)"))
    sim.at(10.0 + hub_ends, "B", B.suspension_ended)
    if member_ends != hub_ends:
        sim.at(10.0 + hub_ends + 1, "A", lambda t: A._send([(door_of(A), 0x25, N70_GET_HELD)], t))   # on the door
    sim.at(10.0 + member_ends, "A", A.member_suspension_ended)
    sim.run(10.0 + member_ends + 5)
    door_b = next(s for s in B.sessions.values() if getattr(s, "by_lease", None) is False)   # made behind the door
    door_a = next(s for s in A.sessions.values() if getattr(s, "established_at", -1) == 10.0 + 2 * LAT
                  or (getattr(s, "established_at", -1) >= 10.0 and getattr(s, "established_at", -1) < 11.0))
    inits = [e["t"] for e in sim.trace if e["from"] == "A" and e["packet"][0] == T_INIT]
    later = [(e["t"], e["from"], e.get("dropped at the receiver")) for e in sim.trace
             if e["packet"][0] == T_DATA and e["packet"][4:8] in (door_a.remote_index, door_b.remote_index)
             and e["t"] > 10.0 + hub_ends]
    new_a = [s for s in A.live() if s.established_at >= 10.0 + member_ends]
    new_b = [s for s in B.live() if s.established_at >= 10.0 + member_ends]
    v2_a = min((s for s in A.sessions.values() if s.kind == "normal" and s.established_at < 1.0), key=lambda s: s.established_at)
    v2_erased = [float(x.split()[0][2:]) for x in A.events if "erased the door session %s" % v2_a.local_index.hex() in x]
    return sim, A, B, OrderedDict([
        ("A's session of %g s (V2's): erased at A at (s) (draft 74)" % v2_a.established_at, v2_erased),
        ("the door: A's index, B's", [door_a.local_index.hex(), door_b.local_index.hex()]),
        ("the door erased (at A, at B)", [door_a.erased, door_b.erased]),
        ("A's INITs at (s)", inits),
        ("packets on the door after the hub's end (t, from, dropped)", [list(x) for x in later]),
        ("the new session (A's kind, B's kind, A's index, B's index)",
         [new_a[0].kind if new_a else None, new_b[0].kind if new_b else None,
          new_a[0].local_index.hex() if new_a else None, new_b[0].local_index.hex() if new_b else None]),
        ("B's count of packets for no session (t)", [t for t, _i in B.no_session_drops]),
        ("the hub's last HEAD (t, on B's door, how A took it) (draft 72)",
         [[e["t"], e["packet"][4:8] == door_b.remote_index, e.get("dropped at the receiver", "delivered")]
          for e in sim.trace if e["from"] == "B" and e["what"] == "0x10"]),
    ]), door_a, door_b, new_a, new_b


def v2_key(out):
    return next(k for k in out if k.startswith("A's session of ") and "(V2's)" in k)


def n70_a():
    sim, A, B, out, da, db, na, nb = n70(10.0, 10.0)
    assert out[v2_key(out)] == [20.0], out              # K5P draft 74: erased with the door when the suspension ends at A
    assert out["the door erased (at A, at B)"] == [True, True], out
    assert out["A's INITs at (s)"][-1] == 20.0, out
    assert na and nb and na[0].kind == "normal" and nb[0].kind == "normal", out
    assert na[0].local_index != da.local_index and nb[0].local_index != db.local_index, out
    assert all(x[2] is not None for x in out["packets on the door after the hub's end (t, from, dropped)"]), out
    h = out["the hub's last HEAD (t, on B's door, how A took it) (draft 72)"]
    assert len(h) == 1 and h[0][:2] == [20.0, True] and h[0][2].startswith("4.5/no-session"), out   # A erased it first
    return out


def n70_b():
    sim, A, B, out, da, db, na, nb = n70(10.0, 20.0)
    assert out[v2_key(out)] == [30.0], out              # K5P draft 74: erased with the door at A's end, 30 s
    frame = [x for x in out["packets on the door after the hub's end (t, from, dropped)"] if x[0] == 21.0]
    out["B sent at 21 s (as it arrives, 21.001 s)"] = [list(x) for x in sent_by(sim, "B", 21.0, 21.01)]
    assert len(frame) == 1 and str(frame[0][2]).startswith("4.5/no-session"), out
    assert out["B's count of packets for no session (t)"] == [21.0 + LAT], out           # counted as it arrives
    assert out["B sent at 21 s (as it arrives, 21.001 s)"] == [], out                  # no answer
    assert out["A's INITs at (s)"][-1] == 30.0 and out["the door erased (at A, at B)"] == [True, True], out
    assert out["the hub's last HEAD (t, on B's door, how A took it) (draft 72)"] == [[20.0, True, "delivered"]], out
    assert na and nb and na[0].kind == "normal" and nb[0].kind == "normal", out
    return out


def set_n69_n70():
    return OrderedDict([
        ("id", "N69, N70"), ("what", "K5P draft 69: a control-only session whose lease returns; a door is not kept"),
        ("timing", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("records", [
            OrderedDict([("id", "N69"), ("rows", "N69 (K5P draft 69; §2, §5)"),
                         ("input", "A and B hold a pair key and no session; B's lease for A is out, A's is not; A "
                                   "handshakes at 0 s. (a) at 1 s A sends an IP packet. (b) at 2 s B's lease is back, and "
                                   "at that instant A sends an IP packet and B sends one; run to 115 s. (c) the same with a "
                                   "normal session made 100 s before (V2's at 0 s; the row's 0 s at 100 s), which B treats "
                                   "as restricted from 50 s"),
                         ("(a) and (b)", n69_ab()), ("(c)", n69_c())]),
            OrderedDict([("id", "N70"), ("rows", "N70 (K5P draft 69; §2; the hub's last HEAD, draft 72)"),
                         ("input", "hub B and member A hold a pair key (V1, V8, V2 at 0 s); A is suspended at both at 5 s "
                                   "and handshakes at 10 s (the row's 0 s): a door at B. (a) at 20 s the suspension ends at "
                                   "B and at A. (b) at 20 s it ends at B only; A sends a GET_HELD on its session at 21 s; "
                                   "it ends at A at 30 s"),
                         (HG.KEY, [HG.given(21.0, "A", 0x25, N70_GET_HELD, "A's session made at 10 s (the door)",
                                            case="(b)")]),
                         ("(a)", n70_a()), ("(b)", n70_b())]),
        ]),
    ])


SETS = [("n69-n70-promotion", set_n69_n70)]
