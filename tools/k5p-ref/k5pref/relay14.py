"""Relay draft 14's rows EN35 (the peer that did not keep a grant opens when its lease is back; cases (c) and (d) from
relay draft 17, on draft 16's rules) and EN36 (a gap during a wait), on relay77's Pair: seconds; A and B at one hub; A
needs its relayed path to B at every second; a hub close to A goes 1 second after the frame that caused it."""

from collections import OrderedDict

from . import handgiven as HG
from . import relay as RL
from . import relayvec as X
from .relay77 import Pair, rec

B_REQ = 7


def b_opens(p, t, frames):
    """B's RELAY_OPENs to the hub, and the hub's answers to both."""
    for _h, _ct, body in frames:
        p.b_opens.append(t)
        p.trace.append((t, "B", "RELAY_OPEN (its lease for A holds again)"))
        out = p.hub.on_open(p.R.peer_id, p.hub.peers[p.R.peer_id].current(), body, float(t))
        p.deliver_to_a(t, out)
        for to, ct, b in out:
            if to == p.R.peer_id:
                p.trace.append((t, "to B", RL.FRAME_NAMES[ct]))
                p.pb.on_frame(X.HUB, "normal", ct, b, float(t))


def entry(p, t, rules, talk, why):
    """A, B and the hub accept an entry that ends or restores may_talk(A, B) (relay draft 17's EN35 (c) and (d)): the hub
    by §7 row 2, each peer by §7 (its own state). Returns what each sent for the pair."""
    rules["talk"] = talk
    p.trace.append((t, "A, B, hub", "accept an entry that %s may_talk(A, B) (%s)" % ("restores" if talk else "ends", why)))
    hub = p.hub.policy_changed(float(t))
    a, b = p.pa.state_changed(float(t)), p.pb.state_changed(float(t))
    for who, frames in (("hub", [RL.FRAME_NAMES[ct] for _to, ct, _b in hub]), ("A", [RL.FRAME_NAMES[ct] for _h, ct, _b in a]),
                        ("B", [RL.FRAME_NAMES[ct] for _h, ct, _b in b])):
        for f in frames:
            p.trace.append((t, who, f))
    return OrderedDict([("t (s)", t), ("may_talk(A, B)", talk), ("the hub sent", len(hub)), ("A sent", len(a)),
                        ("B sent", len(b))])


def en35_run(restart_at=None, until=140, rules_off=None, rules_on=None):
    p = Pair()
    p.b_opens = []
    p.lease_b["out"] = True
    rules = {"talk": True}
    hub_rule, a_rule, b_rule = p.hub.may_talk, p.pa.may_talk, p.pb.may_talk
    p.hub.may_talk = lambda a, b: rules["talk"] and hub_rule(a, b)
    p.pa.may_talk = lambda other: rules["talk"] and a_rule(other)
    p.pb.may_talk = lambda other: rules["talk"] and b_rule(other)
    entries, marks_after = [], None
    for t in range(0, until + 1):
        if restart_at is not None and t == restart_at:
            p.pb.started(float(t))
            p.pb.lease_back(float(t), "re-armed by its hubs")      # armed; its lease for A is still out
            p.trace.append((t, "B", "restarts (its marks are lost)"))
        if t == rules_off:
            entries.append(entry(p, t, rules, False, "%d s into A's 40 s wait" % (t - 33)))
        if t == rules_on:
            entries.append(entry(p, t, rules, True, "%d s into A's 40 s wait" % (t - 33)))
        if t == 43:
            p.lease_b["out"] = False
            p.trace.append((t, "B", "its relayed lease for A holds again (10 s into A's 40 s wait)"))
            b_opens(p, t, p.pb.lease_holds_again(p.I.peer_id, float(t), B_REQ))
            marks_after = sorted([h.hex(), o.hex()] for h, o in p.pb.marks)
        p.step(t, need=rules["talk"])
    key = (X.HUB, p.R.peer_id)
    out = OrderedDict([("A's RELAY_OPENs (s)", p.opens), ("B's RELAY_OPENs (s)", p.b_opens),
                       ("A holds the set at the end", key in p.pa.sets),
                       ("B holds the set at the end", (X.HUB, p.I.peer_id) in p.pb.sets)])
    if rules_off is not None:
        out["the entries"] = entries
        out["B's marks after its lease's step"] = marks_after
    out["steps"] = [OrderedDict([("t (s)", t), ("who", w), ("what", x)]) for t, w, x in p.trace]
    return p, out


def en35():
    _p, a = en35_run()
    assert a["A's RELAY_OPENs (s)"] == [0, 11, 32] and a["B's RELAY_OPENs (s)"] == [43], a
    assert a["A holds the set at the end"] and a["B holds the set at the end"], a
    _q, b = en35_run(restart_at=40)
    assert b["B's RELAY_OPENs (s)"] == [] and b["A's RELAY_OPENs (s)"] == [0, 11, 32, 73], b
    assert b["A holds the set at the end"] and b["B holds the set at the end"], b
    # (c): the rules go at 35 s and come back at 38 s; a change of the rules forgets no mark
    _r, c = en35_run(rules_off=35, rules_on=38)
    assert c["A's RELAY_OPENs (s)"] == [0, 11, 32] and c["B's RELAY_OPENs (s)"] == [43], c
    assert [(e["A sent"], e["B sent"], e["the hub sent"]) for e in c["the entries"]] == [(0, 0, 0)] * 2, c
    assert c["A holds the set at the end"] and c["B holds the set at the end"], c
    # (d): the rules go at 38 s and come back at 53 s; the lease returns at 43 s while they forbid the pair
    _s, d = en35_run(rules_off=38, rules_on=53)
    assert d["B's RELAY_OPENs (s)"] == [] and d["B's marks after its lease's step"] == [], d
    assert d["A's RELAY_OPENs (s)"] == [0, 11, 32, 73], d
    assert [(e["A sent"], e["B sent"], e["the hub sent"]) for e in d["the entries"]] == [(0, 0, 0)] * 2, d
    assert d["A holds the set at the end"] and d["B holds the set at the end"], d
    return rec("EN35", ["relay draft 14, §3: a peer that closed a grant only because its relayed lease was out opens for "
                        "that pair when the lease is back", "relay draft 16, §3: a mark is forgotten when the machine's "
                        "own admit for the other becomes no; a change of the rules forgets no mark; the open is sent only "
                        "if, in the step the lease returns, its state lets the two talk, and the marks go in that step "
                        "either way", "relay draft 17: cases (c) and (d)", "§9's EN35"],
               "as EN33 to the close at 33 s after which A's wait is 40 s; B's relayed lease for A holds again at 43 s "
               "(10 s into that wait); B has nothing to send A; to 140 s. (b) the same, and B restarted at 40 s. (c) as "
               "(a), and A, B and the hub accept an entry that ends may_talk(A, B) at 35 s (2 s into the wait) and one "
               "that restores it at 38 s (5 s into it). (d) as (a), and the three accept an entry that ends it at 38 s "
               "(5 s into the wait) and one that restores it at 53 s (20 s into it); A needs the path every second while "
               "the rules let the two talk",
               "(a) B sends RELAY_OPEN at 43 s; the hub grants to both, both keep the set; A's wait is over: A sends no "
               "RELAY_OPEN; B no second. (b) B sends none; A's next open is at 73 s, and that set is kept. (c) as (a): B "
               "sends its one RELAY_OPEN at 43 s and nothing for the pair at either entry; A sends none. (d) B sends no "
               "RELAY_OPEN, at 43 s or at 53 s, and holds no mark after 43 s; A's wait of 40 s runs on across the change "
               "of the rules (K5net's ruling): A's next open is at 73 s, and that set is kept",
               cases=OrderedDict([("(a)", a), ("(b) B restarted at 40 s", b),
                                  ("(c) the rules go at 35 s and come back at 38 s", c),
                                  ("(d) the rules go at 38 s and come back at 53 s; the lease returns at 43 s", d)]))


def en36_run(room):
    p = Pair()
    full = {"on": True}
    p.hub.limit_reached = lambda a, b: full["on"]
    gap = []
    for t in range(0, 70):
        if t == 15:
            full["on"] = not room
            frames = p.pa.hub_session_established(X.HUB, False, X.REQ, float(t))
            p.trace.append((t, "A", "its session with the hub lost; a new one Established, none counting before: %d "
                                    "RELAY_OPEN(s)" % len(frames)))
            for _h, _ct, body in frames:
                gap.append(t)
                p.opens.append(t)
                out = p.hub.on_open(p.I.peer_id, p.hub.peers[p.I.peer_id].current(), body, float(t))
                p.deliver_to_a(t, out)
                for to, ct, b in out:
                    if to == p.R.peer_id:
                        p.pb.on_frame(X.HUB, "normal", ct, b, float(t))
        p.step(t)
    key = (X.HUB, p.R.peer_id)
    return OrderedDict([("A's RELAY_OPENs (s)", p.opens), ("the gap's open at", gap),
                        ("A's wait at the end (not before, the wait)", p.pa.waits.get(key)),
                        ("A holds the set at the end", key in p.pa.sets),
                        ("steps", [OrderedDict([("t (s)", t), ("who", w), ("what", x)]) for t, w, x in p.trace])])


def en36():
    a, b = en36_run(True), en36_run(False)
    assert a["A's RELAY_OPENs (s)"][:3] == [0, 10, 15] and a["the gap's open at"] == [15], a
    assert a["A holds the set at the end"] and a["A's wait at the end (not before, the wait)"] is None, a
    assert b["A's RELAY_OPENs (s)"][:4] == [0, 10, 15, 55] and b["the gap's open at"] == [15], b
    return rec("EN36", ["relay draft 14, §3's second case: the open after a gap is never held by a wait and does not end "
                        "one", "§9's EN36"],
               "A is refused with code 4 at 0 and 10 s (its wait then 20 s); at 15 s its session with the hub is lost and "
               "a new one Established, A having held none that counts. (a) the hub then has room. (b) it refuses with "
               "code 4 again",
               "in both A sends RELAY_OPEN at 15 s. (a) the set is granted; the wait is over. (b) the wait doubles to "
               "40 s: A's next open is at 55 s",
               cases=OrderedDict([("(a) the hub has room", a), ("(b) code 4 again", b)]))


RECORDS = (en35, en36)


def relay_draft_14():
    return OrderedDict([("what", "relay draft 14: EN35 and EN36"), ("rows", [HG.run_stating(f) for f in RECORDS])])


SETS = [("relay-draft-14", relay_draft_14)]
