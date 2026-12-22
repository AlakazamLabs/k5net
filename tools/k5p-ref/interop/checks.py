"""INTEROP.md §4.1: what the driver checks within one run. The wire against the RECV lines, and each scenario's own
assertions and committed vectors (§7). Each check returns a list of problems; empty means it passed."""

import json
import os
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
VEC = os.path.join(os.path.dirname(HERE), "vectors")
T_INIT, T_RESP, T_COOKIE, T_CONF, T_FRAG, T_DATA, T_COOKIE_REQ = 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07


def vec(name):
    with open(os.path.join(VEC, name + ".json")) as f:
        return json.load(f)


def kv(line):
    return dict(x.split("=", 1) for x in line.split(" ")[1:] if "=" in x)


def lines(res, peer, word=None):
    return [l for p, _t, l in res["transcript"] if p == peer and (word is None or l.split(" ")[0] == word)]


def events(res, peer, kind):
    return [kv(l) for l in lines(res, peer, "EVENT") if l.split(" ")[2] == kind]


def wire(res, frm=None, typ=None):
    return [w for w in res["wire"] if (frm is None or w["from"] == frm) and (typ is None or int(w["bytes"][:2], 16) == typ)]


def same(problems, what, got, want):
    if got != want:
        problems.append("%s: got %s, want %s" % (what, short(got), short(want)))


def short(x):
    s = json.dumps(x)
    return s if len(s) < 300 else s[:140] + " … " + s[-140:]


# ------------------------------------------------------------------ every run

def base(sc, suite, res):
    """Every datagram a peer took (RECV) is one the relay delivered or the driver injected, to that peer."""
    p = []
    owner = {v["logical"]: n for n, v in sc["world"]["peers"].items()}
    given = {n: Counter() for n in owner.values()}
    for w in res["wire"]:
        n = owner.get(w["to"])
        if n is not None and w["fate"] in ("delivered", "injected", "delivered twice"):
            given[n][w["bytes"]] += 2 if w["fate"] == "delivered twice" else 1
    for n in given:
        got = Counter(kv(l)["bytes"] for l in lines(res, n, "RECV"))
        extra = got - given[n]
        if extra:
            p.append("peer %s took %d datagram(s) the relay never gave it" % (n, sum(extra.values())))
    return p


# ------------------------------------------------------------------ the vectors

def hs_bytes(v):
    return [v["INIT"]["bytes"], v["RESP"]["bytes"], v["CONF"], v["ACK"]]


def nth_handshake(res, k, init_from="A"):
    """The k-th handshake on the wire (1-based): its INIT, RESP, CONF and the ACK (the responder's first data packet after
    the CONF)."""
    other = "B" if init_from == "A" else "A"
    inits, resps, confs = wire(res, init_from, T_INIT), wire(res, other, T_RESP), wire(res, init_from, T_CONF)
    if len(inits) < k or len(resps) < k or len(confs) < k:
        return None
    conf = confs[k - 1]
    ack = next((w for w in res["wire"] if w["n"] > conf["n"] and w["from"] == other
                and int(w["bytes"][:2], 16) == T_DATA), None)
    return [inits[k - 1]["bytes"], resps[k - 1]["bytes"], conf["bytes"], ack["bytes"] if ack else None]


def v01(sc, suite, res):
    p = []
    same(p, "V1's INIT, RESP, CONF, ACK", nth_handshake(res, 1), hs_bytes(vec("v01-restricted")["suite %d" % suite]))
    for n in ("A", "B"):
        same(p, "peer %s's sessions (kind, lanes)" % n, [(e["kind"], e["lanes"]) for e in events(res, n, "est")],
             [("restricted", "2")])
    return p


def v02(sc, suite, res):
    p = []
    same(p, "V2's INIT, RESP, CONF, ACK", nth_handshake(res, 2), hs_bytes(vec("v02-pair-key-named")["suite %d" % suite]))
    return p


def v08(sc, suite, res):
    p = []
    want = [f["packet"] for f in vec("v08-pair-key")["suite %d" % suite]["frames"]]
    data = [w["bytes"] for w in wire(res, typ=T_DATA)]
    same(p, "V8's PK1, PK2, PK3, PK_ACK among the data packets", [x for x in data if x in want], want)
    return p


def s2(sc, suite, res):
    p = []
    for n in ("A", "B"):
        kinds = [e["kind"] for e in events(res, n, "est")]
        same(p, "peer %s's sessions made" % n, kinds, ["restricted", "normal"])
        same(p, "peer %s's erasures" % n, [e["why"] for e in events(res, n, "erase")], ["normal-established"])
        if not any(l.startswith("HELD session") for l in lines(res, n, "HELD")):
            p.append("peer %s: no HELD session line" % n)
    return p


def v04(sc, suite, res):
    v = vec("v04-v05-cookie")["suite %d" % suite]
    p = []
    b = wire(res, "B")
    same(p, "B's first datagram (the cookie reply)", b[0]["bytes"] if b else None, v["cookie reply"])
    inits, first = wire(res, "A", T_INIT), nth_handshake(res, 1)
    same(p, "A's first INIT (without mac2)", inits[0]["bytes"] if inits else None, v["INIT without mac2"])
    got = [inits[1]["bytes"]] + first[1:] if len(inits) > 1 and first else None
    same(p, "V4's INIT with mac2, RESP, CONF, ACK", got, hs_bytes(v["V4 handshake with mac2"]))
    if not events(res, "B", "load"):
        p.append("B wrote no load event")
    return p


def v06(sc, suite, res):
    v = vec("v06-v18-fragments")["suite %d" % suite]["total 2"]
    p = []
    want_i = [x["packet"] if isinstance(x, dict) else x for x in v["INIT fragments"]]
    want_r = [x["packet"] if isinstance(x, dict) else x for x in v["RESP fragments"]]
    same(p, "A's INIT fragments", [w["bytes"] for w in wire(res, "A", T_FRAG)][:len(want_i)], want_i)
    same(p, "B's RESP fragments", [w["bytes"] for w in wire(res, "B", T_FRAG)][:len(want_r)], want_r)
    same(p, "A's first datagram is a cookie request", [int(w["bytes"][:2], 16) for w in wire(res, "A")][:1], [T_COOKIE_REQ])
    return p


def frag_total_4(sc, suite, res):
    p = []
    totals = [int(w["bytes"][6:8], 16) & 0x0F for w in wire(res, "A", T_FRAG)]
    if 4 not in totals:
        p.append("no INIT fragment with total 4 (the 3 s resend): totals %s" % totals)
    return p


def v09(sc, suite, res):
    want = [e["packet"] for e in vec("v09-pk3-lost")["trace"]]
    p = []
    same(p, "V9's trace, datagram by datagram", [w["bytes"] for w in res["wire"]][:len(want)], want)
    return p


def n63(sc, suite, res):
    steps = vec("n63-load-rule")["steps"]
    p = []
    recv = [kv(l) for l in lines(res, "B", "RECV")]
    same(p, "B's RECV count", len(recv), len(steps))
    for s, r in zip(steps, recv):
        if s.get("dropped"):
            same(p, "B's verdict on %s" % s["what"][:40], (r.get("verdict"), r.get("step")), ("dropped", s["dropped"].split(" ")[0]))
    sent = [w["bytes"] for w in wire(res, "B")]
    same(p, "B's answers", sent, [s["answer bytes"] for s in steps if s.get("answer bytes")])
    if not events(res, "B", "load"):
        p.append("B wrote no load event")
    return p


def s11(sc, suite, res):
    p = []
    data = [kv(l) for l in lines(res, "B", "RECV") if l.split(" ")[3].startswith("bytes=06")]
    dup = [d for d in data if int(d["t"]) == 1000]
    same(p, "B's verdicts on the packet and its copy", [(d["verdict"], d.get("step")) for d in dup],
         [("delivered", None), ("dropped", "6/replay")])
    acks = [w["bytes"] for w in wire(res, "B", T_DATA) if w["t"] == 2000]
    v2 = vec("v02-pair-key-named")["suite %d" % suite]["ACK"]
    same(p, "B's answer to V2's CONF again", acks, [v2])
    return p


def s5(sc, suite, res):
    p = []
    for n in ("A", "B"):
        ph = [(e["lane"], e["dir"], e["phase"]) for e in events(res, n, "phase")]
        for lane in ("0", "1"):
            if (lane, "send", "3") not in ph:
                p.append("peer %s: lane %s never sent in phase 3" % (n, lane))
            if (lane, "recv", "3") not in ph:
                p.append("peer %s: lane %s never received in phase 3" % (n, lane))
        dropped = [kv(l) for l in lines(res, n, "RECV") if "verdict=delivered" not in l]
        if dropped:
            p.append("peer %s dropped %d packet(s): %s" % (n, len(dropped), short([(d["t"], d.get("step")) for d in dropped])))
    return p


def s6(sc, suite, res):
    p = []
    if not any(e.get("what") == "conf" for e in events(res, "A", "hs-resend")):
        p.append("A wrote no hs-resend what=conf")
    for n in ("A", "B"):
        same(p, "peer %s's first session" % n, [e["kind"] for e in events(res, n, "est")][:1], ["restricted"])
    return p


def v03(sc, suite, res):
    p = []
    same(p, "V3's INIT, RESP, CONF, ACK", nth_handshake(res, 1), hs_bytes(vec("v03-v14-join")["suite %d" % suite]))
    return p


def s7(sc, suite, res):
    p = []
    dl = {n: [e["data"][:2] for e in events(res, n, "deliver") if e["what"] == "control"] for n in ("A", "B")}
    same(p, "control messages delivered at B", dl["B"], ["20", "22", "11"])
    same(p, "control messages delivered at A", dl["A"], ["21", "23", "12"])
    for n in ("A", "B"):
        if any(e["what"] == "ip" for e in events(res, n, "deliver")):
            p.append("peer %s delivered IP on a join session" % n)
        same(p, "peer %s's sessions" % n, [e["kind"] for e in events(res, n, "est")], ["join"])
    if not [l for l in lines(res, "A", "EVENT") if " not-sent " in l and "ctype=13" in l]:
        p.append("A wrote no not-sent event for its HEARTBEAT")
    return p


def s9a(sc, suite, res):
    p = []
    if not any(e.get("why") == "abandon" for e in events(res, "A", "hs-end")):
        p.append("A abandoned no handshake")
    if not [l for l in lines(res, "A", "RECV") if "step=4.3/2" in l]:
        p.append("A dropped no RESP at 4.3/2")
    return p


def s9b(sc, suite, res):
    p = []
    if any(e.get("why") == "abandon" for n in ("A", "B") for e in events(res, n, "hs-end")):
        p.append("a handshake was abandoned")
    for n in ("A", "B"):
        late = [e for e in events(res, n, "est") if int(e["t"]) >= 10000 and e["kind"] == "normal"]
        same(p, "peer %s's normal sessions made from 10 s" % n, len(late), 2)
    return p


def s12(sc, suite, res):
    p = []
    late = [e for e in events(res, "B", "est") if int(e["t"]) >= 5000]
    same(p, "B's sessions made from 5 s (role)", [(e["kind"], e["role"]) for e in late], [("normal", "i")])
    return p


def s13(sc, suite, res):
    p = []
    for n in ("A", "B"):
        ip = [e for e in events(res, n, "deliver") if e["what"] == "ip"]
        same(p, "IP packets delivered at %s" % n, len(ip), 200)
        if events(res, n, "erase") and any(e["why"] != "normal-established" for e in events(res, n, "erase")):
            p.append("peer %s erased a session before the end: %s" % (n, short(events(res, n, "erase"))))
    return p


def s14(sc, suite, res):
    p = []
    turns = [(t, l) for n, t, l in res["transcript"] if n == "B"]
    first = min((t for t, l in turns if t is not None and t >= 120000), default=None)
    same(p, "B's first turn at or after 120 s (K5P draft 70: the rotation is a timer)", first, 120000)
    same(p, "B's NEEDs in its turn at 120 s", [l for t, l in turns if t == first and l.startswith("NEED")][:2],
         ["NEED bk 32", "NEED rk 32"])
    if any(l.startswith("NEED bk") for t, l in turns if t is not None and 0 < t < first):
        p.append("B drew a bk before 120 s")
    confs = [kv(l) for t, l in turns if l.startswith("RECV") and kv(l)["bytes"][:2] == "04" and t >= 120000]
    if not confs or confs[0]["verdict"] != "delivered":
        p.append("the CONF whose biscuit B made before 120 s was not taken after it: %s" % short(confs[:1]))
    late = [w for w in wire(res, "A", T_INIT) if w["t"] == 120100]
    if not late or late[0]["bytes"][-32:] == "0" * 32:
        p.append("A's INIT at 120,100 ms carried no mac2 (its cookie of 60 s is under 120 s old)")
    answers = [int(w["bytes"][:2], 16) for w in wire(res, "B") if w["t"] == 120110]
    same(p, "B's answer at 120,110 ms to the INIT under the previous rk", answers[:1], [T_RESP])
    return p


def s15(sc, suite, res):
    """K5P drafts 69, 73 (N69 (a), (b)): normal at A, control-only at B; A's IP at 1 s refused at B; at 2 s B's session
    is normal and current, nothing sent for it; both IP packets of 2 s delivered on the session of 0 s; one handshake."""
    p = []
    est = {n: [(e["kind"], e["local"]) for e in events(res, n, "est")] for n in ("A", "B")}
    same(p, "the kinds made (A, B)", [[k for k, _l in est["A"]], [k for k, _l in est["B"]]], [["normal"], ["control-only"]])
    b_idx = est["B"][0][1] if est["B"] else None
    a_idx = est["A"][0][1] if est["A"] else None
    refused = [(kv(l)["verdict"], kv(l).get("step")) for l in lines(res, "B", "RECV") if kv(l)["t"] == "1001"]
    same(p, "B's verdict on A's IP packet of 1 s", refused, [("refused", "6/limited")])
    same(p, "B's promotion", [(e["t"], e["local"], e["to"]) for e in events(res, "B", "promote")], [("2000", b_idx, "current")])
    same(p, "A's promotions", events(res, "A", "promote"), [])
    same(p, "what B sent at 2000 ms (types)", [w["bytes"][:2] for w in wire(res, "B") if w["t"] == 2000], ["06"])
    for n, idx in (("A", a_idx), ("B", b_idx)):
        ip = [(e["t"], e["local"]) for e in events(res, n, "deliver") if e["what"] == "ip"]
        same(p, "IP delivered at %s" % n, ip, [("2001", idx)] if n == "A" else [("2001", idx)])
        same(p, "handshakes started at %s" % n, [e["why"] for e in events(res, n, "hs-start")], ["hand"] if n == "A" else [])
    return p


def s16(sc, suite, res):
    """K5P §2, drafts 69 and 72: the door at both ends; at 1000 ms its end at both at once: B's last HEAD on it, the door
    erased at both (why=door), A's handshake at once (why=door), a normal session at both."""
    p = []
    est = {n: [(e["t"], e["kind"]) for e in events(res, n, "est")] for n in ("A", "B")}
    for n in ("A", "B"):
        same(p, "sessions made at %s (t, kind)" % n, [k for _t, k in est[n]], ["control-only", "normal"])
        same(p, "erasures at %s (t, why)" % n, [(e["t"], e["why"]) for e in events(res, n, "erase")], [("1000", "door")])
        same(p, "promotions at %s" % n, events(res, n, "promote"), [])
    same(p, "A's handshakes (t, why)", [(e["t"], e["why"]) for e in events(res, "A", "hs-start")], [("1", "hand"), ("1000", "door")])
    at = [l.split(" ")[2] for l in lines(res, "A", "EVENT") if kv(l)["t"] == "1000"]
    same(p, "A's events at 1000 ms, in order", at, ["erase", "hs-start"])
    same(p, "what B sent at 1000 ms (types)", [w["bytes"][:2] for w in wire(res, "B") if w["t"] == 1000], ["06"])
    head = [kv(l) for l in lines(res, "A", "RECV") if kv(l)["t"] == "1001" and kv(l)["bytes"][:2] == "06"]
    same(p, "A's verdict on B's last HEAD (its door is erased)", [h["verdict"] for h in head], ["dropped"])
    return p


CHECKS = {"v01": v01, "v02": v02, "v08": v08, "s2": s2, "v04": v04, "v06": v06, "frag-total-4": frag_total_4, "v09": v09,
          "n63": n63, "s11": s11, "s5": s5, "s6": s6, "v03": v03, "s7": s7, "s9a": s9a, "s9b": s9b, "s12": s12, "s13": s13, "s14": s14,
          "s15": s15, "s16": s16}


def check(sc, suite, res):
    problems = base(sc, suite, res)
    for name in sc.get("checks", []):
        try:
            problems += ["%s: %s" % (name, x) for x in CHECKS[name](sc, suite, res)]
        except Exception as e:                     # noqa: BLE001 - a check that cannot read the run is a failure
            problems.append("%s: could not run: %r" % (name, e))
    return problems
