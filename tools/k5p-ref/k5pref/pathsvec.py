"""Paths records (spec/k5p-paths-v1.md §0 to §3 and §7.1), each tied to the spec's vector rows (§11: PV and PN), made by
the reference's paths machine (pathsm.py). Probes on the wire are sealed under K5P's set 1 session (suite 1, the V1
handshake), as §11 says: the request by the initiator, the response by the responder, lane 0, phase 0. Each record
asserts its required result."""

import hashlib
import json
import os
from collections import OrderedDict

from . import handgiven as HG
from . import stated as ST
from .wire import rep
from . import pathsm as PM
from .transport import FLAG_PROBE

TOKEN, TAG = rep(0x31, 8), bytes([0x32]) * 4      # §11's fixed tokens and tags
C1, C2, C3 = ("192.0.2.1", 51820), ("198.51.100.7", 40000), ("2001:db8::1", 51820)   # §11's candidate addresses
HUB1, HUB2, HUB3 = ("198.18.5.1", 5000), ("198.18.5.2", 5000), ("198.18.5.3", 5000)
VICTIM = "203.0.113.9"


class Rand:
    """Deterministic bytes for tokens and tags after §11's fixed ones: the byte 0x40 + k, k counting from 0."""

    def __init__(self, first=()):
        self.first, self.k = list(first), 0

    def __call__(self, n):
        if self.first:
            return self.first.pop(0)
        self.k += 1
        v = rep((0x40 + self.k) & 0xFF, n)
        return ST.state("the machine's random bytes, draw %d (%d bytes)" % (self.k, n), v) if n >= ST.MIN_LEN else v


def sessions():
    from . import vectors as V
    _I, _R, _ini, _resp, si, sr = V.v1_session(1)
    return si, sr


def rec(rid, rows, what, required, body):
    r = OrderedDict([("record", rid), ("spec rows", rows), ("what", what), ("required (§11)", required)])
    r.update(body)
    return r


def addr(a):
    return "%s:%d" % a


# ---------------------------------------------------------------------------- PV1, PV2
def pv1(respond_check=True):
    si, sr = sessions()
    req = PM.request(TOKEN, TAG)
    pkt = si.seal(req, lane=0, flags=FLAG_PROBE)
    kind, got = sr.open(pkt)
    assert kind == "probe" and got == req and len(pkt) == 80 and int.from_bytes(pkt[8:16], "little") == 1
    log = []
    r = PM.Machine("R", ["198.18.9.9"], log=log)
    dst, resp_pt = r.on_request(0, "I", C2, "s0", got, len(pkt))
    assert dst == C2, "the response goes to the address the request came from"
    rpkt = sr.seal(resp_pt, lane=0, flags=FLAG_PROBE)
    assert len(rpkt) <= len(pkt), "a response is never larger than the request it answers"
    assert len(rpkt) == 80 and int.from_bytes(rpkt[8:16], "little") == 1
    kind, got_resp = si.open(rpkt)
    assert kind == "probe" and got_resp == resp_pt
    il = []
    i = PM.Machine("I", ["192.0.2.1"], log=il, rand=Rand([TOKEN, TAG]))
    i.hub_reported = C2
    p = i.create(0, "R", "pair", "direct", ("198.18.9.9", 51820), 0, "a candidate record")
    p.outstanding[TOKEN] = (0, 80)
    assert i.on_response(10, p.id, got_resp, ("198.18.9.9", 51820)) and p.state == "Validated"
    return rec("pv1-probe", ["PV1", "§2 (the probe, the response once to its source, observed)", "§3 (validated by a token "
                             "round trip)"],
               "a smallest request and its response, both whole packets, observed filled, the port's two bytes shown",
               "the request by the initiator with counter 1, the response by the responder with counter 1; lane 0, phase 0",
               OrderedDict([("session", "K5P set 1, suite 1: the V1 handshake's session (restricted), lane 0, phase 0"),
                            ("request plaintext", req.hex()), ("request packet", pkt.hex()),
                            ("its source, as the responder saw it", addr(C2)),
                            ("response plaintext", resp_pt.hex()), ("response packet", rpkt.hex()),
                            ("observed", resp_pt[16:34].hex()),
                            ("observed's port bytes (little-endian 40000)", resp_pt[32:34].hex()),
                            ("req_len", int.from_bytes(resp_pt[34:36], "little")),
                            ("on the wire", OrderedDict([("request", len(pkt)), ("response", len(rpkt))])),
                            ("responder's lines", log), ("initiator's lines", il)]))


def pv2():
    si, sr = sessions()
    req = PM.request(TOKEN, TAG, 1376)
    pkt = si.seal(req, lane=0, flags=FLAG_PROBE)
    assert len(pkt) == 1408
    kind, got = sr.open(pkt)
    r = PM.Machine("R", ["198.18.9.9"])
    _dst, resp_pt = r.on_request(0, "I", C2, "s0", got, len(pkt))
    rpkt = sr.seal(resp_pt, lane=0, flags=FLAG_PROBE)
    assert int.from_bytes(resp_pt[34:36], "little") == 1408 and len(rpkt) == 80 <= len(pkt)
    ladder = OrderedDict((s, s - 32) for s in (1232, 1408, 1440, 1472, 4000, 8944))
    assert all(v % 16 == 0 for v in ladder.values())
    return rec("pv2-sizes", ["PV2", "§2 (a response is never larger than its request)"],
               "a request of 1408 bytes and its response with req_len 1408, and the plaintext length of each ladder size",
               "req_len 1408; the plaintexts 1200, 1376, 1408, 1440, 3968, 8912, all multiples of 16",
               OrderedDict([("request packet", pkt.hex()), ("response packet", rpkt.hex()),
                            ("req_len", 1408), ("on the wire", OrderedDict([("request", len(pkt)), ("response", len(rpkt))])),
                            ("ladder: size -> plaintext", ladder)]))


# ---------------------------------------------------------------------------- PV3, PV5, PV8
def cand_body(gen, records):
    b = gen.to_bytes(4, "little") + bytes([len(records)]) + b"\0\0\0"
    for kind, lane, a in records:
        b += bytes([kind, lane]) + PM.addr18(*a)
    return b


def pv3():
    recs = [(1, 0, C1), (2, 0, C2), (1, 1, C3)]
    body = cand_body(1, recs)
    assert len(body) == 8 + 20 * 3
    return rec("pv3-cand", ["PV3", "§7.1 (CAND, CAND_ACK)"], "CAND with 3 records and its CAND_ACK",
               "a host candidate on lane 0, a reflexive one on lane 0, a host one on lane 1, gen 1",
               OrderedDict([("CAND (ctype 0x30) body", body.hex()), ("CAND_ACK (ctype 0x31) body", (1).to_bytes(4, "little").hex()),
                            ("records", [OrderedDict([("kind", k), ("lane", ln), ("address", addr(a)),
                                                      ("bytes", (bytes([k, ln]) + PM.addr18(*a)).hex())]) for k, ln, a in recs])]))


def pv5():
    times = [PM.schedule_ms(i) for i in range(12)]
    assert times[:3] == [0, 300, 600] and times[3:9] == [1600, 3600, 7600, 15600, 31600, 63600]
    worst = max(sum(1 for x in times if s <= x < s + 60000) for s in times)
    assert worst <= 8
    return rec("pv5-schedule", ["PV5", "§3 (the probing schedule)"], "the send times of the first 12 requests on one path",
               "0, 0.3, 0.6 s, then gaps of 1, 2, 4, 8, 16 and 32 s, then every 60 s; at most 8 requests (640 bytes) in "
               "any 60 s", OrderedDict([("ms", times), ("most requests in any 60 s", worst)]))


def pv8():
    out = OrderedDict()
    hubs = OrderedDict([("hA", HUB1), ("hB", HUB2), ("hC", HUB3), ("hD", ("198.18.5.4", 5000)), ("hE", ("198.18.5.5", 5000))])
    cases = [("two hubs agreeing", [("hA", ("198.51.100.7", 40000)), ("hB", ("198.51.100.7", 40000))], ("198.51.100.7", 40000)),
             ("two hubs differing in port", [("hB", ("198.51.100.7", 40001)), ("hA", ("198.51.100.7", 40000))],
              ("198.51.100.7", 40000)),
             ("two hubs differing in IP", [("hA", ("198.51.100.7", 40000)), ("hB", ("198.51.100.8", 40000))], None),
             ("four hubs, two and two (PN47)", [("hA", ("198.51.100.7", 1)), ("hB", ("198.51.100.7", 1)),
                                                ("hC", ("198.51.100.8", 1)), ("hD", ("198.51.100.8", 1))], None),
             ("then a fifth reports the first (PN47)", [("hA", ("198.51.100.7", 1)), ("hB", ("198.51.100.7", 1)),
                                                        ("hC", ("198.51.100.8", 1)), ("hD", ("198.51.100.8", 1)),
                                                        ("hE", ("198.51.100.7", 1))], ("198.51.100.7", 1))]
    for lab, reps, want in cases:
        m = PM.Machine("M", ["192.0.2.1"], hubs=hubs)
        for h, a in reps:
            m.hub_reports[h] = a
        got = m.majority(peer_ids={"hA": 1, "hB": 2, "hC": 3, "hD": 4, "hE": 5})
        assert got == want, (lab, got)
        out[lab] = OrderedDict([("reports", OrderedDict((h, addr(a)) for h, a in reps)),
                                ("hub-reported address", addr(got) if got else "none: no reflexive candidate")])
    return rec("pv8-pn47-hub-majority", ["PV8", "PN47", "§7.1 (reflexive candidates from hubs)"],
               "a hub-reported list: two hubs agreeing; differing in port; differing in IP; two and two; three and two",
               "agreeing: that address; ports differ: the agreeing hub with the smallest peer_id; IPs differ, or a tie: "
               "none; three against two: the three's", OrderedDict([("cases", out)]))


# ---------------------------------------------------------------------------- PN1, PN2, PN17, PN26, PN43
def pn_responses():
    log = []
    m = PM.Machine("M", ["192.0.2.1"], hubs=OrderedDict([("hA", HUB1), ("hB", HUB2), ("hC", HUB3)]), log=log, rand=Rand())
    m.hub_reported = C2
    peer = ("198.18.9.9", 51820)
    p = m.create(0, "Q", "pair", "direct", peer, 0, "a candidate record")
    _p, tok = m.request_on(0, p, budgeted=True)
    res = OrderedDict()
    res["PN1: a token that matches no request"] = m.on_response(10, p.id, PM.response(ST.state("a token that matches no request (8 bytes)", rep(0x99, 8)), TAG, PM.addr18(*C2), 80), peer)
    res["PN2: kind 3"] = m.on_response(10, p.id, bytes([3]) + PM.response(tok, TAG, PM.addr18(*C2), 80)[1:], peer)
    res["PN2: non-zero reserved bytes"] = m.on_response(10, p.id, bytes([2, 1]) + PM.response(tok, TAG, PM.addr18(*C2), 80)[2:], peer)
    res["PN2: a 32-byte plaintext"] = m.on_response(10, p.id, PM.response(tok, TAG, PM.addr18(*C2), 80)[:32], peer)
    res["PN17: observed neither an interface nor the hub-reported address"] = m.on_response(
        20, p.id, PM.response(tok, TAG, PM.addr18("203.0.113.77", 40000), 80), peer)
    assert p.state == "Probing" and tok in p.outstanding
    res["PN1: its token, 4 s old"] = m.on_response(4000, p.id, PM.response(tok, TAG, PM.addr18(*C2), 80), peer)
    assert not any(res.values()) and p.state == "Probing"
    _p, tok2 = m.request_on(5000, p, budgeted=True)
    res["the right token, observed the hub-reported address"] = m.on_response(5020, p.id, PM.response(tok2, TAG, PM.addr18(*C2), 80), peer)
    assert p.state == "Validated"
    res["PN43: a second response with the same token and another observed (from a member)"] = m.on_response(
        5030, p.id, PM.response(tok2, TAG, PM.addr18("198.51.100.99", 1), 80), peer)
    assert res["PN43: a second response with the same token and another observed (from a member)"] is False
    # PN26: a hub's response whose observed IP differs from the hub-reported address: dropped, and it is that hub's report
    hp = m.create(6000, "hA", "pair", "direct", HUB1, 0, "a hub's roster address")
    m.hub_reports.update({"hB": C2, "hC": C2})
    _p, tok3 = m.request_on(6000, hp, budgeted=False)
    res["PN26: a hub's response with another observed IP"] = m.on_response(6020, hp.id, PM.response(
        tok3, TAG, PM.addr18("198.51.100.200", 40000), 80), HUB1, hub="hA")
    assert res["PN26: a hub's response with another observed IP"] is False and m.hub_reports["hA"] == ("198.51.100.200", 40000)
    assert m.hub_reported == C2 and hp.state == "Probing"
    return rec("pn1-pn2-pn17-pn26-pn43-responses", ["PN1", "PN2", "PN17", "PN26", "PN43", "§2 (token matching, the address "
               "check, malformed probes)", "§3"],
               "responses that must validate nothing", "dropped (counted where §11 says); the path is not validated; a "
               "hub's response that fails the check is still its report",
               OrderedDict([("accepted?", res), ("counters", m.counters), ("lines", log)]))


# ---------------------------------------------------------------------------- PN3, PN33
def pn3():
    log = []
    m = PM.Machine("M", ["192.0.2.1"], hubs=OrderedDict([("hA", HUB1)]), log=log)
    elsewhere = ("203.0.113.40", 7000)
    delivered = [m.on_packet_from(t, "Q", elsewhere) for t in range(1000)]
    responses = []
    for k in range(100):
        dst, resp = m.on_request(2000 + k, "Q", elsewhere, "s0", PM.request(ST.state("Q's request token %d (8 bytes)" % k, rep(k, 8)), TAG), 80)
        assert dst == elsewhere and len(resp) + 32 == 80
        responses.append(dst)
    assert all(d == "delivered (no path from its address)" for d in delivered)
    assert not m.paths, "no path is created"
    assert {w for _t, ip, w, _p in m.sent_to if ip == elsewhere[0]} == {"response"}
    own = m.on_request(3000, "Q", ("192.0.2.1", 9999), "s0", PM.request(ST.state("the token of the request from 192.0.2.1:9999 (8 bytes)", rep(0x01, 8)), TAG), 80)
    hub = m.on_request(3001, "Q", (HUB1[0], 6000), "s0", PM.request(ST.state("the token of the request from the hub's address (8 bytes)", rep(0x02, 8)), TAG), 80)
    assert own is None and hub is not None and hub[0] == (HUB1[0], 6000)
    return rec("pn3-pn33-no-path-from-source", ["PN3", "PN33", "§1 (a packet from an address with no path creates no path)",
               "§2 (the response to the source; the own-interface exception)", "§0 (no steering by arrival)"],
               "1,000 data packets and 100 probe requests from an address the peer never listed; a request from the "
               "machine's own interface address; one from a hub's IP on a session with another peer",
               "all delivered; each request answered with 80 bytes to its source; no path; nothing else sent there. The "
               "own-interface request not answered, counted; the hub-IP request answered",
               OrderedDict([("data packets delivered", len(delivered)), ("requests answered (80 bytes each)", len(responses)),
                            ("paths", len(m.paths)), ("what was sent to that address", "responses only"),
                            ("counters", m.counters), ("lines (last 6)", log[-6:])]))


# ---------------------------------------------------------------------------- PN4, PN13
def pn4_pn13():
    log = []
    r = PM.Machine("R", ["198.18.9.9"], log=log)
    forged = ("203.0.113.66", 12345)
    r.on_session(0, "I", forged)
    assert not r.paths and not [x for x in r.sent_to if x[1] == forged[0]]
    il = []
    i = PM.Machine("I", ["192.0.2.1"], log=il, rand=Rand())
    i.hub_reported = C2
    p = i.create(0, "R", "pair", "direct", ("198.18.9.9", 51820), 0, "the address the accepted RESP came from")
    sent_before = i.send(1, p, "data")
    assert sent_before is False, "an IP packet on a path in Probing is refused by the sender's own check"
    _p, tok = i.probe_round(1)[0]
    i.on_response(30, p.id, PM.response(tok, TAG, PM.addr18(*C2), 80), ("198.18.9.9", 51820))
    assert p.state == "Validated" and i.send(31, p, "data")
    return rec("pn4-pn13-handshake", ["PN4", "PN13", "§3 (the handshake validates no path; before validation only probes)",
               "§1 (the initiator's path to the RESP's address, in Probing)"],
               "a session-creating CONF from a forged address; then the initiator's path to the RESP's address",
               "the session is created; K5P's ACK goes to that address; no path to it, nothing else sent there; an IP packet "
               "on the Probing path refused by the sender's own check; data after the path is Validated",
               OrderedDict([("responder's lines", log), ("initiator's lines", il), ("initiator's counters", i.counters)]))


# ---------------------------------------------------------------------------- PN8, the budget
def check_turns(m, ip):
    """Paths draft 17, §3, read from the machine's own record: each request to the IP on a path in Probing was the one the
    turn rule names among those waiting then (fewest sent by its peer in the last 60 s, then longest waiting, then the
    smaller peer_id, then the path created first). Returns the faults."""
    faults = []
    for t, tip, cands, chosen in m.turn_log:
        if tip != ip:
            continue
        expect = min(cands, key=lambda c: (c[1], c[2], c[3], c[4]))[0]     # fewest sent, longest waiting, peer_id, first
        if expect != chosen:
            faults.append((t, chosen, expect))
    return faults


def check_gaps(m):
    """Paths draft 17, §3: on each path, after the first, each request at least its gap after the one before it as sent
    (exactly its gap when nothing held it)."""
    faults = []
    for pid, times in m.sends_by_path.items():
        for i in range(1, len(times)):
            if times[i] - times[i - 1] < PM.gap_ms(i):
                faults.append((pid, i, times[i - 1], times[i]))
    return faults


def pn8():
    log = []
    m = PM.Machine("M", ["192.0.2.1"], log=log, rand=Rand())
    m.peer_ids = {p: ST.state("%s's peer_id (16 bytes)" % p, rep(b, 16)) for p, b in (("P1", 0x11), ("P2", 0x22), ("P3", 0x33), ("P4", 0x44))}
    for k, peer in enumerate(("P1", "P2", "P3")):
        for j in range(32):
            m.create(0, peer, "pair", "direct", (VICTIM, 1000 + 32 * k + j), j % 8, "a candidate record", rank=1)
    t4 = None
    p4 = None
    validated_at = None
    sent4 = []
    for t in range(0, 600001, 100):
        if t == 10000:
            p4 = m.create(t, "P4", "pair", "direct", (VICTIM, 5555), 0, "a candidate record", rank=1)
            t4 = t
        for p, tok in m.probe_round(t):
            if p is p4:
                sent4.append(t)
                if len(sent4) == 3 and validated_at is None:     # its first two responses are lost; the third arrives
                    m.on_response(t + 20, p.id, PM.response(tok, TAG, PM.addr18("192.0.2.1", 51820), 80), p.remote)
                    validated_at = t + 20
    times = sorted(x[0] for x in m.budget_log if x[1] == VICTIM)
    worst = max(sum(1 for x in times if s <= x < s + 60000) for s in times)
    assert worst <= PM.BUDGET, worst
    assert sent4[:3] == [t4, t4 + 300, t4 + 600] and validated_at is not None and validated_at - t4 < 1000, \
        (sent4, validated_at)
    assert {w for _t, ip, w, _p in m.sent_to if ip == VICTIM} == {"probe"}
    assert check_turns(m, VICTIM) == [], check_turns(m, VICTIM)[:3]
    assert check_gaps(m) == [], check_gaps(m)[:3]
    # many newcomers at once: 30 peers, each new to a second IP, each listing 3 addresses there; the 8 kept for newcomers
    # are the last 8 of the 64, never more: that IP still gets at most 64 in any 60 s
    m2 = PM.Machine("M", ["192.0.2.1"], rand=Rand())
    victim2 = "203.0.113.10"
    for k in range(30):
        for j in range(3):
            m2.create(0, "N%02d" % k, "pair", "direct", (victim2, 2000 + 3 * k + j), 0, "a candidate record", rank=1)
    for t in range(0, 120001, 100):
        m2.probe_round(t)
    times2 = sorted(x[0] for x in m2.budget_log if x[1] == victim2)
    worst2 = max(sum(1 for x in times2 if s_ <= x < s_ + 60000) for s_ in times2)
    assert worst2 <= PM.BUDGET, worst2
    # a held request moves everything after it (paths draft 17): 64 requests of a filler peer fill the budget at 0 s; Q's
    # path, made at 0.1 s, waits until they leave the window at 60 s; its next request is a gap after that one as sent
    m3 = PM.Machine("M", ["192.0.2.1"], rand=Rand())
    m3.peer_ids = {p: ST.state("%s's peer_id (16 bytes)" % p, rep(b, 16)) for p, b in (("F", 0x0F), ("Q", 0x51))}
    victim3 = "203.0.113.11"
    for j in range(64):
        m3.create(0, "F", "pair", "direct", (victim3, 3000 + j), j % 8, "a candidate record", rank=1)
    q = None
    for t in range(0, 125001, 100):
        if t == 100:
            q = m3.create(t, "Q", "pair", "direct", (victim3, 4000), 0, "a candidate record", rank=1)
        m3.probe_round(t)
    q_times = m3.sends_by_path[q.id]
    assert check_gaps(m3) == [], check_gaps(m3)[:3]
    # Q is new to the IP: its first three go from the 8 kept (0.1, 0.4, 0.7 s); its fourth, due at 1.7 s, is held until the
    # filler's 56 leave the window at 60 s; its fifth is due 2 s after the fourth AS SENT
    assert q_times[:5] == [100, 400, 700, 60000, 62000], q_times
    return rec("pn8-budget", ["PN8", "§3 (the budget per destination: 64 in any 60 s, turns by peer, 8 kept for newcomers)",
               "§1 (at most 32 direct paths per peer)"],
               "three peers each list 32 ports of one IP that is not theirs and never answer; at 10 s a fourth peer lists "
               "one real address at that IP (its first two responses are lost, the third answers); 10 minutes",
               "that IP receives at most 64 probe requests on paths in Probing in any 60 s; nothing else; the fourth peer's "
               "first requests go at once, from the 8 kept, and its path is validated within its first second",
               OrderedDict([("most requests to the IP in any 60 s", worst), ("requests to the IP in all", len(times)),
                            ("the fourth peer's requests sent at (ms)", sent4), ("its path validated at (ms)", validated_at),
                            ("many newcomers at once (30 peers new to a second IP, 3 addresses each)",
                             OrderedDict([("most requests to that IP in any 60 s", worst2),
                                          ("in 120 s", len(times2))])),
                            ("rules (paths draft 17)", ["the next request to the IP: its peer has sent the fewest there in "
                                                        "the last 60 s; then the longest waiting; then the smaller peer_id; "
                                                        "then the path created first; if it may not go, none goes",
                                                        "after the first, each request a gap after the one before it as "
                                                        "sent: a held request moves everything after it"]),
                            ("a held request moves everything after it", OrderedDict([
                                ("what", "a filler peer's 64 paths take 56 requests to another IP at 0 s (the last 8 "
                                         "are kept for newcomers); Q's path, made at 0.1 s, sends three from the 8, then "
                                         "its fourth is held from 1.7 s until 60 s, and its fifth goes 2 s after that"), ("Q's requests sent at (ms)", q_times[:6])])),
                            ("peer_ids", OrderedDict((k, v.hex()) for k, v in m.peer_ids.items())),
                            ("each request to the IP: (ms, peer, path)", [[t_, p_, pid] for t_, p_, pid in m.budget_sends
                                                                           if True][:200])]))


# ---------------------------------------------------------------------------- PN6, PN7, PN30, PN34: the skip rules
def receiver():
    log = []
    m = PM.Machine("M", ["192.0.2.1", "2001:db8:0:1::5"], hubs=OrderedDict([("hA", HUB1)]),
                   tunnel=("198.18.200.0/24",), log=log, rand=Rand())
    m.hub_reported = C2
    m.listed_to["Q"] = [("203.0.113.50", 9000)]
    return m, log


def pn_skip():
    out = OrderedDict()
    m, log = receiver()
    big = [(1, 0, ("198.51.100.%d" % (i + 1), 4000)) for i in range(33)]
    out["PN6: a CAND with 33 records"] = m.on_cand(0, "Q", "s1", True, "pair", 1, big, 2)
    recs = [(1, 9, ("198.51.100.20", 4000)), (1, 0, ("198.51.100.21", 0)), (1, 0, ("224.0.0.5", 4000)),
            (1, 0, ("169.254.169.254", 80)), (1, 0, ("fe80::1", 4000)), (1, 0, ("198.18.200.5", 4000)),
            (1, 0, ("192.0.2.1", 4000)), (1, 0, (HUB1[0], 4000)), (1, 0, ("198.51.100.22", 4000))]
    out["PN6: the records"] = m.on_cand(10, "Q", "s1", True, "pair", 1, recs, 2)
    paths = [p.remote for p in m.paths.values()]
    assert paths == [("198.51.100.22", 4000)], paths
    out["PN6: the same gen again on this session"] = m.on_cand(6000, "Q", "s1", True, "pair", 1, recs, 2)
    assert out["PN6: the same gen again on this session"] == "acknowledged and ignored"
    m, log2 = receiver()
    out["PN7: 192.168.1.1:53, no prefix of the receiver's, no claim"] = m.on_cand(0, "Q", "s1", True, "pair", 1,
                                                                                  [(1, 0, ("192.168.1.1", 53))], 2)
    assert not m.paths
    m, _l = receiver()
    m.on_cand(0, "Q", "s1", True, "pair", 1, [(1, 0, ("192.168.1.1", 53)), (2, 0, (C2[0], 4444))], 2)
    claim = [p.remote for p in m.paths.values()]
    assert ("192.168.1.1", 53) in claim
    out["PN7: the same with a reflexive record at the receiver's hub-reported IP (the peer says one NAT)"] = "taken"
    m, _l = receiver()
    m.on_cand(0, "Q", "s1", True, "pair", 1, [(1, 0, (HUB1[0], 6000 + i)) for i in range(8)], 2)
    assert not m.paths
    out["PN30: 8 ports on a hub's IP"] = "every record skipped"
    m, log3 = receiver()
    m.on_cand(0, "Q", "s1", True, "pair", 1, [(2, 0, C2), (2, 0, ("203.0.113.50", 9000)), (2, 0, (C2[0], 40001)),
                                              (2, 0, ("203.0.113.60", 7000))], 2)
    got = sorted(p.remote for p in m.paths.values())
    assert got == sorted([(C2[0], 40001), ("203.0.113.60", 7000)]), got
    out["PN34"] = OrderedDict([("its own hub-reported address", "skipped"),
                               ("an address that peer observed for it and it lists to that peer", "skipped"),
                               ("the same IP, another port", "taken"),
                               ("an address observed for it only on a limited session (listed to nobody)", "taken")])
    return rec("pn6-pn7-pn30-pn34-skip-rules", ["PN6", "PN7", "PN30", "PN34", "§7.1 (refused, acknowledged and ignored; "
               "the skip rules; private ranges)"],
               "CANDs that must be refused, ignored or have records skipped",
               "33 records refused; a gen already accepted acknowledged and ignored; lane 9, port 0, multicast, "
               "169.254.169.254, fe80::1, the tunnel's range, the receiver's own address and a hub's address skipped; a "
               "private address skipped unless the receiver has its prefix or the peer claims one NAT; a hub's IP skipped "
               "at any port; the receiver's own listed addresses skipped",
               OrderedDict([("results", out), ("lines", log + log2 + log3),
                            ("the receiver", "interfaces 192.0.2.1 and 2001:db8:0:1::5; hub hA at %s; the tunnel's range "
                                             "198.18.200.0/24; its hub-reported address %s; it lists 203.0.113.50:9000 to Q "
                                             "(an address Q observed for it)" % (addr(HUB1), addr(C2)))]))


# ---------------------------------------------------------------------------- PN11, PN12, PN32, PN39, PN44: limited sessions
def pn_limited():
    log = []
    h = PM.Machine("H", ["198.18.5.1"], log=log, rand=Rand())
    five = [(1, 0, ("198.51.100.%d" % (30 + i), 4000)) for i in range(5)]
    four = five[:4]
    res = OrderedDict()
    res["PN39: gen 1, 5 records"] = h.on_cand(0, "M", "r1", True, "limited:r1", 1, five, 1, limited=True)
    res["PN39: gen 1, 4 records"] = h.on_cand(10, "M", "r1", True, "limited:r1", 1, four, 1, limited=True)
    res["PN39: a record on lane 1"] = h.on_cand(20, "M", "r1", True, "limited:r1", 2,
                                                [(1, 1, ("198.51.100.40", 4000))], 1, limited=True)
    assert [res[k] for k in res] == ["dropped whole", "applied", "dropped whole"]
    res["PN39: the two dropped whole, counted (paths draft 32, PN64 (e))"] = dict(h.counters)
    assert sum(h.counters.values()) == 2
    assert all(p.table == "limited:r1" for p in h.paths.values()) and len(h.paths) == 4
    relayed = h.create(30, "M", "limited:r1", "relayed", "hub-relay", 0, "a relayed grant", rank=3)
    fifth = h.create(31, "M", "limited:r1", "direct", ("198.51.100.50", 4000), 0, "a candidate record")
    assert relayed is not None and fifth is None
    res["PN44: a relayed grant"] = "in the limited table (not counted in its 4)"
    res["PN44: a fifth direct address"] = "no path"
    res["PN11: the pair table"] = "unchanged: %d paths" % sum(1 for p in h.paths.values() if p.table == "pair")
    assert not [p for p in h.paths.values() if p.table == "pair"]
    ml = []
    m = PM.Machine("M", ["192.0.2.1"], log=ml)
    res["PN32: two members on a restricted session, a CAND"] = m.on_cand(0, "N", "r2", True, "limited:r2", 1, four, 1,
                                                                          limited=True, members_restricted=True)
    assert res["PN32: two members on a restricted session, a CAND"] == "dropped" and not m.paths
    return rec("pn11-pn12-pn32-pn39-pn44-limited", ["PN11", "PN12 (not a hub's end of the door: PN64)", "PN32",
               "PN39 (a limited session that is not the hub's end of the door: PN64)", "PN44", "§1 (two tables; a "
               "limited table: at most 4 direct, lane 0; a relayed path in both)", "§7.1 (a limited session's lists)"],
               "lists on limited sessions, at a hub and between two members",
               "at a hub, on a limited session that is not its end of the door: over 4 records or a lane-1 record "
               "dropped whole (no CAND_ACK, gen not taken; counted, PN64 (e)), 4 records "
               "acknowledged and applied in that session's table only; a relayed path is in the table too, not counted; "
               "a fifth direct address no path; the pair table unchanged. Between two members: the CAND dropped, counted",
               OrderedDict([("results", res), ("hub's lines", log), ("member's lines", ml)]))


# ---------------------------------------------------------------------------- PN9, PN19: the list in force
def pn_list():
    log = []
    m = PM.Machine("M", ["192.0.2.1"], log=log, rand=Rand())
    a = lambda i: [(1, 0, ("198.51.100.%d" % i, 4000))]
    res = OrderedDict()
    res["gen 7 on session s1"] = m.on_cand(0, "Q", "s1", True, "pair", 7, a(1), 2)
    res["PN19: gen 1 on a new session s2"] = m.on_cand(6000, "Q", "s2", True, "pair", 1, a(2), 2)
    assert m.lists[("Q", "pair")]["session"] == "s2"
    res["gen 9 on s1, no longer the newest"] = m.on_cand(6500, "Q", "s1", False, "pair", 9, a(3), 2)
    applied = []
    for k in range(100):
        r = m.on_cand(7000 + 10 * k, "Q", "s2", True, "pair", 2 + k, a(10 + k), 2)
        applied.append(r)
    m.tick_lists(11000)
    m.tick_lists(12000)
    assert applied.count("applied") == 0 and m.lists[("Q", "pair")]["gen"] == 101
    res["PN9: 100 CANDs in a second, each a higher gen"] = "one acted on: the newest waiting (gen 101), when the 5 s were up"
    return rec("pn9-pn19-list-in-force", ["PN9", "PN19", "§7.1 (the list in force; at most one list applied per 5 s)"],
               "a new session's gen 1 after gen 7; a CAND on an older session; 100 CANDs in a second",
               "gen 1 on the new session replaces the list; one on an older session acknowledged and ignored; one list acted "
               "on every 5 s, the newest waiting kept", OrderedDict([("results", res), ("lines", log)]))


# ---------------------------------------------------------------------------- PN40, PN46: kept paths
def pn_kept():
    log = []
    m = PM.Machine("M", ["192.0.2.1"], log=log, rand=Rand())
    m.hub_reported = C2
    x = ("198.51.100.70", 4000)
    m.on_cand(0, "Q", "s1", True, "pair", 1, [(1, 0, x)], 2)
    p = next(iter(m.paths.values()))
    _p, tok = m.probe_round(0)[0]
    m.on_response(20, p.id, PM.response(tok, TAG, PM.addr18(*C2), 80), x)
    m.on_cand(6000, "Q", "s1", True, "pair", 2, [], 2)
    assert p.kept and p.id in m.paths
    for t in range(7000, 50001, 1000):
        m.on_packet_from(t, "Q", x)
        m.tick_kept(t)
    m.on_response(60000, p.id, PM.response(ST.state("an all-zero token (8 bytes)", rep(0x00, 8)), TAG, PM.addr18(*C2), 80), ("198.51.100.71", 4000))
    for t in range(51000, 90001, 1000):
        m.tick_kept(t)
    assert p.id not in m.paths
    erased_at = next(int(l.split()[0]) for l in log if "ERASE %s" % p.id in l)
    assert erased_at == 80000
    return rec("pn40-pn46-kept-paths", ["PN40", "PN46", "§7.1 (replacing a list keeps what is the same; a kept path lives "
               "on what it hears from its own address)"],
               "a Validated path whose address leaves the list; packets keep arriving from it, then stop; a response from "
               "another address", "it stays while packets authenticate from its own address; erased 30 s after the last; "
               "a response arriving from another address does not count", OrderedDict([("erased at (ms)", erased_at),
                                                                                       ("lines", log)]))


# ---------------------------------------------------------------------------- PN29, PN27
def pn29():
    log = []
    m = PM.Machine("M", ["192.0.2.1"], log=log, rand=Rand())
    m.on_cand(0, "Q", "s1", True, "pair", 1, [(1, i % 2, ("198.51.100.%d" % (100 + i), 4000)) for i in range(32)], 2)
    assert sum(1 for p in m.paths.values() if p.kind == "direct") == 32
    rel = m.create(10, "Q", "pair", "relayed", "hub2-relay", 0, "a relayed grant", rank=3)
    extra = m.create(20, "Q", "pair", "direct", ("198.51.100.200", 4000), 0, "the address the accepted RESP came from")
    assert rel is not None and extra is None
    return rec("pn29-limit", ["PN29", "§1 (at most 32 direct paths per peer; relayed not counted)"],
               "a peer's list with 32 direct records, then a relayed grant from a second hub, then a 33rd direct path",
               "the relayed path is created; the 33rd direct path is not", OrderedDict([("lines (last 3)", log[-3:])]))


def pn27():
    log = []
    m = PM.Machine("M", ["192.0.2.1"], log=log, rand=Rand())
    d = m.create(0, "Q", "pair", "direct", ("198.51.100.80", 4000), 0, "a candidate record", rank=1)
    r = m.create(0, "Q", "pair", "relayed", "hubA-relay", 0, "a relayed grant", rank=3)
    m.validate(0, d), m.validate(0, r)
    m.leases["Q"] = {"direct": False, "relayed": True}
    use = m.choose_for_data(1, "Q")
    refused = m.send(1, d, "data")
    probe = m.send(1, d, "probe")
    assert use is r and refused is False and probe is True
    m.leases["Q"] = {"direct": True, "relayed": True}
    back = m.choose_for_data(2, "Q")
    assert back is d
    return rec("pn27-lease", ["PN27", "§5 (a path carries data only while admit for that kind of path is yes)"],
               "the direct lease out and the relayed lease holding: a Validated direct path and a Validated relayed path",
               "data moves to the relayed path; the direct path carries probes (and control frames) only; when the lease "
               "holds again, data returns", OrderedDict([("data with the direct lease out", r.id), ("data after", d.id),
                                                         ("lines", log)]))


def admit():
    log = []
    m = PM.Machine("M", ["192.0.2.1"], hubs=OrderedDict([("hA", HUB1)]), log=log, rand=Rand())
    m.create(0, "Q", "pair", "direct", ("198.51.100.90", 4000), 0, "a candidate record")
    m.create(0, "Q", "pair", "relayed", "hA-relay", 0, "a relayed grant", rank=3)
    m.admit_changed(1, "Q", False)
    assert not [p for p in m.paths.values() if p.peer == "Q"]
    m.admit_changed(2, "Q", True, relayed=["hA-relay"])
    kinds = sorted((p.kind, p.cause) for p in m.paths.values() if p.peer == "Q")
    assert kinds == [("relayed", "a relayed grant")]
    return rec("admit-erases", ["§4 (admit no: erase)", "§4 ('When admit(peer) becomes no')"],
               "admit for a peer becomes no, then yes again", "every path to it is erased; when admit is yes again the "
               "relayed paths come back (and a hub's roster path, for a hub); the candidates' come with the next list",
               OrderedDict([("lines", log)]))


def pa0_1():
    """§0, PN5's first case: a probe request replayed from a forged source after the original arrived: no response."""
    si, sr = sessions()
    log = []
    m = PM.Machine("R", ["198.18.9.9"], log=log)
    pkt = si.seal(PM.request(TOKEN, TAG), lane=0, flags=FLAG_PROBE)
    answered = []
    for t, src in ((0, C2), (50, ("203.0.113.99", 6000))):
        pt = m.open_wire(sr, pkt)
        if pt is None:
            m.emit(t, "NEVER ARRIVED", "(the replay window drops the copy from %s:%d: it answers nothing, marks nothing)" % src)
            continue
        answered.append(m.on_request(t, "I", src, "s0", pt, len(pkt)))
    assert len(answered) == 1 and answered[0][0] == C2 and not m.paths
    assert not [x for x in m.sent_to if x[1] == "203.0.113.99"]
    return rec("pa0-1-replayed-probe", ["PN5 (its first case)", "§0: a packet authenticates only if the replay window takes "
               "it as new; a replay answers nothing, marks nothing alive, is counted in no report"],
               "a probe request, then the same packet replayed from a forged source after the original arrived",
               "no response to the replay; nothing sent to the forged address",
               OrderedDict([("the request packet (sealed, set 1)", pkt.hex()), ("lines", log)]))


@HG.stating                 # its RELAY_OPEN is given to the hub through relayvec._open: stated with its fields
def pa3_7():
    """§1 cause 2, §3: a relayed path is validated by a probe through it, here through relay.py's hub (the envelope of
    Relay §1 and §4), sealed under the pair's restricted session (K5P's V1, suite 1): first contact."""
    from . import relayvec as RX
    si, sr = sessions()
    I, R, hub, hub_addr, pa, pb = RX._world(lanes=1)
    RX._open(I, R, hub, pa, pb, 1)
    la, lb = [], []
    A = PM.Machine("A", ["198.18.0.1"], log=la, rand=Rand([TOKEN, TAG]))
    B = PM.Machine("B", ["198.18.0.2"], log=lb)
    p = A.grant(0, "B", "limited:v1", "the hub's relayed path to B, lane 0")
    assert p.state == "Probing" and pa.paths[(RX.HUB, R.peer_id, 0)] == "Probing"
    blocked = A.send(1, p, "data")
    assert blocked is False
    (p_, tok), = [(q, t_) for q, t_ in [(p, A.rand(8))]]
    p.outstanding[tok] = (10, 80)
    req = PM.request(tok, TAG)
    k5p = si.seal(req, lane=0, flags=FLAG_PROBE)
    env, _name = pa.send(RX.HUB, R.peer_id, 0, k5p)
    out, _note = RX._hop(hub, env, RX.A_ADDR, 10)
    _h, _other, _lane, inner, _n = pb.receive(out, hub_addr)
    pt = B.open_wire(sr, inner)
    resp = B.on_relayed_request(20, "A", pt, len(inner), table="limited:v1")
    rk5p = sr.seal(resp, lane=0, flags=FLAG_PROBE)
    env2, _ = pb.send(RX.HUB, I.peer_id, 0, rk5p)
    out2, _ = RX._hop(hub, env2, RX.B_ADDR, 20)
    _h, _other, _lane, inner2, _n = pa.receive(out2, hub_addr)
    got = A.open_wire(si, inner2)
    assert p.state == "Probing", "nothing but the probe's response validates it"
    assert A.on_response(30, p.id, got, "relayed") and p.state == "Validated"
    pa.paths[(RX.HUB, R.peer_id, 0)] = "Validated"
    assert A.send(31, p, "data")
    return rec("pa3-7-relayed-probe", ["PA3.7 (§3: 'A relayed path is validated the same way, by a probe through it')",
               "§1 cause 2 (a grant creates a relayed path in Probing)", "§1 (a pair's first contact: the restricted "
               "session's limited table, the granted relayed path in it)", "§2 (on a relayed path observed is zeros; the "
               "response back along the same relayed path)"],
               "a relayed path granted by the hub; a probe request sealed under the pair's restricted session, carried in "
               "a relay envelope through the hub; its response back the same way",
               "the path stays in Probing at the grant, and nothing but probes go on it; the response through it validates it",
               OrderedDict([("request (K5P, sealed)", k5p.hex()), ("request in its envelope, A to the hub", env.hex()),
                            ("as the hub sent it on to B", out.hex()), ("response (K5P, sealed)", rk5p.hex()),
                            ("response in its envelope, B to the hub", env2.hex()), ("as the hub sent it on to A", out2.hex()),
                            ("A's lines", la), ("B's lines", lb)]))


def pa7_2():
    log = []
    m = PM.Machine("M", ["192.0.2.1"], log=log)
    m.hub_reported = C2
    ifaces = [("192.0.2.1", "lan"), ("2001:db8:0:1::5", "lan"), ("127.0.0.1", "loopback"), ("169.254.3.4", "lan"),
              ("fe80::5", "lan"), ("198.18.200.1", "tunnel"), ("198.18.201.1", "other-tunnel"),
              ("198.18.202.1", "point-to-point")]
    lst = m.candidates("Q", ifaces, [51820, 51821], observed_by_peer=("203.0.113.50", 9000))
    want = [(1, 0, ("192.0.2.1", 51820)), (1, 1, ("192.0.2.1", 51821)), (1, 0, ("2001:db8:0:1::5", 51820)),
            (1, 1, ("2001:db8:0:1::5", 51821)), (2, 0, C2), (2, 0, ("203.0.113.50", 9000))]
    assert lst == want, lst
    return rec("pa7-2-what-a-machine-lists", ["PA7.2 (§7.1: 'What a machine lists')"],
               "a machine with two LAN addresses, loopback, two link-local addresses, its tunnel, another tunnel and a "
               "point-to-point interface; two lanes; a hub-reported address; an address one peer observed for it",
               "host candidates for each lane's port on the two LAN addresses only; the hub-reported address; the "
               "peer's observed address, to that peer only; nothing else",
               OrderedDict([("interfaces", [OrderedDict([("address", ip), ("kind", k)]) for ip, k in ifaces]),
                            ("the list (kind, lane, address)", [[k, ln, addr(a_)] for k, ln, a_ in lst]),
                            ("CAND body (gen 1)", cand_body(1, lst).hex())]))


RECORDS = (pv1, pv2, pv3, pv5, pv8, pn_responses, pn3, pn4_pn13, pn8, pn_skip, pn_limited, pn_list, pn_kept, pn29, pn27,
           admit, pa0_1, pa3_7, pa7_2)


def main(out_dir):
    from . import pathsclockvec as K
    from . import pathsrestvec as PRV
    from . import paths77 as P77
    from . import pn52 as PN52
    from . import pn53 as PN53
    from . import pn54 as PN54
    from . import pn55 as PN55
    from . import pn56 as PN56
    from . import pn57 as PN57
    from . import pn62 as PN62
    from . import pn63 as PN63
    from . import pn64 as PN64
    os.makedirs(out_dir, exist_ok=True)
    hashes = OrderedDict()
    for f in RECORDS + K.RECORDS + PRV.RECORDS + P77.RECORDS + PN52.RECORDS + PN53.RECORDS + PN54.RECORDS \
            + PN55.RECORDS + PN56.RECORDS + PN57.RECORDS + PN62.RECORDS + PN63.RECORDS + PN64.RECORDS:
        r = HG.checked(f.__name__, f)       # refused if a frame its driver gave by hand is not stated
        body = json.dumps(r, indent=1) + "\n"
        with open(os.path.join(out_dir, r["record"] + ".json"), "w") as fh:
            fh.write(body)
        hashes[r["record"]] = (r["spec rows"], hashlib.sha256(body.encode()).hexdigest())
    return hashes
