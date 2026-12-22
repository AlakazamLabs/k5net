#!/usr/bin/env python3
"""Writes interop/scenarios/S*.json (INTEROP.md §7) from §10's fixed inputs. Python standard library only.

A scenario file holds: the world (§3.2), each peer's randomness table (§3.4: each label a list consumed in order, the last
value repeating), the latency, the drops, duplicates and injections (each a matcher on the datagrams a peer sends, §4), the
hand actions by instant, the end instant, the inspection, and the vector checks that interop/checks.py runs."""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from k5pref import fixtures as F                         # noqa: E402
from k5pref.scenarios import hs_inputs, ex_inputs        # noqa: E402
from k5pref.wire import T_INIT, T_CONF, T_DATA           # noqa: E402

A_ADDR, B_ADDR = "192.0.2.1:51820", "198.18.0.2:40000"
IP = F.ip_packet.hex()


def ident(s, kem, ed, mldsa):
    return {"s": s.hex(), "kem_seed": kem.hex(), "ed": ed.hex(), "mldsa": mldsa.hex()}


def world(b_hub=False, a_join=None, peers=("A", "B"), attackers=()):
    w = {"network": {"id": F.network_id.hex(), "epoch": F.roster_epoch, "head": F.roster_head.hex()},
         "identities": {"I": ident(F.s_i, F.kem_seed_static_i, F.ed_pub_i, F.mldsa_pub_i),
                        "R": ident(F.s_r, F.kem_seed_static_r, F.ed_pub_r, F.mldsa_pub_r)},
         "members": ["I", "R"], "hubs": [], "peers": {}, "attackers": list(attackers)}
    if "A" in peers:
        w["peers"]["A"] = {"logical": A_ADDR, "me": "I", "peer": "R"}
        if a_join:
            w["peers"]["A"]["join"] = a_join
    if "B" in peers:
        w["peers"]["B"] = {"logical": B_ADDR, "me": "R", "peer": "I", "hub": 1 if b_hub else 0}
        if b_hub:
            w["peers"]["B"]["invites"] = [F.join_code]
    return w


PAIR_KEY = "5c" * 32        # S15, S16: a pair key both hold, as if an exchange had made it (INTEROP §3.2, PAIRKEY)


def keyed_world(hub=False):
    """Both hold PAIR_KEY (A, I, is O; B, R, is R: §8.2), Idle. With hub, B is the hub and A its member."""
    w = world()
    w["peers"]["A"]["pairkeys"] = [{"peer": "R", "slot": "current", "key": PAIR_KEY, "role": "O"}]
    w["peers"]["B"]["pairkeys"] = [{"peer": "I", "slot": "current", "key": PAIR_KEY, "role": "R"}]
    if hub:
        w["members"], w["hubs"] = ["I"], ["R"]
        w["peers"]["B"]["hub"] = 1
    return w


def hx(b):
    return b.hex()


def rand(init_ks=(), resp_ks=(), ex_R=(), ex_O=()):
    """One peer's table: its INITs are handshakes init_ks (§10's numbering), its RESPs answer handshakes resp_ks, in
    order; as R it begins exchanges ex_R, as O it answers ex_O."""
    t = {"bk": [hx(F.bk)], "rk": [hx(F.rk)], "cookie_nonce": [hx(F.cookie_nonce)], "jitter": ["00"]}
    if init_ks:
        t["index_i"] = [hx(hs_inputs(k)["index_i"]) for k in init_ks]
        t["e_i"] = [hx(hs_inputs(k)["e_i"]) for k in init_ks]
        t["kem_eph"] = [hx(hs_inputs(k)["kem_seed"]) for k in init_ks]
    if resp_ks:
        t["index_r"] = [hx(hs_inputs(k)["index_r"]) for k in resp_ks]
        t["e_r"] = [hx(hs_inputs(k)["e_r"]) for k in resp_ks]
        t["kem_m"] = [hx(hs_inputs(k)["m"]) for k in resp_ks]
    if ex_R:
        t["xid"] = [hx(ex_inputs(k)["xid"]) for k in ex_R]
        t["pair_m_R"] = [hx(ex_inputs(k)["m_R"]) for k in ex_R]
    if ex_O:
        t["pair_m_O"] = [hx(ex_inputs(k)["m_O"]) for k in ex_O]
    return t


def base(sid, title, **kw):
    sc = {"id": sid, "title": title, "suites": [1, 2], "clock": "stepped", "latency_ms": 0, "world": world(),
          "rand": {"A": rand(init_ks=range(1, 9), ex_O=range(1, 4)), "B": rand(resp_ks=range(1, 9), ex_R=range(1, 4))},
          "hand": [[0, "A", "HANDSHAKE"]], "drops": [], "dups": [], "injects": [], "end_ms": 1000, "checks": []}
    sc.update(kw)
    return sc


def send(t, who, lane=0, cls=0, data=IP):
    return [t, who, "SEND lane=%d class=%d data=%s" % (lane, cls, data)]


def scenarios():
    out = []
    out.append(base("S1", "V1: a first contact", latency_ms=1, end_ms=4, checks=["v01"]))
    out.append(base("S2", "V1, V8, V2", checks=["v08", "v02", "s2"]))
    out.append(base("S3", "a cookie under load (V4, V5)", hand=[[0, "B", "LOAD on"], [1, "A", "HANDSHAKE"]],
                    checks=["v04"]))
    out.append(base("S4", "INIT fragments (V6)", hand=[[0, "A", "SMALL addr=%s on" % B_ADDR], [0, "A", "HANDSHAKE"]],
                    checks=["v06"]))
    # S4b: the INIT fragments sent on the cookie reply and at the 1 s resend are lost, so the 3 s resend runs (total 4)
    out.append(base("S4b", "INIT fragments, the first two transmissions lost (V18)",
                    hand=[[0, "A", "SMALL addr=%s on" % B_ADDR], [0, "A", "HANDSHAKE"]],
                    drops=[{"from": "A", "type": 0x05, "before_ms": 2000}], end_ms=4000, checks=["frag-total-4"]))
    hand5 = [[0, "A", "HANDSHAKE"]]
    for t in range(1000, 41000, 1000):
        for who, off in (("A", 0), ("B", 500)):
            hand5.append(send(t + off, who, 0, 0))
            hand5.append(send(t + off, who, 1, 2))
    for t in (10000, 20000, 30000):
        for who, off in (("A", 0), ("B", 500)):
            hand5.append([t + off, who, "PHASE lane=0"])
            hand5.append([t + off, who, "PHASE lane=1"])
    hand5.sort(key=lambda h: h[0])
    out.append(base("S5", "phase rekeys to phase 3 on two lanes (V10)", hand=hand5, end_ms=41000,
                    drops=[{"from": "A", "type": T_DATA, "lane": 1, "phase": 2},
                           {"from": "B", "type": T_DATA, "lane": 1, "phase": 2}], checks=["s5"]))
    out.append(base("S6", "a lost CONF", drops=[{"from": "A", "type": T_CONF, "nth_of_type": 1}], checks=["s6"]))
    body = lambda tag: (tag.encode() + bytes(range(8))).hex()                       # noqa: E731
    hand7 = [[0, "A", "HANDSHAKE"],
             [1000, "A", "CONTROL ctype=20 body=%s" % body("J_HELLO")],
             [2000, "B", "CONTROL ctype=21 body=%s" % body("J_NONCE")],
             [3000, "A", "CONTROL ctype=22 body=%s" % body("J_REVEAL")],
             [4000, "B", "CONTROL ctype=23 body=%s" % body("J_DONE")],
             [5000, "A", "CONTROL ctype=11 body=%s" % body("GET_ENTRIES")],
             [6000, "A", "CONTROL ctype=13 body=%s" % body("HEARTBEAT")],
             [7000, "B", "CONTROL ctype=12 body=%s" % body("ENTRY")]]
    out.append(base("S7", "the join to J_DONE (V3, V14)", world=world(b_hub=True, a_join=F.join_code), hand=hand7,
                    end_ms=8000, checks=["v03", "s7"]))
    out.append(base("S8", "the pair-key exchange with PK3 lost (V9)", suites=[2],
                    hand=[[0, "A", "HANDSHAKE"], [300, "B", "HANDSHAKE"]], end_ms=11000,
                    rand={"A": rand(init_ks=[1], resp_ks=[2], ex_O=[1, 2]), "B": rand(init_ks=[2], resp_ks=[1], ex_R=[1, 2])},
                    drops=[{"from": "B", "type": T_DATA, "nth_of_type": 3}], checks=["v09"]))   # the ACK, PK1, then PK3
    out.append(base("S9a", "an abandoned simultaneous handshake (B first)", latency_ms=10,
                    hand=[[0, "A", "HANDSHAKE"], [10000, "B", "HANDSHAKE"], [10025, "A", "HANDSHAKE"]], end_ms=12000,
                    rand={"A": rand(init_ks=[1, 2, 4, 5, 6], resp_ks=[3, 7, 8], ex_O=[1, 2]),
                          "B": rand(init_ks=[3, 7, 8], resp_ks=[1, 2, 4, 5, 6], ex_R=[1, 2])}, checks=["s9a"]))
    out.append(base("S9b", "a simultaneous handshake (A first)", latency_ms=10,
                    hand=[[0, "A", "HANDSHAKE"], [10000, "A", "HANDSHAKE"], [10025, "B", "HANDSHAKE"]], end_ms=12000,
                    rand={"A": rand(init_ks=[1, 2, 3, 5, 6], resp_ks=[4, 7, 8], ex_O=[1, 2]),
                          "B": rand(init_ks=[4, 7, 8], resp_ks=[1, 2, 3, 5, 6], ex_R=[1, 2])}, checks=["s9b"]))
    out.append(s10())
    out.append(base("S11", "a replayed transport packet (N24, N11)", hand=[[0, "A", "HANDSHAKE"], send(1000, "A")],
                    dups=[{"from": "A", "type": T_DATA, "at": 1000}],
                    injects=[{"at": 2000, "to": "B", "from": A_ADDR, "of": "A", "type": T_CONF, "nth_of_type": 2}],
                    end_ms=3000, checks=["s11"]))
    out.append(base("S12", "V2 in the other role (B starts a handshake)", hand=[[0, "A", "HANDSHAKE"], [5000, "B", "HANDSHAKE"]],
                    rand={"A": rand(init_ks=[1, 2, 4], resp_ks=[3], ex_O=[1, 2]), "B": rand(init_ks=[3], resp_ks=[1, 2, 4], ex_R=[1, 2])},
                    end_ms=6000, checks=["s12"]))
    # S14 (job 86): B under load from 0; A's first contact at 60 s (a cookie under B's first rk, R0); a handshake by hand
    # at 119,975 ms whose RESP is built before 120 s (biscuit under K0) and whose CONF reaches B after (B's first turn
    # at or after 120 s makes K1 and R1 first); another at 120,100 ms with the cookie of 60 s (under R0, now previous)
    ra, rb = rand(init_ks=range(1, 9), ex_O=range(1, 4)), rand(resp_ks=range(1, 9), ex_R=range(1, 4))
    ra["bk"], ra["rk"] = [hx(F.bk), "64" * 32], [hx(F.rk), "74" * 32]
    rb["bk"], rb["rk"] = [hx(F.bk), "61" * 32], [hx(F.rk), "71" * 32]
    out.append(base("S14", "bk and rk made anew at 120 s, with a cookie and a biscuit across it", latency_ms=10,
                    hand=[[0, "B", "LOAD on"], [60000, "A", "HANDSHAKE"], [119975, "A", "HANDSHAKE"],
                          [120100, "A", "HANDSHAKE"]], rand={"A": ra, "B": rb}, end_ms=121000, checks=["s14"]))
    # S15 (K5P drafts 69, 73; N69 (a), (b)): A and B hold a pair key and no session. A's handshake at 0; B's lease for A
    # runs out at 0 (B's turn comes after A's INIT is sent, so during the handshake): the session is normal at A and
    # control-only at B. A's IP packet at 1 s is refused at B; B's lease is back at 2 s and both send an IP packet then
    out.append(base("S15", "a control-only session whose lease returns (N69)", latency_ms=1,
                    world=keyed_world(),
                    hand=[[0, "A", "HANDSHAKE"], [0, "B", "LEASE out peer=I"], send(1000, "A"),
                          [2000, "B", "LEASE back peer=I"], send(2000, "A"), send(2000, "B")],
                    rand={"A": rand(init_ks=range(1, 9)), "B": rand(resp_ks=range(1, 9))}, end_ms=3000, checks=["s15"]))
    # S16 (K5P §2, drafts 69 and 72): B a hub, A its member, holding a pair key. The suspension is in force at both from
    # 0 (B: SUSPEND peer=I on; A: SUSPEND me on); A's handshake at 1 ms makes the door at both ends. At 1000 ms it ends at
    # both at once: B sends one last HEAD on the door and erases it; A erases its end and handshakes with B at once
    out.append(base("S16", "a door ending at both ends at once", latency_ms=1,
                    world=keyed_world(hub=True),
                    hand=[[0, "B", "SUSPEND peer=I on"], [0, "A", "SUSPEND me on"], [1, "A", "HANDSHAKE"],
                          [1000, "A", "SUSPEND me off"], [1000, "B", "SUSPEND peer=I off"]],
                    rand={"A": rand(init_ks=range(1, 9)), "B": rand(resp_ks=range(1, 9))}, end_ms=2000, checks=["s16"]))
    hand13 = [[0, "A", "HANDSHAKE"]]
    for i in range(100):
        t = 1000 + 20 * i
        hand13 += [send(t, "A", 0, 0), send(t, "A", 1, 2), send(t + 10, "B", 0, 0), send(t + 10, "B", 1, 2)]
    out.append(base("S13", "wall clock smoke", clock="wall", suites=[2], hand=hand13, end_ms=5000, checks=["s13"]))
    return out


def s10():
    """N63's INITs injected at B (B alone, LOAD_RATE 4, suite 1), from vectors/n63-load-rule.json."""
    with open(os.path.join(os.path.dirname(HERE), "vectors", "n63-load-rule.json")) as f:
        n63 = json.load(f)
    srcs = []
    injects = []
    for s in n63["steps"]:
        if s["from"] not in srcs:
            srcs.append(s["from"])
        injects.append({"at": int(round(s["t"] * 1000)), "to": "B", "from": s["from"], "bytes": s["INIT"]})
    t = {"bk": [hx(F.bk)], "rk": [hx(F.rk)], "cookie_nonce": [hx(F.cookie_nonce)], "jitter": ["00"],
         "index_r": [hx(F.index_r)], "e_r": [hx(F.e_r)], "kem_m": [hx(F.m_handshake)]}
    w = world(peers=("B",), attackers=srcs)
    w["peers"]["B"]["load_rate"] = 4
    return {"id": "S10", "title": "N63's load rule", "suites": [1], "clock": "stepped", "latency_ms": 0, "world": w,
            "rand": {"B": t}, "hand": [], "drops": [], "dups": [], "injects": injects, "end_ms": 5000, "checks": ["n63"]}


def main():
    d = os.path.join(HERE, "scenarios")
    os.makedirs(d, exist_ok=True)
    for sc in scenarios():
        with open(os.path.join(d, sc["id"] + ".json"), "w") as f:
            json.dump(sc, f, indent=1)
            f.write("\n")
    print("wrote %d scenarios" % len(scenarios()))


if __name__ == "__main__":
    main()
