"""Test-vector generation (spec §10).

    python3 -I -m k5pref.vectors OUTDIR

Runs every primitive known-answer test first; a failing KAT stops
everything. Then writes one JSON file and one .txt per vector set.
Every value is produced by running the reference's initiator against its
responder, and every positive set is checked to interoperate.
"""

import json
import os
import sys
import unittest
from collections import OrderedDict

from . import fixtures as F
from .primitives import HASH, MAC, x25519_public, hkdf_expand
from .handshake import (Identity, Initiator, SymState, bk_suite, seal_biscuit, parse_biscuit_plaintext,
                        join_keys, cookie_value, resp_frag_key, resp_mac_key, mac1_key, cookie_seal_key)
from .responder import Responder, Roster, RosterEntry, Invite, PairKeyStore
from .keyupdate import phase_chain, LaneReceiver, lane_secret0
from .transport import Session
from .fragments import cut, FragmentResponder, RespReassembly
from .control import split, parse as parse_frame, Reassembler
from . import pairkey as PKM
from . import handgiven as HG
from .wire import Z8, Z32, T_INIT, T_RESP, le32, Drop


def hx(v):
    if isinstance(v, (bytes, bytearray)):
        return bytes(v).hex()
    if isinstance(v, dict):
        return OrderedDict((k, hx(x)) for k, x in v.items())
    if isinstance(v, (list, tuple)):
        return [hx(x) for x in v]
    return v


# ------------------------------------------------------------------ the cast

def identities():
    I = Identity(s=F.s_i, kem_seed=F.kem_seed_static_i, ed_pub=F.ed_pub_i, mldsa_pub=F.mldsa_pub_i)
    R = Identity(s=F.s_r, kem_seed=F.kem_seed_static_r, ed_pub=F.ed_pub_r, mldsa_pub=F.mldsa_pub_r)
    return I, R


def roster_of(*idents, hub=None):
    ro = Roster()
    for i in idents:
        ro.add(RosterEntry(i, kind="hub" if i is hub else "member"))
    return ro


def rand_table(**over):
    t = {"bk": F.bk, "rk": F.rk, "index_r": F.index_r, "e_r": F.e_r, "kem_m": F.m_handshake,
         "cookie_nonce": F.cookie_nonce}
    t.update(over)
    return F.FixedRand(t)


def make_responder(R, roster, rand=None, **kw):
    return Responder(me=R, network_id=F.network_id, roster=roster, rand=rand or rand_table(),
                     roster_epoch=F.roster_epoch, roster_head=F.roster_head, lanes_max=F.lanes_max_r, **kw)


def make_initiator(suite, I, S_r, trace=None, **kw):
    args = dict(suite=suite, network_id=F.network_id, me=I, S_r=S_r, e_i=F.e_i,
                kem_seed=F.kem_seed_ephemeral, sender_index=F.index_i, roster_epoch=F.roster_epoch,
                roster_head=F.roster_head, lanes_offered=F.lanes_offered, trace=trace)
    args.update(kw)
    return Initiator(**args)


def identities_record(I, R):
    return OrderedDict([
        ("initiator", OrderedDict([("s", I.s), ("S", I.S), ("ekS", I.ekS), ("HASH(ekS)", HASH(I.ekS)),
                                   ("ed25519_pub", I.ed_pub), ("mldsa_pub", "17 x 1952"), ("peer_id", I.peer_id)])),
        ("responder", OrderedDict([("s", R.s), ("S", R.S), ("ekS", R.ekS), ("HASH(ekS)", HASH(R.ekS)),
                                   ("ed25519_pub", R.ed_pub), ("mldsa_pub", "18 x 1952"), ("peer_id", R.peer_id)])),
    ])


# ------------------------------------------------------------------ one full handshake

def run_handshake(suite, I, R, *, responder=None, initiator=None, src=F.src, now=0.0, conf_now=0.1,
                  before_conf=None):
    """INIT -> RESP -> CONF -> ACK, recording every intermediate value."""
    ti, tr, tresp_i = [], [], []
    ini = initiator or make_initiator(suite, I, R.S, trace=ti)
    if initiator is not None:
        ti = None
    resp = responder or make_responder(R, roster_of(I, R))
    init_pkt = ini.init_packet(ini.cookie)
    out = resp.handle_init(init_pkt, src, now, trace=tr)
    resp_pkt = out[0][0]
    if resp_pkt[0] != T_RESP:
        raise AssertionError("expected a RESP, got type %d" % resp_pkt[0])
    d = resp.last_resp_detail
    sess_i, conf = ini.process_resp(resp_pkt, trace=tresp_i)
    if before_conf:
        before_conf(resp)
    ack = resp.handle_conf(conf, src, conf_now)[0][0]
    sess_r = resp.sessions[resp_pkt[4:8]]
    kind, pt = ini.on_session_packet(ack, conf_now)
    assert kind == "empty" and pt == b""
    assert sess_i.th == sess_r.th and sess_i.c_i2r == sess_r.c_i2r and sess_i.exporter == sess_r.exporter
    rec = OrderedDict()
    rec["suite"] = suite
    rec["INIT"] = OrderedDict([
        ("E_i", ini.E_i), ("ek_i", ini.ek_i), ("sealed ek_i", ini.sealed_ek), ("sealed S_i", ini.sealed_S),
        ("payload1", ini.payload1), ("sealed payload1", ini.sealed_p1),
        ("mac1 key = HASH(\"k5p mac1\" ‖ S_r)", mac1_key(R.S if R else ini.S_r)),
        ("mac1", init_pkt[1368:1384]), ("mac2", init_pkt[1384:1400]), ("bytes", init_pkt),
        ("rmk", ini.rmk),
    ])
    rec["RESP"] = OrderedDict([
        ("E_r", d["E_r"]), ("ct", d["ct"]), ("ss", d["ss"]), ("sealed ct", resp_pkt[44:1148]),
        ("psk", d["psk"]), ("restricted flag", int(d["restricted"])),
        ("payload2", d["payload2"]), ("sealed payload2", resp_pkt[1148:1188]),
        ("biscuit_no", d["biscuit_no"]), ("bk_suite", bk_suite(resp.bk[0] if resp.bk_prev is None else resp.bk_prev[0], suite)),
        ("biscuit plaintext", d["biscuit_plaintext"]), ("biscuit", d["biscuit"]),
        ("mac1 = MAC(rmk, bytes 0..1340)", resp_pkt[1340:1356]), ("mac2", resp_pkt[1356:1372]),
        ("bytes", resp_pkt),
    ])
    if ti is not None:
        rec["trace: initiator, INIT"] = ti
    rec["trace: responder, INIT and RESP"] = tr
    rec["trace: initiator, RESP"] = tresp_i
    rec["session"] = session_record(sess_i)
    rec["CONF"] = conf
    rec["ACK"] = ack
    rec["session kind (initiator, responder)"] = [sess_i.kind, sess_r.kind]
    return rec, ini, resp, sess_i, sess_r


def session_record(s):
    r = OrderedDict([("th", s.th), ("c_i2r", s.c_i2r), ("c_r2i", s.c_r2i), ("exporter", s.exporter)])
    for dname, c in (("i2r", s.c_i2r), ("r2i", s.c_r2i)):
        for L in range(min(2, s.lanes)):
            ls0 = lane_secret0(c, L)
            r["lane %d %s" % (L, dname)] = [OrderedDict([("phase", p), ("ls", ls), ("key", k), ("iv", iv)])
                                           for p, (ls, k, iv) in enumerate(phase_chain(ls0, 6))]
    return r


def transport_per_phase(sess_i, sess_r):
    """§10 (draft 17): one sealed packet per phase p = 0..5, initiator to
    responder, class 0, no flag bit, phase advanced by hand.
    Normal session: lanes 0 and 1, plaintext 32 bytes of 0xA0 + p, counter
    p + 1 on lane 0 and p on lane 1. Restricted or join session: lane 0
    only, an empty packet, counter p + 1."""
    limited = sess_r.kind in ("restricted", "control-only", "join")
    out = []
    for L in ((0,) if limited else range(min(2, sess_i.lanes))):
        tx = sess_i.tx[L]
        for p in range(6):
            if p > 0:
                tx.advance()
            pt = b"" if limited else F.transport_pt(p)
            pkt = sess_i.seal(pt, lane=L)
            kind, got = sess_r.open(pkt)
            assert got == pt and tx.phase == p and kind == ("empty" if limited else "ip")
            assert int.from_bytes(pkt[8:16], "little") == (p + 1 if L == 0 else p)
            assert pkt[3] == p and sess_r.rx[L].p == p
            out.append(OrderedDict([("lane", L), ("phase", p), ("counter", int.from_bytes(pkt[8:16], "little")),
                                    ("plaintext", pt), ("packet", pkt)]))
    return out


def side_record(si, sr):
    """§10 (draft 19): V1's per-phase packets are a side record of what its keys
    would seal; they are not part of the run. So they are made on copies and the
    run's sessions stay as CONF and ACK left them."""
    import copy
    return transport_per_phase(copy.deepcopy(si), copy.deepcopy(sr))


# ------------------------------------------------------------------ V1, V8, V2: one run (§10)

class Ctx:
    def __init__(self, me, peer, sessions, rand):
        self.me, self.peer, self._s, self.rand = me, peer, sessions, rand

    def sessions(self):
        return self._s


def _exchange(I, R, si, sr):
    """V8: the pair-key exchange in V1's restricted session (first contact)."""
    rI, rR = PKM.roles(I.peer_id, R.peer_id)
    side = {"I": (I, si, R), "R": (R, sr, I)}
    ref_name = "I" if rI == "R" else "R"
    oth_name = "R" if ref_name == "I" else "I"
    me_R, sess_R, peer_R = side[ref_name]
    me_O, sess_O, peer_O = side[oth_name]
    rnd = F.FixedRand({"xid": F.xid, "pair_m_R": F.m_pair_R, "pair_m_O": F.m_pair_O})
    refresher = PKM.Refresher(Ctx(me_R, peer_R, [sess_R], rnd))
    other = PKM.Other(Ctx(me_O, peer_O, [sess_O], rnd))
    frames = []
    reasm = {"R": Reassembler(), "O": Reassembler()}

    def deliver(frm, sends, to_sess, name):
        res = []
        for sess, ctype, body in sends:
            msg_no = len([f for f in frames if f["from"] == frm])
            fr = split(ctype, msg_no, body)[0]
            with HG.machine_made():            # the pair-key machines' own frames; the record lists each, with its body
                pkt = sess.seal(fr, lane=0)
            kind, pt = to_sess.open(pkt)
            assert kind == "control"
            ct, b = reasm[name].add(parse_frame(pt), 0.0)
            frames.append(OrderedDict([("from", frm), ("ctype", ctype), ("msg_no", msg_no), ("body", body),
                                       ("frame", fr), ("phase", pkt[3]), ("counter", int.from_bytes(pkt[8:16], "little")),
                                       ("packet", pkt)]))
            res.append((ct, b))
        return res

    def run(mach, sess, got, expect_out=True):
        sends = []
        for ct, b in got:
            s_, v = mach.on_frame(sess, ct, b, 0.0)
            assert v is None, v
            sends += s_
        assert bool(sends) == expect_out
        return sends

    sends = refresher.handshake_completed(sess_R, Z8, 0.0)      # §8.5: R sends PK1 on a restricted session
    sends = run(other, sess_O, deliver("R", sends, sess_O, "O"))             # PK2
    sends = run(refresher, sess_R, deliver("O", sends, sess_R, "R"))         # PK3
    sends = run(other, sess_O, deliver("R", sends, sess_O, "O"))             # PK_ACK
    run(refresher, sess_R, deliver("O", sends, sess_R, "R"), expect_out=False)
    assert refresher.store.current == other.store.current and refresher.state == "Idle" and other.state == "Idle"
    return refresher, other, ref_name, frames


def chain_run(suite, upto="v2"):
    """§10 (draft 17): V1, V8 and V2 are one run on the same two processes."""
    I, R = identities()
    v1, ini1, resp, si1, sr1 = run_handshake(suite, I, R)
    assert si1.kind == "restricted" and sr1.kind == "restricted"
    v1["transport, one packet per phase"] = side_record(si1, sr1)
    refresher, other, ref_name, frames = _exchange(I, R, si1, sr1)
    x = dict(I=I, R=R, resp=resp, ini=ini1, si=si1, sr=sr1, v1=v1, refresher=refresher, other=other,
             ref_name=ref_name, frames=frames)
    if upto == "v8":
        return x
    # V2: the next handshake, naming the pair key (R in Idle after PK_ACK names its current key).
    pk, pkid = (refresher if ref_name == "I" else other).named_key()
    resp_store = other.store if ref_name == "I" else refresher.store
    resp.pair_keys[I.peer_id] = resp_store
    resp.rand = F.FixedRand({"index_r": F.index_r_2, "e_r": F.e_r_2, "kem_m": F.m_handshake_2})
    ini2 = make_initiator(suite, I, R.S, trace=[], e_i=F.e_i_2, kem_seed=F.kem_seed_ephemeral_2,
                          sender_index=F.index_i_2, pair_key_id=pkid, pair_key=pk)
    v2, ini2, resp, si2, sr2 = run_handshake(suite, I, R, responder=resp, initiator=ini2, now=1.0, conf_now=1.1)
    v2["trace: initiator, INIT"] = ini2.trace
    assert si2.kind == "normal" and sr2.kind == "normal"
    assert sr2.biscuit_no == 2 and resp.last_used[("peer", I.peer_id)] == 2 and resp.bk[0] == F.bk
    v2["pair_key_id named"] = pkid
    v2["pair_key (psk)"] = pk
    v2["transport, one packet per phase"] = transport_per_phase(si2, sr2)
    x.update(v2=v2, ini2=ini2, si2=si2, sr2=sr2, pk=pk, pkid=pkid)
    return x


def pair_exchange(suite):
    """V1 then V8, fresh (for vectors and negatives that need a pair key)."""
    return chain_run(suite, upto="v8")


def v1_session(suite):
    I, R = identities()
    rec, ini, resp, si, sr = run_handshake(suite, I, R)
    return I, R, ini, resp, si, sr


# ------------------------------------------------------------------ the sets

def set_v1():
    I, R = identities()
    out = OrderedDict([("id", "V1"), ("what", "zero psk, restricted session (first of the run V1, V8, V2)")])
    out["identities"] = identities_record(I, R)
    for suite in F.suites:
        out["suite %d" % suite] = chain_run(suite, upto="v8")["v1"]
    return out


def set_v8():
    out = OrderedDict([("id", "V8"), ("what", "pair key: PK1, PK2, PK3, PK_ACK, pair_key, both tags, pair_key_id; "
                       "in V1's restricted session as its CONF and ACK left it (second of the run V1, V8, V2)")])
    for suite in F.suites:
        x = pair_exchange(suite)
        d = x["refresher"].last_derivation
        rec = OrderedDict()
        rec["refresher (R) is"] = "the V1 initiator" if x["ref_name"] == "I" else "the V1 responder"
        rec["peer_id_R"] = (x["I"] if x["ref_name"] == "I" else x["R"]).peer_id
        rec["peer_id_O"] = (x["R"] if x["ref_name"] == "I" else x["I"]).peer_id
        rec["th (of the V1 session)"] = d["th"]
        rec["xid"] = d["xid"]
        for k in ("ct_R", "ss_R", "ct_O", "ss_O", "pm", "pair_key", "tag_key", "tag_O", "tag_R", "pair_key_id"):
            rec[k] = d[k]
        rec["frames"] = x["frames"]
        out["suite %d" % suite] = rec
    return out


def set_v2():
    out = OrderedDict([("id", "V2"), ("what", "the next handshake after V1 and V8 on the same processes (§10's second-handshake inputs), "
                       "naming V8's pair key: a normal session; the responder's biscuit_no is 2")])
    for suite in F.suites:
        out["suite %d" % suite] = chain_run(suite)["v2"]
    return out


def set_v3_v14():
    out = OrderedDict([("id", "V3, V14"), ("what", "a join: invite_id, join_psk, the whole handshake; the join CONF binds the invite to the biscuit's S_i")])
    for suite in F.suites:
        I, R = identities()
        invite_id, join_psk = join_keys(F.network_id, F.join_code)
        inv = Invite(invite_id, join_psk)
        resp = make_responder(R, roster_of(R, hub=R), is_hub=True, invites={invite_id: inv})
        ini = make_initiator(suite, I, R.S, trace=[], join_code=F.join_code)
        rec = OrderedDict([("join code", F.join_code), ("code bytes", F.join_code.encode()),
                           ("invite_id", invite_id), ("join_psk", join_psk),
                           ("invite bound before CONF", None)])
        r2, ini, resp, si, sr = run_handshake(suite, I, R, responder=resp, initiator=ini)
        r2["trace: initiator, INIT"] = ini.trace
        r2["transport, one packet per phase"] = transport_per_phase(si, sr)
        assert si.kind == "join" and sr.kind == "join"
        rec["invite bound after CONF (biscuit S_i)"] = inv.bound_S
        assert inv.bound_S == I.S
        rec.update(r2)
        out["suite %d" % suite] = rec
    return out


def set_v4_v5():
    out = OrderedDict([("id", "V4, V5"), ("what", "the cookie path (INIT, cookie reply, INIT with mac2, RESP); cookie request and its reply")])
    for suite in F.suites:
        I, R = identities()
        resp = make_responder(R, roster_of(I, R))
        resp.force_load = True
        ini = make_initiator(suite, I, R.S)
        init0 = ini.init_packet()
        cr = resp.handle_init(init0, F.src, 0.0)[0][0]
        assert cr[0] == 3
        which, cookie = ini.on_cookie_reply(cr)
        assert which == "init"
        assert cookie == cookie_value(F.rk, F.src[0], F.src[1])
        rec = OrderedDict([("under load", True), ("source", "192.0.2.1 port 51820"),
                           ("rk", F.rk), ("cookie input addr[16] ‖ port[2]", F.src[0] + F.src[1].to_bytes(2, "little")),
                           ("cookie", cookie), ("INIT without mac2", init0),
                           ("cookie seal key = HASH(\"k5p cookie\" ‖ S_r)", cookie_seal_key(R.S)),
                           ("cookie reply nonce", F.cookie_nonce), ("cookie reply", cr)])
        r2, ini, resp, si, sr = run_handshake(suite, I, R, responder=resp, initiator=ini, now=0.05, conf_now=0.15)
        assert r2["INIT"]["mac2"] == MAC(cookie, init0[:1384])
        r2["transport, one packet per phase"] = transport_per_phase(si, sr)
        rec["V4 handshake with mac2"] = r2
        # V5: a cookie request, on a fresh responder
        resp5 = make_responder(R, roster_of(I, R))
        ini5 = make_initiator(suite, I, R.S)
        creq = ini5.cookie_request()
        crep = resp5.handle(creq, F.src, 0.0)[0][0]
        which, c5 = ini5.on_cookie_reply(crep)
        assert which == "request" and c5 == cookie
        rec["V5 cookie request"] = creq
        rec["V5 cookie reply (aad = the request's mac1)"] = crep
        out["suite %d" % suite] = rec
    return out


def set_v6_v18():
    out = OrderedDict([("id", "V6, V18"), ("what", "fragments: INIT and RESP at total 2, 3, 4 (msg_id 0 for INIT); rmk, RESP mac1, the RESP-fragment key and fmac")])
    for suite in F.suites:
        I, R = identities()
        rec = OrderedDict()
        cookie = cookie_value(F.rk, F.src[0], F.src[1])
        for total in (2, 3, 4):
            resp = make_responder(R, roster_of(I, R))
            fr = FragmentResponder(resp)
            ini = make_initiator(suite, I, R.S)
            ini.cookie = cookie
            init = ini.init_packet(cookie)
            frags = cut(init, T_INIT, ini.sender_index, le32(0), total, cookie)
            replies = []
            for f in frags:
                replies += fr.handle(f, F.src, 0.0)
            rfrags = [p for p, _ in replies]
            ra = RespReassembly(ini)
            res = None
            for p in rfrags:
                res = ra.handle(p, 0.0) or res
            sess, conf = res
            ack = resp.handle_conf(conf, F.src, 0.1)[0][0]
            ini.on_session_packet(ack)
            sr = resp.sessions[rfrags[0][8:12]]
            rk_frag = resp_frag_key(ini.rmk)
            rec["total %d" % total] = OrderedDict([
                ("INIT (whole, with mac2)", init), ("INIT fragment key (the cookie)", cookie),
                ("INIT fragments", frags), ("INIT fragment lengths", [len(f) for f in frags]),
                ("rmk", ini.rmk), ("RESP-fragment key = HKDF-Expand(rmk, \"k5p resp frag\", 32)", rk_frag),
                ("RESP (whole)", resp.last_resp_detail["biscuit"] and b"".join(f[12:-16] for f in rfrags)),
                ("RESP mac1", b"".join(f[12:-16] for f in rfrags)[1340:1356]),
                ("RESP fragments", rfrags), ("RESP fragment lengths", [len(f) for f in rfrags]),
                ("fmac of the first RESP fragment", rfrags[0][-16:]),
                ("CONF", conf), ("ACK", ack), ("session", session_record(sess)),
                ("transport, one packet per phase", transport_per_phase(sess, sr))])
        rec["§9.1 timers on a small path (draft 18)"] = small_path_schedules(suite, I, R)
        out["suite %d" % suite] = rec
    return out


def small_path_schedules(suite, I, R):
    """§9.1 (draft 18): (a) marked small, no cookie held: a cookie request at
    0 s and 1 s, nothing else; the cookie reply arrives at 1.2 s and the INIT
    goes as fragments (total 2, transmission 0); the 3 s timer resends it with
    total 4 (transmission 1). (b) marked small, a cookie held from the start:
    fragments at 0 s (total 2, tx 0), 1 s (total 2, tx 1), 3 s (total 4, tx 2).
    The responder answers each joined INIT; the resends are repeats (§4.6)."""
    out = OrderedDict()
    for label in ("no cookie held", "cookie held"):
        resp = make_responder(R, roster_of(I, R))
        fr = FragmentResponder(resp)
        ini = make_initiator(suite, I, R.S)
        if label == "cookie held":
            ini.cookie = cookie_value(F.rk, F.src[0], F.src[1])
        sent, got_resp = [], None
        plan = [(0.0, "start"), (1.0, "1s"), (3.0, "3s")]
        if label == "no cookie held":
            plan = [(0.0, "start"), (1.0, "1s"), (1.2, "cookie reply"), (3.0, "3s")]
        replies = []
        for t, ev in plan:
            if ev == "cookie reply":
                which, c = ini.on_cookie_reply(replies[-1])
                assert which == "request"
                pk = ini.send_fragments(2)          # §9.1: answering the cookie request: fragments, total 2
            else:
                pk = ini.timer_send(ev, small_path=True)
            for desc, p in pk:
                assert len(p) < 1400
                sent.append(OrderedDict([("t", t), ("event", ev), ("what", desc), ("length", len(p)), ("packet", p)]))
                if p[0] == 7:
                    replies = [x for x, _ in resp.handle(p, F.src, t)]
                else:
                    for x, _ in fr.handle(p, F.src, t):
                        if got_resp is None:
                            got_resp = x
        kinds = [e["what"].split(",")[0] for e in sent]
        if label == "no cookie held":
            assert kinds[:2] == ["cookie request", "cookie request"]
        ra = RespReassembly(ini)
        assert got_resp is not None
        out[label] = OrderedDict([("sent", sent), ("largest packet sent", max(e["length"] for e in sent)),
                                  ("a RESP came back", True)])
    return out


def set_v7_v15():
    out = OrderedDict([("id", "V7, V15"), ("what", "the biscuit; th = HASH(h ‖ biscuit); CONF opened with the previous bk chosen by first_no; bk_suite for both suites")])
    out["bk"] = F.bk
    out["bk_suite(bk, 1)"] = bk_suite(F.bk, 1)
    out["bk_suite(bk, 2)"] = bk_suite(F.bk, 2)
    for suite in F.suites:
        I, R = identities()

        def rotate(resp):
            resp.new_bk(F.bk_next)

        rec, ini, resp, si, sr = run_handshake(suite, I, R, before_conf=rotate)
        d = resp.last_resp_detail
        b = parse_biscuit_plaintext(d["biscuit_plaintext"])
        r = OrderedDict([
            ("biscuit plaintext", d["biscuit_plaintext"]), ("fields", OrderedDict(
                [("kind", b["kind"]), ("flags", b["flags"]), ("suite", b["suite"]), ("lanes", b["lanes"]),
                 ("index_i", b["index_i"]), ("principal", b["principal"]), ("pair_key_id", b["pair_key_id"]),
                 ("S_i", b["S_i"]), ("ck", b["ck"]), ("h", b["h"])])),
            ("biscuit_no", d["biscuit_no"]), ("biscuit", d["biscuit"]),
            ("th = HASH(h ‖ biscuit)", HASH(b["h"] + d["biscuit"])),
            ("bk after rotation (current)", F.bk_next), ("first_no(current)", resp.bk[1]),
            ("first_no(previous)", resp.bk_prev[1]),
            ("CONF", rec["CONF"]), ("opened with", "previous bk (biscuit_no 1 < first_no(current) 2)"),
            ("ACK", rec["ACK"]), ("session", rec["session"]),
            ("transport, one packet per phase", transport_per_phase(si, sr))])
        assert r["th = HASH(h ‖ biscuit)"] == si.th
        out["suite %d" % suite] = r
    # V15, second half: pair_key and tag_key from one pm (taken from V8, suite 1)
    x = pair_exchange(1)
    d = x["refresher"].last_derivation
    out["V15: pm (from V8 suite 1)"] = d["pm"]
    out["V15: pair_key = HKDF-Expand(pm, \"k5p pair psk\", 32)"] = hkdf_expand(d["pm"], b"k5p pair psk", 32)
    out["V15: tag_key = HKDF-Expand(pm, \"k5p pair tag\", 32)"] = hkdf_expand(d["pm"], b"k5p pair tag", 32)
    return out


def set_v10():
    out = OrderedDict([("id", "V10"), ("what", "key update on V2's session, lane 1, initiator to responder: phases 0 to 5; "
                       "then a receiver at phase 0 that has received only the phase-0 packet (counter 0) gets a packet marked phase 3, "
                       "counter 10, plaintext 32 bytes of 0xA3, through the look-ahead")])
    from .keyupdate import seal as kseal
    from .transport import header, pad16
    for suite in F.suites:
        x = chain_run(suite)
        si, sr = x["si2"], x["sr2"]
        rec = OrderedDict()
        ls0 = si.send_ls0[1]
        rec["ls[0] (lane 1, i2r)"] = ls0
        rec["chain"] = [OrderedDict([("phase", p), ("ls", ls), ("key", k), ("iv", iv)]) for p, (ls, k, iv) in enumerate(phase_chain(ls0, 6))]
        phase0 = [e for e in x["v2"]["transport, one packet per phase"] if e["lane"] == 1 and e["phase"] == 0][0]["packet"]
        rx = LaneReceiver(suite, sr.recv_ls0[1])
        assert rx.open(phase0[3], 0, phase0[:16], phase0[16:], now=0.0) == F.transport_pt(0)
        look = rx._get_lookahead()
        rec["look-ahead keys"] = [OrderedDict([("phase", ph), ("ls", ls), ("key", k), ("iv", iv)])
                                  for ph, ((k, iv), ls) in sorted(look.items())]
        ch = phase_chain(ls0, 4)[3]
        counter = 10
        hdr = header(0, 1, 3, sr.local_index, counter)
        pt = F.transport_pt(3)
        pkt = hdr + kseal(suite, ch[1], ch[2], counter, hdr, pad16(pt))
        att = rx.aead_attempts
        got = rx.open(3, counter, hdr, pkt[16:], now=0.1)
        assert got == pt and rx.p == 3 and rx.prev == 2 and rx.aead_attempts - att == 1
        rec["look-ahead packet (phase 3, counter 10)"] = pkt
        rec["receiver after it"] = OrderedDict([("current phase", rx.p), ("previous phase", rx.prev), ("hi", rx.hi),
                                                ("AEAD attempts for it", 1)])
        out["suite %d" % suite] = rec
    return out


def set_v11():
    out = OrderedDict([("id", "V11"), ("what", "a control message (ctype 0x10, msg_no 0, 2,500 bytes, byte i = i mod 251) in segments of "
                       "1,000, 1,000 and 500 bytes, sealed initiator to responder on the V1 session, then joined")])
    for suite in F.suites:
        I, R, ini, resp, si, sr = v1_session(suite)
        frames = split(F.v11_ctype, F.v11_msg_no, F.v11_body, F.v11_segment)
        assert [len(f) - 14 for f in frames] == [1000, 1000, 500]
        ra = Reassembler()
        pkts, joined = [], None
        for fr in frames:
            p = si.seal(fr, lane=0)
            kind, pt = sr.open(p)
            assert kind == "control"
            r = ra.add(parse_frame(pt), 0.0)
            joined = r or joined
            pkts.append(p)
        assert joined == (F.v11_ctype, F.v11_body)
        out["suite %d" % suite] = OrderedDict([("body", F.v11_body),
                                               ("frames (each shown before zero padding to 16)", frames),
                                               ("frame lengths before padding", [len(f) for f in frames]),
                                               ("plaintext lengths after padding (§6)", [len(f) + (-len(f)) % 16 for f in frames]),
                                               ("packets", pkts),
                                               ("packet counters", [int.from_bytes(p[8:16], "little") for p in pkts]),
                                               ("joined ctype", joined[0])])
    return out


def set_v13():
    out = OrderedDict([("id", "V13"), ("what", "a static-key rotation at the responder: an INIT to the old S_r and one to the new, both answered; peer_id unchanged")])
    for suite in F.suites:
        I, R = identities()
        Rn = Identity(s=F.s_r_new, kem_seed=F.kem_seed_static_r_new, ed_pub=F.ed_pub_r, mldsa_pub=F.mldsa_pub_r)
        ro = roster_of(I, R)
        resp = make_responder(R, ro, rand=rand_table(e_r=[F.e_r, F.e_r_2], index_r=[F.index_r, F.index_r_2],
                                                     kem_m=[F.m_handshake, F.m_handshake_2]))
        resp.rotate_static(Rn, 0.0)
        ro.rotate(R.peer_id, Rn, 0.0)
        a = make_initiator(suite, I, R.S)
        b = make_initiator(suite, I, Rn.S, e_i=F.e_i_2, kem_seed=F.kem_seed_ephemeral_2, sender_index=F.index_i_2)
        ra, ia, _, sa, sra = run_handshake(suite, I, R, responder=resp, initiator=a)
        ra["transport, one packet per phase"] = transport_per_phase(sa, sra)
        rb, ib, _, sb, srb = run_handshake(suite, I, Rn, responder=resp, initiator=b, now=1.0, conf_now=1.1)
        rb["transport, one packet per phase"] = transport_per_phase(sb, srb)
        assert Rn.peer_id == R.peer_id
        out["suite %d" % suite] = OrderedDict([("old S_r", R.S), ("new S_r", Rn.S), ("peer_id (both)", R.peer_id),
                                               ("roles unchanged", PKM.roles(I.peer_id, R.peer_id)),
                                               ("to the old S_r", ra), ("to the new S_r", rb)])
    return out


SETS = [("v01-restricted", set_v1), ("v02-pair-key-named", set_v2), ("v03-v14-join", set_v3_v14),
        ("v04-v05-cookie", set_v4_v5), ("v06-v18-fragments", set_v6_v18), ("v07-v15-biscuit", set_v7_v15),
        ("v08-pair-key", set_v8), ("v10-key-update", set_v10), ("v11-control-segments", set_v11),
        ("v13-rotation", set_v13)]


# ------------------------------------------------------------------ output

def to_txt(obj, indent=0):
    lines = []
    pad = "  " * indent
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)) and v and not (isinstance(v, list) and all(isinstance(x, (str, int)) for x in v)):
                lines.append("%s%s:" % (pad, k))
                lines += to_txt(v, indent + 1)
            else:
                lines.append("%s%s: %s" % (pad, k, fmt(v)))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            if isinstance(v, (dict, list)):
                lines.append("%s- [%d]" % (pad, i))
                lines += to_txt(v, indent + 1)
            else:
                lines.append("%s- %s" % (pad, fmt(v)))
    return lines


def fmt(v):
    if isinstance(v, str) and len(v) > 96 and all(c in "0123456789abcdef" for c in v):
        return "\n" + "\n".join("    " + v[i:i + 64] for i in range(0, len(v), 64))
    return str(v)


def run_kats():
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    suite = unittest.defaultTestLoader.discover(os.path.join(here, "tests"), pattern="test_primitives.py", top_level_dir=here)
    res = unittest.TextTestRunner(stream=sys.stderr, verbosity=1).run(suite)
    if not res.wasSuccessful() or res.testsRun == 0:
        raise SystemExit("a primitive known-answer test failed: nothing is generated")


def set_negatives():
    from . import negatives
    return OrderedDict([("what", "§10's negative vectors: each input, the required result, and what the reference implementation observed, "
                         "with the spec step that rejected it. Suite 2 unless stated. The negatives that need two whole machines "
                         "are in v12-simultaneous (N35, N41), n-scenarios (N10, N11, N34 (b) and (c); stepped by hand), "
                         "n34a-n42-n43-n44-clocked (N34 (a), N42, N43, N44; clocked), n45-n46-first-contact (N45, N46) and n34d-n34b-n47-n49-dead-session (N34 (d), N34b, N47, N48, N49; clocked), n59-dead-current-session (N59; clocked), n60-restricted-after (N60; clocked), n56-previous-sessions (N56; clocked) and n57-suspended-at-hub (N57, and N5b's door frames; clocked), n58-cookie-after-restart (N58; clocked) and n50-long-cut (N50)"),
                        ("vectors", negatives.generate())])


def all_sets():
    from . import scenarios, clock, deadsession, clockneg, rotation24, previous, suspended, n58, relayvec, relayneg, relayclock, relaystep4
    from . import relay76, relay77, n63, groupa81, groupc82, n65n66, n67, keyrot86, n68, n69n70, n71n74, n75, relay14, n76, n77n78, n80n81, n82, n83, n84, relay18, n85, n86, n87, n88, relay19, relay20, n89, relay21, relay22, n90, n91, n92, n93, relay25, n94n97, n98, relay27, n99, n100, n101, n103
    return (SETS + [("n-negatives", set_negatives)] + clock.SETS + scenarios.SETS + deadsession.SETS + rotation24.SETS
            + previous.SETS + suspended.SETS + n58.SETS + clockneg.SETS + relayvec.SETS + relayneg.SETS + relayclock.SETS + relaystep4.SETS
            + relay76.SETS + relay77.SETS + n63.SETS + groupa81.SETS + groupc82.SETS + n65n66.SETS + n67.SETS + keyrot86.SETS + n68.SETS + n69n70.SETS + n71n74.SETS + n75.SETS + relay14.SETS + n76.SETS + n77n78.SETS + n80n81.SETS + n82.SETS + n83.SETS + n84.SETS + relay18.SETS + n85.SETS + n86.SETS + n87.SETS + n88.SETS + relay19.SETS + relay20.SETS + n89.SETS + relay21.SETS + relay22.SETS + n90.SETS + n91.SETS + n92.SETS + n93.SETS + relay25.SETS + n94n97.SETS + n98.SETS + relay27.SETS + n99.SETS + n100.SETS + n101.SETS + n103.SETS)


# The spec drafts each vector file says it was generated from (its "generated by" line): the newest draft of each spec
# file its records answer, as the module that makes them cites. Every set is listed; a set with none stops the run.
SOURCES = {
    'bk-rk-rotation': 'spec/k5p-v1.md draft 67',
    'k5p-audit81-group-a': 'spec/k5p-v1.md draft 62',
    'k5p-audit81-group-b': 'spec/k5p-v1.md draft 62',
    'k5p-audit82-group-c': 'spec/k5p-v1.md draft 63',
    'k5p-audit82-group-d': 'spec/k5p-v1.md draft 63',
    'n-negatives': 'spec/k5p-v1.md drafts 58 and 109',
    'n-rotation-24h': 'spec/k5p-v1.md drafts 101 and 106',
    'n-scenarios': 'spec/k5p-v1.md draft 58',
    'n34a-n42-n43-n44-clocked': 'spec/k5p-v1.md drafts 58 and 79',
    'n34d-n34b-n47-n49-dead-session': 'spec/k5p-v1.md drafts 58 and 103',
    'n45-n46-first-contact': 'spec/k5p-v1.md draft 58',
    'n50-long-cut': 'spec/k5p-v1.md draft 58',
    'n56-previous-sessions': 'spec/k5p-v1.md draft 58',
    'n57-suspended-at-hub': 'spec/k5p-v1.md drafts 58 and 109',
    'n58-cookie-after-restart': 'spec/k5p-v1.md draft 58',
    'n59-dead-current-session': 'spec/k5p-v1.md draft 58',
    'n60-restricted-after': 'spec/k5p-v1.md draft 103',
    'n63-load-rule': 'spec/k5p-v1.md draft 62',
    'n64-held-secrets': 'spec/k5p-v1.md draft 63',
    'n65-n66-join-sessions': 'spec/k5p-v1.md draft 67',
    'n67-index-in-use': 'spec/k5p-v1.md draft 66',
    'n68-previous-limit': 'spec/k5p-v1.md draft 68',
    'n69-n70-promotion': 'spec/k5p-v1.md draft 69',
    'n71-n74-timers': 'spec/k5p-v1.md drafts 70 and 78',
    'n75-door-member': 'spec/k5p-v1.md drafts 72, 76 and 109',
    'n76-promotion-pair-key': 'spec/k5p-v1.md draft 73',
    'n77-n79-door-and-members': 'spec/k5p-v1.md drafts 75, 79 and 109',
    'n80-n81-control-session': 'spec/k5p-v1.md draft 76',
    'n82-hub-suspended-invite': 'spec/k5p-v1.md draft 77',
    'n83-pair-key-current-session': 'spec/k5p-v1.md draft 78',
    'n84-kind-follows-leases': 'spec/k5p-v1.md draft 80',
    'n85-dead-once': 'spec/k5p-v1.md draft 84',
    'n86-peer-control-only': 'spec/k5p-v1.md draft 83',
    'n87-age-from-keys': 'spec/k5p-v1.md draft 84',
    'n88-give-up-after-run': 'spec/k5p-v1.md draft 85',
    'n89-counts-from-established': 'spec/k5p-v1.md drafts 87 and 107',
    'n90-which-suite': 'spec/k5p-v1.md draft 88',
    'n91-responder-suites': 'spec/k5p-v1.md draft 88',
    'n92-joiner-suites': 'spec/k5p-v1.md draft 89',
    'n93-overtaken-handshake': 'spec/k5p-v1.md draft 91',
    'n94-n97-keep-previous': 'spec/k5p-v1.md drafts 94 to 97',
    'n98-rotated-initiator': 'spec/k5p-v1.md drafts 98 to 100',
    'n99-five-seconds': 'spec/k5p-v1.md draft 100',
    'n100-rotation-crosses-contact': 'spec/k5p-v1.md drafts 101, 105 and 106',
    'n101-restricted-only-session': 'spec/k5p-v1.md draft 103',
    'n103-behind-on-the-roster': 'spec/k5p-v1.md drafts 105 and 106',
    'relay-audit-rows': 'spec/k5p-relay-v1.md draft 12 and spec/k5p-v1.md draft 58',
    'relay-draft-14': 'spec/k5p-relay-v1.md draft 17 and spec/k5p-v1.md draft 58',
    'relay-draft-18': 'spec/k5p-relay-v1.md draft 20 and spec/k5p-v1.md draft 58',
    'relay-draft-19': 'spec/k5p-relay-v1.md draft 20 and spec/k5p-v1.md draft 58',
    'relay-draft-20': 'spec/k5p-relay-v1.md draft 20 and spec/k5p-v1.md draft 86',
    'relay-draft-21': 'spec/k5p-relay-v1.md draft 21 and spec/k5p-v1.md draft 76',
    'relay-draft-22': 'spec/k5p-relay-v1.md draft 22 and spec/k5p-v1.md draft 58',
    'relay-drafts-23-26': 'spec/k5p-relay-v1.md draft 26 and spec/k5p-v1.md draft 58',
    'relay-draft-27': 'spec/k5p-relay-v1.md draft 27 and spec/k5p-v1.md draft 58',
    'relay-en-clocked': 'spec/k5p-relay-v1.md draft 18 and spec/k5p-v1.md draft 58',
    'relay-en-stepped': 'spec/k5p-relay-v1.md draft 27 and spec/k5p-v1.md draft 58',
    'relay-ev': 'spec/k5p-relay-v1.md draft 11 and spec/k5p-v1.md draft 58',
    'relay-group-c': 'spec/k5p-relay-v1.md draft 14 and spec/k5p-v1.md draft 58',
    'relay-step4': 'spec/k5p-relay-v1.md draft 11 and spec/k5p-v1.md draft 58',
    'v01-restricted': 'spec/k5p-v1.md draft 58',
    'v02-pair-key-named': 'spec/k5p-v1.md draft 58',
    'v03-v14-join': 'spec/k5p-v1.md draft 58',
    'v04-v05-cookie': 'spec/k5p-v1.md draft 58',
    'v06-v18-fragments': 'spec/k5p-v1.md draft 58',
    'v07-v15-biscuit': 'spec/k5p-v1.md draft 58',
    'v08-pair-key': 'spec/k5p-v1.md draft 58',
    'v09-pk3-lost': 'spec/k5p-v1.md draft 58',
    'v10-key-update': 'spec/k5p-v1.md draft 58',
    'v11-control-segments': 'spec/k5p-v1.md draft 58',
    'v12-simultaneous': 'spec/k5p-v1.md draft 58',
    'v13-rotation': 'spec/k5p-v1.md draft 58',
    'v16-stale-pk3': 'spec/k5p-v1.md draft 58',
    'v16b-stale-pk3-machines': 'spec/k5p-v1.md draft 58',
    'v17-pk-ack': 'spec/k5p-v1.md draft 58',
}


def main(outdir):
    run_kats()
    os.makedirs(outdir, exist_ok=True)
    for name, fn in all_sets():
        data = hx(HG.checked(name, fn))       # refused if a frame its driver gave by hand is not stated
        src = SOURCES[name]
        data = OrderedDict([("generated by", "the reference implementation, from " + src)] + list(data.items()))
        with open(os.path.join(outdir, name + ".json"), "w") as f:
            json.dump(data, f, indent=1)
            f.write("\n")
        with open(os.path.join(outdir, name + ".txt"), "w") as f:
            f.write("\n".join(to_txt(data)) + "\n")
        print("wrote", name, file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "vectors"))
