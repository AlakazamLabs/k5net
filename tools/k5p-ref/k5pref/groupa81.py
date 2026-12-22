"""Job 81 part 2: K5P's group A and group B rows (AUDIT-JOB81.md) as records, from spec/k5p-v1.md draft 62 alone.

Group A: a packet or handshake accepted that should be refused, a key or nonce reused, a replay taken, or a crash. Group B:
amplification, a budget or limit not kept, or unbounded state. Each rule is a method or function of its own in the
reference, so a test can put a mutation in its place (tests/test_job81.py). Every record runs in suite 2 unless it says
otherwise; the fixed inputs are §10's set 1 and second handshake, and what a record adds is in its `input`."""

from collections import OrderedDict

from . import budgets as B
from . import stated as ST
from . import clock as CK
from . import control as CT
from . import fixtures as F
from . import fragments as FR
from . import handgiven as HG
from . import pairkey as PKM
from . import scenarios as SC
from . import vectors as V
from .handshake import Identity, Initiator, payload1, payload2, cookie_reply, join_keys
from .keyupdate import nonce_for, key_iv
from .primitives import AEAD_seal
from .responder import Responder, Invite
from .transport import Session, header, pad16, FAIL_LIMIT, FLAG_PROBE
from .wire import Drop, Z8, Z32, rep, T_DATA, T_INIT, le64

SUITE = 2
def ck_fix():
    """A session pair's ck where a record needs no handshake (stated in the record that uses it)."""
    return ST.state("ck of a session pair made without a handshake (32 bytes)", rep(0x31, 32))


def th_fix():
    return ST.state("th of a session pair made without a handshake (32 bytes)", rep(0x32, 32))


def j_ident():
    """The joiner J's keys (stated in the record that uses them)."""
    return ST.keys("J (the joiner)", s=rep(0x61, 32), kem_seed=rep(0x62, 64), ed_pub=rep(0x63, 32), mldsa_pub=rep(0x64, 1952))


def rec(rid, rows, inp, required, **observed):
    hand = observed.pop(HG.KEY, None)      # the frames given by hand: an input, beside the input
    return OrderedDict([("id", rid), ("rows", rows), ("input", inp)] + ([(HG.KEY, hand)] if hand is not None else [])
                       + [("required", required)] + list(observed.items()))


def verdict(fn):
    """What a step did: 'ok', 'dropped at <step>', or 'error: <type>' (a crash, which every record treats as failing)."""
    try:
        fn()
        return "ok"
    except Drop as d:
        return "dropped at %s" % d.step
    except Exception as e:      # noqa: BLE001 - a record names a crash rather than hiding it
        return "error: %s" % type(e).__name__


def session_pair(suite=SUITE, kind="normal", lanes=2):
    """Two ends of one session made from a fixed ck and th (provisional: no handshake is part of these records)."""
    i = Session(suite=suite, role="i", ck=ck_fix(), th=th_fix(), lanes=lanes, local_index=F.index_i,
                remote_index=F.index_r, kind=kind)
    r = Session(suite=suite, role="r", ck=ck_fix(), th=th_fix(), lanes=lanes, local_index=F.index_r,
                remote_index=F.index_i, kind=kind)
    return i, r


def raw_packet(sess, lane, flags, counter, pt, phase=0):
    """A transport packet sealed under `sess`'s current key of that lane at a chosen counter (what a sender, or a
    record, can make); with pt None, 16 junk bytes where the tag would be."""
    tx = sess.tx[lane]
    hdr = header(flags, lane, phase, sess.remote_index, counter)
    if pt is None:
        return hdr + ST.state("the 16 bytes that stand for a tag where a packet carries no real ciphertext", rep(0xEE, 16))
    return hdr + AEAD_seal(sess.suite, tx.key, nonce_for(tx.iv, counter), hdr, pad16(pt))


def handshake(I, R, resp=None, ini=None, now=0.0, conf_now=0.1, src=F.src):
    resp = resp or V.make_responder(R, V.roster_of(I, R))
    ini = ini or V.make_initiator(SUITE, I, R.S)
    rp = resp.handle_init(ini.init_packet(ini.cookie), src, now)[0][0]
    si, conf = ini.process_resp(rp)
    ack = resp.handle_conf(conf, src, conf_now)[0][0]
    sr = resp.sessions[rp[4:8]]
    ini.on_session_packet(ack, conf_now)
    return resp, ini, si, sr, rp, conf, ack


# ================================================================================================== group A, none

def k4_3_3_late_resp():
    I, R = V.identities()
    resp = V.make_responder(R, V.roster_of(I, R))
    ini = V.make_initiator(SUITE, I, R.S)
    rp = resp.handle_init(ini.init_packet(), F.src, 0.0)[0][0]
    first = verdict(lambda: ini.process_resp(rp))
    late = verdict(lambda: ini.process_resp(rp))                       # in AwaitAck: a late copy
    resp2 = V.make_responder(R, V.roster_of(I, R), rand=V.rand_table(index_r=F.index_r_2, e_r=F.e_r_2,
                                                                      kem_m=F.m_handshake_2))
    ini2 = V.make_initiator(SUITE, I, R.S, e_i=F.e_i_2, kem_seed=F.kem_seed_ephemeral_2, sender_index=F.index_i_2)
    rp2 = resp2.handle_init(ini2.init_packet(), F.src, 0.0)[0][0]
    ini2.abandon("a CONF from P created a normal session while this was in AwaitResp; own peer_id greater (§5)")
    abandoned = verdict(lambda: ini2.process_resp(rp2))
    assert (first, late, abandoned) == ("ok", "dropped at 4.3/2", "dropped at 4.3/2"), (first, late, abandoned)
    assert ini.state == "AwaitAck" and ini2.state == "Abandoned"
    return rec("K4.3.3", ["K4.3.3 (§4.3 step 2: receiver_index names a handshake in AwaitResp)", "§5 (an abandoned "
                          "handshake ignores a later RESP)"],
               "V1's handshake: its RESP taken, then the same RESP again (the handshake is in AwaitAck). The second "
               "handshake's inputs: its INIT answered, then the handshake abandoned by §5's event before its RESP arrives",
               "the late RESP and the RESP for the abandoned handshake are each dropped at step 2",
               verdicts=OrderedDict([("the RESP", first), ("the same RESP again, in AwaitAck", late),
                                     ("a RESP for the abandoned handshake", abandoned)]),
               resp=rp, resp_for_the_abandoned_handshake=rp2)


class _RestrictedJoinHub(Responder):
    """A hub that answers a join with the restricted flag and the zero psk (which no hub does: the record's own)."""

    def _psk_for(self, p1, principal, join):
        if join:
            return Z32, True, Z8
        return super()._psk_for(p1, principal, join)


def _hub(cls, R, I=None, **kw):
    invite_id, join_psk = join_keys(F.network_id, F.join_code)
    inv = Invite(invite_id, join_psk)
    roster = V.roster_of(*(x for x in (I, R) if x is not None), hub=R)
    r = cls(me=R, network_id=F.network_id, roster=roster, rand=V.rand_table(), roster_epoch=F.roster_epoch,
            roster_head=F.roster_head, lanes_max=F.lanes_max_r, is_hub=True, invites={invite_id: inv}, **kw)
    return r, inv


def k4_3_5_join_restricted():
    I, R = V.identities()
    bad, inv = _hub(_RestrictedJoinHub, R)
    ini = V.make_initiator(SUITE, I, R.S, join_code=F.join_code)
    rp = bad.handle_init(ini.init_packet(), F.src, 0.0)[0][0]
    v = verdict(lambda: ini.process_resp(rp))
    good, _ = _hub(Responder, R)
    ini2 = V.make_initiator(SUITE, I, R.S, join_code=F.join_code)
    rp2 = good.handle_init(ini2.init_packet(), F.src, 0.0)[0][0]
    v2 = verdict(lambda: ini2.process_resp(rp2))
    assert rp[3] & 1 and not rp2[3] & 1
    assert (v, v2) == ("dropped at 4.3/4", "ok") and ini.state == "AwaitResp", (v, v2)
    return rec("K4.3.5", ["K4.3.5 (§4.3 step 4: in a join, flags bit 0 MUST be 0)"],
               "V3's join INIT; a hub made to answer it with the restricted flag set and the zero psk (its mac1 right); "
               "then the same join answered by an honest hub",
               "the restricted join RESP is dropped at step 4 and the handshake stays in AwaitResp; the honest one is taken",
               verdicts=OrderedDict([("a join RESP with the restricted flag", v), ("the honest join RESP", v2)]),
               restricted_join_resp=rp)


# ---- K4.5.2: the erasures, made visible

def held_initiator(ini):
    out = [n for n in ("e_i", "dk_i", "rmk", "ss") if getattr(ini, n, None) is not None]
    if getattr(ini, "state_after_init", None) is not None:
        out += ["ck (the state saved after INIT)", "k (the state saved after INIT)"]
    if getattr(ini, "final_state", None) is not None:
        out += ["ck (after RESP)", "k (after RESP)"]
    return out


def held_responder_handshake(resp):
    """What a responder keeps of one handshake after its RESP (§4.2: nothing)."""
    out = []
    d = getattr(resp, "last_resp_detail", None)
    if d:
        out += ["%s (the last RESP's)" % k for k in ("e_r", "ss", "ck", "rmk", "psk") if d.get(k) is not None]
    if getattr(resp, "last_rmk", None) is not None:
        out.append("rmk (the last RESP's)")
    return out


def held_session(s):
    """What a session itself holds (K5P draft 63): never c_i2r, c_r2i or the exporter, nor the lanes' ls[0] beside the
    lanes; each lane what §7 lets it hold. The vector tap (the printers' copies) is named apart."""
    out = [n for n in ("c_i2r", "c_r2i", "exporter", "send_ls0", "recv_ls0", "ck") if n in vars(s)]
    if getattr(s, "tap", None) is not None:
        out.append("the vector tap (the printers' copies of c_i2r, c_r2i, the exporter and the lanes' ls[0])")
    for L, tx in enumerate(s.tx):
        if key_iv(tx.ls) == (tx.key, tx.iv):
            out.append("send lane %d: ls[%d], key[%d]" % (L, tx.phase, tx.phase))
        else:
            out.append("send lane %d: key[%d] and an ls that is not its phase's (an older secret kept)" % (L, tx.phase))
    for L, rx in enumerate(s.rx):
        out.append("receive lane %d: ls[%s], keys[%s]" % (L, ",".join(str(p) for p in sorted(rx.ls)),
                                                           ",".join(str(p) for p in sorted(rx.keys))))
        if rx.lookahead is not None:
            out.append("receive lane %d: look-ahead keys[%s]" % (L, ",".join(str(p) for p in sorted(rx.lookahead))))
    return out


def held_R(R):
    out = []
    if R.x is not None:
        out += [n for n in ("ss_R",) if R.x.get(n) is not None]
    d = getattr(R, "last_derivation", None)
    if d:
        out += ["%s (the last derivation's)" % k for k in ("pm", "ss_R", "ss_O", "tag_key") if d.get(k) is not None]
    return out


def held_O(O):
    out = []
    if O.x is not None:
        out += [n for n in ("tag_key",) if O.x.get(n) is not None]
    if O.store.pending is not None:
        out.append("the pending pair key")
    d = getattr(O, "last_derivation", None)
    if d:
        out += ["%s (the last derivation's)" % k for k in ("pm", "ss_R", "ss_O", "tag_key") if d.get(k) is not None]
    return out


PHASE_FRAME = b"\x00K5C" + bytes(10)      # K4.5.2's packets: a control frame of ctype 0x00, all its fields zero


def k4_5_2_erasures():
    I, R = V.identities()
    resp = V.make_responder(R, V.roster_of(I, R))
    ini = V.make_initiator(SUITE, I, R.S)
    resp.tap = ini.tap = False
    steps = OrderedDict()
    init = ini.init_packet()
    steps["INIT built: the initiator"] = held_initiator(ini)
    rp = resp.handle_init(init, F.src, 0.0)[0][0]
    steps["RESP sent: the responder, of this handshake"] = held_responder_handshake(resp)
    si, conf = ini.process_resp(rp)
    steps["RESP taken: the initiator"] = held_initiator(ini)
    steps["RESP taken: the initiator's session"] = held_session(si)
    ack = resp.handle_conf(conf, F.src, 0.1)[0][0]
    sr = resp.sessions[rp[4:8]]
    ini.on_session_packet(ack, 0.1)
    steps["CONF taken: the responder's session"] = held_session(sr)
    # §7: the initiator's lane 0 moves to phase 1 (60 s after its first packet), and the responder follows it
    p0 = si.seal(PHASE_FRAME, lane=0, now=1.0)
    sr.open(p0, 1.0)
    p1 = si.seal(PHASE_FRAME, lane=0, now=61.0)
    assert p1[3] == 1
    steps["phase 1 sent: the initiator's session"] = held_session(si)
    sr.open(p1, 61.0)
    steps["phase 1 taken: the responder's session"] = held_session(sr)
    sr.open(si.seal(PHASE_FRAME, lane=0, now=64.0), 64.0)
    steps["3 s later: the responder's session"] = held_session(sr)
    # §8.2, §8.4: V8's exchange in this restricted session, with the tap off at both ends
    rI, _rR = PKM.roles(I.peer_id, R.peer_id)
    me_R, sess_R, peer_R, me_O, sess_O, peer_O = (I, si, R, R, sr, I) if rI == "R" else (R, sr, I, I, si, R)
    rnd = F.FixedRand({"xid": F.xid, "pair_m_R": F.m_pair_R, "pair_m_O": F.m_pair_O})
    Rm = PKM.Refresher(V.Ctx(me_R, peer_R, [sess_R], rnd))
    Om = PKM.Other(V.Ctx(me_O, peer_O, [sess_O], rnd))
    Rm.tap = Om.tap = False
    (s1, c1, b1), = Rm.handshake_completed(sess_R, Z8, 70.0)
    steps["PK1 sent: R"] = held_R(Rm)
    (s2, c2, b2), = Om.on_frame(sess_O, c1, b1, 70.0)[0]
    steps["PK2 sent: O"] = held_O(Om)
    (s3, c3, b3), = Rm.on_frame(sess_R, c2, b2, 70.0)[0]
    steps["PK2 taken, PK3 sent: R"] = held_R(Rm)
    Om.on_frame(sess_O, c3, b3, 70.0)
    steps["PK3 taken: O"] = held_O(Om)
    secret = lambda names, *words: [n for n in names if any(n.startswith(w) for w in words)]
    assert steps["INIT built: the initiator"] == ["e_i", "dk_i", "rmk", "ck (the state saved after INIT)",
                                                    "k (the state saved after INIT)"], steps["INIT built: the initiator"]
    assert steps["RESP sent: the responder, of this handshake"] == []              # §4.2
    assert not secret(steps["RESP taken: the initiator"], "e_i", "dk_i", "ck", "k ")  # §4.3 step 9, §4.5
    for k in ("RESP taken: the initiator's session", "CONF taken: the responder's session"):
        assert not secret(steps[k], "c_i2r", "c_r2i", "exporter", "send_ls0", "recv_ls0", "ck", "the vector tap"), steps[k]
        assert "receive lane 0: ls[1], keys[0,1]" in steps[k], steps[k]                # draft 63: no ls[0]
    assert "send lane 0: ls[1], key[1]" in steps["phase 1 sent: the initiator's session"]       # §7: ls[0] gone
    assert "receive lane 0: ls[2], keys[0,1,2]" in steps["phase 1 taken: the responder's session"]
    assert "receive lane 0: ls[2], keys[1,2]" in steps["3 s later: the responder's session"]  # §7: 3 s
    assert steps["PK1 sent: R"] == ["ss_R"]
    assert steps["PK2 sent: O"] == ["tag_key", "the pending pair key"]              # §8.4: ss_R, ss_O, pm erased
    assert steps["PK2 taken, PK3 sent: R"] == []                                    # §8.2: pm; §8.4: ss_R, ss_O
    assert steps["PK3 taken: O"] == []
    return rec("K4.5.2", ["K4.5.2 (§4.5: ck and the handshake k erased once the keys are derived; §4.3 step 9: e_i and "
                          "dk_i; §4.2: nothing of a handshake kept after its RESP; §7: ls[p] at a key update, the previous "
                          "key 3 s on; §8.2 and §8.4: pm, ss_R and ss_O)"],
               "V1's handshake, a packet each side's lane 0, the initiator's lane 0 moved to phase 1 at 61 s and the "
               "responder following it, a packet at 64 s; then V8's exchange in that session. The reference's vector tap "
               "is off at every end: with it on (the default) the vector printers keep copies of these secrets to print "
               "them, which is no part of a machine",
               "after each step, the secrets the reference still holds, by name (never the values); the spec's erasures "
               "asserted",
               **{HG.KEY: [HG.given(t, "the initiator", 0x00, b"", "its session with the responder, lane 0", frame=PHASE_FRAME)
                           for t in (1.0, 61.0, 64.0)]},
               held_after_each_step=steps,
               readings=["K5P draft 63 (Q-K81-1 ruled): c_i2r, c_r2i and the exporter are erased once every lane's ls[0] "
                         "is derived, when the session is made; a receiver holds ls[p + 1] and the look-ahead's, never "
                         "ls[q] at or below its phase. N64 (n64-held-secrets) is the row's own record",
                         "O keeps tag_key with the pending key until PK3 (§8.4: it checks tag_R)"])


def k4_5_4_counter0():
    si, sr = session_pair()
    first = si.tx[0].take(0.0)[1]
    si.tx[0].counter -= 1                                  # put the counter back: the packet below is that one
    data = si.seal(F.ip_packet, lane=0, now=0.0)
    forged0 = raw_packet(si, 0, 0, 0, F.ip_packet)          # lane 0, counter 0: CONF's nonce
    v_data = verdict(lambda: sr.open(data, 0.1))
    v_zero = verdict(lambda: sr.open(forged0, 0.1))
    ack = sr.seal(b"", lane=0, now=0.0)
    v_ack = verdict(lambda: si.open(ack, 0.1))
    assert first == 1 and int.from_bytes(data[8:16], "little") == 1
    assert (v_data, v_zero, v_ack) == ("ok", "dropped at 6/replay", "ok"), (v_data, v_zero, v_ack)
    assert int.from_bytes(ack[8:16], "little") == 0
    return rec("K4.5.4", ["K4.5.4 (§4.5: counter 0 of lane 0 in the initiator's direction is CONF's; the responder "
                          "marks it received; the responder's first packet has counter 0)"],
               "a session's two ends: the initiator's first data packet on lane 0; a packet sealed on lane 0 at counter 0 "
               "(the nonce CONF used); the responder's first packet",
               "the initiator's data begins at counter 1; a packet at counter 0 is a replay at the responder; the "
               "responder's own first packet is counter 0 and is taken",
               verdicts=OrderedDict([("the initiator's first data packet (counter %d)" % first, v_data),
                                     ("a lane-0 packet at counter 0", v_zero), ("the responder's first packet (counter 0)", v_ack)]),
               packets=OrderedDict([("first data", data), ("counter 0", forged0), ("responder's first", ack)]))


def k4_5_10_conf_index():
    I, R = V.identities()
    J = Identity(**j_ident())
    roster = V.roster_of(I, J, R)
    X, Y = F.index_r, rep(0x5D, 4)
    rand = V.rand_table(index_r=[X, X, Y], e_r=[F.e_r, F.e_r_2, ST.state("the responder's third e_r (32 bytes)", rep(0x4E, 32))], kem_m=[F.m_handshake, F.m_handshake_2,
                                                                                       ST.state("the responder's third encapsulation randomness (32 bytes)", rep(0x4F, 32))])
    resp = V.make_responder(R, roster, rand=rand)
    iI = V.make_initiator(SUITE, I, R.S)
    iJ = V.make_initiator(SUITE, J, R.S, e_i=F.e_i_2, kem_seed=F.kem_seed_ephemeral_2, sender_index=F.index_i_2)
    rI = resp.handle_init(iI.init_packet(), F.src, 0.0)[0][0]
    rJ = resp.handle_init(iJ.init_packet(), F.other_src, 0.0)[0][0]
    assert rI[4:8] == rJ[4:8] == X
    _s, confI = iI.process_resp(rI)
    _s, confJ = iJ.process_resp(rJ)
    vI = verdict(lambda: resp.handle_conf(confI, F.src, 0.1))
    vJ = verdict(lambda: resp.handle_conf(confJ, F.other_src, 0.2))
    held = resp.sessions[X].principal
    iJ2 = V.make_initiator(SUITE, J, R.S, e_i=ST.state("J's second INIT: its ephemeral X25519 secret (32 bytes)", rep(0x4D, 32)),
                           kem_seed=ST.state("J's second INIT: its ephemeral ML-KEM seed (64 bytes)", rep(0x4C, 64)),
                           sender_index=rep(0x4B, 4))
    rJ2 = resp.handle_init(iJ2.init_packet(), F.other_src, 1.0)[0][0]
    _s, confJ2 = iJ2.process_resp(rJ2)
    vJ2 = verdict(lambda: resp.handle_conf(confJ2, F.other_src, 1.1))
    assert (vI, vJ, vJ2) == ("ok", "dropped at 4.5/5", "ok"), (vI, vJ, vJ2)
    assert held == ("peer", I.peer_id) and resp.sessions[Y].principal == ("peer", J.peer_id)
    return rec("K4.5.10", ["K4.5.10 (§4.5 step 5: the header's receiver_index MUST not belong to another session)"],
               "a responder whose index draws give X to two RESPs in a row (I's and J's, before either CONF: a RESP's "
               "index is unused when it is drawn), then Y. I's CONF, then J's CONF for X, then J starting again",
               "I's CONF makes session X; J's CONF for X is dropped and I's session is untouched; J's next handshake "
               "makes session Y",
               verdicts=OrderedDict([("I's CONF (index X)", vI), ("J's CONF (index X, now I's)", vJ),
                                     ("J's next CONF (index Y)", vJ2)]),
               session_X_principal=held[1], J_peer_id=J.peer_id, confs=OrderedDict([("I", confI), ("J", confJ)]))


def k6_6_class13():
    si, sr = session_pair()
    rx = sr.rx[0]
    out = OrderedDict()
    for label, flags, pt in (("class 1, sealed", 1, F.ip_packet), ("class 3, sealed", 3, F.ip_packet),
                             ("class 1, junk tag", 1, None), ("class 0", 0, F.ip_packet), ("class 2", 2, F.ip_packet)):
        c = si.tx[0].counter
        si.tx[0].counter += 1
        pkt = raw_packet(si, 0, flags, c, pt)
        a0, f0 = rx.aead_attempts, sr.failures
        v = verdict(lambda: sr.open(pkt, 0.1))
        out[label] = OrderedDict([("verdict", v), ("AEAD attempts", rx.aead_attempts - a0),
                                  ("failed decryptions", sr.failures - f0)])
    for k in ("class 1, sealed", "class 3, sealed", "class 1, junk tag"):
        assert out[k]["verdict"] == "dropped at 6/class" and out[k]["AEAD attempts"] == 0 \
            and out[k]["failed decryptions"] == 0, out
    assert out["class 0"]["verdict"] == out["class 2"]["verdict"] == "ok"
    return rec("K6.6", ["K6.6 (§6: v1 drops class 1 and class 3 before decryption)"],
               "on a normal session's lane 0: a class 1 and a class 3 packet properly sealed, a class 1 packet with a junk "
               "tag, then class 0 and class 2 packets",
               "class 1 and 3 are dropped with no AEAD attempt and no failed decryption counted; class 0 and 2 are taken",
               results=out)


def k6_8_hub_ip():
    m, h = session_pair()
    m.peer_is_hub = True            # the member's end of its session with a hub
    h.hub_end = True                # the hub's end
    out = OrderedDict()
    for frm, to, name in ((m, h, "member to hub"), (h, m, "hub to member")):
        for label, flags, pt in (("an IP packet", 0, F.ip_packet), ("class 2", 2, F.ip_packet), ("empty", 0, b""),
                                 ("a control frame", 0, CT.split(0x13, 0, b"hb")[0]),
                                 ("a path probe", FLAG_PROBE, b"probe")):
            pkt = frm.seal(pt, lane=0, flags=flags, now=0.0)
            out["%s: %s" % (name, label)] = verdict(lambda: to.open(pkt, 0.1))
    I, R = V.identities()
    hub = V.make_responder(R, V.roster_of(I, R, hub=R), is_hub=True)
    _r, _i, _si, sr, *_ = handshake(I, R, resp=hub)
    for name in ("member to hub", "hub to member"):
        assert out["%s: an IP packet" % name] == out["%s: class 2" % name] == "dropped at 6/hub", out
        assert all(out["%s: %s" % (name, k)] == "ok" for k in ("empty", "a control frame", "a path probe")), out
    assert sr.hub_end and len(m.counted_drops) == 2 and len(h.counted_drops) == 2
    return rec("K6.8", ["K6.8 (§6: on a session with a hub, no IP: dropped after authentication and counted, in both "
                        "directions)"],
               "a normal session between a member and a hub; each end sends an IP packet, a class 2 packet, an empty "
               "packet, a control frame and a path probe; and a hub's own session made by a CONF",
               "the IP and class 2 packets are dropped and counted at whichever end receives them; the rest are taken; a "
               "hub marks the sessions it makes as its own",
               **{HG.KEY: [HG.given(0.0, who, 0x13, b"hb", "the member's normal session with the hub",
                                    frame=CT.split(0x13, 0, b"hb")[0]) for who in ("the member", "the hub")]},
               verdicts=out, counted=OrderedDict([("at the member", len(m.counted_drops)), ("at the hub", len(h.counted_drops))]),
               hub_session_marked=sr.hub_end)


def k7_10_integrity():
    out = OrderedDict()
    for suite in (2, 1):
        si, sr = session_pair(suite=suite)
        start = FAIL_LIMIT[suite] - 2
        sr.failures = start
        good = si.seal(F.ip_packet, lane=0, now=0.0)
        steps = OrderedDict()
        steps["a packet"] = verdict(lambda: sr.open(good, 0.1))
        steps["the same packet again"] = verdict(lambda: sr.open(good, 0.1))
        steps["class 1"] = verdict(lambda: sr.open(raw_packet(si, 0, 1, 50, F.ip_packet), 0.1))
        steps["a forged packet on lane 0"] = verdict(lambda: sr.open(raw_packet(si, 0, 0, 60, None), 0.1))
        after_one = sr.failures - start
        steps["a forged packet on lane 1"] = verdict(lambda: sr.open(raw_packet(si, 1, 0, 61, None), 0.1))
        steps["a packet after it"] = verdict(lambda: sr.open(si.seal(F.ip_packet, lane=0, now=0.2), 0.2))
        out["suite %d" % suite] = OrderedDict([("limit", FAIL_LIMIT[suite]), ("failures before the run", start),
                                              ("steps", steps), ("failures counted by the first forgery", after_one),
                                              ("erased", sr.erased)])
        assert steps["a packet"] == "ok" and steps["the same packet again"] == "dropped at 6/replay"
        assert steps["class 1"] == "dropped at 6/class" and steps["a forged packet on lane 0"] == "dropped at 6/tag"
        assert after_one == 1 and steps["a forged packet on lane 1"] == "dropped at 6/tag"
        assert sr.erased and steps["a packet after it"] == "dropped at 9.3", steps
    return rec("K7.10", ["K7.10 (§7: one counter of failed decryptions per session, shared by its lanes, touched only "
                         "when a tag fails; the session erased at 2^36 (suite 2) or 2^52 (suite 1))", "K9.3.2 (the "
                         "integrity limit)"],
               "each suite: the counter set to the limit minus 2 before the run (provisional: it stands for that many "
               "earlier failures, which no record can send); a packet; the same packet again (a replay, after its tag "
               "verifies); a class 1 packet (dropped before decryption); a forged packet on lane 0; one on lane 1; a "
               "packet after it",
               "only the two forgeries count, one each, across lanes; at the limit the session is erased and nothing "
               "more is taken on it",
               results=out)


def _pk_pair():
    """V1's restricted session and the roles of V8, R and O (the tap on, as in V8)."""
    I, R = V.identities()
    _r, _i, si, sr, *_ = handshake(I, R)
    rI, _rR = PKM.roles(I.peer_id, R.peer_id)
    me_R, sess_R, peer_R, me_O, sess_O, peer_O = (I, si, R, R, sr, I) if rI == "R" else (R, sr, I, I, si, R)
    rnd = F.FixedRand({"xid": F.xid, "pair_m_R": F.m_pair_R, "pair_m_O": F.m_pair_O})
    Rm = PKM.Refresher(V.Ctx(me_R, peer_R, [sess_R], rnd))
    Om = PKM.Other(V.Ctx(me_O, peer_O, [sess_O], rnd))
    return Rm, Om, sess_R, sess_O


def k8_4_7_r_awaitpk2():
    Rm, Om, sR, sO = _pk_pair()
    (_s, c1, b1), = Rm.handshake_completed(sR, Z8, 0.0)
    (_s, c2, b2), = Om.on_frame(sO, c1, b1, 0.0)[0]
    other_xid = bytes([b2[0] ^ 1]) + b2[1:]
    other_sess = Session(suite=SUITE, role=sR.role, ck=ck_fix(), th=sR.th, lanes=2, local_index=rep(0x6A, 4),
                         remote_index=rep(0x6B, 4), kind="restricted")
    out = OrderedDict()
    for label, sess, ct, body in (("PK2 with another xid", sR, c2, other_xid), ("PK3", sR, PKM.PK3, F.xid + bytes(32)),
                                  ("PK2 on another session", other_sess, c2, b2), ("PK2", sR, c2, b2)):
        before = (Rm.state, Rm.store.current)
        sends, v = Rm.on_frame(sess, ct, body, 0.0)
        out[label] = OrderedDict([("verdict", v or "taken"), ("sent", [PKM.NAMES.get(c, c) if hasattr(PKM, "NAMES") else c
                                                                       for _s, c, _b in sends]),
                                  ("state before", before[0]), ("state after", Rm.state)])
    for k in ("PK2 with another xid", "PK3", "PK2 on another session"):
        assert out[k]["verdict"] == "dropped" and out[k]["state after"] == "AwaitPK2" and not out[k]["sent"], out
    assert out["PK2"]["verdict"] == "taken" and out["PK2"]["state after"] == "Done", out
    return rec("K8.4.7", ["K8.4.7 (§8.4: R in AwaitPK2 drops a PK2 with another xid, and a PK3)", "K8.2.4 (§8.2: R takes "
                                                                                                   "PK2 only in the session its PK1 went out in)"],
               "V8's exchange in V1's session, R in AwaitPK2: a PK2 with another xid (its first byte changed); a PK3; O's "
               "PK2 arriving on another session with O; then O's PK2 on the exchange's session",
               "the first three are dropped and R stays in AwaitPK2 with nothing sent and no alarm; the last commits",
               results=out)


def k8_4_29_o_idle_pk2():
    Rm, Om, sR, sO = _pk_pair()
    before = (Om.state, Om.store.current, Om.store.pending)
    body = F.xid + bytes(1088 + 32)
    sends, v = Om.on_frame(sO, PKM.PK2, body, 0.0)
    after = (Om.state, Om.store.current, Om.store.pending)
    assert v == "dropped" and not sends and before == after == ("Idle", None, None), (v, sends, after)
    return rec("K8.4.29", ["K8.4.29 (§8.4: O in Idle drops a PK2)"],
               "O in Idle on V1's session is given a PK2 (V8's xid, a ciphertext and tag of zeros)",
               "dropped: nothing sent, no state or key changed",
               verdict=v, sent=len(sends), state_after=after[0])


def k9_1_14_admit_no():
    A, Bm, net = SC.pair()
    A.set_inputs(SC.hs_inputs(1))
    Bm.set_inputs(SC.hs_inputs(1))
    (desc, init), = A.initiate(1, 0.0)
    held = A.hs is not None and A.hs.state == "AwaitResp"
    A.peer_suspended(0.5)                       # the control plane: admit(peer) is no (a suspension, at a member)
    resp = Bm.receive("INIT", init, 0.6)[0][1]
    v = verdict(lambda: A.receive("RESP", resp, 0.7))
    assert held and A.hs is None and v == "dropped at 4.3/2", (held, v)
    assert any("erased the handshake" in e for e in A.events)
    return rec("K9.1.14", ["K9.1.14 (§9.1: any state; the control plane says admit(peer) is no: the handshake is erased)"],
               "the stepped machines of §10: A starts handshake 1 (its INIT on its way); at 0.5 s A learns that B is "
               "suspended; B's RESP arrives at 0.7 s",
               "the handshake is erased when admit becomes no, and the RESP finds no handshake in AwaitResp",
               verdict_of_the_RESP=v, events=A.events)


def k9_3_3_admit_control_only():
    A, Bm, net = SC.pair()
    si, sr = session_pair()
    A.sessions[si.local_index] = si
    A.current = si
    out = OrderedDict()

    def send_all(label):
        for what, pt in (("an IP packet", F.ip_packet), ("a control frame", CT.split(0x13, 0, b"hb")[0]), ("empty", b"")):
            pkt = sr.seal(pt, lane=0, now=0.0)
            out["%s: %s" % (label, what)] = verdict(lambda: si.open(pkt, 0.1))
    send_all("admit yes")
    A.admit_changed("control-only", 1.0)
    send_all("admit control-only on every path")
    sent = A.send_data(F.ip_packet, 1.5)
    A.admit_changed("yes", 2.0)
    send_all("admit yes again")
    assert out["admit control-only on every path: an IP packet"] == "dropped at 6/limited"
    assert out["admit yes: an IP packet"] == out["admit yes again: an IP packet"] == "ok"
    assert out["admit control-only on every path: a control frame"] == "ok" and sent == []
    return rec("K9.3.3", ["K9.3.3 (§9.3: a normal session whose admit becomes control-only on every path is treated as "
                          "restricted until it is yes again)"],
               "a stepped machine's normal session (made from a fixed ck and th); admit goes to control-only on every "
               "path at 1 s and back to yes at 2 s; IP packets, control frames and empty packets arrive in each period, "
               "and the machine has an IP packet to send at 1.5 s",
               "while control-only: IP dropped and counted, control frames and empty packets taken, nothing sent from the "
               "TUN; IP taken again after yes",
               **{HG.KEY: [HG.given(0.0, "the other end of A's session", 0x13, b"hb", "A's normal session", case=c,
                                    frame=CT.split(0x13, 0, b"hb")[0])
                           for c in ("admit yes", "admit control-only on every path", "admit yes again")]},
               verdicts=out, sent_while_control_only=len(sent), events=A.events)


# ================================================================================================== group A, partial

def k2_10_old_key_conf():
    I, R = V.identities()
    out = OrderedDict()
    for label, at in (("RESP 1 ms before the key's end", 86399.999), ("RESP at the key's end", 86400.0)):
        resp = V.make_responder(R, V.roster_of(I, R))
        ini = V.make_initiator(SUITE, I, R.S)
        ini.old_key_until = 86400.0
        rp = resp.handle_init(ini.init_packet(), F.src, at - 0.1)[0][0]
        v = verdict(lambda: ini.process_resp(rp, now=at))
        out[label] = OrderedDict([("verdict", v), ("state", ini.state), ("CONF", ini.conf is not None)])
    resp = V.make_responder(R, V.roster_of(I, R))
    ini = V.make_initiator(SUITE, I, R.S)
    ini.old_key_until = 86400.0
    ini.process_resp(resp.handle_init(ini.init_packet(), F.src, 86399.0)[0][0], now=86399.5)
    ini.key_end(86400.0)
    out["in AwaitAck at the key's end"] = OrderedDict([("state", ini.state), ("CONF kept to resend", ini.conf is not None)])
    assert out["RESP 1 ms before the key's end"]["verdict"] == "ok"
    assert out["RESP at the key's end"]["verdict"] == "dropped at 2/old-key"
    assert not out["RESP at the key's end"]["CONF"] and out["RESP at the key's end"]["state"] == "Abandoned"
    assert out["in AwaitAck at the key's end"] == OrderedDict([("state", "Abandoned"), ("CONF kept to resend", False)])
    return rec("K2.10", ["K2.10 (§2: a handshake begun with a previous static key and not complete when that key's 24 "
                         "hours end is abandoned: the initiator sends no CONF)"],
               "V1's handshake, begun with a previous static key whose 24 hours end at 86,400 s on the initiator's clock "
               "(provisional: the record sets that end on the handshake): its RESP taken at 86,399.999 s; in a separate "
               "run at 86,400 s; and a handshake in AwaitAck at 86,400 s",
               "before the end: CONF; at the end: abandoned, no CONF; in AwaitAck at the end: abandoned, no CONF resent",
               results=out)


def k4_1_2_index():
    A, Bm, net = SC.pair()
    A.set_inputs(SC.hs_inputs(1))
    Bm.set_inputs(SC.hs_inputs(1))
    Bm.hold_pk = True
    net.run("A", A.initiate(1, 0.0), 0.0)
    held = F.index_i in A.sessions and not A.sessions[F.index_i].erased
    A.index_draws = [rep(0x7A, 4)]
    A.hs = None
    A.initiate(1, 1.0)                         # handshake 1's inputs again: their index is the live session's
    picked = A.hs.sender_index
    I, R = V.identities()
    resp = V.make_responder(R, V.roster_of(I, R), rand=V.rand_table(index_r=[F.index_r, F.index_r, rep(0x7B, 4)]))
    _r, _i, _si, sr, rp, *_ = handshake(I, R, resp=resp)
    ini2 = V.make_initiator(SUITE, I, R.S, e_i=F.e_i_2, kem_seed=F.kem_seed_ephemeral_2, sender_index=F.index_i_2)
    rp2 = resp.handle_init(ini2.init_packet(), F.src, 1.0)[0][0]
    assert held and picked == rep(0x7A, 4) and rp[4:8] == F.index_r and rp2[4:8] == rep(0x7B, 4), (picked, rp2[4:8])
    return rec("K4.1.2", ["K4.1.2 (§4.1 and §4.2: an INIT's and a RESP's sender_index MUST be unused locally)"],
               "the stepped machine A holds V1's session (index 0A0B0C0D) and starts a handshake whose first index draw is "
               "that one and whose second is 7A7A7A7A; a responder holding session 0E0F1011 answers a new INIT with "
               "draws 0E0F1011, then 7B7B7B7B",
               "each takes the next draw: 7A7A7A7A and 7B7B7B7B",
               initiator_index=picked, resp_index=rp2[4:8])


def _init_with_payload1(I, R, **p1):
    base = dict(roster_epoch=F.roster_epoch, roster_head=F.roster_head, lanes_offered=2)
    join = p1.pop("join", False)
    base.update(p1)
    craft = {"payload1": payload1(join=join, **base)}
    return V.make_initiator(SUITE, I, R.S, craft=craft)


def k4_1_6_suite():
    I, R = V.identities()
    out = OrderedDict()
    for suite in (1, 2):
        resp = V.make_responder(R, V.roster_of(I, R), suites=(2,))
        ini = V.make_initiator(suite, I, R.S)
        out["suite %d INIT, the responder lists suite 2" % suite] = verdict(lambda: resp.handle_init(ini.init_packet(), F.src, 0.0))
    assert list(out.values()) == ["dropped at 4.1/1", "ok"], out
    return rec("K4.1.6", ["K4.1.6 (§4.1 step 1: a suite the responder lists)"],
               "a responder that lists suite 2 only; V1's INIT in suite 1, then in suite 2",
               "the suite 1 INIT is dropped at step 1; the suite 2 INIT is answered", verdicts=out)


def k4_1_12_lanes_offered():
    I, R = V.identities()
    out = OrderedDict()
    for n in (0, 1, 8, 9):
        ini = _init_with_payload1(I, R, lanes_offered=n)
        resp = V.make_responder(R, V.roster_of(I, R))
        out["lanes_offered %d" % n] = verdict(lambda: resp.handle_init(ini.init_packet(), F.src, 0.0))
    assert list(out.values()) == ["dropped at 4.1/5", "ok", "ok", "dropped at 4.1/5"], out
    return rec("K4.1.12", ["K4.1.12 (§4.1 step 5: lanes_offered in 1..8)"],
               "V1's INIT with lanes_offered 0, 1, 8 and 9 in its sealed payload 1", "0 and 9 dropped at step 5; 1 and 8 "
               "answered", verdicts=out)


def k4_1_13_invite_without_join():
    I, R = V.identities()
    out = OrderedDict()
    for label, inv in (("invite_id zeros", Z8), ("invite_id not zeros", rep(0x5E, 8))):
        ini = _init_with_payload1(I, R, invite_id=inv)
        resp = V.make_responder(R, V.roster_of(I, R))
        out[label] = verdict(lambda: resp.handle_init(ini.init_packet(), F.src, 0.0))
    assert list(out.values()) == ["ok", "dropped at 4.1/6"], out
    return rec("K4.1.13", ["K4.1.13 (§4.1 step 6, join flag clear: invite_id MUST be zeros)"],
               "V1's INIT (no join flag) with invite_id zeros, then 5E5E5E5E5E5E5E5E", "the second dropped at step 6",
               verdicts=out)


def k4_1_14_join_rules():
    I, R = V.identities()
    out = OrderedDict()
    invite_id, join_psk = join_keys(F.network_id, F.join_code)
    member = V.make_responder(R, V.roster_of(I, R), invites={invite_id: Invite(invite_id, join_psk)})
    ini = V.make_initiator(SUITE, I, R.S, join_code=F.join_code)
    out["a join INIT to a machine that is not a hub"] = verdict(lambda: member.handle_init(ini.init_packet(), F.src, 0.0))
    hub, _inv = _hub(Responder, R)
    ini2 = Initiator(suite=SUITE, network_id=F.network_id, me=I, S_r=R.S, e_i=F.e_i, kem_seed=F.kem_seed_ephemeral,
                     sender_index=F.index_i, roster_epoch=F.roster_epoch, roster_head=F.roster_head, lanes_offered=2,
                     join_code=F.join_code,
                     craft={"payload1": payload1(roster_epoch=F.roster_epoch, roster_head=F.roster_head,
                                                 pair_key_id=rep(0x5F, 8), lanes_offered=2, join=True, invite_id=invite_id)})
    out["a join INIT to a hub naming a pair_key_id"] = verdict(lambda: hub.handle_init(ini2.init_packet(), F.src, 0.0))
    hub2, _inv = _hub(Responder, R)
    ini3 = V.make_initiator(SUITE, I, R.S, join_code=F.join_code)
    out["the same join INIT to a hub, no pair_key_id"] = verdict(lambda: hub2.handle_init(ini3.init_packet(), F.src, 0.0))
    assert list(out.values()) == ["dropped at 4.1/6", "dropped at 4.1/6", "ok"], out
    return rec("K4.1.14", ["K4.1.14 (§4.1 step 6, join flag set: the responder MUST be a hub; pair_key_id MUST be zeros)"],
               "V3's join INIT sent to a member that is not a hub (made to hold the invite, which no member does, so "
               "that only the hub rule can refuse it); the join INIT with pair_key_id 5F5F5F5F5F5F5F5F sent to the hub; "
               "V3's join INIT sent to the hub", "the first two dropped at step 6; the third answered",
               verdicts=out)


def k4_1_16_same_e_i():
    I, R = V.identities()
    resp = V.make_responder(R, V.roster_of(I, R), rand=V.rand_table(index_r=[F.index_r, F.index_r_2]))
    first = V.make_initiator(SUITE, I, R.S)
    second = V.make_initiator(SUITE, I, R.S, roster_epoch=F.roster_epoch + 1)
    assert first.E_i == second.E_i and first.body != second.body
    v1 = verdict(lambda: resp.handle_init(first.init_packet(), F.src, 0.0))
    v2 = verdict(lambda: resp.handle_init(second.init_packet(), F.src, 0.1))
    v3 = verdict(lambda: resp.handle_init(first.init_packet(), F.src, 0.2))
    entry = resp.filter.get(first.E_i, 0.3)
    assert (v1, v2, v3) == ("ok", "dropped at 4.1/7", "ok"), (v1, v2, v3)
    return rec("K4.1.16", ["K4.1.16 (§4.1 step 7: the filter holds this E_i with another d: drop; it never enters the "
                           "filter)"],
               "V1's INIT; then an INIT with the same e_i and every seal valid (its payload 1 names roster_epoch 8, so its "
               "d differs; only the initiator's keys can make it); then V1's INIT again",
               "the second is dropped at step 7; the filter keeps the first INIT's entry, so V1's INIT again is a repeat",
               verdicts=OrderedDict([("V1's INIT", v1), ("the same E_i, other bytes", v2), ("V1's INIT again", v3)]),
               filter_entry_first_count=entry.count_first if entry is not None else None)


class _NamedNoneHub(Responder):
    """A responder that answers an INIT naming no pair key with the flag clear and some key (no honest one does)."""

    def _psk_for(self, p1, principal, join):
        if not join:
            return ST.state("the PSK the test responder gives a handshake that is not a join (32 bytes)", rep(0x77, 32)), False, Z8
        return super()._psk_for(p1, principal, join)


def k4_3_7_no_psk():
    I, R = V.identities()
    bad = _NamedNoneHub(me=R, network_id=F.network_id, roster=V.roster_of(I, R), rand=V.rand_table(),
                        roster_epoch=F.roster_epoch, roster_head=F.roster_head, lanes_max=F.lanes_max_r)
    ini = V.make_initiator(SUITE, I, R.S)
    rp = bad.handle_init(ini.init_packet(), F.src, 0.0)[0][0]
    v = verdict(lambda: ini.process_resp(rp))
    assert not rp[3] & 1 and v == "dropped at 4.3/6" and ini.state == "AwaitResp", v
    return rec("K4.3.7", ["K4.3.7 (§4.3 step 6: the INIT named no key and the restricted flag is clear: drop)"],
               "V1's INIT (it names no pair key) answered by a responder made to clear the flag and mix a key of its own",
               "dropped at step 6; the handshake stays in AwaitResp", verdict=v, resp=rp)


def k4_3_8_lanes_agreed():
    I, R = V.identities()
    out = OrderedDict()
    for n in (2, 3):
        resp = V.make_responder(R, V.roster_of(I, R))
        resp.craft_payload2 = payload2(roster_epoch=F.roster_epoch, roster_head=F.roster_head, lanes_agreed=n)
        ini = V.make_initiator(SUITE, I, R.S)
        rp = resp.handle_init(ini.init_packet(), F.src, 0.0)[0][0]
        out["lanes_agreed %d (lanes_offered 2)" % n] = verdict(lambda: ini.process_resp(rp))
    assert list(out.values()) == ["ok", "dropped at 4.3/7"], out
    return rec("K4.3.8", ["K4.3.8 (§4.3 step 7: lanes_agreed in 1..lanes_offered)"],
               "V1's INIT (lanes_offered 2) answered with lanes_agreed 2, then 3", "3 dropped at step 7",
               verdicts=out)


def _cookied_initiator(I, R, resp):
    ini = V.make_initiator(SUITE, I, R.S)
    creq = ini.cookie_request()
    reply = resp.handle_cookie_request(creq, F.src, 0.0)[0][0]
    ini.on_cookie_reply(reply)
    return ini


def k4_8_9_other_total():
    I, R = V.identities()
    resp = V.make_responder(R, V.roster_of(I, R))
    fr = FR.FragmentResponder(resp)
    ini = _cookied_initiator(I, R, resp)
    (_d0, f0), (_d1, f1) = ini.send_fragments(2)
    whole = ini.init_packet(ini.cookie)
    t3 = FR.cut(whole, T_INIT, ini.sender_index, f0[8:12], 3, ini.cookie)
    out = OrderedDict()
    out["fragment 0 of 2"] = len(fr.handle(f0, F.src, 0.1))
    out["fragment 1 of 3 (the same frag_id and msg_id)"] = len(fr.handle(t3[1], F.src, 0.2))
    key = (F.src, f0[4:8], f0[8:12])
    out["the entry after it"] = OrderedDict([("total", fr.reasm[key]["total"]), ("indexes", sorted(fr.reasm[key]["parts"]))])
    out["fragment 1 of 2"] = len(fr.handle(f1, F.src, 0.3))
    assert out["fragment 0 of 2"] == 0 and out["fragment 1 of 3 (the same frag_id and msg_id)"] == 0
    assert out["the entry after it"] == OrderedDict([("total", 2), ("indexes", [0])]) and out["fragment 1 of 2"] == 2, out
    return rec("K4.8.9", ["K4.8.9 (§4.8 step 5: a fragment is stored only if its index is empty and its total equals the "
                          "entry's)"],
               "V6's INIT in 2 fragments; between them, a valid fragment 1 of the same INIT cut in 3 (the same frag_id "
               "and msg_id)", "the total-3 fragment is not stored; the entry joins its own two and the RESP goes out in 2 "
               "fragments", results=out)


def k6_4_window():
    si, sr = session_pair()
    rx = sr.rx[0]
    first = si.seal(F.ip_packet, lane=0, now=0.0)
    out = OrderedDict()
    out["counter 1"] = verdict(lambda: sr.open(first, 0.1))
    before = (rx.hi, rx.window)
    out["a forged packet at counter 5000"] = verdict(lambda: sr.open(raw_packet(si, 0, 0, 5000, None), 0.1))
    unchanged = (rx.hi, rx.window) == before
    real = raw_packet(si, 0, 0, 5000, F.ip_packet)
    out["the real packet at counter 5000"] = verdict(lambda: sr.open(real, 0.2))
    out["it again"] = verdict(lambda: sr.open(real, 0.3))
    assert unchanged and list(out.values()) == ["ok", "dropped at 6/tag", "ok", "dropped at 6/replay"], out
    return rec("K6.4", ["K6.4 (§6: only a packet whose tag has verified changes the window; a failed tag never does)"],
               "a normal session's lane 0: counter 1; a forged packet at counter 5000; the real packet at 5000; it again",
               "the forgery moves neither hi nor the window, so the real packet at 5000 is taken, and its copy is a replay",
               verdicts=out, window_unchanged_by_the_forgery=unchanged)


def k7_6_previous_by_count():
    si, sr = session_pair()
    rx = sr.rx[0]
    p0 = [si.seal(F.ip_packet, lane=0, now=0.0) for _ in range(5)]          # counters 1..5, phase 0
    for p in p0[:3]:
        sr.open(p, 0.0)
    si.tx[0].advance()
    first1 = si.seal(F.ip_packet, lane=0, now=0.0)
    sr.open(first1, 0.0)
    replay = verdict(lambda: sr.open(first1, 0.0))
    count_after_replay = rx.cur_count
    for _ in range(8190):
        sr.open(si.seal(b"", lane=0, now=0.0), 0.0)
    at_8191 = (rx.cur_count, verdict(lambda: sr.open(p0[4], 0.0)))       # counter 5: within the window
    sr.open(si.seal(b"", lane=0, now=0.0), 0.0)
    at_8192 = (rx.cur_count, verdict(lambda: sr.open(p0[3], 0.0)))       # counter 4
    assert replay == "dropped at 6/replay" and count_after_replay == 1
    assert at_8191 == (8191, "ok") and at_8192 == (8192, "dropped at 7/phase"), (at_8191, at_8192)
    return rec("K7.6", ["K7.6 (§7: the previous key is erased after 8192 packets accepted under the current one; a "
                        "replayed or forged packet does not count)"],
               "a lane's receiver takes phase 0's counters 1 to 3 (4 and 5 held back), then phase 1's first packet "
               "(counter 6), its replay, and 8190 more phase-1 packets, all at one instant (so the 3 s never pass); phase "
               "0's counter 5 (still inside the 8192-counter window); one more phase-1 packet; phase 0's counter 4",
               "the replay is not counted; with 8191 accepted the previous key still opens counter 5; at 8192 it is "
               "erased and counter 4 is dropped before any decryption",
               replay_of_the_first=replay, accepted_after_the_replay=count_after_replay,
               at_8191_accepted=at_8191[1], at_8192_accepted=at_8192[1])


def k8_1_5_unknown_ctype():
    A, Bm, net = SC.v1_v8()
    sess = A.sessions[F.index_i]
    out = OrderedDict()
    for c in (0x50, 0x40, 0x13):
        (_d, pkt), = A._send([(sess, c, b"x")], 1.0)
        out["ctype 0x%02X" % c] = verdict(lambda: Bm.receive("data", pkt, 1.0))
    assert out["ctype 0x50"] == out["ctype 0x40"] == "dropped at 8.1/ctype" and out["ctype 0x13"] == "ok", out
    assert getattr(Bm, "unknown_ctype_drops", 0) == 2
    return rec("K8.1.5", ["K8.1.5 (§8.1: an unknown ctype is dropped and counted, on any session)"],
               "after V1 and V8, A sends on its session with B a control frame of ctype 0x50 (unassigned), one of 0x40 "
               "(reserved, §12) and one of 0x13 (HEARTBEAT, the control spec's)",
               "0x50 and 0x40 dropped and counted (2); 0x13 handed to the layer above",
               **{HG.KEY: [HG.given(1.0, "A", c, b"x", "A's session with B (V1's)") for c in (0x50, 0x40, 0x13)]},
               verdicts=out, counted=Bm.unknown_ctype_drops)


def k8_5_6_tun_hold():
    A, Bm, net = SC.pair()
    A.set_inputs(SC.hs_inputs(1))
    Bm.set_inputs(SC.hs_inputs(1))
    Bm.hold_pk = True
    net.run("A", A.initiate(1, 0.0), 0.0)
    only_restricted = all(s.kind == "restricted" for s in A.live()) and A.live()
    out = OrderedDict()
    out["a packet at 1 s"] = len(A.send_data(F.ip_packet, 1.0))
    for i in range(33):
        A.send_data(F.ip_packet, 1.5)
    out["held after 34 more at 1.5 s"] = len(getattr(A, "tun_held", []))
    A.send_data(F.ip_packet, 3.2)
    out["held at 3.2 s (the 1.5 s ones are 1.7 s old; the 1 s one gone)"] = len(getattr(A, "tun_held", []))
    A.send_data(F.ip_packet, 3.6)
    out["held at 3.6 s (the 1.5 s ones 2.1 s old: gone)"] = len(getattr(A, "tun_held", []))
    sent_on_restricted = [s for s in A.live() if s.kind == "restricted" and s.tx[0].counter > 2]
    assert only_restricted and out["a packet at 1 s"] == 0 and not sent_on_restricted
    assert list(out.values())[1:] == [32, 32, 2], out
    return rec("K8.5.6", ["K8.5.6 (§8.5: packets from the TUN for a peer whose only session is restricted MAY be held, at "
                          "most 32 for at most 2 s, and MUST NOT be sent on the restricted session)"],
               "V1's restricted session only (B holds the exchange back); A has IP packets to send: one at 1 s, 33 at 1.5 s, "
               "one at 3.2 s, one at 3.6 s",
               "none is sent on the restricted session; at most 32 are held, each for less than 2 s",
               results=out, events=A.events)


def k9_3_7_removal():
    out = OrderedDict()
    for label, hub, removed in (("a member, the peer removed", False, True), ("a hub, the peer removed", True, True),
                                ("a hub, the peer suspended", True, False)):
        A, Bm, net = SC.v1_v8()
        Bm.resp.is_hub = hub
        before = (len(Bm.live()), Bm.store.current is not None)
        Bm.peer_suspended(1.0, removed=removed)
        out[label] = OrderedDict([("live sessions before", before[0]), ("pair key before", before[1]),
                                  ("live sessions after", len(Bm.live())), ("pair key after", Bm.store.current is not None)])
    assert out["a member, the peer removed"]["live sessions after"] == 0 and not out["a member, the peer removed"]["pair key after"]
    assert out["a hub, the peer removed"]["live sessions after"] == 0 and not out["a hub, the peer removed"]["pair key after"]
    assert out["a hub, the peer suspended"]["pair key after"] and all(v["pair key before"] for v in out.values())
    return rec("K9.3.7", ["K9.3.7 (§9: a roster update that removes or suspends a peer erases its sessions and pair keys "
                          "at once; §2: at a hub a suspension keeps the pair key)"],
               "after V1 and V8: B learns that A is removed (B a member; B a hub), and that A is suspended (B a hub)",
               "every session erased at once; the pair keys erased, except a hub's for a suspended member",
               results=out)


# ================================================================================================== group B

def k4_6_6_immediate_resends():
    sim = CK.Sim()
    A = sim.A
    (_d, init), = A.start_hs(0.0, "by hand (job 81)")
    resend_at = list(A.hs.resend_at)
    out = []
    for n in range(6):
        reply = cookie_reply(A.hs.sender_index, ST.state("cookie reply %d's nonce (24 bytes)" % n, rep(0x40 + n, 24)), A.peer.S, A.hs.mac1,
                             ST.state("cookie reply %d's cookie (16 bytes)" % n, rep(0x50 + n, 16)))
        sent = A.receive("cookie reply", reply, 0.1 * (n + 1))
        out.append(OrderedDict([("t", round(0.1 * (n + 1), 1)), ("sent", [d for d, _p in sent])]))
    resends = sum(1 for x in out if x["sent"])
    assert resends == 4 and [bool(x["sent"]) for x in out] == [True] * 4 + [False] * 2, out
    assert A.hs.resend_at == resend_at
    return rec("K4.6.6", ["K4.6.6 (§4.6: at most 4 immediate resends of the INIT with mac2 per handshake; timers "
                          "unchanged)"],
               "the clocked machine A starts a handshake; six cookie replies answering its INIT arrive, 100 ms apart "
               "(each a valid reply under B's S_r; their cookies differ)",
               "the INIT is resent with mac2 at once for the first four; the fifth and sixth are stored and send nothing; "
               "the resend timers are unchanged", replies=out, immediate_resends=resends)


def k4_6_13_verified_table():
    pb = B.PrincipalBudgets()
    v4 = lambda i: B.parse_addr("198.18.%d.%d" % (i // 256, i % 256)) if hasattr(B, "parse_addr") else \
        bytes(10) + b"\xff\xff" + bytes([198, 18, i // 256, i % 256])
    P = "P"
    for i in range(8):
        pb.take_verified(P, v4(i), 0.0)
    pb.take_verified(P, v4(0), 0.1)                         # touched: now the most recently used
    pb.take_verified(P, v4(8), 0.2)                         # a ninth for P: P's least recently used (v4(1)) goes
    mine = [k[1] for k in pb.verified if k[0] == P]
    per_principal = (len(mine), v4(1) not in mine, v4(0) in mine)
    for p in range(1, 512):
        for i in range(8):
            pb.take_verified("Q%d" % p, v4(i), 1.0)
    full = len(pb.verified)
    oldest = next(iter(pb.verified))
    pb.take_verified("R", v4(0), 2.0)
    new_tokens = pb.verified[("R", v4(0))].tokens
    assert per_principal == (8, True, True) and full == 4096, (per_principal, full)
    assert len(pb.verified) == 4096 and oldest not in pb.verified and new_tokens == 4, (len(pb.verified), new_tokens)
    return rec("K4.6.13", ["K4.6.13 (§4.6: the verified table holds at most 4,096 entries and 8 per principal, least "
                           "recently used evicted, new entries full)"],
               "principal P from 8 IPv4 addresses, the first touched again, then a ninth; 511 more principals from 8 "
               "addresses each; then a new principal",
               "P keeps 8: its least recently used goes, the touched one stays; the table holds 4,096 and the new "
               "principal's entry evicts the table's least recently used; a new entry starts full (5, one taken)",
               P_entries=per_principal[0], table_size=full, new_entry_tokens_after_one_take=new_tokens)


def k4_6_20_queue():
    I, R = V.identities()
    out = OrderedDict()
    for q in (64, 65):
        resp = V.make_responder(R, V.roster_of(I, R))
        resp.queue_len = q
        ini = V.make_initiator(SUITE, I, R.S)
        (pkt, _dst), = resp.handle_init(ini.init_packet(), F.src, 0.0)
        out["%d INITs waiting" % q] = {0x02: "RESP", 0x03: "cookie reply"}[pkt[0]]
    assert list(out.values()) == ["RESP", "cookie reply"], out
    return rec("K4.6.20", ["K4.6.20 (§4.6: under load while more than 64 INITs wait in the handshake queue)"],
               "V1's INIT without mac2 at a responder whose queue holds 64 INITs, then 65 (the queue's length set by the "
               "record: the reference has no queue of its own)",
               "64: answered (RESP); 65: under load, a cookie reply", results=out)


def k4_8_8_entry_second():
    I, R = V.identities()
    out = OrderedDict()
    for label, gap in (("fragment 1 at 0.999 s", 0.999), ("fragment 1 at 1 s", 1.0)):
        resp = V.make_responder(R, V.roster_of(I, R))
        fr = FR.FragmentResponder(resp)
        ini = _cookied_initiator(I, R, resp)
        (_a, f0), (_b, f1) = ini.send_fragments(2)
        fr.handle(f0, F.src, 10.0)
        got = fr.handle(f1, F.src, 10.0 + gap)
        out[label] = OrderedDict([("RESP fragments sent", len(got)), ("entries open after it", len(fr.reasm))])
    assert out["fragment 1 at 0.999 s"] == OrderedDict([("RESP fragments sent", 2), ("entries open after it", 0)])
    assert out["fragment 1 at 1 s"] == OrderedDict([("RESP fragments sent", 0), ("entries open after it", 1)]), out
    return rec("K4.8.8", ["K4.8.8 (§4.8 step 4: an entry lives 1 second from its first fragment; a fragment exactly 1 s "
                          "after it starts a new entry)"],
               "V6's INIT in 2 fragments, the second 0.999 s after the first; in a separate run 1 s after it",
               "joined at 0.999 s; at 1 s the first entry is gone and the second fragment opens a new one", results=out)


def k4_8_12_third_msg_id():
    I, R = V.identities()
    resp = V.make_responder(R, V.roster_of(I, R))
    ini = _cookied_initiator(I, R, resp)
    ini.send_fragments(2)
    ra = FR.RespReassembly(ini)
    rp = resp.handle_init(ini.init_packet(ini.cookie), F.src, 0.0)[0][0]
    key = FR.resp_frag_key(ini.rmk)
    ids = [rep(0x11 * (k + 1), 4) for k in range(3)]
    out = []
    for mid in ids:
        f0 = FR.cut(rp, 0x02, ini.sender_index, mid, 2, key)[0]
        ra.handle(f0, 0.1, process=False)
        out.append([m.hex() for m in ra.entries])
    assert out[-1] == [ids[1].hex(), ids[2].hex()] and len(out[-1]) == 2, out
    return rec("K4.8.12", ["K4.8.12 (§4.8: the initiator keeps at most 2 reassembly entries per handshake, keyed by "
                           "msg_id; a third erases the older)"],
               "an initiator in AwaitResp on a small path is given the first fragment of three RESPs (msg_id 11111111, "
               "22222222, 33333333; each with a valid fmac)",
               "after the third, the entries are 22222222 and 33333333", entries_after_each=out)


def k8_1_4_control_limits():
    out = OrderedDict()
    ra = CT.Reassembler()
    seg = 60000                                  # a segment's len is 2 bytes: at most 65,535 (§8.1)
    frames = CT.split(0x13, 1, bytes(5 * seg), seg_size=seg)
    on = "the frame parser (§8.1), padded to 16 (§6), then one reassembler"
    hand = [HG.given(0.0, "the driver", 0x13, f[14:], on, frame_header=f[:14], case="a message of 5 x 60,000 bytes")
            for f in frames]
    got = [verdict(lambda f=f: ra.add(CT.parse(pad16(f)), 0.0)) for f in frames]
    out["a message of 5 x 60,000 bytes"] = got
    out["it after the fifth segment"] = 1 in ra.msgs
    for label, t in (("the last segment at 5 s", 5.0), ("the last segment at 5.001 s", 5.001)):
        ra = CT.Reassembler()
        a, b = CT.split(0x13, 2, bytes(20), seg_size=10)
        hand += [HG.given(0.0, "the driver", 0x13, a[14:], on, frame_header=a[:14], case=label),
                 HG.given(t, "the driver", 0x13, b[14:], on, frame_header=b[:14], case=label)]
        ra.add(CT.parse(pad16(a)), 0.0)
        r = ra.add(CT.parse(pad16(b)), t)
        out[label] = "joined" if r is not None else "not joined (the message was erased at 5 s)"
    assert out["a message of 5 x 60,000 bytes"] == ["ok"] * 4 + ["dropped at 8.1"] and not out["it after the fifth segment"]
    assert out["the last segment at 5 s"] == "joined" and out["the last segment at 5.001 s"].startswith("not joined"), out
    return rec("K8.1.4", ["K8.1.4 (§8.1: at most 256 KB a message; an unfinished message at most 5 s old)"],
               "a control message of 300,000 bytes in five segments of 60,000; a message of two segments whose second "
               "arrives 5 s after the first, and in a separate run 5.001 s after",
               "the fifth segment takes it past 256 KB (262,144 bytes): dropped and the message erased; at 5 s the message "
               "is joined; past 5 s it was erased", results=out, **{HG.KEY: hand},
               readings=["'unfinished messages are at most 5 seconds old': a message is erased once it is more than 5 s "
                         "old, so one finished at exactly 5 s is joined"])


# ================================================================================================== N64 (K5P draft 63)

def n64_held_secrets():
    """§10 N64: what each end holds after V2's handshake (two lanes), and after lane 0 moves to phase 1."""
    from .handshake import open_biscuit
    x = V.chain_run(SUITE, upto="v8")
    I, R, resp = x["I"], x["R"], x["resp"]
    pk, pkid = (x["refresher"] if x["ref_name"] == "I" else x["other"]).named_key()
    resp.pair_keys[I.peer_id] = x["other"].store if x["ref_name"] == "I" else x["refresher"].store
    resp.rand = F.FixedRand({"index_r": F.index_r_2, "e_r": F.e_r_2, "kem_m": F.m_handshake_2})
    ini = V.make_initiator(SUITE, I, R.S, e_i=F.e_i_2, kem_seed=F.kem_seed_ephemeral_2, sender_index=F.index_i_2,
                           pair_key_id=pkid, pair_key=pk)
    resp.tap = ini.tap = False
    rp = resp.handle_init(ini.init_packet(), F.src, 1.0)[0][0]
    si, conf = ini.process_resp(rp)
    ack = resp.handle_conf(conf, F.src, 1.1)[0][0]
    sr = resp.sessions[rp[4:8]]
    ini.on_session_packet(ack, 1.1)
    assert si.kind == sr.kind == "normal" and si.lanes == sr.lanes == 2
    held = OrderedDict()
    held["after the ACK: the initiator (of the handshake)"] = held_initiator(ini)
    held["after the ACK: the initiator's session"] = held_session(si)
    held["after the ACK: the responder (of the handshake)"] = held_responder_handshake(resp)
    held["after the ACK: the responder's session"] = held_session(sr)
    sr.open(si.seal(F.ip_packet, lane=0, now=1.2), 1.2)
    moved = si.seal(F.ip_packet, lane=0, now=61.2)                     # 60 s after lane 0's first packet, and a packet
    assert moved[3] == 1
    held["after the move: the initiator's session"] = held_session(si)
    sr.open(moved, 61.3)
    held["after the move: the responder's session"] = held_session(sr)
    bk_opens = open_biscuit(resp.bk[0], SUITE, rp[1188:1340]) is not None
    forbidden = ("ck", "k ", "c_i2r", "c_r2i", "exporter", "send_ls0", "recv_ls0", "the vector tap", "e_i", "dk_i")
    for k, v in held.items():
        assert not [n for n in v if any(n.startswith(f) for f in forbidden)], (k, v)
    for k in ("after the ACK: the initiator's session", "after the ACK: the responder's session"):
        for L in (0, 1):
            assert "send lane %d: ls[0], key[0]" % L in held[k], held[k]
            assert "receive lane %d: ls[1], keys[0,1]" % L in held[k], held[k]
    assert "send lane 0: ls[1], key[1]" in held["after the move: the initiator's session"]
    assert "receive lane 0: ls[2], keys[0,1,2]" in held["after the move: the responder's session"]
    assert bk_opens
    return rec("N64", ["N64 (K5P draft 63; §4.5: c_i2r, c_r2i and the exporter erased once every lane's ls[0] is "
                       "derived; §7: a sender holds one ls per lane, a receiver ls[p + 1] and never ls[q] at or below "
                       "its phase)"],
               "V1, V8, then V2's handshake (two lanes, the pair key named), with the vector tap off at both ends; then "
               "the initiator's lane 0 sends a packet at 1.2 s and another at 61.2 s (phase 1), which the responder takes",
               "after the ACK neither end holds ck, the handshake k, c_i2r, c_r2i or exporter, the initiator no e_i or "
               "dk_i; each sending lane holds ls[0] and each receiving lane ls[1] and no ls[0]; after the move the "
               "initiator's lane 0 holds ls[1] and no ls[0], and the responder's receiving lane 0 ls[2] and no ls[1]. "
               "The responder's bk still opens the biscuit (§13's stated exception)",
               held=held, responder_bk_opens_the_biscuit=bk_opens,
               readings=["the keys a receiving lane holds are those §7 names: p - 1 (until its 3 s or 8192), p, p + 1",
                         "the vector tap is off here: with it on (the default) the printers keep their copies in the "
                         "session's `tap`, which the machine never reads"])


def set_n64():
    return OrderedDict([("id", "N64"), ("what", "what each end holds after V2's handshake, and after lane 0 moves to "
                                                 "phase 1 (K5P draft 63)"),
                        ("records", [n64_held_secrets()])])


GROUP_A = (k4_3_3_late_resp, k4_3_5_join_restricted, k4_5_2_erasures, k4_5_4_counter0, k4_5_10_conf_index,
           k6_6_class13, k6_8_hub_ip, k7_10_integrity, k8_4_7_r_awaitpk2, k8_4_29_o_idle_pk2, k9_1_14_admit_no,
           k9_3_3_admit_control_only, k2_10_old_key_conf, k4_1_2_index, k4_1_6_suite, k4_1_12_lanes_offered,
           k4_1_13_invite_without_join, k4_1_14_join_rules, k4_1_16_same_e_i, k4_3_7_no_psk, k4_3_8_lanes_agreed,
           k4_8_9_other_total, k6_4_window, k7_6_previous_by_count, k8_1_5_unknown_ctype, k8_5_6_tun_hold,
           k9_3_7_removal)
GROUP_B = (k4_6_6_immediate_resends, k4_6_13_verified_table, k4_6_20_queue, k4_8_8_entry_second, k4_8_12_third_msg_id,
           k8_1_4_control_limits)


def set_group_a():
    return OrderedDict([("id", "K5P group A (job 81)"),
                        ("what", "AUDIT-JOB81's group A rows: a packet or handshake accepted that should be refused, a key or "
                                 "nonce reused, a replay taken, or a crash"),
                        ("records", [f() for f in GROUP_A])])


def set_group_b():
    return OrderedDict([("id", "K5P group B (job 81)"),
                        ("what", "AUDIT-JOB81's group B rows: amplification, a budget or limit not kept, or unbounded state"),
                        ("records", [f() for f in GROUP_B])])


SETS = [("k5p-audit81-group-a", set_group_a), ("k5p-audit81-group-b", set_group_b), ("n64-held-secrets", set_n64)]
