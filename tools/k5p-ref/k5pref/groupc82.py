"""Job 82: K5P's group C (liveness: rekeying, recovery, the timers) and group D (counters and status) rows of
AUDIT-JOB81.md as records, from spec/k5p-v1.md draft 63 alone. Records that turn on time run on the clock of §10
(clock.Sim: whole milliseconds, deliveries, hand actions and timers in §10's order); the others drive the reference's
machines directly. Each rule is a method of its own, so a test can put a mutation in its place (tests/test_job82.py)."""

from collections import OrderedDict

from . import clock as CK
from . import stated as ST
from . import fixtures as F
from . import groupa81 as GA
from . import handgiven as HG
from . import keyupdate as KU
from . import pairkey as PKM
from . import scenarios as SC
from . import vectors as V
from .handshake import Identity, join_keys, cookie_value
from .responder import Responder, Invite
from .transport import Session
from .wire import Drop, Z8, rep

SUITE = 2
rec, verdict = GA.rec, GA.verdict


def fired(m, word):
    return [(t, w) for t, w in m.fired if word in w]


def sim_after_v2(latency=0.0, until=1.0, lose=None):
    """V1, V8 and V2 on the clock (§10): A is V1's initiator and O; B is R; A starts V2 at once on committing."""
    sim = CK.Sim(latency=latency)
    CK.start_v1(sim, lose=lose)
    sim.run(until)
    return sim


def by_hand(sim, t, name, reason="by hand (job 82)"):
    m = sim.m[name]
    sim.at(t, name, lambda now: m.start_hs(now, reason))


def sends(sim, frm, word):
    return [e for e in sim.trace if e["from"] == frm and word in e["what"]]


# ================================================================================================== group C, none

def k4_3_10_roster_news():
    I, R = V.identities()
    out = OrderedDict()
    for epoch in (F.roster_epoch, F.roster_epoch + 2):
        resp = Responder(me=R, network_id=F.network_id, roster=V.roster_of(I, R), rand=V.rand_table(),
                         roster_epoch=epoch, roster_head=F.roster_head if epoch == F.roster_epoch else rep(0x2B, 8),
                         lanes_max=F.lanes_max_r)
        ini = V.make_initiator(SUITE, I, R.S)
        rp = resp.handle_init(ini.init_packet(), F.src, 0.0)[0][0]
        v = verdict(lambda: ini.process_resp(rp))
        out["the responder at epoch %d" % epoch] = OrderedDict([("verdict", v), ("state", ini.state),
                                                                ("told", ini.roster_news)])
    A, B, net = SC.pair()
    A.set_inputs(SC.hs_inputs(1))
    B.set_inputs(SC.hs_inputs(1))
    B.hold_pk = True                                 # V8's exchange is not this record's
    B.resp.roster_epoch, B.resp.roster_head = F.roster_epoch + 2, rep(0x2B, 8)
    net.run("A", A.initiate(1, 0.0), 0.0)
    told = getattr(A, "control_told", [])
    same, ahead = list(out.values())
    assert same["verdict"] == ahead["verdict"] == "ok" and same["told"] is None, out
    assert ahead["told"] == (F.roster_epoch + 2, rep(0x2B, 8)) and ahead["state"] == "AwaitAck"
    assert told == [(F.roster_epoch + 2, rep(0x2B, 8))] and any(s.kind == "restricted" for s in A.live())
    return rec("K4.3.10", ["K4.3.10 (§4.3 step 9: a RESP whose roster_epoch or roster_head differ from this machine's is "
                           "told to the control plane, which catches up; the handshake is not failed for that)"],
               "V1's INIT (roster epoch 7) answered by a responder at epoch 7, then by one at epoch 9 with another head; and "
               "the stepped machines' V1 with B at epoch 9",
               "both RESPs taken; the second's epoch and head told to the control plane; the stepped machine's handshake "
               "completes and its log says so", results=out, stepped_told=told)


def k4_5_13_ack_again():
    sim = sim_after_v2()
    A, B = sim.A, sim.B
    v2 = B.current
    conf = [e for e in sim.trace if e["from"] == "A" and e["what"].startswith("CONF")][-1]["packet"]
    sim.at(5.0, "A", lambda t: A.send_ip(t))                      # B has received a non-empty packet at 5 s
    sim.at(8.0, "A", lambda t: [("CONF (a replay of V2's)", conf)])
    sim.run(16.0)
    acks = [e for e in sim.trace if e["from"] == "B" and e["what"] == "ACK" and e["t"] == 8.0]
    ka = fired(B, "KEEPALIVE_AFTER on %s" % v2.local_index.hex())
    assert len(acks) == 1 and ka and ka[0][0] == 15.0, (acks, ka)
    assert v2.dead_from is None
    return rec("K4.5.13", ["K4.5.13 (§4.5 step 5: an ACK sent again is not something sent for KEEPALIVE_AFTER or "
                           "DEAD_AFTER)"],
               "after V1, V8 and V2 on the clock, A sends §10's IP packet to B at 5 s; at 8 s V2's CONF arrives at B again",
               "B sends V2's ACK again at 8 s (the same bytes); KEEPALIVE_AFTER still fires at 15 s, 10 s after the IP "
               "packet, and DEAD_AFTER's clock is not started by the ACK",
               ack_again_at=8.0, keepalive_fired_at=ka[0][0], b_dead_from=v2.dead_from)


def _join_sim():
    sim = CK.Sim()
    A, B = sim.A, sim.B
    invite_id, join_psk = join_keys(F.network_id, F.join_code)
    B.resp.is_hub = True
    B.resp.invites[invite_id] = Invite(invite_id, join_psk)
    A.join_code = F.join_code
    return sim, A, B


def _join_send(m, ctype, body, oldest=False):
    def go(t):
        pick = min if oldest else max
        s = pick((x for x in m.live() if x.kind == "join"), key=lambda x: x.established_at)
        return m._send([(s, ctype, body)], t)
    return go


def k4_9_7_join_rekey():
    sim, A, B = _join_sim()
    by_hand(sim, 0.0, "A", "by hand (a join)")
    hand = [(30.0, "A", 0x20, b"hello"), (60.0, "A", 0x20, b"hello"), (90.0, "A", 0x20, b"hello"),   # J_HELLO
            (136.0, "B", 0x21, b"nonce"),          # J_NONCE on the hub's join session, 136 s old
            (140.0, "A", 0x20, b"hello")]          # the joiner's session is 140 s old
    for t, who, ct, body in hand:
        sim.at(t, who, _join_send(A if who == "A" else B, ct, body))
    sim.run(160.0)
    inits = [e for e in sim.trace if e["from"] == "A" and e["what"].startswith("INIT")]
    b_inits = [e for e in sim.trace if e["from"] == "B" and e["what"].startswith("INIT")]
    joins = [s for s in A.sessions.values() if s.kind == "join"]
    # K5P draft 89 (L425, CQ-88-1): a join session is a session with a hub, renewed as soon as REKEY_AFTER has passed,
    # with nothing to send: its keys of 0 s (this world's path has no delay) are 120 s old at 120 s
    assert [e["t"] for e in inits] == [0.0, 120.0] and not b_inits, ([e["t"] for e in inits], b_inits)
    assert fired(A, "REKEY_AFTER (hub session)")
    assert len(joins) == 2 and all(s.kind == "join" for s in B.sessions.values())
    assert not fired(B, "REKEY") and not fired(B, "DEAD_AFTER")
    # the hub never initiates on a join session: REKEY_AFTER applies to none of its join sessions (under CQ-88-1 the
    # joiner renews every 120 s, so no hub join session reaches its 135 s mark in this run to show it by a handshake)
    assert not [s for s in B.sessions.values() if s.kind == "join" and B._rekeyable(s)]
    return rec("K4.9.7", ["K4.9.7 (§4.9: the joiner rekeys at REKEY_AFTER with the same S_i and join key; the hub never "
                          "initiates on a join session: no 135 s rekey, no DEAD_AFTER)"],
               "on the clock: A, holding a join line, makes a join session with hub B at 0 s; A sends J_HELLO at 30, 60 "
               "and 90 s; B sends J_NONCE at 136 s (its join session 136 s old); A sends J_HELLO at 140 s",
               "B starts no handshake at 136 s (or ever); A starts a new join handshake at 120 s, when its join session's "
               "keys are 120 s old, with nothing to send (a join session is a session with a hub: K5P draft 89, "
               "§5's REKEY_AFTER row, L425), and a second join session is made (draft 64: N65 shows the first "
               "becoming previous); the J_HELLO of 140 s starts nothing",
               **{HG.KEY: [HG.given(t, who, ct, body, "the sender's newest join session") for t, who, ct, body in hand]},
               a_handshakes_at=[e["t"] for e in inits], b_handshakes=len(b_inits), join_sessions_at_a=len(joins),
               a_events=[e for e in A.events if "INIT" in e or "join" in e][:12])


def k5_2_abandonment():
    out = OrderedDict()
    for label, first, second in (("B starts at 10 s, A at 10.025 s", "B", "A"),
                                 ("A starts at 10 s, B at 10.025 s", "A", "B")):
        sim = sim_after_v2(latency=0.01, until=2.0)
        by_hand(sim, 10.0, first)
        by_hand(sim, 10.025, second)
        sim.run(11.0)
        A, B = sim.A, sim.B
        dropped = [e["dropped at the receiver"] for e in sim.trace
                   if e["t"] >= 10.0 and e["what"].startswith("RESP") and "dropped at the receiver" in e]
        out[label] = OrderedDict([
            ("abandoned at A", [e for e in A.events if "abandoned own handshake" in e]),
            ("abandoned at B", [e for e in B.events if "abandoned own handshake" in e]),
            ("RESPs dropped", dropped),
            ("normal sessions made after 10 s", OrderedDict((m.name, sum(1 for s in m.sessions.values() if s.kind == "normal"
                                                                         and getattr(s, "established_at", 0) >= 10.0))
                                                            for m in (A, B)))])
    one, two = out["B starts at 10 s, A at 10.025 s"], out["A starts at 10 s, B at 10.025 s"]
    assert A.me.peer_id > B.me.peer_id
    assert len(one["abandoned at A"]) == 1 and not one["abandoned at B"], one
    assert one["RESPs dropped"] and one["RESPs dropped"][0].startswith("4.3/2"), one
    assert not two["abandoned at A"] and not two["abandoned at B"] and not two["RESPs dropped"], two
    assert two["normal sessions made after 10 s"] == OrderedDict([("A", 2), ("B", 2)]), two
    return rec("K5.2", ["K5.2 (§5: a machine abandons its own handshake only while it is in AwaitResp, on a CONF from P "
                        "that created a normal session, and only if its peer_id is greater)", "K4.3.3 (the RESP of the "
                                                                                               "abandoned handshake dropped)"],
               "on the clock, every packet taking 10 ms, after V1, V8 and V2: B (smaller peer_id) starts a handshake by hand "
               "at 10 s and A (greater) at 10.025 s, so B's CONF reaches A while A's handshake is in AwaitResp; then the "
               "same with A first",
               "A abandons its handshake and later drops its RESP at §4.3 step 2; with A first, B (smaller) abandons "
               "nothing and both handshakes complete: two normal sessions at each end",
               runs=out)


def k7_9_phase_250():
    sim = sim_after_v2()
    A = sim.A
    s = A.current
    tx = s.tx[0]
    for _ in range(249):
        tx.advance()
    tx.phase_start = 0.5
    sim.at(61.0, "A", lambda t: A.send_ip(t))
    sim.at(61.5, "A", lambda t: A.send_ip(t))
    sim.run(62.0)
    sent = [e for e in sim.trace if e["from"] == "A" and e["t"] >= 61.0]
    phases = [e["packet"][3] for e in sent if e["packet"][0] == 0x06]
    new = A.current
    assert fired(A, "phase 250") and tx.phase == 249, (A.fired[-5:], tx.phase)
    assert 250 not in phases and new is not s and new.kind == "normal", phases
    assert [e["what"] for e in sent][0].startswith("INIT")
    return rec("K7.9", ["K7.9 (§7: a sender that would reach phase 250 starts a new handshake instead)"],
               "after V2 on the clock, A's lane 0 sender is put at phase 249 (provisional: it stands for 249 earlier "
               "phases), its phase begun at 0.5 s; A has §10's IP packet to send at 61 s and 61.5 s",
               "at 61 s the move to phase 250 is not made: A starts a new handshake and the packet is not sent on the old "
               "session; the next packet goes on the new session at phase 0; no packet is ever sealed at phase 250",
               sent=[OrderedDict([("t", e["t"]), ("what", e["what"])]) for e in sent], phases_sent=phases,
               old_lane_phase=tx.phase)


def k8_2_6_kem_change():
    Rm, Om, sR, sO = GA._pk_pair()
    old_peer = Rm.ctx.peer
    (_s, c1, b1), = Rm.handshake_completed(sR, Z8, 0.0)
    (_s, c2, b2), = Om.on_frame(sO, c1, b1, 0.0)[0]
    xid1 = Rm.x["xid"]
    newO = Identity(s=Om.ctx.me.s, kem_seed=ST.state("O's new static ML-KEM seed (64 bytes)", rep(0x2C, 64)), ed_pub=Om.ctx.me.ed_pub, mldsa_pub=Om.ctx.me.mldsa_pub)
    Om.ctx.me = newO                               # O's static KEM key changed in the roster
    Rm.ctx.peer = newO
    Rm.ctx.rand = F.FixedRand({"xid": rep(0x2D, 8), "pair_m_R": ST.state("R's encapsulation randomness in the exchange after the change (32 bytes)", rep(0x2E, 32))})
    o_out = Om.kem_changed(1.0)
    r_out = Rm.kem_changed(1.0)
    after = OrderedDict([("R state", Rm.state), ("R new xid", Rm.x["xid"] if Rm.x else None),
                         ("R sent", [c for _s, c, _b in r_out]), ("O state", Om.state),
                         ("O pending", Om.store.pending is not None), ("O sent", len(o_out))])
    assert after["R state"] == "AwaitPK2" and after["R new xid"] != xid1 and after["R sent"] == [PKM.PK1], after
    old_pk2, v_old = Rm.on_frame(sR, c2, b2, 1.1)
    (_s, n1, nb1), = r_out
    Om.ctx.rand = F.FixedRand({"pair_m_O": ST.state("O's encapsulation randomness in the exchange after the change (32 bytes)", rep(0x2F, 32))})
    (_s, n2, nb2), = Om.on_frame(sO, n1, nb1, 1.2)[0]
    (_s, n3, nb3), = Rm.on_frame(sR, n2, nb2, 1.3)[0]
    Om.on_frame(sO, n3, nb3, 1.4)
    assert after["R state"] == "AwaitPK2" and after["R new xid"] != xid1 and after["R sent"] == [PKM.PK1], after
    assert nb1[8:1096] != b1[8:1096] and after["O state"] == "Idle" and not after["O pending"], after
    assert v_old == "dropped" and not old_pk2                       # the old exchange's PK2: no §8.6 alarm
    assert Rm.store.current == Om.store.current is not None
    # R Idle: a changed static KEM key is a trigger
    Rm2, Om2, sR2, sO2 = GA._pk_pair()
    idle = [c for _s, c, _b in Rm2.kem_changed(2.0)]
    assert idle == [PKM.PK1]
    return rec("K8.2.6", ["K8.2.6 (§8.2: a static KEM key that changes in the roster during an exchange: the exchange is "
                          "abandoned without a §8.6 alarm, and the rotation trigger starts another)",
                          "K8.4.17 (the trigger: either machine's static KEM key changed in the roster)"],
               "V8's exchange in V1's session: R has sent PK1 and O answered it (O's key pending); then O's static KEM key "
               "changes in the roster (ML-KEM seed 2C...); the old exchange's PK2 reaches R afterwards. And R in Idle when "
               "a static KEM key changes",
               "R abandons the exchange with no alarm and starts another (a new xid, encapsulated to O's new ekS); O drops "
               "its pending key; the old PK2 is dropped as another xid's; the new exchange commits at both ends; R in Idle "
               "starts an exchange", at_the_change=after, old_pk2_at_r=v_old, r_idle_sends=idle)


def k8_4_26_o_630():
    sim = CK.Sim()
    CK.start_v1(sim, lose=lambda t, frm, d: d == "PK3")
    sim.run(629.999)
    A = sim.A
    before = (A.pk.state, A.store.pending is not None)
    sim.run(630.5)
    after = (A.pk.state, A.store.pending is not None)
    t_fired = [t for t, w in A.fired if "pair-key timer: AwaitPK3 -> Idle" in w]
    assert A.role == "O" and before == ("AwaitPK3", True) and after == ("Idle", False), (before, after)
    assert t_fired and abs(t_fired[0] - 630.0) < 0.1, t_fired
    return rec("K8.4.26", ["K8.4.26 (§8.4: O in AwaitPK3 erases its pending key 630 s after the exchange began)"],
               "V1 and V8 on the clock with every PK3 lost: O (A) resends PK2 until 30 s and stays in AwaitPK3",
               "at 629.999 s O still holds the pending key; at 630 s (the exchange began at 0) it is erased and O is Idle",
               o_at_629_999=OrderedDict([("state", before[0]), ("pending key", before[1])]),
               o_after_630=OrderedDict([("state", after[0]), ("pending key", after[1])]), erased_at=t_fired[0])


def _full_exchange():
    Rm, Om, sR, sO = GA._pk_pair()
    (_s, c1, b1), = Rm.handshake_completed(sR, Z8, 0.0)
    (_s, c2, b2), = Om.on_frame(sO, c1, b1, 0.0)[0]
    (_s, c3, b3), = Rm.on_frame(sR, c2, b2, 0.0)[0]
    (_s, c4, b4), = Om.on_frame(sO, c3, b3, 0.0)[0]
    return Rm, Om, sR, sO, (c3, b3), (c4, b4)


def k8_4_27_pk_ack_again():
    Rm, Om, sR, sO, (c3, b3), (c4, b4) = _full_exchange()
    again, v = Om.on_frame(sO, c3, b3, 1.0)
    sent = [(c, b) for _s, c, b in again]
    assert Om.state == "Idle" and c4 == PKM.PK_ACK and sent == [(PKM.PK_ACK, b3[:8])] and v is None, (sent, v)
    Rm.on_frame(sR, PKM.PK_ACK, sent[0][1], 1.1)
    assert Rm.state == "Idle"
    return rec("K8.4.27", ["K8.4.27 (§8.4: O in Idle given a PK3 with the last committed xid sends PK_ACK again)"],
               "V8's exchange completes (PK_ACK sent); the same PK3 reaches O again (its PK_ACK was lost)",
               "O sends PK_ACK again for that xid, and R, taking it, leaves Done", sent_again="PK_ACK", xid=b3[:8],
               r_state_after=Rm.state)


def k8_4_30_o_pk_req():
    sim = sim_after_v2()
    A, B = sim.A, sim.B
    sim.at(200.0, "A", lambda t: (A.pk.process_restarted(), [])[1])   # O's process restarts; its keys are on disk
    by_hand(sim, 300.0, "A")
    sim.run(320.0)
    est = max(s.established_at for s in A.sessions.values() if getattr(s, "established_at", None) is not None)
    reqs = [e for e in sim.trace if e["from"] == "A" and e["what"] == "PK_REQ"]
    pk1 = [e for e in sim.trace if e["from"] == "B" and e["what"] == "PK1" and e["t"] >= 300.0]
    assert len(reqs) == 1 and abs(reqs[0]["t"] - (est + 5.0)) < 0.001, (reqs, est)
    assert pk1 and pk1[0]["t"] >= reqs[0]["t"]
    # the 26 hours, at the machine (provisional: the key made at 0 on O's clock)
    Rm, Om, sR, sO, *_ = _full_exchange()
    Om.key_made_at = 0.0
    young = Om.want_req(sO, 26 * 3600 - 1)
    old = Om.want_req(sO, 26 * 3600)
    again = Om.want_req(sO, 26 * 3600 + 1)
    assert young == [] and [c for _s, c, _b in old] == [PKM.PK_REQ] and again == []
    return rec("K8.4.30", ["K8.4.30 (§8.4: O in Idle, a session Established, its current key 26 hours old or its process "
                           "restarted since it was made, and no PK1 within 5 s: PK_REQ once per session)"],
               "after V1, V8 and V2 on the clock, O's process (A) restarts at 200 s keeping its keys; at 300 s A starts a "
               "handshake by hand; R (B) did not restart and its key is young. And O's key 26 hours old, at the machine",
               "5 s after the session became Established, with no PK1, O sends PK_REQ once; R then starts an exchange. At "
               "the machine: nothing at 26 h - 1 s, PK_REQ at 26 h, and not again on that session",
               established_at=est, pk_req_at=reqs[0]["t"], r_pk1_at=pk1[0]["t"])


# ================================================================================================== group C, partial

def k2_5_initiating_key():
    I, R = V.identities()
    resp = V.make_responder(R, V.roster_of(I, R))
    newR = Identity(s=F.s_r_new, kem_seed=F.kem_seed_static_r_new, ed_pub=F.ed_pub_r, mldsa_pub=F.mldsa_pub_r)
    peer = I.peer_id
    out = OrderedDict()
    resp.submit_rotation(newR, entry_epoch=8)
    out["submitted, not applied"] = resp.initiating_identity(peer, 10.0) is R
    ini_new = V.make_initiator(SUITE, I, newR.S)
    out["an INIT to the new S, before applying"] = verdict(lambda: resp.handle_init(ini_new.init_packet(), F.src, 10.0))
    resp.apply_rotation(20.0)
    out["applied; the peer's epoch 7 (below the entry's 8)"] = resp.initiating_identity(peer, 30.0, peer_epoch=7) is R
    out["applied; the peer's epoch 8"] = resp.initiating_identity(peer, 30.0, peer_epoch=8) is newR
    resp.gave_up(peer, R)
    out["after a give-up with the old key"] = resp.initiating_identity(peer, 31.0, peer_epoch=7) is newR
    out["the attempt after that"] = resp.initiating_identity(peer, 32.0, peer_epoch=7) is R
    out["at the old key's end"] = resp.initiating_identity(peer, 20.0 + 86400.0, peer_epoch=7) is newR
    assert all(v is True or v == "ok" for v in out.values()), out
    return rec("K2.5", ["K2.5 (§2: from submission the rotated machine answers an INIT to the new S; it initiates with "
                        "the old key until it has applied the entry)"],
               "a responder submits a rotation to S_r 29... (entry epoch 8) at 0 s and applies it at 20 s",
               "before applying: it initiates with the old key and answers an INIT to the new S; after: the old key toward "
               "a peer whose epoch is below 8, the new one at 8; after a give-up with the old key the new one, then the old "
               "again; at the old key's end, the new", results=out)


def k4_1_8_previous_rk():
    I, R = V.identities()
    resp = V.make_responder(R, V.roster_of(I, R), rand=V.rand_table(index_r=[F.index_r, F.index_r_2, rep(0x5A, 4)],
                                                                     e_r=[F.e_r, F.e_r_2, ST.state("the responder's third e_r (32 bytes)", rep(0x59, 32))]))
    resp.force_load = True
    cookie = cookie_value(resp.rk, *_addr16_port(F.src))
    out = OrderedDict()
    for label, rk, inputs in (("the cookie under the current rk", None, (F.e_i, F.kem_seed_ephemeral, F.index_i)),
                              ("after one new rk: the cookie under the previous rk", ST.state("the first new rk (32 bytes)", rep(0x58, 32)),
                               (F.e_i_2, F.kem_seed_ephemeral_2, F.index_i_2)),
                              ("after a second new rk", ST.state("the second new rk (32 bytes)", rep(0x57, 32)),
                               (ST.state("the third INIT's ephemeral X25519 secret (32 bytes)", rep(0x56, 32)),
                                ST.state("the third INIT's ephemeral ML-KEM seed (64 bytes)", rep(0x55, 64)), rep(0x54, 4)))):
        if rk is not None:
            resp.new_rk(rk)
        ini = V.make_initiator(SUITE, I, R.S, e_i=inputs[0], kem_seed=inputs[1], sender_index=inputs[2])
        (pkt, _d), = resp.handle_init(ini.init_packet(cookie), F.src, 0.0)
        out[label] = {0x02: "RESP (mac2_ok)", 0x03: "cookie reply (mac2 not ok, under load)"}[pkt[0]]
    assert list(out.values()) == ["RESP (mac2_ok)", "RESP (mac2_ok)", "cookie reply (mac2 not ok, under load)"], out
    return rec("K4.1.8", ["K4.1.8 (§4.1 step 3: mac2_ok under the current or the previous rk)"],
               "a responder under load; a cookie made under its rk; INITs with mac2 from that cookie: at once, after one "
               "new rk, after a second", "answered while the cookie's rk is current or previous; a cookie reply once it is "
               "neither", results=out)


def _addr16_port(src):
    return src[0], src[1]


def k4_6_3_cookie_seal_key():
    I, R = V.identities()
    newR = Identity(s=F.s_r_new, kem_seed=F.kem_seed_static_r_new, ed_pub=F.ed_pub_r, mldsa_pub=F.mldsa_pub_r)
    resp = V.make_responder(R, V.roster_of(I, R))
    resp.rotate_static(newR, 0.0)
    resp.force_load = True
    out = OrderedDict()
    for label, S_r, inputs in (("an INIT to the previous S_r", R.S, (F.e_i, F.kem_seed_ephemeral, F.index_i)),
                               ("an INIT to the new S_r", newR.S, (F.e_i_2, F.kem_seed_ephemeral_2, F.index_i_2))):
        ini = V.make_initiator(SUITE, I, S_r, e_i=inputs[0], kem_seed=inputs[1], sender_index=inputs[2])
        (reply, _d), = resp.handle_init(ini.init_packet(), F.src, 1.0)
        out[label] = OrderedDict([("answer", "cookie reply" if reply[0] == 0x03 else "other"),
                                  ("the initiator opens it", verdict(lambda: ini.on_cookie_reply(reply)))])
    assert all(v == OrderedDict([("answer", "cookie reply"), ("the initiator opens it", "ok")]) for v in out.values()), out
    return rec("K4.6.3", ["K4.6.3 (§4.6: the cookie reply's seal is keyed by the S_r whose mac1 the answered message "
                          "carried)"],
               "a responder that has rotated its static key (V13's new key 29...) and is under load; an INIT addressed to "
               "its previous S_r, and one to its new S_r, neither with mac2",
               "each gets a cookie reply its initiator can open: sealed under the S_r it addressed", results=out)


def k5_8_rekey():
    out = OrderedDict()
    sim = sim_after_v2()
    A, B = sim.A, sim.B
    for t in (134.0, 136.0):
        sim.at(t, "B", lambda now: B.send_ip(now))
    sim.run(137.0)
    out["the responder (B) sends at 134 and 136 s"] = [t for t, w in B.fired if w.startswith("REKEY_AFTER")]
    sim = sim_after_v2()
    A = sim.A
    for t in (119.0, 121.0):
        sim.at(t, "A", lambda now: A.send_ip(now))
    sim.run(122.0)
    out["the initiator (A) sends at 119 and 121 s"] = [t for t, w in A.fired if w.startswith("REKEY_AFTER")]
    sim = sim_after_v2()
    A = sim.A
    A.current.peer_is_hub = True
    est = A.current.established_at
    sim.run(est + 121.0)
    out["a session with a hub (A sends nothing)"] = [round(t - est, 3) for t, w in A.fired if "REKEY_AFTER (hub session)" in w]
    m = sim.A
    s_prev, s_restr, s_co = (Session(suite=SUITE, role="i", ck=GA.ck_fix(), th=GA.th_fix(), lanes=1, local_index=rep(k, 4),
                                     remote_index=rep(k + 1, 4), kind=kind) for k, kind in ((0x71, "normal"), (0x73, "restricted"),
                                                                                         (0x75, "control-only")))
    out["renewed by age: a previous, a restricted and a control-only session"] = [m._rekeyable(s) for s in (s_prev, s_restr, s_co)]
    assert out["the responder (B) sends at 134 and 136 s"] == [136.0], out
    assert out["the initiator (A) sends at 119 and 121 s"] == [121.0], out
    assert out["a session with a hub (A sends nothing)"] == [120.0], out
    assert out["renewed by age: a previous, a restricted and a control-only session"] == [False, False, True], out
    return rec("K5.8", ["K5.8 (§5 REKEY_AFTER: 120 s for the session's initiator, 135 s for its responder, when it next "
                        "has something to send; a session with a hub at once; the current, a control-only and a joiner's "
                        "join session only)"],
               "after V2 on the clock (A its initiator): B sends §10's IP packet at 134 and 136 s (A's keepalive for it "
               "would be due at 144 s; an earlier packet of B's would have A rekey first, at its keepalive); in a separate run A "
               "at 119 and 121 s; in a third, A's V2 session is one with a hub (provisional: its session marked so) and A "
               "sends nothing. And which other sessions are renewed by age",
               "B starts the new handshake at 136 s (135 s and something to send), A at 121 s; with a hub at 120 s, sending "
               "nothing; a previous or restricted session is not renewed by age, a control-only one is (a joiner's join "
               "session: K4.9.7)", results=out)


def k6_7_lane_byte():
    A, B, net = SC.pair()
    si, sr = GA.session_pair()
    B.sessions[sr.local_index] = sr
    B.current = sr
    addr_before = B.peer_addr
    lane0 = (sr.rx[0].hi, sr.rx[0].window)
    pkt = si.seal(F.ip_packet, lane=1, now=0.0)
    other = (F.other_src6[0], 60000)
    v = verdict(lambda: B.receive("data", pkt, 0.1, src=other))
    assert v == "ok" and sr.rx[1].hi == 0 and (sr.rx[0].hi, sr.rx[0].window) == lane0 and B.peer_addr == addr_before, \
        (v, sr.rx[1].hi)
    return rec("K6.7", ["K6.7 (§6: a packet's lane is its lane byte, not the socket it arrived on; the address a packet came "
                        "from never changes where anything is sent)"],
               "a stepped machine's normal session with two lanes; a packet sealed on lane 1 arrives from another address "
               "and port (2001:2::2, port 60000) than the peer's",
               "it is opened on lane 1 (lane 1's window moves, lane 0's does not), and the peer's address the machine sends "
               "to is unchanged", verdict=v, lane1_hi=sr.rx[1].hi, peer_address_unchanged=B.peer_addr == addr_before)


def k7_1_phase_moves():
    si, _sr = GA.session_pair()
    tx = si.tx[1]
    out = OrderedDict()
    tx.take(0.0)
    out["a packet at 59.999 s"] = tx.take(59.999)[0]
    out["nothing sent from 60 to 100 s: phase"] = tx.phase
    out["a packet at 100 s"] = tx.take(100.0)[0]
    tx.sent_in_phase = (1 << 22) - 1          # provisional: stands for that many packets of this phase already sent
    out["the 2^22nd packet of phase 1"] = tx.take(100.5)[0]
    out["the next"] = tx.take(100.6)[0]
    assert list(out.values()) == [0, 0, 1, 1, 2], out
    return rec("K7.1", ["K7.1 (§7: a sender moves to p + 1 after 2^22 packets in phase p or 60 s after its first packet, "
                        "and only when it has something to send)"],
               "a lane's sender: a packet at 0 s, one at 59.999 s, nothing until 100 s, a packet then; phase 1's count put at "
               "2^22 - 1 (provisional: that many packets sent), then two more",
               "phase 0 at 59.999 s; still 0 with nothing to send past 60 s; 1 at the packet at 100 s; the 2^22nd packet of "
               "phase 1 is phase 1, the next phase 2", phases=out)


def k8_4_17_age_trigger():
    sim = sim_after_v2()
    A, B = sim.A, sim.B
    made = B.pk.key_made_at
    by_hand(sim, 86390.0, "A")
    sim.run(made + 86400.5)
    pk1 = [e for e in sim.trace if e["from"] == "B" and e["what"] == "PK1" and e["t"] > 1.0]
    assert B.role == "R" and pk1 and abs(pk1[0]["t"] - (made + 86400.0)) < 0.002, (pk1[:1], made)
    sim.run(made + 86402.0)
    assert B.pk.key_made_at > made and B.pk.store.current == A.pk.store.current
    return rec("K8.4.17", ["K8.4.17 (§8.4's trigger: R's current pair key is 24 hours old on R's continuous clock)"],
               "after V1, V8 and V2 on the clock (R, B, made its key at %g s), A starts a handshake by hand at 86,390 s"
               % made,
               "no exchange while the key is younger; at the key's 24 hours (on R's clock) R sends PK1 on the session it "
               "holds, and the new key commits at both ends", key_made_at=made, pk1_at=pk1[0]["t"])


def k9_1_6_cookie_request():
    out = OrderedDict()
    for label, cookie in (("no cookie held", False), ("a cookie 10 s old held", True)):
        sim = CK.Sim()
        A, B = sim.A, sim.B
        if cookie:
            c = B.resp.cookies_for(A.addr)[0]
            A.cookies[B.addr] = (c, -10.0)
        sim.lose = lambda t, frm, d: t == 0 and frm == "A" and d.startswith("INIT")
        by_hand(sim, 0.0, "A")
        sim.run(4.0)
        at1 = [e["what"] for e in sim.trace if e["from"] == "A" and e["t"] == 1.0]
        out[label] = OrderedDict([("sent at 1 s", at1), ("small_path", B.addr in A.small)])
    assert out["no cookie held"]["sent at 1 s"][:2] == ["INIT resend (handshake 1)", "cookie request (handshake 1)"], out
    assert out["a cookie 10 s old held"]["sent at 1 s"][:1] == ["INIT resend (handshake 1)"]
    assert not any("cookie request" in w for w in out["a cookie 10 s old held"]["sent at 1 s"])
    assert not out["no cookie held"]["small_path"] and not out["a cookie 10 s old held"]["small_path"]
    return rec("K9.1.6", ["K9.1.6 (§9.1: on a path not marked small, the 1 s resend of the INIT goes with a cookie request "
                          "when no cookie younger than 120 s is held; at 3 s the INIT alone)"],
               "on the clock, A's INIT at 0 s is lost; A holds no cookie for B; and in a separate run A holds a cookie 10 s "
               "old (provisional: put in A's cookie table)",
               "with no cookie, the INIT and a cookie request at 1 s; the RESP is taken, the cookie reply finds no "
               "handshake in AwaitResp and marks nothing small; with a cookie, the INIT alone", runs=out)


# ================================================================================================== group D

def k4_6_21_load_rate_status():
    I, R = V.identities()
    out = OrderedDict()
    resp = V.make_responder(R, V.roster_of(I, R))
    out["a daemon with no measured value"] = resp.status()
    resp2 = V.make_responder(R, V.roster_of(I, R), load_rate=730)
    resp2.load_rate_measured = True
    out["a daemon that measured 730 (provisional)"] = resp2.status()
    sim = CK.Sim()
    out["the clocked machine's status"] = sim.A.status()
    assert out["a daemon with no measured value"] == OrderedDict([("LOAD_RATE", 1000), ("LOAD_RATE measured", False)])
    assert out["a daemon that measured 730 (provisional)"] == OrderedDict([("LOAD_RATE", 730), ("LOAD_RATE measured", True)])
    assert "LOAD_RATE" in out["the clocked machine's status"]
    return rec("K4.6.21", ["K4.6.21 (§4.6: a daemon with no measured LOAD_RATE uses 1,000, and its status says the value it "
                           "runs with and whether it was measured)"],
               "a responder with no measured value; one that measured 730 (provisional); the clocked machine's status",
               "1,000, not measured; 730, measured; the machine's status shows them", status=out)


def k9_1_3_by_hand():
    sim = sim_after_v2()
    A = sim.A
    sim.down = [(10.0, 200.0)]
    sim.at(10.0, "A", lambda t: A.send_ip(t))
    sim.run(30.5)
    waiting = A.not_before
    hand_before = A.status()["handshakes asked for by hand"]
    by_hand(sim, 30.6, "A")
    sim.run(30.6)
    started = [e for e in sim.trace if e["from"] == "A" and e["t"] == 30.6 and e["what"].startswith("INIT")]
    hand_after = A.status()["handshakes asked for by hand"]
    assert waiting is not None and waiting > 30.6, (waiting, A.fired[-6:])
    assert started and hand_after == hand_before + 1, (started, hand_before, hand_after)
    return rec("K9.1.3", ["K9.1.3 (§9.1: the back-off holds the handshakes a machine starts for its own reasons, not one "
                          "an operator asks for by hand, which starts at once and is counted in the machine's status)"],
               "after V2 on the clock the path is down from 10 s; A sends at 10 s, DEAD_AFTER's attempt starts at 25 s and is "
               "given up at 30 s, so the back-off holds the next until %s s; at 30.6 s an operator asks for a handshake by "
               "hand" % waiting,
               "the handshake by hand starts at 30.6 s, inside the back-off's wait, and the status's count of handshakes "
               "asked for by hand goes up by one", backoff_until=waiting, started_at=30.6,
               by_hand_count=OrderedDict([("before", hand_before), ("after", hand_after)]))


GROUP_C = (k4_3_10_roster_news, k4_5_13_ack_again, k4_9_7_join_rekey, k5_2_abandonment, k7_9_phase_250,
           k8_2_6_kem_change, k8_4_26_o_630, k8_4_27_pk_ack_again, k8_4_30_o_pk_req, k2_5_initiating_key,
           k4_1_8_previous_rk, k4_6_3_cookie_seal_key, k5_8_rekey, k6_7_lane_byte, k7_1_phase_moves,
           k8_4_17_age_trigger, k9_1_6_cookie_request)
GROUP_D = (k4_6_21_load_rate_status, k9_1_3_by_hand)


def set_group_c():
    return OrderedDict([("id", "K5P group C (job 82)"),
                        ("what", "AUDIT-JOB81's group C rows: liveness, rekeying, recovery and the timers"),
                        ("records", [f() for f in GROUP_C])])


def set_group_d():
    return OrderedDict([("id", "K5P group D (job 82)"), ("what", "AUDIT-JOB81's group D rows: counters and status"),
                        ("records", [f() for f in GROUP_D])])


SETS = [("k5p-audit82-group-c", set_group_c), ("k5p-audit82-group-d", set_group_d)]
