"""Relay draft 9, §4 peer step 4: each refusal it lists, made where it says (row EN12 restated, and the rest of
the step). K5P is told the peer the path set names with every packet it is given from an envelope.

At A, besides its set with B (ids 42.../43...), a set naming C: set_no 4A..., send_id 4B..., recv_id 4E...
(§9's C's set at B, here at A for the transport and RESP rows); at B the same for C (§9, EN12)."""

import pickle
from collections import OrderedDict

from . import handgiven as HG
from . import fixtures as F
from . import relay as RL
from . import relayvec as X
from . import scenarios as S
from . import vectors as V
from .handshake import cookie_request, cookie_value, join_keys
from .negatives import initiator
from .relayneg import C_PID
from .responder import Invite
from .wire import Drop, rep

H = bytes.hex
C_SET = dict(set_no=rep(0x4A, 8), lanes=1, size=1232, ids=[(rep(0x4B, 8), rep(0x4E, 8))])
C_RECV = rep(0x4E, 8)


def verdict(fn):
    try:
        out = fn()
        return "taken", out
    except Drop as d:
        return "dropped at %s (%s)" % (d.step, d.reason), None


def snap(sess):
    return pickle.dumps([vars(r) for r in sess.rx]) + pickle.dumps((sess.failures, len(sess.counted_drops)))


def transport_row():
    """B sends PK1 on its normal session with A; A is given it under the id of a path naming C, then under its
    path with B."""
    A, B, net = S.v1_v8()
    A.set_inputs(S.hs_inputs(2)); B.set_inputs(S.hs_inputs(2))
    net.run("A", A.initiate(2, 1.0), 1.0)
    A.set_inputs(ex=S.ex_inputs(2)); B.set_inputs(ex=S.ex_inputs(2))
    (_d, pk1), = B.ask_refresh(5.0)
    I, R, hub, hub_addr, pa, pb = X._world()
    X._open(I, R, hub, pa, pb, 1)
    pa.sets[(X.HUB, C_PID)] = dict(C_SET)
    sess = A.sessions[pk1[4:8]]
    before, pk_before = snap(sess), (A.pk.state, A.store.pending)
    wrong = RL.envelope(C_RECV, pk1)
    v1, _ = verdict(lambda: pa.deliver(wrong, hub_addr, A, 5.0, "PK1"))
    pk_after_wrong = (A.pk.state, A.store.pending)
    unmoved = snap(sess) == before and pk_after_wrong == pk_before
    right = RL.envelope(X.ID_BA, pk1)
    v2, out = verdict(lambda: pa.deliver(right, hub_addr, A, 5.0, "PK1"))
    assert v1.startswith("dropped at relay 4/4") and unmoved and v2 == "taken" and A.pk.state == "AwaitPK3"
    return OrderedDict([
        ("input", "B's PK1 (a pair-key frame) in a transport packet on its normal session with A; A is given it in an envelope "
                  "under 4E..., the recv_id of A's set naming C, then under 43..., its recv_id from B"),
        ("required", "a transport packet under a session with anyone else: dropped and counted before it is opened: no replay "
                     "window or key phase moves, and no frame in it, a pair-key frame included, is acted on"),
        ("under C's id", OrderedDict([("envelope", H(wrong)), ("verdict", v1),
                                      ("A's session (its receivers' windows, failures, counted drops) unchanged", unmoved),
                                      ("A's pair-key machine after it", pk_after_wrong[0]),
                                      ("A's pair-key machine unchanged", pk_after_wrong == pk_before)])),
        ("under B's id", OrderedDict([("envelope", H(right)), ("verdict", v2),
                                      ("answered", [d for d, _p in out]), ("A's pair-key machine after", A.pk.state)])),
        ("A's relay step-4 drops counted", getattr(A, "relay_drops", 0))])


def conf_rows():
    I, R = V.identities()
    resp = V.make_responder(R, V.roster_of(I, R))
    ini = initiator(I, R, toward=R.peer_id)
    a_name = RL.source_name(X.HUB, I.peer_id, X.ID_AB)
    c_name = RL.source_name(X.HUB, C_PID, C_RECV)
    (resp_pkt, _to), = resp.handle_init(ini.init_packet(), a_name, 0.0, relayed=True, expect=I.peer_id)
    _sess, conf = ini.process_resp(resp_pkt, expect=R.peer_id)
    n0 = len(resp.sessions)
    v1, _ = verdict(lambda: resp.handle_conf(conf, c_name, 0.1, relayed=True, expect=C_PID))
    made_wrong = len(resp.sessions) - n0
    v2, out = verdict(lambda: resp.handle_conf(conf, a_name, 0.1, relayed=True, expect=I.peer_id))
    assert v1.startswith("dropped at relay 4/4") and made_wrong == 0 and v2 == "taken" and len(resp.sessions) == n0 + 1
    # a join's CONF on a relayed path (B a hub with an invite)
    invite_id, join_psk = join_keys(F.network_id, F.join_code)
    inv = Invite(invite_id, join_psk)
    hresp = V.make_responder(R, V.roster_of(R, hub=R), is_hub=True, invites={invite_id: inv})
    j = initiator(I, R, join_code=F.join_code)
    (jr, _t), = hresp.handle_init(j.init_packet(), F.src, 0.0)
    _s, jconf = j.process_resp(jr)
    v3, _ = verdict(lambda: hresp.handle_conf(jconf, c_name, 0.1, relayed=True, expect=C_PID))
    assert v3.startswith("dropped at relay 4/4") and not hresp.sessions and inv.bound_S is None
    return OrderedDict([
        ("input", "A's CONF (its handshake with B) given to B under the name of a path naming C, then under A's own; and a join's "
                  "CONF given to a hub under a relayed name"),
        ("required", "a CONF whose biscuit names anyone else: dropped and counted before a session is made or an ACK sent"),
        ("under C's name", OrderedDict([("verdict", v1), ("sessions made", made_wrong), ("ACK sent", "none")])),
        ("under A's name", OrderedDict([("verdict", v2), ("sessions made", 1), ("ACK", H(out[0][0]))])),
        ("a join's CONF, relayed", OrderedDict([("verdict", v3), ("sessions made", 0), ("invite bound", inv.bound_S is not None)]))])


def init_rows():
    I, R = V.identities()
    resp = V.make_responder(R, V.roster_of(I, R))
    c_name = RL.source_name(X.HUB, C_PID, C_RECV)
    ini = initiator(I, R, toward=R.peer_id)
    pb = resp.principal_budgets
    b0 = pickle.dumps(vars(pb))
    v1, _ = verdict(lambda: resp.handle_init(ini.init_packet(cookie_value(F.rk, c_name[0], 0)), c_name, 0.0, relayed=True,
                                             expect=C_PID))
    charged = pickle.dumps(vars(pb)) != b0
    answered = [x for x in resp.log if x and x[0] == "resp"]
    invite_id, join_psk = join_keys(F.network_id, F.join_code)
    inv = Invite(invite_id, join_psk)
    hresp = V.make_responder(R, V.roster_of(R, hub=R), is_hub=True, invites={invite_id: inv})
    j = initiator(I, R, join_code=F.join_code)
    hb0 = pickle.dumps(vars(hresp.principal_budgets))
    v2, _ = verdict(lambda: hresp.handle_init(j.init_packet(), c_name, 0.0, relayed=True, expect=C_PID))
    jcharged = pickle.dumps(vars(hresp.principal_budgets)) != hb0
    assert v1.startswith("dropped at relay 4/4") and not charged and not answered
    assert v2.startswith("dropped at relay 4/4") and not jcharged
    return OrderedDict([
        ("input", "A's INIT (mac2 under the cookie for the name) given to B under the name of a path naming C; a join's INIT given "
                  "to a hub under a relayed name"),
        ("required", "an INIT whose S_i belongs to anyone else (a join's too): dropped and counted after K5P has opened it, before "
                     "anything is answered or any budget of that principal is charged"),
        ("A's INIT under C's name", OrderedDict([("verdict", v1), ("answered", "nothing"),
                                                 ("a principal budget charged", charged)])),
        ("a join's INIT, relayed", OrderedDict([("verdict", v2), ("answered", "nothing"), ("a principal budget charged", jcharged)]))])


def initiator_rows():
    I, R = V.identities()
    resp = V.make_responder(R, V.roster_of(I, R))
    ini = initiator(I, R, toward=R.peer_id)
    init = ini.init_packet()
    (resp_pkt, _t), = resp.handle_init(init, F.src, 0.0)
    v1, _ = verdict(lambda: ini.process_resp(resp_pkt, expect=C_PID))
    still = ini.state
    v2, out = verdict(lambda: ini.process_resp(resp_pkt, expect=R.peer_id))
    ini2 = initiator(I, R, toward=R.peer_id, second=True)
    init2 = ini2.init_packet()
    reply = resp._cookie_reply(init2[4:8], R.S, ini2.mac1, F.src)
    v3, _ = verdict(lambda: ini2.on_cookie_reply(reply, expect=C_PID))
    v4, got = verdict(lambda: ini2.on_cookie_reply(reply, expect=R.peer_id))
    assert v1.startswith("dropped at relay 4/4") and still == "AwaitResp" and v2 == "taken"
    assert v3.startswith("dropped at relay 4/4") and v4 == "taken"
    return OrderedDict([
        ("input", "A's handshake toward B: B's RESP given to A from an envelope of a path naming C, then of its path with B; the "
                  "same for a cookie reply answering a second handshake toward B"),
        ("required", "at the initiator, a RESP or a cookie reply that answers a handshake toward anyone else: dropped and counted"),
        ("RESP under C's path", OrderedDict([("verdict", v1), ("handshake", still + ", nothing computed")])),
        ("RESP under B's path", OrderedDict([("verdict", v2), ("CONF", H(out[1]))])),
        ("cookie reply under C's path", OrderedDict([("verdict", v3)])),
        ("cookie reply under B's path", OrderedDict([("verdict", v4), ("cookie", H(got[1]))]))])


def cookie_request_row():
    I, R = V.identities()
    resp = V.make_responder(R, V.roster_of(I, R))
    c_name = RL.source_name(X.HUB, C_PID, C_RECV)
    ini = initiator(I, R, toward=R.peer_id)
    creq = ini.cookie_request()
    v, out = verdict(lambda: resp.handle_cookie_request(creq, c_name, 0.0, relayed=True))
    ini.state = "AwaitResp"
    which, cookie = ini.on_cookie_reply(out[0][0])
    assert v == "taken" and cookie == cookie_value(F.rk, c_name[0], 0)
    return OrderedDict([
        ("input", "a cookie request given to B under the name of a path naming C"),
        ("required", "a cookie request names no principal and is answered as on any path: the cookie is bound to the name it "
                     "came under"),
        ("verdict", "answered"), ("cookie reply", H(out[0][0])), ("the cookie", H(cookie)),
        ("= MAC(rk, the name || port 0)", True)])


def relay_step4():
    return OrderedDict([
        ("what", "relay draft 10, §4 peer step 4: what a relayed peer drops and counts when the inner packet's principal is not "
                 "the peer the path set names, and when; K5P is told that peer with every packet from an envelope. Fixed inputs "
                 "as relay-ev; the set naming C as §9's C's set at B (set_no 4A..., send_id 4B..., recv_id 4E...), held at A "
                 "for the transport row"),
        ("transport packet", HG.run_stating(transport_row)),
        ("CONF", HG.run_stating(conf_rows)),
        ("INIT", HG.run_stating(init_rows)),
        ("at the initiator: RESP and cookie reply", HG.run_stating(initiator_rows)),
        ("cookie request", HG.run_stating(cookie_request_row))])


SETS = [("relay-step4", relay_step4)]
