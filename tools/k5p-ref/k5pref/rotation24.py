"""A static-key rotation's 24 hours (K5P §2; k5p-control-v1.md §3.4), from the spec alone.

Each case is a fresh responder (so no duplicate filter or budget from another case is in play)
whose clock reads the stated instant; t = 0 is the instant the rotation took effect at that
machine. The spec is silent on whether t = 24 h itself is inside the window: these vectors read
"for 24 hours" as the half-open interval [0, 86,400) s, as the authors ask (refused AT 24 h).
Every expected line names the sentence it comes from.
"""

from collections import OrderedDict

from . import fixtures as F
from . import stated as ST
from . import vectors as V
from .handshake import Identity
from .negatives import initiator
from .wire import Drop, T_RESP, rep

DAY = 86400.0
T_IN, T_EDGE, T_OUT = DAY - 60.0, DAY - 0.1, DAY     # 23 h 59 m; 0.1 s before 24 h; 24 h

SENT = OrderedDict([
    ("K5P §2 (other machines)", "Every other machine accepts the old `S` as that machine's `S_i` for 24 hours of its own "
                                "continuous clock from the moment it accepted the rotation entry, or until it restarts."),
    ("K5P §2 (the rotated machine)", "A machine whose static keys rotated holds the old `(s, S)` and the old `dkS` for 24 hours "
                                     "beside the new ones (`k5p-control-v1.md` §3.4). In that time it accepts an INIT addressed "
                                     "to either `S`: it checks `mac1` against both and runs §4.1 with the one that matches."),
    ("K5P §4.1 step 2", "`mac1`, constant-time, against the responder's current `S_r` (and the previous one during a rotation, §2)."),
    ("K5P §4.1 (S_i)", "Join flag clear: `S_i` MUST be the current static key (or the previous one within its 24 hours, §2) of "
                       "exactly one member or hub, and `admit` MUST allow it"),
    ("K5P §4.5 step 4", "`admit` MUST allow the principal, and the biscuit's `S_i` MUST still be that principal's current static "
                        "key or its previous one within its 24 hours."),
    ("control §3.4 (rotating)", "From that moment it answers an INIT addressed to either key (K5P §2), and it initiates with "
                                "the old key until it has applied the entry itself;"),
    ("control §3.4 (others)", "Every other machine uses the new record from the moment it accepts the entry, and for 24 hours of "
                              "its own continuous clock from then (or until it restarts) still accepts the old `S` as that "
                              "machine's `S_i` (K5P §2)."),
    ("K5P §2 (the 24 hours, exactly)", "They are the 86,400 seconds of a machine's own continuous clock that begin when THAT "
                                       "machine applies the rotation entry, the rotated machine like every other; the window is "
                                       "half-open: at 86,400 the old key is gone."),
    ("K5P §2 (submitted)", "From the moment the rotated machine submits the entry it also answers an INIT addressed to the new `S`"),
    ("K5P §2 (one previous key)", "A machine holds at most one previous key for any machine, itself included: a second rotation "
                                  "drops the older key at once."),
    ("K5P §2 (restart)", "The rotated machine forgets its old keys, and erases the old private keys, at its own restart,"),
    ("K5P §2 (on disk)", "what it keeps on disk beside its current keys is only a new key it has submitted and not yet seen applied."),
    ("K5P §2 (old-key sessions)", "A session made with a previous static key, this machine's or the peer's, at either end of the "
                                  "handshake, is erased when that key's 24 hours end on this machine's clock, if `REJECT_AFTER` "
                                  "has not ended it first; the next handshake uses the current keys."),
    ("K5P §2 (abandoned)", "A handshake begun with a previous key and not complete when that key's 24 hours end is abandoned: "
                           "the initiator sends no CONF, and the responder drops one (§4.5 step 4)."),
    ("K5P §4.4 (flags)", "`flags` (bit 0: restricted; bit 1: the INIT was addressed to this machine's previous static key, §2; "
                         "bit 2: the INIT was addressed to a static key this machine had submitted and not yet applied, §2; "
                         "bit 3: the INIT's payload 1 showed a `roster_epoch` above this machine's own, §8.4; the other bits "
                         "zero)"),
    ("K5P §4.5 step 4 (bit 1)", "If the biscuit's `flags` bit 1 is set, this machine's own previous static key MUST still be within "
                                "its 24 hours: a CONF that arrives at or after their end, for a handshake answered under the old "
                                "`S_r`, is dropped."),
    ("K5P §2 (old dkS)", "The old `dkS` opens an INIT addressed to the old `S`, and nothing else:"),
    ("K5P §8.4 (never in an old-key session)", "In a session made with a previous key, its own or the peer's, R starts no "
                                               "exchange, and either machine drops every pair-key frame that arrives there "
                                               "(`PK1`, `PK2`, `PK3`, `PK_ACK`, `PK_REQ`): counted, with no state change, no "
                                               "decapsulation and no §8.6 alarm."),
    ("control §3.4 (initiating)", "it initiates with the new key toward a peer whose last handshake payload showed an epoch "
                                  "at or above the entry's, and with the old key otherwise. If a handshake with the old key "
                                  "gives up, the next attempt uses the new key (the peer may have restarted and forgotten the "
                                  "old one), and the one after that the old key again."),
    ("K5P §8.5", "the session's initiator starts a new handshake at once, naming the new key, without waiting for data."),
    ("control §3.4 (shared keys)", "During a rotation's 24 hours a machine may still accept an old `S` (K5P §2); if that `S` is "
                                   "also some record's **current** key, the current record wins."),
])

H = bytes.hex


def _try(fn):
    try:
        return fn(), None
    except Drop as d:
        return None, "%s (%s)" % (d.step, d.reason)


def _handshake(resp, ini, t_init, t_conf):
    """The INIT at t_init; if answered, the CONF at t_conf. The record of what the responder did."""
    pkt = ini.init_packet()
    out, why = _try(lambda: resp.handle_init(pkt, F.src, t_init))
    rec = OrderedDict([("INIT at t", t_init), ("INIT", H(pkt))])
    if why is not None:
        rec["INIT verdict"] = "dropped at %s" % why
        return rec
    resp_pkt = out[0][0]
    assert resp_pkt[0] == T_RESP
    rec["INIT verdict"] = "answered: RESP"
    rec["RESP"] = H(resp_pkt)
    _sess, conf = ini.process_resp(resp_pkt)
    rec["CONF at t"] = t_conf
    rec["CONF"] = H(conf)
    out2, why2 = _try(lambda: resp.handle_conf(conf, F.src, t_conf))
    if why2 is not None:
        rec["CONF verdict"] = "dropped at %s" % why2
        return rec
    sess = resp.sessions[resp_pkt[4:8]]
    pk = sess.principal[1] if isinstance(sess.principal, tuple) else sess.principal
    rec["CONF verdict"] = "ACK: a %s session, principal %s" % (sess.kind, H(pk))
    if getattr(sess, "submitted_key", None) is not None:
        # K5P draft 101 (§4.4 flags bit 2, §4.5 step 4): answered under a key the responder had submitted
        rec["the session: answered under a submitted key (draft 101)"] = sess.submitted_key
    rec["ACK"] = H(out2[0][0])
    return rec


def _case(cid, what, expect, from_, rec):
    return OrderedDict([("id", cid), ("what", what), ("required", expect), ("from", from_)] + list(rec.items()))


def other_rotated():
    """The initiator I rotated (new S from the seed 37 repeated, as N37's); the responder R accepted the
    rotation entry at t = 0 on its own continuous clock."""
    I, R = V.identities()
    In = Identity(**ST.keys("In (the initiator rotated: its other keys are the initiator fixture's)", s=rep(0x37, 32)), kem_seed=F.kem_seed_static_i, ed_pub=F.ed_pub_i, mldsa_pub=F.mldsa_pub_i)

    def resp_at0():
        ro = V.roster_of(I, R)
        ro.rotate(I.peer_id, In, 0.0)
        return V.make_responder(R, ro)

    out = []
    r = _handshake(resp_at0(), initiator(I, R), T_IN, T_IN + 0.1)
    assert r["CONF verdict"].startswith("ACK"), r
    out.append(_case("A1", "I's OLD S_i at 23 h 59 m (86,340 s)", "answered; the CONF is accepted (ACK, a session)",
                     ["K5P §2 (other machines)", "K5P §4.1 (S_i)", "K5P §4.5 step 4", "control §3.4 (others)"], r))
    r = _handshake(resp_at0(), initiator(I, R), T_OUT, T_OUT + 0.1)
    assert r["INIT verdict"].startswith("dropped"), r
    out.append(_case("A2", "I's OLD S_i at 24 h (86,400 s)", "dropped at §4.1: S_i is no member's current key nor a "
                     "previous one within its 24 hours", ["K5P §2 (other machines)", "K5P §4.1 (S_i)"], r))
    r = _handshake(resp_at0(), initiator(I, R), T_EDGE, T_OUT)
    assert r["INIT verdict"].startswith("answered") and r["CONF verdict"].startswith("dropped"), r
    out.append(_case("A3", "I's OLD S_i: the INIT 0.1 s before 24 h, its CONF at 24 h",
                     "the INIT is answered; the CONF is dropped at §4.5 step 4 (the biscuit's S_i is no longer within "
                     "its 24 hours)", ["K5P §4.1 (S_i)", "K5P §4.5 step 4"], r))
    r = _handshake(resp_at0(), initiator(In, R, second=True), T_OUT, T_OUT + 0.1)
    assert r["CONF verdict"].startswith("ACK"), r
    out.append(_case("A4", "I's NEW S_i at 24 h", "answered; ACK, a session",
                     ["K5P §4.1 (S_i)", "control §3.4 (others)"], r))
    resp = resp_at0()
    resp.restart()                                       # R restarts at 1,000 s, inside the 24 hours
    r = _handshake(resp, initiator(I, R), 1001.0, 1001.1)
    assert r["INIT verdict"].startswith("dropped at 4.1/6"), r
    out.append(_case("A5", "R restarts at 1,000 s (inside the 24 hours); I's OLD S_i at 1,001 s",
                     "dropped at §4.1: R forgot the old record at its restart", ["K5P §2 (other machines)",
                                                                                 "control §3.4 (others)"], r))
    return OrderedDict([("I's old S", H(I.S)), ("I's new S", H(In.S)), ("I's new secret", "the byte 37 repeated (N37's)"),
                        ("peer_id (both)", H(I.peer_id)), ("cases", out)])


def own_rotated():
    """The responder R's own static keys rotated at t = 0 (V13's rotated keys: s_r 29..., ML-KEM seed 2A...)."""
    I, R = V.identities()
    Rn = Identity(s=F.s_r_new, kem_seed=F.kem_seed_static_r_new, ed_pub=F.ed_pub_r, mldsa_pub=F.mldsa_pub_r)

    def resp_at0():
        ro = V.roster_of(I, R)
        resp = V.make_responder(R, ro)
        resp.rotate_static(Rn, 0.0)
        ro.rotate(R.peer_id, Rn, 0.0)
        return resp

    out = []
    r = _handshake(resp_at0(), initiator(I, R), T_IN, T_IN + 0.1)
    assert r["CONF verdict"].startswith("ACK"), r
    out.append(_case("B1", "an INIT addressed to R's OLD S_r at 23 h 59 m", "answered under the old (s, S); ACK, a session",
                     ["K5P §2 (the rotated machine)", "K5P §4.1 step 2", "control §3.4 (rotating)"], r))
    r = _handshake(resp_at0(), initiator(I, R), T_OUT, T_OUT + 0.1)
    assert r["INIT verdict"].startswith("dropped"), r
    out.append(_case("B2", "an INIT addressed to R's OLD S_r at 24 h", "dropped at §4.1 step 2 (mac1 matches neither key "
                     "R holds)", ["K5P §2 (the rotated machine)", "K5P §4.1 step 2"], r))
    r = _handshake(resp_at0(), initiator(I, Rn, second=True), T_OUT, T_OUT + 0.1)
    assert r["CONF verdict"].startswith("ACK"), r
    out.append(_case("B3", "an INIT addressed to R's NEW S_r at 24 h", "answered; ACK, a session",
                     ["K5P §2 (the rotated machine)", "K5P §4.1 step 2"], r))
    r = _handshake(resp_at0(), initiator(I, R), T_EDGE, T_OUT)
    assert r["INIT verdict"].startswith("answered") and r["CONF verdict"].startswith("dropped"), r
    out.append(_case("B4", "an INIT addressed to R's OLD S_r 0.1 s before 24 h; its CONF at 24 h",
                     "answered (the biscuit's flags bit 1 set); the CONF is dropped at §4.5 step 4",
                     ["K5P §4.4 (flags)", "K5P §4.5 step 4 (bit 1)", "K5P §2 (abandoned)"], r))
    return OrderedDict([("R's old S", H(R.S)), ("R's new S", H(Rn.S)), ("peer_id (both)", H(R.peer_id)), ("cases", out)])


# --- K5P draft 42's rows -----------------------------------------------------------

def _rotated_responder(t_apply=0.0):
    I, R = V.identities()
    Rn = Identity(s=F.s_r_new, kem_seed=F.kem_seed_static_r_new, ed_pub=F.ed_pub_r, mldsa_pub=F.mldsa_pub_r)
    ro = V.roster_of(I, R)
    resp = V.make_responder(R, ro)
    resp.submit_rotation(Rn)
    resp.apply_rotation(t_apply)
    ro.rotate(R.peer_id, Rn, t_apply)
    return I, R, Rn, resp


def _biscuit_flags(resp):
    d = resp.last_resp_detail
    return d["biscuit_plaintext"][1]


def n51():
    out = []
    for t in (DAY - 0.001, DAY):
        I, R, Rn, resp = _rotated_responder()
        r = _handshake(resp, initiator(I, R), t, t)
        if r["INIT verdict"].startswith("answered"):
            r["biscuit flags"] = "0x%02x" % _biscuit_flags(resp)
        out.append(r)
    assert out[0]["biscuit flags"] == "0x03" and out[1]["INIT verdict"].startswith("dropped at 4.1/2"), out
    I, R = V.identities()
    In = Identity(**ST.keys("In (the initiator rotated: its other keys are the initiator fixture's)", s=rep(0x37, 32)), kem_seed=F.kem_seed_static_i, ed_pub=F.ed_pub_i, mldsa_pub=F.mldsa_pub_i)
    as_si = []
    for t in (DAY - 0.001, DAY):
        ro = V.roster_of(I, R)
        ro.rotate(I.peer_id, In, 0.0)
        as_si.append(_handshake(V.make_responder(R, ro), initiator(I, R), t, t))
    assert as_si[0]["CONF verdict"].startswith("ACK") and as_si[1]["INIT verdict"].startswith("dropped"), as_si
    return _case("N51", "the rotation window is half-open: an INIT addressed to the rotated machine's old S_r at 86,399.999 s "
                 "after it applied its rotation entry, and one at 86,400 s (separate runs); the same for another machine "
                 "accepting the old S as S_i", "at 86,399.999 s: answered, the biscuit's flags bit 1 set; at 86,400 s: dropped "
                 "at mac1. As S_i: accepted, then dropped", ["K5P §2 (the 24 hours, exactly)", "K5P §4.4 (flags)",
                                                             "K5P §4.1 step 2", "K5P §4.1 (S_i)"],
                 OrderedDict([("old S_r at 86,399.999 s", out[0]), ("old S_r at 86,400 s", out[1]),
                              ("old S_i at 86,399.999 s", as_si[0]), ("old S_i at 86,400 s", as_si[1])]))


def n52():
    I, R, Rn, resp = _rotated_responder()
    late = _handshake(resp, initiator(I, R), DAY - 1.0, DAY)
    assert late["CONF verdict"].startswith("dropped at 4.5/4"), late
    I, R, Rn, resp = _rotated_responder()
    made_at = DAY - 20.0                             # K5P draft 57: 86,380 s (was 86,300 s)
    made = _handshake(resp, initiator(I, R), made_at, made_at)
    assert made["CONF verdict"].startswith("ACK"), made
    idx = bytes.fromhex(made["RESP"])[4:8]
    s = resp.sessions[idx]
    assert s.kind == "restricted" and s.created_at == made_at   # first contact: no pair key; the responder's only session
    before = resp.expire_old_key_sessions(DAY - 0.001)
    at = resp.expire_old_key_sessions(DAY)
    assert before == [] and at == [idx] and s.erased
    ends = OrderedDict([("its old key's 24 hours", DAY), ("RESTRICTED_AFTER (§8.5)", made_at + 45.0),
                        ("REJECT_AFTER (§5)", made_at + 180.0)])
    assert list(ends.values()) == sorted(ends.values())
    return _case("N52", "a handshake answered under the old S_r at 86,399 s, its CONF at 86,400 s; and a session made under the "
                 "old key at 86,380 s", "the CONF is dropped (§4.5 step 4); the session is erased at 86,400 s, 20 s old: before "
                 "RESTRICTED_AFTER would end it (86,425 s; it is restricted and the machine's only session with that peer) and "
                 "before its REJECT_AFTER (86,560 s)",
                 ["K5P §4.5 step 4 (bit 1)", "K5P §2 (old-key sessions)", "K5P §2 (abandoned)"],
                 OrderedDict([("the late CONF", late), ("the session made at 86,380 s", made),
                              ("its ends, in order (s)", ends),
                              ("erased at", "86,400 s (not at 86,399.999 s): its old key's end, %g s old"
                               % (DAY - made_at))]))


def n53():
    I, R, Rn, resp = _rotated_responder()
    Rn2 = Identity(**ST.keys("Rn2 (the responder rotated again: its device keys are the responder fixture's)", s=rep(0x2B, 32), kem_seed=rep(0x2C, 64)), ed_pub=F.ed_pub_r, mldsa_pub=F.mldsa_pub_r)
    resp.submit_rotation(Rn2)
    resp.apply_rotation(100.0)
    oldest = _handshake(resp, initiator(I, R), 200.0, 200.1)
    prev = _handshake(resp, initiator(I, Rn, second=True), 200.0, 200.1)
    assert oldest["INIT verdict"].startswith("dropped at 4.1/2") and prev["CONF verdict"].startswith("ACK"), (oldest, prev)
    I, R = V.identities()
    In = Identity(**ST.keys("In (the initiator rotated: its other keys are the initiator fixture's)", s=rep(0x37, 32)), kem_seed=F.kem_seed_static_i, ed_pub=F.ed_pub_i, mldsa_pub=F.mldsa_pub_i)
    In2 = Identity(**ST.keys("In2 (the initiator rotated again: its other keys are the initiator fixture's)", s=rep(0x38, 32)), kem_seed=F.kem_seed_static_i, ed_pub=F.ed_pub_i, mldsa_pub=F.mldsa_pub_i)
    ro = V.roster_of(I, R)
    ro.rotate(I.peer_id, In, 0.0)
    ro.rotate(I.peer_id, In2, 100.0)
    si = _handshake(V.make_responder(R, ro), initiator(I, R), 200.0, 200.1)
    assert si["INIT verdict"].startswith("dropped at 4.1/6"), si
    return _case("N53", "a second rotation within 24 hours of the first (at 100 s; the first at 0 s): at 200 s an INIT addressed to "
                 "the oldest S_r, and an INIT whose S_i is another machine's oldest key", "both dropped: one previous key",
                 ["K5P §2 (one previous key)", "K5P §4.1 step 2", "K5P §4.1 (S_i)"],
                 OrderedDict([("R's second new key", "s the byte 2B repeated, ML-KEM seed 2C repeated"),
                              ("I's second new key", "s the byte 38 repeated"),
                              ("to the oldest S_r", oldest), ("to the previous S_r (still within its 24 hours)", prev),
                              ("S_i the other machine's oldest key", si)]))


def n54():
    I, R, Rn, resp = _rotated_responder()
    resp.restart()                                       # at 1,000 s, inside the 24 hours
    after = _handshake(resp, initiator(I, R), 1001.0, 1001.1)
    assert after["INIT verdict"].startswith("dropped at 4.1/2"), after
    I, R = V.identities()
    Rn = Identity(s=F.s_r_new, kem_seed=F.kem_seed_static_r_new, ed_pub=F.ed_pub_r, mldsa_pub=F.mldsa_pub_r)
    ro = V.roster_of(I, R)
    resp = V.make_responder(R, ro, rand=V.rand_table(e_r=[F.e_r, F.e_r_2], index_r=[F.index_r, F.index_r_2],
                                                       kem_m=[F.m_handshake, F.m_handshake_2]))     # V13's two
    resp.submit_rotation(Rn)                             # submitted at 0 s, not applied
    resp.restart()                                       # at 10 s
    to_old = _handshake(resp, initiator(I, R), 11.0, 11.1)
    to_new = _handshake(resp, initiator(I, Rn, second=True), 11.0, 11.1)
    assert to_old["CONF verdict"].startswith("ACK") and to_new["CONF verdict"].startswith("ACK"), (to_old, to_new)
    # K5P draft 101: the RESP to the INIT addressed to the submitted key marks its biscuit (flags bit 2); the session it
    # makes is answered under that key, with no pair-key exchange at the responder until the apply
    key = "the session: answered under a submitted key (draft 101)"
    assert to_new.get(key) == "until the apply" and key not in to_old, (to_old, to_new)
    return _case("N54", "the rotated machine restarts inside its 24 hours (applied at 0 s, restart at 1,000 s), then an INIT "
                 "addressed to the old S_r at 1,001 s. And: it submitted a rotation at 0 s and restarts at 10 s before "
                 "applying the entry; INITs addressed to each key at 11 s", "after the restart the old key is forgotten: "
                 "dropped. Before the apply: both answered, across the restart; the one addressed to the submitted key "
                 "with flags bit 2 in its biscuit, so its session is answered under the submitted key: no pair-key "
                 "exchange runs in it at the responder until the apply (draft 101)",
                 ["K5P §2 (restart)", "K5P §2 (on disk)", "K5P §2 (submitted)", "K5P §4.4, §4.5 step 4 (draft 101)"],
                 OrderedDict([("applied, restarted: to the old S_r", after),
                              ("submitted, restarted before the apply: to the old (current) S_r", to_old),
                              ("submitted, restarted before the apply: to the new (submitted) S_r", to_new)]))


def current_wins():
    """control §3.4: an old S that is also some record's CURRENT key belongs to the current record. A third
    machine Y's current S is I's old S (I rotated away from it at t = 0); an INIT with that S_i at 1 s."""
    I, R = V.identities()
    In = Identity(**ST.keys("In (the initiator rotated: its other keys are the initiator fixture's)", s=rep(0x37, 32)), kem_seed=F.kem_seed_static_i, ed_pub=F.ed_pub_i, mldsa_pub=F.mldsa_pub_i)
    Y = Identity(s=I.s, **ST.keys("Y (holds the initiator's static X25519 key, and keys of its own)", kem_seed=rep(0x3B, 64),
                                    ed_pub=rep(0x3C, 32), mldsa_pub=rep(0x3D, 1952)))
    ro = V.roster_of(I, R)
    ro.rotate(I.peer_id, In, 0.0)
    from .responder import RosterEntry
    ro.add(RosterEntry(Y))
    assert ro.by_static(I.S, 1.0) is ro.entries[Y.peer_id]
    resp = V.make_responder(R, ro)
    r = _handshake(resp, initiator(Y, R), 1.0, 1.1)
    assert r["CONF verdict"].startswith("ACK") and H(Y.peer_id) in r["CONF verdict"], r
    return OrderedDict([("Y's peer_id", H(Y.peer_id)), ("I's peer_id", H(I.peer_id)),
                        ("Y", "a third member whose current S is I's old S (static secret: I's old one; ML-KEM seed 3B..., "
                              "device keys 3C... and 3D..., no other use)"),
                        ("cases", [_case("C1", "an INIT whose S_i is I's previous key (within its 24 hours) and Y's current key",
                                         "the principal is Y: the current record wins", ["control §3.4 (shared keys)",
                                                                                         "K5P §4.1 (S_i)"], r)])])


N55_END = 60.0


def n55():
    """§8.4 (draft 42), on the clock of §10 (every deadline run, as V9, V16 and N45 to N49): R (B) is behind on
    the roster and addresses O's (A's) old S_r; first contact, no pair key. Separate rosters: A applied its own
    rotation at 0 s, B applies it at 50 s. Handshakes and exchanges are numbered in the order they start."""
    from .clock import Sim
    from .wire import parse_addr
    I, R = V.identities()
    An = Identity(**ST.keys("An (the initiator's new keys: its device keys are the initiator fixture's)", s=rep(0x39, 32), kem_seed=rep(0x3A, 64)), ed_pub=F.ed_pub_i, mldsa_pub=F.mldsa_pub_i)
    sim = Sim()
    A, B = sim.A, sim.B
    assert B.role == "R" and A.role == "O" and A.me.peer_id == I.peer_id
    roA, roB = V.roster_of(I, R), V.roster_of(I, R)
    A.resp.roster, B.resp.roster = roA, roB
    A.resp.submit_rotation(An)
    A.resp.apply_rotation(0.0)                           # O applied its own rotation at 0 s
    roA.rotate(I.peer_id, An, 0.0)
    A.pk.ctx.me = An                                     # no pair-key message uses the old dkS (§2)
    sim.at(10.0, "B", lambda t: B.start_hs(t, "by hand: to O's old S_r (B is behind on the roster)"))

    def b_applies(t):
        B.peer = An                                      # B applies O's rotation entry
        roB.rotate(I.peer_id, An, t)
        B.pk.ctx.peer = An
        B.log("t=%g" % t, "applied O's rotation entry: O's S is now its new key")
        return B.start_hs(t, "by hand: after applying O's rotation")
    sim.at(50.0, "B", b_applies)
    sim.run(N55_END)
    old = next(x for x in A.sessions.values() if getattr(x, "old_key_until", None) is not None)
    drops = getattr(A, "old_key_pk_drops", 0)
    pk1_on_old = [e for e in sim.trace if e["from"] == "B" and e["what"] == "PK1" and e["t"] < 50.0]
    assert drops == len(pk1_on_old) and A.alarms == [], (drops, len(pk1_on_old), A.alarms)
    # it is erased at 50 s, when handshake 2's restricted session takes O's restricted slot (§5)
    h2 = next(x for x in A.sessions.values() if x.kind == "restricted" and x is not old and getattr(x, "created_at", 0) >= 50.0)
    assert old.erased and h2.created_at == 50.0
    gone = ("at 50 s, replaced in O's restricted slot by handshake 2's restricted session %s (§5: a newer one replaces "
            "an older one in its own slot); that session in turn is erased when handshake 3's normal session is "
            "Established (§8.5)" % h2.local_index.hex())
    hs = [(h.k, h.started, h.reason) for h in B.hs_log] if hasattr(B, "hs_log") else []
    starts = [(t, w) for t, w in B.fired]
    new = [x for x in A.live() if getattr(x, "old_key_until", None) is None]
    assert A.store.current is not None and A.store.current == B.store.current, (A.events[-12:], B.events[-12:])
    assert any(x.kind == "normal" for x in new) and any(x.kind == "normal" for x in B.live()), [x.kind for x in new]
    trace = [OrderedDict([("t", e["t"]), ("from", e["from"]), ("to", e["to"]), ("what", e["what"]),
                          ("packet", H(e["packet"]))] + ([("dropped at the receiver", e["dropped at the receiver"])]
                                                         if "dropped at the receiver" in e else [])) for e in sim.trace]
    return _case("N55", "pair-key frames in a session made with a previous static key, on the clock of §10 to %g s: R (B) is "
                 "behind on the roster and starts a handshake to O's (A's) old S_r at 10 s by hand (first contact, no pair "
                 "key); every deadline runs; at 50 s R applies O's rotation entry and starts a handshake by hand" % N55_END,
                 "O drops every PK1 there: counted, no decapsulation, no alarm, the session stays; R's exchange ends by its "
                 "own timers. After R applies the rotation entry, the next handshake uses O's new key and an exchange "
                 "commits on that session (and §8.5's handshake follows, naming the new key)",
                 ["K5P §8.4 (never in an old-key session)", "K5P §2 (old dkS)", "K5P §8.5"],
                 OrderedDict([("O's new key", "s the byte 39 repeated, ML-KEM seed 3A repeated"),
                              ("the old-key session at O", OrderedDict([("kind", old.kind),
                                                                        ("its old key's 24 hours end at t", old.old_key_until),
                                                                        ("erased before that, by", gone)])),
                              ("PK1s R sent on the old-key session (t)", [e["t"] for e in pk1_on_old]),
                              ("pair-key frames O dropped there", drops), ("O's alarms", A.alarms),
                              ("R's timer firings", [("t=%g" % t, w) for t, w in starts]),
                              ("the pair key both hold at the end (id)", H(A.store.current[1])),
                              ("sessions at O at the end, made with current keys", [x.kind for x in new]),
                              ("O's log", A.events), ("R's log", B.events), ("trace", trace)]))


def initiating_key():
    """control §3.4: which key the rotated machine initiates with. R rotates (V13's keys), its entry at epoch 9."""
    I, R = V.identities()
    Rn = Identity(s=F.s_r_new, kem_seed=F.kem_seed_static_r_new, ed_pub=F.ed_pub_r, mldsa_pub=F.mldsa_pub_r)
    resp = V.make_responder(R, V.roster_of(I, R))
    name = lambda ident: "new" if ident is Rn else "old"
    rows = []
    resp.submit_rotation(Rn, entry_epoch=9)
    rows.append(("submitted, not applied; the peer's last epoch 9", name(resp.initiating_identity("I", 5.0, 9))))
    resp.apply_rotation(10.0)
    rows.append(("applied at 10 s; the peer's last epoch 9 (at the entry's)", name(resp.initiating_identity("I", 20.0, 9))))
    rows.append(("applied; the peer's last epoch 8 (below the entry's)", name(resp.initiating_identity("I", 20.0, 8))))
    rows.append(("applied; no handshake payload from the peer yet", name(resp.initiating_identity("I", 20.0, None))))
    resp.gave_up("I", resp.me_prev)
    rows.append(("after a handshake with the OLD key gave up (peer at 8)", name(resp.initiating_identity("I", 30.0, 8))))
    rows.append(("the attempt after that (peer at 8)", name(resp.initiating_identity("I", 40.0, 8))))
    rows.append(("at 86,410 s, the old key's 24 hours over (peer at 8)", name(resp.initiating_identity("I", 10.0 + DAY, 8))))
    want = ["old", "new", "old", "old", "new", "old", "new"]
    assert [r[1] for r in rows] == want, rows
    return OrderedDict([("what", "control §3.4: the key the rotated machine initiates with (not a K5P row; a table of the rule)"),
                        ("from", ["K5P §2 (submitted)", "control §3.4 (initiating)"]),
                        ("table (situation, key)", rows)])


def rotation_24h():
    return OrderedDict([
        ("id", "a static-key rotation's 24 hours"),
        ("what", "the old S accepted for 24 hours after a rotation and refused at 24 h: at another machine (A), at the "
                 "rotated machine itself as responder (B), and an old S that is another record's current key (C). Suite 2. "
                 "t = 0 is the instant the rotation took effect at the responder; the window is read as [0, 86,400) s. The "
                 "sessions are restricted because set 1's INIT names no pair key; the static-key checks are the same for "
                 "every kind of session"),
        ("the sentences", SENT),
        ("A: another machine rotated", other_rotated()),
        ("B: the responder's own S rotated", own_rotated()),
        ("C: the current record wins", current_wins()),
        ("N51", n51()), ("N52", n52()), ("N53", n53()), ("N54", n54()), ("N55", n55()),
        ("the rotated machine's initiating key", initiating_key()),
    ])


SETS = [("n-rotation-24h", rotation_24h)]
