"""Control group C and D (spec/k5p-control-v1.md draft 92), part 1 of job 80: the signer's start and catch-up (CN48,
CN59, CN49, §5.1's waits), its records across a restart (CN102), a thief's held re-root (CN74), a signer that cannot use
its key (§5.1 L334), the heartbeat at once for a re-root (§6.5), and the D rows (§7's status, §8.1's result codes). The
signer is part KC's (noderecs3.NodeSigner, driven a second at a time); the world is noderecs3.world. Each rule is a method
of its own, so a test can put a mutation in place of each."""

from ..wire import rep
from .. import stated as ST
from collections import OrderedDict

from . import entry as E
from . import groupa78 as A
from . import noderecs3 as N3
from . import objects as O
from . import results as R
from .signer import veto as make_veto
from .state import Malformed

H = bytes.hex
rec = A.rec


def cosigned(W, se):
    s = E.SignedEntry.decode(se.encode())
    msg = E.cosign_message(s.body.encode(), s.approvals_bytes(), len(s.approvals), s.device_sig)
    s.cosign_key, s.cosign = 1, W.w.hybrids["signer_active"].sign(b"k5r cosign", msg)
    return s


def started(W, chain, st, time=1000, hubs=("hub", "h2")):
    S = N3.new_signer(W, chain, st, time, [], hubs=hubs)
    S.start(False)
    return S


# ------------------------------------------------------------------------------------------------- the signer's records
def cn102_records():
    g, W, chain, st, pids, p0_se, p0_st = A.world()
    S = A.running_signer(W, chain, st)
    x1, _ = N3.ord_body(W, p0_se, p0_st, 1)
    x2, _ = N3.ord_body(W, p0_se, p0_st, 2)
    c1 = A.submit_code(S, "X1", x1)
    sig1 = S.cosigned.get(E.entry_id(x1.body.encode()))
    c1b = A.submit_code(S, "X1 again", x1)
    sig1b = S.cosigned.get(E.entry_id(x1.body.encode()))
    c2 = A.submit_code(S, "X2 (another body for that position)", x2)
    N3.running(S)                                     # a restart with its records (start(False)), then running again
    r1, r2 = A.submit_code(S, "X1 after a restart", x1), A.submit_code(S, "X2 after a restart", x2)
    S.start(True)                                     # a start without its records
    N3.running(S)
    r3 = A.submit_code(S, "X1 after a start without its records", x1)
    assert (c1, c1b, c2, r1, r2) == (0, 0, 4, 0, 4) and sig1 == sig1b and r3 == 1, (c1, c1b, c2, r1, r2, r3)
    return rec("CN102", ["C5.x (§5.1: a body co-signed and submitted again gets code 0 and the same co-signature; another body "
                         "for that position code 4; its records survive a restart)", "CN102"],
               "the running signer co-signs X1 (a lease change at p0); X1 again; X2, another body at p0; a restart with its "
               "records and X1, X2 again; a start without its records and X1 again",
               "0 with the same co-signature bytes, then 4; the same after the restart; after the start without records X1 "
               "is refused as below its head (1)",
               x1=c1, x1_again=c1b, same_cosignature=sig1 == sig1b, x2=c2, after_restart=[r1, r2], after_start_without_records=r3)


def cn74_thief():
    g, W, chain, st, pids, p0_se, p0_st = A.world()
    S = A.running_signer(W, chain, st)
    s = p0_st.copy()
    s.normalise()
    thief = A.reroot(W, p0_se, p0_st, s, ["tokC"], 0, (1 << 40) + 61)
    s2 = p0_st.copy()
    s2.leases = list(s2.leases)
    s2.leases[3] = 703
    s2.normalise()
    owner = A.reroot(W, p0_se, p0_st, s2, ["tokA"], 0, (1 << 40) + 62)
    ct = A.submit_code(S, "the thief's held re-root (tokC alone)", thief)
    without = A.submit_code(S, "the owner's held re-root, no veto", owner)
    vb = make_veto(W.w, W.network_id, E.entry_id(W.g.e0.body.encode()), W.w.tokens["tokC"].record, W.w.tokens["tokA"])
    S.give_veto(vb, W.w.tokens["tokC"].record)
    owner_v = A.reroot(W, p0_se, p0_st, s2, ["tokA"], 0, (1 << 40) + 63,
                       vetoes=[(W.w.tokens["tokC"].record, W.w.tokens["tokA"].record)])
    with_ = A.submit_code(S, "the owner's held re-root listing the veto, after the veto of tokC", owner_v)
    assert (ct, without, with_) == (0, 4, 0), (ct, without, with_)
    return rec("CN74", ["C4.x (§4.3: the signer co-signs a re-root only if no re-root it signed for that prev stands unvoided by a "
                        "veto it holds)", "CN74"],
               "the running signer co-signs a thief's one-token re-root at p0 (tokC, held); the owner submits their own "
               "one-token re-root at p0 (tokA); then the owner's veto of tokC, and the owner's re-root again",
               "the thief's is co-signed and held; the owner's without the veto: SUBMIT_RESULT 4; with it: co-signed",
               thief=ct, owner_without_veto=without, owner_with_veto=with_)


def c5_5_key_unusable():
    g, W, chain, st, pids, p0_se, p0_st = A.world()
    S = started(W, chain, st)
    N3.running(S)
    S.key_ok = False
    x1, _ = N3.ord_body(W, p0_se, p0_st, 1)
    x2, _ = N3.ord_body(W, p0_se, p0_st, 2)
    c = A.submit_code(S, "X1 while the key cannot be used", x1)
    inv = S.invite_sign(A.inv234(W, p0_st, W.w.tokens["tokA"], pids["alpha"], "delta", "198.18.0.50", "2001:2:0:50::1", S.head[0]))
    hbs = []
    for _ in range(70):
        hbs += S.tick(["hub", "h2"])
    made_while_out = S.signatures_made
    S.key_ok = True
    back = A.submit_code(S, "X1 when the key is back", x1)
    other = A.submit_code(S, "X2 when the key is back", x2)
    hb_back = []
    for _ in range(61):
        hb_back += S.tick(["hub", "h2"])
    alarms = sorted(set(a for a, _w in S.alarms))
    assert c == 8 and inv[8] == 1 and not hbs and made_while_out == 0 and back == 0 and other == 4 and hb_back, \
        (c, inv[8], hbs, made_while_out, back, other, hb_back)
    assert alarms == ["the signer's key cannot be used"], alarms
    return rec("C5.5", ["C5.5 (§5.1 L334: a signer that cannot use its key signs nothing and says 'come again': SUBMIT_RESULT 8, "
                        "INVITE_SIGNED 1, its heartbeats missed with the alarm; what it saved for a position stays saved)"],
               "the running signer's key cannot be used: X1 is submitted, an INVITE_SIGN arrives, 70 seconds pass; then the "
               "key is back: X1 again, X2 (another body for that position), 61 seconds",
               "code 8, INVITE_SIGNED 1, no heartbeat and no signature at all while it is out, with the alarm; when the key "
               "is back X1 is co-signed (0), X2 gets 4, and heartbeats are signed again",
               submit=c, invite=inv[8], heartbeats_while_out=len(hbs), signatures_while_out=made_while_out,
               x1_back=back, x2_back=other, heartbeats_after=len(hb_back), alarms=alarms)


def c6_13_heartbeat_at_once():
    g, W, chain, st, pids, p0_se, p0_st = A.world()
    S = A.running_signer(W, chain, st)
    s = p0_st.copy()
    s.normalise()
    r = A.reroot(W, p0_se, p0_st, s, ["tokA", "tokB"], 0, (1 << 40) + 71, time=5000)
    n = len(S.signed)
    code = A.submit_code(S, "a two-token re-root, time 5000", r)
    issued = [i for i, _hb in S.signed[n:]]
    assert code == 0 and issued == [5001] and S.time == 5000, (code, issued, S.time)
    return rec("C6.13", ["C6.13 (§6.5: the signer sets its time from a re-root it accepts and signs a heartbeat at once, issued = "
                         "time + 1)"],
               "the running signer (time 1000) co-signs a two-token re-root at p0 whose time is 5000",
               "its time becomes 5000 and it signs a heartbeat at once, issued 5001", code=code, heartbeats_issued=issued,
               time_after=S.time)


# ------------------------------------------------------------------------------------------------- §5.1: the start
def run(S, until, script, sessions=("hub", "h2")):
    out = []
    while S.time < until:
        for fn in script.get(S.time, []):
            fn()
        res = S.tick(list(sessions))
        out += [(S.time, k) for k, _x in res]
    return out


def cn48_invented_heads():
    g, W, chain, st, pids, p0_se, p0_st = A.world()
    S = started(W, chain, st)
    bogus_m = ST.state("the invented head to the machine (32 bytes)", rep(0xB1, 32))
    bogus_h = ST.state("the invented head to the hub (32 bytes)", rep(0xB2, 32))
    p0_id = chain[-1][0]
    script = {1000: [lambda: S.on_head("alpha", S.head[0] + 5, bogus_m),             # a member's invented head
                     lambda: S.on_head("hub", S.head[0] + 5, bogus_h),              # a hub's invented head
                     lambda: S.on_head("h2", S.head[0], p0_id), lambda: S.on_held_end("h2"), lambda: S.on_held_end("hub")]}
    out = run(S, 1030, script)
    first_hb = next(t for t, k in out if k == "HEARTBEAT")
    failed = getattr(S, "failed_heads", [])
    assert first_hb == 1010 and [(t, h) for t, h, _n in failed] == [(1010, "hub")], (first_hb, failed)
    return rec("CN48", ["C5.10 (§5.1 L339: a head a hub names and never delivers is ignored after 10 s with no progress, counted "
                        "against that hub and named in its status)", "C5.9", "CN48"],
               "a signer starting at 1000 s: at 1000 a member (alpha) names an invented head 5 epochs up, the hub names "
               "another; h2 names the signer's own head; both hubs' GET_HELD answers come whole",
               "the member's head holds nothing up; the hub's is ignored at 1010 (10 s with no progress), counted against "
               "the hub and named in the status, and the signer's first heartbeat is signed at 1010",
               first_heartbeat=first_hb, status_failed_heads=[OrderedDict([("t", t), ("hub", h)]) for t, h, _n in failed])


def cn59_heads_and_parts():
    g, W, chain, st, pids, p0_se, p0_st = A.world()
    S = started(W, chain, st)
    p0_id = chain[-1][0]
    script = {}
    for k in range(6):
        t = 1000 + 9 * k
        script.setdefault(t, []).append(lambda k=k: S.on_head("hub", S.head[0] + 5, ST.state("invented head %d (32 bytes)" % (k + 1), rep(0xC0 + k, 32))))
    script.setdefault(1000, []).extend([lambda: S.on_head("h2", S.head[0], p0_id), lambda: S.on_held_end("h2"),
                                        lambda: S.on_held_end("hub")])
    out = run(S, 1060, script)
    ignored = [l for l in S.log if "IGNORE" in l]
    first_hb = next(t for t, k in out if k == "HEARTBEAT")
    # a large entry in 400 parts, one every 4 seconds, from h2: waited for, then applied
    S2 = started(W, chain, st)
    big, big_st = N3.ord_body(W, p0_se, p0_st, 9)
    big = cosigned(W, big)
    big_id = E.entry_id(big.body.encode())
    sc2 = {1000: [lambda: S2.on_head("h2", big.body.epoch, big_id), lambda: S2.on_held_end("h2"), lambda: S2.on_held_end("hub")]}
    for i in range(400):
        sc2.setdefault(1000 + 4 * (i + 1), []).append(lambda: S2.on_part("h2", big_id))
    sc2.setdefault(1000 + 4 * 400, []).append(lambda: S2.on_entry("h2", "big", big, big_st))
    out2 = run(S2, 1000 + 4 * 400 + 5, sc2)
    hb2 = [t for t, k in out2 if k == "HEARTBEAT"]
    assert len(ignored) == 1 and first_hb <= 1030 and S2.head[1] == big_id and hb2 and hb2[0] >= 1000 + 4 * 400, \
        (ignored, first_hb, S2.head, hb2[:2])
    return rec("CN59", ["C5.10 (§5.1 L339: a hub with 3 failures is ignored for 600 s, so it holds the signer up for at most 30 s; "
                        "a large entry is waited for as long as parts keep coming)", "CN59"],
               "a signer starting at 1000: the hub names a new invented head every 9 s; h2 names the signer's own head; both "
               "GET_HELD answers whole. A second start: h2 names an entry it delivers in 400 parts, one every 4 s, then the "
               "entry",
               "the hub is ignored after its third failure and the signer signs within 30 s of its start; the large entry is "
               "waited for through its 1,600 s of parts and applied, and only then is the first heartbeat signed",
               ignored=ignored, first_heartbeat=first_hb, big_entry_applied=S2.head[1] == big_id, first_heartbeat_after_parts=hb2[0])


def cn49_frozen_fleet():
    g, W, chain, st, pids, p0_se, p0_st = A.world()
    S = started(W, chain, st)
    mine, mine_st = N3.ord_body(W, p0_se, p0_st, 21)
    mine = cosigned(W, mine)
    S.held_chain.append((mine.body.epoch, E.entry_id(mine.body.encode())))      # its own branch: X on p0
    S.state = mine_st
    S.state_at[E.entry_id(mine.body.encode())] = mine_st
    other, other_st = N3.ord_body(W, p0_se, p0_st, 22)
    other = cosigned(W, other)
    other2, other2_st = N3.ord_body(W, other, other_st, 23)
    other2 = cosigned(W, other2)
    oid2 = E.entry_id(other2.body.encode())
    script = {1000: [lambda: S.on_head("hub", other2.body.epoch, oid2), lambda: S.on_held_end("hub"), lambda: S.on_held_end("h2"),
                     lambda: S.on_head("h2", mine.body.epoch, E.entry_id(mine.body.encode()))],
              1002: [lambda: S.on_entry("hub", "Y1 (the other branch)", other, other_st),
                     lambda: S.on_entry("hub", "Y2", other2, other2_st)]}
    out = run(S, 1070, script)
    hbs = [t for t, k in out if k == "HEARTBEAT"]
    assert hbs == [1003, 1063] and sum(1 for l in S.log if "KEEP" in l) == 2, (hbs, S.log[-6:])
    return rec("CN49", ["C5.9 (§5.1 L338-L339: after a start it signs nothing until caught up; an entry it can't apply, the other "
                        "branch of a fork, is kept and doesn't hold it up)", "C4.13 (the signer's side)", "CN49"],
               "a signer whose head is X on p0 restarts at 1000 while the fleet is frozen; the hub names Y2, the head of the "
               "other branch (Y1 on p0, Y2 on Y1), and delivers both at 1002; h2 names X; both GET_HELD answers whole",
               "Y1 and Y2 are kept, not applied, and hold nothing up: the signer is caught up at 1002 and signs heartbeats "
               "(1003, its next second, and 1063)", heartbeats=hbs, log=[l for l in S.log if "HEARTBEAT" in l or "KEEP" in l or "CAUGHTUP" in l])


def c5_12_no_hub():
    g, W, chain, st, pids, p0_se, p0_st = A.world()
    S = started(W, chain, st)
    p0_id = chain[-1][0]
    script = {1120: [lambda: S.on_head("h2", S.head[0], p0_id), lambda: S.on_held_end("h2")]}
    out = run(S, 1200, script, sessions=())
    hbs = [t for t, k in out if k == "HEARTBEAT"]
    assert hbs[:1] == [1121], hbs
    return rec("C5.12", ["C5.12 (§5.1 L340: if no hub answers at a start the signer waits; it catches up from the first hub that "
                         "answers and then signs)"],
               "a signer started at 1000; no hub answers for 120 s; at 1120 h2 names its head and its GET_HELD answer comes "
               "whole", "no heartbeat while no hub answers; the first in the second after h2's answer (1121)", heartbeats=hbs)


# ------------------------------------------------------------------------------------------------- D
def c7_10_status():
    g, W, chain, st, pids, p0_se, p0_st = A.world()
    m = A.machine(W, chain, st, pids, [])
    for k in ("tokA", "tokB", "tokC"):
        m.names[("key", W.w.tokens[k].record)] = k
    n1, _ = O.notice([W.w.tokens["tokA"]], W.network_id, ST.state("n1's notice_id (8 bytes)", rep(0x71, 8)), pids["bravo"], 0)
    n2, _ = O.notice([W.w.tokens["tokB"]], W.network_id, ST.state("n2's notice_id (8 bytes)", rep(0x72, 8)), pids["alpha"], 0)
    m.give_notice(n1, "hub", "against bravo")
    m.now = 40
    m.give_notice(n2, "hub", "against alpha")
    m.now = 100
    status = m.suspensions_status()
    assert status == [("bravo", (rep(0x71, 8)).hex(), "tokA", 100), ("alpha", (rep(0x72, 8)).hex(), "tokB", 60)], status
    return rec("C7.10", ["C7.10 (§7: a machine's status shows every suspension in force: the machine, the notice id, which token "
                         "key signed it, and how long ago it arrived)"],
               "charlie acts on a notice against bravo by tokA at 0 s and one against alpha by tokB at 40 s; its status at 100 s",
               "both, each with its notice id, its key and its age (100 s and 60 s)",
               status=[OrderedDict([("machine", a), ("notice_id", b), ("key", c), ("arrived, seconds ago", d)]) for a, b, c, d in status])


def c8_3_result_codes():
    out = OrderedDict()
    eid = ST.state("SUBMIT_RESULT's entry_id (32 bytes)", rep(0x18, 32))
    iid = ST.state("INVITE_RESULT's invite_id (8 bytes)", rep(0x28, 8))
    sid = ST.state("INVITE_SIGNED's invite_id (8 bytes)", rep(0x2A, 8))
    cases = [("SUBMIT_RESULT", eid + bytes([5]), "a reserved code (5)"),
             ("SUBMIT_RESULT", eid + bytes([200]), "an unlisted code (200)"),
             ("SUBMIT_RESULT", eid + bytes([0]), "code 0"),
             ("SUBMIT_RESULT", eid + bytes([0, 0]), "a byte left over"),
             ("INVITE_RESULT", iid + bytes([9]), "an unlisted code (9)"),
             ("INVITE_SIGNED", sid + bytes([77]), "an unlisted code (77)"),
             ("INVITE_SIGNED", sid + bytes([0]), "code 0 without the invite"),
             ("J_REFUSED", bytes([0]), "an unlisted code (0)"), ("J_REFUSED", b"", "no code")]
    for frame, body, label in cases:
        try:
            r = R.decode(frame, body)
            out["%s, %s" % (frame, label)] = "read: %s" % r.shown
        except Malformed as e:
            out["%s, %s" % (frame, label)] = "malformed: %s" % e
    want_read = ["SUBMIT_RESULT, a reserved code (5)", "SUBMIT_RESULT, an unlisted code (200)", "SUBMIT_RESULT, code 0",
                 "INVITE_RESULT, an unlisted code (9)", "INVITE_SIGNED, an unlisted code (77)", "J_REFUSED, an unlisted code (0)"]
    assert sorted(k for k, v in out.items() if v.startswith("read")) == sorted(want_read), out
    return rec("C8.3", ["C8.3 (§8.1: in SUBMIT_RESULT, INVITE_RESULT, INVITE_SIGNED and J_REFUSED a code the row does not list, or "
                        "lists as reserved, does not make the frame malformed; the rest of the frame is held to its row)"],
               "result bodies with reserved and unlisted codes, code 0, a byte left over, INVITE_SIGNED 0 without its invite, "
               "and a J_REFUSED with no code",
               "the reserved and unlisted codes are read ('refused, code n'); a byte left over, INVITE_SIGNED 0 without the "
               "invite and no code are malformed", results=out)


RECORDS = (cn102_records, cn74_thief, c5_5_key_unusable, c6_13_heartbeat_at_once, cn48_invented_heads, cn59_heads_and_parts,
           cn49_frozen_fleet, c5_12_no_hub, c7_10_status, c8_3_result_codes)


def main(out_dir):
    import hashlib
    import json
    import os
    os.makedirs(out_dir, exist_ok=True)
    out = OrderedDict([("generated by", "tools/k5p-ref (k5pref/cplane/groupc80.py), from spec/k5p-control-v1.md draft 92"),
                       ("what", "control group C (the signer's start and records) and D: job 80 part 1"),
                       ("rows", [ST.row(f) for f in RECORDS])])
    body = json.dumps(out, indent=1) + "\n"
    with open(os.path.join(out_dir, "audit80-signer.json"), "w") as f:
        f.write(body)
    return hashlib.sha256(body.encode()).hexdigest()
