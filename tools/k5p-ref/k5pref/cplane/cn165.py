"""Control draft 95's row CN165: a pass that waits for its entries (§10 step 2), as a node record.

The world is control group A's (groupa78.world: part KC's e0 and e1, then p0). M is charlie, holding p0 and not R, a
two-token re-root on p0 (tokA and tokB) that drops tokC and lists tokD. alpha holds passes for charlie naming R as head,
stamped with R's epoch and approved by tokA and tokD, so a pass verifies only in R's state. M's clock is whole seconds
(Machine.tick); alpha's entries reach M on alpha's session (Machine.entry_from_holder), the answer to M's GET_ENTRIES."""

from ..wire import rep
from .. import stated as ST
from collections import OrderedDict

from . import objects as O
from .groupa78 import world, machine, reroot, a_pass, eid, rec

ER = (1 << 40) + 51
def pid(n):
    """The pass ids: 1 and 2 for P1 and P2, 3 for Q (an id already seen); the byte 0xA0 + n, 8 bytes."""
    return rep(0xA0 + n, 8)


def setup():
    g, W, chain, st, pids, p0_se, p0_st = world()
    s1 = W.w.hybrids["signer_active"]
    sr = p0_st.copy()
    sr.admin = sorted([k for k in sr.admin if k != W.w.tokens["tokC"].record] + [W.w.tokens["tokD"].record])
    sr.normalise()
    R = reroot(W, p0_se, p0_st, sr, ["tokA", "tokB"], 0, ER)
    hb = O.heartbeat(s1, W.network_id, sr.signer_gen, 1201, ER, eid(R))
    toks = [W.w.tokens["tokA"], W.w.tokens["tokD"]]
    passes = {p: a_pass(W, sr, toks, ER, eid(R), pids["alpha"], [pids["charlie"]], hb, pid=p) for p in (pid(1), pid(2))}
    return dict(W=W, chain=chain, st=st, pids=pids, p0_se=p0_se, p0_st=p0_st, R=R, passes=passes, s1=s1)


def fresh(S, now=100):
    log = []
    m = machine(S["W"], S["chain"], S["st"], S["pids"], log)
    m.now = now
    return m, log


def run_to(m, t):
    while m.now < t:
        m.tick()


def view(m, log, n0=0):
    return OrderedDict([("honoured", sorted(p.hex() for p in m.passes)), ("ids saved", sorted(p.hex() for p in m.pass_seen)),
                        ("waiting", [w["label"] for _k, w in sorted(m.waiting_passes.items())]),
                        ("GET_ENTRIES asked (t, above)", [(t, m.label_of.get(a, "p0")) for t, _p, a in m.pass_asks]),
                        ("log", [l for l in log[n0:]]),
                        ("why refused", [[what, why] for i, what, why in m.why if i >= n0 and log[i].startswith("> REFUSE")])])


def case_a(S):
    m, log = fresh(S)
    alpha = S["pids"]["alpha"]
    m.give_pass(S["passes"][pid(1)], alpha, "P")
    at_arrival = view(m, log)
    run_to(m, 105)
    before_R = bool(m.passes)
    m.entry_from_holder(alpha, S["R"].encode(), "R (from alpha)")
    out = OrderedDict([("on arrival", at_arrival), ("honoured before R (t 100 to 105)", before_R), ("after R at 105", view(m, log))])
    assert at_arrival["waiting"] == ["P"] and at_arrival["honoured"] == [] \
        and len(at_arrival["GET_ENTRIES asked (t, above)"]) == 1, out
    # §8 (L514): no answer, so the GET_ENTRIES is resent 1 and 2 s apart (101, 103); R comes at 105 s, before the next
    assert [t for t, _p, _a in m.pass_asks] == [100, 101, 103], out
    assert not before_R and m.reroot_epoch == ER and m.passes == {pid(1): (alpha, 105 + 3600)}, out
    i_r = next(i for i, l in enumerate(log) if " R (from alpha)" in l)
    i_p = next(i for i, l in enumerate(log) if l.startswith("> PASSED"))
    assert i_r < i_p, out
    return out


def case_b(S):
    m, log = fresh(S)
    alpha = S["pids"]["alpha"]
    m.give_pass(S["passes"][pid(1)], alpha, "P1")
    m.tick()
    m.give_pass(S["passes"][pid(2)], alpha, "P2")
    mid = view(m, log)
    m.tick()
    m.entry_from_holder(alpha, S["R"].encode(), "R (from alpha)")
    out = OrderedDict([("after P2", mid), ("after R", view(m, log))])
    assert mid["waiting"] == ["P2"] and [t for t, _p, _a in m.pass_asks] == [100, 101], out   # P2 joins the request out
    assert list(m.passes) == [pid(2)] and pid(1) not in m.pass_seen, out
    assert not any(l.startswith("> PASSED") and "P1" in l for l in log), out
    return out


def again(m, S, alpha):
    """The same pass presented again later: taken (it waits), and honoured when R comes."""
    n0 = len(m.log)
    m.give_pass(S["passes"][pid(1)], alpha, "P again")
    waits = [w["label"] for w in m.waiting_passes.values()] == ["P again"]
    m.tick()
    m.entry_from_holder(alpha, S["R"].encode(), "R (from alpha)")
    return waits, view(m, m.log, n0)


def case_c(S):
    m, log = fresh(S)
    alpha = S["pids"]["alpha"]
    m.give_pass(S["passes"][pid(1)], alpha, "P")
    m.tick()
    bad = S["R"].encode()[:-1] + bytes([S["R"].encode()[-1] ^ 1])
    m.entry_from_holder(alpha, bad, "a refused entry (from alpha)")
    after = view(m, log)
    m.tick()
    waits, later = again(m, S, alpha)
    out = OrderedDict([("after the refused entry", after), ("the same pass again", later)])
    assert after["waiting"] == [] and after["honoured"] == [] and after["ids saved"] == [], out
    assert ["P", "§10 step 2: an entry its holder gave was refused"] in after["why refused"], out
    # control draft 142: resent at 101 s (the second's tick comes before the entry given in it); the refused entry
    # answers nothing and ends nothing, so the catch-up of 100 s is still out: P again at 102 s waits and joins it, and
    # is asked nothing for; 103 s is that catch-up's second repeat, and R, given in that second, comes after it
    assert [t for t, _p, _a in m.pass_asks] == [100, 101, 103], out
    assert m.pass_fetch.get(alpha) is None, out                          # R answered it: nothing more is asked
    assert waits and pid(1) in m.passes, out
    return out


def case_d(S):
    m, log = fresh(S)
    alpha = S["pids"]["alpha"]
    m.give_pass(S["passes"][pid(1)], alpha, "P")
    run_to(m, 130)
    m.session_ended(alpha)
    after = view(m, log)
    run_to(m, 140)
    waits, later = again(m, S, alpha)
    out = OrderedDict([("after the session ends at 130", after), ("the same pass again at 140", later)])
    assert after["waiting"] == [] and after["honoured"] == [] and after["ids saved"] == [], out
    assert after["why refused"] == [["P", "§10 step 2: the session ended while it waited"]], out
    # resent at 101, 103 and 107 s, then abandoned (§8); P again at 140 s is the next trigger
    assert [t for t, _p, _a in m.pass_asks] == [100, 101, 103, 107, 140, 141], out
    assert waits and pid(1) in m.passes, out
    return out


def case_e(S):
    m, log = fresh(S)
    alpha = S["pids"]["alpha"]
    m.give_pass(S["passes"][pid(1)], alpha, "P")
    run_to(m, 699)
    at_599 = view(m, log)
    run_to(m, 700)
    at_600 = view(m, log)
    run_to(m, 710)
    waits, later = again(m, S, alpha)
    out = OrderedDict([("599 s after it arrived (t 699)", at_599["waiting"]), ("600 s after (t 700)", at_600),
                       ("the same pass again at 710", later)])
    assert at_599["waiting"] == ["P"], out
    assert [t for t, _p, _a in m.pass_asks] == [100, 101, 103, 107, 710, 711], out   # abandoned after 107 s; anew at 710
    assert at_600["waiting"] == [] and at_600["ids saved"] == [] and at_600["why refused"] == [["P", "§10 step 2: 600 seconds after it arrived"]], out
    assert waits and pid(1) in m.passes, out
    return out


def case_f(S):
    m, log = fresh(S)
    W, pids, alpha = S["W"], S["pids"], S["pids"]["alpha"]
    hb0 = O.heartbeat(S["s1"], W.network_id, S["p0_st"].signer_gen, 1100, S["p0_se"].body.epoch, eid(S["p0_se"]))
    seen = a_pass(W, S["p0_st"], [W.w.tokens["tokA"], W.w.tokens["tokB"]], 0, eid(S["p0_se"]), alpha, [pids["charlie"]], hb0,
                  pid=pid(3))
    m.give_pass(seen, alpha, "Q (head p0)")
    first = list(m.passes)
    # the same id with R as head: P1 with its pass_id set to Q's (it need not verify: step 8 is first)
    p1 = S["passes"][pid(1)]
    clash = p1[:34] + pid(3) + p1[42:]
    n0 = len(log)
    m.give_pass(clash, alpha, "Q's id, head R")
    out = OrderedDict([("Q honoured first", [p.hex() for p in first]), ("then", view(m, log, n0))])
    assert first == [pid(3)], out
    assert out["then"]["waiting"] == [] and m.pass_asks == [] and len(out["then"]["log"]) == 1, out
    assert out["then"]["log"][0].startswith("> REFUSE charlie Q's id, head R"), out
    assert out["then"]["why refused"][0][1].startswith("§10 step 8"), out
    return out


def cn165():
    S = setup()
    cases = OrderedDict([("(a)", case_a(S)), ("(b)", case_b(S)), ("(c)", case_c(S)), ("(d)", case_d(S)), ("(e)", case_e(S)),
                         ("(f)", case_f(S))])
    return rec("CN165", ["C10 step 2 (control draft 95: a pass waits for its entries)", "CN165"],
               "charlie (M) holds p0 and not R, a two-token re-root on p0 (tokA, tokB) that drops tokC and lists tokD; alpha "
               "presents passes for charlie naming R as head, stamped with R's epoch, approved by tokA and tokD (they "
               "verify only in R's state). M's clock starts at 100 s. (a) A pass P; R comes from alpha at 105 s. (b) P1 at "
               "100 s, P2 on the same session at 101 s; R at 102 s. (c) P at 100 s; alpha gives a refused entry (R with "
               "its last byte flipped) at 101 s; P again at 102 s, R at 103 s. (d) P at 100 s; alpha's session ends at "
               "130 s; P again at 140 s, R at 141 s. (e) P at 100 s; no entry comes; P again at 710 s, R at 711 s. (f) A "
               "pass Q (head p0, tokA and tokB) honoured first; then a pass with Q's pass_id naming R",
               "(a) P waits and M asks alpha for the entries above p0 (GET_ENTRIES) at 100 s, and with no answer again at 101 "
               "and 103 s (§8: resent after 1, 2 and 4 s; R comes at 105 s, before the next); nothing is honoured while R is "
               "missing; when R comes P is judged and honoured, against R's state. (b) P2 takes P1's place and joins the "
               "request out (asks at 100 and 101 s): when R comes P2 is honoured and P1 never is; P1's id is not saved. "
               "(c), (d), (e) the waiting pass is refused, in (e) at 600 s (t 700) and not at 599 s; in (d) and (e) the "
               "request is resent at 101, 103 and 107 s and then abandoned (§8); its id is not saved, so the same pass "
               "presented later waits again, asks anew, and is honoured when R comes. In (c) M asks alpha at 100, 101 and "
               "103 s and at no other second (control draft 142): the refused entry answers nothing and ends nothing, so "
               "the catch-up of 100 s is still out with its repeats due 1, 3 and 7 s after it; P again at 102 s waits and "
               "joins it and is asked nothing for; 103 s is its second repeat, and R comes after it, and P again is "
               "honoured. (f) dropped at once by step 8: it does not wait and nothing is "
               "asked",
               cases=cases)


RECORDS = [cn165]


def main(out_dir):
    import hashlib
    import json
    import os
    os.makedirs(out_dir, exist_ok=True)
    out = OrderedDict([("generated by", "tools/k5p-ref (k5pref/cplane/cn165.py), from spec/k5p-control-v1.md draft 95"),
                       ("what", "CN165: a pass that waits for its entries (§10 step 2)"),
                       (ST.KEY, ST.given(("P1's pass_id (the pass P) (8 bytes)", pid(1)), ("P2's pass_id (8 bytes)", pid(2)),
                                         ("Q's pass_id (an id already seen) (8 bytes)", pid(3)))),
                       ("rows", [f() for f in RECORDS])])
    body = json.dumps(out, indent=1) + "\n"
    p = os.path.join(out_dir, "node-pass-waits.json")
    with open(p, "w") as f:
        f.write(body)
    return hashlib.sha256(body.encode()).hexdigest()
