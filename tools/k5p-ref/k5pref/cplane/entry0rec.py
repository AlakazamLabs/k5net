"""Control draft 101, row CN169 (job 90's record remade): a network's entry 0 judged whole (§2.4 "Entry 0", steps E1 to
E6 in order), at a node's start and at a joiner's first entry, as a node record.

CV1's entry 0 (three tokens: tokA, tokB Ed25519; tokC P-256; the signer s1 active, s2 standby) and seven copies of it:
(b) to (f) spoiled with the BODY UNTOUCHED (an approval missing; an approval over another body; no co-signature;
co-signed by the standby key; a device signature added); (g) the state changed (its routine_need, 2 to 1, still well
formed) with state_hash made right and nothing else touched; (h) as (b) with the body changed as in (g). Each is judged
by a node starting with it on its disk (machine.Machine.start_judge_entry0: E2 to E6) and by a joiner taking it as the
first entry of its fetch (joinfetch.JoinerNode.take: E1 to E6), both by entry.accept_birth."""

import json
import os
from collections import OrderedDict

from . import entry as E

APPROVAL = "entry 0 needs every listed token, in key_index order"
VERIFY = "a token signature doesn't verify"
ID = "entry 0's id is not the join line's network_id"
# case: (at a start, at a joiner), each (step, reason)
SPOILS = OrderedDict([
    ("(b) an approval missing (tokC's, the last)", (("E3", APPROVAL), ("E3", APPROVAL))),
    ("(c) tokA's approval made over another body (CV2's e1)", (("E4", VERIFY), ("E4", VERIFY))),
    ("(d) no co-signature", (("E6", "no co-signature"), ("E6", "no co-signature"))),
    ("(e) co-signed by the standby key", (("E6", "co-signature"), ("E6", "co-signature"))),
    ("(f) a device signature added (alpha's device)", (("E5", "a device signature where none belongs"),
                                                      ("E5", "a device signature where none belongs"))),
    ("(g) the state changed, state_hash made right", (("E4", VERIFY), ("E1", ID))),
    ("(h) as (b), the body changed as in (g)", (("E3", APPROVAL), ("E1", ID))),
])


def spoiled(g):
    e0 = E.SignedEntry.decode(g.e0.encode())
    b, bb = e0.body, e0.body.encode()

    def copy(approvals=None, device=None, cosign_key=None, cosign=None):
        return E.SignedEntry(b, list(e0.approvals) if approvals is None else approvals, device,
                             e0.cosign_key if cosign_key is None else cosign_key,
                             e0.cosign if cosign_key is None else cosign)
    other = g.chain["e1"][0].body.encode()
    a0 = (0, g.w.tokens["tokA"].sign_digest(E.approval_digest(other, E.BIRTH)))
    msg = E.cosign_message(bb, e0.approvals_bytes(), len(e0.approvals), None)
    dev = g.w.hybrids["dev_alpha"].sign(b"k5r device", bb)
    out = OrderedDict()
    out["(a) CV1's entry 0"] = e0
    out["(b) an approval missing (tokC's, the last)"] = copy(approvals=list(e0.approvals)[:-1])
    out["(c) tokA's approval made over another body (CV2's e1)"] = copy(approvals=[a0] + list(e0.approvals)[1:])
    out["(d) no co-signature"] = copy(cosign_key=0, cosign=None)
    out["(e) co-signed by the standby key"] = copy(cosign_key=1, cosign=g.w.hybrids["signer_standby"].sign(b"k5r cosign", msg))
    with_dev = copy(device=dev)
    out["(f) a device signature added (alpha's device)"] = with_dev
    for k, se in out.items():
        assert se.body.encode() == bb, k                        # (b) to (f) leave the body untouched
    st = E.decode_state(b.change)
    assert st.routine_need == 2, st.routine_need
    st.routine_need = 1
    ch = st.encode()
    E.decode_state(ch)                                          # still well formed (§3)
    b2 = E.Body(b.network_id, b.epoch, b.prev, b.change_type, ch, st.hash())
    out["(g) the state changed, state_hash made right"] = E.SignedEntry(b2, list(e0.approvals), None, e0.cosign_key,
                                                                         e0.cosign)
    out["(h) as (b), the body changed as in (g)"] = E.SignedEntry(b2, list(e0.approvals)[:-1], None, e0.cosign_key,
                                                                   e0.cosign)
    return out


def at_start(W, se):
    from .machine import Machine
    from .groupa78 import TOP
    log = []
    m = Machine("charlie", W.nid, [(E.entry_id(se.body.encode()), 0, bytes(32))], W.g.state0, W.g.state0, TOP, {}, log)
    try:
        verdict = m.start_judge_entry0(se.encode())
    except Exception as e:                                       # noqa: BLE001 - a crash is a verdict the record shows
        verdict = "crash: %r" % e
    return verdict, log


def at_joiner(W, comp, se):
    from .joinfetch import JoinerNode
    log = []
    j = JoinerNode(W, comp, log, send=lambda *a: None, clock=lambda: 0)
    try:
        j.take("e0", se)
        verdict = ("refused at %s: %s" % (j.stop_step, j.stopped.split("refused: ", 1)[1])) if j.stopped else "accepted"
    except Exception as e:                                       # noqa: BLE001
        verdict = "crash: %r" % e
    return verdict, log


def entry0_judged(W, comp):
    cases = OrderedDict()
    for name, se in spoiled(W.g).items():
        s, slog = at_start(W, se)
        j, jlog = at_joiner(W, comp, se)
        cases[name] = OrderedDict([("bytes", se.encode().hex()), ("at a start", s), ("start's log", slog),
                                   ("at a joiner's first entry", j), ("joiner's log", jlog)])
    want = OrderedDict([("(a) CV1's entry 0", ("accepted", "accepted"))] +
                       [(k, tuple("refused at %s: %s" % x for x in w)) for k, w in SPOILS.items()])
    got = OrderedDict((k, (v["at a start"], v["at a joiner's first entry"])) for k, v in cases.items())
    for k, w in want.items():
        assert got[k] == w, (k, got[k], w)
    return OrderedDict([
        ("record", "node-entry0"), ("rows", "CN169 (control draft 101, §2.4 \"Entry 0\"); job 90"),
        ("what", "CV1's entry 0 and seven copies, each judged at a node's start, as the entry 0 it has stored (E2 to E6: "
                 "a start from disk has no other id to hold it to), and at a joiner's first entry, whose join line names "
                 "CV1's network_id (E1 to E6). (b) to (f) leave the body untouched; (g) changes the state (routine_need 2 "
                 "to 1, still well formed) with state_hash made right; (h) is (b) with (g)'s body"),
        ("required", OrderedDict((k, list(w)) for k, w in want.items())),
        ("order of the checks", ["E1 the id against the join line's network_id (a joiner only)",
                                 "E2 the body: decodes, zeros, epoch 0, a birth, a well-formed state, gen 1, state_hash",
                                 "E3 one approval per token key, in key_index order, no other", "E4 they verify",
                                 "E5 no device signature", "E6 a co-signature (cosign_key 1) under the active signer key"]),
        ("cases", cases),
    ])


def main(out_dir, W=None, comp=None):
    if W is None:
        from .join import World, honest_run
        from .tier1 import Gen
        here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        g = Gen(os.path.join(here, "cases", "control"))
        W = World(g, g.run())
        comp = honest_run(W)[4]
    rec = entry0_judged(W, comp)
    with open(os.path.join(out_dir, "node-entry0.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return [(k, v["at a start"]) for k, v in rec["cases"].items()]
