"""Control group A (spec/k5p-control-v1.md draft 92): the rows job 78's audit found unexercised or exercised in part, as
records on real bytes: the signature edge cases (§1), the counts and binding counters (§2.3, §2.4), §2.4's order and an
entry before its parent (CN26, CN117, CN118), malformed states (§3.2, §3.3), the signer's re-root
and invite conditions (CN93, CN52, CN119, §9.1), a signer whose key a re-root drops (§5.2), a notice across a held
re-root (CN36), a pass's catch-up (CN56) and its end (CN121). The world is part KC's (noderecs3.world: CV2's e0 and e1,
then the second hub; members alpha (admin), bravo, charlie and the signer's machine). Each rule is a method of its own,
so a test can put a mutation in place of each."""

from ..wire import rep
from .. import stated as ST
import ipaddress
import hashlib
from collections import OrderedDict

from . import entry as E
from . import noderecs3 as N3
from . import objects as O
from .keys import Hybrid, Token, hybrid_verify, token_digest, token_verify
from .machine import Machine
from .signer import StandbyMedium
from .state import Malformed, Rejected, apply_change, check_well_formed, decode_state, encode_leases
from .tier1 import sign_entry
from ..primitives import p256

H = bytes.hex
TOP = 1000
_G = []


def gen():
    if not _G:
        _G.append(N3._gen()[0])
    return _G[0]


def world():
    g = gen()
    W, chain, st, pids = N3.world(g)
    p0_se, p0_st = W.entries[W.p0]
    return g, W, chain, st, pids, p0_se, p0_st


def rec(rid, rows, inp, required, **observed):
    return OrderedDict([("id", rid), ("rows", rows), ("input", inp), ("required", required)] + list(observed.items()))


def ordinary(W, prev_se, prev_st, ct, change, toks, epoch_add=1):
    new = apply_change(prev_st, ct, change)
    body = E.Body(W.network_id, prev_se.body.epoch + epoch_add, E.entry_id(prev_se.body.encode()), ct, change, new.hash())
    se, _ = sign_entry(W.w, prev_st, body, toks)
    return E.SignedEntry.decode(se.encode()), new


def lease_change(prev_st, n):
    leases = list(prev_st.leases)
    leases[3] = 600 + n
    return encode_leases(leases)


def reroot(W, prev_se, prev_st, state, toks, base_epoch, epoch, time=1200, cosigner="signer_active", vetoes=()):
    rr = E.Reroot(0, time, base_epoch, state, vetoes)
    body = E.Body(W.network_id, epoch, E.entry_id(prev_se.body.encode()), E.REROOT, rr.encode(), state.hash())
    se, _ = sign_entry(W.w, prev_st, body, toks, cosigner=cosigner)
    return E.SignedEntry.decode(se.encode())


def machine(W, chain, st, pids, log, name="charlie"):
    names = {v: k for k, v in pids.items()}
    m = Machine(name, W.network_id, chain, st, W.g.state0, TOP, names, log)
    m.my_pid = pids[name]
    return m


def verdict(fn):
    try:
        return "accepted", fn()
    except (Rejected, Malformed) as e:
        return "refused: %s" % e, None


def eid(se):
    return E.entry_id(se.body.encode())


# ------------------------------------------------------------------------------------------------- §1: signatures
def der(sig):
    """The DER form of an ECDSA signature (what §1 refuses)."""
    def integer(b):
        b = b.lstrip(b"\0") or b"\0"
        if b[0] & 0x80:
            b = b"\0" + b
        return bytes([2, len(b)]) + b
    body = integer(sig[:32]) + integer(sig[32:])
    return bytes([0x30, len(body)]) + body


def c1_signature_edges():
    g, W, chain, st, pids, p0_se, p0_st = world()
    tc = W.w.tokens["tokC"]
    assert tc.alg == 2 and tc.record in st.admin
    # the entry: a lease change at p0 approved by tokA and the P-256 tokC; every signature below is over its approval
    # digest (§2.2): SHA-256("k5r approve" ‖ entry_body)
    se, _new = ordinary(W, p0_se, p0_st, 0x07, lease_change(p0_st, 1), ["tokA", "tokC"])
    body = se.body.encode()
    d = E.approval_digest(body, 0x07)
    assert d == token_digest(b"k5r approve", body) == hashlib.sha256(b"k5r approve" + body).digest()
    idx_c = p0_st.key_index(tc.record)
    low = next(x for i, x in se.approvals if i == idx_c)
    assert low == tc.sign_digest(d)
    r, s = int.from_bytes(low[:32], "big"), int.from_bytes(low[32:], "big")
    assert 0 < s <= p256.n // 2
    high = low[:32] + (p256.n - s).to_bytes(32, "big")
    cases = OrderedDict([("low s (as signed)", low), ("high s (n - s: the same signature mathematically)", high),
                         ("DER (the same r and s)", der(low)), ("r = 0", bytes(32) + low[32:]), ("s = 0", low[:32] + bytes(32)),
                         ("s = n", low[:32] + p256.n.to_bytes(32, "big"))])
    out = OrderedDict((k, token_verify(tc.record, d, v)) for k, v in cases.items())
    assert list(out.values()) == [True, False, False, False, False, False], out

    def with_sig(sig):
        apps = [(i, (sig if i == idx_c else x)) for i, x in se.approvals]
        se2 = E.SignedEntry(se.body, apps, None, 1, None)
        msg = E.cosign_message(body, se2.approvals_bytes(), len(apps), None)
        se2.cosign = W.w.hybrids["signer_active"].sign(b"k5r cosign", msg)
        return E.SignedEntry.decode(se2.encode())
    e_lo, e_hi = with_sig(low), with_sig(high)
    v_lo, _ = verdict(lambda: E.accept_ordinary(p0_st, eid(p0_se), p0_se.body.epoch, W.network_id, e_lo))
    v_hi, _ = verdict(lambda: E.accept_ordinary(p0_st, eid(p0_se), p0_se.body.epoch, W.network_id, e_hi))
    assert v_lo == "accepted" and v_hi.startswith("refused: a token signature"), (v_lo, v_hi)
    return rec("C1.1-C1.5", ["C1.1 (§1: a P-256 signature is r ‖ s, s in the lower half; no other encoding, DER included)",
                             "C1.5 (§1: a verifier refuses a signature whose s is in the upper half)"],
               "a lease change (0x07) at p0 approved by tokA and the P-256 token tokC (scalar 23...). tokC's approval "
               "signature over the entry's approval digest; the same signature with s replaced by n - s; in DER; with r = 0, "
               "s = 0, s = n. Then the entry once with tokC's low-s approval and once with its high-s twin (co-signed afresh "
               "each time)",
               "only the low-s 64-byte form verifies; the entry with the high-s approval is refused at §2.4 step 2, the "
               "other accepted",
               digest=H(d),
               digest_made_as="SHA-256(\"k5r approve\" ‖ entry_body): the approval digest of entry_body (§1, §2.2; "
                              "change 0x07 is not a re-root, so the label is \"k5r approve\"); every token-level case and "
                              "both entries are over it",
               tokC_key_record=H(tc.record),
               tokC_key_record_form="the 34-byte key record as the admin list holds it: alg 2 (P-256), then the 33-byte "
                                    "compressed point (§1)",
               tokC_key_index=idx_c,
               token_level=OrderedDict((k, OrderedDict([("signature", H(v)), ("verifies", out[k])])) for k, v in cases.items()),
               entry_low_s=v_lo, entry_high_s=v_hi, entry_body=H(body),
               signed_entry_low_s=H(e_lo.encode()), signed_entry_high_s=H(e_hi.encode()))


def c1_2_hybrid_halves():
    g, W, chain, st, pids, p0_se, p0_st = world()
    s1 = W.w.hybrids["signer_active"]
    obj, obj2 = b"an object", b"another object"
    good = s1.sign(b"k5r cosign", obj)
    other = s1.sign(b"k5r cosign", obj2)
    bad_ml = good[:64] + other[64:]
    bad_ed = other[:64] + good[64:]
    sigs = OrderedDict([("both halves over the object", good), ("Ed25519 good, ML-DSA over another object", bad_ml),
                        ("ML-DSA good, Ed25519 over another object", bad_ed)])
    out = OrderedDict((k, hybrid_verify(s1.public, b"k5r cosign", obj, v)) for k, v in sigs.items())
    assert list(out.values()) == [True, False, False], out
    se, _new = ordinary(W, p0_se, p0_st, 0x07, lease_change(p0_st, 2), ["tokA", "tokB"])
    msg = E.cosign_message(se.body.encode(), se.approvals_bytes(), len(se.approvals), None)
    full = s1.sign(b"k5r cosign", msg)
    full_x = s1.sign(b"k5r cosign", msg + b"x")
    entries, entry_bytes = OrderedDict(), OrderedDict()
    for label, sig in (("co-signature whole", full), ("its ML-DSA half from another message", full[:64] + full_x[64:]),
                       ("its Ed25519 half from another message", full_x[:64] + full[64:])):
        se2 = E.SignedEntry.decode(E.SignedEntry(se.body, se.approvals, None, 1, sig).encode())
        entries[label] = verdict(lambda: E.accept_ordinary(p0_st, eid(p0_se), p0_se.body.epoch, W.network_id, se2))[0]
        entry_bytes[label] = OrderedDict([("verdict", entries[label]), ("co-signature", H(sig)),
                                          ("signed_entry", H(se2.encode()))])
    hb = O.heartbeat(s1, W.network_id, p0_st.signer_gen, 2000, p0_se.body.epoch, eid(p0_se))
    hb2 = O.heartbeat(s1, W.network_id, 1, 2001, 1, eid(p0_se))
    u = hb[:86]
    hbs = OrderedDict([("whole", hb), ("ML-DSA half of another heartbeat", u + hb[86:150] + hb2[150:]),
                       ("Ed25519 half of another heartbeat", u + hb2[86:150] + hb[150:])])
    hb_out = OrderedDict((k, O.heartbeat_check(v, W.network_id, p0_st.signer_gen, p0_st.active) is not None) for k, v in hbs.items())
    assert list(entries.values())[0] == "accepted" and all(v.startswith("refused: co-signature") for v in list(entries.values())[1:]), entries
    assert list(hb_out.values()) == [True, False, False], hb_out
    assert s1.public == p0_st.active
    what = ("a hybrid signature is Ed25519's 64 bytes then ML-DSA-65's 3,309, each over label ‖ object (§1; ML-DSA with "
            "an empty context and rnd = 32 zero bytes); verified under the 1,984-byte public key ed[32] ‖ mldsa[1952]")
    return rec("C1.2", ["C1.2 (§1: signer and device keys are hybrid; both signatures MUST verify)"],
               "the active signer key s1's hybrid signature over an object, then with its ML-DSA half or its Ed25519 half "
               "taken from a signature over another object; the same for an entry's co-signature (a lease change at p0) and "
               "for a heartbeat",
               "only the signature whose two halves both verify is taken: the entry is refused at §2.4 step 2 and the "
               "heartbeat at §6.2 step 2 with either half bad",
               signature=out, entry=entries, heartbeat=hb_out,
               hybrid_form=what,
               signer_public_key=H(s1.public),
               signature_level=OrderedDict([
                   ("signed", OrderedDict([("label", "k5r cosign"), ("object", H(obj)), ("another object", H(obj2)),
                                           ("each half signs", "\"k5r cosign\" ‖ object (both halves of the good one); a "
                                                               "bad case's foreign half signs \"k5r cosign\" ‖ another "
                                                               "object")])),
                   ("signatures", OrderedDict((k, OrderedDict([("bytes", H(v)), ("verifies over the object", out[k])]))
                                              for k, v in sigs.items()))]),
               entry_level=OrderedDict([
                   ("entry_body", H(se.body.encode())),
                   ("cosigned message", "\"k5r cosign\" ‖ the message below (§2.2: body ‖ n_approvals ‖ approvals ‖ "
                                        "device_sig_present ‖ device_sig); a foreign half signs \"k5r cosign\" ‖ that "
                                        "message ‖ 0x78"),
                   ("message", H(msg)), ("entries", entry_bytes)]),
               heartbeat_level=OrderedDict([
                   ("each half signs", "\"k5r heartbeat\" ‖ the heartbeat's first 86 bytes (§6.1); a foreign half is "
                                       "the other heartbeat's, over its own 86 bytes"),
                   ("other heartbeat", H(hb2)),
                   ("heartbeats", OrderedDict((k, OrderedDict([("bytes", H(v)), ("taken", hb_out[k])]))
                                              for k, v in hbs.items()))]))


# ------------------------------------------------------------------------------------------------- §2.3, §2.4
def c2_17_counts_from_the_parent():
    g, W, chain, st, pids, p0_se, p0_st = world()
    hub2 = p0_st.hubs[1].peer_id
    need = E.required_tokens(p0_st, 0x02, hub2)
    new = apply_change(p0_st, 0x02, hub2)
    body = E.Body(W.network_id, p0_se.body.epoch + 1, eid(p0_se), 0x02, hub2, new.hash())
    se1, _ = sign_entry(W.w, p0_st, body, ["tokA"])
    v1, _ = verdict(lambda: E.accept_ordinary(p0_st, eid(p0_se), p0_se.body.epoch, W.network_id, E.SignedEntry.decode(se1.encode())))
    se2, _ = sign_entry(W.w, p0_st, body, ["tokA", "tokB"])
    v2, _ = verdict(lambda: E.accept_ordinary(p0_st, eid(p0_se), p0_se.body.epoch, W.network_id, E.SignedEntry.decode(se2.encode())))
    # R from the parent across a re-root: R1 sets routine_need 1; a one-token lease change after it is accepted
    log = []
    m = machine(W, chain, st, pids, log)
    s1 = p0_st.copy()
    s1.routine_need = 1
    s1.normalise()
    r1 = reroot(W, p0_se, p0_st, s1, ["tokA", "tokB"], 0, (1 << 40) + 7)
    m.give_entry(r1.encode(), "R1")
    lc, _ = ordinary(W, r1, s1, 0x07, lease_change(s1, 3), ["tokA"])
    m.give_entry(lc.encode(), "one-token lease change")
    assert need == 2 and v1.startswith("refused: 1 approvals where exactly 2") and v2 == "accepted", (need, v1, v2)
    assert m.head_id == eid(lc) and m.reroot_name == "R1", log
    return rec("C2.17", ["C2.17 (§2.3: every count, and R and D themselves, are taken from the state at the parent, never the "
                         "state the entry creates)"],
               "at p0 (remove_need 1): a removal (0x02) of the hub h2, approved by tokA alone, then by tokA and tokB. Then a "
               "two-token re-root R1 on p0 that sets routine_need from 2 to 1, and after it a lease change (0x07) approved by "
               "tokA alone",
               "the removal of h2 needs two tokens, counted at the parent where h2 is a hub (the state it creates no longer "
               "holds it): the one-token one is refused, the two-token one accepted; the one-token lease change after R1 is "
               "accepted (R from R1's state, its parent)",
               tokens_needed_for_h2=need, one_token_removal=v1, two_token_removal=v2, machine_log=log)


def binding_body(W, prev_se, prev_st, pid, counter, dev):
    old = prev_st.machine(pid)
    from .state import le
    ch = pid + le(counter, 8) + old.S + old.ekS + bytes([old.suites])
    try:
        new = apply_change(prev_st, 0x03, ch)
        h = new.hash()
    except (Rejected, Malformed):
        h = bytes(32)
    body = E.Body(W.network_id, prev_se.body.epoch + 1, eid(prev_se), 0x03, ch, h)
    bb = body.encode()
    dsig = dev.sign(b"k5r device", bb)
    se = E.SignedEntry(body, [], dsig, 1, None)
    msg = E.cosign_message(bb, b"", 0, dsig)
    se.cosign = W.w.hybrids["signer_active"].sign(b"k5r cosign", msg)
    return E.SignedEntry.decode(se.encode())


def c2_24_binding_counter():
    g, W, chain, st, pids, p0_se, p0_st = world()
    bravo = pids["bravo"]
    cur = p0_st.machine(bravo).counter
    out = OrderedDict()
    for label, c in (("counter + 1", cur + 1), ("the current counter", cur), ("counter + 2", cur + 2)):
        se = binding_body(W, p0_se, p0_st, bravo, c, W.w.hybrids["dev_bravo"])
        out[label] = verdict(lambda: E.accept_ordinary(p0_st, eid(p0_se), p0_se.body.epoch, W.network_id, se))[0]
    assert out["counter + 1"] == "accepted" and all(v.startswith("refused") for k, v in out.items() if k != "counter + 1"), out
    return rec("C2.24", ["C2.24 (§2.4 step 4: a binding's counter is exactly the record's current counter + 1)"],
               "at p0, bindings (0x03) of bravo (counter %d) signed by its device key and co-signed: at counter %d, %d and %d"
               % (cur, cur + 1, cur, cur + 2),
               "the one at the current counter + 1 is accepted; the others are refused", bindings=out)


class Crash(Exception):
    pass


def cn26_crash():
    g, W, chain, st, pids, p0_se, p0_st = world()
    log = []
    m = machine(W, chain, st, pids, log)
    bravo = pids["bravo"]
    se, _new = ordinary(W, p0_se, p0_st, 0x02, bravo, ["tokA"])

    def crash(pids_):
        raise Crash("between saving and erasing")
    m.erase_removed = crash
    crashed = False
    try:
        m.give_entry(se.encode(), "remove bravo")
    except Crash:
        crashed = True
    m.crash_restart()
    assert crashed and not m.admitted(bravo) and m.head_id == eid(se), (crashed, m.admitted(bravo))
    return rec("CN26", ["C2.25 (§2.4: the entry and the new head are saved to disk, then the removed machines' sessions are "
                        "erased, in that order)", "CN26"],
               "charlie at p0 accepts a removal of bravo (0x02, tokA; remove_need 1); it crashes between saving the entry "
               "and erasing bravo's sessions, and restarts from its disk",
               "after the restart the head is the removal and bravo is not admitted",
               crashed_between_save_and_erase=crashed, head_after_restart=H(m.head_id), bravo_admitted=m.admitted(bravo),
               log=log)


def cn117_cn118_orders():
    g, W, chain, st, pids, p0_se, p0_st = world()
    P, Pst = ordinary(W, p0_se, p0_st, 0x07, lease_change(p0_st, 10), ["tokA", "tokB"])
    Ent, _ = ordinary(W, P, Pst, 0x07, lease_change(Pst, 11), ["tokA", "tokB"])
    X, _ = ordinary(W, P, Pst, 0x02, pids["bravo"], ["tokA"], epoch_add=2)        # another epoch: a proof's half
    runs = OrderedDict()
    for order in (("X", "E", "P"), ("P", "E", "X"), ("P", "X", "E")):
        log = []
        m = machine(W, chain, st, pids, log)
        m.holds_orphans = True
        for n in order:
            m.give_entry({"P": P, "E": Ent, "X": X}[n].encode(), n)
        runs[", ".join(order)] = (m.head_id == eid(Ent), m.frozen, m.admitted(pids["bravo"]), log)
    for k, (head_e, frozen, bravo_in, lg) in runs.items():
        assert head_e and frozen and bravo_in, (k, lg)
    E1, _ = ordinary(W, P, Pst, 0x07, lease_change(Pst, 12), ["tokA", "tokB"])
    E2, _ = ordinary(W, P, Pst, 0x02, pids["charlie"], ["tokA"])                  # each passes every step
    log2 = []
    m2 = machine(W, chain, st, pids, log2, name="alpha")
    m2.holds_orphans = True
    for n, x in (("E1", E1), ("E2", E2), ("P", P)):
        m2.give_entry(x.encode(), n)
    log3 = []
    m3 = machine(W, chain, st, pids, log3, name="alpha")
    for n, x in (("P", P), ("E1", E1), ("E2", E2)):
        m3.give_entry(x.encode(), n)
    assert m2.head_id == eid(P) and m2.frozen and not m2.admitted(pids["charlie"]), log2
    assert m3.head_id == eid(E1) and m3.frozen and not m3.admitted(pids["charlie"]), log3
    return rec("CN117-CN118", ["C2.26 (§2.4 'What is not accepted': an entry that passes steps 2 to 4 and fails only the "
                               "epoch rule is kept, however it arrives, also already held when its parent arrives)",
                               "CN117", "CN118"],
               "P, a lease change at p0; E, its true next entry (another lease change); X, a removal of bravo on P with epoch "
               "P + 2 (it passes steps 2 to 4). Given to three machines in the orders X, E, P; P, E, X; P, X, E. Then E1 and "
               "E2 on P, each passing every step (a lease change, and a removal of charlie), given before P to one machine "
               "and after P, one after the other, to another",
               "each of the three ends with head E, frozen at P, and bravo still admitted (X is a half, not a valid entry); "
               "E1 and E2 before P: when P is accepted the machine freezes with its head at P and accepts neither, and "
               "charlie is out; one after the other: E1 is accepted, E2 freezes it, charlie is out",
               orders=OrderedDict((k, OrderedDict([("head is E", a), ("frozen", b), ("bravo admitted", c), ("log", d)]))
                                  for k, (a, b, c, d) in runs.items()),
               two_before_P=OrderedDict([("head", "P"), ("frozen", m2.frozen), ("charlie admitted", m2.admitted(pids["charlie"])), ("log", log2)]),
               one_after_the_other=OrderedDict([("head", "E1"), ("frozen", m3.frozen), ("charlie admitted", m3.admitted(pids["charlie"])), ("log", log3)]))


# ------------------------------------------------------------------------------------------------- §4.3: a re-root's veto list
def reroot_raw(W, prev_se, prev_st, state, pairs, epoch, n=None):
    """A two-token re-root whose change carries `pairs` exactly as given (count n, default their number)."""
    from .state import le
    ch = (bytes([0]) + le(1200, 8) + le(0, 8) + bytes([len(pairs) if n is None else n])
          + b"".join(v + by for v, by in pairs) + state.encode())
    body = E.Body(W.network_id, epoch, eid(prev_se), E.REROOT, ch, state.hash())
    se, _ = sign_entry(W.w, prev_st, body, ["tokA", "tokB"])
    return E.SignedEntry.decode(se.encode())


def cn114_veto_lists():
    g, W, chain, st, pids, p0_se, p0_st = world()
    A, B, C = (W.w.tokens[t].record for t in ("tokA", "tokB", "tokC"))
    D = W.w.tokens["tokD"].record
    rk = Token(3, ST.state("rk's secret (32 bytes)", rep(0x3A, 32))).record
    plain = p0_st.copy()
    plain.normalise()
    with_rk = p0_st.copy()
    with_rk.admin = sorted(with_rk.admin + [rk])
    with_rk.hold_with_recovery = 86400
    with_rk.normalise()
    assert C > A
    variants = OrderedDict([
        ("7 pairs", (plain, [(A, B)] * 7)),
        ("two pairs for one vetoed", (plain, [(A, B), (A, C)])),
        ("pairs out of order", (plain, [(C, A), (A, B)])),
        ("by the recovery key", (with_rk, [(A, rk)])),
        ("by equal to vetoed", (plain, [(A, A)])),
        ("a key not in the re-root's own admin list", (plain, [(D, A)])),
    ])
    out = OrderedDict()
    for i, (label, (state, pairs)) in enumerate(variants.items()):
        log = []
        m = machine(W, chain, st, pids, log)
        m.conflict_alarms = True
        m.give_entry(reroot_raw(W, p0_se, p0_st, state, pairs, (1 << 40) + 40 + i).encode(), label)
        out[label] = (m.head_id == eid(p0_se) and m.state is st, [why for _i, _w, why in m.why], list(log))
    log = []
    m = machine(W, chain, st, pids, log)
    good = reroot_raw(W, p0_se, p0_st, plain, [(A, B)], (1 << 40) + 49)
    m.give_entry(good.encode(), "one well-formed pair")
    assert all(unchanged and any("veto list" in w for w in whys) for unchanged, whys, _l in out.values()), out
    # control draft 94 (§4.3 L294): refused for its state, each raises the re-root conflict alarm, once
    assert all(lg[-1] == "> ALARM charlie conflict " + k and sum(1 for l in lg if l.startswith("> ALARM")) == 1
               for k, (_u, _w, lg) in out.items()), out
    assert m.head_id == eid(good) and not any(l.startswith("> ALARM") for l in log), log
    return rec("CN114", ["C4.15 (§4.3: a re-root's veto list: 0 to 6 pairs, in strictly ascending order of vetoed, each by a token "
                         "of the re-root's own admin list, not the vetoed key)", "CN114"],
               "two-token re-roots at p0 (tokA and tokB, co-signed by s1) whose veto list is malformed, one variant each: "
               "seven pairs; two pairs for one vetoed; pairs out of order; by the recovery key (in a state that lists it); by "
               "equal to vetoed; a key not in the re-root's own admin list (tokD). Then one with a single well-formed pair "
               "(tokA vetoed by tokB)",
               "each malformed one is refused, the head and the state do not change, and it raises the re-root conflict "
               "alarm (§4.3 L294, control draft 94: a re-root refused for its state at step 4); the well-formed one is "
               "applied, with no alarm",
               variants=OrderedDict((k, OrderedDict([("head and state unchanged", u), ("refused because", w), ("log", lg)]))
                                    for k, (u, w, lg) in out.items()),
               well_formed_pair="applied", well_formed_log=log)


# ------------------------------------------------------------------------------------------------- §3: malformed states
def c3_malformed_states():
    g, W, chain, st, pids, p0_se, p0_st = world()
    toks = [Token(1, ST.state("token %d's secret (32 bytes)" % (i + 1), rep(0x51 + i, 32))) for i in range(6)]
    alpha = p0_st.member(pids["alpha"])
    net4 = ipaddress.ip_network((bytes(p0_st.v4_net), p0_st.v4_len))

    def variant(fn):
        s = p0_st.copy()
        fn(s)
        return s
    variants = OrderedDict([
        ("n_admin 1", lambda s: setattr(s, "admin", s.admin[:1])),
        ("n_admin 7", lambda s: setattr(s, "admin", sorted(s.admin + [t.record for t in toks[:4]]))),
        ("admin keys out of order", lambda s: setattr(s, "admin", list(reversed(sorted(s.admin))))),
        ("a recovery hold with no recovery key", lambda s: setattr(s, "hold_with_recovery", 86400)),
        ("two tokens and no held form", lambda s: (setattr(s, "admin", sorted(s.admin)[:2]), setattr(s, "hold_one", 0))),
        ("no standby", lambda s: setattr(s, "standby_present", 0)),
        ("the standby is the active key", lambda s: setattr(s, "standby", s.active)),
        ("a member's v4 is the network address", lambda s: s.members.__setitem__(s.members.index(s.member(pids["alpha"])),
                                                                                    alpha.clone(v4=net4.network_address.packed))),
        ("a member's v4 is the broadcast address", lambda s: s.members.__setitem__(s.members.index(s.member(pids["alpha"])),
                                                                                      alpha.clone(v4=net4.broadcast_address.packed))),
        ("a member's v6 outside the prefix", lambda s: s.members.__setitem__(s.members.index(s.member(pids["alpha"])),
                                                                                alpha.clone(v6=ipaddress.IPv6Address("2001:2:1:a::1").packed))),
        ("a member's v6 with a zero interface id", lambda s: s.members.__setitem__(s.members.index(s.member(pids["alpha"])),
                                                                                      alpha.clone(v6=alpha.v6[:8] + bytes(8)))),
    ])
    out = OrderedDict()
    for k, fn in variants.items():
        s = variant(fn)
        try:
            check_well_formed(s)
            out[k] = "taken"
        except Malformed as e:
            out[k] = "malformed: %s" % e
    assert all(v.startswith("malformed") for v in out.values()), out
    # in context: a two-token re-root whose state has no standby
    log = []
    m = machine(W, chain, st, pids, log)
    m.conflict_alarms = True
    bad = variant(variants["no standby"])
    m.give_entry(reroot(W, p0_se, p0_st, bad, ["tokA", "tokB"], 0, (1 << 40) + 1).encode(), "a re-root with no standby")
    assert m.head_id == eid(p0_se) and any("no standby" in l for l in log), log
    # control draft 94 (§4.3 L294): refused for its state at step 4, it raises the re-root conflict alarm
    assert log[-1] == "> ALARM charlie conflict a re-root with no standby", log
    return rec("C3-states", ["C3.3 (§3.2: 2 to 6 admin keys, ascending)", "C3.5 (recovery holds 0 without a recovery key)",
                             "C3.6 (fewer than three tokens: at least one held form)", "C3.8 (a standby, not the active key)", "C3.9 (§3.3: v4 not the "
                             "network or broadcast address; v6 inside the prefix, a non-zero interface id)"],
               "p0's state with one fault each (eleven variants); a two-token re-root at p0 whose state has no standby, given "
               "to charlie",
               "each variant is malformed; the re-root with no standby is refused, the head does not move, and it raises "
               "the re-root conflict alarm (§4.3 L294, control draft 94)",
               variants=out, reroot_with_no_standby=list(log))


# ------------------------------------------------------------------------------------------------- the signer
def submit_code(S, name, se, via="net"):
    k = len(S.codes)
    S.submit(name, E.SignedEntry.decode(se.encode()), via)
    return S.codes[-1][1] if len(S.codes) > k else 0


def running_signer(W, chain, st):
    S = N3.new_signer(W, chain, st, 1000, [])
    N3.running(S)
    return S


def cn119_lifted():
    """The id gets into the signer's state as it would in a real network: a reinstate (0x08, tokA and tokB) on p0,
    submitted to the signer and co-signed, so its head is that entry and its state there lists the id; both re-roots
    stand on it (prev = the reinstate), base_epoch 0 (the signer has no re-root)."""
    g, W, chain, st, pids, p0_se, p0_st = world()
    S = running_signer(W, chain, st)
    nid = ST.state("the reinstated peer_id (8 bytes)", rep(0x7C, 8))
    lift_se, lift_st = ordinary(W, p0_se, p0_st, 0x08, bytes([1]) + nid, ["tokA", "tokB"])
    c0 = submit_code(S, "the reinstate", lift_se)
    assert c0 == 0 and S.head == (lift_se.body.epoch, eid(lift_se)) and S.state.lifted == [nid], (c0, S.head, S.state.lifted)
    without = lift_st.copy()
    without.lifted = []
    with_ = lift_st.copy()
    for s in (without, with_):
        s.normalise()
    assert with_.lifted == [nid]
    r_without = reroot(W, lift_se, lift_st, without, ["tokA", "tokB"], 0, (1 << 40) + 3)
    r_with = reroot(W, lift_se, lift_st, with_, ["tokA", "tokB"], 0, (1 << 40) + 4)
    c1 = submit_code(S, "without the id", r_without)
    c2 = submit_code(S, "with the id", r_with)
    assert c1 == 3 and c2 == 0, (c1, c2)
    return rec("CN119", ["C3.21 (§3.6 'Across a re-root': a re-root's state carries over every id lifted since the base)", "CN119"],
               "the signer at p0 (epoch %d) is given a reinstate (0x08, tokA and tokB) on p0 listing the notice id 7c...: "
               "the entry at epoch %d, which it co-signs, so its head is that entry and the lifted list of its state "
               "there is [7c...]. Then two two-token re-roots (tokA, tokB) whose prev is the reinstate, base_epoch 0: "
               "one whose state leaves the id out, the same re-root with the id in its state"
               % (p0_se.body.epoch, lift_se.body.epoch),
               "the reinstate co-signed (0); the first re-root refused, SUBMIT_RESULT 3; the second co-signed (0)",
               reinstate_entry=eid(lift_se).hex(), reinstate_epoch=lift_se.body.epoch, reinstate=c0,
               signers_lifted_list_at_its_head=[x.hex() for x in S.state_at[eid(lift_se)].lifted],
               reroots_prev=eid(lift_se).hex(), without_the_id=c1, with_the_id=c2)


def cn93_cn52_signer_reroots():
    g, W, chain, st, pids, p0_se, p0_st = world()
    S = running_signer(W, chain, st)
    s = p0_st.copy()
    s.normalise()
    odd = reroot(W, p0_se, p0_st, s, ["tokA", "tokB"], 5, (1 << 40) + 5)            # base_epoch 5, not the signer's 0
    code = submit_code(S, "base_epoch 5", odd)
    log = []
    m = machine(W, chain, st, pids, log)
    m.give_entry(odd.encode(), "the same, co-signed by s1 outside the signer")
    applied = m.reroot_name is not None
    n5, _ = O.notice([W.w.tokens["tokA"]], W.network_id, ST.state("the notice stamped 5's notice_id (8 bytes)", rep(0x55, 8)), pids["bravo"], 5)
    n0, _ = O.notice([W.w.tokens["tokA"]], W.network_id, ST.state("the notice stamped 1's notice_id (8 bytes)", rep(0x50, 8)), pids["alpha"], 1)
    m.give_notice(n5, "hub", "notice stamped 5")
    m.give_notice(n0, "hub", "notice stamped 1")
    acted5, acted0 = not m.admitted(pids["bravo"]), not m.admitted(pids["alpha"])
    # CN52: the standby medium, asked twice for one prev
    sb = StandbyMedium(W.w.hybrids["signer_standby"])
    sw = p0_st.copy()
    sw.active, sw.standby, sw.signer_gen = W.w.hybrids["signer_standby"].public, Hybrid(ST.state("the switch's new standby key's seed (32 bytes)", rep(0x45, 32))).public, sw.signer_gen + 1
    sw.normalise()
    sw2 = sw.copy()
    sw2.leases = list(sw2.leases)
    sw2.leases[3] = 777
    a = reroot(W, p0_se, p0_st, sw, ["tokA", "tokB"], 0, (1 << 40) + 6, cosigner="signer_standby")
    b = reroot(W, p0_se, p0_st, sw2, ["tokA", "tokB"], 0, (1 << 40) + 8, cosigner="signer_standby")
    first, second, again = sb.cosign(a), sb.cosign(b), sb.cosign(a)
    assert code == 3 and applied and acted5 and not acted0, (code, applied, acted5, acted0, log)
    assert first is not None and second is None and again == first
    return rec("CN93-CN52", ["C4.37 (§4.3: the signer co-signs a re-root only on its own head, with its base_epoch the epoch of its "
                             "own last re-root; the standby key is bound the same way)", "CN93", "CN52"],
               "a two-token re-root at p0 naming base_epoch 5 (the signer's last re-root is entry 0: 0) submitted to the "
               "signer; the same entry co-signed by s1 outside the signer (a compromised key), given to charlie, then two "
               "notices against bravo stamped 5 and against alpha stamped 1. The standby medium asked to co-sign a switch at "
               "p0, then a second, different switch at p0, then the first again",
               "the signer refuses it (SUBMIT_RESULT 3); charlie applies it, and judges notices by the value it names: the "
               "notice stamped 5 is acted on, the one stamped 1 refused; the standby medium refuses the second re-root for "
               "that prev and co-signs the first again (the same bytes)",
               signer_code=code, charlie_applied=applied, notice_stamped_5_acted_on=acted5, notice_stamped_1_acted_on=acted0,
               standby=OrderedDict([("first", "co-signed"), ("second, same prev", "refused"), ("first again", "the same co-signature")]),
               log=log)


def inv234(W, st, tok, issuer, name, v4, v6, epoch, network_id=None, nonce=None):
    from .state import encode_name
    nonce = ST.state("an invite's nonce (16 bytes)", rep(0x6E, 16)) if nonce is None else nonce
    h = O.invite_head(network_id or W.network_id, ST.state("an invite's invite_id (8 bytes)", rep(0x1A, 8)),
                      ST.state("an invite's psk_commit (32 bytes)", rep(0x1C, 32)), encode_name(name), 4,
                      ipaddress.IPv4Address(v4).packed, ipaddress.IPv6Address(v6).packed, 600, epoch, nonce, issuer)
    d = token_digest(b"k5r invite", h)
    return h + bytes([st.key_index(tok.record)]) + tok.sign_digest(d)


def c9_2_invite_conditions():
    g, W, chain, st, pids, p0_se, p0_st = world()
    S = running_signer(W, chain, st)
    alpha = p0_st.member(pids["alpha"])
    ta = W.w.tokens["tokA"]
    ep = S.head[0]
    good = dict(issuer=pids["alpha"], name="delta", v4="198.18.0.50", v6="2001:2:0:50::1", epoch=ep)
    cases = OrderedDict([
        ("good", inv234(W, p0_st, ta, **good)),
        ("another network", inv234(W, p0_st, ta, network_id=ST.state("another network's network_id (32 bytes)", rep(0x99, 32)), **good)),
        ("an approval that does not verify", None),
        ("issuer bravo (role 2)", inv234(W, p0_st, ta, **dict(good, issuer=pids["bravo"]))),
        ("name alpha's", inv234(W, p0_st, ta, **dict(good, name="alpha"))),
        ("v4 alpha's", inv234(W, p0_st, ta, **dict(good, v4=str(ipaddress.IPv4Address(alpha.v4))))),
        ("v6 in alpha's /64", inv234(W, p0_st, ta, **dict(good, v6=str(ipaddress.IPv6Address(alpha.v6[:8] + bytes(7) + b"\x09"))))),
        ("epoch above the signer's head", inv234(W, p0_st, ta, **dict(good, epoch=ep + 1))),
    ])
    g_ = cases["good"]
    cases["an approval that does not verify"] = g_[:170] + bytes([g_[170] ^ 1]) + g_[171:]
    codes = OrderedDict()
    for k, b in cases.items():
        a = S.invite_sign(b)
        codes[k] = a[8]
    fresh = N3.new_signer(W, chain, st, 1000, [])                    # started, not caught up
    codes["the signer not caught up"] = fresh.invite_sign(cases["good"])[8]
    sig_ok = hybrid_verify(p0_st.active, b"k5r invite", cases["good"], S.invite_sign(cases["good"])[9 + 234:])
    want = {"good": 0, "another network": 5, "an approval that does not verify": 2, "issuer bravo (role 2)": 3,
            "name alpha's": 4, "v4 alpha's": 4, "v6 in alpha's /64": 4, "epoch above the signer's head": 5,
            "the signer not caught up": 1}
    assert dict(codes) == want and sig_ok, (dict(codes), sig_ok)
    return rec("C9.2", ["C9.2 (§9.1: the signer co-signs an invite only when caught up, and only if it is this network's, its "
                        "approval verifies under a token of its admin list, issuer is an admin member, the name and addresses "
                        "are free, and epoch is not above its head)"],
               "INVITE_SIGN bodies (bytes 0..234, approved by tokA, invite_id 1a..., nonce 6e...) to the running signer: a good "
               "one (delta, 198.18.0.50, 2001:2:0:50::1, issuer alpha); another network; the approval's signature with one bit "
               "flipped; issuer bravo; alpha's name; alpha's v4; a v6 inside alpha's /64; epoch one above its head. And the "
               "good one to a signer that has started and not caught up",
               "INVITE_SIGNED codes 0 (and the invite co-signed), 5, 2, 3, 4, 4, 4, 5, and 1",
               codes=codes, the_good_invite_cosigned=sig_ok)


def c5_18_not_the_signer():
    g, W, chain, st, pids, p0_se, p0_st = world()
    S = running_signer(W, chain, st)
    s2 = W.w.hybrids["signer_standby"]
    sw = p0_st.copy()
    sw.active, sw.standby, sw.signer_gen = s2.public, Hybrid(ST.state("the switch's new standby key's seed (32 bytes)", rep(0x45, 32))).public, sw.signer_gen + 1
    sw.normalise()
    switch = reroot(W, p0_se, p0_st, sw, ["tokA", "tokB"], 0, (1 << 40) + 1, cosigner="signer_standby")
    n = S.signatures_made
    took = S.give_reroot(switch, "switch")
    hbs = []
    for _ in range(130):
        hbs += S.tick([])
    x1, _ = N3.ord_body(W, p0_se, p0_st, 1)
    code = submit_code(S, "an ordinary entry", x1)
    inv = S.invite_sign(inv234(W, p0_st, W.w.tokens["tokA"], pids["alpha"], "delta", "198.18.0.50", "2001:2:0:50::1", S.head[0]))
    assert took and S.not_signer and hbs == [] and code == 8 and inv[8] == 1 and S.signatures_made == n
    return rec("C5.18", ["C5.18 (§5.2: on accepting a re-root whose state does not name its key as active, it is no longer the "
                         "signer: it signs nothing, answers a submission SUBMIT_RESULT 8 and an invite INVITE_SIGNED 1)"],
               "the running signer (key s1) is given the standby switch (a two-token re-root at p0 naming s2 active, gen 2, "
               "co-signed by s2); then 130 seconds of ticks, an ordinary submission and an INVITE_SIGN",
               "it applies the switch and stops: no heartbeat, SUBMIT_RESULT 8, INVITE_SIGNED 1, no signature made, and the "
               "alarm 'not the signer'",
               applied=took, heartbeats_after=len(hbs), submit=code, invite=inv[8], alarms=[a for a, _w in S.alarms])


# ------------------------------------------------------------------------------------------------- notices and passes
def cn36_notice_across_a_held_reroot():
    g, W, chain, st, pids, p0_se, p0_st = world()
    log = []
    m = machine(W, chain, st, pids, log)
    m.holds_held = True
    s0 = p0_st.copy()
    s0.hold_one = 604800
    s0.normalise()
    E0 = (1 << 40) + 11
    r0 = reroot(W, p0_se, p0_st, s0, ["tokA", "tokB"], 0, E0)
    m.give_entry(r0.encode(), "R0 (hold_one 7 days)")
    s1 = s0.copy()
    s1.leases = list(s1.leases)
    s1.leases[3] = 700
    s1.normalise()
    E1 = E0 + (1 << 40) + 13
    r1 = reroot(W, r0, s0, s1, ["tokA"], E0, E1)
    m.give_entry(r1.encode(), "R1 (one token)")
    for _ in range(3 * 86400):
        m.tick()
    n_base, _ = O.notice([W.w.tokens["tokA"]], W.network_id, ST.state("the notice stamped with the base's epoch's notice_id (8 bytes)", rep(0x36, 8)), pids["bravo"], E0)
    n_held, _ = O.notice([W.w.tokens["tokA"]], W.network_id, ST.state("the notice stamped with the held re-root's epoch's notice_id (8 bytes)", rep(0x37, 8)), pids["alpha"], E1)
    m.give_notice(n_base, "hub", "notice stamped with the base's epoch (day 3)")
    m.give_notice(n_held, "hub", "notice stamped with the held re-root's epoch")
    kept_at_3 = rep(0x37, 8) in m.kept
    for _ in range(4 * 86400):
        m.tick()
    in_force_after = rep(0x36, 8) in m.in_force and m.reroot_name == "R1 (one token)"
    held_dropped = rep(0x37, 8) not in m.kept
    s2 = s1.copy()
    s2.leases = list(s2.leases)
    s2.leases[3] = 701
    s2.normalise()
    r2 = reroot(W, r1, s1, s2, ["tokA", "tokB"], E1, E1 + (1 << 40) + 17)
    m.give_entry(r2.encode(), "R2")
    ended = rep(0x36, 8) not in m.in_force
    assert kept_at_3 and in_force_after and held_dropped and ended, (kept_at_3, in_force_after, held_dropped, ended, log)
    return rec("CN36", ["C7.12 (§7: a notice is stamped with the epoch of the issuer's last applied re-root, never a held one's; "
                        "it stays in force after the held re-root applies, as that re-root's base_epoch)", "CN36"],
               "charlie applies R0 (a two-token re-root at p0 setting hold_one to 604,800 s, epoch E0); then R1, a one-token "
               "re-root on R0 (base_epoch E0), held 7 days. On day 3 a one-token notice against bravo stamped E0, and one "
               "against alpha stamped with R1's epoch. R1's hold ends on day 7; then a two-token re-root R2 on R1",
               "the notice stamped E0 is acted on, and is still in force after R1 applies (its epoch is R1's base_epoch); "
               "the one stamped with R1's epoch is kept, not acted on, and dropped after 600 s; after R2 the first has ended",
               kept_on_day_3=kept_at_3, in_force_after_R1=in_force_after, held_epoch_notice_dropped=held_dropped,
               ended_after_R2=ended, log=[l for l in log if "TICK" not in l])


def a_pass(W, st, toks, epoch, head, holder, targets, hb, pid=None):
    pid = ST.state("a pass's pass_id (8 bytes)", rep(0x9A, 8)) if pid is None else pid
    return O.make_pass(st, toks, network_id=W.network_id, pass_id=pid, epoch=epoch, head=head, holder=holder, dur=3600,
                       targets=targets, hb=hb)[0]


def cn56_pass_catch_up():
    g, W, chain, st, pids, p0_se, p0_st = world()
    s1 = W.w.hybrids["signer_active"]
    tD = W.w.tokens["tokD"]
    sr = p0_st.copy()
    sr.admin = sorted([k for k in sr.admin if k != W.w.tokens["tokC"].record] + [tD.record])
    sr.normalise()
    ER = (1 << 40) + 21
    R = reroot(W, p0_se, p0_st, sr, ["tokA", "tokB"], 0, ER)
    hb = O.heartbeat(s1, W.network_id, sr.signer_gen, 1201, ER, eid(R))
    p_new = a_pass(W, sr, [W.w.tokens["tokA"], tD], ER, eid(R), pids["alpha"], [pids["charlie"]], hb)
    p_old_key = a_pass(W, p0_st, [W.w.tokens["tokA"], W.w.tokens["tokC"]], ER, eid(R), pids["alpha"], [pids["charlie"]], hb,
                       pid=ST.state("the pass approved by tokA and tokC's pass_id (8 bytes)", rep(0x9B, 8)))
    out = OrderedDict()
    for label, pb, fetch in (("approved by tokA and tokD (tokD listed by R)", p_new, lambda h: [R.encode()]),
                             ("approved by tokA and tokC (tokC dropped by R)", p_old_key, lambda h: [R.encode()]),
                             ("the entries do not validate", p_new, lambda h: [R.encode()[:-1] + bytes([R.encode()[-1] ^ 1])])):
        log = []
        m = machine(W, chain, st, pids, log)
        m.give_pass(pb, pids["alpha"], label, fetch=fetch)
        out[label] = (bool(m.passes), m.reroot_name is not None, log)
    assert [v[0] for v in out.values()] == [True, False, False], {k: v[2] for k, v in out.items()}
    return rec("CN56", ["C10.4 (§10 step 2: if M doesn't hold the pass's head it fetches the entries from the holder first, any "
                        "re-root on the way included; then it judges the approvals and the epoch against the new state)", "CN56"],
               "R, a two-token re-root at p0 that drops tokC and lists tokD. Passes held by alpha for charlie, naming R as "
               "head and stamped with R's epoch: approved by tokA and tokD; approved by tokA and tokC; and the first again "
               "when the holder's entries do not validate. charlie holds p0 and not R",
               "charlie fetches R from alpha first: the tokA and tokD pass is honoured; the tokA and tokC pass is refused "
               "(step 3 against R's state); with entries that do not validate the pass is refused",
               cases=OrderedDict((k, OrderedDict([("honoured", a), ("R applied", b), ("log", c)])) for k, (a, b, c) in out.items()))


def cn121_pass_and_notice_at_restart():
    g, W, chain, st, pids, p0_se, p0_st = world()
    s1 = W.w.hybrids["signer_active"]
    log = []
    m = machine(W, chain, st, pids, log)
    hb = O.heartbeat(s1, W.network_id, p0_st.signer_gen, 1100, p0_se.body.epoch, eid(p0_se))
    q = a_pass(W, p0_st, [W.w.tokens["tokA"], W.w.tokens["tokB"]], 0, eid(p0_se), pids["alpha"], [pids["charlie"]], hb)
    m.give_pass(q, pids["alpha"], "Q")
    s = p0_st.copy()
    s.normalise()
    ER = (1 << 40) + 31
    nk, _ = O.notice([W.w.tokens["tokA"]], W.network_id, ST.state("the notice's notice_id (8 bytes)", rep(0x21, 8)), pids["bravo"], ER)
    m.give_notice(nk, "hub", "a notice stamped with a re-root not yet come")
    before = (bool(m.passes), rep(0x21, 8) in m.kept)
    m.restart()
    after = (bool(m.passes), rep(0x21, 8) in m.kept)
    m.give_pass(q, pids["alpha"], "Q again")
    q_again = bool(m.passes)
    R = reroot(W, p0_se, p0_st, s, ["tokA", "tokB"], 0, ER)
    m.give_entry(R.encode(), "R")
    lost_not_acted = m.admitted(pids["bravo"])
    m.give_notice(nk, "hub", "the notice again")
    acted = not m.admitted(pids["bravo"])
    hb2 = O.heartbeat(s1, W.network_id, s.signer_gen, 1300, ER, eid(R))
    q2 = a_pass(W, s, [W.w.tokens["tokA"], W.w.tokens["tokB"]], ER, eid(R), pids["alpha"], [pids["charlie"]], hb2, pid=ST.state("Q2's pass_id (8 bytes)", rep(0x9C, 8)))
    m.give_pass(q2, pids["alpha"], "Q2")
    q2_in = bool(m.passes)
    s3 = s.copy()
    s3.leases = list(s3.leases)
    s3.leases[3] = 702
    s3.normalise()
    R3 = reroot(W, R, s, s3, ["tokA", "tokB"], ER, ER + (1 << 40) + 3)
    m.give_entry(R3.encode(), "R3")
    q2_after = bool(m.passes)
    assert before == (True, True) and after == (False, False) and not q_again and lost_not_acted and acted, \
        (before, after, q_again, lost_not_acted, acted, log)
    assert q2_in and not q2_after, log
    return rec("CN121", ["C10.10 (§10: Passed for dur, or until M restarts or accepts a re-root)", "C10.12 (§10: a re-root ends "
                         "every pass at a machine)", "CN121"],
               "charlie honours a pass Q (alpha's, tokA and tokB) and keeps a notice against bravo stamped with a re-root R it "
               "lacks; it restarts; Q is given again; R comes; the notice is given again. Then a pass Q2 under R, and a "
               "re-root R3 on R",
               "at the restart the pass ends and the kept notice is lost; Q again is refused (its id is remembered); when R "
               "comes the lost notice is not acted on; given again it is; R3 ends Q2",
               before_restart=OrderedDict([("Q honoured", before[0]), ("notice kept", before[1])]),
               after_restart=OrderedDict([("Q honoured", after[0]), ("notice kept", after[1])]), q_again_honoured=q_again,
               bravo_admitted_when_R_comes=lost_not_acted, notice_again_acted_on=acted, q2_honoured=q2_in,
               q2_after_R3=q2_after, log=log)


RECORDS = (c1_signature_edges, c1_2_hybrid_halves, c2_17_counts_from_the_parent, c2_24_binding_counter, cn26_crash,
           cn117_cn118_orders, cn114_veto_lists, c3_malformed_states, cn119_lifted, cn93_cn52_signer_reroots, c9_2_invite_conditions,
           c5_18_not_the_signer, cn36_notice_across_a_held_reroot, cn56_pass_catch_up, cn121_pass_and_notice_at_restart)


WORDS = OrderedDict([
    ("e0", "entry 0 (birth, 0x00): CV2's e0 (tier 1). Its state: the members signer (the signer's machine), alpha (role 1, "
           "admin) and bravo; one hub, CV2's hub (device dev_hub, X25519 secret 3C...), named h2 in these records; the "
           "admin list tokA, tokB (Ed25519) and tokC (P-256); R = 2; hold_one 86,400; the active key signer_active and "
           "the standby signer_standby (gen 1). Approved by every listed token, co-signed by the active key. Its entry_id "
           "is the network_id"),
    ("e1", "CV2's e1 (tier 1): an add (0x01) of charlie, approved by tokA and tokB, co-signed by the active key"),
    ("add-hub2", "p0: an add-hub (0x05) of the second hub, named hub in these records (device seed D2, X25519 secret E2..., "
                 "ML-KEM seed F2..., 198.19.0.2 and 2001:2:0:ffff::2, ports 5000), approved by tokA and tokB, co-signed by "
                 "the active key"),
])


def world_section():
    g, W, chain, st, pids, p0_se, p0_st = world()
    names = {v: k for k, v in pids.items()}
    tok = {t.record: n for n, t in W.w.tokens.items()}
    assert list(W.entries) == list(WORDS) and W.p0 == "add-hub2"
    ents = OrderedDict()
    for n, (se, _st) in W.entries.items():
        ents[n] = OrderedDict([("what", WORDS[n]), ("epoch", se.body.epoch), ("change_type", "0x%02X" % se.body.change_type),
                               ("prev", H(se.body.prev)), ("entry_id", H(eid(se))), ("signed_entry", H(se.encode()))])
    return OrderedDict([
        ("name", "KC's signer world (k5pref/cplane/noderecs3.world, signer.World with two hubs and no added members)"),
        ("network_id", H(W.network_id)),
        ("chain", ents),
        ("p0", OrderedDict([
            ("entry", "add-hub2, epoch %d, entry_id %s" % (p0_se.body.epoch, H(eid(p0_se)))),
            ("members", OrderedDict((m.name.rstrip(b"\0").decode(), OrderedDict([("peer_id", H(m.peer_id)), ("role", m.role)]))
                                    for m in p0_st.members)),
            ("hubs", OrderedDict((names[h.peer_id], H(h.peer_id)) for h in p0_st.hubs)),
            ("hub names", "the records name the hubs by their order in p0's hub list: hub is the first (the one add-hub2 "
                          "adds), h2 the second (CV2's own hub, the only hub at e0)"),
            ("admin", [OrderedDict([("token", tok.get(k, "?")), ("key_record", H(k))]) for k in p0_st.admin]),
            ("routine_need", p0_st.routine_need), ("hold_one", p0_st.hold_one), ("signer_gen", p0_st.signer_gen),
            ("state_hash", H(p0_st.hash()))])),
        ("which rows use which state", "every row below uses this world and starts at p0: its machines and its signer "
                                       "hold e0, e1 and p0 as their chain and p0's state as their state, and the entries "
                                       "it builds are built on p0 (prev %s, epoch %d) or on the row's own entries, named in "
                                       "its record" % (H(eid(p0_se))[:16] + "...",
                                                                                    p0_se.body.epoch + 1)),
    ])


def main(out_dir):
    import hashlib
    import json
    import os
    os.makedirs(out_dir, exist_ok=True)
    out = OrderedDict([("generated by", "tools/k5p-ref (k5pref/cplane/groupa78.py), from spec/k5p-control-v1.md draft 94"),
                       ("what", "control group A: the rows job 78's audit found unexercised or exercised in part"),
                       ("world", world_section()),
                       ("rows", [ST.row(f) for f in RECORDS])])
    body = json.dumps(out, indent=1) + "\n"
    p = os.path.join(out_dir, "audit78-group-a.json")
    with open(p, "w") as f:
        f.write(body)
    return hashlib.sha256(body.encode()).hexdigest()
