"""Control draft 82 (§4.3 L284, §9.2 step 7 L660): a joiner and the re-roots on the chain it fetched. SL-CN157, which
holds CN76's joiner half too.

A machine with no head verifies the chain from entry 0; for each re-root on it the base is the re-root before it (entry 0
for the first). A re-root AT OR BELOW the issuer's head H, by the chain (H itself, or an entry H is built on through
`prev`; never by epoch), is applied without a hold. A re-root ABOVE H, of any form, stops the join: nothing written,
nothing held, and the reason says to ask for a new invite. No hold is not no check: a re-root below H is verified as any
entry is.

The joiner fetched the whole log before it judges (step 7), so H's ancestry is known from the served entries when it
meets a re-root. The rules are module functions, so a test can put a mutation in place of each."""

from ..wire import rep
from .. import stated as ST
import json
import os
from collections import OrderedDict

from . import entry as E
from .keys import Hybrid
from .state import Rejected, Malformed, apply_change
from .tier1 import Gen, H, sign_entry

ASK_AGAIN = "a re-root above the issuer's head: the join stops; ask the issuer for a new invite"


def at_or_below(eid, se, below, head_epoch):
    """§4.3 (draft 82): by the chain, never by epoch."""
    return eid in below


def check_below(base, held_max, nid, se, ever):
    """A re-root at or below H is verified as any re-root is (§4.3 steps 1 to 4); only the hold is not applied."""
    return E.accept_reroot(base, held_max, nid, se, ever_signers=ever)


def on_below(rr, form, label, out):
    """Applied without a hold, whatever its form (the network has already applied it). Returns True if applied."""
    out["lines"].append("APPLY %s: a re-root at or below the issuer's head (%s), without a hold" % (label, form))
    return True


def on_above(se, label, out):
    """Stops the join, whatever its approvals: nothing written, nothing held. Returns False (the walk ends)."""
    out["lines"].append("STOP at %s: %s" % (label, ASK_AGAIN))
    out["reason"] = ASK_AGAIN
    return False


def joiner_verify(nid, hub_S, comp, head, entries, labels):
    """The joiner's step 7 over the entries one GET_ENTRIES run served, in order from entry 0. Returns its outcome:
    whether it joins, how many entries it writes, what it holds, the reason it shows, and a line per entry."""
    out = OrderedDict([("joins", False), ("written", 0), ("held", []), ("reason", None), ("lines", [])])
    ids = [E.entry_id(se.body.encode()) for se in entries]
    by_id = dict(zip(ids, entries))
    below, x = set(), head
    while x in by_id:                                   # H and every entry it is built on, through prev
        below.add(x)
        x = by_id[x].body.prev

    def stop(why):
        out["lines"].append("STOP: " + why)
        out["reason"] = why
        return out
    try:
        st, n0 = E.accept_birth(entries[0], nid)
    except (Rejected, Malformed) as e:
        return stop("entry 0: %s" % e)
    out["lines"].append("VERIFY %s: entry 0, its id the join line's network_id" % labels[0])
    if head not in ids:
        return stop("the chain does not contain the issuer's head")
    base, head_id, head_epoch, held_max = st, ids[0], 0, (0, ids[0])
    ever = {st.active, st.standby}
    for se, eid, label in zip(entries[1:], ids[1:], labels[1:]):
        b = se.body
        try:
            if b.change_type == E.REROOT:
                if b.prev != head_id:
                    return stop("%s: a re-root not built on the entry before it" % label)
                if not at_or_below(eid, se, below, by_id[head].body.epoch):
                    if not on_above(se, label, out):
                        return out
                    continue
                rr, form = check_below(base, held_max, nid, se, ever)
                if not on_below(rr, form, label, out):
                    return out
                st = base = rr.state
            else:
                st = E.accept_ordinary(st, head_id, head_epoch, nid, se)
                out["lines"].append("VERIFY %s" % label)
        except (Rejected, Malformed) as e:
            return stop("%s refused: %s" % (label, e))
        head_id, head_epoch, held_max = eid, b.epoch, (b.epoch, eid)
        ever |= {st.active, st.standby}
    if not any(h.S == hub_S for h in st.hubs):
        return stop("the hub is not in the hub list with the S of its join line")
    if not any(m.encode() == comp.encode() for m in st.members):
        return stop("its own record is not there exactly as completed")
    if out["held"]:
        out["lines"].append("HELD: %s; the join waits" % ", ".join(out["held"]))
        out["reason"] = "a re-root is held"
        return out
    out["joins"], out["written"] = True, len(entries)
    out["lines"].append("STEP7 passes: %d entries written; then the first heartbeat" % len(entries))
    return out


def _reroot(W, parent, prev_se, state, epoch, approvers, time, cosigner="signer_active", above_id=None):
    """A re-root built on prev_se. With above_id, its time is the first from `time` up whose entry_id is above that id
    (for a re-root at the same epoch as the entry it is built on: §4.3 step 1's order, epoch then entry_id)."""
    prev_id = E.entry_id(prev_se.body.encode())
    while True:
        rr = E.Reroot(0, time, 0, state, [])
        body = E.Body(W.nid, epoch, prev_id, E.REROOT, rr.encode(), state.hash())
        if above_id is None or E.entry_id(body.encode()) > above_id:
            break
        time += 1
    se, _ = sign_entry(W.w, parent, body, approvers, cosigner=cosigner)
    return E.SignedEntry.decode(se.encode()), time


def _ordinary(W, parent, prev_se, epoch, ctype, change, cosigner="signer_active"):
    new = apply_change(parent, ctype, change)
    body = E.Body(W.nid, epoch, E.entry_id(prev_se.body.encode()), ctype, change, new.hash())
    se, _ = sign_entry(W.w, parent, body, ["tokA", "tokB"][:parent.routine_need], cosigner=cosigner)
    return E.SignedEntry.decode(se.encode()), new


def _turn_a_bit(se):
    """One bit of the first approval's signature turned (bit 0 of its first byte)."""
    x = E.SignedEntry.decode(se.encode())
    k, sig = x.approvals[0]
    x.approvals[0] = (k, bytes([sig[0] ^ 1]) + sig[1:])
    return E.SignedEntry.decode(x.encode())


def chains(W, comp):
    """CN157's chains and CN76's joiner half, over the join world's chain e0..e8 (H = e8, the issuer's head in
    J_NONCE). Returns [(name, issuer's head id, entries, labels, new entries {label: se}, expect)]."""
    g = W.g
    real = [g.e0] + [g.chain["e%d" % i][0] for i in range(1, 9)]
    rl = ["e%d" % i for i in range(9)]
    st7, st8 = g.chain["e7"][1], g.chain["e8"][1]
    e8_se = g.chain["e8"][0]
    h_id = E.entry_id(e8_se.body.encode())
    out = []

    # 1: a one-token re-root built on H, at H's own epoch (above by entry_id), then the add on it
    r1, t1 = _reroot(W, st8, e8_se, st8.copy(), 8, ["tokA"], 1000, above_id=h_id)
    a1, _ = _ordinary(W, st8, r1, 9, 0x01, comp.encode())
    out.append(("above H: a one-token re-root built on H", h_id, real + [r1, a1], rl + ["R1", "add"],
                OrderedDict([("R1", r1), ("add", a1)]),
                "the join stops, nothing is written, no re-root is held, and the reason says to ask for a new invite",
                "R1: a one-token re-root (tokA) built on e8, at e8's own epoch 8 (above e8 by entry_id: its time is %d, the "
                "first from 1000 that puts it there), its state e8's; its hold (86,400 s) long over by its time; the add "
                "at epoch 9" % t1))
    # 2: a two-token re-root built on H
    r2, _ = _reroot(W, st8, e8_se, st8.copy(), 9, ["tokA", "tokB"], 1000)
    a2, _ = _ordinary(W, st8, r2, 10, 0x01, comp.encode())
    out.append(("above H: a two-token re-root built on H", h_id, real + [r2, a2], rl + ["R2", "add"],
                OrderedDict([("R2", r2), ("add", a2)]),
                "the join stops, nothing is written, no re-root is held, and the reason says to ask for a new invite",
                "R2: a two-token re-root (tokA, tokB) built on e8 at epoch 9, time 1000, its state e8's; the add at epoch 10"))
    # 3: a two-token re-root built on H bringing a brand-new signer key, and an add co-signed by that key
    new_key = Hybrid(ST.state("R3's brand-new signer key's seed (32 bytes)", rep(0x46, 32)))
    st3 = st8.copy()
    st3.active = new_key.public
    st3.signer_gen += 1
    st3.normalise()
    r3, _ = _reroot(W, st8, e8_se, st3, 9, ["tokA", "tokB"], 1000, cosigner=new_key)
    a3, _ = _ordinary(W, st3, r3, 10, 0x01, comp.encode(), cosigner=new_key)
    out.append(("above H: a two-token re-root built on H with a brand-new signer key, and an add co-signed by it", h_id,
                real + [r3, a3], rl + ["R3", "add"], OrderedDict([("R3", r3), ("add", a3)]),
                "the join stops, nothing is written, no re-root is held, and the reason says to ask for a new invite",
                "R3: a two-token re-root built on e8 at epoch 9, time 1000, its state e8's with the active key brand new "
                "(Hybrid seed 46…), signer_gen one up, co-signed by that key; the add at epoch 10 co-signed by it"))
    # 4: CN76's joiner half: the one-token re-root below H, with H built on it
    r4, _ = _reroot(W, st7, real[7], st7.copy(), 8, ["tokA"], 1000)
    h4, st_h4 = _ordinary(W, st7, r4, 9, e8_se.body.change_type, e8_se.body.change)
    a4, _ = _ordinary(W, st_h4, h4, 10, 0x01, comp.encode())
    h4_id = E.entry_id(h4.body.encode())
    below = ([g.e0] + [g.chain["e%d" % i][0] for i in range(1, 8)], ["e%d" % i for i in range(8)])
    out.append(("below H: the one-token re-root below H, with H built on it (CN76)", h4_id,
                below[0] + [r4, h4, a4], below[1] + ["R4", "H", "add"], OrderedDict([("R4", r4), ("H", h4), ("add", a4)]),
                "applied without a hold, and the joiner joins",
                "R4: a one-token re-root (tokA) built on e7 at epoch 8, time 1000, its state e7's; H: e8's change on R4 at "
                "epoch 9, the issuer's head in this chain; the add at epoch 10"))
    # 5: the same with one bit of an approval turned
    r5 = _turn_a_bit(r4)
    out.append(("below H, one bit of R4's approval turned", h4_id, below[0] + [r5, h4, a4], below[1] + ["R4'", "H", "add"],
                OrderedDict([("R4'", r5)]),
                "refused as any entry is; no hold is not no check",
                "R4': R4 with bit 0 of its approval's first signature byte turned; H and the add as in the chain before"))
    return out


def sl_cn157(W, comp):
    hub_S = W.hub_record.S
    cases = []
    for name, head, entries, labels, new, expect, made in chains(W, comp):
        mine = joiner_verify(W.nid, hub_S, comp, head, entries, labels)
        if name.startswith("above"):
            assert not mine["joins"] and mine["written"] == 0 and mine["held"] == [] and mine["reason"] == ASK_AGAIN, \
                (name, mine)
        elif "turned" in name:
            assert not mine["joins"] and mine["written"] == 0 and mine["held"] == [] \
                and mine["reason"] == "R4' refused: an approval doesn't verify", (name, mine)
        else:
            assert mine["joins"] and mine["written"] == len(entries) and mine["held"] == [], (name, mine)
            assert any(l.startswith("APPLY R4: ") and "without a hold" in l for l in mine["lines"]), mine
        cases.append(OrderedDict([
            ("chain", name), ("made", made), ("issuer's head", H(head)), ("entries", " ".join(labels)),
            ("new entries (signed, hex)", OrderedDict((k, H(se.encode())) for k, se in new.items())),
            ("expect", expect), ("mine", mine)]))
    return OrderedDict([
        ("case", "SL-CN157"), ("rows", "CN157 (control draft 82), and CN76's joiner half"),
        ("spec", "4.3 (L284); 9.2 step 7 (L660)"),
        ("what", "a joiner and a re-root above the issuer's head: three chains each holding H and the joiner's add with a "
                 "re-root built on H, each stopping the join; the one-token re-root below H applied without a hold (CN76); "
                 "the same with one bit of an approval turned, refused"),
        ("from", "from the spec's text (L284, L660, L819, L901): no case file; the reference made it"),
        ("the world", OrderedDict([
            ("chain", "the tier 1 chain e0..e8 (inputs.json), e8 the issuer's head H in SL-CN16's join"),
            ("the joiner's add", "the add of SL-CN16's honest exchange (its completed record), built on the chain's last "
                                 "entry before it, R tokens, co-signed by the state's active key"),
            ("the hub", "the hub of the join line, its S %s" % hub_S.hex()),
            ("the joiner's walk", "every entry of one fetch, from entry 0; for each re-root the base is the re-root before "
                                  "it, entry 0 for the first; 'at or below H' is H or an entry H is built on through prev, "
                                  "among the served entries")])),
        ("readings", ["the reason a joiner shows is the reference's words; the rule is that it says to ask for a new invite",
                      "'written' counts the entries the joiner saves: all of them once step 7 passes, none when it stops",
                      "R1 sits at H's own epoch, above H by entry_id (§4.3 step 1's order), so an 'at or below' judged by "
                      "epoch would take it for below"]),
        ("cases", cases)])


def main(cases_dir, out_dir):
    from .join import World, honest_run
    g = Gen(cases_dir)
    t1 = g.run()
    W = World(g, t1)
    comp = honest_run(W)[4]
    rec = ST.row(lambda: sl_cn157(W, comp))
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "sl-cn157.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return [(c["chain"], "joins" if c["mine"]["joins"] else c["mine"]["reason"]) for c in rec["cases"]]
