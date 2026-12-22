"""Tier 2 of the control-plane vectors, part KB: re-roots at a machine, from
spec/k5p-control-v1.md §4.3 and §8 alone: the four steps and the forms, holds of
86,400 s and their end (§4.3 "Held re-roots"), vetoes, hubs passing vetoes on, a
brand-new signer key, and the conflict alarm. Run on the t2-kb-* cases; the case
files' README ("The log format of a re-root case") fixes what the lines leave open
(vectors-control 4734b81: the second network of T2-KB-11, the three hubs, the holds of a
re-root's state, the alarm row)."""

from ..wire import rep
import json
import os
from collections import OrderedDict

from . import entry as E
from .keys import Hybrid, Token, token_digest, token_verify
from .signer import World as SignerWorld, veto as make_veto
from .state import Malformed, Rejected, apply_change, check_readme_state, encode_leases
from .tier1 import Gen, H, sign_entry

HOLD = 86400
PROVISIONAL = {}     # none: vectors-control fbe4db1 fixes the removal (tokC alone); draft 36 the objection's signature
KEY_SEEDS = {"t5": 0x15, "t6": 0x16, "t7": 0x17, "t8": 0x18, "t9": 0x19, "tx": 0x3F}     # README (eb46527)
SIGNER_SEEDS = {"s3": 0x43, "s5": 0x45, "s6": 0x44, "n1": 0x4A, "n2": 0x4B}


class Keys:
    def __init__(self, w):
        self.tok = {"t1": w.tokens["tokA"], "t2": w.tokens["tokB"], "t3": w.tokens["tokC"], "t4": w.tokens["tokD"]}
        for n, b in KEY_SEEDS.items():
            self.tok[n] = Token(1, rep(b, 32))
        self.tok["rk"] = Token(3, rep(0x3A, 32))
        self.sig = {"s1": w.hybrids["signer_active"], "s2": w.hybrids["signer_standby"]}
        for n, b in SIGNER_SEEDS.items():
            self.sig[n] = Hybrid(rep(b, 32))
        self.rec_name = {t.record: n for n, t in self.tok.items()}
        self.sig_name = {h.public: n for n, h in self.sig.items()}


def holds_for(forms):
    if forms is None:
        return 86400, 0, 0
    return (86400 if "one" in forms else 0, 86400 if "with" in forms else 0, 86400 if "alone" in forms else 0)


class World:
    """The e0 of a case, and every DEF and ORD entry as bytes."""

    def __init__(self, g, case):
        w = g.w
        self.g, self.w = g, w
        self.K = K = Keys(w)
        defs = [d.split() for d in case["definitions"]]
        d0 = next(d for d in defs if d[0] == "DEF" and d[1] == "e0")
        forms = next((d[1:] for d in defs if d[0] == "FORMS"), None)
        admin0 = d0[5].split(",")
        hubs = next((d[1:] for d in defs if d[0] == "HUBLIST"), None)
        if hubs:
            sw = SignerWorld(g, len(hubs), members=False)    # README: CV2's e1, then hubs 2 and 3
            se0, st0 = sw.entries[sw.p0]
            self.nid = g.network_id
            self.variant = "README: CV2's e1, then h2 and h3 one entry each (0x05, tokA and tokB); e0 after the second"
        elif admin0 == ["t1", "t2", "t3"] and forms is None:
            se0, st0 = g.chain["e1"]
            self.nid = g.network_id
            self.variant = "CV2's e1"
        else:
            st = w.state0()
            st.admin = sorted(K.tok[k].record for k in admin0)
            st.hold_one, st.hold_with_recovery, st.hold_recovery_alone = holds_for(forms)
            body0 = E.Body(bytes(32), 0, bytes(32), E.BIRTH, st.encode(), st.hash())
            e0b = E.SignedEntry(body0, [], None, 1, None)
            dg = E.approval_digest(body0.encode(), E.BIRTH)
            e0b.approvals = sorted((st.admin.index(K.tok[k].record), K.tok[k].sign_digest(dg))
                                   for k in admin0 if K.tok[k].alg in (1, 2))
            msg = E.cosign_message(body0.encode(), e0b.approvals_bytes(), len(e0b.approvals), None)
            e0b.cosign = w.hybrids["signer_active"].sign(b"k5r cosign", msg)
            nid = E.entry_id(body0.encode())
            E.accept_birth(E.SignedEntry.decode(e0b.encode()), nid)
            b1 = g.cases["cv2"]["build"][0]
            ch = w.member(b1["change"]["member record"]).encode()
            st1 = apply_change(st, 0x01, ch)
            body1 = E.Body(nid, 1, E.entry_id(body0.encode()), 0x01, ch, st1.hash())
            e1b = E.SignedEntry(body1, [], None, 1, None)
            dg1 = E.approval_digest(body1.encode(), 0x01)
            e1b.approvals = sorted((st.admin.index(K.tok[k].record), K.tok[k].sign_digest(dg1)) for k in ("t1", "t2"))
            msg1 = E.cosign_message(body1.encode(), e1b.approvals_bytes(), 2, None)
            e1b.cosign = w.hybrids["signer_active"].sign(b"k5r cosign", msg1)
            E.accept_ordinary(st, E.entry_id(body0.encode()), 0, nid, E.SignedEntry.decode(e1b.encode()))
            se0, st0, self.nid = e1b, st1, nid
            self.variant = ("a second network (README): entry 0 is inputs.json's world with the admin list and holds of "
                            "DEF e0 and FORMS; e0 is the state after its e1, CV2's e1 approved by t1 and t2")
        assert sorted(st0.admin) == sorted(K.tok[k].record for k in admin0), "e0's admin list"
        check_readme_state(st0, "%s: e0" % case["id"])
        # the members a, b, c (alpha, bravo, charlie) and d (the log cases' delta)
        from .logcase import World as LogWorld
        lw = LogWorld(g)
        self.member_rec = {"a": st0.member(w.pid("dev_alpha")), "b": st0.member(w.pid("dev_bravo")),
                           "c": st0.member(w.pid("dev_charlie")), "d": lw.member_record("delta", "kd")}
        # README (3a81102): c2 is c's record with dev_charlie2's device key and its peer_id, nothing else changed
        d2 = w.hybrids["dev_charlie2"]
        self.member_rec["c2"] = self.member_rec["c"].clone(peer_id=w.pid("dev_charlie2"), ed=d2.ed_pk, mldsa=d2.mldsa_pk)
        self.member_pid = {k: v.peer_id for k, v in self.member_rec.items()}
        self.short = {v: k for k, v in self.member_pid.items()}
        self.has_members = any(len(d) > 8 for d in defs if d[0] == "DEF")
        if d0[7:8] == ["-"] and len(d0) > 8:
            assert sorted(self.short[m.peer_id] for m in st0.members if m.peer_id in self.short) == sorted(d0[8].split(","))
        self.ent = OrderedDict()
        self.ent["e0"] = dict(se=se0, state=st0, epoch=se0.body.epoch, id=E.entry_id(se0.body.encode()),
                              reroot=True, prev=None)
        # §4.3 (line 246, 272): a machine's base is its last re-root's state, entry 0's if it has none. The
        # case's e0 is an ORDINARY entry (CV2's e1, or a 0x05) above entry 0 and no re-root precedes it, so
        # the base is entry 0 and a veto's `base` is entry 0's entry_id: the network_id
        assert se0.body.change_type not in (E.REROOT, E.BIRTH) and se0.body.network_id == self.nid
        self.base0_id = self.nid
        n_ord = 0
        order = [d for d in defs if d[0] == "ORD"]       # ORD numbering: in the case's order
        ord_no = {d[1]: i + 1 for i, d in enumerate(order)}
        todo = [d for d in defs if (d[0] == "DEF" and d[1] != "e0") or d[0] == "ORD"]
        ready = []
        while todo:                                       # in dependency order: a DEF may name a later ORD as prev
            done = {"e0"} | {d[1] for d in ready}
            nxt = next(d for d in todo if (d[7] if d[0] == "DEF" and len(d) > 7 else d[2] if d[0] == "ORD" else "e0") in done)
            todo.remove(nxt)
            ready.append(nxt)
        for d in ready:
            if d[0] == "DEF":
                name, ep, appr, cos, admin, sigk = d[1:7]
                prev = d[7] if len(d) > 7 else "e0"
                p = self.ent[prev]
                st = p["state"].copy()
                if len(d) > 8:
                    self._set_members(st, d[8].split(","))
                st.admin = sorted(K.tok[k].record for k in admin.split(","))
                act, sby = sigk.split(",")
                if K.sig[act].public != st.active:
                    st.signer_gen += 1
                st.active, st.standby = K.sig[act].public, K.sig[sby].public
                # README: a state that lists rk keeps its base's three holds; one that doesn't has
                # hold_one 86,400 and both recovery holds 0, whatever its base had
                if st.recovery() is None:
                    st.hold_one, st.hold_with_recovery, st.hold_recovery_alone = 86400, 0, 0
                st.normalise()
                check_readme_state(st, "%s: the re-root %s" % (case["id"], name))
                carries = next((c[2].split(",") for c in defs if c[0] == "CARRIES" and c[1] == name), [])
                vl = [(K.tok[x.split("@")[0]].record, K.tok[x.split("@")[1]].record) for x in carries]
                rr = E.Reroot(0, 1000, 0, st, vl)               # README (draft 46): the vetoes its change lists
                body = E.Body(self.nid, 1 + int(ep), p["id"], E.REROOT, rr.encode(), st.hash())
                dg = E.approval_digest(body.encode(), E.REROOT)
                apps = sorted((K.tok[k].record, K.tok[k].sign_digest(dg)) for k in appr.split(","))
                se = E.SignedEntry(body, apps, None, 1, None)
                msg = E.cosign_message(body.encode(), se.approvals_bytes(), len(apps), None)
                se.cosign = K.sig[cos].sign(b"k5r cosign", msg)
                self.ent[name] = dict(se=se, state=st, epoch=body.epoch, id=E.entry_id(body.encode()), reroot=True,
                                      prev=prev, approvers=appr, cosigner=cos)
            elif d[0] == "ORD":
                name, prev, ep, cos = d[1:5]
                n_ord = ord_no[name]
                p = self.ent[prev]
                if len(d) > 5 and d[5] == "c=c2":                 # README (3a81102): c's device key replaced
                    old = p["state"].member(self.member_pid["c"])
                    ct, ch, appr = 0x04, old.peer_id + self.member_rec["c2"].encode(), ("t1", "t2")
                elif len(d) > 5:                                  # a removal of that member
                    ct, ch, appr = 0x02, self.member_pid[d[5]], ("t3",)     # README: tokC alone
                else:
                    leases = list(p["state"].leases)
                    leases[3] = 600 + n_ord
                    ct, ch, appr = 0x07, encode_leases(leases), ("t1", "t2")
                new = apply_change(p["state"], ct, ch)
                body = E.Body(self.nid, 1 + int(ep), p["id"], ct, ch, new.hash())
                dg = E.approval_digest(body.encode(), ct)
                apps = sorted((p["state"].key_index(K.tok[k].record), K.tok[k].sign_digest(dg)) for k in appr)
                se = E.SignedEntry(body, apps, None, 1, None)
                msg = E.cosign_message(body.encode(), se.approvals_bytes(), len(apps), None)
                se.cosign = K.sig[cos].sign(b"k5r cosign", msg)
                self.ent[name] = dict(se=se, state=new, epoch=body.epoch, id=E.entry_id(body.encode()), reroot=False,
                                      prev=prev)
        self.by_id = {e["id"]: n for n, e in self.ent.items()}

    def _set_members(self, st, names):
        """README: a member its prev's state lacks is added; a removed one is back in members and
        not in removed; the ordinary members a..d are exactly those listed."""
        for n, rec in self.member_rec.items():
            listed, there = n in names, st.member(rec.peer_id) is not None
            if listed and not there:
                st.members.append(rec)
                st.removed = [p for p in st.removed if p != rec.peer_id]
            elif there and not listed:
                st.members = [m for m in st.members if m.peer_id != rec.peer_id]
        st.normalise()

    def objection(self, entry_name, signer):
        """§5.4 (draft 65): version 2: 0x14, 2, network_id, entry_id, keys[68] (the two key records that approved
        that re-root, in strictly ascending order), signer_ed[32], then the hybrid signature with label
        "k5r object" over every byte before it. 3,539 bytes."""
        hyb = self.K.sig[signer] if signer in self.K.sig else Hybrid(rep(0x4F, 32))
        return objection_v2(self.nid, self.ent[entry_name]["id"],
                            sorted(k for k, _ in self.ent[entry_name]["se"].approvals), hyb)

    def veto(self, spec):
        if spec.startswith("obj:"):
            name, signer = spec[4:].split("@")
            return self.objection(name, signer)
        key, base, by = spec.split("@")
        assert base == "e0"
        return make_veto(self.w, self.nid, self.base0_id, self.K.tok[key].record, self.K.tok[by])


OBJ_V2_HEAD = 2 + 32 + 32 + 68 + 32          # 166 bytes before the signature
OBJ_V2_LEN = OBJ_V2_HEAD + 3373               # 3,539 (§5.4, draft 65)
OBJ_V1_LEN = 98 + 3373                        # 3,471: version 1, refused (draft 65)


def objection_v2(nid, entry_id, keys, hyb):
    head = bytes([0x14, 2]) + nid + entry_id + keys[0] + keys[1] + hyb.ed_pk
    assert len(head) == OBJ_V2_HEAD
    return head + hyb.sign(b"k5r object", head)


def objection_check(ob, nid, base):
    """§5.4 (draft 65): valid at a machine when version 2 and 3,539 bytes, network_id this network's, both key
    records tokens (alg 1 or 2) of the base's admin list and the first below the second, and the signature verifies
    under the base's active or standby signer key. Returns the two key records, or None (version 1 is refused)."""
    from .keys import hybrid_verify
    if len(ob) != OBJ_V2_LEN or ob[:2] != bytes([0x14, 2]) or ob[2:34] != nid:
        return None
    k1, k2 = ob[66:100], ob[100:134]
    if not (k1[0] in (1, 2) and k2[0] in (1, 2) and k1 in base.admin and k2 in base.admin and k1 < k2):
        return None
    key = next((k for k in (base.active, base.standby) if k[:32] == ob[134:166]), None)
    if key is None or not hybrid_verify(key, b"k5r object", ob[:OBJ_V2_HEAD], ob[OBJ_V2_HEAD:]):
        return None
    return k1, k2


class Hubs:
    def __init__(self, names, hostile):
        self.names, self.hostile = names, set(hostile)
        self.vetoes = {h: [] for h in names}            # what each hub holds, in arrival order

    def publish(self, hub, spec, log):
        if spec not in self.vetoes[hub]:
            self.vetoes[hub].append(spec)
        if hub not in self.hostile:
            for h2 in self.names:                        # §4.3: at once, to every other hub
                if h2 != hub:
                    log.append("> PASS %s %s:%s" % (hub, h2, spec))

    def answer(self, hub):
        return [] if hub in self.hostile else list(self.vetoes[hub])


class Bounded:
    """An ordered set that keeps its last `cap` members (control draft 39's limits, §4.3, §5.4)."""

    def __init__(self, cap, items=()):
        self.cap, self.d = cap, OrderedDict()
        for x in items:
            self.add(x)

    def add(self, x):
        self.d.pop(x, None)
        self.d[x] = True
        while len(self.d) > self.cap:
            self.d.popitem(last=False)                   # the oldest is forgotten

    def __contains__(self, x):
        return x in self.d

    def discard(self, x):
        self.d.pop(x, None)

    def __iter__(self):
        return iter(self.d)

    def __len__(self):
        return len(self.d)


DROPPED_MAX, ALARMS_MAX, HAD_LAST_MAX, REFUSED_MAX = 1024, 64, 64, 64     # control draft 39 (objections: draft 65, no limit)


class Machine:
    def __init__(self, name, W, log):
        self.name, self.W, self.log = name, W, log
        e0 = W.ent["e0"]
        self.base_name, self.base = "e0", e0["state"]
        self.base_id = W.base0_id                        # entry 0's entry_id: no re-root yet (§4.3)
        self.chain = ["e0"]                              # its chain from e0 (names)
        self.state = e0["state"]
        self.ever_signers = {e0["state"].active, e0["state"].standby}
        self.carried = set(e0["state"].removed)          # §4.3: every peer_id an entry it held removed
        self.held = OrderedDict()                        # name -> {elapsed, form, keys}
        self.dropped = Bounded(DROPPED_MAX)              # dropped held re-roots, while the base lasts (1,024)
        self.objected = OrderedDict()                    # §5.4 (drafts 65, 70): key record -> a held objection naming it
        self.ever_dropped = set()                        # for 'dropped for good' at the end
        self.vetoes = []                                 # (vetoed record, by record) in force
        self.alarmed = Bounded(ALARMS_MAX + 1)           # conflict alarms raised since its last re-root (64)
        self.alarms_counted = 0                          # past 64: counted and shown in its status, not raised
        self.seen = {"e0"}                               # re-roots whose bytes it holds (delivered or fetched)
        self.refused = Bounded(REFUSED_MAX)              # §4.3 (draft 39): the last 64 re-roots it refused
        self.had_last = Bounded(HAD_LAST_MAX, ["e0"])   # re-roots it has had as its last (the last 64)
        self.unfetched = {}                              # §8.1: HEADs naming a re-root nobody delivers, counted
        self.asked_since_end = set()                     # hubs whose whole GET_HELD answer came since a hold ended

    @property
    def head(self):
        return self.chain[-1]

    def emit(self, *w):
        self.log.append("> " + " ".join(w))

    def _held_max(self):
        """§4.3 step 1: the highest (epoch, entry_id) of the valid entries it holds; a held
        re-root is not one of them."""
        return max((self.W.ent[n]["epoch"], self.W.ent[n]["id"]) for n in self.chain)

    def _refuse(self, name):
        """A refused re-root is remembered among the last 64 refused (a HEAD naming one raises the
        alarm with no fetch); past that the oldest is forgotten, and a HEAD naming it fetches again."""
        self.seen.discard(name)
        self.refused.add(name)
        self.emit("REFUSE", self.name, name)

    def _holds_bytes(self, name):
        return name in self.seen or name in self.refused

    def _vetoed(self, keys):
        return any(k == v for k in keys for v, _by in self.vetoes)

    def deliver(self, name):
        e = self.W.ent[name]
        if not e["reroot"]:
            return self._ordinary(name)
        if e["se"].body.network_id != self.W.nid:
            self.emit("REFUSE", self.name, name)          # §4.3 (draft 39): another network's: no alarm
            self.why.append((name, "§4.3: a re-root of another network"))
            return
        self.seen.add(name)
        keys = [k for k, _ in e["se"].approvals]
        two_tokens = len(keys) == 2 and all(k[0] in (1, 2) for k in keys)
        if name in self.dropped or self._objected_stops(name) or (self._vetoed(keys) and not two_tokens):
            self.ever_dropped.add(name)
            self._refuse(name)          # refused for good; no conflict alarm
            return
        try:
            rr, form = E.accept_reroot(self.base, self._held_max(), self.W.nid,
                                       E.SignedEntry.decode(e["se"].encode()), ever_signers=self.ever_signers)
        except (Rejected, Malformed) as ex:
            self._refuse(name)
            self.why.append((name, "§4.3: %s" % ex))
            self._maybe_conflict(name, e)
            return
        if form == E.TWO_TOKENS:
            return self._apply(name, rr)
        if any(set(keys) & set(h["keys"]) for h in self.held.values()):
            self._refuse(name)          # at most one per approving key
            self.why.append((name, "§4.3: it holds another held re-root with one of its keys"))
            return
        self.held[name] = dict(elapsed=0, form=form, keys=keys)
        self.emit("HOLD", self.name, name)
        self.emit("ALARM", self.name, "held", name)

    def _maybe_conflict(self, name, e):
        """README (re-root cases, 4734b81; the authors' ruling): after a REFUSE under §4.3's four steps,
        the conflict alarm for a re-root above the machine's own last re-root, once for each.
        None for one at or below it, nor (in deliver) for one dropped for good or vetoed."""
        if name in self.alarmed:
            return
        if len(self.alarmed) >= ALARMS_MAX:
            self.alarms_counted += 1                     # §4.3 (draft 39): counted, not raised
            return
        b = self.W.ent[self.base_name]
        if (e["epoch"], e["id"]) > (b["epoch"], b["id"]):
            self.alarmed.add(name)
            self.emit("ALARM", self.name, "conflict", name)

    def _ordinary(self, name):
        e = self.W.ent[name]
        p = self.W.ent[self.head]
        try:
            new = E.accept_ordinary(self.state, p["id"], p["epoch"], self.W.nid, E.SignedEntry.decode(e["se"].encode()))
        except (Rejected, Malformed) as ex:
            self.emit("REFUSE", self.name, name)
            self.why.append((name, "§2.4: %s" % ex))
            return
        self.chain.append(name)
        self.state = new
        self.carried |= set(new.removed)
        self.emit("ACCEPT", self.name, name)

    def _apply(self, name, rr):
        e = self.W.ent[name]
        self.chain = [name]                              # it closes every entry not on its path
        self.state = self.base = rr.state
        self.base_name, self.base_id = name, e["id"]
        self.had_last.add(name)
        self.ever_signers |= {rr.state.active, rr.state.standby}
        self.held = OrderedDict()                        # §4.3: it drops a held re-root when it accepts another
        self.dropped = Bounded(DROPPED_MAX)              # kept only while its base lasts
        self.rejudge_objections()                        # §5.4 (draft 70): kept exactly when valid on the new base
        self.alarmed = Bounded(ALARMS_MAX + 1)           # §4.3 (draft 39): emptied when a re-root is applied
        self.alarms_counted = 0
        # a veto ends when a re-root drops either key
        self.vetoes = list(rr.vetoes)                     # §4.3 (draft 46): the list is authoritative
        self.asked_since_end = set()
        self.emit("APPLY", self.name, name)

    def rejudge_objections(self):
        """§5.4 (control draft 70, L372): when the base changes, each objection the machine holds is judged against the
        new base. The valid ones are kept with their marks (the signer key that made it is a signer key of the new base,
        and both its keys are tokens of it); the rest are dropped. A key is objected while an objection that names it
        and is valid for the base is held (L371), so the marks are worked out again from what is kept."""
        held = []
        for ob in self.objected.values():
            if ob not in held:
                held.append(ob)
        kept = [ob for ob in held if objection_check(ob, self.W.nid, self.base) is not None]
        self.objected = OrderedDict()
        for ob in kept:
            for k in (ob[66:100], ob[100:134]):
                self.objected.setdefault(k, ob)
        return kept, [ob for ob in held if ob not in kept]

    def _brand_new(self, name):
        """§4.3 step 3, §5.4 L371: the re-root's co-signing key (§2.1: the key its own state names as active) is one this
        machine has never seen as a signer key. A re-root co-signed by a signer key of the base is not one, whatever new
        standby it names: an objection touches it not (L371: the standby switch of §5.3, a replacement of stolen tokens)."""
        st = E.Reroot.decode(self.W.ent[name]["se"].body.change).state     # from the re-root's own bytes
        return st.active not in self.ever_signers

    def _objected_stops(self, name):
        """§5.4 (draft 65): while a key is objected here, no re-root naming a brand-new signer key that the key
        approves is ever applied: one held is dropped for good, one that arrives later is refused."""
        keys = [k for k, _ in self.W.ent[name]["se"].approvals]
        return self._brand_new(name) and any(k in self.objected for k in keys)

    def give_objection(self, ob):
        """§5.4 (draft 65): an objection marks its two keys. One both of whose keys are objected here already is
        dropped before its signature is verified (§8.2) and not saved; otherwise, if valid, it is saved (the first
        for each key it marks; never forgotten while it is valid for the base, draft 70; nothing counted or evicted), its keys are
        objected, and every held re-root naming a brand-new signer key that either key approves is dropped for
        good. Nothing about entry_id is checked: the object proves its marks by itself."""
        if len(ob) == OBJ_V2_LEN and ob[:2] == bytes([0x14, 2]) and ob[66:100] in self.objected \
                and ob[100:134] in self.objected:
            return                                       # §8.2 (draft 65): dropped before any signature
        keys = objection_check(ob, self.W.nid, self.base)
        if keys is None:
            return
        for k in keys:
            self.objected.setdefault(k, ob)              # saved: the first valid one for each key it marks
        for n in list(self.held):
            if self._objected_stops(n):
                self.dropped.add(n)
                self.ever_dropped.add(n)
                del self.held[n]
                self.emit("DROP", self.name, n)

    def give_object(self, b):
        (self.give_objection if b[0] == 0x14 else self.give_veto)(b)

    def give_veto(self, vb):
        """§4.3: a veto of another key of the base's admin list, by a token of it."""
        ok = (len(vb) == 198 and vb[:2] == bytes([0x17, 2]) and vb[2:34] == self.W.nid
              and vb[100] in (1, 2) and vb[66:100] != vb[100:134]
              and token_verify(vb[100:134], token_digest(b"k5r object", vb[:134]), vb[134:]))
        vetoed, by = vb[66:100], vb[100:134]
        # §4.3 (draft 46): a veto object is taken only for the machine's current base
        in_base = vb[34:66] == self.base_id and vetoed in self.base.admin and by in self.base.admin
        if not ok or not in_base:
            return
        if (vetoed, by) not in self.vetoes and not any(v == vetoed for v, _ in self.vetoes):
            self.vetoes.append((vetoed, by))
        for n in list(self.held):
            if vetoed in self.held[n]["keys"]:
                del self.held[n]
                self.dropped.add(n)
                self.ever_dropped.add(n)
                self.emit("DROP", self.name, n)

    def tick(self):
        running = [n for n, h in self.held.items() if h["elapsed"] < HOLD]
        if not running:
            return False
        for n in running:
            self.held[n]["elapsed"] += 1
        return True

    def got_answer(self, hub, vetoes, n_hubs):
        """A whole GET_HELD answer from one hub (with the vetoes it gave). A held re-root whose
        hold has ended is applied only after whole answers from more than half the hub list
        since it ended (§4.3 'When a hold ends')."""
        for vb in vetoes:
            self.give_object(vb)
        ended = [n for n, h in self.held.items() if h["elapsed"] >= HOLD]
        if not ended:
            return
        self.asked_since_end.add(hub)
        # §4.3 (draft 39): the hub list is that of the state at the machine's head
        assert len(self.state.hubs) == n_hubs, (len(self.state.hubs), n_hubs)
        if len(self.asked_since_end) * 2 <= len(self.state.hubs):
            return
        for n in ended:
            e = self.W.ent[n]
            try:
                rr, form = E.accept_reroot(self.base, self._held_max(), self.W.nid,
                                           E.SignedEntry.decode(e["se"].encode()), ever_signers=self.ever_signers)
            except (Rejected, Malformed):
                del self.held[n]
                self.dropped.add(n)
                self.ever_dropped.add(n)
                self.emit("DROP", self.name, n)
                continue
            self._apply(n, rr)
            return

    def head_frame(self, name, fetched):
        """§8.1 (draft 36): a peer's HEAD names R as its last re-root. Without R's bytes, the machine
        fetches R by name (what a delivery would write follows) or, if nobody delivers it, counts it.
        Then the conflict alarm, once for each R, only if it holds R's bytes and R is not its own last,
        not one it has had as its last, and not one it holds now."""
        if not self._holds_bytes(name):
            if not fetched:
                self.unfetched[name] = self.unfetched.get(name, 0) + 1
                self.emit("UNFETCHED", self.name, name)
                return
            if name != self.head and name not in self.held:
                self.deliver(name)
        if (self._holds_bytes(name) and name != self.base_name and name not in self.had_last
                and name not in self.held and name not in self.alarmed):
            if len(self.alarmed) >= ALARMS_MAX:
                self.alarms_counted += 1                 # §4.3 (draft 39): counted, not raised
                return
            self.alarmed.add(name)
            self.emit("ALARM", self.name, "conflict", name)

    def admit_line(self):
        """README: the ordinary members (a..d) of the state at its head, less every one an entry it
        has held removes (the carried-removal list)."""
        W = self.W
        adm = sorted(W.short[m.peer_id] for m in self.state.members
                     if m.peer_id in W.short and m.peer_id not in self.carried)
        self.emit("ADMIT", self.name, ",".join(adm) if adm else "-")

    def end_state(self):
        keys_of = lambda n: [k for k, _ in self.W.ent[n]["se"].approvals]
        dropped = sorted(n for n in self.ever_dropped
                         if n != self.head and n not in self.held and (n in self.dropped or self._objected_stops(n)
                                                                  or self._vetoed(keys_of(n))))
        return OrderedDict([("last re-root", self.base_name), ("head", self.head),
                            ("holds (held re-roots)", list(self.held)), ("dropped for good", dropped)])


def run_case(g, case):
    W = World(g, case)
    defs = [d.split() for d in case["definitions"]]
    hub_names = next((d[1:] for d in defs if d[0] == "HUBLIST"), ["h"])
    hostile = next((d[1:] for d in defs if d[0] == "HOSTILE"), [])
    hubs = Hubs(hub_names, hostile)
    log = []
    machines = OrderedDict()
    for d in defs:
        if d[0] == "BASE":
            assert d[2] == "e0"
            machines[d[1]] = Machine(d[1], W, log)
            machines[d[1]].why = []
    objects = OrderedDict((n, OrderedDict([("kind", "re-root" if e["reroot"] else "entry"), ("epoch", e["epoch"]),
                                           ("entry_id", H(e["id"])), ("signed_entry", H(e["se"].encode()))]))
                          for n, e in W.ent.items())
    for ev in case["events"]:
        p = ev.split()
        if p[0] == "PUBLISH":
            log.append(ev)
            if ":" in p[1] and p[1].split(":", 1)[0] in hub_names:
                h, spec = p[1].split(":", 1)
                hubs.publish(h, spec, log)
            else:
                hubs.publish(hub_names[0], p[1], [])      # one-hub cases: no PASS lines
            continue
        m = machines[p[0]]
        kind = p[1]
        n_before = len(log)
        if kind == "TICKS":
            for _ in range(int(p[2])):
                if m.held and any(h["elapsed"] < HOLD for h in m.held.values()):
                    log.append("TICK %s" % m.name)
                    m.tick()
            continue
        if kind == "DELIVER":
            name = p[2]
            if name == m.head or name in m.held:
                continue                                  # writes nothing
            log.append("DELIVER %s %s" % (m.name, name))
            m.deliver(name)
        elif kind == "VETO":
            log.append("VETO %s %s" % (m.name, p[2]))
            vb = W.veto(p[2])
            objects[("objection " if p[2].startswith("obj:") else "veto ") + p[2]] = OrderedDict(
                [("kind", "objection" if vb[0] == 0x14 else "veto"), ("bytes", H(vb))])
            m.give_object(vb)
        elif kind == "BADOBJ":
            log.append("BADOBJ %s %s" % (m.name, p[2]))
            ob = W.objection(p[2], "bad")
            objects["bad objection " + p[2]] = OrderedDict([("kind", "objection by the key of seed 4F"), ("bytes", H(ob))])
            m.give_object(ob)
        elif kind == "HUBS":
            log.append("HUBS %s" % m.name)
            vb = [W.veto(s) for s in hubs.answer(hub_names[0])]
            m.got_answer(hub_names[0], vb, 1) if len(hub_names) == 1 else None
            if len(hub_names) > 1:
                for h in hub_names:                       # 'more than half, with every published veto'
                    m.got_answer(h, [W.veto(s) for s in sorted({x for hh in hub_names for x in hubs.vetoes[hh]})],
                                 len(hub_names))
        elif kind == "ASK":
            h = p[2]
            given = hubs.answer(h)
            log.append("ASK %s %s %s" % (m.name, h, ",".join(given) if given else "-"))
            m.got_answer(h, [W.veto(s) for s in given], len(hub_names))
        elif kind == "HEAD":
            fetched = p[3] == "True"
            log.append("HEAD %s %s %s" % (m.name, p[2], "fetched" if fetched else "unfetched"))
            m.head_frame(p[2], fetched)
        elif kind == "RESTART":
            log.append("RESTART %s" % m.name)          # holds, vetoes and dropped ids are on disk
            m.asked_since_end = set()
        else:
            raise AssertionError(ev)
        if W.has_members and len(log) > n_before:
            m.admit_line()
    end = OrderedDict((n, m.end_state()) for n, m in machines.items())
    why = [(m.name, o, r) for m in machines.values() for o, r in m.why]
    return W, objects, log, end, why


def summarise(log):
    """A run of two or more TICK lines of one machine as the case files write it."""
    out, i = [], 0
    while i < len(log):
        if log[i].startswith("TICK "):
            who = log[i]
            n, others = 0, []
            while i < len(log) and (log[i] == who or log[i].startswith("> ")):
                if log[i] == who:
                    n += 1
                else:
                    others.append(log[i])
                i += 1
            if n == 1 and not others:
                out.append(who)
                continue
            out.append("# %d %s lines (one a second), and in them:" % (n, who))
            out += others if others else ["# (nothing)"]
        else:
            out.append(log[i])
            i += 1
    return out


def main(cases_dir, out_dir, full_log_path=None):
    g = Gen(cases_dir)
    g.run()
    t2 = os.path.join(cases_dir, "tier2")
    os.makedirs(out_dir, exist_ok=True)
    summary, full = OrderedDict(), []
    for fn in sorted(x for x in os.listdir(t2) if x.startswith("t2-kb-") and x.endswith(".json")):
        with open(os.path.join(t2, fn)) as f:
            case = json.load(f)
        W, objects, log, end, why = run_case(g, case)
        short = summarise(log)
        ok_t = short == case["trace"]
        ok_e = json.loads(json.dumps(end)) == case["at the end"]
        summary[case["id"]] = "agrees" if ok_t and ok_e else "DISAGREES"
        if not (ok_t and ok_e):
            summary[case["id"] + " diff"] = {"mine": short, "case": case["trace"], "end mine": end, "end case": case["at the end"]}
        rec = OrderedDict([("case", case["id"]), ("rows", case.get("rows")), ("what", case["what"]),
                           ("world", W.variant),
                           ("network_id", H(W.nid)), ("objects", objects),
                           ("log, TICK runs summarised as in the case", short), ("full log lines", len(log)),
                           ("at the end", end),
                           ("why (not part of the log)", [OrderedDict([("machine", a), ("object", o), ("reason", r)])
                                                          for a, o, r in why]),
                           ("trace agrees", ok_t), ("at the end agrees", ok_e)])
        with open(os.path.join(out_dir, fn), "w") as f:
            json.dump(rec, f, indent=1)
            f.write("\n")
        full += ["# %s (%s)" % (case["id"], case.get("rows"))] + case["definitions"] + log + ["RESET"]
    if full_log_path:
        with open(full_log_path, "w") as f:
            f.write("\n".join(full) + "\n")
    return summary


# ---- §4.3 "When a hold ends" and §8.1's GET_HELD / HELD_END (control drafts 59, 60, 61, 65) -------------------

HELD_END_MAX = 6


def held_end(nonce, base, vetoes=(), objected=(), held=()):
    """§8.1 (draft 59; draft 65: objected key records): HELD_END (0x2B): nonce[8], base[32], vetoes[1] and that many
    34-byte key records, objected[1] and that many 34-byte key records, held[1] and that many entry_ids."""
    assert len(nonce) == 8 and len(base) == 32
    out = nonce + base
    for items, size in ((vetoes, 34), (objected, 34), (held, 32)):
        assert all(len(x) == size for x in items)
        out += bytes([len(items)]) + b"".join(items)
    return out


def parse_held_end(b):
    """Malformed: a count above 6, or bytes left over (or too few)."""
    if len(b) < 41:
        raise Malformed("HELD_END: short")
    nonce, base, i, out = b[:8], b[8:40], 40, []
    for size in (34, 34, 32):
        if i >= len(b):
            raise Malformed("HELD_END: short")
        n = b[i]
        i += 1
        if n > HELD_END_MAX:
            raise Malformed("HELD_END: a count above 6")
        if i + n * size > len(b):
            raise Malformed("HELD_END: short")
        out.append([b[i + k * size:i + (k + 1) * size] for k in range(n)])
        i += n * size
    if i != len(b):
        raise Malformed("HELD_END: bytes left over")
    return nonce, base, out[0], out[1], out[2]


def parse_get_held(b):
    if len(b) != 8:
        raise Malformed("GET_HELD: no nonce (it carries nonce[8], draft 59)")
    return b


class HoldEnd:
    """One machine's side of the end of its holds. `hubs`: the hub list at its head (names); `me_hub`: this machine's
    own name if it is one of them (its own holdings count as one whole answer, draft 61)."""

    def __init__(self, m, hubs, me_hub=None):
        self.m, self.hubs, self.me_hub = m, list(hubs), me_hub
        self.seq = 0                      # a logical clock: every ask and every hold's end takes the next number
        self.ended_at = {}                # held re-root -> seq when its hold ended
        self.sent = {}                    # hub -> {nonce: seq of the ask}
        self.next_nonce = {}
        self.answers = []                 # every HELD_END taken: judged by itself, whenever the machine decides
        self.counted = OrderedDict()
        self.wanted = []                  # named re-roots it was never given: asked for by name

    def _count(self, why):
        self.counted[why] = self.counted.get(why, 0) + 1

    def end_hold(self, name):
        self.seq += 1
        self.m.held[name]["elapsed"] = HOLD
        self.ended_at[name] = self.seq

    def ask(self, hub):
        """GET_HELD with a nonce this machine has not sent on that session before (a counter from 1)."""
        self.seq += 1
        n = self.next_nonce.get(hub, 1)
        self.next_nonce[hub] = n + 1
        nonce = n.to_bytes(8, "little")
        self.sent.setdefault(hub, {})[nonce] = self.seq
        return nonce

    def _binds(self, key):
        """Draft 60, draft 65: a named objected key binds only when it approves a re-root this machine holds under step
        3's hold (two tokens and a brand-new signer key)."""
        m = self.m
        return any(key in h["keys"] and h["form"] == E.BRAND_NEW for h in m.held.values())

    def _has_reroot(self, eid):
        m = self.m
        name = m.W.by_id.get(eid)
        return name is not None and (name in m.held or name in m.chain or name in m.had_last or name in m.ever_dropped
                                     or name in m.dropped or name in m.refused)

    def on_head(self, hub):
        """§4.3 (draft 59): a HEAD never ends an answer."""

    def on_held_end(self, hub, b):
        """Kept, and judged whenever the machine decides (§4.3: whole when its HELD_END has come AND the machine has
        everything it names; each ask's answer is judged by itself, and a whole one stays whole)."""
        try:
            nonce, base, vetoes, objected, held = parse_held_end(b)
        except Malformed:
            self._count("HELD_END malformed")
            return "malformed"
        at = self.sent.get(hub, {}).get(nonce)
        if at is None:
            self._count("HELD_END with a nonce this machine never sent on that session")
            return "dropped"
        ans = dict(hub=hub, at=at, base=base, vetoes=vetoes, objected=objected, held=held, whole=False)
        self.answers.append(ans)
        if self._is_whole(ans):
            return "whole"
        for eid in held:
            if not self._has_reroot(eid) and eid not in self.wanted:
                self.wanted.append(eid)           # asked for by name (GET_ENTRIES)
        return "not whole"                         # the caller asks that hub again with a new nonce

    def _is_whole(self, ans):
        m = self.m
        if ans["whole"]:
            return True                            # a whole answer stays whole
        if ans["base"] == m.base_id:
            in_force = {v for v, _by in m.vetoes} | set(self._listed_vetoes())
            if any(v not in in_force for v in ans["vetoes"]):
                return False
            if any(self._binds(k) and k not in m.objected for k in ans["objected"]):
                return False
            if any(not self._has_reroot(eid) for eid in ans["held"]):
                return False
        ans["whole"] = True
        return True

    def counts_for(self, name):
        """The hubs whose whole answer came to an ask sent after `name`'s hold ended (and itself, if it is a hub)."""
        end = self.ended_at.get(name, 0)
        got = {a["hub"] for a in self.answers if a["hub"] in self.hubs and a["at"] > end and self._is_whole(a)}
        if self.me_hub is not None:
            got.add(self.me_hub)
        return got

    def _listed_vetoes(self):
        """Keys vetoed here only through a held re-root's own list of vetoes count as vetoed (CN139)."""
        out = []
        for n in self.m.held:
            rr = E.Reroot.decode(self.m.W.ent[n]["se"].body.change)
            out += [v for v, _by in rr.vetoes]
        return out

    def decide(self):
        """§4.3 (draft 61): for each held re-root whose hold has ended, the hubs whose whole answer came to an ask sent
        after THAT re-root's hold ended; a hub counts its own holdings as one whole answer. More than half of the hub
        list: the four steps again, then applied."""
        m = self.m
        for n in [n for n, h in m.held.items() if h["elapsed"] >= HOLD]:
            got = self.counts_for(n)
            if len(got) * 2 <= len(self.hubs):
                continue
            e = m.W.ent[n]
            try:
                rr, _form = E.accept_reroot(m.base, m._held_max(), m.W.nid, E.SignedEntry.decode(e["se"].encode()),
                                            ever_signers=m.ever_signers)
            except (Rejected, Malformed):
                del m.held[n]
                m.dropped.add(n)
                m.ever_dropped.add(n)
                m.emit("DROP", m.name, n)
                continue
            m._apply(n, rr)
            return n
        return None
