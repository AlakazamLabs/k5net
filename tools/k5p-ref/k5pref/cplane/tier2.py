"""Tier 2 of the control-plane vectors, part KD: one machine (charlie) given a
scripted sequence of objects. For each case: build every object's bytes from
its definition line, give them to this reference's own machine (machine.py,
from the spec alone) in the order of `events`, log the lines, and compare with
the case's `trace` and `at the end`.

What the lines leave open is fixed by the case files' README (vectors/control,
"What the definition lines leave open"), and used here as it says, including
its rows 105 (an unlisted key's approval record carries key_index n_admin) and
106 (two re-roots whose lines differ only in name: time 1000 and 1001, and rb is
the one with the higher entry_id), added at vectors-control c669011.
"""

from ..wire import rep
from .. import stated as ST
import json
import os
from collections import OrderedDict

from ..primitives.kdf import HASH
from . import entry as E
from . import objects as O
from .keys import Hybrid
from .machine import Machine
from .state import Malformed, Member, apply_change, check_readme_state, check_well_formed, encode_name, le
from .tier1 import Gen, H, sign_entry
from ..handshake import peer_id as derive_peer_id
from ..primitives import KEM_keygen
from ..primitives.curve25519 import public_key as x25519_public
import ipaddress

NEW_DEVICE_SEEDS = {"bravo2": 0x2F, "alpha2": 0x30}
# K5net: every CN95 case with routine_need 1 waits for draft 32 (key replacement two tokens always)
SKIP = {}
# Where a case disagrees because the README leaves it open or builds what it can't (asked of K5net):
FINDINGS = {}         # KD-26 and KD-28 fixed at vectors-control 0ab8c49
_OLD_FINDINGS = {
    "T2-KD-26": "README fault: in the world of w01..w70, e1 is the state after the 70th add, at real epoch 71, but "
                "r1's line gives epoch 5, so §4.3 step 1 refuses r1 (not above the entries held); the notices are "
                "stamped 5 to match r1, so the README must give the large world's re-roots (and their notices) "
                "epochs above 71",
    "T2-KD-28": "README gap: two notices end at one event (r2 ends n0 and nh); this machine writes END lines in "
                "ascending notice_id (nh's id is lower), the case by name; the README doesn't fix the order",
}
TOP = 1000
ROLE = {"admin": (1,), "member": (2, 3, 4), "signer": (5,)}


class World2:
    """A network as a tier 2 case's ROOT e1 line describes it."""

    def __init__(self, g, remove_need, routine_need, large=False, spare=False):
        self.g = g
        w = g.w
        self.w = w
        if (remove_need, routine_need) == (1, 2):
            st0, e0, nid = g.state0, g.e0, g.network_id
            e1_se, st1 = g.chain["e1"]
            self.variant = "CV2's e0 and e1 (tier 1)"
        else:
            st0 = w.state0()
            st0.remove_need, st0.routine_need = remove_need, routine_need
            body0 = E.Body(bytes(32), 0, bytes(32), E.BIRTH, st0.encode(), st0.hash())
            e0, _ = sign_entry(w, st0, body0, ["tokA", "tokB", "tokC"])
            nid = E.entry_id(body0.encode())
            E.accept_birth(E.SignedEntry.decode(e0.encode()), nid)
            b1 = g.cases["cv2"]["build"][0]
            change = w.member(b1["change"]["member record"]).encode()
            st1 = apply_change(st0, 0x01, change)
            body1 = E.Body(nid, 1, E.entry_id(body0.encode()), 0x01, change, st1.hash())
            e1_se, _ = sign_entry(w, st0, body1, ["tokA", "tokB"][:routine_need])
            E.accept_ordinary(st0, E.entry_id(body0.encode()), 0, nid, E.SignedEntry.decode(e1_se.encode()))
            self.variant = ("a second network born as CV1's with remove_need %d and routine_need %d; "
                            "its e1 adds charlie as CV2's e1 does, approved by %s"
                            % (remove_need, routine_need, ", ".join(["tokA", "tokB"][:routine_need])))
        self.e0_id = E.entry_id(e0.body.encode())
        self.chain = [(self.e0_id, 0, bytes(32)), (E.entry_id(e1_se.body.encode()), 1, self.e0_id)]
        self.large = {}
        if spare:
            # README: a second role-5 member, added after CV2's e1 by one entry (tokA, tokB)
            dev = Hybrid(rep(0x7A, 32))
            ek, _ = KEM_keygen(rep(0xAA, 64))
            m = Member(peer_id=derive_peer_id(dev.ed_pk, dev.mldsa_pk), name=encode_name("spare"), role=5, flags=0,
                       v4=ipaddress.IPv4Address("198.18.0.30").packed, v6=ipaddress.IPv6Address("2001:2:0:30::1").packed,
                       ed=dev.ed_pk, mldsa=dev.mldsa_pk, S=x25519_public(rep(0x9A, 32)), ekS=ek, counter=0, suites=1)
            self.large["spare"] = m.peer_id
            prev_id, prev_ep = self.chain[-1][0], self.chain[-1][1]
            st_new = apply_change(st1, 0x01, m.encode())
            body = E.Body(nid, prev_ep + 1, prev_id, 0x01, m.encode(), st_new.hash())
            se, _ = sign_entry(w, st1, body, ["tokA", "tokB"])
            E.accept_ordinary(st1, prev_id, prev_ep, nid, E.SignedEntry.decode(se.encode()))
            self.chain.append((E.entry_id(body.encode()), body.epoch, prev_id))
            st1, e1_se = st_new, se
            self.variant += "; then the member spare (role 5) as the README says (e1 is the state after it)"
        if large:
            # README: 70 ordinary members w01..w70 after CV2's e1, one entry each (0x01, tokA, tokB);
            # each seed is the two bytes (K, i) repeated; 'e1' then names the state after the last
            for i in range(1, 71):
                seed = lambda k, n: ST.made(bytes([k, i]) * (n // 2))
                dev = Hybrid(seed(0xD1, 32))
                ek, _ = KEM_keygen(seed(0xD3, 64))
                m = Member(peer_id=derive_peer_id(dev.ed_pk, dev.mldsa_pk), name=encode_name("w%02d" % i), role=2,
                           flags=0, v4=ipaddress.IPv4Address("198.18.0.%d" % (150 + i)).packed,
                           v6=ipaddress.IPv6Address("2001:2:0:%x::1" % (0x200 + i)).packed, ed=dev.ed_pk,
                           mldsa=dev.mldsa_pk, S=x25519_public(seed(0xD2, 32)), ekS=ek, counter=0, suites=1)
                self.large["w%02d" % i] = m.peer_id
                prev_id, prev_ep = self.chain[-1][0], self.chain[-1][1]
                st_new = apply_change(st1, 0x01, m.encode())          # checks all of §3 (raises if not)
                body = E.Body(nid, prev_ep + 1, prev_id, 0x01, m.encode(), st_new.hash())
                se, _ = sign_entry(w, st1, body, ["tokA", "tokB"])
                E.accept_ordinary(st1, prev_id, prev_ep, nid, E.SignedEntry.decode(se.encode()))
                self.chain.append((E.entry_id(body.encode()), body.epoch, prev_id))
                st1, e1_se = st_new, se
            self.variant += "; then w01..w70 as the README's KD table says (e1 is the state after w70)"
        self.state0, self.state1, self.network_id = st0, st1, nid
        self.e0, self.e1 = e0, e1_se
        self.e1_id = E.entry_id(e1_se.body.encode())
        self.e1_epoch = e1_se.body.epoch
        self.pids = {n: w.pid(d) for n, d in (("alpha", "dev_alpha"), ("bravo", "dev_bravo"), ("charlie", "dev_charlie"),
                                               ("signer", "dev_signer"), ("hub", "dev_hub"))}
        self.new_devices = {}
        for n, seed in NEW_DEVICE_SEEDS.items():
            h = Hybrid(rep(seed, 32))
            self.new_devices[n] = h
            self.pids[n] = derive_peer_id(h.ed_pk, h.mldsa_pk)
        self.pids.update(self.large)
        # README: the new peer of an ADD is the member of that name in the log cases' table
        from .logcase import World as LogWorld
        lw = LogWorld(g)
        self.add_records = {}
        for n, key in (("delta", "kd"), ("xray", "kx"), ("yoke", "ky"), ("whisky", "kw")):
            rec = lw.member_record(n, key)
            self.add_records[n] = rec
            self.pids[n] = rec.peer_id
        self.hb = O.heartbeat(w.hybrids["signer_active"], nid, st1.signer_gen, TOP, self.e1_epoch, self.e1_id)


def note_ids(note):
    """The ids a case's note fixes: 'the notice_id of X is the byte YY repeated', ', of Z the byte
    WW', and a range 'of q01 to q10 is the byte 01 to 0A repeated'."""
    import re
    ids = {}
    for a, b, x, y in re.findall(r"of (\S+) to (\S+) is the byte ([0-9A-Fa-f]{2}) to ([0-9A-Fa-f]{2})", note):
        pa, pb = re.match(r"(\D*)(\d+)$", a), re.match(r"(\D*)(\d+)$", b)
        width = len(pa.group(2))
        for k, n in enumerate(range(int(pa.group(2)), int(pb.group(2)) + 1)):
            ids["%s%0*d" % (pa.group(1), width, n)] = rep(int(x, 16) + k, 8)
    for name, x in re.findall(r"of (\S+?) (?:is )?the byte ([0-9A-Fa-f]{2})(?! to)", note):
        if name not in ids:
            ids[name] = rep(int(x, 16), 8)
    return ids


def object_id(case, name):
    """README: the first 8 bytes of HASH("<case id>/<object name>"), unless the case's note gives
    the id."""
    fixed = note_ids(case.get("note", ""))
    if name in fixed:
        return fixed[name]
    return HASH(("%s/%s" % (case["id"], name)).encode("ascii"))[:8]


def add_rules(W, pairs):
    """README (RULE lines, T2-KD-17, 18, 23, 37): one more entry after the world's own: 0x06 (set rules), tokA and tokB,
    co-signed by the active key, whose rules are CV2 e1's one rule and then, for each RULE line in order, from_kind 2 and
    from the first member's peer_id, to_kind 2 and to the second's, proto 0, ports 0 to 65535. The ROOT line's e1 is the
    state after it (real epoch 2)."""
    from .state import Rule, encode_rules
    rules = list(W.state1.rules) + [Rule(2, W.pids[a], 2, W.pids[b], 0, 0, 65535) for a, b in pairs]
    change = encode_rules(rules)
    new = apply_change(W.state1, 0x06, change)
    body = E.Body(W.network_id, W.e1_epoch + 1, W.e1_id, 0x06, change, new.hash())
    se, _ = sign_entry(W.w, W.state1, body, ["tokA", "tokB"])
    se = E.SignedEntry.decode(se.encode())
    E.accept_ordinary(W.state1, W.e1_id, W.e1_epoch, W.network_id, se)
    W.chain.append((E.entry_id(body.encode()), body.epoch, W.e1_id))
    W.state1, W.e1 = new, se
    W.e1_id, W.e1_epoch = E.entry_id(body.encode()), body.epoch
    W.hb = O.heartbeat(W.w.hybrids["signer_active"], W.network_id, new.signer_gen, TOP, W.e1_epoch, W.e1_id)
    W.variant += "; then 0x06 (tokA, tokB) adding %s (e1 is the state after it)" % ", ".join(
        "a rule %s -> %s" % p for p in pairs)


# README ("The machine's running time", T2-KD-53): a case judged by the monitor and not by its trace. The trace is that of a
# machine that saved the pass's time with another write; this machine saves on its running minute alone, so it is given
# this many more TICK events after the case's own and before the last SESSION, and its log goes to the monitor.
MONITOR_JUDGED = {"T2-KD-53": 30}


def events_of(case):
    """The case's events; for a monitor-judged case, the extra TICKs before its last SESSION (README)."""
    ev = list(case["events"])
    extra = MONITOR_JUDGED.get(case["id"])
    if extra:
        i = max(k for k, e in enumerate(ev) if e.split()[0] == "SESSION")
        ev[i:i] = ["TICK"] * extra
    return ev


def unheld_tick(lines):
    """At which TICK after the last RESTART the first '> UNHELD' line came (None if none came after it)."""
    start = max((k for k, x in enumerate(lines) if x.startswith("RESTART ")), default=None)
    if start is None:
        return None
    n = 0
    for x in lines[start + 1:]:
        if x.startswith("TICK "):
            n += 1
        elif x.startswith("> UNHELD "):
            return n
    return None


def holder_case(case):
    """README: the holder's cases are T2-KD-43 on (every second its own TICK, every line in the trace, and 'passes held
    as holder' at the end)."""
    return int(case["id"].split("-")[-1]) >= 43


def build_pass(W, case, d, at, objs, names):
    """README: a pass's head is the machine's head when the case begins (e1), its heartbeat signer_gen 1, issued 1000, of
    that head. A pass whose epoch is the epoch of a re-root the case defines (T2-KD-50's h5) is made after that re-root:
    its head is that re-root's entry_id, its heartbeat is of that head, and its approvals count places in that re-root's
    admin list (of two with that epoch, the one whose name sorts first). Any other epoch: made on e1."""
    w = W.w
    name, epoch, holder, appr, targets, secs = d[1:7]
    pid_ = object_id(case, name)
    toks = [w.tokens[t] for t in appr.split(",")]
    roots = sorted(n for n, a in at.items() if n != "e1" and a["reroot_epoch"] == int(epoch) and a["epoch"] == int(epoch)
                   and objs.get(n) is not None and objs[n]["kind"] == "entry" and "reroot_change" in objs[n]["record"])
    if roots:
        r = at[roots[0]]
        head, st = r["id"], r["state"]
        hb = O.heartbeat(w.hybrids["signer_active"], W.network_id, st.signer_gen, TOP, r["epoch"], head)
    else:
        head, st, hb = W.e1_id, W.state1, W.hb
    u = O.pass_unsigned(network_id=W.network_id, pass_id=pid_, epoch=int(epoch), head=head,
                        holder=W.pids[holder], dur=int(secs), targets=[W.pids[t] for t in targets.split(",")], hb=hb)
    dg = O.token_digest(b"k5r pass", u)
    idx = lambda t: st.key_index(t.record) if t.record in st.admin else len(st.admin)  # README row 105: n_admin
    apps = sorted((idx(t), t.sign_digest(dg)) for t in toks)
    pb = u + b"".join(bytes([i]) + s for i, s in apps)
    names[("pass", pid_)] = name
    objs[name] = dict(kind="pass", bytes=pb, record={"pass_id": H(pid_), "digest": H(dg), "pass": H(pb),
                                                      "approvals": len(apps), "made on": roots[0] if roots else "e1"})


class HolderSide:
    """The machine's holder side in a tier 2 case (T2-KD-43 on): passholder.Holder on the machine's own KD machine, its
    lines written as the README's log format says (TAKEN, REFUSE, UNHELD, PRESENT, OPENTO). Its own lines (the holder's
    record format) go to `self.hlog`; the refusal reasons go to the machine's 'why'."""

    def __init__(self, W, m, log, names):
        from .passholder import Holder
        self.W, self.m, self.log = W, m, log
        self.pname = {pid: n for n, pid in W.pids.items()}
        self.hlog = []
        self.sent = []
        self.h = Holder("charlie", W.pids["charlie"], W.network_id, self.hlog,
                        lambda s, b, label: self.sent.append((label, self.peer_of[s])), m)
        self.peer_of = {}
        self.n = 0
        self.gone = []

    def _gone(self, start):
        self.gone += [x.split()[3] for x in self.hlog[start:] if x.startswith("> GONE charlie ")]

    def take(self, b, name):
        start, n = len(self.hlog), len(self.sent)
        if self.h.take_file(b, name):
            self.log.append("> TAKEN charlie %s" % name)
            self.present(n)
        else:
            self.log.append("> REFUSE charlie %s" % name)
            self.m.why.append((len(self.log) - 1, name, self.hlog[-1].split(" ", 5)[-1]))

    def session(self, peer):
        """README: a new session with that peer; none with a peer it admits on no path (it then presents nothing)."""
        pid = self.W.pids[peer]
        if not self.m.admitted(pid):
            return
        self.n += 1
        sid = "S%d" % self.n
        self.peer_of[sid] = peer
        n = len(self.sent)
        self.h.session_up(sid, pid)
        self.present(n)

    def present(self, n):
        for label, peer in sorted(self.sent[n:]):
            self.log.append("> PRESENT charlie %s %s" % (label, peer))

    def tick(self):
        start = len(self.hlog)
        self.h.runs(1)
        self._gone(start)

    def restart(self):
        start = len(self.hlog)
        self.h.restart(0)
        self.peer_of = {}
        self._gone(start)

    def reroot(self):
        held = list(self.h.passes)
        self.h.accept_reroot(self.m.reroot_name)
        self.gone += held

    def unheld(self):
        for label in sorted(self.gone):
            self.log.append("> UNHELD charlie %s" % label)
        self.gone = []

    def opento(self, held_before):
        if not (held_before or self.h.passes):
            return
        peers = sorted(self.pname[p] for p in set().union(*[x["targets"] for x in self.h.passes.values()])
                       if self.h.lease_state(p) == "Passed") if self.h.passes else []
        self.log.append("> OPENTO charlie %s" % (",".join(peers) if peers else "-"))


def run_case(g, case):
    defs = [d.split() for d in case["definitions"]]
    root0 = next(d for d in defs if d[0] == "ROOT" and d[3] == "-")
    assert root0[1] == "e1" and root0[2] == "0" and root0[4] == "tokA,tokB,tokC"
    W = World2(g, int(root0[8]), int(root0[9]), large="w01=member" in root0[5], spare="spare=signer" in root0[5])
    rule_pairs = [(d[1], d[2]) for d in defs if d[0] == "RULE"]
    if rule_pairs:
        add_rules(W, rule_pairs)
    w = W.w
    # the members of e1, as the line names them
    roles = dict(x.split("=") for x in root0[5].split(","))
    for n, r in roles.items():
        pid = W.pids[n]
        if r == "hub":
            assert W.state1.hub(pid) is not None
        else:
            assert W.state1.member(pid).role in ROLE[r], (n, r)
    objs = OrderedDict()          # name -> dict(kind, bytes, ...)
    faults = []                   # README faults: a state built from it that §3 calls malformed
    at = {"e1": dict(id=W.e1_id, epoch=W.e1_epoch, state=W.state1, reroot_epoch=0)}
    names = {pid: n for n, pid in W.pids.items()}
    universe = []
    for n in list(roles) + [d[4] for d in defs if d[0] == "REKEY"] + [d[3] for d in defs if d[0] == "ADD"]:
        if n != "charlie" and W.pids[n] not in universe:
            universe.append(W.pids[n])

    def entry_from(name, prev, ct, change, approvers):
        p = at[prev]
        new = apply_change(p["state"], ct, change)
        body = E.Body(W.network_id, p["epoch"] + 1, p["id"], ct, change, new.hash())
        se, rec = sign_entry(w, p["state"], body, approvers)
        at[name] = dict(id=E.entry_id(body.encode()), epoch=body.epoch, state=new, reroot_epoch=p["reroot_epoch"])
        objs[name] = dict(kind="entry", bytes=se.encode(), record=rec)

    # README row 106: build one with time 1000 and one with 1001; rb is whichever id is higher (swapped below)
    reroot_time = {"rb": 1001} if case["id"] in ("T2-KD-21", "T2-KD-22") else {}
    for d in defs:
        k = d[0]
        if k == "ROOT" and d[3] != "-":
            name, epoch, base, admin, members, removed, lifted, rmn, rtn, appr = d[1:11]
            p = at[base]
            st = p["state"].copy()
            st.admin = [w.tokens[t].record for t in admin.split(",")]
            st.remove_need, st.routine_need = int(rmn), int(rtn)
            assert dict(x.split("=") for x in members.split(",")) == roles
            # README: the removed and lifted lists the line gives (lifted: notice names)
            st.removed = [] if removed == "-" else [W.pids[x] for x in removed.split(",")]
            st.lifted = [] if lifted == "-" else [object_id(case, x) for x in lifted.split(",")]
            st.normalise()
            try:
                check_well_formed(st)
            except Malformed as e:
                faults.append("%s: the re-root's state is malformed (%s)" % (name, e))
            check_readme_state(st, "%s: the re-root %s" % (case["id"], name))
            rr = E.Reroot(0, reroot_time.get(name, 1000), p["reroot_epoch"], st)
            body = E.Body(W.network_id, int(epoch), p["id"], E.REROOT, rr.encode(), st.hash())
            se, rec = sign_entry(w, p["state"], body, appr.split(","))
            rec["reroot_change"] = {"flags": 0, "time": rr.time, "base_epoch": p["reroot_epoch"]}
            at[name] = dict(id=E.entry_id(body.encode()), epoch=int(epoch), state=st, reroot_epoch=int(epoch))
            objs[name] = dict(kind="entry", bytes=se.encode(), record=rec)
        elif k == "NOTICE":
            name, target, epoch, appr = d[1:5]
            nid = object_id(case, name)
            nb, dg = O.notice([w.tokens[t] for t in appr.split(",")], W.network_id, nid, W.pids[target], int(epoch))
            names[("notice", nid)] = name
            objs[name] = dict(kind="notice", bytes=nb, record={"notice_id": H(nid), "digest": H(dg), "notice": H(nb)})
        elif k == "LIFT":
            name, prev, ids, appr = d[1:5]
            idl = [object_id(case, x) for x in ids.split(",")]
            entry_from(name, prev, 0x08, bytes([len(idl)]) + b"".join(idl), appr.split(","))
        elif k == "REMOVE":
            name, prev, target, appr = d[1:5]
            entry_from(name, prev, 0x02, W.pids[target], appr.split(","))
        elif k == "ADD":
            name, prev, new, role, appr = d[1:6]
            assert role == "member"
            entry_from(name, prev, 0x01, W.add_records[new].encode(), appr.split(","))
        elif k == "REKEY":
            name, prev, old, new, appr = d[1:6]
            o = at[prev]["state"].member(W.pids[old])
            h = W.new_devices[new]
            rec = o.clone(peer_id=W.pids[new], ed=h.ed_pk, mldsa=h.mldsa_pk)
            entry_from(name, prev, 0x04, o.peer_id + rec.encode(), appr.split(","))
        elif k == "PASS":
            objs[d[1]] = None                       # built below, after every re-root of the case (README, T2-KD-50)
        elif k == "RULE":
            pass                                    # built into e1 above (add_rules)
        elif k == "MACHINE":
            assert d[1:] == ["charlie", "e1"]
        else:
            assert k == "ROOT"

    if case["id"] in ("T2-KD-21", "T2-KD-22") and at["rb"]["id"] < at["ra"]["id"]:
        objs["ra"], objs["rb"] = objs["rb"], objs["ra"]
        at["ra"], at["rb"] = at["rb"], at["ra"]
    if case["id"] in ("T2-KD-21", "T2-KD-22"):
        assert at["rb"]["id"] > at["ra"]["id"], "README row 106: rb's entry_id is the higher"
    for d in defs:
        if d[0] == "PASS":
            build_pass(W, case, d, at, objs, names)
    log = []
    m = Machine("charlie", W.network_id, W.chain, W.state1, W.state0, TOP, names, log)
    for t in ("tokA", "tokB", "tokC", "tokD"):
        names[("key", w.tokens[t].record)] = t
    m.my_pid = W.pids["charlie"]
    m.label_of[W.chain[-1][0]] = "e1"
    hs = HolderSide(W, m, log, names)

    def step(event, act):
        """One event: its line, the machine's lines, the holder side's (README: UNHELD after any PASSEND of the step),
        then OUT, then OPENTO on a step before or after which it holds a pass as holder."""
        log.append(event)
        held_before = bool(hs.h.passes)
        start = len(log)
        act()
        if any(x.startswith("> APPLY charlie ") for x in log[start:]):
            hs.reroot()
        hs.unheld()
        m.out(universe)
        hs.opento(held_before)

    for ev in events_of(case):
        p = ev.split()
        if p[0] == "TICKS":
            for _ in range(int(p[1])):
                step("TICK charlie", lambda: (m.tick(), hs.tick()))
            continue
        if p[0] == "TICK":
            step("TICK charlie", lambda: (m.tick(), hs.tick()))
            continue
        if p[0] == "RESTART":
            # README (draft 48): kept notices are lost, passes end; (drafts 109, 110) the holder's start
            step("RESTART charlie", lambda: (m.restart(), hs.restart()))
            continue
        if p[0] == "SESSION":
            step("SESSION charlie %s" % p[1], lambda: hs.session(p[1]))
            continue
        assert p[0] == "GIVE"
        name, sess = p[1], p[2]
        o = objs[name]
        if o["kind"] == "notice":
            step("GIVE charlie %s %s" % (name, sess), lambda: m.give_notice(o["bytes"], sess, name))
        elif o["kind"] == "entry":
            step("GIVE charlie %s %s" % (name, sess), lambda: m.give_entry(o["bytes"], name))
        elif sess == "file":
            step("GIVE charlie %s %s" % (name, sess), lambda: hs.take(o["bytes"], name))
        else:
            step("GIVE charlie %s %s" % (name, sess), lambda: m.give_pass(o["bytes"], W.pids.get(sess), name))

    lab = lambda nid: names.get(("notice", nid), nid.hex())
    end = OrderedDict([
        ("last re-root", m.reroot_name or "e1"),
        ("entries since", list(m.entries_since)),
        ("in force", sorted(lab(i) for i in m.in_force)),
        ("kept", sorted(lab(i) for i in m.kept)),
        ("admits nothing from", sorted(names[p] for p in universe if not m.admitted(p))),
        ("passes honoured", sorted(names.get(("pass", i), i.hex()) for i in m.passes))])
    if holder_case(case):
        end["passes held as holder"] = sorted(hs.h.passes)     # README: from T2-KD-43 on
    return W, objs, log, end, m.why, faults


def collapse_ticks(lines):
    """The case files abbreviate a run of TICK lines to its last block."""
    out, i = [], 0
    while i < len(lines):
        if lines[i] == "TICK charlie":
            j = i
            blocks = []
            while j < len(lines) and lines[j] == "TICK charlie":
                k = j + 1
                while k < len(lines) and lines[k].startswith("> "):
                    k += 1
                blocks.append(lines[j:k])
                j = k
            out.append("# %d TICK lines (one a second), each followed by its > lines; the last few:" % len(blocks))
            out += blocks[-1]
            i = j
        else:
            out.append(lines[i])
            i += 1
    return out


def main(cases_dir, out_dir, skip=()):
    g = Gen(cases_dir)
    g.run()
    t2 = os.path.join(cases_dir, "tier2")
    os.makedirs(out_dir, exist_ok=True)
    summary, full = OrderedDict(), []
    for fn in sorted(os.listdir(t2)):
        if not (fn.startswith("t2-kd-") and fn.endswith(".json")):
            continue
        with open(os.path.join(t2, fn)) as f:
            case = json.load(f)
        if case["id"] in skip:
            summary[case["id"]] = "skipped: " + skip[case["id"]]
            continue
        W, objs, log, end, why, faults = run_case(g, case)
        mine = log if holder_case(case) else collapse_ticks(log)
        agree_trace = mine == case["trace"]
        agree_end = json.loads(json.dumps(end)) == case["at the end"]
        judged = case["id"] in MONITOR_JUDGED
        if judged:
            at, at_trace = unheld_tick(log), unheld_tick(case["trace"])
            summary[case["id"]] = (("monitor-judged: " if agree_end else "DISAGREES (at the end): ")
                                   + "a machine that saves a pass's time on its running minute alone; > UNHELD at TICK %s "
                                     "after the RESTART (the trace's machine: %s), %d more TICKs given" % (
                                         at, at_trace, MONITOR_JUDGED[case["id"]]))
        else:
            summary[case["id"]] = ("agrees" if (agree_trace and agree_end) else
                                   "DISAGREES (finding: %s)" % FINDINGS[case["id"]] if case["id"] in FINDINGS else "DISAGREES") + (
                " (README faults: %s)" % "; ".join(faults) if faults else "")
        rec = OrderedDict([("case", case["id"]), ("rows", case["rows"]), ("what", case["what"]),
                           ("world", W.variant), ("README faults (states §3 calls malformed)", faults),
                           ("network_id", H(W.network_id)), ("e1", H(W.e1_id)),
                           ("objects", OrderedDict((n, dict(kind=o["kind"], length=len(o["bytes"]), bytes=H(o["bytes"]),
                                                             **o["record"])) for n, o in objs.items())),
                           ("log", log), ("at the end", end),
                           ("why (not part of the log)", [OrderedDict([("line", i + 1), ("object", o), ("reason", r)])
                                                          for i, o, r in why]),
                           ("trace agrees", agree_trace), ("at the end agrees", agree_end)]
                          + ([("judged by", "the monitor, not the trace (README, T2-KD-53)"),
                              ("this machine", "saves a pass's time on its running minute alone"),
                              ("extra TICKs before the last SESSION", MONITOR_JUDGED[case["id"]]),
                              ("> UNHELD at TICK after the RESTART", unheld_tick(log)),
                              ("the trace's > UNHELD at TICK", unheld_tick(case["trace"]))] if judged else []))
        base = os.path.join(out_dir, fn[:-5])
        with open(base + ".json", "w") as f:
            json.dump(rec, f, indent=1)
            f.write("\n")
        with open(base + ".log", "w") as f:
            f.write("\n".join(case["definitions"] + log) + "\n")
        full += ["# %s (%s)" % (case["id"], case["rows"])] + case["definitions"] + log + ["RESET"]
        if not (agree_trace and agree_end) and not (judged and agree_end):
            summary[case["id"] + " diff"] = {"mine": mine, "case": case["trace"], "end mine": end,
                                            "end case": case["at the end"]}
    with open(os.path.join(out_dir, "all-kd.log"), "w") as f:
        f.write("\n".join(full) + "\n")
    return summary
