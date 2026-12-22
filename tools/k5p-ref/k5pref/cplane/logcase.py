"""Tier 2 of the control-plane vectors, part KA: one machine's log, from
spec/k5p-control-v1.md alone: §2.4 (acceptance, and keeping an entry whose prev is not
the head), §4.1 (fork proofs, the walk back, proofs below the last re-root), §4.2 (the
freeze and its working state), §5.1 (an entry imported from a file is treated as if it
had arrived in a frame). Run on the t2-ka-* cases; the case files' README ("The log
format of a log case") fixes what the lines leave open and defines the STATE line."""

from ..wire import rep
from .. import stated as ST
import hashlib
import ipaddress
import json
import os
from collections import OrderedDict

from ..handshake import peer_id as derive_peer_id
from ..primitives import KEM_keygen
from ..primitives.curve25519 import public_key as x25519_public
from . import entry as E
from . import objects as O
from .keys import Hybrid
from .state import Hub, Malformed, Member, Rejected, apply_change, check_readme_state, encode_name, le
from .tier1 import Gen, H, sign_entry

NEW_MEMBERS = ["delta", "xray", "yoke", "zulu", "whisky"]
HUB_SEEDS = {"hub2": (1, 0x4B)}            # reference job 59: name -> (n, the seed byte)
KEY_SEEDS = {"kd": 0x91, "kx": 0x92, "ky": 0x93, "kw": 0x94}
# README gap (asked): which bit a badsig or badhash entry has flipped. Used here: the lowest
# bit of the first byte (of the co-signature's Ed25519 part; of state_hash).
FLIP = "the lowest bit of the first byte"


def state_text(st, names, keyname):
    mem = sorted((names[m.peer_id], keyname[m.S]) for m in st.members if names.get(m.peer_id) not in (None, "signer"))
    rem = sorted(names[p] for p in st.removed if p in names)
    return "([%s], [%s])" % (", ".join("('%s', '%s')" % x for x in mem), ", ".join("'%s'" % x for x in rem))


def state_hash_text(text):
    return hashlib.blake2b(text.encode("ascii"), digest_size=4).hexdigest()


class World:
    def __init__(self, g):
        w = g.w
        self.g, self.w = g, w
        self.nid = g.network_id
        se1, st1 = g.chain["e1"]
        self.e0 = (se1, st1)                               # the README's e0 is CV2's e1
        self.names = {w.pid(d): n for n, d in (("alpha", "dev_alpha"), ("bravo", "dev_bravo"),
                                               ("charlie", "dev_charlie"), ("signer", "dev_signer"))}
        self.devices = {"alpha": w.hybrids["dev_alpha"], "bravo": w.hybrids["dev_bravo"],
                        "charlie": w.hybrids["dev_charlie"]}
        self.keys = {"ka": w.static["alpha"], "kb": w.static["bravo"], "kc": w.static["charlie"],
                     "ka2": w.static["alpha_rotated"]}
        for k, b in KEY_SEEDS.items():
            ek, _ = KEM_keygen(rep(b + 0x10, 64))
            self.keys[k] = (x25519_public(rep(b, 32)), ek)
        self.keyname = {S: k for k, (S, _ek) in self.keys.items()}
        self.new = {}
        for n, name in enumerate(NEW_MEMBERS, 1):
            dev = Hybrid(rep(0x70 + n, 32))
            self.devices[name] = dev
            pid = derive_peer_id(dev.ed_pk, dev.mldsa_pk)
            self.names[pid] = name
            self.new[name] = (n, dev, pid)
        # README (22a6b99): the new peer of a rekey; device seeds as the notice cases' REKEY
        self.rekeyed = {}
        for name, b in (("alpha2", 0x30), ("bravo2", 0x2F)):
            dev = Hybrid(rep(b, 32))
            self.devices[name] = dev
            pid = derive_peer_id(dev.ed_pk, dev.mldsa_pk)
            self.names[pid] = name
            self.rekeyed[name] = (dev, pid)

    def pid(self, name):
        return next(p for p, n in self.names.items() if n == name)

    def hub_record(self, name):
        """A hub the tier 1 world does not have (reference job 59: a second hub for the node records): device seed, X25519
        secret and ML-KEM seed from HUB_SEEDS; 198.19.0.(1 + n) and 2001:2:0:ffff::(1 + n), ports 5000."""
        n, b = HUB_SEEDS[name]
        dev = Hybrid(ST.state("%s's device seed (32 bytes)" % name, rep(b, 32)))
        ek, _ = KEM_keygen(ST.state("%s's ML-KEM seed (64 bytes)" % name, rep(b + 0x10, 64)))
        return Hub(peer_id=derive_peer_id(dev.ed_pk, dev.mldsa_pk), ed=dev.ed_pk, mldsa=dev.mldsa_pk,
                   S=x25519_public(ST.state("%s's static X25519 secret (32 bytes)" % name, rep(b, 32))), ekS=ek, counter=0, suites=1,
                   addr4=ipaddress.IPv4Address("198.19.0.%d" % (1 + n)).packed, port4=5000,
                   addr6=ipaddress.IPv6Address("2001:2:0:ffff::%x" % (1 + n)).packed, port6=5000)

    def member_record(self, name, key):
        n, dev, pid = self.new[name]
        S, ek = self.keys[key]
        return Member(peer_id=pid, name=encode_name(name), role=2, flags=0,
                      v4=ipaddress.IPv4Address("198.18.0.%d" % (20 + n)).packed,
                      v6=ipaddress.IPv6Address("2001:2:0:%x::1" % (0x20 + n)).packed,
                      ed=dev.ed_pk, mldsa=dev.mldsa_pk, S=S, ekS=ek, counter=0, suites=1)


def build(W, case):
    """Every DEF line as a signed entry (or, where a BASE line names it, a two-token re-root)."""
    w = W.w
    bases = {d.split()[2] for d in case["definitions"] if d.startswith("BASE ")}
    ent = OrderedDict()                     # name -> dict(se, state, epoch, id, prev)
    se0, st0 = W.e0
    ent["e0"] = dict(se=se0, state=st0, epoch=se0.body.epoch, id=E.entry_id(se0.body.encode()), prev=None)
    for line in case["definitions"]:
        p = line.split()
        if p[0] != "DEF" or p[1] == "e0":
            if p[0] == "DEF":
                assert p[4] == "birth:alpha=ka,bravo=kb,charlie=kc" and p[5] == "ok"
            continue
        name, prev, epoch, change, how = p[1], p[2], int(p[3]) + 1, p[4], p[5]
        par = ent[prev]
        st = par["state"]
        kind, arg = change.split(":", 1)
        device = None
        if kind == "add":
            m, key = arg.split("=")
            if m in W.new:
                rec = W.member_record(m, key)
            else:
                # README: an add that names a member the world already has is that member's own record again
                rec = W.e0[1].member(W.pid(m))
                assert W.keyname[rec.S] == key
            ct, ch, appr = 0x01, rec.encode(), ["tokA", "tokB"]
        elif kind == "remove":
            ct, ch, appr = 0x02, W.pid(arg), ["tokC"]
        elif kind == "addhub":
            # §3.2: 0x05 adds a hub with a new peer_id; two tokens whatever R is
            ct, ch, appr = 0x05, W.hub_record(arg).encode(), ["tokA", "tokB"]
        elif kind == "rekey":
            # README (22a6b99): 0x04, tokA and tokB; the old record with the new device key and its peer_id
            m, m2 = arg.split("=")
            old = st.member(W.pid(m))
            dev, pid2 = W.rekeyed[m2]
            rec = old.clone(peer_id=pid2, ed=dev.ed_pk, mldsa=dev.mldsa_pk)
            ct, ch, appr = 0x04, old.peer_id + rec.encode(), ["tokA", "tokB"]
        elif kind == "bind":
            m, key = arg.split("=")
            old = st.member(W.pid(m))
            S, ek = W.keys[key]
            ct, ch, appr = 0x03, old.peer_id + le(old.counter + 1, 8) + S + ek + bytes([old.suites]), []
            device = m
        else:
            raise AssertionError(change)
        try:
            new = apply_change(st, ct, ch)
            sh = new.hash()
        except (Rejected, Malformed):
            new, sh = None, st.hash()        # an invalid change: its state_hash is the parent's (never accepted)
        if name in bases:
            assert ct == 0x03 or ct in (0x01, 0x02)
            check_readme_state(new, "%s: the re-root %s" % (case["id"], name))
            rr = E.Reroot(0, 1000, 0, new)
            body = E.Body(W.nid, epoch, par["id"], E.REROOT, rr.encode(), new.hash())
            se, _ = sign_entry(w, st, body, ["tokA", "tokB"])
        else:
            body = E.Body(W.nid, epoch, par["id"], ct, ch, sh)
            if how == "badhash":
                body.state_hash = bytes([sh[0] ^ 1]) + sh[1:]
            dsig_dev = None
            if device is not None:
                w.hybrids["_ka_" + device] = W.devices[device]
                dsig_dev = "_ka_" + device
            cosigner = {"oldgen": "_ka_oldgen", "standby": "signer_standby", "devkey": "dev_alpha"}.get(how, "signer_active")
            if how == "oldgen":
                w.hybrids["_ka_oldgen"] = Hybrid(rep(0x5E, 32))   # README (eb46527): a signer pair from seed 5E
            se, _ = sign_entry(w, st, body, appr, device=dsig_dev, cosigner=cosigner)
            if how == "badsig":
                se.cosign = bytes([se.cosign[0] ^ 1]) + se.cosign[1:]
        ent[name] = dict(se=se, state=new, epoch=epoch, id=E.entry_id(body.encode()), prev=prev,
                         reroot=name in bases, how=how)
    return ent


class LogMachine:
    def __init__(self, W, ent, base, start, log):
        self.W, self.ent, self.log = W, ent, log
        self.name = "m1"
        self.base = base
        self.by_id = {e["id"]: n for n, e in ent.items()}
        # the chain from e0 to `start`
        chain, x = [], start
        while x is not None:
            chain.append(x)
            x = ent[x]["prev"]
        self.chain = list(reversed(chain))
        self.state_of = {n: ent[n]["state"] for n in self.chain}
        self.kept = OrderedDict()          # name -> state after it (None until validated)
        self.frozen = False
        self.removed_any = set()
        self.half = set()                  # kept bodies that pass steps 2 to 4 but not the epoch rule (draft 46)
        self.walk = WalkLimits()           # §4.1 (draft 41): these logs have no clock, so a case is one round
        self.now = 0                       # job 78: a record that runs rounds sets it (at())
        self.walk_ends = False             # job 80 (C4.9): a walk's end; off in the log cases, which have none

    @property
    def head(self):
        return self.chain[-1]

    def emit(self, *w):
        self.log.append("> " + " ".join(w))

    def holds(self, name):
        return name in self.chain or name in self.kept

    def _validate(self, name, parent_state, parent):
        """§2.4 steps 2 to 4 at the parent (with its network_id and prev). Returns (state, epoch_ok):
        a body that passes them but not step 1's epoch rule is a fork proof's half and nothing else
        (control draft 46): no valid entry, it removes nobody (§4.2)."""
        e = self.ent[name]
        se = E.SignedEntry.decode(e["se"].encode())
        pe = self.ent[parent]
        st = E.accept_ordinary(parent_state, pe["id"], pe["epoch"], self.W.nid, se, check_epoch=False)
        return st, se.body.epoch == pe["epoch"] + 1

    def _parent_state(self, parent):
        if parent in self.state_of:
            return self.state_of[parent]
        return self.kept.get(parent)

    def deliver(self, name, entry_bytes):
        """§2.4 'What is not accepted, and what becomes of it' (control draft 47): what is kept is
        decided by where prev stands. On the head: steps 2 to 4 fail, rejected; all pass, accepted
        (unless frozen); only the epoch rule fails, kept. On another entry it holds: judged there by
        steps 2 to 4, kept if they pass. On one it does not hold: kept while the parent is fetched."""
        se = E.SignedEntry.decode(entry_bytes)           # a frame or a file: the same bytes
        prev = self.by_id.get(se.body.prev)
        if prev is not None and self.holds(prev) and self._parent_state(prev) is not None:
            try:
                st, ok = self._validate(name, self._parent_state(prev), prev)
            except (Rejected, Malformed):
                self.emit("REJECT", self.name, name)
                return
            if prev == self.head and not self.frozen and ok:
                self._accept(name, st)
                return
            self.kept[name] = st
            if not ok:
                self.half.add(name)
            self.emit("KEEP", self.name, name)
            if ok:
                self._note_removals(name)
            self._check_fork(name, prev)
            self._validate_children(name)
            return
        if not self.walk.arrive("peer", name):
            self.emit("DROP", self.name, name)          # §4.1: at most 256 held in memory per peer
            return
        self.kept[name] = None
        self.emit("KEEP", self.name, name)
        if prev is None or not self.holds(prev):
            if self.walk_ends and not self._walk_above_reroot(se):
                # §4.1 'Limits on a walk': it never goes below the last re-root; the next step would land at or below
                # it, so the walk has ended without a proof and its entries are dropped (job 80's reading)
                self.end_walk("a step at or below the last re-root")
                return
            self._want(prev if prev else se.body.prev.hex())

    def _want(self, what):
        """A step of the walk: an ask for that entry. Past the round's 64 steps the entry is still kept
        and the ask waits for the next round (README, draft 48: '> WANTLATER')."""
        if self.walk.ask("peer", what, self.now):
            self.emit("WANT", self.name, what)
        else:
            self.emit("WANTLATER", self.name, what)

    def _walk_above_reroot(self, se):
        """job 80 (C4.9): the walk's next step, the entry's parent, is above the last re-root."""
        return se.body.epoch - 1 > self.ent[self.base]["epoch"]

    def end_walk(self, why, peer="peer"):
        """§4.1 'Limits on a walk' (job 80, C4.9): the walk has ended without a proof; the entries it fetched, held in
        memory only, are dropped."""
        why, dropped = self.walk.end(peer, why)
        self._walk_dropped(why, dropped)

    def _walk_dropped(self, why, dropped):
        gone = [n for n in dropped if n in self.kept and n not in self.chain]
        for n in gone:
            del self.kept[n]
            self.half.discard(n)
        self.emit("WALKEND", self.name, "(%s)" % why, "dropped=" + (",".join(gone) or "-"))

    def session_end(self, peer="peer"):
        """job 80 (C4.9): the peer's session ended; a walk with it has ended without a proof."""
        if self.walk_ends and peer in self.walk.p:
            self.end_walk("the peer's session ended", peer)

    def at(self, now):
        """job 78: the clock moves to `now`; an ask that waited for the peer's next round goes if that round has begun.
        job 80 (C4.9): a walk that took no step for 600 s has ended without a proof."""
        self.now = now
        if self.walk_ends:
            for _peer, why, dropped in self.walk.tick(now):
                self._walk_dropped(why, dropped)
        d = self.walk.due("peer", now)
        if d is not None:
            self.emit("WANT", self.name, d)

    def _accept(self, name, st):
        parent = self.head
        self.chain.append(name)
        self.state_of[name] = st
        self.emit("ACCEPT", self.name, name)
        self._note_removals(name)
        self._settle(name)
        # §4.1: the chain now has a child at `parent`; a body it keeps there makes a proof with B = parent
        if any(self.ent[k]["prev"] == parent and v is not None for k, v in self.kept.items()):
            self._freeze_at(parent)

    def _settle(self, head):
        """§2.4 (draft 47): when an entry becomes the head, every kept entry built on it is judged
        there before any is accepted: one failing steps 2 to 4 is rejected; one failing only the epoch
        rule stays kept; exactly one passing every step is accepted; two or more are a proof with the
        head as B, and the machine freezes there and accepts neither."""
        for k in [k for k in self.kept if self.ent[k]["prev"] == head and self.kept[k] is None]:
            try:
                st, ok = self._validate(k, self.state_of[head], head)
            except (Rejected, Malformed):
                del self.kept[k]
                self.emit("REJECT", self.name, k)
                continue
            self.kept[k] = st
            if not ok:
                self.half.add(k)
        good = [k for k in self.kept if self.ent[k]["prev"] == head and self.kept[k] is not None and k not in self.half]
        if self.frozen:
            for k in good:
                self._note_removals(k)
            return
        if len(good) == 1:
            st = self.kept.pop(good[0])
            self._accept(good[0], st)
        elif len(good) > 1:
            for k in good:
                self._note_removals(k)
            self._freeze_at(head)

    def _freeze_at(self, b):
        if b not in self.chain:
            return
        if self.chain.index(b) < self.chain.index(self.base):
            self.emit("ALARM", self.name, "old-proof", b)
            return
        if not self.frozen:
            self.frozen = True
            self.emit("FREEZE", self.name, b)

    def _validate_children(self, name):
        for k in [k for k, v in self.kept.items() if v is None and self.ent[k]["prev"] == name]:
            try:
                st, ok = self._validate(k, self.kept[name], name)
                self.kept[k] = st
                if ok and name not in self.half:
                    self._note_removals(k)
                else:
                    self.half.add(k) if not ok else None
                self._validate_children(k)
            except (Rejected, Malformed):
                del self.kept[k]

    def _note_removals(self, name):
        """§4.2: a removal by any valid entry it holds on a branch above the fork's parent B,
        where B is at or above its last re-root (a branch below it changes nothing, §4.1).
        the authors' ruling for control draft 39: on such a branch a 0x04 removes its OLD peer_id."""
        se = self.ent[name]["se"]
        if se.body.change_type not in (0x02, 0x04):
            return
        x = name
        while x is not None and x not in self.chain:
            x = self.ent[x]["prev"]
        if x is None or self.chain.index(x) < self.chain.index(self.base):
            return
        self.removed_any.add(se.body.change[:16])

    def _check_fork(self, name, prev):
        """§4.1: two valid entries on one parent B. It counts only if B is on the chain at or
        above the last re-root; otherwise an alarm."""
        if prev not in self.chain:
            return
        i = self.chain.index(prev)
        if i + 1 >= len(self.chain):
            return
        if i < self.chain.index(self.base):
            self.emit("ALARM", self.name, "old-proof", prev)
            return
        if not self.frozen:
            self.frozen = True
            self.emit("FREEZE", self.name, prev)

    def head_frame(self, name):
        if not self.holds(name):
            self._want(name)

    def state_line(self):
        W = self.W
        st = self.state_of[self.head]
        h = state_hash_text(state_text(st, W.names, W.keyname))
        adm = sorted(W.names[m.peer_id] for m in st.members
                     if W.names.get(m.peer_id) not in (None, "signer")
                     and not (self.frozen and m.peer_id in self.removed_any))
        self.emit("STATE", self.name, self.head, h, "1" if self.frozen else "0", ",".join(adm) if adm else "-")


def run_case(g, W, case):
    ent = build(W, case)
    base = next(d.split()[2] for d in case["definitions"] if d.startswith("BASE "))
    start = next(d.split()[2] for d in case["definitions"] if d.startswith("START "))
    log = []
    m = LogMachine(W, ent, base, start, log)
    for ev in case["events"]:
        p = ev.split()
        if p[0] == "DELIVER":
            name = p[2]
            if m.holds(name):
                continue                                   # a repeat writes nothing
            log.append(ev)
            b = ent[name]["se"].encode()
            if len(p) > 3 and p[3] == "file":
                (ct, body), = O.read_file(O.write_file([(0x12, b)]))
                assert ct == 0x12
                b = body
            m.deliver(name, b)
        elif p[0] == "HEAD":
            log.append(ev)
            m.head_frame(p[2])
        else:
            raise AssertionError(ev)
        m.state_line()
    objs = OrderedDict((n, OrderedDict([("entry_id", H(e["id"])), ("epoch", e["epoch"]),
                                        ("kind", "re-root" if e.get("reroot") else "entry"),
                                        ("how", e.get("how", "ok")), ("signed_entry", H(e["se"].encode()))]))
                       for n, e in ent.items())
    return objs, log


def main(cases_dir, out_dir, full_log_path=None):
    g = Gen(cases_dir)
    g.run()
    W = World(g)
    t2 = os.path.join(cases_dir, "tier2")
    os.makedirs(out_dir, exist_ok=True)
    summary, full = OrderedDict(), []
    assert state_hash_text("([('alpha', 'ka'), ('bravo', 'kb'), ('charlie', 'kc')], [])") == "3cddaa27"
    for fn in sorted(x for x in os.listdir(t2) if x.startswith("t2-ka-") and x.endswith(".json")):
        with open(os.path.join(t2, fn)) as f:
            case = json.load(f)
        with ST.part() as got:
            objs, log = run_case(g, W, case)
        ok = log == case["trace"]
        summary[case["id"]] = "agrees" if ok else "DISAGREES"
        if not ok:
            summary[case["id"] + " diff"] = {"mine": log, "case": case["trace"], "end mine": None, "end case": None}
        rec = OrderedDict([("case", case["id"]), ("rows", case.get("rows")), ("what", case["what"]),
                           ("open, used here", "a badsig or badhash entry: %s flipped" % FLIP),
                           ("network_id", H(W.nid)), ("objects", objs), ("log", log), ("trace agrees", ok)])
        rec = ST.write_named(rec, got.named)
        with open(os.path.join(out_dir, fn), "w") as f:
            json.dump(rec, f, indent=1)
            f.write("\n")
        full += ["# %s (%s)" % (case["id"], case.get("rows"))] + case["definitions"] + log + ["RESET"]
    with open(os.path.join(out_dir, "all-ka.log"), "w") as f:
        f.write("\n".join(full) + "\n")
    if full_log_path:
        with open(full_log_path, "w") as f:
            f.write("\n".join(full) + "\n")
    return summary


class WalkLimits:
    """§4.1 'Limits on a walk' (control draft 41), the bookkeeping only (the log cases have no clock
    and no peers, so their machine walks one WANT at a time and this is tested by itself):
    at most 64 steps per round and one round per peer per 60 seconds, a round being 60 seconds
    from its first step; entries fetched held in memory only, at most 256 per peer; when a round's
    64 steps are used an entry that arrives is still kept (within the 256) and the ask for its
    parent waits for that peer's next round; a walk has ended without a proof when a step lands at
    or below the last re-root, when the peer's session ends, or when it takes no step for 600 s, and
    its entries are then dropped. Entries imported from files have no peer: they share one round and
    one 256 (the peer FILE)."""

    STEPS, ROUND, HELD, IDLE = 64, 60, 256, 600
    FILE = "file"

    def __init__(self):
        self.p = {}            # peer -> dict(round_start, steps, held, last_step, waiting)

    def _w(self, peer):
        return self.p.setdefault(peer, dict(round_start=None, steps=0, held=[], last_step=None, waiting=None))

    def ask(self, peer, entry_id, now):
        """May the machine ask `peer` for `entry_id` now? If the round's steps are used, the ask
        waits for that peer's next round (returned by due())."""
        w = self._w(peer)
        if w["round_start"] is None or now >= w["round_start"] + self.ROUND:
            w["round_start"], w["steps"] = now, 0
        if w["steps"] >= self.STEPS:
            w["waiting"] = entry_id
            return False
        w["steps"] += 1
        w["last_step"] = now
        return True

    def due(self, peer, now):
        """The ask that waited for this peer's next round, if that round has begun."""
        w = self._w(peer)
        if w["waiting"] is not None and w["round_start"] is not None and now >= w["round_start"] + self.ROUND:
            eid, w["waiting"] = w["waiting"], None
            return eid if self.ask(peer, eid, now) else None
        return None

    def arrive(self, peer, entry_id):
        """An entry fetched in the walk: kept in memory if the peer's 256 have room."""
        w = self._w(peer)
        if len(w["held"]) >= self.HELD:
            return False
        w["held"].append(entry_id)
        return True

    def end(self, peer, why):
        """The walk ended without a proof (a step at or below the last re-root, the session ended,
        600 s without a step): its entries are dropped."""
        dropped = self._w(peer)["held"]
        del self.p[peer]
        return why, dropped

    def tick(self, now):
        """Walks that took no step for 600 s have ended without a proof."""
        out = []
        for peer in sorted(self.p):
            w = self.p[peer]
            if w["last_step"] is not None and now - w["last_step"] >= self.IDLE:
                out.append((peer,) + self.end(peer, "no step for 600 s"))
        return out
