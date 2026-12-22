"""Control draft 122, row CN179: a heartbeat that comes before its entry is kept (§6.2, "A heartbeat that comes before
its entry is kept"; §6.5; §8.2), on part KC's time machine (timecase.TimeMachine) with its kept slot.

Member M holds the reference's CV2 chain up to e4, then E5 (epoch 5): an add-hub (0x05, by tokA and tokB, co-signed
by K1) of a second hub hb, in place of CV2's e5, so that M's hub list is [ha, hb] (ha is the network's first hub). M
has top 9,000 and has accepted a heartbeat since its start: H0 (issued 9,000, epoch 5, head E5), given to it at top
8,999 before each case. The signer's key K1 is the fixture's active signer key (generation 1); K2 is its standby key.
Every heartbeat comes from ha. A re-root R at epoch 6 on E5 (time 10,000, lower clear, approved by tokA and tokB,
base_epoch 0) keeps K1 active; B1 is the signer's heartbeat for it (issued 10,001, epoch 6, head R), B2 its next
(issued 10,061). R' is the same re-root with K2 made active (generation 2). E6 and E7 are CV2's e6 and e7 changes as
ordinary entries on E5 and E6; E7' is an ordinary entry at epoch 7 on R' (the row's (e) E7). B3 has issued 9,060,
epoch 7 and head E7. Each case starts from that state; times are M's own clock from the first arrival."""


import ipaddress
from ..wire import rep
from .. import stated as ST
import json
import os
from collections import OrderedDict

from ..handshake import peer_id as derive_peer_id
from ..primitives import KEM_keygen
from ..primitives.curve25519 import public_key as x25519_public
from ..primitives.kdf import HASH
from . import entry as E
from . import objects as O
from .keys import Hybrid
from .state import Hub, apply_change, encode_leases
from .tier1 import Gen, H, sign_entry
from .timecase import KEEP_FOR, TimeMachine

LEASE = 86400
HUBS = ["ha", "hb"]
SENDER = "ha"
NOT_HELD = HASH(b"cn179 a head M does not hold")[:32]


def cases_dir():
    return os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "cases", "control")


class World:
    def __init__(self):
        g = Gen(cases_dir())
        g.run()
        self.g, w = g, g.w
        self.nid = g.network_id
        self.st0 = g.state0
        cv2 = json.load(open(os.path.join(cases_dir(), "tier1", "cv2.json")))
        self.approvers = {b["name"]: b["approvals"] for b in cv2["build"]}
        self.ids = [E.entry_id(g.e0.body.encode())] + [E.entry_id(g.chain["e%d" % i][0].body.encode()) for i in range(1, 5)]
        st4 = g.chain["e4"][1]
        # K5net (on a replay of CN179): M's hub list is [ha, hb], so the chain adds hb before the cases. E5 is that
        # entry: an add-hub (0x05, by tokA and tokB) of the signer cases' second hub, at epoch 5 on CV2's e4, in place
        # of CV2's e5 (which changes ha), so that M's head is still E5 at epoch 5 and R is at epoch 6
        self.hb_dev = Hybrid(rep(0xD2, 32))
        ek, _dk = KEM_keygen(rep(0xF2, 64))
        self.hb_rec = Hub(peer_id=derive_peer_id(self.hb_dev.ed_pk, self.hb_dev.mldsa_pk), ed=self.hb_dev.ed_pk,
                          mldsa=self.hb_dev.mldsa_pk, S=x25519_public(rep(0xE2, 32)), ekS=ek, counter=0, suites=1,
                          addr4=ipaddress.IPv4Address("198.19.0.2").packed, port4=5000,
                          addr6=ipaddress.IPv6Address("2001:2:0:ffff::2").packed, port6=5000)
        assert st4.hub(self.hb_rec.peer_id) is None and len(st4.hubs) == 1
        self.ha_pid = st4.hubs[0].peer_id
        e5, self.st5 = self.ordinary(g.chain["e4"][0], st4, 0x05, self.hb_rec.encode(), ["tokA", "tokB"])
        assert [h.peer_id for h in self.st5.hubs] == sorted([self.ha_pid, self.hb_rec.peer_id])
        self.ids.append(E.entry_id(e5.body.encode()))
        self.e5 = e5
        # (f)'s E6 and E7: CV2's e6 and e7 changes (rules, leases), each with its own approvals, on E5 and E6
        self.e6, st6 = self.ordinary(e5, self.st5, 0x06, g.chain["e6"][0].body.change, self.approvers["e6"])
        self.e7, _st7 = self.ordinary(self.e6, st6, 0x07, g.chain["e7"][0].body.change, self.approvers["e7"])
        self.k1, self.k2 = w.hybrids["signer_active"], w.hybrids["signer_standby"]
        assert self.st5.active == self.k1.public and self.st5.signer_gen == 1 and self.st5.standby == self.k2.public
        e5 = self.ids[5]
        self.objs = OrderedDict()
        self.objs["E5"] = ("entry", self.e5.encode())
        self.objs["H0"] = ("hb", self.hb(9000, 5, e5))
        self.objs["R"] = ("rr", self.reroot(False))
        self.objs["R'"] = ("rr", self.reroot(True))
        r_id = E.entry_id(E.SignedEntry.decode(self.objs["R"][1]).body.encode())
        rp = E.SignedEntry.decode(self.objs["R'"][1])
        self.objs["B1"] = ("hb", self.hb(10001, 6, r_id))
        self.objs["B2"] = ("hb", self.hb(10061, 6, r_id))
        self.objs["E6"] = ("entry", self.e6.encode())
        self.objs["E7"] = ("entry", self.e7.encode())
        self.objs["E7'"] = ("entry", self.entry_on(rp))
        e7 = E.entry_id(self.e7.body.encode())
        self.objs["B3"] = ("hb", self.hb(9060, 7, e7))
        b1 = bytearray(self.objs["B1"][1])
        b1[86] ^= 1                                                    # one bit of its signature changed
        self.objs["B1x"] = ("hb", bytes(b1))
        self.objs["B1@9000"] = ("hb", self.hb(9000, 6, r_id))
        self.objs["Bh"] = ("hb", self.hb(9060, 5, NOT_HELD))

    def ordinary(self, parent_se, st, ct, change, approvers):
        """An ordinary entry on parent_se (whose state is st), co-signed by K1: (SignedEntry, the state after it)."""
        new = apply_change(st, ct, change)
        body = E.Body(self.nid, parent_se.body.epoch + 1, E.entry_id(parent_se.body.encode()), ct, change, new.hash())
        se, _rec = sign_entry(self.g.w, st, body, approvers)
        return se, new

    def hb(self, issued, epoch, head):
        return O.heartbeat(self.k1, self.nid, 1, issued, epoch, head)

    def reroot(self, switch):
        st = self.st5.copy()
        if switch:
            st.active, st.signer_gen = self.k2.public, 2
            st.standby = Hybrid(rep(0x2A, 32)).public
        rr = E.Reroot(0, 10000, 0, st)
        body = E.Body(self.nid, 6, self.ids[5], E.REROOT, rr.encode(), st.hash())
        se, _rec = sign_entry(self.g.w, self.st5, body, ["tokA", "tokB"],
                              cosigner="signer_standby" if switch else "signer_active")
        return se.encode()

    def entry_on(self, rp):
        """(e)'s E7: CV2's e7 change (the leases) as an ordinary entry at epoch 7 on R', co-signed by K2."""
        st = E.Reroot.decode(rp.body.change).state
        change = self.e7.body.change
        new = apply_change(st, 0x07, change)
        assert change == encode_leases([86400, 86400, 86400, 600, 86400, 604800])
        body = E.Body(self.nid, 7, E.entry_id(rp.body.encode()), 0x07, change, new.hash())
        se, _rec = sign_entry(self.g.w, st, body, ["tokA", "tokB"], cosigner="signer_standby")
        return se.encode()

    def record_of(self, name):
        kind, b = self.objs[name]
        if kind == "hb":
            h = O.heartbeat_step1(b, self.nid)
            return OrderedDict([("kind", "heartbeat"), ("signer_gen", h["signer_gen"]), ("issued", h["issued"]),
                                ("epoch", h["epoch"]), ("head", H(h["head"])), ("heartbeat", H(b))])
        se = E.SignedEntry.decode(b)
        r = OrderedDict([("kind", "re-root" if kind == "rr" else "ordinary entry"), ("epoch", se.body.epoch),
                         ("prev", H(se.body.prev)), ("entry_id", H(E.entry_id(se.body.encode())))])
        if kind == "rr":
            rr = E.Reroot.decode(se.body.change)
            r["time"], r["lower"] = rr.time, rr.flags & 1
            r["active signer key"] = "K2" if rr.state.signer_gen == 2 else "K1"
        else:
            r["change_type"] = "%#04x" % se.body.change_type
        r["signed_entry"] = H(b)
        return r


class Run:
    """One case: a fresh M, H0 accepted before it, then the events on M's clock."""

    def __init__(self, W):
        self.W = W
        self.log = []
        m = TimeMachine(W.nid, W.ids, W.st5, W.st0, False, 8999, 8999, self.log)
        m.hubs = list(HUBS)
        m.give_heartbeat(W.objs["H0"][1], "H0", via=SENDER)
        assert self.log == ["> ACCEPT M H0"] and m.top == 9000 and m.last_hb_at is not None and m.head_epoch == 5
        del self.log[:]
        m.why, m.verified, m.unverified = [], [], []
        self.m = m
        self.trace = []

    def at(self, t, ev, name=None):
        m = self.m
        while m.now + 1 <= t:
            m.tick()
        m.clock_t = t
        n0 = len(self.log)
        if ev == "restart":
            self.log.append("RESTART M")
            m.restart()
        else:
            kind, b = self.W.objs[name]
            self.log.append("GIVE M %s" % name + (" (from %s)" % SENDER if kind == "hb" else ""))
            if kind == "hb":
                m.give_heartbeat(b, name, via=SENDER)
            elif kind == "rr":
                m.give_reroot(b, name)
            else:
                m.give_entry(b, name)
        self.trace.append(OrderedDict([
            ("t", t), ("lines", self.log[n0:]), ("top", m.top), ("est", m.est),
            ("kept", m.kept[4] if m.kept else None),
            ("a heartbeat accepted since the start or the last re-root", m.last_hb_at is not None),
            ("direct lease holds", m.lease_holds(LEASE)),
            ("saved heartbeat", self.name_of(m.held_hb)),
            ("roster sync", m.sync)]))
        return self

    def name_of(self, b):
        if b is None:
            return None
        return [n for n, (_k, x) in self.W.objs.items() if x == b][0]

    def result(self):
        m = self.m
        return OrderedDict([
            ("trace", self.trace),
            ("GET_ENTRIES sent (t, from epoch, to)", [[t, e, to] for t, e, to in m.asks]),
            ("walks started (t, head, with)", [[t, H(hd), p] for t, hd, p in m.walks]),
            ("HEAD sent to every session on becoming Synced (t)", list(m.heads_sent)),
            ("signatures verified (heartbeats)", list(m.verified)),
            ("dropped before any signature was verified (heartbeats)", list(m.unverified)),
            ("at the end", OrderedDict([("top", m.top), ("est", m.est), ("time_epoch", m.time_epoch),
                                        ("head epoch", m.head_epoch),
                                        ("active signer key", "K2" if m.state.signer_gen == 2 else "K1"),
                                        ("kept", m.kept[4] if m.kept else None)])),
            ("why (not part of the log)", [OrderedDict([("object", o), ("reason", r)]) for o, r in m.why]),
        ])


def run(W):
    def one(*evs):
        r = Run(W)
        for e in evs:
            r.at(*e)
        return r.result()
    hb = lambda t, n: (t, "give", n)
    return OrderedDict([
        ("(a)", one(hb(0, "B1"), hb(0.2, "R"))),
        ("(b)", one(hb(0, "B1"), hb(1, "B2"), hb(2, "B1"), hb(3, "R"))),
        ("(c)", OrderedDict([("R at 150 s", one(hb(0, "B1"), hb(150, "R"))),
                             ("R at 151 s", one(hb(0, "B1"), hb(151, "R")))])),
        ("(d)", one(hb(0, "B1"), (1, "restart"), hb(2, "R"))),
        ("(e)", one(hb(0, "B1"), hb(0.2, "R'"), hb(1, "E7'"))),
        ("(f)", one(hb(0, "B3"), hb(0.2, "E6"), hb(0.4, "E7"))),
        ("(g)", OrderedDict([("B1 with one bit of its signature changed", one(hb(0, "B1x"), hb(0.2, "R"))),
                             ("B1 with issued 9,000", one(hb(0, "B1@9000"), hb(0.2, "R"))),
                             ("issued 9,060, a head M does not hold, epoch 5", one(hb(0, "Bh")))])),
    ])


ASK6 = [0, 6, HUBS]          # at 0 s, from epoch 6, to the sender (ha) and every hub


def lines(x, t):
    return [r["lines"] for r in x["trace"] if r["t"] == t][0]


def row(x, t):
    return [r for r in x["trace"] if r["t"] == t][0]


def accepted_none(x):
    """After the re-root: top is its time and no heartbeat accepted since it, until the signer's next."""
    end = x["trace"][-1]
    return (end["top"] == 10000 and not end["a heartbeat accepted since the start or the last re-root"]
            and end["saved heartbeat"] is None and end["kept"] is None)


def check(x):
    a = x["(a)"]
    r0 = row(a, 0)
    assert r0["lines"] == ["GIVE M B1 (from ha)", "> KEEP M B1"] and r0["top"] == 9000 and r0["kept"] == "B1", x
    assert r0["saved heartbeat"] == "H0", x                                        # kept is not saved
    assert a["GET_ENTRIES sent (t, from epoch, to)"] == [ASK6], x
    r1 = row(a, 0.2)
    assert r1["lines"] == ["GIVE M R", "> APPLY M R", "> ACCEPT M B1"] and r1["top"] == 10001, x
    assert r1["a heartbeat accepted since the start or the last re-root"] and r1["direct lease holds"], x
    assert r1["saved heartbeat"] == "B1" and r1["kept"] is None and r1["roster sync"] == "Synced", x
    assert a["HEAD sent to every session on becoming Synced (t)"] == [], x         # draft 122: the re-root's own row

    b = x["(b)"]
    assert lines(b, 1) == ["GIVE M B2 (from ha)", "> EMPTIED M B1", "> KEEP M B2"] and row(b, 1)["kept"] == "B2", x
    assert lines(b, 2) == ["GIVE M B1 (from ha)", "> REFUSE M B1"] and row(b, 2)["kept"] == "B2", x
    assert lines(b, 3) == ["GIVE M R", "> APPLY M R", "> ACCEPT M B2"] and row(b, 3)["top"] == 10061, x
    assert not any("> ACCEPT M B1" in r["lines"] for r in b["trace"]), x
    assert b["GET_ENTRIES sent (t, from epoch, to)"] == [ASK6], x                  # ha already asked since Behind

    c1, c2 = x["(c)"]["R at 150 s"], x["(c)"]["R at 151 s"]
    assert row(c1, 0)["kept"] == "B1" and row(c1, 150)["lines"] == ["GIVE M R", "> APPLY M R", "> ACCEPT M B1"], x
    assert row(c1, 150)["top"] == 10001, x
    assert row(c2, 151)["lines"] == ["GIVE M R", "> EMPTIED M B1", "> APPLY M R"] and accepted_none(c2), x
    assert KEEP_FOR == 150

    d = x["(d)"]
    assert lines(d, 1) == ["RESTART M", "> EMPTIED M B1"], x
    assert lines(d, 2) == ["GIVE M R", "> APPLY M R"] and accepted_none(d), x
    # draft 122, §8.2: Synced or Behind is not saved; after the restart M is Synced on E5 though B1 had made it Behind
    assert row(d, 0)["roster sync"] == "Behind" and row(d, 1)["roster sync"] == "Synced", x
    assert d["GET_ENTRIES sent (t, from epoch, to)"] == [ASK6] and d["HEAD sent to every session on becoming Synced (t)"] == [], x

    e = x["(e)"]
    assert lines(e, 0.2) == ["GIVE M R'", "> APPLY M R'", "> DROP M B1"], x
    assert [w["reason"] for w in e["why (not part of the log)"] if w["object"] == "B1"][-1].startswith("§6.2 steps 1-2"), x
    assert lines(e, 1) == ["GIVE M E7'", "> APPLY M E7'"] and accepted_none(e), x
    assert e["at the end"]["active signer key"] == "K2" and e["at the end"]["head epoch"] == 7, x
    # judged again, B1 is not shown again: no walk for R, no second ask
    assert e["walks started (t, head, with)"] == [] and e["GET_ENTRIES sent (t, from epoch, to)"] == [ASK6], x

    f = x["(f)"]
    assert lines(f, 0) == ["GIVE M B3 (from ha)", "> KEEP M B3"] and row(f, 0)["top"] == 9000, x
    assert lines(f, 0.2) == ["GIVE M E6", "> APPLY M E6", "> KEEP M B3"] and row(f, 0.2)["kept"] == "B3", x
    assert row(f, 0.2)["roster sync"] == "Behind", x
    assert lines(f, 0.4) == ["GIVE M E7", "> APPLY M E7", "> ACCEPT M B3"] and row(f, 0.4)["top"] == 9060, x
    assert row(f, 0.4)["saved heartbeat"] == "B3" and f["HEAD sent to every session on becoming Synced (t)"] == [0.4], x
    assert f["GET_ENTRIES sent (t, from epoch, to)"] == [ASK6], x

    g = x["(g)"]
    g1, g2, g3 = (g["B1 with one bit of its signature changed"], g["B1 with issued 9,000"],
                  g["issued 9,060, a head M does not hold, epoch 5"])
    for y, n in ((g1, "B1x"), (g2, "B1@9000")):
        assert lines(y, 0) == ["GIVE M %s (from ha)" % n, "> REFUSE M %s" % n] and row(y, 0)["kept"] is None, x
        assert y["GET_ENTRIES sent (t, from epoch, to)"] == [ASK6], x               # it still shows epoch 6
        assert lines(y, 0.2) == ["GIVE M R", "> APPLY M R"] and accepted_none(y), x
    assert g1["signatures verified (heartbeats)"] == ["B1x"], x
    assert g1["why (not part of the log)"][0]["reason"].startswith("§6.2 steps 1-2"), x
    assert g2["signatures verified (heartbeats)"] == [] and g2["dropped before any signature was verified (heartbeats)"] == ["B1@9000"], x
    assert lines(g3, 0) == ["GIVE M Bh (from ha)", "> REFUSE M Bh"] and row(g3, 0)["kept"] is None, x
    assert g3["GET_ENTRIES sent (t, from epoch, to)"] == [], x
    assert g3["walks started (t, head, with)"] == [[0, H(NOT_HELD), "ha"]], x
    assert g3["why (not part of the log)"][0]["reason"].startswith("§6.2 step 3"), x
    # nothing kept is ever handed on or counted: the only heartbeats saved are accepted ones
    for y in (a, b, c1, c2, d, e, f, g1, g2, g3):
        acc = {ln.split()[-1] for r in y["trace"] for ln in r["lines"] if ln.startswith("> ACCEPT M")}
        assert {r["saved heartbeat"] for r in y["trace"]} <= acc | {"H0", None}, x


REQUIRED = (
    "(a) at 0 s B1 is not accepted: top stays 9,000; M sends GET_ENTRIES from epoch 6 to the sender and to every hub. "
    "At 0.2 s M applies R (top 10,000) and at once accepts B1: top 10,001, a heartbeat accepted since the re-root, and "
    "no path of M's turns control-only for want of one; M saves B1. No second heartbeat is needed. M is Synced by the re-root's row and sends no HEAD for it (§8.2). (b) B2 takes the "
    "slot at 1 s; B1 at 2 s is dropped; at 3 s M applies R and accepts B2: top 10,061. B1 is never accepted. (c) R at "
    "150 s: B1 is accepted, top 10,001. R at 151 s: the slot is empty, top is 10,000 and M has accepted no heartbeat "
    "since the re-root, until the signer's next. (d) as (c)'s second: after R, top 10,000 and no heartbeat accepted. After the restart M is Synced on E5, though B1 had made it Behind (§8.2: not saved); nothing M is sent before R shows it a higher epoch again. "
    "(e) at 0.2 s M applies R' and judges B1 again: step 2 refuses it (K1 is no longer active) and it is dropped; E7 at "
    "1 s brings nothing back. top is 10,000 and M has accepted no heartbeat since the re-root. (f) B3 is kept at 0 s; "
    "at 0.2 s M applies E6, judges B3 and step 3 still refuses it (E7 is not held): it stays; at 0.4 s M applies E7 "
    "and accepts B3: top 9,060. Its head has reached the epoch it was shown by ordinary entries: M is Synced and sends one HEAD to every session (§8.2's Behind row). (g) none is kept. The first fails step 2; the second is dropped for its issued before "
    "its signature is looked at. Both still show epoch 6 (§8.2), so M asks for the entries; after R, top is 10,000 and "
    "no heartbeat is accepted. The third shows no higher epoch: it is a head not held at an epoch not above M's own, "
    "and §4.1's walk starts from it as it did before this rule")

READINGS = [
    "M's clock: est and top are whole seconds and est advances once a whole second, as in KC's time machine; the "
    "tenths of a second only order the events, and the slot's 150 s are read on the finer clock (kept at 0 s: R at "
    "150 s finds it kept, inclusive; at 151 s it was emptied first). The slot's age is checked at each event M handles, "
    "before the event, which is the same as emptying it at the instant it passes 150 s",
    "The sender: every heartbeat comes from hub ha, on its session; M's hub list is [ha, hb]. 'GET_ENTRIES ... to the "
    "sender and to every hub' is one GET_ENTRIES to each of ha and hb (§8.2 counts by peer)",
    "'has accepted a heartbeat since its start': H0 (issued 9,000, epoch 5, head E5, from ha) is accepted by M at top "
    "8,999 just before each case; that is where top 9,000 comes from. H0 is M's saved heartbeat until another is accepted",
    "E0 to E4 are the reference's CV2 chain entries e0 to e4 (CV2: tier-1 vectors). E5 (K5net, on a replay of this record: "
    "a node on the chain must hold hb) adds hb, the signer cases' second hub (README: device seed D2..., X25519 secret "
    "E2..., ML-KEM seed F2..., 198.19.0.2 and 2001:2:0:ffff::2 port 5000, counter 0, suites 1), by tokA and tokB, at "
    "epoch 5 on e4, in place of CV2's e5 (which changes ha), so that the row's epochs stand. E6 and E7 are CV2's e6 and "
    "e7 changes (rules, leases), with CV2's approvals for each, as ordinary entries on E5 and E6. R and R' are built on E5 "
    "with base_epoch 0 (no re-root on the chain), approved by tokA and tokB and co-signed by the key each makes active. "
    "R and R' carry E5's state unchanged but for R''s signer keys (K2 active, generation 2; a new standby). E7' (the "
    "row's (e) E7) is CV2's e7 change, the leases, as an ordinary entry at epoch 7 on R', co-signed by K2",
    "(g)'s first: the lowest bit of the signature's first byte (byte 86) changed. (g)'s third: its head is 32 bytes of "
    "HASH(\"cn179 a head M does not hold\"), not an entry; it is signed by K1 with issued 9,060 and epoch 5",
    "§8.2's 'shows its epoch once step 1 passes' is modelled before any signature is verified: the ask (Synced: to the "
    "sender and every hub; Behind: to a sender not asked since) and the walk of §4.1 steps 2 and 4 (a head not held at "
    "an epoch not above the head's, with whoever delivered it) start then. The walk is recorded as started; its steps "
    "are not run here",
    "The cost rule (§8.2): after step 1 the machine drops a heartbeat whose issued is below top, or equal to it where "
    "rule 7 does not apply, before its signature is verified; then step 2, then step 3. The record lists the heartbeats "
    "whose signature was verified and those dropped before",
    "Judged again (§6.2): the kept heartbeat goes through the four steps (and the cost rule) as if it had come then from "
    "the peer it came from; §8.2's showing of its epoch is not run again (control draft 122, §6.2: judged again, it shows nothing again). In this record "
    "it would change nothing but (e), where B1, judged again after R', names a head M does not hold at M's own epoch",
    "The log is KC's grammar (GIVE, REFUSE, ACCEPT, APPLY, RESTART) with three lines of the reference's own: KEEP M x (x "
    "kept, or judged again and still kept), DROP M x (the kept x, judged again and refused for a reason other than its "
    "head still not held) and EMPTIED M x (the slot emptied: a higher issued took it, a newer heartbeat was accepted, a "
    "restart, or more than 150 s). APPLY also names an ordinary entry applied; GIVE names the hub a heartbeat came from",
    "Roster sync is modelled as far as these cases move it: Synced and Behind, the GET_ENTRIES sent, and the one HEAD "
    "sent on becoming Synced (§8.2). A re-root applied makes M Synced by its own row, with no HEAD (§8.2, draft 122). Synced or Behind is not saved: a restart leaves M Synced on its saved head (§8.2, draft 122). Answers to GET_ENTRIES and "
    "retries are not modelled",
]


def cn179():
    W = World()
    x = run(W)
    check(x)
    return OrderedDict([
        ("record", "node-heartbeat-before-entry"),
        ("rows", "CN179 (control draft 121, §6.2: a heartbeat that comes before its entry is kept; §6.5; §8.2)"),
        ("what", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("required", REQUIRED),
        ("readings", READINGS),
        ("network_id", H(W.nid)),
        ("M's chain (E0 to E5 entry_ids)", [H(i) for i in W.ids]),
        ("M's hubs (E5's state)", OrderedDict([("ha", H(W.ha_pid)), ("hb", H(W.hb_rec.peer_id))])),
        ("hb, the hub E5 adds (0x05, by tokA and tokB)", OrderedDict([
            ("device seed (32 bytes)", H(rep(0xD2, 32))), ("X25519 secret (32 bytes)", H(rep(0xE2, 32))),
            ("ML-KEM seed (64 bytes)", H(rep(0xF2, 64))), ("hub record", H(W.hb_rec.encode()))])),
        (ST.KEY, ST.given(("R''s new standby key's seed (32 bytes)", rep(0x2A, 32)))),
        ("objects", OrderedDict((n, W.record_of(n)) for n in W.objs)),
        ("cases", x),
    ])


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    rec = cn179()
    with open(os.path.join(out_dir, "node-heartbeat-before-entry.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return [k for k in rec["cases"] if k.startswith("(")]
