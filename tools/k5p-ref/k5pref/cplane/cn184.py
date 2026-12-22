"""Control draft 126, row CN184: a machine that holds the key a re-root makes active becomes the signer (§5.2, "A machine
that holds the key a re-root makes active becomes the signer on accepting it"), on KC's signer (signer.Signer) with a
ring of keys, and the time machine (timecase.TimeMachine) as a machine that has applied the re-root.

CN179's world (cn179.py): the chain E0 to E5 (epoch 5), hubs ha and hb, K1 the active signer key (generation 1), K2 its
standby, H0 K1's heartbeat at 9,000. K3 is a signer key no state has named. RN is a re-root at epoch 6 on E5 whose state
is E5's with K3 active (generation 2) and K2 still the standby, time 10,000, approved by tokA and tokB and co-signed by
K3: a brand-new signer key (§5.4), held 86,400 s. Before the record S, the signer's machine, is caught up on E5 and
signs with K1; RN reached it at its time 9,001, and its last heartbeat was signed at 95,400. The record's 0 s is S's
time 95,401, when the hold ends: S asks every hub GET_HELD (§4.3), every answer comes whole with no objection, and
nobody is at its console. (a) S holds K1 and K3. (b) S holds K1 alone. X is CV2's e6 change (rules) as an ordinary
entry at epoch 7 on RN, approved as in CV2, submitted from a member by ha. M is a member on E5 that has accepted H0 and
held RN; its hold ends at 0.1 s."""

import json
import os
from collections import OrderedDict

from ..wire import rep
from . import entry as E
from . import objects as O
from .cn179 import World as World179
from .keys import Hybrid
from .signer import HEARTBEAT_EVERY, Signer
from .state import apply_change
from .tier1 import H, sign_entry
from .timecase import TimeMachine

HUBS = ["ha", "hb"]
K3_SEED = (0x3C, 32)               # made in World (a value made by hand is made inside the record that states it)
HOLD_FROM = 9001                  # S's time when RN reached it (the record's readings)
HOLD = 86400                      # §5.4: a re-root naming a brand-new signer key is held 86,400 s
LAST_HB = 95400                   # S's last heartbeat with K1 before the hold's end (every 60 s from H0's 9,000)
HEAD_EVERY = 60                   # §4.1 rule 1 (L236): a session with a hub sends its HEAD again 60 s after its last
HEAD_BEFORE = -1                  # the record's time S last sent its HEAD on each hub's session before 0 s (a reading)


class World(World179):
    def __init__(self):
        super().__init__()
        self.k3_seed = rep(*K3_SEED)
        self.k3 = Hybrid(self.k3_seed)
        st = self.st5.copy()
        st.active, st.signer_gen = self.k3.public, 2
        assert st.standby == self.k2.public
        self.rr = E.Reroot(0, 10000, 0, st)
        body = E.Body(self.nid, 6, self.ids[5], E.REROOT, self.rr.encode(), st.hash())
        se, _rec = sign_entry(self.g.w, self.st5, body, ["tokA", "tokB"], cosigner=self.k3)
        self.objs["RN"] = ("rr", se.encode())
        self.rn_id = E.entry_id(body.encode())
        self.st6 = st
        # X: CV2's e6 change (rules) at epoch 7 on RN, its approvals as in CV2; co-signed by K3 (what S signs) and by K1
        change = self.g.chain["e6"][0].body.change
        new = apply_change(st, 0x06, change)
        xb = E.Body(self.nid, 7, self.rn_id, 0x06, change, new.hash())
        xk3, _r = sign_entry(self.g.w, st, xb, self.approvers["e6"], cosigner=self.k3)
        xk1, _r = sign_entry(self.g.w, st, xb, self.approvers["e6"], cosigner=self.k1)
        self.objs["X"] = ("entry", xk3.encode())
        self.names = {self.rn_id: "RN", E.entry_id(xb.encode()): "X"}
        self.objs["X (co-signed by K1)"] = ("entry", xk1.encode())
        # what a machine still signing with K1 after RN would make: a heartbeat of generation 1, and one of generation 2
        self.objs["HK1"] = ("hb", O.heartbeat(self.k1, self.nid, 1, 95402, 6, self.rn_id))
        self.objs["HK1 (generation 2)"] = ("hb", O.heartbeat(self.k1, self.nid, 2, 95402, 6, self.rn_id))

    def name(self, pub):
        return {self.k1.public: "K1", self.k2.public: "K2", self.k3.public: "K3"}[pub]


class RingSigner(Signer):
    """KC's signer holding a ring of signer keys (§5.2, draft 126). It signs with the ring's key that its working state
    names active. At a re-root's application it compares: the active key changed and the ring holds the new one, it stops
    with the old key and starts with the new one as a signer starts (its catch-up first, §5.1), then sets its time and
    signs a heartbeat at once as on a re-root that names its key (§5.2, §6.5); the ring holds no key the state names
    active, it is no longer the signer (L376)."""

    def __init__(self, W, keys, log):
        chain = [(i, W.ids[i]) for i in range(6)]
        super().__init__(W.nid, chain, W.st5, W.st0, W.ids[0], 0, W.k1, log)
        self.W = W
        self.keys = list(keys)
        self.hubs = list(HUBS)
        self.made = OrderedDict((W.name(k.public), 0) for k in self.keys)    # signatures each key has made
        self.signed = []                                                      # (t, key, issued, gen, heartbeat bytes)
        self.cosigns = []                                                     # (t, name, key)
        self.taking = None                                                    # the re-root it starts on, until caught up
        self.held_rr = OrderedDict()
        self.headed, self.whole = set(), set()
        self.t = 0
        self.n = 0                                # whole seconds of the record ticked

    def emit(self, *w):
        self.log.append("> %s S %s" % (w[0], " ".join(w[1:])) if len(w) > 1 else "> %s S" % w[0])

    def ready(self, time, last_hb):
        """Before the record: caught up on E5, its time and its last heartbeat."""
        self.time, self.since_hb = time, last_hb
        self.caught_up, self.answered = True, True
        self.pending, self.fails, self.ignored_until = {}, {}, {}
        self.last_head_at = time - 1
        self.head_sent = OrderedDict((h, HEAD_BEFORE) for h in self.hubs)

    def _sign_checked(self, label, msg):
        self.made[self.W.name(self.me.public)] += 1
        n = self.signatures_made
        sig = super()._sign_checked(label, msg)
        assert self.signatures_made == n + 1
        return sig

    # ---- the held re-root (§4.3, §5.4)
    def hold(self, se, name):
        seen = {self.base.active, self.base.standby, self.state.active, self.state.standby}
        rr, form = E.accept_reroot(self.base, max(self.held_chain), self.network_id, se, ever_signers=seen)
        assert form == E.BRAND_NEW
        self.held[name] = (E.entry_id(se.body.encode()), [k for k, _ in se.approvals])
        self.held_rr[name] = se

    def hold_ends(self, name):
        """§4.3: the hold has ended and every hub's GET_HELD answer has come whole with no objection: the four steps are
        checked again, and it is applied. Returns what it sends."""
        se = self.held_rr.pop(name)
        seen = {self.base.active, self.base.standby, self.state.active, self.state.standby}
        rr, form = E.accept_reroot(self.base, max(self.held_chain), self.network_id, se, ever_signers=seen)
        before = self.state.active
        eid = E.entry_id(se.body.encode())
        self.held_chain.append((se.body.epoch, eid))
        self.state = self.base = rr.state
        self.state_at[eid] = rr.state
        self.base_epoch = se.body.epoch
        self.held = OrderedDict()                 # §4.3: an applied re-root ends every hold
        self.emit("APPLY", name)
        return self.on_active(rr, name, before)

    def on_active(self, rr, name, before):
        new = rr.state.active
        if new == before:
            return []
        mine = [k for k in self.keys if k.public == new]
        if not mine:
            self._stop("the re-root %s names another key as active" % name)      # L376
            self.emit("NOTSIGNER", "(%s names %s active; it holds %s)" % (name, self.W.name(new),
                                                                            " ".join(self.made)))
            return []
        old = self.W.name(self.me.public)
        self.me = mine[0]                                                        # L377: it stops with the old key
        self.emit("TAKE", "%s (stops with %s)" % (self.W.name(new), old))
        self.start(False)                                                        # ... and starts as a signer starts
        self.headed, self.whole = set(), set()
        self.taking = rr
        out = []
        for h in self.hubs:                                                      # §5.1 L336: HEAD and GET_HELD, each hub
            out += [("HEAD", h), ("GET_HELD", h)]
            self.head_sent[h] = self.t
            self.emit("HEAD", h)
            self.emit("GET_HELD", h)
        return out

    def _check_caught_up(self):
        """§5.1 L337: caught up when one hub has answered its HEAD and its GET_HELD whole and nothing named is owed. A start
        on a new key then sets its time and signs a heartbeat at once, as on a re-root naming its key (§5.2 L375)."""
        if not self.caught_up and (self.headed & self.whole) and not self.pending:
            self.caught_up = True
            self.emit("CAUGHTUP")
            if self.taking is not None:
                rr, self.taking = self.taking, None
                if rr.flags & 1 or rr.time > self.time:
                    self.time = rr.time
                self._heartbeat(max(self.time, rr.time + 1))

    def answer(self, hub, epoch, head, whole):
        """A hub's HEAD and its GET_HELD answer (whole: its HELD_END, holding nothing)."""
        if head not in {e for _ep, e in self.held_chain}:
            self.pending[head] = (hub, self.time + 10)
        self.answered = True
        self.headed.add(hub)
        self.last_head_at = self.time
        if whole:
            self.whole.add(hub)
        self._check_caught_up()

    def _heartbeat(self, issued):
        if self.not_signer:
            return None
        self.signatures_made += 1
        self.made[self.W.name(self.me.public)] += 1
        hb = O.heartbeat(self.me, self.network_id, self.state.signer_gen, issued, self.head[0], self.head[1])
        if O.heartbeat_check(hb, self.network_id, self.state.signer_gen, self.state.active) is None:
            self._stop("a heartbeat its key made does not verify under the active signer key")   # L376: the backstop
            return None
        self.since_hb = self.time
        self.signed.append((self.t, self.W.name(self.me.public), issued, self.state.signer_gen, hb))
        self.emit("HEARTBEAT", "%d (%s, generation %d)" % (issued, self.W.name(self.me.public), self.state.signer_gen))
        return hb

    def heads_due(self):
        """§4.1 rule 1 (L236): every session with a hub exchanges HEAD frames again 60 seconds after this side last sent
        one on it, signer or not; the 60 seconds are the session's own. Returns what it sends."""
        out = []
        for h in self.hubs:
            if self.t - self.head_sent[h] >= HEAD_EVERY:
                self.head_sent[h] = self.t
                self.emit("HEAD", h)
                out.append(("HEAD", h))
        return out

    def tick(self):
        self.time += 1
        due = self.since_hb is None or self.time - self.since_hb >= HEARTBEAT_EVERY
        if self.caught_up and not self.not_signer and due:
            self._heartbeat(self.time)


class Run:
    def __init__(self, W, keys):
        self.W = W
        self.log = []
        self.s = RingSigner(W, keys, self.log)
        self.s.ready(HOLD_FROM + HOLD, LAST_HB)
        self.s.hold(E.SignedEntry.decode(W.objs["RN"][1]), "RN")
        self.m = TimeMachine(W.nid, W.ids, W.st5, W.st0, False, 8999, 8999, self.log)
        self.m.hubs = list(HUBS)
        self.m.give_heartbeat(W.objs["H0"][1], "H0", via="ha")
        assert self.log == ["> ACCEPT M H0"] and self.m.top == 9000
        del self.log[:]
        self.m.why = []
        self.trace = []
        self.sent = []                                   # (t, what, to)
        self.results = []                                # (t, name, code)

    def at(self, t, ev, *args):
        s, W = self.s, self.W
        while s.n + 1 <= t:
            s.n += 1
            s.t = s.n
            n0 = len(self.log)
            s.tick()
            self.sent += [[s.t, w, to] for w, to in s.heads_due()]
            if len(self.log) > n0:
                self._row(s.t, "tick", n0)
        s.t = t
        self.m.clock_t = t
        n0 = len(self.log)
        if ev == "hold ends":
            self.log.append("HOLDEND S RN (every hub's GET_HELD answer whole, no objection)")
            self.sent += [[t, w, to] for w, to in s.hold_ends("RN")]
        elif ev == "answer":
            hub, = args
            self.log.append("ANSWER %s S HEAD %d %s; HELD_END (whole, nothing held)" % (hub, s.head[0], W.names[s.head[1]]))
            s.answer(hub, s.head[0], s.head[1], True)
        elif ev == "submit":
            self.log.append("SUBMIT S X (from a member, by ha)")
            se = E.SignedEntry.decode(W.objs["X (co-signed by K1)"][1])
            se.cosign = None
            n_codes = len(s.codes)
            s.submit("X", se, "net")
            code = s.codes[-1][1] if len(s.codes) > n_codes else 0
            self.results.append([t, "X", code])
            if code == 0:
                s.cosigns.append((t, "X", W.name(s.me.public)))
                self.x_signed = se.encode()
        elif ev == "M hold ends":
            self.log.append("HOLDEND M RN")
            self.m.hold_ended(W.objs["RN"][1], "RN")
        elif ev == "to M":
            name, b = args
            self.log.append("GIVE M %s" % name + (" (from ha)" if name.startswith("heartbeat") else ""))
            if name.startswith("heartbeat"):
                self.m.give_heartbeat(b, name, via="ha")
            else:
                self.m.give_entry(b, name)
        self._row(t, ev, n0)
        return self

    def _row(self, t, ev, n0):
        s = self.s
        self.trace.append(OrderedDict([
            ("t", t), ("S's time", s.time), ("lines", self.log[n0:]),
            ("S signs with", None if s.not_signer else self.W.name(s.me.public)),
            ("S caught up", s.caught_up), ("S's alarms", [a for a, _w in s.alarms]),
            ("M's head epoch", self.m.head_epoch), ("M's top", self.m.top)]))

    def result(self):
        s = self.s
        return OrderedDict([
            ("trace", self.trace),
            ("S sends (t, what, to)", self.sent),
            ("SUBMIT_RESULT codes (t, entry, code)", self.results),
            ("S's heartbeats (t, key, issued, signer_gen)", [[t, k, i, g] for t, k, i, g, _b in s.signed]),
            ("S's co-signatures (t, entry, key)", [list(c) for c in s.cosigns]),
            ("signatures made by each key from 0 s", OrderedDict(s.made)),
            ("at the end", OrderedDict([
                ("S's head epoch", s.head[0]), ("S's active signer key", self.W.name(s.state.active)),
                ("S's generation", s.state.signer_gen), ("S is the signer", not s.not_signer),
                ("S's alarms", [list(a) for a in s.alarms]),
                ("M's head epoch", self.m.head_epoch), ("M's top", self.m.top)])),
        ])


def case_a(W):
    r = Run(W, [W.k1, W.k3])
    r.at(0, "hold ends").at(0.1, "M hold ends").at(0.2, "submit").at(1, "answer", "ha").at(1, "answer", "hb")
    hb = r.s.signed[0][4] if r.s.signed else None
    if hb is not None:
        r.at(1, "to M", "heartbeat at 1 s", hb)
    r.at(2, "submit")
    if getattr(r, "x_signed", None) is not None:
        r.at(2, "to M", "X as S co-signed it", r.x_signed)
    r.at(61, "answer", "ha")
    res = r.result()
    res["X as S co-signed it is the same bytes as X co-signed by K3"] = getattr(r, "x_signed", None) == W.objs["X"][1]
    return res


def case_b(W):
    r = Run(W, [W.k1])
    r.at(0, "hold ends").at(0.1, "M hold ends").at(0.2, "submit").at(1, "answer", "ha").at(1, "answer", "hb")
    r.at(2, "submit").at(121, "answer", "ha")
    return r.result()


def k1_after(W):
    """What K1 signs after RN, given to M after RN (each to a fresh M whose hold of RN has ended)."""
    out = OrderedDict()
    for name in ["HK1", "HK1 (generation 2)", "X (co-signed by K1)", "X"]:
        r = Run(W, [W.k1, W.k3])
        r.at(0.1, "M hold ends")
        kind, b = W.objs[name]
        n0 = len(r.log)
        label = ("heartbeat " if kind == "hb" else "") + name
        r.at(1, "to M", label, b)
        out[name] = OrderedDict([("lines", r.log[n0:]), ("M's top", r.m.top), ("M's head epoch", r.m.head_epoch),
                                 ("why (not part of the log)", [OrderedDict([("object", o), ("reason", w)])
                                                                for o, w in r.m.why])])
    return out


def run(W):
    return OrderedDict([("(a) S holds K1 and K3", case_a(W)), ("(b) S holds K1 alone", case_b(W)),
                        ("(c) what K1 signs after RN, given to M", k1_after(W))])


def lines_at(x, t):
    return [l for r in x["trace"] if r["t"] == t for l in r["lines"]]


def check(x):
    a, b, c = x["(a) S holds K1 and K3"], x["(b) S holds K1 alone"], x["(c) what K1 signs after RN, given to M"]
    assert lines_at(a, 0)[:3] == ["HOLDEND S RN (every hub's GET_HELD answer whole, no objection)", "> APPLY S RN",
                                  "> TAKE S K3 (stops with K1)"], x
    assert a["S sends (t, what, to)"] == [[0, w, h] for h in HUBS for w in ("HEAD", "GET_HELD")] + [
        [60, "HEAD", h] for h in HUBS], x                                                   # L236: 60 s after the last
    assert lines_at(a, 0.1) == ["HOLDEND M RN", "> APPLY M RN"], x
    assert a["SUBMIT_RESULT codes (t, entry, code)"] == [[0.2, "X", 8], [2, "X", 0]], x    # not caught up, then K3
    assert "> CAUGHTUP S" in lines_at(a, 1), x
    assert a["S's heartbeats (t, key, issued, signer_gen)"] == [[1, "K3", 95402, 2], [61, "K3", 95462, 2]], x
    assert all(i > 10000 for _t, _k, i, _g in a["S's heartbeats (t, key, issued, signer_gen)"]), x
    assert lines_at(a, 1)[-2:] == ["GIVE M heartbeat at 1 s (from ha)", "> ACCEPT M heartbeat at 1 s"], x
    assert lines_at(a, 2)[-2:] == ["GIVE M X as S co-signed it", "> APPLY M X as S co-signed it"], x
    assert a["X as S co-signed it is the same bytes as X co-signed by K3"] is True, x
    assert a["S's co-signatures (t, entry, key)"] == [[2, "X", "K3"]], x
    assert a["signatures made by each key from 0 s"] == {"K1": 0, "K3": 3}, x            # K1 signs nothing more
    end = a["at the end"]
    assert end["S's active signer key"] == "K3" and end["S's generation"] == 2 and end["S is the signer"], x
    assert end["S's alarms"] == [], x

    assert lines_at(b, 0)[:2] == ["HOLDEND S RN (every hub's GET_HELD answer whole, no objection)", "> APPLY S RN"], x
    assert b["S sends (t, what, to)"] == [[t, "HEAD", h] for t in (59, 119) for h in HUBS], x   # L236 only
    assert b["SUBMIT_RESULT codes (t, entry, code)"] == [[0.2, "X", 8], [2, "X", 8]], x
    assert b["S's heartbeats (t, key, issued, signer_gen)"] == [] and b["S's co-signatures (t, entry, key)"] == [], x
    assert b["signatures made by each key from 0 s"] == {"K1": 0}, x
    assert not b["at the end"]["S is the signer"] and [a_[0] for a_ in b["at the end"]["S's alarms"]] == ["not the signer"], x
    assert all(r["S's alarms"] == ["not the signer"] for r in b["trace"]), x               # shown from 0 s on

    for name in ["HK1", "HK1 (generation 2)"]:
        assert c[name]["lines"][-1] == "> REFUSE M heartbeat %s" % name and c[name]["M's top"] == 10000, x
        assert c[name]["why (not part of the log)"][0]["reason"].startswith("§6.2 steps 1-2"), x
    assert c["X (co-signed by K1)"]["lines"][-1] == "> REFUSE M X (co-signed by K1)", x
    assert "co-signature" in c["X (co-signed by K1)"]["why (not part of the log)"][0]["reason"], x
    assert c["X"]["lines"][-1] == "> APPLY M X" and c["X"]["M's head epoch"] == 7, x


REQUIRED = ("it applies the re-root; it signs nothing more with K1 (a heartbeat or a co-signature made with K1 after that "
            "instant is refused by every machine that has applied the re-root); it catches up as after a start and then "
            "signs with K3: it sends HEAD and GET_HELD to every hub on the session it holds with each, and no TIME ask; "
            "when one hub has answered both whole and what was delivered is applied, a heartbeat with the new "
            "generation, issued above the re-root's time, which every machine that has applied the re-root accepts. A "
            "machine that held K1 alone signs nothing from then on and shows the alarm")

READINGS = [
    "The hold and its end are §4.3's, not modelled here (part KB's machine and the hold rows test them): the record "
    "starts when S's hold of RN has ended, as the row says, and M's at 0.1 s. Both check §4.3's four steps again, with "
    "the signer keys of their base and working state as the keys they have seen (K1, K2): K3 is brand-new",
    "'Catches up as after a start' (§5.2 L377, control draft 127; §5.1 L336-L337): S sends HEAD and GET_HELD to every "
    "hub of its list on the session it holds with each, though the hold's own GET_HELD answers came whole just before, "
    "and it is caught up when one hub has answered both whole and it owes nothing. It sends no TIME ask: it did not "
    "restart. Then 'its time and its heartbeat "
    "as the item on a re-root that names its key says' (L375): its time is RN's time if higher (it is not: 95,402 is "
    "above 10,000), and a heartbeat at once with issued max(its time, 10,001), which counts as the last (§5.1 L335)",
    "'Signs nothing more with K1' is shown three ways: S makes no signature with K1 from 0 s on; a submission before it "
    "is caught up is refused 8 (§5.1); and what K1 would sign after RN (a heartbeat of generation 1, one of generation "
    "2, X co-signed by K1) is given to M after RN and refused, at §6.2 step 2 and at §2.4's co-signature check",
    "§4.1 rule 1 (L236): each of S's sessions with a hub sends its HEAD again 60 seconds after S last sent one on it, "
    "whether or not S is the signer. In (a) the catch-up's HEAD at 0 s is the last, so the next go at 60 s. Before the "
    "record S last sent its HEAD on each at -1 s (the reference's choice, the instant its last hub answer came, S's time "
    "95,400): in (b), which sends no catch-up, they go at 59 s and 119 s",
    "(b) A machine with K1 alone is no longer the signer (L376): it sends no catch-up (it does not start as a signer), "
    "refuses every submission 8, signs no heartbeat, and shows the alarm 'not the signer' from 0 s on",
    "X is co-signed by S with K3 at 2 s; ML-DSA-65 signs with zero randomness (§1), so S's co-signature is the same "
    "bytes as X co-signed by K3 in the record's objects",
    "The log is the reference's own: HOLDEND, APPLY, TAKE (the ring's key the new state names active), HEAD and GET_HELD "
    "(sent), ANSWER (a hub's HEAD and its whole HELD_END), CAUGHTUP, HEARTBEAT, NOTSIGNER, and M's GIVE, ACCEPT, APPLY "
    "and REFUSE",
]


def cn184():
    W = World()
    x = run(W)
    check(x)
    rn = E.SignedEntry.decode(W.objs["RN"][1])
    return OrderedDict([
        ("record", "node-signer-takes-new-key"),
        ("rows", "CN184 (control drafts 126 and 127, §5.2: a machine that holds the key a re-root makes active becomes the signer)"),
        ("what", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("required", REQUIRED),
        ("readings", READINGS),
        ("network_id", H(W.nid)),
        ("M's and S's chain (E0 to E5 entry_ids)", [H(i) for i in W.ids]),
        ("M's hubs (E5's state)", OrderedDict([("ha", H(W.ha_pid)), ("hb", H(W.hb_rec.peer_id))])),
        ("signer keys", OrderedDict([("K1 (active in E5's state)", H(W.k1.public)),
                                     ("K2 (standby in E5's and RN's states)", H(W.k2.public)),
                                     ("K3's seed (32 bytes)", H(W.k3_seed)), ("K3", H(W.k3.public))])),
        ("before the record", OrderedDict([("RN held by S from its time", HOLD_FROM), ("hold (s)", HOLD),
                                           ("S's last heartbeat (K1, issued)", LAST_HB),
                                           ("S's time at 0 s", HOLD_FROM + HOLD)])),
        ("objects", OrderedDict([
            ("H0", W.record_of("H0")),
            ("RN", OrderedDict([("kind", "re-root"), ("epoch", 6), ("time", 10000), ("active signer key", "K3"),
                                ("signer_gen", 2), ("approved by", ["tokA", "tokB"]), ("co-signed by", "K3"),
                                ("entry_id", H(W.rn_id)), ("state_hash", H(W.st6.hash())),
                                ("signed entry", H(rn.encode()))])),
            ("X (co-signed by K3)", H(W.objs["X"][1])),
            ("X (co-signed by K1)", H(W.objs["X (co-signed by K1)"][1])),
            ("HK1", H(W.objs["HK1"][1])),
            ("HK1 (generation 2)", H(W.objs["HK1 (generation 2)"][1]))])),
        ("cases", x),
    ])


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    rec = cn184()
    with open(os.path.join(out_dir, "node-signer-takes-new-key.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return list(rec["cases"])
