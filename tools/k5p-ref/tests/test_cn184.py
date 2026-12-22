"""Control draft 126: CN184 (a machine that holds the key a re-root makes active becomes the signer, §5.2), with
mutations."""

import unittest

from k5pref.cplane import cn184 as C
from k5pref.cplane import objects as O

W = None
RS = C.RingSigner


def world():
    global W
    if W is None:
        W = C.World()
    return W


def fails(test, patches):
    old = [(obj, attr, getattr(obj, attr)) for obj, attr, _new in patches]
    for obj, attr, new in patches:
        setattr(obj, attr, new)
    try:
        with test.assertRaises(AssertionError):
            C.check(C.run(world()))
    finally:
        for obj, attr, v in old:
            setattr(obj, attr, v)


class TestRecord(unittest.TestCase):
    def test_record(self):
        rec = C.cn184()
        self.assertEqual(list(rec["cases"]), ["(a) S holds K1 and K3", "(b) S holds K1 alone",
                                              "(c) what K1 signs after RN, given to M"])

    def test_rn_is_brand_new(self):
        # RN names K3, which no state of the chain names: held at S (form "two tokens, a brand-new signer key")
        r = C.Run(world(), [world().k1, world().k3])
        self.assertIn("RN", r.s.held)


class TestMutants(unittest.TestCase):
    def test_no_periodic_heads(self):
        # §4.1 rule 1 (L236) left out: no HEAD again 60 s after the last on a session with a hub
        fails(self, [(RS, "heads_due", lambda self: [])])

    def test_heads_from_the_clock(self):
        # the 60 s at marks of the clock (every whole minute of the record), not from the last HEAD sent on the session
        def heads_due(self):
            out = []
            if self.t % 60 == 0:
                for h in self.hubs:
                    self.head_sent[h] = self.t
                    self.emit("HEAD", h)
                    out.append(("HEAD", h))
            return out
        fails(self, [(RS, "heads_due", heads_due)])

    def test_stops_though_it_holds_the_new_key(self):
        # draft 125's reading: "until an operator stops it", whatever keys it holds
        def on_active(self, rr, name, before):
            self._stop("mutant")
            return []
        fails(self, [(RS, "on_active", on_active)])

    def test_keeps_the_old_key(self):
        # it goes on with K1: the backstop stops it at its first heartbeat, and nothing is signed with K3
        orig = RS.on_active

        def on_active(self, rr, name, before):
            me = self.me
            out = orig(self, rr, name, before)
            self.me = me
            return out
        fails(self, [(RS, "on_active", on_active)])

    def test_signs_before_its_catch_up(self):
        # the heartbeat at once, at the re-root, with no catch-up
        orig = RS.on_active

        def on_active(self, rr, name, before):
            out = orig(self, rr, name, before)
            if self.taking is not None:
                self.headed, self.whole = {"ha"}, {"ha"}
                self._check_caught_up()
            return out
        fails(self, [(RS, "on_active", on_active)])

    def test_no_new_start(self):
        # it takes K3 and stays caught up: X at 0.2 s is co-signed
        orig_start = RS.start

        def start(self, lost):
            if self.taking is None and self.caught_up:
                return
            return orig_start(self, lost)
        fails(self, [(RS, "start", start)])

    def test_issued_from_the_reroot(self):
        # issued RN's time + 1, not the higher of its time and that
        def check(self):
            if not self.caught_up and (self.headed & self.whole) and not self.pending:
                self.caught_up = True
                self.emit("CAUGHTUP")
                if self.taking is not None:
                    rr, self.taking = self.taking, None
                    self._heartbeat(rr.time + 1)
        fails(self, [(RS, "_check_caught_up", check)])

    def test_old_generation(self):
        # K3's heartbeat with generation 1: the backstop refuses it
        orig = O.heartbeat

        def heartbeat(signer, nid, gen, issued, epoch, head):
            if signer is world().k3:
                gen = 1
            return orig(signer, nid, gen, issued, epoch, head)
        fails(self, [(O, "heartbeat", heartbeat)])

    def test_k1_alone_goes_on(self):
        # (b): a machine with K1 alone that does not stop at the re-root
        orig = RS.on_active

        def on_active(self, rr, name, before):
            if not [k for k in self.keys if k.public == rr.state.active]:
                return []
            return orig(self, rr, name, before)
        fails(self, [(RS, "on_active", on_active)])

    def test_no_backstop(self):
        # (b) without the stop and without the backstop: K1 signs a heartbeat at 59 s, which M refuses
        orig = RS.on_active

        def on_active(self, rr, name, before):
            if not [k for k in self.keys if k.public == rr.state.active]:
                return []
            return orig(self, rr, name, before)

        def heartbeat(self, issued):
            self.made[self.W.name(self.me.public)] += 1
            hb = O.heartbeat(self.me, self.network_id, self.state.signer_gen, issued, self.head[0], self.head[1])
            self.since_hb = self.time
            self.signed.append((self.t, self.W.name(self.me.public), issued, self.state.signer_gen, hb))
            return hb
        fails(self, [(RS, "on_active", on_active), (RS, "_heartbeat", heartbeat)])


if __name__ == "__main__":
    unittest.main()
