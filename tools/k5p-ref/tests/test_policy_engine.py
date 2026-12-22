"""The access policy's packet check (policy draft 6, §0 to §5): policy §8's AV1 to AV11 and AN1 to AN28 judged at the
packet level, §3.1's total parsing under random input, and six mutations aimed at group A's harm."""

import random
import unittest
from collections import OrderedDict

from k5pref.policy import engine as EN, policyvec as PV


class TestVectors(unittest.TestCase):
    def test_all(self):
        vecs = PV.all_vectors()
        self.assertEqual(sorted(vecs), sorted(["AV%d" % i for i in range(1, 12) if i != 5] +
                                              ["AN%d" % i for i in range(1, 29)]))

    def test_committed(self):
        """The committed vectors are what the generator makes, byte for byte."""
        import os
        import tempfile
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as d:
            PV.main(d)
            for fn in sorted(os.listdir(d)):
                with open(os.path.join(d, fn)) as a, open(os.path.join(here, "vectors", "policy", fn)) as b:
                    self.assertEqual(a.read(), b.read(), fn)

    def test_parsing_is_total(self):
        """§3.1: no input, whatever its bytes, ends the process: random and mutated packets all get a verdict."""
        rnd = random.Random(7)
        n = PV.Net()
        seeds = [PV.syn("A", "B", 40000, 22), PV.udp("A", "B", 40001, 5005)]
        for i in range(3000):
            if i % 3 == 0:
                pk = bytes(rnd.randrange(256) for _ in range(rnd.randrange(0, 90)))
            else:
                pk = bytearray(rnd.choice(seeds))
                for _ in range(rnd.randrange(1, 6)):
                    pk[rnd.randrange(len(pk))] = rnd.randrange(256)
                pk = bytes(pk[:rnd.randrange(1, len(pk) + 1)])
            r = n.M["B"].check("in", PV.PID["A"], pk, i * 0.01)
            self.assertIn(r["verdict"], ("pass", "drop"))


class TestMutants(unittest.TestCase):
    def _fails(self, attr, new, vector):
        old = getattr(EN.Machine, attr)
        setattr(EN.Machine, attr, new)
        try:
            with self.assertRaises(AssertionError):
                vector()
        finally:
            setattr(EN.Machine, attr, old)

    def test_a_rules_port_ignored(self):
        self._fails("port_ok", lambda self, rule, p: True, PV.an6)

    def test_a_non_first_fragment_passed_without_its_entry(self):
        old = EN.Machine.later_fragment

        def lax(self, peer, p, now):
            if self.frag_lookup(peer, p) is None:
                return "the fragment table"
            return old(self, peer, p, now)
        self._fails("later_fragment", lax, PV.an7)

    def test_a_reply_opening_a_flow(self):
        self._fails("can_open", lambda self, p: True, PV.an21)

    def test_an_icmp_error_quoting_no_flow_passed(self):
        self._fails("quote_ok", lambda self, direction, peer, p: True, PV.an15)

    def test_an_ipv6_routing_header_not_walked(self):
        """The routing header is walked over as if it were any extension header, not dropped."""
        self._fails("routing_is_drop", lambda self, nh: False, PV.an9)

    def test_alive_at_exactly_its_life(self):
        """Policy draft 7: an entry is gone at its life; the mutant keeps it at exactly its life (AN23's 180 s)."""
        self._fails("alive", lambda self, e, now: now - e["ext"] <= EN.LIVES[e["state"]], PV.an23)

    def test_a_hub_passing_ip(self):
        """Since policy draft 8 a hub session's packet and a non-member's are refused alike ('not a member', recorded, no
        answer), so turning off the hub check alone changes nothing; the mutant also admits the hub, as a hub that
        passes IP would."""
        old_h, old_a = EN.Machine.hub_session_drops, EN.Machine.admitted
        EN.Machine.hub_session_drops = lambda self, peer, cls: False
        EN.Machine.admitted = lambda self, peer: self.is_hub(peer) or old_a(self, peer)
        try:
            with self.assertRaises(AssertionError):
                PV.an18()
        finally:
            EN.Machine.hub_session_drops, EN.Machine.admitted = old_h, old_a

    def test_a_hub_session_packet_not_recorded(self):
        """Policy draft 8, §3 and §6: a packet on a hub session is a refusal for the log, reason 'not a member'."""
        self._fails("hub_session_recorded", lambda self: False, PV.an18)

    def test_a_vectors_rules_added_to_r1_to_r5(self):
        """Policy draft 8, §8: a vector that names rules has exactly those; with R1 to R5 too, R1 keeps A to B on TCP 22."""
        old = PV.vector_rules
        PV.vector_rules = lambda named: OrderedDict(list(PV.rules_av().items()) + list(named.items()))
        try:
            with self.assertRaises(AssertionError):
                PV.an24_27()
        finally:
            PV.vector_rules = old

    def test_a_record_carries_the_ports_of_an_unparsed_packet(self):
        """Policy draft 9, §6: protocol and ports only for a packet that passed §3.1; the mutant reads them from the raw
        bytes of any packet."""
        def raw_fields(self):
            r = self._raw
            if len(r) >= 24 and r[0] >> 4 == 4:
                return r[9], int.from_bytes(r[20:22], "big"), int.from_bytes(r[22:24], "big")
            return None, None, None
        for vec in (PV.s6_record_fields, PV.an11, PV.an18):
            self._fails("record_fields", raw_fields, vec)

    def test_a_refusal_record_without_its_ports(self):
        """Policy §6: each record has the protocol and ports; AN25 names C's last 32 by port."""
        old = EN.Machine.record

        def record(self, now, peer, direction, reason):
            old(self, now, peer, direction, reason)
            self.log[-1] = self.log[-1][:4] + (None, None, None)
        EN.Machine.record = record
        try:
            with self.assertRaises(AssertionError):
                PV.an25()
        finally:
            EN.Machine.record = old


if __name__ == "__main__":
    unittest.main()
