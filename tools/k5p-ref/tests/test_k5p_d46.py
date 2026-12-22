"""K5P draft 46: a source beginning FF is dropped outside a relay envelope (§4); the verified budget is keyed by
the source budget's lowest level (§4.6)."""

import unittest

from k5pref import fixtures as F
from k5pref import vectors as V
from k5pref.budgets import PrincipalBudgets
from k5pref.negatives import initiator, drop_at
from k5pref.wire import Drop, parse_addr

FF_NAME = (bytes([0xFF]) + bytes(range(1, 16)), 0)


class TestFF(unittest.TestCase):
    def test_dropped_outside_an_envelope(self):
        I, R = V.identities()
        resp = V.make_responder(R, V.roster_of(I, R))
        pkt = initiator(I, R).init_packet()
        self.assertEqual(drop_at(lambda: resp.handle_init(pkt, FF_NAME, 0.0), "4/FF"), "4/FF")
        resp2 = V.make_responder(R, V.roster_of(I, R))
        out = resp2.handle_init(pkt, FF_NAME, 0.0, relayed=True)      # inside an envelope: processed
        self.assertEqual(out[0][0][0], 0x02)

    def test_every_entry_point(self):
        I, R = V.identities()
        resp = V.make_responder(R, V.roster_of(I, R))
        for fn in (lambda: resp.handle_conf(b"\x04" + bytes(183), FF_NAME, 0.0),
                   lambda: resp.handle_cookie_request(b"\x07" + bytes(63), FF_NAME, 0.0)):
            with self.assertRaises(Drop) as c:
                fn()
            self.assertEqual(c.exception.step, "4/FF")


class TestVerifiedKey(unittest.TestCase):
    def test_v6_keyed_by_its_64(self):
        b = PrincipalBudgets()
        a1, a2 = parse_addr("2001:2::1"), parse_addr("2001:2::2")      # one /64
        for _ in range(5):
            self.assertTrue(b.take_verified(b"p" * 16, a1, 0.0))
        self.assertFalse(b.take_verified(b"p" * 16, a2, 0.0))          # the same bucket: 5 deep
        v4 = parse_addr("198.18.0.1")
        self.assertTrue(b.take_verified(b"p" * 16, v4, 0.0))


if __name__ == "__main__":
    unittest.main()
