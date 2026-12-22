"""§10's clock is whole milliseconds: every `t` in a vector's trace is one, and
packets sent at one instant by both machines are in §10's order (A first)."""

import json
import os
import unittest

from k5pref import clock
from k5pref.mstime import ms

VEC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "vectors")


def _traces(d):
    if isinstance(d, dict):
        for k, v in d.items():
            if k == "trace":
                yield v
            else:
                yield from _traces(v)
    elif isinstance(d, list):
        for v in d:
            yield from _traces(v)


class TestClock(unittest.TestCase):
    def test_every_t_is_a_whole_millisecond(self):
        n = 0
        for name in sorted(os.listdir(VEC)):
            if not name.endswith(".json"):
                continue
            with open(os.path.join(VEC, name)) as f:
                d = json.load(f)
            for tr in _traces(d):
                for e in tr:
                    self.assertEqual(e["t"], ms(e["t"]) / 1000, (name, e["t"]))
                    n += 1
        self.assertGreater(n, 100)

    def test_one_instant_from_two_sums(self):
        # 0.05 + 0.01 and 0.06 are one instant: with 10 ms a packet, A's packets sent at
        # 60 ms after a delivery at 60 ms come before B's (§10: V1's initiator first).
        r = clock.n45_n46()["N46 erased"]["trace"]
        at60 = [(e["from"], e["what"]) for e in r if e["t"] == 0.06]
        self.assertEqual(at60, [("A", "PK_ACK"), ("A", "INIT (handshake 3)"), ("B", "PK1")])


if __name__ == "__main__":
    unittest.main()
