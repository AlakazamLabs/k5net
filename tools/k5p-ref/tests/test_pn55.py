"""Paths draft 24: PN55, IP that arrives on a direct path whose lease is out (§5). With mutations."""

import unittest

from k5pref import pathsm as PM, pn55 as N


def fails(test, patches, fn):
    old = [(obj, attr, getattr(obj, attr)) for obj, attr, _new in patches]
    for obj, attr, new in patches:
        setattr(obj, attr, new)
    try:
        with test.assertRaises(AssertionError):
            fn()
    finally:
        for obj, attr, v in old:
            setattr(obj, attr, v)


class TestRecord(unittest.TestCase):
    def test_all(self):
        r = N.pn55()
        self.assertEqual(r["(a)"]["B's counters"],
                         {"IP on a direct path whose lease is out: dropped after it authenticated": 1})


class TestMutants(unittest.TestCase):
    def test_taken_whatever_the_lease(self):
        """Draft 23's reading: a receiver accepts an authenticated packet on any path."""
        fails(self, [(PM.Machine, "takes_ip", lambda self, peer, kind: True)], N.pn55)

    def test_dropped_before_it_counts(self):
        """Dropped as it arrives: not in rx_packets, the path not marked alive."""
        real = PM.Machine.on_authenticated

        def early(self, t, peer, what, size, src=None, relayed=None, table="pair"):
            kind = "direct" if relayed is None else "relayed"
            if what == "ip" and not self.takes_ip(peer, kind):
                self.count("IP on a %s path whose lease is out: dropped after it authenticated" % kind)
                return "dropped and counted"
            return real(self, t, peer, what, size, src=src, relayed=relayed, table=table)
        fails(self, [(PM.Machine, "on_authenticated", early)], N.pn55)

    def test_everything_on_the_path_dropped(self):
        """Control frames and probes dropped with the IP."""
        real = PM.Machine.on_authenticated

        def all_of_it(self, t, peer, what, size, src=None, relayed=None, table="pair"):
            kind = "direct" if relayed is None else "relayed"
            if not self.takes_ip(peer, kind):
                what = "ip"
            return real(self, t, peer, what, size, src=src, relayed=relayed, table=table)
        fails(self, [(PM.Machine, "on_authenticated", all_of_it)], N.pn55)

    def test_a_path_from_the_source(self):
        """(b): a path made for the address the packet came from."""
        def make(self, t, peer, src, table):
            return self.create(t, peer, table, "direct", src, 0, "where a packet came from")
        fails(self, [(PM.Machine, "path_from_source", make)], N.pn55)

    def test_data_on_a_direct_path_with_the_lease_out(self):
        """PN27 gone: B's own IP on the direct path."""
        def any_path(self, t, peer):
            return next(p for p in self.paths.values() if p.peer == peer and p.kind == "direct")
        fails(self, [(PM.Machine, "choose_for_data", any_path)], N.pn55)


if __name__ == "__main__":
    unittest.main()
