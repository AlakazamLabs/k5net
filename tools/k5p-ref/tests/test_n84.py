"""K5P draft 80: N84, a session's kind follows the leases, not the paths. With mutations."""

import unittest

from k5pref import n84 as N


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
        N.set_n84()


class TestMutants(unittest.TestCase):
    def test_control_only_when_either_lease_is_out(self):
        fails(self, [(N, "answer", lambda direct, relayed: "yes" if direct and relayed else "control-only")], N.n84)

    def test_kind_follows_the_paths(self):
        """admit(A) yes only while B holds a path that may carry data: control-only from 10 s to 30 s."""
        fails(self, [(N.BLayer, "admit", lambda self: "yes" if self.ip_path() else "control-only")], N.n84)

    def test_ip_on_the_direct_path_with_its_lease_out(self):
        fails(self, [(N.BLayer, "ip_path", lambda self: "direct")], N.n84)

    def test_relayed_path_kept_with_its_lease_out(self):
        def lease_out(self, kind, t):
            self.lease[kind] = False
            return self._changed(t)
        fails(self, [(N.BLayer, "lease_out", lease_out)], N.n84)


if __name__ == "__main__":
    unittest.main()
