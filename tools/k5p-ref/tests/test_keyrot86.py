"""Job 86: the responder's bk and rk made anew every 120 s (K5P §4.4, §4.6), with the mutations aimed at each harm."""

import unittest

from k5pref import clock as CK, keyrot86 as K, responder as RS
from k5pref.handshake import cookie_value


class TestRecord(unittest.TestCase):
    def test_rotation(self):
        K.rotation()


class TestMutants(unittest.TestCase):
    def _fails(self, patches):
        old = [(obj, attr, getattr(obj, attr)) for obj, attr, _new in patches]
        for obj, attr, new in patches:
            setattr(obj, attr, new)
        try:
            with self.assertRaises(AssertionError):
                K.rotation()
        finally:
            for obj, attr, v in old:
                setattr(obj, attr, v)

    def test_no_rotation(self):
        self._fails([(CK.TMachine, "rotate_keys", lambda self, now: None)])

    def test_the_previous_key_forgotten_at_once(self):
        def new_bk(self, bk):
            self.bk_prev = None
            self.bk = (bk, self.biscuit_counter)

        def new_rk(self, rk):
            self.rk_prev = None
            self.rk = rk
        self._fails([(RS.Responder, "new_bk", new_bk), (RS.Responder, "new_rk", new_rk)])

    def test_the_previous_key_kept_forever(self):
        orig_bk, orig_rk = RS.Responder.new_bk, RS.Responder.new_rk

        def new_bk(self, bk):
            if self.bk is not None:
                self.__dict__.setdefault("all_bk", []).append(self.bk)
            orig_bk(self, bk)

        def new_rk(self, rk):
            if self.rk is not None:
                self.__dict__.setdefault("all_rk", []).append(self.rk)
            orig_rk(self, rk)

        def cookies_for(self, src):
            return [cookie_value(k, src[0], src[1]) for k in [self.rk] + self.__dict__.get("all_rk", [])]

        def bk_for(self, no):
            keys = sorted([self.bk] + self.__dict__.get("all_bk", []), key=lambda x: -x[1])
            return next((k for k, first in keys if no >= first), None)
        self._fails([(RS.Responder, "new_bk", new_bk), (RS.Responder, "new_rk", new_rk),
                     (RS.Responder, "cookies_for", cookies_for), (RS.Responder, "_bk_for", bk_for)])


if __name__ == "__main__":
    unittest.main()
