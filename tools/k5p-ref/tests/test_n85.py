"""K5P draft 82: N85 (DEAD_AFTER fires once for a run; REKEY_AFTER asks for one handshake for a session), and the two
rules N85 does not reach (a new run after a send on the dead session; REKEY_AFTER's handshake tried again after a
give-up), with mutations."""

import unittest

from k5pref import clock as CK, n85 as N


def fails(test, attr, fn):
    old = getattr(CK, attr)
    setattr(CK, attr, not old)
    try:
        with test.assertRaises(AssertionError):
            fn()
    finally:
        setattr(CK, attr, old)


def new_run():
    x = N.run(dead_send_at=60.0)
    inits = [t for t in x["M's INITs to H (t)"] if t < 120.0]
    assert inits == [0.0, 5.0, 20.0, 75.0], x["M's INITs to H (t)"]          # 15 s from the packet of 60 s
    assert [l.split()[0] for l in x["M's lines"] if "DEAD_AFTER on" in l] == ["t=20", "t=75"], x["M's lines"]


def rekey_retry():
    """M's INITs for REKEY_AFTER lost from 120 s to 125.5 s (the path is marked small after the cookie reply of 121 s, so
    the resend of 123 s goes as fragments): given up at 125.002 s, the handshake is tried again when the back-off
    allows, once, and completes with the door; no other handshake until the control-only session it made is 120 s old.
    The session of 0 s is dead, but DEAD_AFTER's run on it was over at 20.004 s: the give-up owes no DEAD_AFTER attempt."""
    lost = lambda t, frm, desc: frm == "A" and desc.startswith("INIT") and 120.0 <= t < 125.5
    x = N.run(lose=lost)
    lines = x["M's lines"]
    starts = [l for l in lines if "timer: REKEY_AFTER" in l or "DEAD_AFTER" in l]
    assert [l.split()[0] for l in starts if "DEAD_AFTER on" in l] == ["t=20"], starts
    assert not [l for l in lines if "DEAD_AFTER retry" in l], lines
    rk = [l.split()[0] for l in starts if "timer: REKEY_AFTER" in l]
    gave = [l.split()[0] for l in lines if "given up" in l and "timer:" in l]
    assert gave == ["t=125.002"], lines
    assert rk[:2] == ["t=120.002", "t=126.002"] and "tried again" in [l for l in starts if l.startswith(rk[1] + " ")][0], starts
    made = [r for r in x["M's sessions (index, kind, Established at, erased by the end, role, keys derived at)"]
            if 120.0 < r[2] < 240.0]
    assert len(made) == 1 and 126.0 < made[0][2] < 126.1, x      # one handshake after the give-up, and it completed
    # then its own age, counted from its keys (K5P draft 84), and nothing between
    assert made[0][5] < made[0][2] and rk[2:] == ["t=%g" % round(made[0][5] + 120.0, 3)], starts


class TestN85(unittest.TestCase):
    def test_record(self):
        N.n85()

    def test_new_run(self):
        new_run()

    def test_rekey_tried_again(self):
        rekey_retry()


class TestMutants(unittest.TestCase):
    def test_the_dead_session_re_armed_at_each_completion(self):
        """The loop draft 82 names: each completion that leaves the dead session current re-arms DEAD_AFTER (INITs at
        35 s, 50 s ...)."""
        fails(self, "DEAD_ONCE", N.n85)

    def test_no_new_run(self):
        """Before draft 82 in this machine: DEAD_AFTER once per dead episode, whatever is sent after."""
        fails(self, "DEAD_NEW_RUN", new_run)

    def test_rekey_not_tried_again(self):
        fails(self, "REKEY_RETRY", rekey_retry)

    def test_dead_attempt_owed_after_its_run(self):
        """CQ-82-1, the reading draft 85 rules out: a give-up after DEAD_AFTER's run is over owing a DEAD_AFTER attempt
        (two handshakes at 126 s)."""
        orig = CK.TMachine._owes_dead_attempt
        CK.TMachine._owes_dead_attempt = lambda self, s: self._still_dead(s)
        try:
            with self.assertRaises(AssertionError):
                rekey_retry()
        finally:
            CK.TMachine._owes_dead_attempt = orig


if __name__ == "__main__":
    unittest.main()
