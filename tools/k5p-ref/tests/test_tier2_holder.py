"""Tier 2, the holder's cases (T2-KD-43 to 52): each agrees with its trace, and each rule of the holder's side, put
wrong, makes a case disagree."""

import json
import os
import unittest

from k5pref.cplane import passholder as P, tier2 as T

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CASES = os.path.join(HERE, "cases", "control")
_G = []


def gen():
    if not _G:
        from k5pref.cplane.tier1 import Gen
        g = Gen(CASES)
        g.run()
        _G.append(g)
    return _G[0]


def agrees(n):
    with open(os.path.join(CASES, "tier2", "t2-kd-%d.json" % n)) as f:
        case = json.load(f)
    _W, _objs, log, end, _why, _faults = T.run_case(gen(), case)
    return log == case["trace"] and json.loads(json.dumps(end)) == case["at the end"]


def unheld_53():
    """T2-KD-53 run as the generator runs it (30 more TICKs before the last SESSION): the TICK after the RESTART at which
    '> UNHELD' came, and whether its end agrees."""
    with open(os.path.join(CASES, "tier2", "t2-kd-53.json")) as f:
        case = json.load(f)
    _W, _objs, log, end, _why, _faults = T.run_case(gen(), case)
    return T.unheld_tick(log), json.loads(json.dumps(end)) == case["at the end"]


class TestCases(unittest.TestCase):
    def test_all_agree(self):
        self.assertEqual([n for n in range(43, 53) if not agrees(n)], [])

    def test_53_unheld_at_the_140th_tick(self):
        """README, T2-KD-53: a machine that saves on its running minute alone writes '> UNHELD' at the 140th TICK."""
        self.assertEqual(unheld_53(), (140, True))

    def test_53_extra_ticks_before_the_last_session(self):
        with open(os.path.join(CASES, "tier2", "t2-kd-53.json")) as f:
            case = json.load(f)
        ev = T.events_of(case)
        self.assertEqual(len(ev), len(case["events"]) + 30)
        self.assertEqual(ev[-1].split()[0], "SESSION")
        self.assertEqual(ev[-31:-1], ["TICK"] * 30)


class TestMutants53(unittest.TestCase):
    def changes_53(self, obj, attr, new):
        old = obj.__dict__[attr]
        setattr(obj, attr, new)
        try:
            self.assertNotEqual(unheld_53(), (140, True))
        finally:
            setattr(obj, attr, old)

    def test_no_60_at_a_start(self):
        self.changes_53(P.Holder, "start_count", lambda self, run: run)

    def test_no_extra_ticks(self):
        """Without the README's 30 more TICKs the machine reaches the last SESSION with the pass still held."""
        self.changes_53(T, "events_of", lambda case: list(case["events"]))


class TestMutants(unittest.TestCase):
    def disagrees(self, n, obj, attr, new):
        old = obj.__dict__[attr]
        setattr(obj, attr, new)
        try:
            self.assertFalse(agrees(n))
        finally:
            setattr(obj, attr, old)

    def test_no_60_at_a_start(self):
        """Draft 108's start: the saved time alone (KD-45)."""
        self.disagrees(45, P.Holder, "start_count", lambda self, run: run)

    def test_saved_on_the_pass_own_minute(self):
        """KD-48: a save 60 seconds after the take, not on the machine's running minute."""
        def runs(self, seconds):
            for _ in range(seconds):
                self.up += 1
                for label in list(self.passes):
                    p = self.passes[label]
                    p["run"] += 1
                    if p["run"] >= p["dur"]:
                        del self.passes[label]
                        self.emit("GONE", self.name, label, "(deleted)")
                        self.save()
                if any(p["run"] % 60 == 0 for p in self.passes.values()):
                    self.save()
        self.disagrees(48, P.Holder, "runs", runs)

    def test_two_lists(self):
        """KD-52: a list of its own for the passes it holds."""
        own = set()
        self.disagrees(52, P.Holder, "seen_list", lambda self: own)

    def test_an_out_target_still_open(self):
        """KD-49: a target that is out stays in OPENTO."""
        self.disagrees(49, P.Holder, "lease_state",
                       lambda self, peer: "Passed" if any(peer in p["targets"] for p in self.passes.values()) else None)

    def test_a_session_with_an_out_peer(self):
        """KD-49: a session, and the pass presented, with a peer it admits on no path."""
        def session(self, peer):
            self.n += 1
            sid = "S%d" % self.n
            self.peer_of[sid] = peer
            n = len(self.sent)
            self.h.session_up(sid, self.W.pids[peer])
            self.present(n)
        self.disagrees(49, T.HolderSide, "session", session)

    def test_held_across_a_reroot(self):
        """KD-50: the re-root deletes nothing."""
        self.disagrees(50, T.HolderSide, "reroot", lambda self: None)

    def test_no_16_limit(self):
        """KD-51: the 17th file taken."""
        real = P.Holder.step8

        def step8(self, d, b):
            seen = self.seen_list()
            if d["pass_id"] in seen or len(seen) >= P.PASS_IDS:
                return real(self, d, b)
            return None
        self.disagrees(51, P.Holder, "step8", step8)

    def test_presented_twice_on_no_new_session(self):
        """KD-43: presented on a second session with a target (never twice on ONE session): a holder that presents
        once per peer misses the second."""
        def already(self, p, session):
            return any(self.sessions.get(s) == self.sessions.get(session) for s in p["presented"])
        self.disagrees(43, P.Holder, "already", already)


if __name__ == "__main__":
    unittest.main()
