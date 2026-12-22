"""node-join carries the joiner's log fetch (§9.2 step 7, L660; reference job 54): after J_DONE the joiner sends
GET_ENTRIES on the join session, applies entry 0 to the add entry, checks step 7, and only then takes its first heartbeat;
the hub's heartbeat, which comes before the log, is kept and judged after. With the mutations 'the joiner takes the
heartbeat before the log' and 'a heartbeat that arrives during the fetch is dropped' (which stalls: no ACCEPT until a
later heartbeat)."""

import unittest

from k5pref.cplane import noderecs2 as N

_G = []


def gen():
    if not _G:
        _G.append(N._gen())
    return _G[0]


def at(log, line):
    return log.index(line)


class TestFetch(unittest.TestCase):
    def test_order(self):
        g, out = gen()
        log = N.node_join(g, out)["log"]
        get = next(i for i, l in enumerate(log) if " joiner hub GET_ENTRIES " in l)
        hold = at(log, "> HOLD joiner h5000 (no state yet: kept, judged once the log is applied)")
        e0, add = at(log, "> APPLY joiner e0"), at(log, "> APPLY joiner add")
        step7, accept = at(log, "> STEP7 joiner passes"), at(log, "> ACCEPT joiner h5000")
        self.assertLess(get, hold)
        self.assertLess(hold, e0)
        self.assertTrue(e0 < add < step7 < accept)

    def test_later_heartbeat(self):
        g, out = gen()
        log = N.node_join(g, out, later=True)["log"]
        self.assertEqual([l for l in log if l.startswith("> ACCEPT joiner")], ["> ACCEPT joiner h5000", "> ACCEPT joiner h5060"])


class TestMutants(unittest.TestCase):
    def test_heartbeat_before_the_log(self):
        """Mutant (the record before job 54): the joiner judges the heartbeat on arrival, under a state it was not sent."""
        old = N.JoinerNode.on_heartbeat

        def at_once(self, hb, label):
            if self.tm is None:
                self.tm = N.TimeMachine(self.W.nid, [self.W.head], self.W.st8, self.W.st8, True, 0, 0, [])
            self.judge(hb, label)
        N.JoinerNode.on_heartbeat = at_once
        try:
            g, out = gen()
            with self.assertRaises(AssertionError):
                N.node_join(g, out)
        finally:
            N.JoinerNode.on_heartbeat = old

    def test_dropped_during_the_fetch(self):
        """Mutant: a heartbeat that arrives during the fetch is dropped. The joiner stalls: no ACCEPT after the log, and its
        first heartbeat is a later one (h5060)."""
        old = N.JoinerNode.keep
        N.JoinerNode.keep = lambda self, hb, label: self.emit("DROP joiner", label)
        try:
            g, out = gen()
            with self.assertRaises(AssertionError):
                N.node_join(g, out)                      # no ACCEPT at all
            log = N.node_join(g, out, later=True)["log"]
            accepts = [l for l in log if l.startswith("> ACCEPT joiner")]
            self.assertEqual(accepts, ["> ACCEPT joiner h5060"])
            self.assertLess(at(log, "LATER the signer's next heartbeat, h5060"), at(log, accepts[0]))
            with self.assertRaises(AssertionError):
                TestFetch("test_later_heartbeat").test_later_heartbeat()
        finally:
            N.JoinerNode.keep = old


class TestHubWorld(unittest.TestCase):
    """Job 57: the add and h5000 reach the hub from the signer's machine; the hub passes the add on to every session but
    the signer's (draft 77) and pushes h5000 to every peer but the signer's machine it came from (draft 73)."""

    def test_lines(self):
        g, out = gen()
        log = N.node_join(g, out)["log"]
        for line in ("HELD hub h4940 (the signer's last heartbeat before this record: issued 4940, naming e8)",
                     "> SEND f8 alpha hub SUBMIT add", "> SEND f9 hub signer SUBMIT add", "> SEND f10 signer hub ENTRY add",
                     "> SEND f12 signer hub HEARTBEAT h5000", "> APPLY hub add", "> SEND f13 hub alpha ENTRY add",
                     "> ACCEPT hub h5000", "> SEND f17 hub alpha HEARTBEAT h5000", "> SEND f18 hub joiner HEARTBEAT h5000",
                     "DELIVER f17", "> HOLD joiner h4940 (no state yet: kept, judged once the log is applied)"):
            self.assertIn(line, log)
        jd = at(log, "> SEND f14 hub joiner J_DONE 0900000000000000...")
        self.assertLess(at(log, "> APPLY hub add"), jd)
        self.assertEqual(log[jd + 1], "> SEND f15 hub joiner HEARTBEAT h4940")       # draft 86: with J_DONE

    def _fails(self, attr, new):
        g, out = gen()
        old = getattr(N, attr)
        setattr(N, attr, new)
        try:
            with self.assertRaises(AssertionError):
                N.node_join(g, out)
        finally:
            setattr(N, attr, old)

    def test_push_only_to_the_join_session(self):
        """Mutant: a hub pushes a new heartbeat only to the join session."""
        self._fails("hub_push_targets", lambda peers, sender, role_of: [p for p in peers if p == "joiner"])

    def test_no_held_heartbeat_at_j_done(self):
        """Mutant (draft 86): the hub hands no held heartbeat at J_DONE; the joiner waits for the next (h5000)."""
        self._fails("hand_at_done", lambda hub_t: None)

    def test_add_passed_back(self):
        """Mutant: the add is passed back to the session it came on."""
        self._fails("pass_on_targets", lambda peers, came_from: sorted(peers))


if __name__ == "__main__":
    unittest.main()
