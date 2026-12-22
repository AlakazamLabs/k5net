"""Control draft 130: CN188, CN189 and CN190 (the signer's window and its waits, §5.1), with mutations. Each row's own
mutation is checked against its words, and each record's checks must refuse it."""

import unittest

from k5pref.cplane import cn188 as C


class StopsHearing(C.Signer):
    """The first implementation's: H's HEADs are heard only while it keeps H's answer to a GET_HELD, which it forgets as
    its catch-up or the hold's end is done (an entry, a re-root, a veto)."""

    def hears(self, hub):
        return self.moment is None and super().hears(hub)


class WaitsForHeld(C.Signer):
    """A held re-root a hub names is waited for as a head never delivered."""

    def waits_for(self, named):
        return True


class CountsFromApplying(C.Signer):
    """A HEAD that named a newer head counts from the moment that head is applied."""

    def counts_from(self, h):
        c = super().counts_from(h)
        return None if c is None else max(c, self.applied_at.get(h.named, c))


class OnlyNothingAbove(C.Signer):
    """Only a HEAD that showed nothing above S's head when it came counts."""

    def counts_from(self, h):
        return h.t if h.on_chain_then else None


class NoHeldCheck(C.Signer):
    """Code 9 left out: a live held re-root does not stop an ordinary entry."""

    def submit(self, name):
        held, self.m.held = self.m.held, {}
        try:
            super().submit(name)
        finally:
            self.m.held = held


def codes(x):
    return [r[2] for r in x["submissions (t, entry, SUBMIT_RESULT)"]]


class TestRecords(unittest.TestCase):
    def test_records(self):
        self.assertEqual([C.cn188()["record"], C.cn189()["record"], C.cn190()["record"]],
                         ["node-signer-window-after-catch-up", "node-signer-head-named-newer",
                          "node-signer-held-reroot-applied-first"])

    def test_what_split_by_row(self):
        for rec, row, others in ((C.cn188(), "CN188:", ("CN189:", "CN190:")), (C.cn189(), "CN189:", ("CN188:", "CN190:")),
                                 (C.cn190(), "CN190:", ("CN188:", "CN189:"))):
            self.assertIn(row, rec["what"])
            self.assertIn("One hub H", rec["what"])
            for o in others:
                self.assertNotIn(o, rec["what"])


class TestCN188(unittest.TestCase):
    def test_window_lasts(self):
        for k in ("a", "b", "c"):
            self.assertEqual(codes(C.cn188_run(k)), [0, 0])

    def test_stops_hearing(self):
        # the row's own: such an implementation answers 8 to all six
        got = []
        for k in ("a", "b", "c"):
            x = C.cn188_run(k, StopsHearing)
            got += codes(x)
            self.assertRaises(AssertionError, C.check_188, x, k)
        self.assertEqual(got, [8] * 6)

    def test_moment(self):
        lines = C.cn188_run("a")["lines (t, machine, what)"]
        # the answer to GET_HELD is whole before E6 is applied; the catch-up is done with E6
        whole = [i for i, l in enumerate(lines) if l[2] == "GET_HELD answered whole"]
        applied = [i for i, l in enumerate(lines) if l[2:] == ["APPLY", "E6"]]
        caught = [i for i, l in enumerate(lines) if l[2] == "CAUGHT UP"]
        self.assertTrue(whole and applied and caught and whole[0] < applied[0] < caught[0], lines)
        self.assertEqual(lines[caught[0]][0], 0)


class TestCN189(unittest.TestCase):
    def test_rows(self):
        self.assertEqual(codes(C.cn189_run("a")), [0, 0, 8])
        self.assertEqual(codes(C.cn189_run("b")), [8])

    def test_counted_from_applying(self):
        # the row's own: counted from the applying, (b)'s would be co-signed
        x = C.cn189_run("b", CountsFromApplying)
        self.assertEqual(codes(x), [0])
        self.assertRaises(AssertionError, C.check_189, x, "b")

    def test_only_nothing_above(self):
        # the row's own: with only a HEAD that showed nothing above counting, (a)'s submission of 3 s is refused
        x = C.cn189_run("a", OnlyNothingAbove)
        self.assertEqual(x["submissions (t, entry, SUBMIT_RESULT)"][0], [3, "X1", 8])
        self.assertRaises(AssertionError, C.check_189, x, "a")

    def test_held_until_applied(self):
        # while S holds R live, with a HEAD that counts, a submission is refused (9); without that check it is not
        for cls, want in ((C.Signer, 9), (NoHeldCheck, 0)):
            W = C.World(["E5"], ["E5"], True, cls)
            W.S.m.hold(C.R, [C.TOK], "one", False)
            W.H.held = [C.R]
            W.rounds(2)
            W.submit_at(1, "X1")
            W.run()
            self.assertEqual(W.S.results, [[1, "X1", want]])


class TestCN190(unittest.TestCase):
    def test_row(self):
        x = C.cn190_run()
        self.assertEqual(x["failures counted against a hub (t, hub, head)"], [])
        self.assertEqual(codes(x), [0])

    def test_waits_for_held(self):
        # the row's own: a failure 10 s after each of those HEADs, and H ignored from the third
        x = C.cn190_run(WaitsForHeld)
        self.assertEqual(x["failures counted against a hub (t, hub, head)"][:3],
                         [[10, C.HUB, C.R], [70, C.HUB, C.R], [130, C.HUB, C.R]])
        self.assertEqual(x["hubs ignored (hub, from, until)"][0], [C.HUB, 130, 730])
        self.assertRaises(AssertionError, C.check_190, x)


if __name__ == "__main__":
    unittest.main()
