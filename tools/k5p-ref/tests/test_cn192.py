"""Control drafts 133 and 134: CN192 to CN195 (a binding that is refused; a submitted key given up only on a word; a
withdrawn rotation; an answer of 0 that no entry follows, §3.4), with mutations: each rule has one, and the records'
checks must refuse it."""

import unittest

from k5pref.cplane import cn192 as C


class SameBytesOnCode1(C.Member):
    """Code 1 answered by sending the same bytes again, 60 s later, never built on the new head."""

    def rebuild_on_head_move(self, code):
        return False

    def rebuild_if_moved(self):
        pass


class Code7Soon(C.Member):
    def wait_for(self, code):
        return 60 if code == 7 else super().wait_for(code)


class Code8Long(C.Member):
    def wait_for(self, code):
        return 3600 if code == 8 else super().wait_for(code)


class NewKeyFirst(C.Member):
    """It initiates with the new key from its first submission."""

    def initiates_with(self):
        return "K'" if self.new is not None else "K"


class OnlyOldUntilApplied(C.Member):
    """It answers an INIT addressed to the new key only once the binding is applied."""

    def answers_to(self):
        keys = super().answers_to()
        return [k for k in keys if k == "K" or self.applied_at is not None]


class WaitRestarts(C.Member):
    """A restart starts the wait again from the whole of it."""

    def wait_after_restart(self, ran, wait):
        return wait


class GivesUp(C.Member):
    """A timer gives the key up: a binding refused with 7 is dropped when its wait ends."""

    def second(self):
        p = self.pending
        if p is not None and p["answer"] == 7 and p["due"] is not None and self.W.t >= p["due"]:
            self.new, self.pending = None, None
            self.line("gives the key up")
            return
        super().second()


class WithdrawErasesAtOnce(C.Member):
    """Draft 133's withdrawal: the new keys erased and the body dropped at once, whatever was submitted."""

    def may_still_apply(self):
        return False


class ZeroEndsIt(C.Member):
    """An answer of 0 taken as the end: no new build when the head moves to another machine's entry."""

    def rebuild_on_head_move(self, code):
        return code != 0 and super().rebuild_on_head_move(code)


class SubmitsAfterWithdrawal(C.Member):
    """The withdrawal stops nothing: the wait for 'no answer at all' still runs."""

    def withdraw(self):
        p = self.pending
        due = p["due"]
        super().withdraw()
        if self.pending is p:
            p["withdrawn"], p["due"] = False, due


class KeysLostOnRestart(C.Member):
    """A restart loses K' (it was not kept on disk)."""

    def start(self):
        super().start()
        self.new = None


class SecondRotationAllowed(C.Member):
    """A withdrawn rotation counted as ended at the command: a new one allowed at once."""

    def rotate(self, device_key=True):
        if self.pending is not None and self.pending["withdrawn"]:
            self.pending = None
        return super().rotate(device_key)


class RemovedStillSubmits(C.Member):
    def removed_by_entry(self):
        self.removed = True
        self.line("removed")


class TestRecords(unittest.TestCase):
    def test_records(self):
        self.assertEqual([C.cn192()["record"], C.cn193()["record"], C.cn194()["record"], C.cn195()["record"]],
                         ["node-binding-refused", "node-binding-given-up-on-a-word", "node-rotation-withdrawn",
                          "node-binding-answer-without-entry"])

    def test_what_split_by_row(self):
        for rec, row in ((C.cn192(), "CN192:"), (C.cn193(), "CN193:"), (C.cn194(), "CN194:"), (C.cn195(), "CN195:")):
            self.assertIn(row, rec["what"])
            self.assertIn("Member M holds the head E5", rec["what"])
            for other in ("CN192:", "CN193:", "CN194:", "CN195:"):
                if other != row:
                    self.assertNotIn(other, rec["what"])


class TestMutants(unittest.TestCase):
    def refused(self, run, check, case, cls):
        x = run(case, cls)
        self.assertRaises(AssertionError, check, x, case)
        return x

    def test_same_bytes_on_code_1(self):
        x = self.refused(C.cn192_run, C.check_192, "a", SameBytesOnCode1)
        self.assertEqual({s[2] for s in x["submissions (t, body, SUBMIT_RESULT)"]}, {1})

    def test_code_7_soon(self):
        x = self.refused(C.cn192_run, C.check_192, "b", Code7Soon)
        self.assertGreater(len(x["the signer's alarms (t)"]), 1)

    def test_code_8_long(self):
        self.refused(C.cn192_run, C.check_192, "c", Code8Long)

    def test_new_key_first(self):
        for k in "abc":
            self.refused(C.cn192_run, C.check_192, k, NewKeyFirst)

    def test_new_key_not_answered(self):
        for k in "abc":
            self.refused(C.cn192_run, C.check_192, k, OnlyOldUntilApplied)

    def test_wait_restarts(self):
        x = self.refused(C.cn193_run, C.check_193, "a", WaitRestarts)
        self.assertEqual(len(x["submissions (t, body, SUBMIT_RESULT)"]), 1)     # 3,100 + 3,600 is past the run

    def test_gives_up(self):
        self.refused(C.cn192_run, C.check_192, "b", GivesUp)
        self.refused(C.cn193_run, C.check_193, "a", GivesUp)

    def test_withdraw_erases_at_once(self):
        # draft 133's rule: CN193 (b) answers K' no more from the command; CN194 (b) has no rotation to apply B to
        self.refused(C.cn193_run, C.check_193, "b", WithdrawErasesAtOnce)
        x = self.refused(C.cn194_run, C.check_194, "b", WithdrawErasesAtOnce)
        self.assertIsNone(x["M applied its binding at"])

    def test_zero_ends_it(self):
        self.assertRaises(AssertionError, C.check_195, C.cn195_run(ZeroEndsIt))

    def test_submits_after_withdrawal(self):
        x = self.refused(C.cn194_run, C.check_194, "c", SubmitsAfterWithdrawal)
        self.assertIn(67, [s[0] for s in x["submissions (t, body, SUBMIT_RESULT)"]])

    def test_keys_lost_on_restart(self):
        self.refused(C.cn194_run, C.check_194, "d", KeysLostOnRestart)

    def test_second_rotation_allowed(self):
        self.refused(C.cn194_run, C.check_194, "c", SecondRotationAllowed)
        self.refused(C.cn193_run, C.check_193, "b", SecondRotationAllowed)

    def test_removed_still_submits(self):
        self.refused(C.cn193_run, C.check_193, "c", RemovedStillSubmits)


if __name__ == "__main__":
    unittest.main()
