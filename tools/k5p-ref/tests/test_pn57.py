"""Paths drafts 29 and 30: PN57 to PN61 (a member's NAT gives it another address), with mutations: each rule has one,
and the row's check must refuse it."""

import unittest

from k5pref import pn57 as C


class FromLastSent(C.Member):
    """Draft 28: the 25 seconds count from the last thing sent on the path."""

    def request_due(self, p):
        return self.W.t - p["last_sent"] >= C.HUB_REQ_EVERY


class NoRequestWithInit(C.Member):
    def request_with_init(self):
        return False


class NoRestart(C.Member):
    def restarts_relayed(self):
        return False


class LastAcceptedCandidate(C.Member):
    """Draft 29: the candidate for one peer is the observed of the last accepted response, though a later one failed."""

    def peer_candidate(self, h):
        return self.paths[h]["last_accepted"]


class NoAsk(C.Member):
    """Draft 29: the list follows the hub-reported address at once, and the other hubs are asked in their own turn."""

    def asks_on_report_change(self):
        return False


class CheckAfterReport(C.Member):
    """The address checked after this response's report has moved the hub-reported address: with one hub, that is the
    response's own observed, so the check always passes."""

    def address_check(self, observed):
        return True


class TestPN57(unittest.TestCase):
    def test_records(self):
        self.assertEqual([r()["record"] for r in C.RECORDS],
                         ["pn57-busy-member-learns-its-address", "pn58-request-with-the-handshake",
                          "pn59-relaying-starts-again", "pn60-another-ip", "pn61-two-hubs-another-ip"])

    def test_what_split_by_row(self):
        for r, row in zip(C.RECORDS, C.ROWS):
            what = r()["what"]
            self.assertIn(row + ":", what)
            self.assertIn("M is a member behind a NAT", what)
            for other in C.ROWS:
                if other != row:
                    self.assertNotIn(other + ":", what)

    def test_from_last_sent(self):
        x = C.pn57_run(FromLastSent)
        # no request at 25 s: the next goes with DEAD_AFTER's INIT at 30 s (15 s after the frame of 15 s)
        self.assertEqual([r[0] for r in x["M's requests to hubs (t, hub, why)"]], [30.0])
        self.assertRaises(AssertionError, C.check_57, x)

    def test_no_request_with_init(self):
        x = C.pn58_run(NoRequestWithInit)
        self.assertEqual([r[0] for r in x["M's requests to hubs (t, hub, why)"]], [25.0])
        self.assertRaises(AssertionError, C.check_58, x)

    def test_no_restart(self):
        x = C.pn59_run(NoRestart)
        self.assertEqual(x["the relayed path to P: requests (t)"][4], 35.5)
        self.assertRaises(AssertionError, C.check_59, x)

    def test_last_accepted_candidate(self):
        x = C.pn60_run(LastAcceptedCandidate)
        self.assertIn("X1:p1", x["lists M sent (t, to, gen, records)"][0][3])
        self.assertRaises(AssertionError, C.check_60, x)

    def test_check_after_report(self):
        # with one hub the response would move the hub-reported address before its own check, and pass it
        x = C.pn60_run(CheckAfterReport)
        self.assertEqual(x["responses at M (t, hub, observed, verdict)"][0], [25.002, "H", "X2:p2", "accepted"])
        self.assertRaises(AssertionError, C.check_60, x)

    def test_no_ask(self):
        x = C.pn61_run(NoAsk)
        self.assertEqual(x["lists M sent (t, to, gen, records)"][0][:2], [25.002, "H1"])
        self.assertRaises(AssertionError, C.check_61, x)


if __name__ == "__main__":
    unittest.main()
