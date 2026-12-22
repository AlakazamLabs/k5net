"""The relay (k5p-relay-v1.md draft 11): its pieces by themselves, and the committed positive vectors."""

import json
import os
import unittest

from k5pref import relay as RL
from k5pref import relayvec as X
from k5pref.wire import rep, Drop

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestPieces(unittest.TestCase):
    def test_envelope_and_name(self):
        e = RL.envelope(rep(0x42, 8), b"\x06" + bytes(31))
        self.assertEqual(e[:10], bytes([0x08, 0x00]) + rep(0x42, 8))
        a, port = RL.source_name(rep(0x41, 16), rep(0x50, 16), rep(0x42, 8))
        self.assertEqual((a[0], len(a), port), (0xFF, 16, 0))

    def test_figures(self):
        self.assertEqual([RL.hub_figure(*s) for s in ((1472, 1472), (1472, 1232), (8944, 1472), (1232, 1232))],
                         [1440, 1232, 1440, 1232])

    def test_set_no_counter(self):
        hub = RL.Hub(X.HUB, [], rep(0x44, 4) + (0xFFFFFFFE).to_bytes(4, "little"), heads=[rep(0x5A, 4)])
        self.assertEqual([hub._next_set_no() for _ in range(3)],
                         [rep(0x44, 4) + bytes.fromhex("feffffff"), rep(0x44, 4) + bytes.fromhex("ffffffff"),
                          rep(0x5A, 4) + bytes(4)])
        hub2 = RL.Hub(X.HUB, [], rep(0x44, 8))
        self.assertEqual([hub2._next_set_no() for _ in range(2)], [rep(0x44, 8), rep(0x44, 4) + bytes.fromhex("45444444")])

    def test_hub_drops(self):
        I, R, hub, hub_addr, pa, pb = X._world()
        X._open(I, R, hub, pa, pb, 2)
        good = RL.envelope(X.ID_AB, b"\x06" + bytes(40))
        self.assertEqual(hub.receive(good[:25], X.A_ADDR, 1.0)[0], "dropped")              # step 1: short
        self.assertEqual(hub.receive(RL.envelope(X.ID_AB, bytes(20), sub=1), X.A_ADDR, 1.0)[0], "dropped")
        self.assertEqual(hub.receive(RL.envelope(rep(0x99, 8), bytes(20)), X.A_ADDR, 1.0)[0], "dropped")
        self.assertEqual(hub.receive(good, X.B_ADDR, 1.0)[0], "dropped")                    # step 3: not A's
        self.assertEqual(hub.receive(good, X.A_ADDR, 1.0)[0], "queued")


class TestPositive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(HERE, "vectors", "relay-ev.json")) as f:
            cls.v = json.load(f)

    def test_rows(self):
        self.assertEqual([k for k in self.v if k.startswith("EV")], ["EV1", "EV2", "EV3", "EV4", "EV5", "EV6", "EV7"])
        self.assertEqual(self.v["EV2"]["INIT envelope length"], 1410)
        self.assertEqual(self.v["EV6"]["their lengths"], [738, 738])
        self.assertEqual(self.v["EV5"]["RELAY_OPEN (B to the hub)"]["body"][:8], "09000000")
        self.assertNotIn("provisional", self.v)
        self.assertEqual([f["size"] for f in self.v["EV7"]["figures (toward A, toward B) -> size"]], [1440, 1232, 1440, 1232])


class TestNegativeStepped(unittest.TestCase):
    def test_rows(self):
        with open(os.path.join(HERE, "vectors", "relay-en-stepped.json")) as f:
            v = json.load(f)["rows"]
        self.assertEqual(sorted(v, key=lambda k: int(k[2:])),
                         ["EN1", "EN2", "EN3", "EN4", "EN5", "EN6", "EN7", "EN8", "EN9", "EN10", "EN11", "EN12", "EN18", "EN19",
                          "EN20", "EN21", "EN23", "EN25", "EN27", "EN28"])
        self.assertEqual([r["code"] for r in v["EN7"]["results"]], [1, 2, 3, 4])
        self.assertEqual(v["EN3"]["counted"]["step 3: the source is no Validated or Suspect path of the sender"], 10000)
        self.assertTrue(v["EN27"]["verdict"].startswith("dropped at 4/FF"))


class TestNegativeClocked(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(HERE, "vectors", "relay-en-clocked.json")) as f:
            cls.v = json.load(f)["rows"]

    def test_rows(self):
        self.assertEqual(list(self.v), ["EN13", "EN14", "EN15", "EN16", "EN17", "EN22", "EN24", "EN26", "EN31", "EN32"])

    def test_timers(self):
        hub_log = self.v["EN14"]["idle_set"]["hub's log"]
        self.assertTrue(any(l.startswith("t=300 ") and "300 s" in l for l in hub_log))
        self.assertTrue(any(l.startswith("t=31 ") for l in self.v["EN14"]["peer_with_no_session"]["hub's log"]))
        opens = [f for f in self.v["EN16"]["account"]["frames"] if f.get("from") == "A" and f["frame"] == "RELAY_OPEN"]
        self.assertEqual([f["t"] for f in opens], [0, 10])
        self.assertIn("5151515151515151", self.v["EN15"]["observed"])

    def test_draft_10_opens(self):
        """Relay draft 10: EN15's open is in the step its path goes to Probing, and DEAD_AFTER brings the new session; EN31's
        open is handed to K5P and never sent on the old session."""
        f15 = [f for f in self.v["EN15"]["account"]["frames"] if f.get("from") == "A" and f["frame"] == "RELAY_OPEN" and f["t"] > 5]
        self.assertEqual(f15[0]["t"], 11)
        self.assertTrue(any(l.startswith("t=26 DEAD_AFTER") for l in self.v["EN15"]["account"]["A's log"]))
        f31 = [f for f in self.v["EN31"]["account"]["frames"] if f.get("from") == "A" and f["frame"] == "RELAY_OPEN" and f["t"] > 5]
        self.assertTrue(all(f["t"] >= 26 for f in f31))

    def test_draft_9_rule_fails(self):
        """Mutant (draft 9): every path in Probing waits 10 s, and nothing is handed to K5P while the hub path is not Validated.
        EN15 and EN31 fail."""
        from k5pref import relayclock as RC
        orig = RC.RelaySim._peer_timers

        def draft9(sim, t):
            for p in sim.d.values():
                p.ever_valid = set()                     # every path treated as never Validated: the 10 s wait, no hand-over
            orig(sim, t)
        RC.RelaySim._peer_timers = draft9
        try:
            for row in (RC.en15, RC.en31):
                with self.assertRaises(AssertionError):
                    row()
        finally:
            RC.RelaySim._peer_timers = orig

    def test_en32_offsets(self):
        """Relay draft 11: the re-opens of §3's third case are offsets from the first open."""
        f = [x["t"] for x in self.v["EN32"]["account"]["frames"] if x.get("from") == "A" and x["frame"] == "RELAY_OPEN" and x["t"] >= 5]
        self.assertEqual([t - f[0] for t in f], [0, 10, 20, 40, 100, 160])

    def test_waits_between_opens_fails(self):
        """Mutant (the reading draft 11 rules out): each wait counted from the open before it (10, 20, 40, then 60), so the
        opens fall at 0, 10, 30, 70 and 130. EN32 fails."""
        from k5pref import relayclock as RC
        orig = RC.RelaySim.reopen_due

        def waits(sim, p):
            n = p.probe_opens - 1
            return p.last_open + (RC.PROBING_OPENS[n] if n < 3 else 60)
        RC.RelaySim.reopen_due = waits
        try:
            with self.assertRaises(AssertionError):
                RC.en32()
        finally:
            RC.RelaySim.reopen_due = orig

    def test_names(self):
        self.assertTrue(self.v["EN22"]["ignored"]["C's name"])
        self.assertFalse(self.v["EN22"]["ignored"]["A's name"])
        self.assertIn("were joined and answered", self.v["EN13"]["observed"])
        self.assertEqual(self.v["EN24"]["IP_packet"], "not sent")


class TestStep4(unittest.TestCase):
    """Relay draft 9, §4 peer step 4: each refusal, where the step says."""

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(HERE, "vectors", "relay-step4.json")) as f:
            cls.v = json.load(f)

    def test_each_refusal(self):
        v = self.v
        t = v["transport packet"]
        self.assertTrue(t["under C's id"]["verdict"].startswith("dropped at relay 4/4"))
        self.assertTrue(t["under C's id"]["A's session (its receivers' windows, failures, counted drops) unchanged"])
        self.assertTrue(t["under C's id"]["A's pair-key machine unchanged"])
        self.assertEqual(t["under B's id"]["answered"], ["PK2"])
        self.assertEqual(v["CONF"]["under C's name"]["sessions made"], 0)
        self.assertTrue(v["CONF"]["a join's CONF, relayed"]["verdict"].startswith("dropped at relay 4/4"))
        self.assertFalse(v["INIT"]["A's INIT under C's name"]["a principal budget charged"])
        self.assertTrue(v["INIT"]["a join's INIT, relayed"]["verdict"].startswith("dropped at relay 4/4"))
        i = v["at the initiator: RESP and cookie reply"]
        self.assertTrue(i["RESP under C's path"]["verdict"].startswith("dropped at relay 4/4"))
        self.assertTrue(i["cookie reply under C's path"]["verdict"].startswith("dropped at relay 4/4"))
        self.assertEqual(v["cookie request"]["verdict"], "answered")


if __name__ == "__main__":
    unittest.main()
