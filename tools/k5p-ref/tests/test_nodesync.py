"""Node records for k5-node's slice 2: catching up (§8.2) and a fork (§4.1, §4.2)."""

import json
import os
import unittest

from k5pref import stated as ST
from k5pref.cplane import nodesync

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE = os.path.join(HERE, "vectors", "control", "node")


class TestNodeRecords(unittest.TestCase):
    def test_committed_records_match(self):
        for fn, f in (("node-catch-up.json", nodesync.catch_up), ("node-fork.json", nodesync.fork)):
            with self.subTest(fn), open(os.path.join(NODE, fn)) as fh:
                self.assertEqual(json.load(fh), json.loads(json.dumps(ST.row(f))))      # as main writes it

    def test_catch_up_shape(self):
        log = nodesync.catch_up()["log"]
        self.assertIn("> BEHIND M 3 (the handshake payload from P)", log)
        self.assertIn("> BEHIND M 6 (a HEAD from ha)", log)
        self.assertIn("> SEND f18 M hb GET_ENTRIES 5 64 want=0", log)      # a hub whose session comes up while Behind
        self.assertIn("> WANT M e4", log)                                    # e5 came before e4
        self.assertGreaterEqual(sum(l.startswith("> DUP M") for l in log), 2)

    def test_no_proof_to_a_new_session_fails_the_fork_record(self):
        """Mutant: a frozen machine does not send its proof to a new session (§4.1 step 6): P never freezes."""
        orig = nodesync.Site.send_proof

        def silent(site, x, to):
            if to == "P":
                return
            orig(site, x, to)
        nodesync.Site.send_proof = silent
        try:
            with self.assertRaises(AssertionError):
                nodesync.fork()
        finally:
            nodesync.Site.send_proof = orig


if __name__ == "__main__":
    unittest.main()
