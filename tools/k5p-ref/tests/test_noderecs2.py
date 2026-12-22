"""The node records of reference job 36 and control draft 66: each as committed, and a mutation of the spec that fails it."""

import json
import os
import unittest

from k5pref.cplane import noderecs2 as N, machine as KD, objects as O, carriage as CA, timecase as TC, join as J

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE = os.path.join(HERE, "vectors", "control", "node")
_G = []


def gen():
    if not _G:
        _G.append(N._gen())
    return _G[0]


def step5_refused(g):
    """§10 step 5: charlie, on its session with the holder bravo, is given a pass that names only alpha: refused."""
    from k5pref.cplane.tier2 import World2, TOP
    W = World2(g, 1, 2)
    log = []
    m = KD.Machine("charlie", W.network_id, W.chain, W.state1, W.state0, TOP,
                   {pid: n for n, pid in W.pids.items()}, log)
    m.my_pid = W.pids["charlie"]
    head = W.chain[-1][0]
    hb = O.heartbeat(g.w.hybrids["signer_active"], W.network_id, W.state1.signer_gen, TOP, 0, head)
    pb = O.make_pass(W.state1, [g.w.tokens["tokA"], g.w.tokens["tokB"]], network_id=W.network_id, pass_id=bytes([0x65]) * 8,
                     epoch=0, head=head, holder=W.pids["bravo"], dur=3600, targets=[W.pids["alpha"]], hb=hb)[0]
    m.give_pass(pb, W.pids["bravo"], "p5")
    assert [w for _i, what, w in m.why if what == "p5"] == ["§10 step 5: not a target"], m.why


class TestRecords(unittest.TestCase):
    def test_committed(self):
        g, out = gen()
        for name, fn in (("node-notice", lambda: N.node_notice(g)), ("node-pass", lambda: N.node_pass(g)),
                         ("node-hub-heartbeat", lambda: N.node_hub_heartbeat(g)),
                         ("node-return-path", lambda: N.node_return_path(g)), ("node-join", lambda: N.node_join(g, out)),
                         ("node-invite-withdraw", lambda: N.node_invite_withdraw(g, out))):
            with self.subTest(name), open(os.path.join(NODE, name + ".json")) as f:
                self.assertEqual(json.load(f), json.loads(json.dumps(fn())))

    def _fails(self, obj, attr, new, run):
        old = getattr(obj, attr)
        setattr(obj, attr, new)
        try:
            with self.assertRaises(AssertionError):
                run()
        finally:
            setattr(obj, attr, old)

    def test_mutants(self):
        g, out = gen()
        orig_peers = N.Site.peers
        # 1. a hub that does not pass a notice on (§7): charlie never acts
        self._fails(N.Site, "peers", lambda s, x: [] if x == "hub" else orig_peers(s, x), lambda: N.node_notice(g))
        # 2. a pass taken by a machine that is not a target (§10 step 5 left out)
        orig_pass = KD.Machine.give_pass

        def any_target(self, b, session_peer, label):
            self.my_pid = O.pass_decode(b)["targets"][0]
            return orig_pass(self, b, session_peer, label)
        # (control draft 88: a holder presents to its targets only, so no record shows a pass to a non-target, and no
        # tier 2 case names a target other than charlie; step 5 is held to a direct check)
        self._fails(KD.Machine, "give_pass", any_target, lambda: step5_refused(g))
        # 3. a hub that pushes a new heartbeat to every peer but the one it came from (an exception L420 doesn't make)
        self._fails(N.Site, "peers", lambda s, x: [p for p in orig_peers(s, x) if not (x == "ha" and p == "M")],
                    lambda: N.node_hub_heartbeat(g))
        # 4. a result given to every session of the hub (before draft 62)
        self._fails(CA.Carriage, "result", lambda self, rid, frm, now: sorted(self.sessions - {frm}),
                    lambda: N.node_return_path(g))
        # 5. a hub that pushes no heartbeat on the join session after J_DONE (job 57: the hub pushes, draft 73)
        orig_push = N.hub_push_targets
        self._fails(N, "hub_push_targets", lambda peers, sender, role_of: [p for p in orig_push(peers, sender, role_of)
                                                                          if p != "joiner"], lambda: N.node_join(g, out))
        # 6. an INVITE_END that frees nothing (before draft 66 an unbound invite could only run out)
        self._fails(J.HubJoin, "end_invite", lambda self, iid, why: None, lambda: N.node_invite_withdraw(g, out))


if __name__ == "__main__":
    unittest.main()
