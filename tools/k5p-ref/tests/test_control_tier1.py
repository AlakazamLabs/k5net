"""Control tier 1: the committed vectors are what the generator makes, every
case's expected verdict holds (checked inside the generator), and the
checks behind those verdicts refuse what they must."""

import json
import os
import unittest

from k5pref.cplane import entry as E, objects as O, tier1
from k5pref.cplane.state import Malformed, Rejected, apply_change, decode_state

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CASES = os.path.join(HERE, "cases", "control")
OUT = os.path.join(HERE, "vectors", "control", "tier1")


class TestTier1(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.g = tier1.Gen(CASES)
        cls.out = cls.g.run()

    def test_committed_vectors_match(self):
        for name, rec in self.out.items():
            with self.subTest(name):
                with open(os.path.join(OUT, name + ".json")) as f:
                    got = json.load(f)
                got.pop("about")
                self.assertEqual(got, json.loads(json.dumps(rec)))

    def test_every_case_has_output(self):
        self.assertEqual(sorted(self.out), sorted(self.g.cases))

    def _chain(self, name):
        g = self.g
        prev = "e%d" % (int(name[1:]) - 1)
        parent = g.state_at(prev) if prev != "e0" else g.state0
        head = g.id_of(prev) if prev != "e0" else E.entry_id(g.e0.body.encode())
        return parent, head, int(prev[1:]), g.chain[name][0]

    def _refused(self, fn):
        with self.assertRaises((Rejected, Malformed)):
            fn()

    def test_entries_refused_when_tampered(self):
        g = self.g
        parent, head, ep, se = self._chain("e1")
        ok = lambda s: E.accept_ordinary(parent, head, ep, g.network_id, s)
        ok(E.SignedEntry.decode(se.encode()))
        b = se.encode()
        # CN4: trailing bytes
        self._refused(lambda: E.SignedEntry.decode(b + b"\x00"))
        # CN1: approvals moved to a body with another prev / epoch / state_hash
        for field in ("prev", "epoch", "state_hash"):
            s2 = E.SignedEntry.decode(b)
            if field == "prev":
                s2.body.prev = bytes(32)
            elif field == "epoch":
                s2.body.epoch += 1
            else:
                s2.body.state_hash = bytes(32)
            self._refused(lambda: ok(s2))
        # CN2: one token where two are needed; two approvals by one key; out of order
        s2 = E.SignedEntry.decode(b)
        s2.approvals = s2.approvals[:1]
        self._refused(lambda: ok(s2))
        s2 = E.SignedEntry.decode(b)
        s2.approvals = [s2.approvals[0], s2.approvals[0]]
        self._refused(lambda: ok(s2))
        s2 = E.SignedEntry.decode(b)
        s2.approvals = s2.approvals[::-1]
        self._refused(lambda: ok(s2))
        # CN3: co-signed by the standby key
        s2 = E.SignedEntry.decode(b)
        s2.cosign = g.w.hybrids["signer_standby"].sign(
            b"k5r cosign", E.cosign_message(s2.body.encode(), s2.approvals_bytes(), 2, None))
        self._refused(lambda: ok(s2))
        # CN6: the same add again (peer_id in use)
        st1 = g.state_at("e1")
        self._refused(lambda: E.accept_ordinary(st1, g.id_of("e1"), 1, g.network_id, E.SignedEntry.decode(b)))

    def test_one_token_removal_of_a_hub_refused(self):
        # CN7: e2's form (one token) aimed at the hub.
        g = self.g
        parent, head, ep, se = self._chain("e2")
        from k5pref.cplane.state import apply_change
        target = g.w.pid("dev_hub")
        new = apply_change(parent, 0x02, target)
        body = E.Body(g.network_id, ep + 1, head, 0x02, target, new.hash())
        s2, _ = tier1.sign_entry(g.w, parent, body, ["tokC"])
        self._refused(lambda: E.accept_ordinary(parent, head, ep, g.network_id, s2))
        s3, _ = tier1.sign_entry(g.w, parent, body, ["tokA", "tokC"])
        E.accept_ordinary(parent, head, ep, g.network_id, s3)

    def test_binding_needs_its_device(self):
        g = self.g
        parent, head, ep, se = self._chain("e3")
        s2, _ = tier1.sign_entry(g.w, parent, se.body, [], device="dev_bravo")
        self._refused(lambda: E.accept_ordinary(parent, head, ep, g.network_id, s2))

    def test_reroot_refusals(self):
        g = self.g
        _, _, _, se = self._chain("e9")
        b = se.encode()
        ok = lambda s, held=None: E.accept_reroot_two_tokens(g.state0, held or (8, g.id_of("e8")), g.network_id, s)
        ok(E.SignedEntry.decode(b))
        # CN8: not above an entry held; §4.3 step 1's order at an equal epoch (CN99)
        e9 = E.entry_id(se.body.encode())
        self._refused(lambda: ok(E.SignedEntry.decode(b), held=((1 << 40) + 10, bytes(32))))
        self._refused(lambda: ok(E.SignedEntry.decode(b), held=((1 << 40) + 9, e9)))
        self._refused(lambda: ok(E.SignedEntry.decode(b), held=((1 << 40) + 9, b"\xff" * 32)))
        ok(E.SignedEntry.decode(b), held=((1 << 40) + 9, bytes(32)))
        # one approval only (a held form, not applied at once)
        s2 = E.SignedEntry.decode(b)
        s2.approvals = s2.approvals[:1]
        self._refused(lambda: ok(s2))
        # CN8: a token the base doesn't list (tokD) with one current token
        parent = g.state_at("e8")
        s3, _ = tier1.sign_entry(g.w, parent, se.body, ["tokA", "tokD"])
        self._refused(lambda: ok(s3))

    def test_state_decode_strict(self):
        st = self.g.state0
        enc = st.encode()
        self.assertEqual(decode_state(enc).encode(), enc)
        self._refused(lambda: decode_state(enc + b"\x00"))
        # admin list out of order
        s2 = st.copy()
        s2.admin = s2.admin[::-1]
        self._refused(lambda: decode_state(s2.encode()))
        # CN64: an alg 4 key; non-zero policy reserved bytes
        s2 = st.copy()
        s2.admin[0] = bytes([4]) + s2.admin[0][1:]
        s2.admin.sort()
        self._refused(lambda: decode_state(s2.encode()))
        s2 = st.copy()
        s2.policy_reserved = (bytes(2), b"\x01" + bytes(31))
        self._refused(lambda: decode_state(s2.encode()))
        # CN63: two tokens and every hold 0; a hold of 3,600
        s2 = st.copy()
        s2.admin = s2.admin[:2]
        s2.hold_one = 0
        self._refused(lambda: decode_state(s2.encode()))
        s2 = st.copy()
        s2.hold_one = 3600
        self._refused(lambda: decode_state(s2.encode()))
        # no standby
        s2 = st.copy()
        s2.standby = s2.active
        self._refused(lambda: decode_state(s2.encode()))

    def test_objects_refused_when_tampered(self):
        g = self.g
        st8 = g.state_at("e8")
        hb = g.hb1
        self.assertIsNotNone(O.heartbeat_check(hb, g.network_id, 1, st8.active))
        bad = bytearray(hb)
        bad[40] ^= 1
        self.assertIsNone(O.heartbeat_check(bytes(bad), g.network_id, 1, st8.active))
        self.assertIsNone(O.heartbeat_check(hb, g.network_id, 2, st8.active))          # another gen
        self.assertIsNone(O.heartbeat_check(hb, g.network_id, 1, st8.standby))         # another key
        n = bytearray(g.n1)
        n[20] ^= 1
        self.assertFalse(O.notice_decode(bytes(n))["verified"])
        self._refused(lambda: O.notice_decode(g.n1 + b"\x00"))
        # a file with trailing bytes; a message left unfinished; a cut with unequal segments
        f = O.write_file([(0x15, g.n1)])
        self.assertEqual(O.read_file(f), [(0x15, g.n1)])
        self._refused(lambda: O.read_file(f + b"\x00"))
        self._refused(lambda: O.read_file(f[:10] + b"\x02\x00" + f[12:]))
        e1 = g.chain["e1"][0].encode()
        two = O.cut_as([(0x12, e1)], 4000)
        self.assertEqual(O.read_file(two), [(0x12, e1)])
        self._refused(lambda: O.read_file(two[:14 + 4000]))
        from k5pref.control import frame
        uneven = frame(0x12, 0, 0, 2, e1[:3000]) + frame(0x12, 0, 1, 2, e1[3000:])
        self._refused(lambda: O.read_file(uneven))
        # two messages in one file: msg_no 0 and 1
        both = O.write_file([(0x12, e1), (0x15, g.n1)])
        self.assertEqual(O.read_file(both), [(0x12, e1), (0x15, g.n1)])
        self.assertEqual(both[len(O.write_file([(0x12, e1)])) + 6:][:2], b"\x01\x00")

    def test_large_entry_file_refused_when_wrong(self):
        f4 = next(o for o in self.out["cv11"]["objects"] if o["name"] == "f4")
        big = next(o for o in self.out["cv11"]["objects"] if o["name"] == "big4")
        g4, eid = bytes.fromhex(big["signed_entry"]), bytes.fromhex(big["entry_id"])
        self.assertEqual(O.import_file(bytes.fromhex(f4["file"])), [(O.ENTRY, g4)])
        msgs = O.entry_messages(g4, eid)
        self.assertEqual(O.write_file(msgs), bytes.fromhex(f4["file"]))
        self.assertEqual(len(msgs), 8)
        bad = {
            "parts swapped": msgs[:2] + [msgs[3], msgs[2]] + msgs[4:],
            "last part missing": msgs[:-1],
            "a part with no ENTRY_BIG": msgs[1:],
            "another entry_id": msgs[:3] + [(O.ENTRY_PART, msgs[3][1][:1] + bytes(32) + msgs[3][1][33:])] + msgs[4:],
            "a short part": msgs[:2] + [(O.ENTRY_PART, msgs[2][1][:-1])] + msgs[3:],
            "a byte flipped": msgs[:1] + [(O.ENTRY_PART, msgs[1][1][:200] + bytes([msgs[1][1][200] ^ 1])
                                           + msgs[1][1][201:])] + msgs[2:],
            "an ENTRY_BIG over 16 MiB": [(O.ENTRY_BIG, eid + (16777217).to_bytes(4, "little"))],
        }
        for why, m in bad.items():
            with self.subTest(why):
                with self.assertRaises(Malformed):
                    O.import_file(O.write_file(m))
        self.assertEqual(O.entry_messages(g4[:196608], eid), [(O.ENTRY, g4[:196608])])

    def test_state_ed25519_keys(self):
        # draft 30: every Ed25519 key a state lists is canonical and not of small order
        from k5pref.primitives import ed25519
        st = self.g.state0
        small = ed25519.encode_point(ed25519.IDENT)                     # y = 1: small order
        y = next(y for y in range(2, 19) if ed25519.decode_point(y.to_bytes(32, "little")) is not None
                 and not ed25519.is_small_order(ed25519.decode_point(y.to_bytes(32, "little"))))
        noncanon = (y + ed25519.p).to_bytes(32, "little")             # y + p: decodes nowhere
        for bad in (small, noncanon):
            s2 = st.copy()
            s2.active = bad + s2.active[32:]
            self._refused(lambda: decode_state(s2.encode()))
            s2 = st.copy()
            s2.admin[0] = bytes([1]) + bad + b"\x00"
            s2.admin.sort()
            self._refused(lambda: decode_state(s2.encode()))


if __name__ == "__main__":
    unittest.main()


class TestDraft38(unittest.TestCase):
    """Control draft 38's exact rules, each by itself (CN104 to CN110 run them as vectors)."""

    @classmethod
    def setUpClass(cls):
        cls.g = tier1.Gen(CASES)
        cls.g.run()

    def test_approvals_repeated_or_reordered_are_malformed_at_decode(self):
        g = self.g
        for name in ("e1", "e9"):                   # index form, and a re-root's key records
            se = g.chain[name][0]
            for apps in (se.approvals[::-1], [se.approvals[0]] * 2):
                bad = E.SignedEntry(se.body, apps, se.device_sig, se.cosign_key, se.cosign)
                with self.subTest(name, n=len(apps)), self.assertRaises(Malformed):
                    E.SignedEntry.decode(bad.encode())

    def test_state_rules(self):
        st = self.g.state_at("e1")
        check = lambda s: decode_state(s.encode())
        check(st)
        bravo = st.members[[m.name.rstrip(b"\0") for m in st.members].index(b"bravo")].peer_id
        def member(**kw):
            s = st.copy()
            s.members = [m.clone(**kw) if m.peer_id == bravo else m for m in s.members]
            return s
        def hub(**kw):
            s = st.copy()
            s.hubs = [h.clone(**kw) for h in s.hubs]
            return s
        bad = {"empty name": member(name=bytes(32)), "suites 0": member(suites=0), "suites 4": member(suites=4),
               "a hub's suites 0": hub(suites=0)}
        s = st.copy(); s.v4_net = bytes([198, 18, 0, 1]); bad["host bits"] = s
        s = st.copy(); s.v4_len = 33; bad["v4_len 33"] = s
        for why, s in bad.items():
            with self.subTest(why), self.assertRaises(Malformed):
                check(s)
        for n in (1, 2, 3):
            check(member(suites=n))

    def test_hub_change_carries_its_counter(self):
        st = self.g.state_at("e8")
        h = st.hubs[0]
        st2 = st.copy(); st2.hubs = [h.clone(counter=5)]
        for c in (4, 6, 0):
            with self.subTest(c), self.assertRaises(Rejected):
                apply_change(st2, 0x05, h.clone(counter=c, port4=h.port4 + 1).encode())
        self.assertEqual(apply_change(st2, 0x05, h.clone(counter=5, port4=h.port4 + 1).encode()).hubs[0].port4, h.port4 + 1)

    def test_pass_targets_strictly_ascending(self):
        from k5pref.cplane import negbytes as N
        B = N.Base(self.g)
        c2 = B.w.pid("dev_charlie2")
        O.pass_decode(N._pass_bytes(B, [c2]))
        for t in ([c2, c2], sorted([c2, bytes(16)], reverse=True)):
            with self.assertRaises(Malformed):
                O.pass_decode(N._pass_bytes(B, t))
        b = N._pass_bytes(B, [c2])
        n = len(b) - 130
        with self.assertRaises(Malformed):
            O.pass_decode(b[:n] + b[n + 65:] + b[n:n + 65])          # the approvals swapped


class TestDrafts40to45(unittest.TestCase):
    """Control drafts 40 to 45, each rule by itself (no tier 2 case drives these)."""

    def test_walk_limits(self):
        from k5pref.cplane.logcase import WalkLimits as WL
        w = WL()
        self.assertTrue(all(w.ask("p", i, 0) for i in range(64)))
        self.assertFalse(w.ask("p", 64, 30))                 # the round's 64 steps are used
        self.assertIsNone(w.due("p", 59))
        self.assertEqual(w.due("p", 60), 64)                # the next round, 60 s from the first step
        for i in range(256):
            self.assertTrue(w.arrive("p", i))
        self.assertFalse(w.arrive("p", 256))                # 256 per peer
        self.assertTrue(w.arrive(WL.FILE, "f"))             # files share one peer of their own
        self.assertEqual(w.tick(659), [])
        ended = w.tick(660)                                 # 600 s without a step
        self.assertEqual([e[0] for e in ended], ["p"])
        self.assertEqual(len(ended[0][2]), 256)             # its entries are dropped

    def test_fetch_bookkeeping(self):
        from k5pref.cplane.negbytes import Fetcher
        f = Fetcher()
        eid, other = bytes(32), b"\x01" * 32
        f.announce("p", eid, 65536 + 10)
        f.part("p", eid, 99, b"x")                          # a miss
        f.part("p", eid, 0, b"\0" * 32768)                  # a correct part clears it
        self.assertEqual(f.misses["p"], 0)
        f.part("p", eid, 32768, b"short")                   # the wrong length is a miss
        self.assertEqual(f.misses["p"], 1)
        f.announce("q", eid, 65536 + 10)                    # a second announcer
        f.part("q", eid, 32768, b"\0" * 32768)
        r = f.part("q", eid, 65536, b"\0" * 10)             # from two peers, no valid entry
        self.assertEqual(r, "deleted")
        self.assertNotIn("q", f.banned)                     # nobody barred
        self.assertIn(eid, f.suspects)
        g = Fetcher()
        ids = [bytes([i]) * 32 for i in range(1, 7)]
        g.announce("a", ids[0], 40000)
        g.announce("a", ids[1], 40000)                      # 'a' already has one fetch only it announced
        self.assertEqual(len(g.fetching), 1)
        self.assertEqual(len(g.waiting), 1)

    def test_signer_binding_and_invite(self):
        """§5.1 (draft 44): code 7 for a second binding within 3,600 s; §9.1, §8.1 (drafts 44, 45):
        INVITE_SIGN answered with INVITE_SIGNED, its codes, and for code 0 the whole invite."""
        from k5pref.cplane import signer as S
        from k5pref.cplane.keys import hybrid_verify
        self.assertEqual((S.BINDING_EVERY, S.INVITE_SIGN, S.INVITE_SIGNED), (3600, 0x29, 0x2A))
        g = tier1.Gen(CASES)
        out = g.run()
        inv = bytes.fromhex(next(x for x in out["cv8-invite"]["objects"] if x["name"] == "inv1")["invite"])
        st8 = g.state_at("e8")
        me = g.w.hybrids["signer_active"]
        sg = S.Signer(g.network_id, [(8, g.id_of("e8"))], st8, g.state0, g.network_id, 1000, me, [])
        sg.start(False)
        b = inv[:234]
        self.assertEqual(sg.invite_sign(b), b[34:42] + bytes([1]))          # not caught up
        sg.caught_up = True
        ans = sg.invite_sign(b)
        self.assertEqual(ans[8], 0)
        self.assertEqual(len(ans), 9 + 3607)
        self.assertTrue(hybrid_verify(me.public, b"k5r invite", b, ans[9 + 234:]))
        self.assertEqual(sg.invite_sign(b[:100]), b[34:42] + bytes([6]))    # not 234 bytes, an invite_id held
        self.assertIsNone(sg.invite_sign(b[:20]))                           # no invite_id: no answer
        bad = lambda i, v: b[:i] + v + b[i + len(v):]
        self.assertEqual(sg.invite_sign(bad(2, bytes(32)))[8], 5)            # another network's
        self.assertEqual(sg.invite_sign(bad(200, bytes([b[200] ^ 1])))[8], 2)   # the approval doesn't verify
        self.assertEqual(sg.invite_sign(bad(129, (9).to_bytes(8, "little")))[8], 2)   # bytes changed under it
        name0 = st8.members[0].name
        self.assertEqual(sg.invite_sign(bad(74, name0))[8], 2)              # (changed bytes: its approval fails first)
        # codes 3, 4 and 5 (epoch) need invites approved over their own bytes
        from k5pref.cplane import objects as O
        from k5pref.cplane.state import encode_name
        import ipaddress
        c = g.cases["cv8-invite"]["build"][1]
        kw = dict(network_id=g.network_id, invite_id=b[34:42], psk_commit=b[42:74], name32=encode_name(c["name_field"]),
                  role=c["role"], v4=ipaddress.IPv4Address(c["v4"]).packed, v6=ipaddress.IPv6Address(c["v6"]).packed,
                  life=c["life"], epoch=c["epoch"], nonce=tier1.rep(c["nonce"]), issuer=g.w.pid("dev_alpha"))
        mk = lambda **k: O.invite(st8, g.w.tokens["tokA"], me, **dict(kw, **k))[0][:234]
        self.assertEqual(mk(), b)                                           # the same bytes as CV8's
        charlie = g.w.pid("dev_charlie2")
        self.assertNotEqual(st8.member(charlie).role, 1)
        self.assertEqual(sg.invite_sign(mk(issuer=charlie))[8], 3)          # issuer not an admin member
        self.assertEqual(sg.invite_sign(mk(name32=name0))[8], 4)            # the name is in use
        self.assertEqual(sg.invite_sign(mk(v4=st8.members[0].v4))[8], 4)    # an address is in use
        self.assertEqual(sg.invite_sign(mk(epoch=9))[8], 5)                 # above the signer's head (8)
        # code 7: CV2's e3 is a binding; a second binding for that machine within 3,600 s is refused
        from k5pref.cplane import entry as E2
        from k5pref.cplane.state import apply_change, le
        from k5pref.handshake import peer_id as pidf
        e3 = g.chain["e3"][0]
        assert e3.body.change_type == 0x03
        st2, st3 = g.state_at("e2"), g.state_at("e3")
        log = []
        sk = S.Signer(g.network_id, [(2, g.id_of("e2"))], st2, g.state0, g.network_id, 1000, me, log)
        sk.start(False)
        sk.submit("e3", E2.SignedEntry.decode(e3.encode()), "console")
        self.assertEqual(log[-1], "> COSIGN e3")
        pid = e3.body.change[:16]
        dev = next(n for n, h in g.w.hybrids.items() if pidf(h.ed_pk, h.mldsa_pk) == pid)
        old = st3.machine(pid)
        ch = pid + le(old.counter + 1, 8) + old.S + old.ekS + bytes([old.suites])
        body = E2.Body(g.network_id, 4, g.id_of("e3"), 0x03, ch, apply_change(st3, 0x03, ch).hash())
        se4, _ = tier1.sign_entry(g.w, st3, body, [], device=dev)
        sk.time += 3599
        sk.submit("b2", se4, "console")
        self.assertEqual(log[-1], "> REFUSE b2")                    # the alarm is in its status, not the log
        self.assertEqual(sk.alarms, [("a second binding within 3,600 s", "b2")])
        self.assertEqual(sk.codes[-1][1], 7)


class TestTier2(unittest.TestCase):
    """Tier 2 (part KD): every case not skipped agrees with its trace and its end
    state, and the committed logs are what the generator makes."""

    def test_cases_agree_and_logs_match(self):
        import tempfile
        from k5pref.cplane import tier2
        with tempfile.TemporaryDirectory() as d:
            r = tier2.main(CASES, d, tier2.SKIP)
            self.assertEqual(sorted(k for k, v in r.items() if isinstance(v, str) and v.startswith("agrees")),
                             ["T2-KD-%02d" % i for i in range(1, 53) if "T2-KD-%02d" % i not in tier2.FINDINGS])
            self.assertEqual(sorted(k for k, v in r.items() if isinstance(v, str) and "finding" in v), sorted(tier2.FINDINGS))
            self.assertTrue(r["T2-KD-53"].startswith("monitor-judged: "), r["T2-KD-53"])
            self.assertIn("> UNHELD at TICK 140 after the RESTART (the trace's machine: 110)", r["T2-KD-53"])
            committed = os.path.join(HERE, "vectors", "control", "tier2")
            for fn in sorted(os.listdir(d)):
                with open(os.path.join(d, fn)) as a, open(os.path.join(committed, fn)) as b:
                    self.assertEqual(a.read(), b.read(), fn)


class TestTier2Time(unittest.TestCase):
    """Tier 2 (part KC, time): every case agrees with its trace and its end state, and
    the committed records are what the generator makes."""

    def test_cases_agree_and_records_match(self):
        import tempfile
        from k5pref.cplane import timecase
        with tempfile.TemporaryDirectory() as d:
            r = timecase.main(CASES, d)
            self.assertEqual(r, {"T2-KC-%02d" % i: "agrees" for i in range(1, 26)})
            committed = os.path.join(HERE, "vectors", "control", "tier2-kc")
            self.assertEqual(sorted(os.listdir(d)), sorted(os.listdir(committed)))
            for fn in sorted(os.listdir(d)):
                with open(os.path.join(d, fn)) as a, open(os.path.join(committed, fn)) as b:
                    self.assertEqual(a.read(), b.read(), fn)


class TestTier2Signer(unittest.TestCase):
    """Tier 2 (part KC, the signer): every case agrees but the two recorded findings,
    each refusal's code is the one its case's note names, and the committed records
    are what the generator makes."""

    def test_cases(self):
        import tempfile
        from k5pref.cplane import signer
        with tempfile.TemporaryDirectory() as d:
            r = signer.main(CASES, d)
            self.assertEqual(r, {"T2-KS-%02d" % i: "agrees" for i in range(1, 19)})
            for fn in sorted(os.listdir(d)):
                with open(os.path.join(d, fn)) as f:
                    rec = json.load(f)
                codes = [c["code"] for c in rec["refusal codes (SUBMIT_RESULT, not part of the log)"]]
                for c in rec["codes the note names"]:
                    self.assertIn(c, codes, (fn, c))
            committed = os.path.join(HERE, "vectors", "control", "tier2-ks")
            self.assertEqual(sorted(os.listdir(d)), sorted(os.listdir(committed)))
            for fn in sorted(os.listdir(d)):
                with open(os.path.join(d, fn)) as a, open(os.path.join(committed, fn)) as b:
                    self.assertEqual(a.read(), b.read(), fn)


class TestBindingAlarms(unittest.TestCase):
    """§5.1 (draft 56): a binding refused after a start without records raises no alarm (it is not a second
    binding); a second binding of one machine inside 3,600 s does (T2-KS-17, T2-KS-18)."""

    def test_alarms(self):
        from k5pref.cplane import signer
        g = tier1.Gen(CASES)
        g.run()
        got = {}
        for cid in ("t2-ks-17", "t2-ks-18"):
            with open(os.path.join(CASES, "tier2", cid + ".json")) as f:
                signer.run_case(g, json.load(f))
            got[cid] = [a for a in signer.LAST_ALARMS if a[0].startswith("a second binding")]
        self.assertEqual(got["t2-ks-17"], [])
        self.assertEqual([b for _w, b in got["t2-ks-18"]], ["bb", "bd"])

    def test_console_confirmation_does_not_lift_it(self):
        """§5.1 (draft 57): after a start without records, a hub's binding confirmed at the console is still refused
        for 3,600 s; the confirmation overrides only §3.4's wait between two hubs' bindings (7,200 s here)."""
        from k5pref.cplane import signer
        g = tier1.Gen(CASES)
        g.run()
        case = {"id": "draft-57", "definitions": ["HUB h1 behind", "HUB h2 behind", "NHUBS 2", "ABSENCE 7200",
                                                  "SIGNER p0 1000 s1", "BODY bh p0 bindhub h2"],
                "events": ["START lost", "HEADFROM h1", "SUBMIT bh force", "TICKS 3600", "HEADFROM h1", "SUBMIT bh force"]}
        _W, _o, log, _end, codes = signer.run_case(g, case)
        self.assertEqual([l for l in log if l.startswith(("> REFUSE", "> COSIGN"))], ["> REFUSE bh", "> COSIGN bh"])
        self.assertEqual(codes[0][1], 7)
        self.assertTrue(codes[0][2].startswith("§5.1"))
        self.assertTrue(codes[1][2].startswith("§3.4") and "overridden" in codes[1][2])


class TestTier2Log(unittest.TestCase):
    """Tier 2 (part KA, the log): every case agrees with its trace, and the committed
    records are what the generator makes."""

    def test_cases(self):
        import tempfile
        from k5pref.cplane import logcase
        with tempfile.TemporaryDirectory() as d:
            r = logcase.main(CASES, d)
            self.assertEqual(r, {"T2-KA-%02d" % i: "agrees" for i in range(1, 20)})
            committed = os.path.join(HERE, "vectors", "control", "tier2-ka")
            self.assertEqual(sorted(os.listdir(d)), sorted(os.listdir(committed)))
            for fn in sorted(os.listdir(d)):
                with open(os.path.join(d, fn)) as a, open(os.path.join(committed, fn)) as b:
                    self.assertEqual(a.read(), b.read(), fn)


class TestTier2Reroot(unittest.TestCase):
    """Tier 2 (part KB, re-roots): every case agrees with its trace and its end, and the
    committed records are what the generator makes."""

    def test_cases(self):
        import tempfile
        from k5pref.cplane import rerootcase
        with tempfile.TemporaryDirectory() as d:
            r = rerootcase.main(CASES, d)
            self.assertEqual(r, {"T2-KB-%02d" % i: "agrees" for i in range(1, 29)})
            committed = os.path.join(HERE, "vectors", "control", "tier2-kb")
            self.assertEqual(sorted(os.listdir(d)), sorted(os.listdir(committed)))
            for fn in sorted(os.listdir(d)):
                with open(os.path.join(d, fn)) as a, open(os.path.join(committed, fn)) as b:
                    self.assertEqual(a.read(), b.read(), fn)

    def test_draft_39_limits(self):
        """Control draft 39's bounds (§4.3): the oldest is forgotten past each. Draft 65 (§5.4) took the objections out
        of them: marks by key, never evicted (tests/test_objection_v2.py)."""
        from k5pref.cplane import rerootcase as R
        self.assertEqual((R.DROPPED_MAX, R.ALARMS_MAX, R.HAD_LAST_MAX, R.REFUSED_MAX), (1024, 64, 64, 64))
        self.assertFalse(hasattr(R, "OBJECTIONS_MAX"))
        b = R.Bounded(R.REFUSED_MAX)
        for i in range(65):
            b.add("r%d" % i)
        self.assertEqual(len(b), 64)
        self.assertNotIn("r0", b)                         # the first refused is forgotten
        self.assertIn("r1", b)
        self.assertIn("r64", b)

    def test_veto_base_is_entry_0_or_a_reroot(self):
        """§4.3: a veto's base is the entry_id of the base's re-root, or of entry 0 (the network_id) if
        none. No case's machine has a re-root before the case's own, so every veto 'for e0' names entry 0."""
        committed = os.path.join(HERE, "vectors", "control", "tier2-kb")
        n = 0
        for fn in sorted(os.listdir(committed)):
            with open(os.path.join(committed, fn)) as f:
                rec = json.load(f)
            for name, o in rec["objects"].items():
                if name.startswith("veto ") and "@e0@" in name:
                    b = bytes.fromhex(o["bytes"])
                    self.assertEqual(b[:2], bytes([0x17, 2]), (fn, name))
                    self.assertEqual(b[34:66].hex(), rec["network_id"], (fn, name))
                    n += 1
        self.assertEqual(n, 8)                            # KB-26 and KB-28 add one each


class TestSpecLedJoin(unittest.TestCase):
    """The spec-led cases (no judge): the honest join's two check codes agree, each step gives
    the reading recorded, and the committed records are what the generator makes."""

    def test_join(self):
        import tempfile
        from k5pref.cplane import join
        with tempfile.TemporaryDirectory() as d:
            r = join.main(CASES, d)
            cli, joiner = r["honest codes"]
            self.assertEqual(cli, joiner)
            self.assertEqual([x[1].rsplit(" ", 1)[1] for x in r["sl-cn15"]], ["1", "3", "0", "5"])     # INVITE_RESULT codes
            self.assertTrue(r["sl-cn16"][0][1].startswith("J_REFUSED 4") and r["sl-cn16"][1][1].startswith("J_REFUSED 3"))
            committed = os.path.join(HERE, "vectors", "control", "spec-led")
            for fn in sorted(os.listdir(d)):
                with open(os.path.join(d, fn)) as a, open(os.path.join(committed, fn)) as b:
                    self.assertEqual(a.read(), b.read(), fn)
