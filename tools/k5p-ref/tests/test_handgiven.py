"""A vector's inputs are stated (the authors' ruling on the N65 replay): the generator refuses a record whose driver gives a
frame by hand that the record does not state, for each of the three kinds (k5pref.handgiven), with mutations."""

import unittest
from collections import OrderedDict

from k5pref import control, handgiven as HG, n65n66 as N65, relay
from k5pref.wire import Drop

OPEN = relay.f_open(7, bytes(range(16)), 2)


def entries(rec):
    return rec[HG.KEY]


class TestN65(unittest.TestCase):
    """The record the replay found: every J_HELLO and J_NONCE the driver gives is in it, body and all."""

    def test_states_every_frame(self):
        rec = HG.checked("N65", N65.n65)
        got = [(e["at (s)"], e["by"], e["ctype"], e["body (hex)"]) for e in entries(rec)]
        self.assertEqual(got, [
            (30.0, "A", "0x20 J_HELLO", b"hello".hex()), (60.0, "A", "0x20 J_HELLO", b"hello".hex()),
            (90.0, "A", "0x20 J_HELLO", b"hello".hex()), (125.0, "B", "0x21 J_NONCE", b"nonce-1".hex()),
            (129.0, "B", "0x21 J_NONCE", b"nonce-2".hex()), (150.0, "B", "0x21 J_NONCE", b"nonce-3".hex())])
        self.assertEqual([e["on"] for e in entries(rec)][3:], [N65.ON["first"], N65.ON["first"], N65.ON["newest"]])
        # the field follows the record's input
        keys = list(rec)
        self.assertEqual(keys.index(HG.KEY), keys.index("input") + 1)

    def test_the_whole_set(self):
        HG.checked("n65-n66", N65.set_n65_n66)

    def _mutant(self, give):
        old = N65.give
        N65.give = give
        try:
            with self.assertRaises(AssertionError) as cm:
                HG.checked("N65", N65.n65)
        finally:
            N65.give = old
        return str(cm.exception)

    def test_a_frame_left_out_is_refused(self):
        def give(sim, log, t, m, ctype, body, which="newest", **extra):
            if t != 150.0:
                log.append(HG.given(t, m.name, ctype, body, N65.ON[which], **extra))
            sim.at(t, m.name, N65.send(m, ctype, body, which))
        msg = self._mutant(give)
        self.assertIn(b"nonce-3".hex(), msg)
        self.assertNotIn(b"nonce-2".hex(), msg)

    def test_a_wrong_body_is_refused(self):
        # the replay's case: the record says J_HELLO and its harness supplies a body of its own
        def give(sim, log, t, m, ctype, body, which="newest", **extra):
            log.append(HG.given(t, m.name, ctype, b"by hand" if body == b"hello" else body, N65.ON[which], **extra))
            sim.at(t, m.name, N65.send(m, ctype, body, which))
        self.assertIn(b"hello".hex(), self._mutant(give))

    def test_a_wrong_ctype_is_refused(self):
        def give(sim, log, t, m, ctype, body, which="newest", **extra):
            log.append(HG.given(t, m.name, 0x22 if ctype == 0x21 else ctype, body, N65.ON[which], **extra))
            sim.at(t, m.name, N65.send(m, ctype, body, which))
        self._mutant(give)

    def test_guard_refuses_outside_a_checked_record(self):
        with self.assertRaises(AssertionError) as cm:
            HG.guard("run.py vectors", N65.n65)
        self.assertIn("outside any checked record", str(cm.exception))

    def test_a_checked_record_inside_the_guard_passes(self):
        HG.guard("run.py vectors", lambda: HG.checked("N65", N65.n65))


def hub_given_open(body):
    """A record whose driver gives a RELAY_OPEN straight to a hub (kind 1)."""
    h = relay.Hub(bytes(16), [], bytes(8))
    try:
        h.on_open(bytes([2]) * 16, None, body, 1.0)
    except Drop:
        pass                                       # no admitted opener: dropped, but given all the same
    return OrderedDict([("id", "kind 1"), ("input", "a RELAY_OPEN given to a hub at 1 s")])


class TestKind1(unittest.TestCase):
    def test_unstated_relay_frame_refused(self):
        with self.assertRaises(AssertionError) as cm:
            HG.checked("kind 1", lambda: hub_given_open(OPEN))
        self.assertIn("kind 1", str(cm.exception))
        self.assertIn(OPEN.hex(), str(cm.exception))

    def test_run_stating_states_it_with_its_fields(self):
        rec = HG.checked("kind 1", lambda: HG.run_stating(lambda: hub_given_open(OPEN)))
        (e,) = entries(rec)
        self.assertEqual((e["at (s)"], e["by"], e["ctype"], e["body (hex)"]),
                         (1.0, (bytes([2]) * 16).hex(), "0x38 RELAY_OPEN", OPEN.hex()))
        self.assertEqual(e["on"], "the relay layer: given to Hub.on_open")
        self.assertEqual(e["built from"], OrderedDict([("req", 7), ("peer_id", bytes(range(16)).hex()), ("lanes", 2),
                                                       ("reserved", "000000")]))

    def test_a_stated_entry_for_another_body_does_not_count(self):
        other = relay.f_open(8, bytes(range(16)), 2)

        def rec():
            r = hub_given_open(OPEN)
            r[HG.KEY] = [HG.given(1.0, "x", 0x38, other, "the relay layer")]
            return r
        with self.assertRaises(AssertionError):
            HG.checked("kind 1", rec)

    def test_a_frame_the_hub_made_is_carried_not_given(self):
        # what a relay machine returned, given on to a peer, is no input
        rp = relay.RelayPeer(bytes([2]) * 16)

        def rec():
            HG._made.add(OPEN)
            try:
                rp.on_frame(bytes(16), None, 0x38, OPEN, 1.0)
            except Drop:
                pass
            return OrderedDict([("id", "carried")])
        HG.checked("carried", rec)


class TestKind2(unittest.TestCase):
    FRAME = control.frame(0x13, 3, 0, 1, b"beat") + bytes(5)

    def test_unstated_parsed_frame_refused(self):
        def rec():
            control.parse(self.FRAME)
            return OrderedDict([("id", "kind 2")])
        with self.assertRaises(AssertionError) as cm:
            HG.checked("kind 2", rec)
        self.assertIn("kind 2", str(cm.exception))

    def test_stated_as_a_frame_or_its_bytes(self):
        def as_frame():
            control.parse(self.FRAME)
            return OrderedDict([("id", "kind 2"), (HG.KEY, [HG.given(None, "d", 0x13, b"beat", "the parser",
                                                                    frame=self.FRAME[:18])])])
        HG.checked("kind 2", as_frame)

        def as_hex():
            control.parse(self.FRAME)
            return OrderedDict([("id", "kind 2"), ("segments (hex)", [self.FRAME.hex()])])
        HG.checked("kind 2", as_hex)

    def test_a_frame_with_another_header_does_not_count(self):
        def rec():
            control.parse(self.FRAME)
            return OrderedDict([("id", "kind 2"), (HG.KEY, [HG.given(None, "d", 0x13, b"beat", "the parser",
                                                                    frame=control.frame(0x13, 4, 0, 1, b"beat"))])])
        with self.assertRaises(AssertionError):
            HG.checked("kind 2", rec)

    def test_a_file_the_writer_made_is_carried(self):
        from k5pref.cplane import objects as O

        def rec():
            (ct, body), = O.read_file(O.write_file([(0x13, b"beat")]))
            assert (ct, body) == (0x13, b"beat")
            (ct, body), = O.read_file(O.cut_as([(0x13, b"beat" * 10)], 7))
            return OrderedDict([("id", "file")])
        HG.checked("file", rec)

    def test_a_file_given_is_one_input_and_must_be_stated(self):
        from k5pref.cplane import objects as O
        f = O.write_file([(0x13, b"beat"), (0x13, b"beat again")])         # written outside the record

        def bare():
            O.read_file(f)
            return OrderedDict([("id", "file")])
        with self.assertRaises(AssertionError) as cm:
            HG.checked("file", bare)
        self.assertEqual(str(cm.exception).count("kind 2"), 1)            # the file, not each of its frames

        def stated():
            O.read_file(f)
            return OrderedDict([("id", "file"), ("the file (hex)", f.hex())])
        HG.checked("file", stated)


class TestRunStating(unittest.TestCase):
    def test_keeps_what_the_record_states_and_adds_the_rest(self):
        mine = HG.given(1.0, "the driver", 0x10, b"head", "on")

        def rec():
            r = hub_given_open(OPEN)
            r[HG.KEY] = [mine]
            return r
        got = HG.checked("both", lambda: HG.run_stating(rec))
        self.assertEqual(got[HG.KEY][0], mine)
        self.assertEqual([e["ctype"] for e in got[HG.KEY]], ["0x10 HEAD", "0x38 RELAY_OPEN"])

    def test_states_nothing_twice(self):
        def rec():
            r = hub_given_open(OPEN)
            r[HG.KEY] = [HG.given(1.0, "x", 0x38, OPEN, "the relay layer")]
            return r
        self.assertEqual(len(HG.run_stating(rec)[HG.KEY]), 1)

    def test_the_same_alone_or_after_other_records(self):
        # a frame some machine made earlier in a set's capture is not made in this record: the field is the same as
        # when the record runs alone (test_vectors regenerates each set with no capture around it)
        alone = HG.run_stating(lambda: hub_given_open(OPEN))
        with HG.capture():
            HG._made.add(OPEN)
            after = HG.run_stating(lambda: hub_given_open(OPEN))
        self.assertEqual(after, alone)
        self.assertEqual(len(after[HG.KEY]), 1)

    def test_stating_keeps_the_name(self):
        self.assertEqual(HG.stating(TestRunStating.helper).__name__, "helper")
        self.assertEqual(len(HG.checked("s", HG.stating(lambda: hub_given_open(OPEN)))[HG.KEY]), 1)

    @staticmethod
    def helper():
        return OrderedDict()


class TestMachineMade(unittest.TestCase):
    def test_inside_machine_made_nothing_is_noted(self):
        with HG.capture() as got:
            with HG.machine_made():
                HG._note((0, "site", "seal", 0x10, b"x", ()))
            self.assertEqual(got, [])
            HG._note((0, "site", "seal", 0x10, b"x", ()))
        self.assertEqual(len(got), 1)

    def test_capture_undoes_its_patches(self):
        real = control.parse
        with HG.capture():
            self.assertIsNot(control.parse, real)
        self.assertIs(control.parse, real)
        self.assertEqual(HG._stack, [])


class TestFields(unittest.TestCase):
    def test_body_round_trip(self):
        for body in (b"", b"hello", bytes(range(256)), b"\x07" * 513, b"\x07" * 512, b"\x07" * 600 + b"\x08"):
            e = HG.given(1.0, "A", 0x10, body, "on")
            self.assertEqual(HG.body_of(e), body)
        self.assertIn("body (one byte repeated)", HG.given(1.0, "A", 0x10, b"\x07" * 513, "on"))
        self.assertIn("body (hex)", HG.given(1.0, "A", 0x10, b"\x07" * 512, "on"))

    def test_text_only_when_printable(self):
        self.assertEqual(HG.given(1.0, "A", 0x20, b"hello", "on")["body as text"], "hello")
        self.assertNotIn("body as text", HG.given(1.0, "A", 0x20, b"he\x00llo", "on"))

    def test_stepped_has_no_time(self):
        self.assertNotIn("at (s)", HG.given(None, "A", 0x20, b"x", "on"))
        self.assertEqual(list(HG.given(2, "A", 0x20, b"x", "on", unit="ms"))[0], "at (ms)")

    def test_each_of(self):
        e = HG.given_each(1.0, "A", 0x10, 0x2C, b"", "on")
        pairs, each, _f, _b = HG.stated({HG.KEY: [e]})
        self.assertEqual(each, [(0x10, 0x2C, b"")])
        self.assertEqual(HG.missing({HG.KEY: [e]}, [(0, "s", "seal", 0x1F, b"", (("frame", control.frame(0x1F, 0, 0, 1, b"")),))]), [])
        self.assertEqual(len(HG.missing({HG.KEY: [e]}, [(0, "s", "seal", 0x30, b"", (("frame", control.frame(0x30, 0, 0, 1, b"")),))])), 1)

    def test_kind0_by_its_whole_frame(self):
        fr = control.frame(0x10, 0, 0, 1, b"abc")
        item = (0, "s", "seal", 0x10, b"abc", (("frame", fr),))
        self.assertEqual(HG.missing({"frames": [fr.hex()]}, [item]), [])
        self.assertEqual(HG.missing({"frames": [fr]}, [item]), [])
        # the same body under another header is not this frame
        self.assertEqual(len(HG.missing({"frames": [control.frame(0x10, 1, 0, 1, b"abc").hex()]}, [item])), 1)

    def test_relay_fields(self):
        ids = [(bytes([1]) * 8, bytes([2]) * 8)]
        g = HG.relay_fields(0x39, relay.f_grant(5, bytes(16), 1, 1232, bytes(range(8)), ids))
        self.assertEqual((g["req"], g["lanes"], g["size"], g["set_no"]), (5, 1, 1232, bytes(range(8)).hex()))
        self.assertEqual(g["send_id, recv_id for each lane"], [[ids[0][0].hex(), ids[0][1].hex()]])
        self.assertEqual(HG.relay_fields(0x3A, relay.f_refuse(9, 3)), OrderedDict([("req", 9), ("code", 3)]))
        c = HG.relay_fields(0x3B, relay.f_close(bytes(16), bytes(range(8))))
        self.assertEqual(c["set_no"], bytes(range(8)).hex())
        s = HG.relay_fields(0x3C, relay.f_size(bytes(16), 1000, bytes(range(8))))
        self.assertEqual(s["size"], 1000)
        self.assertTrue(HG.relay_fields(0x38, b"short").startswith("not of relay"))


class TestMoved(unittest.TestCase):
    OLD = OrderedDict([("id", "X"), ("input", "i"), ("observed", OrderedDict([("a", [1, 2])]))])

    def test_key_only(self):
        new = OrderedDict([("id", "X"), ("input", "i"), (HG.KEY, [{"body (hex)": "00"}]),
                           ("observed", OrderedDict([("a", [1, 2])]))])
        self.assertEqual(HG.moved(self.OLD, new), [])

    def test_a_value_moved(self):
        new = OrderedDict([("id", "X"), ("input", "i"), ("observed", OrderedDict([("a", [1, 3])]))])
        self.assertEqual(len(HG.moved(self.OLD, new)), 1)

    def test_order_moved(self):
        new = OrderedDict([("input", "i"), ("id", "X"), ("observed", OrderedDict([("a", [1, 2])]))])
        self.assertEqual(len(HG.moved(self.OLD, new)), 1)

    def test_int_to_float_moved(self):
        new = OrderedDict([("id", "X"), ("input", "i"), ("observed", OrderedDict([("a", [1.0, 2])]))])
        self.assertEqual(len(HG.moved(self.OLD, new)), 1)


if __name__ == "__main__":
    unittest.main()
