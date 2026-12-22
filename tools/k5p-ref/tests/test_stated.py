"""k5pref.stated: a value a record makes by hand is stated in it, unless a spec fixes it; with mutations."""

import unittest
from collections import OrderedDict

from k5pref import handgiven as HG, scenarios as SC, stated as ST
from k5pref.wire import rep


def unstated_record():
    k = rep(0x5A, 32)
    return OrderedDict([("id", "T1"), ("pair_key_id", k[:8].hex())])          # the id alone, not the key


def stated_record():
    k = rep(0x5A, 32)
    return OrderedDict([("id", "T2"), (ST.KEY, ST.given(("the starting pair key", k))), ("pair_key_id", k[:8].hex())])


def bytes_record():
    k = rep(0x5B, 32)
    return OrderedDict([("id", "T3"), ("key", k)])                            # raw bytes: written as hex by vectors.hx


def spec_fixed_record():
    SC.hs_inputs(3)                                                          # K5P §10's pattern for handshake 3
    return OrderedDict([("id", "T4")])


def short_record():
    rep(0x5C, 7)                                                             # under 8 bytes: an index, not checked
    return OrderedDict([("id", "T5")])


# values made by hand some other way than wire.rep, found in the source: each goes through ST.made (or rep), or is here
LITERALS_ALLOWED = {
    ("negatives.py", "e0eb7a7c3b41b8ae"): "X25519's points of order 8, curve constants (K5P N3's low-order points)",
    ("negatives.py", "5f9c95bca3508c24"): "X25519's points of order 8, curve constants (K5P N3's low-order points)",
}


def literal_faults(sources):
    """sources: {file under k5pref: its text}. The lines that make a value of 8 bytes or more by hand some other way than
    rep, not through ST.made and not in LITERALS_ALLOWED: (file, line number, the line)."""
    import re
    one = re.compile(r"bytes\(\[\s*([^\],]+?)\s*\]\)\s*\*\s*(\d+|[A-Za-z_(])")
    many = re.compile(r"bytes\(\[[^\]]*,[^\]]*\]\)\s*\*|bytes\(range\(")
    esc = re.compile(r"b[\"']((?:\\x[0-9a-fA-F]{2})+)[\"']\s*\*\s*(\d+)")
    hexlit = re.compile(r"fromhex\(\s*[\"']([0-9a-fA-F]{16,})")
    out = []
    for f, text in sorted(sources.items()):
        for i, line in enumerate(text.split("\n"), 1):
            code = line.split("#", 1)[0]
            bad = [m for m in one.finditer(code) if not re.fullmatch(r"0x0+|0", m.group(1))
                   and (not m.group(2).isdigit() or int(m.group(2)) >= ST.MIN_LEN)]
            bad += [m for m in esc.finditer(code)
                    if any(int(b, 16) for b in m.group(1).split("\\x")[1:]) and len(m.group(1)) // 4 * int(m.group(2)) >= ST.MIN_LEN]
            if "ST.made(" not in code:
                bad += list(many.finditer(code))
                bad += [m for m in hexlit.finditer(code) if (f, m.group(1)[:16].lower()) not in LITERALS_ALLOWED]
            if bad:
                out.append((f, i, line.strip()))
    return out


def k5pref_sources():
    import os
    root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "k5pref")
    out = {}
    for d, _dirs, names in os.walk(root):
        for nm in names:
            p = os.path.join(d, nm)
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            if nm.endswith(".py") and not rel.startswith("primitives/") and rel not in ("fixtures.py", "wire.py"):
                with open(p, encoding="utf-8") as fh:
                    out[rel] = fh.read()
    return out


def nested_empty():
    """A value made after an inner capture closes, both empty when it closes: where it goes."""
    with ST.capture() as outer:
        with ST.capture():
            pass
        rep(0x67, 32)
    return [v for v, _s in outer]


def made_outside():
    rep(0x5D, 32)


def readme_lines():
    import os
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "cases", "control", "README.md")
    with open(path, encoding="utf-8") as fh:
        return fh.read().split("\n")


def citation_faults(table):
    """(the README citations in table, those that do not name lines of the README's tables)."""
    import re
    lines = readme_lines()
    n, faults = 0, []
    for (f, fn), why in table.items():
        if why.startswith("cases/control/README"):
            n += 1
            if not re.match(r"cases/control/README L(\d+)(?:, L(\d+))*: ", why):
                faults.append((f, fn, "no line named"))
                continue
            for ln in re.findall(r"L(\d+)", why.split(": ", 1)[0]):
                if not (0 < int(ln) <= len(lines) and lines[int(ln) - 1].startswith("| ")):
                    faults.append((f, fn, ln))
    return n, faults


def make_63():
    return rep(0x63, 32)


def write(path, text):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


class Files(unittest.TestCase):
    """A generator checked by the files it writes (handgiven.checked_call), in a directory of its own."""

    def setUp(self):
        import tempfile
        self.dir = tempfile.mkdtemp()
        self.before = set(HG.STATED_BEFORE)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir)
        HG.STATED_BEFORE.clear()
        HG.STATED_BEFORE.update(self.before)

    def path(self, name):
        import os
        return os.path.join(self.dir, name)

    def call(self, name, fn):
        return HG.checked_call(name, fn, self.dir)

    def writes_stated(self):
        k = rep(0x61, 32)
        write(self.path("a.json"), '{"key": "%s"}' % k.hex())

    def writes_unstated(self):
        k = rep(0x62, 32)
        write(self.path("b.json"), '{"key_id": "%s"}' % k[:8].hex())

    def old_file_holds_it(self):
        write(self.path("old.json"), '{"key": "%s"}' % rep(0x62, 32).hex())
        import os
        import time
        t = time.time_ns() - 10 ** 9
        os.utime(self.path("old.json"), ns=(t, t))
        return lambda: self.call("g", self.writes_unstated)

    def twice_at_one_site(self):
        self.call("first", lambda: write(self.path("c.json"), '{"key": "%s"}' % make_63().hex()))
        return lambda: self.call("second", lambda: (make_63(), write(self.path("d.json"), "{}")))

    def row_unstated(self):
        import json
        rec = ST.row(lambda: (rep(0x64, 32), OrderedDict([("id", "R1")]))[1])
        write(self.path("e.json"), json.dumps(rec))

    def row_stated(self):
        import json
        rec = ST.row(lambda: (ST.state("its key (32 bytes)", rep(0x65, 32)), OrderedDict([("id", "R2")]))[1])
        write(self.path("f.json"), json.dumps(rec))
        return rec


class TestRule(unittest.TestCase):
    def test_unstated_refused(self):
        with self.assertRaises(AssertionError) as cm:
            HG.checked("t1", unstated_record)
        self.assertIn("values made by hand and not stated", str(cm.exception))
        self.assertIn("5a5a5a5a5a5a5a5a...", str(cm.exception))
        self.assertIn("test_stated.py", str(cm.exception))

    def test_stated_taken(self):
        HG.checked("t2", stated_record)
        HG.checked("t3", bytes_record)

    def test_spec_fixed_taken(self):
        HG.checked("t4", spec_fixed_record)

    def test_short_not_checked(self):
        HG.checked("t5", short_record)

    def test_outside_a_record_refused(self):
        with self.assertRaises(AssertionError) as cm:
            HG.guard("t6", made_outside)
        self.assertIn("values made by hand outside any checked record", str(cm.exception))

    def test_inside_a_checked_record_not_outside(self):
        HG.guard("t7", lambda: HG.checked("t2", stated_record))

    def test_every_spec_fixed_site_names_its_spec(self):
        for (f, fn), why in ST.SPEC_FIXED.items():
            self.assertTrue(f.endswith(".py") and fn and why.split()[0] in ("K5P", "relay", "paths", "control", "policy", "cases/control/README"), (f, fn, why))

    def test_case_readme_citations_name_a_row(self):
        # a value fixed by the case files' README names the line of its table that fixes it
        n, faults = citation_faults(ST.SPEC_FIXED)
        self.assertEqual(faults, [])
        self.assertGreater(n, 0)

    def test_no_value_made_by_hand_outside_rep(self):
        # every value of 8 bytes or more made by hand goes through rep or ST.made (fixtures.py is K5P §10's list itself;
        # wire.py holds rep; primitives/ hold the algorithms' own constants)
        srcs = k5pref_sources()
        self.assertGreater(len(srcs), 50)
        self.assertEqual(literal_faults(srcs), [])

    def test_made_is_noted(self):
        def made_record():
            ST.made(bytes([0x11, 0x22]) * 8)
            return OrderedDict([("id", "T8")])
        with self.assertRaises(AssertionError) as cm:
            HG.checked("t8", made_record)
        self.assertIn("1122112211221122...", str(cm.exception))
        HG.checked("t9", lambda: OrderedDict([("id", "T9"), ("v", ST.made(bytes([0x11, 0x22]) * 8))]))

    def test_world_built_again_not_asked_for(self):
        # a world whose own generator states its values, built again inside another record: not asked for there
        def rec():
            with ST.built_again("its own files"):
                rep(0x66, 32)
            return OrderedDict([("id", "T10")])
        HG.checked("t10", rec)

    def test_only_inside_built_again(self):
        def rec():
            with ST.built_again("its own files"):
                pass
            rep(0x66, 32)
            return OrderedDict([("id", "T11")])
        with self.assertRaises(AssertionError):
            HG.checked("t11", rec)

    def test_nested_empty_captures(self):
        # an inner capture closing takes itself off, not an outer one equal to it (both empty lists)
        self.assertEqual(nested_empty(), [rep(0x67, 32)])
        self.assertEqual(ST._stack, [])

    def test_stated_values_move_nothing(self):
        old = OrderedDict([("id", "T2"), ("pair_key_id", "5a" * 8)])
        new = stated_record()
        self.assertEqual(HG.moved(old, new), [])
        self.assertNotEqual(HG.moved(old, OrderedDict([("id", "T2"), ("pair_key_id", "5b" * 8)])), [])


class TestMutants(unittest.TestCase):
    def mutate(self, obj, attr, new, fn):
        old = getattr(obj, attr)
        setattr(obj, attr, new)
        try:
            fn()
        finally:
            setattr(obj, attr, old)

    def test_literals_seen(self):
        # the source check finds each way of making a value outside rep, and lets rep, ST.made and zeros through
        src = "\n".join([
            "a = bytes([0x42]) * 32",
            "b = bytes([k, i]) * (n // 2)",
            "c = b\"\\x22\" * 8",
            "d = bytes.fromhex(\"4500001c00000000\")",
            "e = bytes(range(256)) * 2",
            "f = rep(0x42, 32)",
            "g = ST.made(bytes([k, i]) * (n // 2))",
            "h = b\"\\x00\" * 30 + bytes([0]) * 16",
            "i = bytes([0x55]) * 4",
            "j = bytes.fromhex(\"e0eb7a7c3b41b8ae1656\")",
            "k = bytes([0x40 + i]) * 32",
            "l = bytes([b]) * n",
            "m = bytes([0x40 + i]) * 4",
        ])
        self.assertEqual([ln for _f, ln, _l in literal_faults({"x.py": src})], [1, 2, 3, 4, 5, 10, 11, 12])
        self.assertEqual([ln for _f, ln, _l in literal_faults({"negatives.py": src})], [1, 2, 3, 4, 5, 11, 12])

    def test_made_noting_nothing(self):
        # ST.made reporting nothing: the record that made a value by it passes, and the test above fails
        def made_record():
            ST.made(bytes([0x11, 0x22]) * 8)
            return OrderedDict([("id", "T8")])
        self.mutate(ST, "note", lambda v, frame: None, lambda: HG.checked("t8", made_record))

    def test_built_again_passes_values_on(self):
        # a world built again whose values go on to the record around it: the record is refused
        def rec():
            with ST.built_again("its own files"):
                rep(0x66, 32)
            return OrderedDict([("id", "T10")])

        def run():
            with self.assertRaises(AssertionError):
                HG.checked("t10", rec)
        self.mutate(ST, "built_again", lambda where: ST.part(), run)

    def test_captures_closed_by_equality(self):
        # list.remove takes the first equal capture: the outer one goes, and the value is lost or the close fails
        saved = list(ST._stack)

        def run():
            try:
                self.assertNotEqual(nested_empty(), [rep(0x67, 32)])
            except ValueError:
                pass
        try:
            self.mutate(ST, "_drop", ST._stack.remove, run)
        finally:
            ST._stack[:] = saved

    def test_no_report_from_rep(self):
        # wire.rep reporting nothing: the unstated record passes, and the test above fails
        self.mutate(ST, "note", lambda v, frame: None, lambda: HG.checked("t1", unstated_record))

    def test_spec_fixed_ignored(self):
        # every site checked, the spec's patterns too: the record that uses §10's pattern is refused
        def run():
            with self.assertRaises(AssertionError):
                HG.checked("t4", spec_fixed_record)
        self.mutate(ST, "spec_fixed", lambda site: False, run)

    def test_ids_count_as_stated(self):
        # a check that takes the id (the first 8 bytes) for the value lets T1 through
        def run():
            HG.checked("t1", unstated_record)
        self.mutate(ST, "unstated", lambda text, made: {v: {"x"} for v, _s in made if v[:8].hex() not in text}, run)


class TestFiles(Files):
    def test_value_in_a_file_written(self):
        self.call("g", self.writes_stated)

    def test_value_in_no_file_refused(self):
        with self.assertRaises(AssertionError) as cm:
            self.call("g", self.writes_unstated)
        self.assertIn("in none of the files it wrote", str(cm.exception))
        self.assertIn("6262626262626262...", str(cm.exception))

    def test_a_file_not_written_does_not_count(self):
        with self.assertRaises(AssertionError):
            self.old_file_holds_it()()

    def test_stated_before_at_the_same_site(self):
        self.twice_at_one_site()()

    def test_stated_before_not_at_another_site(self):
        self.call("first", lambda: write(self.path("c.json"), '{"key": "%s"}' % make_63().hex()))
        with self.assertRaises(AssertionError):
            self.call("second", lambda: (rep(0x63, 32), write(self.path("d.json"), "{}")))

    def test_row_passes_its_values_on(self):
        with self.assertRaises(AssertionError) as cm:
            self.call("g", self.row_unstated)
        self.assertIn("6464646464646464...", str(cm.exception))

    def test_row_writes_what_was_named(self):
        rec = self.call("g", self.row_stated)
        self.assertEqual(rec[ST.KEY], OrderedDict([("its key (32 bytes)", "65" * 32)]))
        self.assertEqual(list(rec), ["id", ST.KEY])


class TestFileMutants(Files):
    def mutate(self, obj, attr, new, fn):
        old = getattr(obj, attr)
        setattr(obj, attr, new)
        try:
            fn()
        finally:
            setattr(obj, attr, old)

    def test_every_file_counts(self):
        # a check that reads every file in the directory, written or not: the old file lets the value through
        run = self.old_file_holds_it()
        real = HG._files
        self.mutate(HG, "_files", lambda d: {p: object() for p in real(d)}, run)

    def test_nothing_stated_before(self):
        # no memory of earlier generators: the second, which builds the first's world again, is refused
        run = self.twice_at_one_site()
        with self.assertRaises(AssertionError):
            self.mutate(HG, "STATED_BEFORE", set(), run)

    def test_any_site_stated_before(self):
        # remembering the value alone, not its site: a value made elsewhere is let through
        class ValueOnly(set):
            def __contains__(self, vs):
                return any(v == vs[0] for v, _s in self)
        self.call("first", lambda: write(self.path("c.json"), '{"key": "%s"}' % make_63().hex()))
        self.mutate(HG, "STATED_BEFORE", ValueOnly(HG.STATED_BEFORE),
                    lambda: self.call("second", lambda: (rep(0x63, 32), write(self.path("d.json"), "{}"))))

    def test_row_keeps_its_values(self):
        # a row that does not pass its values on: its unstated value is let through
        import contextlib

        @contextlib.contextmanager
        def part():
            with ST.capture() as got:
                yield got
        self.mutate(ST, "part", part, lambda: self.call("g", self.row_unstated))

    def test_row_writes_nothing(self):
        # a row that does not write what was named: its value is in no file, and it is refused
        def run():
            with self.assertRaises(AssertionError):
                self.call("g", self.row_stated)
        self.mutate(ST, "write_named", lambda rec, named: rec, run)

    def test_bad_citation(self):
        # a README citation that names no line, or a line outside the README's tables, is a fault
        bad = dict(ST.SPEC_FIXED)
        bad[("x.py", "a")] = "cases/control/README L1: the title"
        bad[("x.py", "b")] = "cases/control/README, its table: no line"
        bad[("x.py", "c")] = "cases/control/README L999999: past the end"
        _n, faults = citation_faults(bad)
        self.assertEqual(sorted(faults), [("x.py", "a", "1"), ("x.py", "b", "no line named"), ("x.py", "c", "999999")])


if __name__ == "__main__":
    unittest.main()
