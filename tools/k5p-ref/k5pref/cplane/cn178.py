"""Control drafts 117 and 118, row CN178: an approval key enrolled by its typed fingerprint (§1, "neither of the two devices can
scan"), stepped, on cplane.enrol.

The new device N makes a key record K: alg 2 (P-256), the scalar the first 32 bytes of HASH("cn178 K"). K' is another,
from HASH("cn178 K'"). N shows K's enrolment fingerprint F for a birth (network_id 32 zero bytes). B, the device that
builds entry 0, is given a record and a typed fingerprint; each case is a fresh B. (a) K and F. (b) K and F with its
first character changed to the next one of the alphabet. (c) K' and F. (d) K and no fingerprint. (e) K, and F: in
upper case; with spaces where N shows hyphens; with no separators; with a 27th character ('a'); without its last
character (25); with its first character made '1', '0' and '8'; with the last character's lower spare bit set. (f) B
builds a re-root of the network whose id is X (the reference's fixture network_id, 32 bytes of 0x09): K with the
fingerprint N shows for X, and K with F. (g) K, and the first 16 bytes of HASH("k5r enrol" ‖ 32 zero bytes ‖ K)
spelled as a fingerprint is spelled."""

import json
import os
from collections import OrderedDict

from .. import fixtures as F
from ..primitives.kdf import HASH
from . import enrol as EN
from .joinline import B32
from .keys import ALG_P256, Token

NOT_THE_RECORDS = "refused: the fingerprint typed is not the record's"
NEEDED = "refused: a fingerprint is needed"
NOT_A_FP = "refused: not a fingerprint"


def keys():
    return (Token(ALG_P256, HASH(b"cn178 K")).record, Token(ALG_P256, HASH(b"cn178 K'")).record)


def variants(f):
    """(e)'s typed forms of F."""
    plain = f.replace("-", "")
    last = B32.index(plain[-1])
    assert last & 3 == 0
    return OrderedDict([
        ("upper case", f.upper()),
        ("spaces where N shows hyphens", f.replace("-", " ")),
        ("no separators", plain),
        ("a 27th character", f + "a"),
        ("25 characters", f[:-1]),
        ("a '1' in it", "1" + f[1:]),
        ("a '0' in it", "0" + f[1:]),
        ("an '8' in it", "8" + f[1:]),
        ("the last character's spare bit set", f[:-1] + B32[last | 1]),
    ])


def one(network_id, building, record, typed):
    b = EN.Builder(network_id, building)
    b.enrol(record, typed)
    return OrderedDict([("the record given", record.hex()), ("typed", typed)] + list(b.state().items()))


def run():
    K, K2 = keys()
    f = EN.spell(EN.fingerprint(EN.BIRTH, K))
    b0 = f[0]
    changed = B32[(B32.index(b0) + 1) % 32] + f[1:]
    fx = EN.spell(EN.fingerprint(F.network_id, K))
    scanned = EN.spell(HASH(EN.SCANNED_LABEL, EN.BIRTH, K)[:16])
    birth = "entry 0 (a birth)"
    reroot = "a re-root of the network X"
    return OrderedDict([
        ("K", K.hex()), ("K'", K2.hex()), ("F (K's fingerprint for a birth, as N shows it)", f),
        ("X (network_id)", F.network_id.hex()), ("K's fingerprint for X, as N shows it", fx),
        ("the scanned label's value for K, spelled", scanned),
        ("(a)", one(EN.BIRTH, birth, K, f)),
        ("(b)", one(EN.BIRTH, birth, K, changed)),
        ("(c)", one(EN.BIRTH, birth, K2, f)),
        ("(d)", one(EN.BIRTH, birth, K, None)),
        ("(e)", OrderedDict((k, one(EN.BIRTH, birth, K, v)) for k, v in variants(f).items())),
        ("(f)", OrderedDict([("K with X's fingerprint", one(F.network_id, reroot, K, fx)),
                             ("K with the birth's F", one(F.network_id, reroot, K, f))])),
        ("(g)", one(EN.BIRTH, birth, K, scanned)),
    ])


def listed(c):
    return c["listed (key records)"] == [c["the record given"]] and c["an entry is built from the record"]


def refused(c, why, compared):
    scr = c["B's screen, in order"]
    return (c["listed (key records)"] == [] and not c["an entry is built from the record"] and c["compared"] == compared
            and scr[-1].startswith(why))


def shows_no_value(c, *values):
    """On a refusal B shows neither the fingerprint it computed nor the one typed (L60)."""
    flat = [v.replace("-", "").lower() for v in values if v]
    return not any(v in line.replace("-", "").lower() for line in c["B's screen, in order"] for v in flat)


def check(x):
    f, fx = x["F (K's fingerprint for a birth, as N shows it)"], x["K's fingerprint for X, as N shows it"]
    # the spelling: 26 characters in six groups of four and one of two, lower case
    assert [len(g) for g in f.split("-")] == [4, 4, 4, 4, 4, 4, 2] and f == f.lower(), x
    a = x["(a)"]
    assert listed(a), x
    # B shows the fingerprint it computed only then: in the last line, after the typed one was read and matched
    assert f in a["B's screen, in order"][-1] and shows_no_value(OrderedDict(
        [("B's screen, in order", a["B's screen, in order"][:-1])]), f), x
    for k in ("(b)", "(c)"):
        assert refused(x[k], NOT_THE_RECORDS, True) and shows_no_value(x[k], f, x[k]["typed"]), x
    # K' computed fingerprint not shown either
    assert shows_no_value(x["(c)"], EN.spell(EN.fingerprint(EN.BIRTH, bytes.fromhex(x["K'"])))), x
    assert refused(x["(d)"], NEEDED, False), x
    e = x["(e)"]
    for k in ("upper case", "spaces where N shows hyphens", "no separators"):
        assert listed(e[k]), x
    for k in ("a 27th character", "25 characters", "a '1' in it", "a '0' in it", "an '8' in it",
              "the last character's spare bit set"):
        assert refused(e[k], NOT_A_FP, False) and shows_no_value(e[k], f), x       # before anything is compared
    fc = x["(f)"]
    assert fx != f and listed(fc["K with X's fingerprint"]), x
    assert refused(fc["K with the birth's F"], NOT_THE_RECORDS, True) and shows_no_value(fc["K with the birth's F"], fx, f), x
    assert refused(x["(g)"], NOT_THE_RECORDS, True), x                              # refused as in (b)
    assert shows_no_value(x["(g)"], f, x["the scanned label's value for K, spelled"]), x


def cn178():
    x = run()
    check(x)
    return OrderedDict([
        ("record", "node-enrol-fingerprint"),
        ("rows", "CN178 (control drafts 117 and 118, §1: an approval key enrolled by its typed fingerprint)"),
        ("what", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("required", "(a) K is listed, and B shows the fingerprint it computed only then. (b), (c) not listed: B says the "
                     "fingerprint is not the record's, shows neither value, and builds no entry. (d) not listed: B says "
                     "a fingerprint is needed. (e) the upper-case one and the two with other spacing are read as F, and "
                     "K is listed; each of the others is refused as not a fingerprint, before anything is compared. "
                     "(f) with X's fingerprint K is listed; with the birth's it is refused as in (b). (g) refused as in (b)"),
        ("readings", ["(e) gives six refused forms, as control draft 118's row counts them ('each of the others'): the row's "
                      "'a 1, a 0 or an 8' is three separate inputs, one character each",
                      "B's tool is modelled as its screen, a list of lines in the order shown; 'shows neither value' is "
                      "checked as neither the computed fingerprint nor the typed text appearing on any line, with or "
                      "without hyphens, in either case",
                      "'builds no entry' is modelled as nothing taken from the record into the entry B builds: the record "
                      "does not build entry 0's or the re-root's bytes",
                      "K and K' are P-256 key records (alg 2), 34 bytes, from the reference's keys.Token"]),
        ("cases", x),
    ])


def main(out_dir):
    rec = cn178()
    with open(os.path.join(out_dir, "node-enrol-fingerprint.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return [k for k in rec["cases"] if k.startswith("(")]
