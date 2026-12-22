"""Control draft 117, §1: an approval key enrolled by its record's fingerprint, typed by the person and compared by the
tool ("where it can't and neither of the two devices can scan").

The new device shows the enrolment fingerprint of its key record: the first 16 bytes of
HASH("k5r enrol fp" ‖ network_id ‖ key record), as 26 characters of RFC 4648's base32 alphabet in lower case with no
padding (the two spare bits of the last character zero), in six groups of four and one of two with a hyphen between
groups. network_id is 32 zero bytes at a network's birth. The device building the re-root (or entry 0) is given the
record by any means and the fingerprint as the person types it; it lists the record only if every bit is the same."""

from collections import OrderedDict

from ..primitives.kdf import HASH
from .joinline import B32

LABEL = b"k5r enrol fp"                  # this fingerprint's own label (L58)
SCANNED_LABEL = b"k5r enrol"             # the scanned secret's tags' label: not this one
BIRTH = bytes(32)                        # network_id at a network's birth
FP_BYTES, FP_CHARS = 16, 26


class NotAFingerprint(Exception):
    """What was typed is not 26 characters of the alphabet with the two spare bits zero (L60)."""


def fingerprint(network_id, record):
    return HASH(LABEL, network_id, record)[:FP_BYTES]


def spell(fp):
    """16 bytes as 26 characters (128 bits and two spare zero bits), in groups of 4,4,4,4,4,4,2 with hyphens."""
    assert len(fp) == FP_BYTES
    n = int.from_bytes(fp, "big") << 2
    s = "".join(B32[(n >> (5 * (FP_CHARS - 1 - i))) & 31] for i in range(FP_CHARS))
    return "-".join(s[i:i + 4] for i in range(0, FP_CHARS, 4))


def read_typed(typed):
    """L60: either case is read, spaces and hyphens are taken out; what is left must be 26 characters of the alphabet
    with the two spare bits zero, or it is not a fingerprint."""
    s = typed.lower().replace(" ", "").replace("-", "")
    if len(s) != FP_CHARS:
        raise NotAFingerprint("%d characters once spaces and hyphens are taken out, not 26" % len(s))
    if any(ch not in B32 for ch in s):
        raise NotAFingerprint("a character outside the alphabet")             # nothing typed is echoed (L60)
    n = 0
    for ch in s:
        n = (n << 5) | B32.index(ch)
    if n & 3:
        raise NotAFingerprint("a spare bit of the last character is set")
    return (n >> 2).to_bytes(FP_BYTES, "big")


class Builder:
    """The device building entry 0 (network_id all zero) or a re-root of the network network_id: its enrolment of one
    key record in the typed form. Its screen is a list of lines in the order shown."""

    def __init__(self, network_id, building):
        self.network_id, self.building = network_id, building
        self.screen = []
        self.listed = []
        self.compared = False

    def show(self, line):
        self.screen.append(line)

    def enrol(self, record, typed):
        """L59-L60. Returns True if the record is listed. On a refusal the tool says which, and shows neither value;
        the fingerprint it computed is shown only once the person has typed theirs and it matched."""
        self.show("a key record of %d bytes is given for %s; type the fingerprint the new device shows"
                  % (len(record), self.building))
        if typed is None:
            self.show("refused: a fingerprint is needed, and none was typed; in this form no record is listed without "
                      "one, and nothing is built from it")
            return False
        try:
            fp_typed = read_typed(typed)
        except NotAFingerprint as e:
            self.show("refused: not a fingerprint (%s); nothing is compared, listed or built" % e)
            return False
        self.compared = True
        if fingerprint(self.network_id, record) != fp_typed:
            self.show("refused: the fingerprint typed is not the record's; nothing is listed and nothing is built")
            return False
        self.listed.append(record)
        self.show("listed: the record's fingerprint is %s, as typed" % spell(fingerprint(self.network_id, record)))
        return True

    def state(self):
        return OrderedDict([("listed (key records)", [r.hex() for r in self.listed]),
                            ("compared", self.compared), ("an entry is built from the record", bool(self.listed)),
                            ("B's screen, in order", list(self.screen))])
