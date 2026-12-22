"""K5P draft 88 (§4.1, "Which suite") and control draft 116 (§3.3, `suites`): which suite an initiator offers.

A machine lists the suites of its own roster record; what it knows of a peer's list is the record it holds for that peer.
The suite of an INIT follows from the two lists and from nothing else: suite 1 if both list it, else suite 2 if both list
it, else there is none (no INIT, no cookie request, no handshake; a status line). There is no fallback. The responder
answers an INIT in any suite its own record lists (§4.1 step 1). A joiner that holds no record of its hub offers suite 2
(§4.9)."""

# Control §3.3 (draft 116): every machine lists suite 2, and suite 1 as well only with hardware AES. A machine in a record
# that names no list here is one without it (the value 2), so every older record keeps suite 2 at both ends.
DEFAULT = (2,)
JOINER = 2          # §4.9 (draft 88): a joiner's suite before it holds its hub's record


def offer(own, peer):
    """§4.1: suite 1 if both list it, else suite 2 if both list it, else None."""
    for s in (1, 2):
        if s in own and s in peer:
            return s
    return None


def value(lst):
    """Control §3.3: the record's `suites` byte for a list (bit 0 suite 1, bit 1 suite 2): 3 with hardware AES, 2 without."""
    return sum(1 << (s - 1) for s in set(lst))


def parse(word):
    """The interop line's list: suite numbers joined by commas, as '1,2' or '2' (INTEROP.md §3.3)."""
    out = tuple(sorted({int(x) for x in word.split(",")}))
    if not out or any(s not in (1, 2) for s in out):
        raise ValueError("a list of suites is 1 and/or 2: %r" % word)
    return out


def text(lst):
    return ",".join(str(s) for s in sorted(lst)) if lst is not None else "-"
