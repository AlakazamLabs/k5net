"""K5P draft 81 (§4.6, §10): what senders with no key fill sets no timer. A bucket is forgotten the moment it is full
again, and no timer runs for it; the budgets, the duplicate filter, a cookie's age, the reassembly table and the seen-set
are read the next time they are used, and make no deadline.

The reference's clocked machine (clock.TMachine) takes its deadlines from its handshake, its sessions, the pair-key
exchange, the key rotation and the static keys' 24 hours (next_deadline), none from these tables: the test alone, with
two mutations that take a deadline from one of them.

The flood: after V1 on the clock (A and B), at one instant B gets, from each of 200 addresses that hold no key, a cookie
request; then an INIT whose mac1 is good (anyone who knows B's public static can make it), whose mac2 is good under the
cookie the reply gave that address, and whose body is not any member's; then the first of two INIT fragments under that
cookie (the second never comes)."""

import unittest

from k5pref import clock as CK
from k5pref import negatives as N
from k5pref import vectors as V
from k5pref.clock import Sim, start_v1
from k5pref.fragments import REASM_SECONDS, SEEN_SECONDS, cut
from k5pref.handshake import cookie_request, open_cookie_reply
from k5pref.wire import Drop, T_INIT, parse_addr

QUIET = 5.0          # V1 and its exchange are over: nothing is in flight
AFTER = 300.0        # past the seen-set's 240 s, the reassembly table's 1 s and every bucket's refill
SOURCES = 200


def keyless_init():
    I, R = V.identities()
    pkt = bytearray(N.initiator(I, R).init_packet(None))
    for i in range(40, 104):                    # the body no member's: it opens under no key
        pkt[i] ^= 0x5A
    return N.remac1(bytes(pkt), R.S), R.S


def flood(m, now):
    init, S_r = keyless_init()
    seen = {"INIT": [], "fragment": []}
    for k in range(SOURCES):
        src = (parse_addr("198.18.%d.%d" % (k // 250, k % 250 + 1)), 40000 + k)
        req = cookie_request(bytes([0x70, 0, 0, k & 0xFF]), S_r)
        out = m.receive("flood cookie request", req, now, src=src)
        assert len(out) == 1, out
        cookie = open_cookie_reply(out[0][1], S_r, req[48:64])
        assert cookie is not None
        # the INIT with mac2 under that address's cookie: it is charged to the source budget (§4.6)
        for what, pkt in (("INIT", N.with_mac2(init, cookie)),
                          ("fragment", cut(init, T_INIT, bytes([0x71, 0, 0, k & 0xFF]), init[4:8], 2, cookie)[0])):
            try:
                out = m.receive("flood " + what, pkt, now, src=src)
            except Drop as d:
                seen[what].append(d.step)
                continue
            seen[what].append("answered: " + ",".join(desc for desc, _p in out) if out else "kept")
    return seen


def world(with_flood):
    sim = Sim()
    start_v1(sim)
    sim.run(QUIET)
    before = (sim.A.next_deadline(), sim.B.next_deadline())
    got = None
    if with_flood:
        got = flood(sim.B, QUIET)
    after = (sim.A.next_deadline(), sim.B.next_deadline())
    sim.run(AFTER)
    return sim, before, after, got


def check():
    quiet, q_before, q_after, _ = world(False)
    sim, before, after, got = world(True)
    B = sim.B
    # the flood reached the tables it is meant to fill
    assert got["fragment"] == ["kept"] * SOURCES, got          # every first fragment kept (fmac good, never joined)
    assert len(got["INIT"]) == SOURCES and not [x for x in got["INIT"] if x.startswith("answered")], got
    assert "4.1/4" in got["INIT"], got                         # the flood emptied buckets
    assert B.fr is not None and B.fr.seen, "the seen-set holds the flood's fragments"
    assert any(len(t) for t in B.resp.source.tables.values()), "the flood drained source buckets"
    # the next deadline is the same instant as before the flood, and as in the run with no flood
    assert before == q_before and after == before, (before, after)
    # and every timer fires as in the run with no flood
    assert sim.A.fired == quiet.A.fired and B.fired == quiet.B.fired, (B.fired, quiet.B.fired)
    assert [(e["t"], e["from"], e["what"]) for e in sim.trace] == \
        [(e["t"], e["from"], e["what"]) for e in quiet.trace]
    return before


class TestFlood(unittest.TestCase):
    def test_next_deadline_unchanged(self):
        d = check()
        self.assertIsNotNone(d[1])


def with_deadline(extra):
    real = CK.TMachine.next_deadline

    def nd(self):
        c = [x for x in (real(self), extra(self)) if x is not None]
        return min(c) if c else None
    return nd


def table_deadline(m):
    """A deadline from the reassembly table's and the seen-set's entries running out."""
    fr = getattr(m, "fr", None)
    if fr is None:
        return None
    c = [e["t"] + REASM_SECONDS for e in fr.reasm.values()] + [v[0] + SEEN_SECONDS for v in fr.seen.values()]
    return min(c) if c else None


def bucket_deadline(m):
    """A deadline from a drained source bucket being full again."""
    c = []
    for t in m.resp.source.tables.values():
        for b in t.values():
            if b.tokens < b.depth:
                c.append(b.last + (b.depth - b.tokens) / b.rate)
    return min(c) if c else None


class TestMutants(unittest.TestCase):
    def fails(self, extra):
        real = CK.TMachine.next_deadline
        CK.TMachine.next_deadline = with_deadline(extra)
        try:
            with self.assertRaises(AssertionError):
                check()
        finally:
            CK.TMachine.next_deadline = real

    def test_reassembly_and_seen_set_make_a_deadline(self):
        self.fails(table_deadline)

    def test_a_bucket_full_again_makes_a_deadline(self):
        self.fails(bucket_deadline)


if __name__ == "__main__":
    unittest.main()
