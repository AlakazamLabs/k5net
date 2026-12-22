"""K5P draft 78: N83 and N71 (c), pair-key frames on the session §5's rule picks, never a previous one. With
mutations."""

import unittest

from k5pref import n71n74 as N71, n83 as N, pairkey as PKM


def fails(test, patches, fn):
    old = [(obj, attr, getattr(obj, attr)) for obj, attr, _new in patches]
    for obj, attr, new in patches:
        setattr(obj, attr, new)
    try:
        with test.assertRaises(AssertionError):
            fn()
    finally:
        for obj, attr, v in old:
            setattr(obj, attr, v)


def draft77_pick(sessions):
    """The order before draft 78: the first normal session that counts, in storage order, then control-only, then the
    restricted session Established first. Not 'current'."""
    ss = [s for s in sessions if not s.erased]
    for kind in ("normal", "control-only"):
        for s in ss:
            if s.kind == kind and PKM.counts(s):
                return s
    rs = [s for s in ss if s.kind == "restricted"]
    return min(rs, key=lambda s: getattr(s, "established_at", 0.0)) if rs else None


class TestRecords(unittest.TestCase):
    def test_all(self):
        N.set_n83()
        N.further()
        N71.n71()


class TestMutants(unittest.TestCase):
    def test_draft77_order(self):
        """§8.4 before draft 78: the exchange runs on the previous session S1 in N83 (a)."""
        fails(self, [(PKM, "pick", draft77_pick)], N.n83)

    def test_n71c_draft77_order(self):
        """N71 (c): R's PK1 of 135 s on the first session, previous at both ends."""
        fails(self, [(PKM, "pick", draft77_pick)], N71.n71)

    def test_previous_may_carry(self):
        """The pick by establishment order over every session, a previous one too (no 'never a previous session')."""
        def p(sessions):
            ss = [s for s in sessions if not s.erased and s.kind in ("normal", "control-only") and PKM.counts(s)]
            if ss:
                return min(ss, key=lambda s: getattr(s, "est_order", 0))
            return draft77_pick(sessions)
        fails(self, [(PKM, "pick", p)], N.n83)

    def test_no_abandon_for_a_newer_session(self):
        """R's row (L536) gone: the exchange of 129.8 s stays on S1 and its PK1 is sent again there (N83 (b))."""
        fails(self, [(PKM.Refresher, "_replaced", lambda self, sess: False)], N.n83)

    def test_pk1_on_a_previous_session_answered(self):
        """O's row (L563) gone: O answers R's PK1 of 130.03 s on S1 (N83 (c))."""
        fails(self, [(PKM.Other, "_previous_drops_pk1", lambda self, sess: False)], N.n83)

    def test_kept_pk3_on_the_session_it_was_asked_on(self):
        """R's Done rows (L541-542): the kept PK3 sent again on the session the PK2 came on, not the one the rule picks."""
        fails(self, [(PKM.Refresher, "_pk3_again_on", lambda self, sess: sess)], N.further)

    def test_pk2_again_on_a_previous_session(self):
        """O's T row (L560): PK2 sent again on the session PK1 came in, though it is no longer the one the rule picks."""
        fails(self, [(PKM.Other, "_pk2_again_ok", lambda self: True)], N.further)

    def test_n42_pk2_on_a_previous_session(self):
        """N42 (drafts 78, 79): O's PK2 sent again on V2's session after it became previous at 17 s."""
        from k5pref import clockneg as CN
        fails(self, [(PKM.Other, "_pk2_again_ok", lambda self: True)], CN.n42)

    def test_pk2_stops_on_a_dead_session(self):
        """Draft 79 (V16, N43): O's PK2 no longer sent again on a session judged dead with nothing newer (draft 78's
        row read with 'a dead session does not count')."""
        from k5pref import clock as CK, clockneg as CN
        fails(self, [(PKM.Other, "_pk2_again_ok", lambda self: self.x["sess"] is PKM.pick(self.ctx.sessions()))], CK.v16)
        fails(self, [(PKM.Other, "_pk2_again_ok", lambda self: self.x["sess"] is PKM.pick(self.ctx.sessions()))], CN.n43)

    def test_restricted_only_frames_on_the_pick(self):
        """Draft 79 (N45, N46): with only restricted sessions, O's PK_ACK on the restricted session Established first at
        O (the rule's pick) rather than the one the PK3 came in."""
        from k5pref import clock as CK
        fails(self, [(PKM, "caused_on", lambda sessions, came_on: PKM.pick(sessions))], CK.n45_n46)

    def test_pk_ack_on_the_session_the_pk3_came_on(self):
        """O's PK3 row (L564): PK_ACK on the session the PK3 came on (previous at O), not the one the rule picks."""
        fails(self, [(PKM.Other, "_on_pick", lambda self, sess, ctype, body: [(sess, ctype, body)])], N.further)


if __name__ == "__main__":
    unittest.main()
