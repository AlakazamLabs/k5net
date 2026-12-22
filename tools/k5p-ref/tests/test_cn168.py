"""Control drafts 100 and 104: CN168, back through the door (node-door-back), with mutations."""

import unittest

from k5pref.cplane import cn168 as C


class TestCN168(unittest.TestCase):
    def test_record(self):
        C.cn168()

    def _fails(self, attr, value):
        old = getattr(C.World, attr)
        setattr(C.World, attr, value)
        try:
            with self.assertRaises(AssertionError):
                C.cn168()
        finally:
            setattr(C.World, attr, old)

    def test_asked_on_the_session_the_head_came_on(self):
        self._fails("ASK_WHERE_NAMED", True)

    def test_no_handshake_when_a_head_is_first_named(self):
        self._fails("HANDSHAKE_ON_FIRST", False)

    def test_the_hubs_door_answers_get_entries(self):
        self._fails("HUB_DOOR_ANSWERS", True)

    def test_no_head_before_the_hub_erases(self):
        self._fails("LAST_HEAD", False)

    def test_a_fifth_ask(self):
        self._fails("ASKS", 5)

    def test_an_ask_on_every_head_naming_it(self):
        self._fails("ONCE_PER_SESSION", False)

    def test_no_handshake_after_its_own_notice(self):
        """Control draft 104: no handshake the first time M sends the hub the notice against itself."""
        self._fails("OWN_NOTICE_HANDSHAKE", False)

    def test_the_head_before_the_erasure_reversed(self):
        orig = C.World.hub_applies

        def erase_first(self, entry, head, ends):
            if ends:
                for s in self.sessions:
                    s.hub_live = False
                    self.emit("HUB erases its end of %d (rule 3)" % s.sid)
            return orig(self, entry, head, ends)
        old = C.World.hub_applies
        C.World.hub_applies = erase_first
        try:
            with self.assertRaises(AssertionError):
                C.cn168()
        finally:
            C.World.hub_applies = old


if __name__ == "__main__":
    unittest.main()
