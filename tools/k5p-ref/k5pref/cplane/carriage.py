"""Control draft 62, §8.1 "A result goes back the way its request came": how a SUBMIT_RESULT or an INVITE_SIGNED
finds the machine that asked.

A machine that passes a SUBMIT (id: the body's entry_id) or an INVITE_SIGN (id: the invite_id) on toward the signer
remembers (id, the peer it came from) for 60 seconds, at most 64 pairs (past that the oldest is forgotten, and
counted; the same request from the same peer renews its 60 seconds). It takes a result only from where it sends such
requests: a hub only from the signer's machine, a machine that is no hub only from a hub. From any other peer the
result is dropped and counted, sent to nobody, and the pairs stay. A result it takes goes to every peer remembered for
that id, and the pairs for that id are then forgotten; one that matches no pair is dropped and counted. A request it
can't pass on is dropped and counted, and nothing is remembered. Nothing is saved: a restart forgets every pair."""

from collections import OrderedDict

REMEMBER = 60
PAIRS_MAX = 64


class Carriage:
    def __init__(self, name, is_hub, signer_machine=None, hubs=()):
        self.name, self.is_hub = name, is_hub
        self.signer_machine = signer_machine     # a hub passes requests to the signer's machine
        self.hubs = set(hubs)                    # a machine that is no hub, to the hubs it has a session with
        self.sessions = set()                    # the peers it has a session with now
        self.pairs = OrderedDict()               # (id, peer) -> when remembered (oldest first)
        self.counted = OrderedDict()             # what it dropped or forgot, by reason

    def _count(self, why):
        self.counted[why] = self.counted.get(why, 0) + 1

    def _expire(self, now):
        for k in [k for k, t in self.pairs.items() if now - t > REMEMBER]:
            del self.pairs[k]

    def targets(self):
        if self.is_hub:
            return [self.signer_machine] if self.signer_machine in self.sessions else []
        return sorted(h for h in self.hubs if h in self.sessions)

    def request(self, rid, frm, now):
        """A SUBMIT or INVITE_SIGN from `frm`, to be passed on. Returns the peers it is sent to (none: dropped)."""
        self._expire(now)
        to = self.targets()
        if not to:
            self._count("a request it cannot pass on")
            return []
        self.pairs.pop((rid, frm), None)          # the same request from the same peer renews its 60 seconds
        self.pairs[(rid, frm)] = now
        while len(self.pairs) > PAIRS_MAX:
            self.pairs.popitem(last=False)
            self._count("a pair forgotten past 64")
        return to

    def takes_from(self, frm):
        return frm == self.signer_machine if self.is_hub else frm in self.hubs

    def result(self, rid, frm, now):
        """A SUBMIT_RESULT or INVITE_SIGNED for `rid` from `frm`. Returns the peers it is given to."""
        self._expire(now)
        if not self.takes_from(frm):
            self._count("a result from a peer it sends no requests to")
            return []
        peers = [p for (i, p) in self.pairs if i == rid]
        if not peers:
            self._count("a result that matches no pair")
            return []
        for p in peers:
            del self.pairs[(rid, p)]
        return peers

    def pass_on(self, frame, body, frm, now):
        """Control draft 67, §8.1: a SUBMIT_RESULT or INVITE_SIGNED read and passed on. Malformed (its row broken
        anywhere but its code): dropped and counted, the pairs stay. An unlisted code is no reason to drop it: the
        bytes go on unchanged. Returns [(peer, body)]."""
        from .results import decode
        from .state import Malformed
        try:
            r = decode(frame, body)
        except Malformed:
            self._count("a malformed result")
            return []
        return [(p, body) for p in self.result(r.id, frm, now)]

    def restart(self):
        self.pairs = OrderedDict()
