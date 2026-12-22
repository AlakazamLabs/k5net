"""Control drafts 67 and 68, §8.1: reading the four results (SUBMIT_RESULT, INVITE_RESULT, INVITE_SIGNED, J_REFUSED).

A frame whose body is not what its row says is malformed: dropped and counted, nothing answers it, the session stays.
The code of a result is read differently: a code the row does not list, or lists as reserved, is NOT malformed. The
frame is a refusal of that request, shown as "refused, code n", and counted. The rest of the frame is still held to its
row (an INVITE_SIGNED with any code but 0 carries no invite, and with more bytes it is malformed). A machine that passes
a result on passes an unlisted code on unchanged."""

from collections import OrderedDict, namedtuple

from .state import Malformed

INVITE_LEN = 3607

# frame -> (ctype, id length, the codes its row lists by name; any other code, reserved ones included, is unlisted)
ROWS = OrderedDict([
    ("SUBMIT_RESULT", (0x18, 32, {0: "accepted", 1: "not next after head", 2: "bad signature",
                                  3: "bad change, or a number of approvals other than the one §2.3 requires",
                                  4: "position already signed", 7: "a limit is reached", 8: "not caught up",
                                  9: "a re-root is on hold", 10: "the log is forked"})),   # 5 and 6 reserved; 10: draft 68
    ("INVITE_RESULT", (0x28, 8, {0: "held", 1: "not the issuer, or not an admin", 2: "a signature does not verify",
                                 3: "join_psk does not match psk_commit", 4: "the name or an address is in use",
                                 5: "this nonce is held", 6: "the hub holds 64 invites", 7: "ended by its issuer",
                                 8: "the hub holds no unbound invite with this invite_id"})),
    ("INVITE_SIGNED", (0x2A, 8, {0: "co-signed", 1: "not caught up",
                                 2: "the approval is not by a token of the admin list, or does not verify",
                                 3: "issuer is not an admin member", 4: "the name or an address is in use",
                                 5: "another network's, or epoch is above the signer's head",
                                 6: "not 234 bytes of an invite"})),
    ("J_REFUSED", (0x24, 0, {1: "the issuer refused", 2: "the invite ended", 3: "the record is malformed",
                             4: "not this invite"})),
])

Result = namedtuple("Result", "frame id code listed shown invite")


def decode(frame, body):
    """One result's body, held to its row. Raises Malformed; an unlisted code is not malformed."""
    _ct, n, names = ROWS[frame]
    if len(body) < n + 1:
        raise Malformed("%s: shorter than its row" % frame)
    rid, code = body[:n], body[n]
    if frame == "INVITE_SIGNED" and code == 0:
        if len(body) != n + 1 + INVITE_LEN:
            raise Malformed("INVITE_SIGNED 0 carries the whole invite [3607]")
        invite = body[n + 1:]
    else:
        if len(body) != n + 1:
            raise Malformed("%s: longer than its row" % frame)
        invite = None
    listed = code in names
    shown = names[code] if listed else "refused, code %d" % code
    return Result(frame, rid, code, listed, shown, invite)


class Asker:
    """The machine that sent a request and waits for its result."""

    def __init__(self):
        self.waiting = OrderedDict()       # (frame, id) -> what was asked
        self.copies = OrderedDict()        # (frame, id) -> copies sent of the request still waited for
        self.answered = OrderedDict()      # (frame, id) -> [copies sent whose answer has not come, what was shown]
        self.counted = OrderedDict()
        self.shown = []

    def _count(self, why):
        self.counted[why] = self.counted.get(why, 0) + 1

    def ask(self, frame, rid, what="", repeat=False):
        """`repeat`: this is the asker's own request sent again (§8's 1, 2 and 4 s). The asker keeps whether any send
        of it was a repeat."""
        prev = self.waiting.get((frame, rid))
        self.waiting[(frame, rid)] = (what, repeat or bool(prev and prev[1]))
        self.copies[(frame, rid)] = self.copies.get((frame, rid), 0) + 1 if prev else 1

    def held_on_repeat(self, frame, code, asked):
        """Control draft 97 (§8's table): a hub that holds the invite answers a repeat of the INVITE with code 5 (this
        nonce is held), and the issuer's tool takes 5 in answer to a repeat of its own INVITE as held."""
        return frame == "INVITE_RESULT" and code == 5 and asked[1]

    def receive(self, frame, body):
        """Returns what the machine shows, or None when the frame is dropped (malformed, or for nothing it asked)."""
        try:
            r = decode(frame, body)
        except Malformed:
            self._count("malformed %s" % frame)
            return None                                    # dropped and counted; no answer; still waiting
        key = (frame, r.id)
        if key not in self.waiting and key in self.answered:
            return self.later_answer(key, r)
        if key not in self.waiting:
            self._count("%s for nothing asked" % frame)
            return None
        asked = self.waiting.pop(key)                      # told: the wait is over, whatever the code
        copies = self.copies.pop(key, 1)
        if self.held_on_repeat(frame, r.code, asked):
            self.shown.append("%s: held (code 5 in answer to a repeat of its own INVITE)" % frame)
            out = "held"
        else:
            if not r.listed:
                self._count("refused, code %d" % r.code)
            self.shown.append("%s: %s" % (frame, r.shown))
            out = r.shown
        if self.remembers(frame):
            self.after_first(key, copies, out)
        return out

    def after_first(self, key, copies, out):
        """A request for this invite answered: remember its copies still to be answered (draft 111). Control draft 113
        (CN177): when copies of an earlier request for the invite still have answers to come, what they change is
        nothing, and what the tool shows is now this answer ("taken as held" never undoes a withdrawal)."""
        prev = self.answered.get(key)
        if prev is not None:
            prev[0] += copies - 1
            prev[1] = out
        elif copies > 1:
            self.answered[key] = [copies - 1, out]

    @staticmethod
    def remembers(frame):
        """Control draft 111 (§8.1's table, the rows INVITE and INVITE_END, both answered by INVITE_RESULT): the request
        is not forgotten at its first answer while a copy it sent again has had no answer."""
        return frame == "INVITE_RESULT"

    def later_answer(self, key, r):
        """Control draft 111 (CN176): the answer to the issuer's own repeat, after the first copy's answer (a 5 after its
        0, a second 7): it changes nothing, and it is not counted as a refusal. Control draft 113 (CN177): the same for an
        answer to a copy of the INVITE sent before the INVITE_END that was answered 7: the invite stays withdrawn. The
        request is forgotten when every copy sent has had its answer."""
        left = self.answered[key]
        left[0] -= 1
        if left[0] == 0:
            del self.answered[key]
        self.shown.append("%s: code %d answers a copy sent before: changes nothing (%s)" % (key[0], r.code, left[1]))
        return left[1]
