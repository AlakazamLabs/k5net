"""K5P draft 60's N61 (§4.9: an invite that ends while its join session is up), draft 61's N62 (§4.9: what a join
session carries, each way, before and after J_DONE) and control draft 91's CN164 (§9.2 step 8:
a joiner past J_DONE whose join session ends), from the specs alone.

N61 runs the reference's own responder (a hub with one invite) and initiators (the joiner), suite 1, on real bytes.
CN164 runs the joiner's side on its own clock, as CN162 does (joinwait.py). Each rule is a function or method of its own,
so a test can put a mutation in place of each."""

import json
import os
from collections import OrderedDict

from . import control as CF
from . import stated as ST
from .wire import rep
from . import fixtures as F
from . import handgiven as HG
from . import vectors as V
from .handshake import join_keys
from .cplane.joinwait import attempt_times, WAIT_S
from .cplane import joinwait as JWM          # control draft 144: the member session's kind, one rule for CN162 and CN164
from .responder import Invite
from .wire import Drop

from .transport import J_DONE, J_HELLO, J_REFUSED

H = bytes.hex
HUB_INDEX_2 = bytes.fromhex("4A4B4C4D")
REJECT_AFTER = 180


def end_invite(resp, inv, now):
    """§4.9 (K5P draft 60): the invite ends: no new join handshake is answered on it; a join session that is up goes on."""
    inv.live = False


def last_session_gone(resp, inv):
    """When its last session has gone, the invite is no principal: the hub forgets it."""
    resp.invites.pop(inv.invite_id, None)


def n61():
    suite = 1
    I, R = V.identities()
    invite_id, join_psk = join_keys(F.network_id, F.join_code)
    inv = Invite(invite_id, join_psk)
    # the hub's sender indexes: V3's for the join session; for the second RESP its source gives V3's again, which the
    # live join session holds, so it draws once more (§4.2, K5P draft 61: unused locally)
    resp = V.make_responder(R, V.roster_of(R, hub=R), rand=V.rand_table(index_r=[F.index_r, F.index_r, HUB_INDEX_2]), is_hub=True,
                            invites={invite_id: inv})
    ini = V.make_initiator(suite, I, R.S, join_code=F.join_code)
    _rec, ini, resp, si, sr = V.run_handshake(suite, I, R, responder=resp, initiator=ini)
    assert si.kind == "join" and inv.bound_S == I.S
    steps = [OrderedDict([("t", 0), ("what", "the join handshake (V3's): the join session is Established; the invite is "
                                             "bound to the joiner's S_i")])]
    # a second handshake the joiner began before the end: INIT and RESP now, its CONF after the end
    ini3 = V.make_initiator(suite, I, R.S, join_code=F.join_code, e_i=ST.state("INIT 3's ephemeral X25519 secret (32 bytes)", rep(0x13, 32)),
                            kem_seed=ST.state("INIT 3's ephemeral ML-KEM seed (64 bytes)", rep(0x15, 64)), sender_index=bytes.fromhex("1A1B1C1D"))
    init3 = ini3.init_packet(ini3.cookie)
    resp3 = resp.handle_init(init3, F.src, 10.0)[0][0]
    assert resp3[4:8] == HUB_INDEX_2 and resp3[4:8] != sr.local_index, "the second RESP must not reuse a live index"
    _s3, conf3 = ini3.process_resp(resp3)
    steps.append(OrderedDict([("t", 10), ("what", "the joiner begins a second handshake before the end: INIT answered "
                                                  "with a RESP"), ("INIT", H(init3)), ("RESP", H(resp3))]))
    end_invite(resp, inv, 20.0)
    steps.append(OrderedDict([("t", 20), ("what", "the hub's invite ends (J_DONE, or its 600 s)")]))
    ini2 = V.make_initiator(suite, I, R.S, join_code=F.join_code, e_i=ST.state("INIT 2's ephemeral X25519 secret (32 bytes)", rep(0x23, 32)),
                            kem_seed=ST.state("INIT 2's ephemeral ML-KEM seed (64 bytes)", rep(0x25, 64)), sender_index=bytes.fromhex("2A2B2C2D"))
    init2 = ini2.init_packet(ini2.cookie)
    try:
        out = resp.handle_init(init2, F.src, 21.0)
        got = ("answered", out)
    except Drop as d:
        got = ("dropped", d.args[0])
    assert got[0] == "dropped" and got[1].startswith("4.1/6"), got
    steps.append(OrderedDict([("t", 21), ("what", "the joiner's INIT for a new handshake, the same S_i and join key"),
                              ("INIT", H(init2)), ("result", "dropped at §4.1 step 6 (%s), no answer, no session" % got[1])]))
    n_sessions = len(resp.sessions)
    try:
        out = resp.handle_conf(conf3, F.src, 22.0)
        got = ("answered", out)
    except Drop as d:
        got = ("dropped", d.args[0])
    assert got[0] == "dropped" and got[1].startswith("4.5/4") and len(resp.sessions) == n_sessions, got
    steps.append(OrderedDict([("t", 22), ("what", "the CONF of the handshake begun before the end, arriving after it"),
                              ("CONF", H(conf3)), ("result", "dropped at §4.5 step 4 (%s), no answer, no session" % got[1])]))
    # §4.9's list before J_DONE (none was sent): the joiner's J_HELLO, resent until J_NONCE (control §9.2 step 1), and
    # the hub's J_REFUSED with code 2, the invite ended. K5P delivers by ctype; the J_HELLO body is the control layer's
    # to judge.
    up = CF.frame(J_HELLO, 1, 0, 1, N61_HELLO)
    down = CF.frame(J_REFUSED, 1, 0, 1, N61_REFUSED)
    p_up = si.seal(up, lane=0, now=23.0)
    try:
        k_up, pt_up = sr.open(p_up, now=23.0)
        p_down = sr.seal(down, lane=0, now=24.0)
        k_down, pt_down = si.open(p_down, now=24.0)
    except Drop as d:
        raise AssertionError("the join session that is up must go on: %s" % (d.args,))
    assert k_up == "control" and k_down == "control" and pt_up[:len(up)] == up and pt_down[:len(down)] == down
    assert not sr.join_done and not si.join_done
    steps.append(OrderedDict([("t", 23), ("what", "one control frame each way on the join session that is up"),
                              ("joiner to hub", "J_HELLO (0x20): " + H(p_up)),
                              ("hub to joiner", "J_REFUSED (0x24), code 2: " + H(p_down)),
                              ("result", "both delivered: each is in K5P §4.9's list for its direction before J_DONE")]))
    sr.erased = True
    resp.sessions = {k: v for k, v in resp.sessions.items() if v is not sr}
    last_session_gone(resp, inv)
    steps.append(OrderedDict([("t", REJECT_AFTER), ("what", "the join session is erased at its REJECT_AFTER: the invite's "
                                                           "last session is gone, and the invite is no principal")]))
    ini4 = V.make_initiator(suite, I, R.S, join_code=F.join_code, e_i=ST.state("INIT 4's ephemeral X25519 secret (32 bytes)", rep(0x33, 32)),
                            kem_seed=ST.state("INIT 4's ephemeral ML-KEM seed (64 bytes)", rep(0x35, 64)), sender_index=bytes.fromhex("3A3B3C3D"))
    init4 = ini4.init_packet(ini4.cookie)
    try:
        resp.handle_init(init4, F.src, 181.0)
        got = ("answered",)
    except Drop as d:
        got = ("dropped", d.args[0])
    assert got[0] == "dropped" and got[1].startswith("4.1/6") and invite_id not in resp.invites, got
    steps.append(OrderedDict([("t", 181), ("what", "a third INIT"), ("INIT", H(init4)),
                              ("result", "dropped as for an unknown invite (%s): the hub holds no such invite" % got[1])]))
    return OrderedDict([
        ("id", "N61"), ("spec", "k5p-v1.md draft 60, §4.9's last bullet"),
        ("what", "a join handshake on an invite that has ended while its join session is up"),
        (HG.KEY, [HG.given(23.0, "the joiner", J_HELLO, N61_HELLO, "the join session that is up", msg_no=1,
                           frame=CF.frame(J_HELLO, 1, 0, 1, N61_HELLO)),
                  HG.given(24.0, "the hub", J_REFUSED, N61_REFUSED, "the join session that is up", msg_no=1,
                           frame=CF.frame(J_REFUSED, 1, 0, 1, N61_REFUSED), note="code 2: the invite ended")]),
        ("required", "the INIT is dropped at step 6 and the CONF at §4.5 step 4, each with no answer and no session; both "
                     "control frames are delivered; when that session is erased at its REJECT_AFTER the invite is no "
                     "principal, and a third INIT is dropped as for an unknown invite"),
        ("fixed inputs", "suite 1; V3's identities, join code and invite; the second, new and third handshakes' ephemeral "
                         "keys 13.../15..., 23.../25..., 33.../35... and sender indexes 1A1B1C1D, 2A2B2C2D, 3A3B3C3D; "
                         "the hub's index source gives 0E0F1011, 0E0F1011, 4A4B4C4D: the second RESP draws 0E0F1011, which the live join "
                         "session holds, and draws again, 4A4B4C4D (K5P draft 61, §4.2: unused locally); "
                         "time in seconds"),
        ("steps", steps)])


# ---------------------------------------------------------------------------- CN164
class PastDone:
    """The joiner after J_DONE (control draft 91, §9.2 step 8): if its join session ends before its log has passed step
    7, it makes a member's handshake with the line's hub and fetches from the start, for 600 s of its own clock from the
    moment the session ended; with no log it stops and says the add likely exists and an admin should remove the record
    (by name and its Ed25519 device public key, as its record holds it: never a seed); a chain that fails step 7 stops
    the join at once."""

    def __init__(self, log, record_name, device_key, chain_len, admits_at, chain_ok=True):
        self.log, self.name, self.dev, self.n = log, record_name, device_key, chain_len
        self.admits_at, self.chain_ok = admits_at, chain_ok
        self.kept = 0                       # entries taken on the join session
        self.state, self.result, self.wait_from, self.done_at = "fetching", None, None, None
        self.fetched_from = None
        self.kind = None                    # the kind of the member's session, once a handshake is answered

    def emit(self, t, *w):
        self.log.append("%5d > %s" % (t, " ".join(str(x) for x in w)))

    def j_done(self, t):
        self.done_at = t
        self.emit(t, "RECV joiner J_DONE; GET_ENTRIES from_epoch 0 on the join session")

    def take(self, t, k):
        self.kept = k
        self.emit(t, "APPLY joiner entries e0 .. e%d (%d of %d) on the join session" % (k - 1, k, self.n) if k else
                  "APPLY joiner nothing yet")

    def wait_anchor(self, ended):
        """The 600 s count from the moment the session ended."""
        return ended

    def on_session_end(self, t):
        self.emit(t, "END join session (after J_DONE, before step 7)")
        self.wait_from = self.wait_anchor(t)
        self.state = "waiting"
        self.emit(t, "WAIT joiner as a member until %d (600 s from %d)" % (self.wait_from + WAIT_S, self.wait_from))
        self.forget_join(t)

    def forget_join(self, t):
        """§9.2 step 8 (the authors' ruling): the wait begins with the join principal forgotten;
        the join session has ended here already, and nothing of step 8 goes on one."""
        self.emit(t, "FORGET joiner the join principal (no join handshake on this invite again; from now it asks only on "
                     "a member's session)")

    def fetch_from(self):
        """§9.2 step 8 (draft 91): the fetch on the member's session is from the start."""
        return 0

    def stop_message(self):
        return ("the hub said the add was accepted, so it very likely exists, and no machine now holds the keys of that "
                "record: an admin should remove the record '%s' (Ed25519 device public key %s)" % (self.name, self.dev.hex()))

    def run(self, until):
        if self.state != "waiting":
            return
        for t in attempt_times(self.wait_from, self.wait_from + WAIT_S):
            if self.admits_at is not None and t >= self.admits_at:
                # control draft 144: the hub's head is the add, the last of the n entries (epoch n - 1); the joiner
                # shows epoch 0 and holds no pair key
                self.kind = JWM.member_session_kind(JWM.NO_ROSTER_EPOCH, self.n - 1, False)
                self.emit(t, JWM.answered_line(self.kind))
                if not JWM.fetches_on(self.kind):
                    continue
                self.fetched_from = self.fetch_from()
                self.emit(t, "FETCH joiner on the member's session: GET_ENTRIES from entry %d; %d entries"
                          % (self.fetched_from, self.n - self.fetched_from))
                if not self.chain_ok:
                    self.state, self.result = "stopped", "step 7 fails: the join stops at once"
                    self.emit(t, "STOP joiner (step 7 fails on the member's session: the chain does not contain head)")
                    return
                self.state, self.result = "joined", "joined at %d" % t
                self.emit(t, "STEP7 joiner passes (all %d entries, from e0); it is a member" % self.n)
                return
            self.emit(t, "HANDSHAKE joiner hub as a member: no answer")
        end = self.wait_from + WAIT_S
        self.state = "stopped"
        self.result = "no log in 600 s: " + self.stop_message()
        self.emit(end, "STOP joiner (%s)" % self.result)


_GEN = []


def _gen(here):
    if not _GEN:
        from .cplane.tier1 import Gen
        g = Gen(os.path.join(here, "cases", "control"))
        g.run()
        _GEN.append(g)
    return _GEN[0]


def cn164():
    cases = OrderedDict()
    from .cplane.logcase import World as LogWorld
    from .cplane.tier1 import Gen
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    lw = LogWorld(_gen(here))
    rec_delta = lw.member_record("delta", "kd")
    DEV = rec_delta.ed                         # the Ed25519 device public key, as the member record holds it
    SEED = bytes([0x70 + lw.new["delta"][0]]) * 32
    assert DEV != SEED

    def case(name, kept, ended, admits_at, chain_ok, expect):
        log = []
        j = PastDone(log, "delta", DEV, 10, admits_at, chain_ok)
        j.j_done(100)
        j.take(100 + 2 * kept, kept)
        j.on_session_end(ended)
        j.run(ended + 700)
        cases[name] = OrderedDict([("expect", expect), ("result", j.result), ("waited from", j.wait_from),
                                   ("fetched from entry", j.fetched_from), ("log", log)])
        return j

    a = case("the session ends while fetching after J_DONE", 6, 130, 140, True,
             "a member's handshake to the line's hub; the log from the start; step 7; joined")
    assert a.state == "joined" and a.fetched_from == 0 and a.wait_from == 130
    b = case("the session ends before the first entry", 0, 101, 101, True, "the same")
    assert b.state == "joined" and b.fetched_from == 0
    c = case("the hub answers no member's handshake", 6, 130, None, True,
             "after 600 s from the session's end it stops, saying the add likely exists and an admin should remove the "
             "record, by name and device key")
    assert c.state == "stopped" and c.wait_from == 130 and "remove the record 'delta'" in c.result and DEV.hex() in c.result
    assert SEED.hex() not in c.result and SEED.hex() not in "\n".join(c.log), "a seed is a secret: never shown"
    assert c.log[-1].strip().startswith("730 >")
    d = case("a chain that fails step 7 on the member's session", 6, 130, 140, False, "the join stops at once")
    assert d.state == "stopped" and d.result.startswith("step 7 fails")
    for x in (a, b, d):
        # control draft 144: the member's session is restricted, and the joiner fetches on it
        lines = [l.split(" > ", 1)[1] for l in x.log]
        i = [k for k, l in enumerate(lines) if l.startswith("HANDSHAKE joiner hub as a member: answered")]
        assert len(i) == 1 and lines[i[0]] == ("HANDSHAKE joiner hub as a member: answered; a restricted session (the "
                                              "joiner is behind: K5P §8.4)"), lines
        assert lines[i[0] + 1].startswith("FETCH joiner on the member's session"), lines
    for x in (a, b, c, d):
        lines = [l.split(" > ", 1)[1] for l in x.log]
        i = next(k for k, l in enumerate(lines) if l.startswith("WAIT joiner"))
        assert lines[i - 1].startswith("END join session") and lines[i + 1].startswith("FORGET joiner the join principal"), lines
        assert not [l for l in lines[i + 1:] if "join session" in l and not l.startswith("FORGET")], lines
    return OrderedDict([
        ("record", "node-join-past-done"), ("rows", "CN164 (control drafts 91 and 144, §9.2 step 8)"),
        ("what", "a joiner whose join session ends after J_DONE, before its log has passed step 7"),
        ("grammar", OrderedDict([("<t> > ...", "a line of the joiner at t seconds of its own clock (J_DONE at 100)"),
                                 ("WAIT joiner as a member until <t>", "step 8's 600 s from the session's end"),
                                 ("FORGET joiner the join principal (...)", "as the wait begins: the join session has ended, "
                                                                             "and no join handshake is made on this invite "
                                                                             "again; it asks only on a member's session"),
                                 ("HANDSHAKE joiner hub as a member: ...", "K5P §9.1's schedule with no jitter, as CN162"),
                                 ("HANDSHAKE joiner hub as a member: answered; a <kind> session (...)",
                                  "the try that is answered, and the kind of the member's session it makes: restricted, "
                                  "for the joiner shows epoch 0 (K5P §4.1, draft 108) and holds no pair key, and the hub "
                                  "shows its head, the add (control draft 144; K5P §8.4 and §8.5)"),
                                 ("FETCH joiner on the member's session: GET_ENTRIES from entry <n>",
                                  "from the start, on that restricted session"),
                                 ("STOP joiner (...)", "the join ends, with what it tells the person")])),
        ("provisional", OrderedDict([("the joiner's record", "the log cases' new member 'delta': name 'delta', Ed25519 "
                                                             "device public key %s, as its member record holds it" % DEV.hex()),
                                     ("the log", "10 entries, the add the last (epoch 9: the epoch the hub shows)"),
                                     ("the hub's member admission", "at 140 s in cases 1 and 4, at 101 s in case 2, never "
                                                                    "in case 3")])),
        ("cases", cases)])


# ---------------------------------------------------------------------------------------------------------------- N62

N61_HELLO = b"the joiner's J_HELLO"     # N61's frames on the join session that is up: K5P delivers by ctype
N61_REFUSED = bytes([2])                  # J_REFUSED code 2, the invite ended
N62_BODY = b"\0" * 8          # every frame's body: K5P looks at the ctype and at nothing inside it
N62_BEFORE = {"joiner": {0x20, 0x22, 0x30, 0x31}, "hub": {0x21, 0x23, 0x24, 0x30, 0x31}}
N62_AFTER = {"joiner": N62_BEFORE["joiner"] | {0x11, 0x27}, "hub": N62_BEFORE["hub"] | {0x12, 0x13, 0x26, 0x27}}


def v3_join_session():
    I, R = V.identities()
    invite_id, join_psk = join_keys(F.network_id, F.join_code)
    inv = Invite(invite_id, join_psk)
    resp = V.make_responder(R, V.roster_of(R, hub=R), is_hub=True, invites={invite_id: inv})
    ini = V.make_initiator(1, I, R.S, join_code=F.join_code)
    _rec, ini, resp, si, sr = V.run_handshake(1, I, R, responder=resp, initiator=ini)
    assert si.kind == sr.kind == "join" and not si.join_done and not sr.join_done
    return si, sr


def one_frame(snd, rcv, ctype, now):
    """A control frame of this ctype from one end of the join session: sent, or refused at the sender and then forced
    onto the wire; then what the other end does with it."""
    fr = CF.frame(ctype, 1, 0, 1, N62_BODY)
    e = OrderedDict([("ctype", "0x%02X" % ctype)])
    n_snd = len(snd.counted_drops)
    try:
        pkt = snd.seal(fr, lane=0, now=now)
        e["sent"] = True
    except Drop as d:
        assert d.args[0].startswith("4.9/ctype:") and len(snd.counted_drops) == n_snd + 1, d.args
        e["sent"] = "no: refused at the sender and counted; forced onto the wire"
        pkt = snd.seal(fr, lane=0, now=now, policy=False)
    e["packet"] = H(pkt)
    n_rcv = len(rcv.counted_drops)
    try:
        kind, pt = rcv.open(pkt, now=now)
        assert kind == "control" and pt[:len(fr)] == fr
        e["at the receiver"] = "delivered"
    except Drop as d:
        assert d.args[0].startswith("4.9/ctype:") and len(rcv.counted_drops) == n_rcv + 1, d.args
        e["at the receiver"] = "dropped after authentication and counted"
    return e


def sweep(si, sr, now, j_done_last):
    """Each ctype 0x00-0xFF from the joiner, then from the hub. With j_done_last the hub's 0x23 comes at the end: it is
    the J_DONE that ends the part."""
    out = OrderedDict([("from the joiner", [one_frame(si, sr, c, now) for c in range(256)])])
    order = [c for c in range(256) if c != J_DONE] + [J_DONE] if j_done_last else list(range(256))
    out["from the hub"] = [one_frame(sr, si, c, now) for c in order]
    return out


def carried_set(entries):
    both = {int(e["ctype"], 16) for e in entries if e["sent"] is True and e["at the receiver"] == "delivered"}
    for e in entries:
        # a frame is carried both ways or not at all: sent at the sender iff delivered at the receiver
        assert (e["sent"] is True) == (e["at the receiver"] == "delivered"), e
    return both


def n62():
    si, sr = v3_join_session()
    before = sweep(si, sr, 1.0, j_done_last=True)
    got = {"joiner": carried_set(before["from the joiner"]), "hub": carried_set(before["from the hub"])}
    assert got == N62_BEFORE, got
    assert sr.join_done and si.join_done, "the hub's 0x23, sent and delivered, is the J_DONE"
    after = sweep(si, sr, 2.0, j_done_last=False)
    got = {"joiner": carried_set(after["from the joiner"]), "hub": carried_set(after["from the hub"])}
    assert got == N62_AFTER, got
    # a J_DONE the hub sent that never reached the joiner: each end keeps "after J_DONE" for itself
    si2, sr2 = v3_join_session()
    lost = sr2.seal(CF.frame(J_DONE, 1, 0, 1, N62_BODY), lane=0, now=3.0)
    assert sr2.join_done and not si2.join_done
    lost_part = [OrderedDict([("what", "the hub sends J_DONE (0x23); the packet is lost"), ("packet", H(lost))]),
                 one_frame(si2, sr2, 0x11, 3.0), one_frame(sr2, si2, 0x12, 3.0)]
    assert lost_part[1]["sent"] is not True and lost_part[1]["at the receiver"] == "delivered", lost_part[1]
    assert lost_part[2]["sent"] is True and lost_part[2]["at the receiver"] != "delivered", lost_part[2]
    lost_part[1]["what"] = "GET_ENTRIES from the joiner, which has taken no J_DONE: refused at the joiner; forced, the " \
                           "hub, which has sent J_DONE, takes it"
    lost_part[2]["what"] = "ENTRY from the hub, which has sent J_DONE: sent; the joiner, to which no J_DONE was " \
                           "delivered, takes no 0x12"

    def names(d):
        return OrderedDict([("from the joiner", ["0x%02X" % c for c in sorted(d["joiner"])]),
                            ("from the hub", ["0x%02X" % c for c in sorted(d["hub"])])])
    return OrderedDict([
        ("id", "N62"), ("spec", "k5p-v1.md draft 61, §4.9"),
        ("what", "what a join session carries"),
        ("required", "before: sent and delivered are 0x20, 0x22 from the joiner; 0x21, 0x23, 0x24 from the hub; 0x30, 0x31 "
                     "either way; and nothing else. After: those, and 0x11 from the joiner; 0x12, 0x13, 0x26 from the hub; "
                     "0x27 either way. Every other frame is refused at the sender and, if forced onto the wire, dropped and "
                     "counted at the receiver. A hub that has sent J_DONE takes 0x11; a joiner to which no J_DONE was "
                     "delivered takes no 0x12"),
        (HG.KEY, [HG.given_each(1.0, who, 0x00, 0xFF, N62_BODY, "V3's join session", case="before J_DONE", msg_no=1)
                  for who in ("the joiner", "the hub")]
         + [HG.given_each(2.0, who, 0x00, 0xFF, N62_BODY, "V3's join session", case="after J_DONE", msg_no=1)
            for who in ("the joiner", "the hub")]
         + [HG.given(3.0, "the hub", J_DONE, N62_BODY, "V3's join session, made again", case="a J_DONE lost", msg_no=1,
                     note="the packet is lost"),
            HG.given(3.0, "the joiner", 0x11, N62_BODY, "V3's join session, made again", case="a J_DONE lost",
                     msg_no=1),
            HG.given(3.0, "the hub", 0x12, N62_BODY, "V3's join session, made again", case="a J_DONE lost",
                     msg_no=1)]),
        ("fixed inputs", "suite 1; V3's join session (identities, join code, invite, handshake inputs), made twice: once "
                         "for the two sweeps, once for the lost J_DONE; every frame msg_no 1, one segment, body 8 zero "
                         "bytes; lane 0, class 0; a frame refused at the sender is sealed anyway at the counter it would "
                         "have had (a refused frame takes no counter); time in seconds"),
        ("carried before J_DONE", names(N62_BEFORE)),
        ("carried after J_DONE", names(N62_AFTER)),
        ("before J_DONE", before),
        ("after J_DONE", after),
        ("a J_DONE lost", lost_part)])


def main(vectors_dir):
    r1 = HG.checked("N61", n61)
    with open(os.path.join(vectors_dir, "n61-ended-invite.json"), "w") as f:
        json.dump(r1, f, indent=1)
        f.write("\n")
    r3 = HG.checked("N62", n62)
    with open(os.path.join(vectors_dir, "n62-join-session-frames.json"), "w") as f:
        json.dump(r3, f, indent=1)
        f.write("\n")
    r2 = HG.checked("CN164", cn164)
    with open(os.path.join(vectors_dir, "control", "node", "node-join-past-done.json"), "w") as f:
        json.dump(r2, f, indent=1)
        f.write("\n")
    return [s["what"] for s in r1["steps"]], [(k, v["result"]) for k, v in r2["cases"].items()], r3["carried after J_DONE"]
