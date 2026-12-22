"""Control group B (spec/k5p-control-v1.md draft 92): the rows job 78's audit found unexercised or exercised in part, as
records: the limits on a walk (CN28, CN122), the signatures a session may cause (§8.2), a hub's 64 live invites (CN15b),
lease values, a result's way back (CN142), the binding limit (CN45, CN137), the suspended member's door (CN68, CN79),
the R/C column (§8.1), a FORK_PROOF's order, and a large fetch's slots (CN38). Each rule is a method of its own, so a
test can put a mutation in place of each."""

from ..wire import rep
from .. import stated as ST
import ipaddress
from collections import OrderedDict

from . import entry as E
from . import groupa78 as A
from . import objects as O
from . import rc as RC
from .carriage import Carriage
from .join import HubJoin
from .logcase import LogMachine
from .machine import Machine
from .state import Malformed, Rejected, apply_change, check_well_formed, encode_name
from .tier1 import sign_entry
from ..primitives.kdf import HASH
from .. import scenarios as SC

H = bytes.hex
rec = A.rec


# ------------------------------------------------------------------------------------------------- §4.1: a walk
class _LW:
    def __init__(self, nid):
        self.nid = nid


def log_world(W):
    """The log machine's world from KC's: every entry by name with its state, epoch, id and prev."""
    ent = OrderedDict()
    prev = None
    for n, (se, st) in W.entries.items():
        ent[n] = dict(se=se, state=st, epoch=se.body.epoch, id=E.entry_id(se.body.encode()), prev=prev)
        prev = n
    return ent


def cn122_branch():
    g, W, chain, st, pids, p0_se, p0_st = A.world()
    ent = log_world(W)
    e1_se, e1_st = W.entries["e1"]
    prev_se, prev_st, branch = e1_se, e1_st, []
    for i in range(1, 67):
        se, st_ = A.ordinary(W, prev_se, prev_st, 0x07, A.lease_change(prev_st, 100 + i), ["tokA", "tokB"])
        name = "x%02d" % i
        ent[name] = dict(se=se, state=st_, epoch=se.body.epoch, id=E.entry_id(se.body.encode()),
                         prev="e1" if i == 1 else "x%02d" % (i - 1))
        branch.append(name)
        prev_se, prev_st = se, st_
    log = []
    m = LogMachine(_LW(W.network_id), ent, "e0", W.p0, log)
    for name in reversed(branch):
        m.deliver(name, ent[name]["se"].encode())
    wants = [l for l in log if l.startswith("> WANT ")]
    later = [l for l in log if l.startswith("> WANTLATER")]
    assert len(wants) == 64 and later == ["> WANTLATER m1 x01"] and m.frozen, (len(wants), later, m.frozen)
    assert log[-1].startswith("> FREEZE") or any(l.startswith("> FREEZE m1 e1") for l in log)
    return rec("CN122", ["C4.9 (§4.1 'Limits on a walk': at most 64 steps per round; past them an entry is still kept and its "
                         "ask waits for the next round)", "CN122"],
               "a branch of 66 valid entries beside the chain (x01 on e1, the parent of p0; each a lease change), given to "
               "the log machine from its tip x66 downwards within one round",
               "it asks for the parent 64 times (x65 down to x02); the 65th entry, x02, is kept and its ask for x01 is put "
               "off; the 66th, x01, connects the branch to e1, and the machine freezes at e1",
               asks=len(wants), put_off=later, frozen_at=[l for l in log if "FREEZE" in l], log_head=log[:3] + ["..."] + log[-4:])


def cn28_invented():
    g, W, chain, st, pids, p0_se, p0_st = A.world()
    ent = log_world(W)
    tmpl, _ = A.ordinary(W, p0_se, p0_st, 0x07, A.lease_change(p0_st, 200), ["tokA", "tokB"])
    log = []
    m = LogMachine(_LW(W.network_id), ent, "e0", W.p0, log)
    names = []
    for i in range(10000):
        prev = HASH(b"invented", i.to_bytes(4, "little"))
        b = E.Body(W.network_id, 50 + i, prev, 0x07, tmpl.body.change, tmpl.body.state_hash)
        se = E.SignedEntry(b, tmpl.approvals, None, 1, tmpl.cosign)
        name = "f%05d" % i
        ent[name] = dict(se=se, state=None, epoch=50 + i, id=E.entry_id(b.encode()), prev=None)
        names.append(name)
        m.deliver(name, se.encode())
    kept0 = len(m.kept)
    asks0 = sum(1 for l in log if l.startswith("> WANT "))
    dropped = sum(1 for l in log if l.startswith("> DROP "))
    n = len(log)
    m.at(30)
    asks30 = sum(1 for l in log[n:] if l.startswith("> WANT "))
    m.at(60)
    asks60 = sum(1 for l in log[n:] if l.startswith("> WANT "))
    assert kept0 == 256 and dropped == 10000 - 256 and asks0 == 64 and asks30 == 0 and asks60 == 1, (kept0, dropped, asks0, asks30, asks60)
    assert m.head == W.p0 and not m.frozen
    return rec("CN28", ["C4.9 (§4.1: at most 64 steps per round and one round per peer per 60 seconds; entries fetched in a "
                        "walk held in memory only, at most 256 per peer)", "CN28"],
               "10,000 invented entries from one peer at t=0, each naming a parent nobody holds (a lease change's bytes "
               "under 10,000 invented prevs); then the clock at 30 s and at 60 s",
               "256 are held (in memory: none is on the chain, which is what is saved) and the rest dropped; 64 asks in the "
               "first round, none more until 60 s, and then the ask that waited goes; the head does not move",
               held=kept0, dropped=dropped, asks_at_0=asks0, asks_by_30=asks30, asks_by_60=asks60, head="p0")


# ------------------------------------------------------------------------------------------------- §8.2: what a session can spend
def c8_17_verifications():
    g, W, chain, st, pids, p0_se, p0_st = A.world()
    log = []
    m = A.machine(W, chain, st, pids, log)
    m.verify_budget = {}
    ghost = ST.state("the notices' target, no member (16 bytes)", rep(0x47, 16))                       # no member: each is verified and then refused, which spends
    notices = [O.notice([W.w.tokens["tokA"]], W.network_id, bytes([0x80, i]) + bytes(6), ghost, 0)[0] for i in range(70)]
    for i, b in enumerate(notices[:60]):
        m.give_notice(b, "s1", "n%02d" % i)
    over_at_0 = m.budget_drops
    m.give_notice(notices[60], "s2", "n60 on another session")
    other_session = m.budget_drops - over_at_0
    m.now = 1
    for i, b in enumerate(notices[61:70]):
        m.give_notice(b, "s1", "n%02d" % (61 + i))
    over_at_1 = m.budget_drops - over_at_0
    # cheapest test first: a notice it holds is refused before any signature, and spends nothing
    m2 = A.machine(W, chain, st, pids, [])
    m2.verify_budget = {}
    good, _ = O.notice([W.w.tokens["tokA"]], W.network_id, ST.state("the good notice's notice_id (8 bytes)", rep(0x90, 8)), pids["bravo"], 0)
    m2.give_notice(good, "s1", "the notice")
    spent = m2.verify_budget.get("s1", [None])[0]
    for i in range(100):
        m2.give_notice(good, "s1", "again %d" % i)
    after = m2.verify_budget.get("s1", [None])[0]
    assert over_at_0 == 20 and other_session == 0 and over_at_1 == 0 and spent == after == 39, (over_at_0, other_session, over_at_1, spent, after)
    return rec("C8.17", ["C8.17 (§8.2 'What a session can make a machine spend': the cheapest test first; at most 20 signature "
                         "verifications a second per session, a bucket 40 deep; frames over it dropped and counted)"],
               "charlie at p0 is given 60 validly signed notices on session s1 at t=0 (each against a peer_id that is no "
               "member, so each is verified and then refused); one on session s2; 9 more on s1 at t=1. Then on a fresh "
               "machine: a notice it acts on, and the same notice 100 times more",
               "the first 40 on s1 are verified and the last 20 dropped and counted; s2's is verified (its own bucket); at "
               "t=1 the 9 are verified (20 a second); the repeats are refused as held before any signature and spend nothing "
               "(the bucket stays at 39)",
               dropped_at_0=over_at_0, dropped_on_s2=other_session, dropped_at_1=over_at_1, bucket_after_one=spent,
               bucket_after_100_repeats=after)


# ------------------------------------------------------------------------------------------------- §9.1: 64 live invites
class _JW:
    def __init__(self, st8):
        self.st8 = st8


def cn15b_invites():
    g = A.gen()
    st8 = g.chain["e8"][1]
    ep8 = g.chain["e8"][0].body.epoch
    alpha = g.w.pid("dev_alpha")
    hub = HubJoin(_JW(st8))
    s1, ta = g.w.hybrids["signer_active"], g.w.tokens["tokA"]

    def invite(i, nonce_byte=None):
        psk = bytes([0x30, i]) + bytes(30)
        inv, _d, _r = O.invite(st8, ta, s1, network_id=g.network_id, invite_id=bytes([0x15, i]) + bytes(6),
                               psk_commit=HASH(b"k5p join commit", psk), name32=encode_name("inv%02d" % i), role=4,
                               v4=ipaddress.IPv4Address("198.18.0.%d" % (130 + i)).packed,
                               v6=ipaddress.IPv6Address("2001:2:0:%x::1" % (0x300 + i)).packed, life=600, epoch=ep8,
                               nonce=bytes([0x4E, i if nonce_byte is None else nonce_byte]) + bytes(14), issuer=alpha)
        return inv + psk
    codes = [hub.invite(alpha, invite(i))[-1] for i in range(64)]
    the65th = invite(64)
    r65 = hub.invite(alpha, the65th)
    nonce65 = the65th[137:153]
    remembered = nonce65 in hub.nonces or nonce65 in hub.ended
    ended = hub.invite_end(alpha, bytes([0x15, 3]) + bytes(6))
    again = hub.invite(alpha, the65th)
    assert codes == ["0"] * 64 and r65.endswith("INVITE_RESULT 6") and not remembered, (codes[:3], r65, remembered)
    assert ended.endswith("INVITE_RESULT 7") and again.endswith("INVITE_RESULT 0"), (ended, again)
    return rec("CN15b", ["C9.7 (§9.1: a hub holds at most 64 live invites; one that would be the 65th is refused and nothing of "
                         "it is kept, its nonce not remembered)", "CN15b"],
               "a hub at CV2's e8 is sent 64 valid INVITEs from alpha (inv00 to inv63, each with its own invite_id, nonce, "
               "name and addresses, co-signed by s1); then a 65th; then alpha ends inv03 with INVITE_END; then the same 65th "
               "again",
               "the 64 are held (INVITE_RESULT 0); the 65th is refused with code 6 and its nonce is not remembered; the "
               "INVITE_END ends inv03 (code 7); the same 65th is then held (0)",
               first_64="INVITE_RESULT 0 each", the_65th=r65, nonce_remembered=remembered, invite_end=ended,
               the_65th_again=again)


# ------------------------------------------------------------------------------------------------- §3.5, §8.1, §5.1
def c3_16_leases():
    g, W, chain, st, pids, p0_se, p0_st = A.world()
    out = OrderedDict()
    for label, v in (("59 seconds", 59), ("60", 60), ("604,800", 604800), ("604,801", 604801)):
        s = p0_st.copy()
        s.leases = list(s.leases)
        s.leases[0] = v
        try:
            check_well_formed(s)
            out[label] = "well formed"
        except Malformed as e:
            out[label] = "malformed: %s" % e
    assert [v.startswith("malformed") for v in out.values()] == [True, False, False, True], out
    return rec("C3.16", ["C3.16 (§3.5: six lease values, each between 60 and 604,800 seconds)"],
               "p0's state with its role-1 lease set to 59, 60, 604,800 and 604,801 seconds",
               "59 and 604,801 make the state malformed; 60 and 604,800 do not", leases=out)


def cn142_one_body_two_members():
    c = Carriage("hub", True, signer_machine="signer")
    c.sessions = {"signer", "m1", "m2", "m3"}
    rid = ST.state("the body's entry_id (32 bytes)", rep(0x42, 32))
    to1 = c.request(rid, "m1", 0)
    to2 = c.request(rid, "m2", 1)
    back = c.result(rid, "signer", 2)
    second = c.result(rid, "signer", 3)
    assert to1 == to2 == ["signer"] and sorted(back) == ["m1", "m2"] and second == [] and \
        c.counted.get("a result that matches no pair") == 1, (to1, to2, back, second, c.counted)
    return rec("CN142", ["C5.4, C8.9 (§8.1 'A result goes back the way its request came')", "CN142"],
               "two members m1 and m2 send one body (one entry_id) through the hub, which has sessions with them, with m3 and "
               "with the signer's machine; the signer's SUBMIT_RESULT comes back; then a second result for that id",
               "the hub passes the body on to the signer's machine each time; the result goes to m1 and m2 and to no other "
               "session (m3 gets nothing); the second finds no pair and is dropped and counted",
               passed_on=[to1, to2], result_to=sorted(back), second_result_to=second, counted=dict(c.counted))


def cn45_bindings():
    g, W, chain, st, pids, p0_se, p0_st = A.world()
    S = A.running_signer(W, chain, st)
    bravo, charlie = pids["bravo"], pids["charlie"]
    b1 = A.binding_body(W, p0_se, p0_st, bravo, p0_st.machine(bravo).counter + 1, W.w.hybrids["dev_bravo"])
    c1 = A.submit_code(S, "bravo's binding", b1)
    st1 = apply_change(p0_st, 0x03, b1.body.change)
    b2 = A.binding_body(W, b1, st1, bravo, st1.machine(bravo).counter + 1, W.w.hybrids["dev_bravo"])
    S.time += 1800
    S.last_head_at = S.time                        # a HEAD from a hub this second (§5.1's 150 s), as running() states
    c2 = A.submit_code(S, "bravo's second, 1,800 s later", b2)
    alarm = any("binding" in str(a).lower() for a in S.alarms)
    cc = A.binding_body(W, b1, st1, charlie, st1.machine(charlie).counter + 1, W.w.hybrids["dev_charlie"])
    c3 = A.submit_code(S, "charlie's binding", cc)
    assert c1 == 0 and c2 == 7 and alarm and c3 == 0, (c1, c2, alarm, c3, S.alarms)
    return rec("CN45", ["C5.8 (§5.1: the signer refuses more than one binding per machine per 3,600 s, SUBMIT_RESULT 7, and "
                        "raises an alarm at the second)", "CN45", "CN137's second part"],
               "the running signer is given bravo's binding (counter + 1); 1,800 seconds of signer time later bravo's next "
               "binding; then charlie's binding",
               "bravo's first is co-signed; its second, inside 3,600 s, is refused with code 7 and an alarm; charlie's (another "
               "machine) is co-signed",
               first=c1, second=c2, alarm=alarm, another_machine=c3, alarms=[str(a) for a in S.alarms])


def c7_5_door():
    rows = OrderedDict()
    for ct, body, label in ((0x15, b"", "SUSPENSION"), (0x1A, b"", "OBJECTION (a veto)"), (0x25, bytes(8), "GET_HELD"),
                            (0x27, b"\x00", "GET_PART (an ask)"), (0x27, b"\x01", "ENTRY_PART (a part)"),
                            (0x11, b"", "GET_ENTRIES"), (0x17, b"", "SUBMIT"), (0x16, b"", "PASS"), (0x10, b"", "HEAD"),
                            (0x30, b"", "CAND (its list, K5P draft 109)"), (0x31, b"", "CAND_ACK")):
        rows["from the suspended member: " + label] = SC.door_in_takes(ct, body)
    for ct, body, label in ((0x15, b"", "SUSPENSION (the notice)"), (0x10, b"", "HEAD"), (0x1A, b"", "OBJECTION"),
                            (0x12, b"", "ENTRY (a held re-root)"), (0x26, b"", "ENTRY_BIG"), (0x27, b"\x01", "ENTRY_PART"),
                            (0x2B, b"", "HELD_END"), (0x27, b"\x00", "GET_PART"), (0x13, b"", "HEARTBEAT"),
                            (0x18, b"", "SUBMIT_RESULT"), (0x31, b"", "CAND_ACK (K5P draft 109)"),
                            (0x30, b"", "CAND")):
        rows["from the hub: " + label] = SC.door_from_hub_takes(ct, body)
    want = [True, True, True, True, False, False, False, False, False, True, False] + \
        [True, True, True, True, True, True, True, False, False, False, True, False]
    assert list(rows.values()) == want, rows
    return rec("C7.5", ["C7.5 (§7 'One door stays open, at hubs only': the hub takes OBJECTION, SUSPENSION, GET_HELD and "
                        "GET_PART from a suspended member, and sends the notice, HEAD, the answer to GET_HELD and ENTRY_PART; "
                        "control draft 146: it takes that machine's CAND and sends the CAND_ACK for it)",
                        "CN68", "CN79 (the frames; the K5P side is N57)"],
               "each control frame on the door of a suspended member at a hub, each way",
               "from the member the hub takes SUSPENSION, OBJECTION, GET_HELD, GET_PART's ask and CAND, and drops "
               "ENTRY_PART, GET_ENTRIES, SUBMIT, PASS, HEAD and CAND_ACK; the member takes the notice, HEAD, OBJECTION, "
               "ENTRY, ENTRY_BIG, ENTRY_PART, HELD_END (the end of a GET_HELD answer) and CAND_ACK, and drops GET_PART, "
               "HEARTBEAT, SUBMIT_RESULT and CAND (K5P draft 109: each of the two paths frames goes one way)",
               frames=rows)


def c8_1_rc():
    out = OrderedDict()
    for ct in sorted(RC.NAMES):
        out[RC.NAMES[ct]] = OrderedDict((k, RC.carried(ct, k)) for k in ("normal", "restricted", "control-only"))
    no = [n for n, v in out.items() if not v["restricted"]]
    assert all(v["normal"] for v in out.values())
    assert sorted(no) == sorted(["INVITE_RESULT", "INVITE_SIGN", "INVITE_SIGNED", "SUBMIT", "SUBMIT_RESULT", "INVITE",
                                 "INVITE_END", "JOIN_WAITING", "JOIN_NONCE", "JOIN_REVEAL", "JOIN_DECISION", "TIME", "PASS"]), no
    assert out["PASS"]["control-only"] and not out["PASS"]["restricted"]
    return rec("C8.1", ["C8.1 (§8.1's R/C column: what a restricted and a control-only session carry)"],
               "each control frame of §8.1 on a normal, a restricted and a control-only session",
               "all on a normal session; on a restricted or control-only one the 'no' rows (results, invites, SUBMIT, the "
               "issuer's join frames, TIME) are dropped; PASS only on a control-only one",
               frames=out)


def c8_5_fork_proof_order():
    g, W, chain, st, pids, p0_se, p0_st = A.world()
    a, _ = A.ordinary(W, p0_se, p0_st, 0x07, A.lease_change(p0_st, 301), ["tokA", "tokB"])
    b, _ = A.ordinary(W, p0_se, p0_st, 0x07, A.lease_change(p0_st, 302), ["tokA", "tokB"])
    lo, hi = sorted((a, b), key=lambda x: E.entry_id(x.body.encode()))
    out = OrderedDict()
    for label, frame in (("ascending", O.fork_proof(lo.encode(), hi.encode())), ("descending", O.fork_proof(hi.encode(), lo.encode())),
                         ("one half twice", O.fork_proof(lo.encode(), lo.encode()))):
        try:
            O.fork_proof_decode(frame)
            out[label] = "taken"
        except Malformed as e:
            out[label] = "malformed: %s" % e
    assert out["ascending"] == "taken" and all(v.startswith("malformed") for k, v in out.items() if k != "ascending"), out
    return rec("C8.5", ["C8.5 (§8.1: a FORK_PROOF's two halves in ascending order of entry_id; the other order is malformed)"],
               "two lease changes on p0 (a fork): a FORK_PROOF with them in ascending order of entry_id, in descending "
               "order, and with one half twice", "only the ascending one is taken; the others are malformed", frames=out)


# ------------------------------------------------------------------------------------------------- §8.1: large fetches
class LargeFetch:
    """§8.1 'Large entries': a fetch belongs to the entry_id; at most 4 different large entries at once, at most 1 of them
    announced only by any one peer (counted by peer_id)."""

    def __init__(self):
        self.fetching = OrderedDict()           # entry_id -> set of announcers (peer_ids)
        self.waiting = OrderedDict()

    def may_start(self, peer):
        if len(self.fetching) >= 4:
            return False
        only_by = sum(1 for a in self.fetching.values() if a == {peer})
        return only_by < 1

    def announce(self, entry_id, peer):
        if entry_id in self.fetching:
            self.fetching[entry_id].add(peer)
            return "an announcer more"
        if self.may_start(peer):
            self.fetching[entry_id] = {peer}
            return "fetch started"
        self.waiting.setdefault(entry_id, set()).add(peer)
        return "not started: no slot"


def cn38_slots():
    f = LargeFetch()
    real = ST.state("the real re-root's entry_id (32 bytes)", rep(0x52, 32))
    out = OrderedDict()
    for i in range(4):
        out["invented 16 MB entry %d from X (session %d)" % (i + 1, i + 1)] = f.announce(bytes([0x16, i]) + bytes(30), "X")
    out["the real re-root from Y"] = f.announce(real, "Y")
    out["the real re-root from X too"] = f.announce(real, "X")
    used_by_x = sum(1 for a in f.fetching.values() if a == {"X"})
    assert list(out.values()) == ["fetch started", "not started: no slot", "not started: no slot", "not started: no slot",
                                  "fetch started", "an announcer more"] and used_by_x == 1, out
    return rec("CN38", ["C8.12 (§8.1: at most 4 large entries fetched at once, at most 1 of them announced only by any one "
                        "peer)", "CN38's second part"],
               "peer X announces four invented 16 MB entries over four sessions; then peer Y announces the real re-root, and "
               "X announces it too",
               "X's announcements take one slot (the other three start nothing); the real re-root is fetched, with X as an "
               "announcer more", announcements=out, slots_announced_only_by_X=used_by_x)


RECORDS = (cn122_branch, cn28_invented, c8_17_verifications, cn15b_invites, c3_16_leases, cn142_one_body_two_members,
           cn45_bindings, c7_5_door, c8_1_rc, c8_5_fork_proof_order, cn38_slots)


def main(out_dir):
    import hashlib
    import json
    import os
    os.makedirs(out_dir, exist_ok=True)
    out = OrderedDict([("generated by", "tools/k5p-ref (k5pref/cplane/groupb78.py), from spec/k5p-control-v1.md draft 92"),
                       ("what", "control group B: the rows job 78's audit found unexercised or exercised in part"),
                       ("rows", [ST.row(f) for f in RECORDS])])
    body = json.dumps(out, indent=1) + "\n"
    with open(os.path.join(out_dir, "audit78-group-b.json"), "w") as f:
        f.write(body)
    return hashlib.sha256(body.encode()).hexdigest()
