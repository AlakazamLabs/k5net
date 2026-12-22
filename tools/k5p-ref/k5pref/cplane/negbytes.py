"""The negative rows about bytes (vectors/control/tier1/neg-cn*.json): each variant's
malformed object built from the spec, given to a machine that holds CV2's chain to e1,
and the verdict with the first check that refuses it. Written from
spec/k5p-control-v1.md alone; no model judges these. Where a variant's 'expect' and
this reading differ, the record says so (a spec question, never a silent fix).

the authors' rulings for control draft 37 used here: a part at an offset not asked for is
dropped and counted as a miss against its sender; of a branch longer than 4,096 entries
the FIRST 4,096 are kept; n_approvals is at most 6. A re-root's time is bounded by §1:
below 2^61 - 604,800."""

from ..wire import rep
from .. import stated as ST
import json
import os
from collections import OrderedDict

from ..primitives import p256
from ..primitives.kdf import HASH
from . import entry as E
from . import objects as O
from .keys import Hybrid, Token
from .logcase import World as LogWorld
from .state import Malformed, Rejected, apply_change, decode_state, encode_leases, encode_name, le
from .tier1 import Gen, H, sign_entry

PROVISIONAL = {
    "neg-cn4 v2": "the byte 00 is appended to the signed entry inside its frame (the frame's length counts it)",
    "neg-cn4 v4": "the seven approval records: key_index 0, 1, 2 with tokA's, tokB's, tokC's signatures, then "
                  "key_index 3 to 6 with 64 zero bytes (the decoder refuses the count of 7 before reading them: draft 37)",
    "neg-cn8 v3": "change types 0x09 to 0x0C with an empty change and e1's state_hash",
    "neg-cn64 v3/v4": "the re-roots' states as T2-KB-11's: 'alone' lists t7, t8; 'with' lists t1, t9 (no rk: hold_one "
                      "86,400 and both recovery holds 0, as the README's rule for re-root states)",
    "neg-cn75 v2": "the new member is the log cases' delta with the name 'alpha'",
    "neg-cn107 v1/v2": "state_hash is e3's state's hash (no state results from either change)",
    "neg-cn110 h1/h2": "the hub's suites kept; each ML-KEM seed is the byte repeated to 64 bytes (d, z), each "
                       "X25519 secret to 32, as CV11's large entry's seeds",
    "neg-cn32 layouts": "variant 2: an own chain c2..c10 on e1, then nine forks, one at each of its positions (prev e1, "
                        "c2, ..., c9), each a lease change; variant 3: an own chain c2 on e1, then b1..b5000, b1 on e1",
}


class Base:
    """CV2's e0 and e1, and a machine-side acceptor at e1."""

    def __init__(self, g):
        self.g, self.w = g, g.w
        self.nid = g.network_id
        self.e0 = g.e0
        self.e1, self.st1 = g.chain["e1"]
        self.st0 = g.state0
        self.e0_id = E.entry_id(self.e0.body.encode())
        self.e1_id = E.entry_id(self.e1.body.encode())
        self.lw = LogWorld(g)

    def ordinary(self, parent_state, prev_id, epoch, ct, change, approvers, state_hash=None, cosigner="signer_active"):
        if state_hash is None:
            state_hash = apply_change(parent_state, ct, change).hash()
        body = E.Body(self.nid, epoch, prev_id, ct, change, state_hash)
        se, _ = sign_entry(self.w, parent_state, body, approvers, cosigner=cosigner)
        return se

    def cosign(self, se):
        msg = E.cosign_message(se.body.encode(), se.approvals_bytes(), len(se.approvals), se.device_sig)
        se.cosign_key, se.cosign = 1, self.w.hybrids["signer_active"].sign(b"k5r cosign", msg)
        return se

    def reroot(self, state, approvers=("tokA", "tokB"), time=1000, raw_state=None, epoch=None):
        raw = raw_state if raw_state is not None else state.encode()
        change = bytes([0]) + le(time, 8) + le(0, 8) + bytes([0]) + raw        # draft 46: n_vetoes 0
        body = E.Body(self.nid, epoch or (1 << 40) + 1, self.e1_id, E.REROOT, change, HASH(b"k5r state", raw))
        se, _ = sign_entry(self.w, self.st1, body, list(approvers))
        return se

    def verdict(self, b, held_max=None):
        """What the machine at e1 does with these bytes."""
        try:
            se = E.SignedEntry.decode(b)
            if se.body.change_type == E.REROOT:
                rr, form = E.accept_reroot(self.st0, held_max or (1, self.e1_id), self.nid, se,
                                           ever_signers={self.st0.active, self.st0.standby})
                return ("accepted at once" if form == E.TWO_TOKENS else "held (%s)" % form), None
            E.accept_ordinary(self.st1, self.e1_id, 1, self.nid, se)
            return "accepted", None
        except (Rejected, Malformed) as e:
            return "rejected", "%s: %s" % (type(e).__name__, e)


def approvals_verify(B, parent_state, se):
    """Whether the approval records verify over the body they are attached to (to show which
    part fails)."""
    from .keys import token_verify
    dg = E.approval_digest(se.body.encode(), se.body.change_type)
    return all(token_verify(parent_state.admin[i], dg, s) for i, s in se.approvals)


def neg_cn1(B):
    w = B.w
    delta = B.lw.member_record("delta", "kd").encode()
    xray = B.lw.member_record("xray", "kx").encode()
    A = B.ordinary(B.st1, B.e1_id, 2, 0x01, delta, ["tokA", "tokB"])
    Bx = B.ordinary(B.st1, B.e1_id, 2, 0x01, xray, ["tokA", "tokB"])
    v1 = B.cosign(E.SignedEntry(A.body, Bx.approvals, None, 1, None))
    # 2: approvals over the body at epoch e1 + 1, attached to the same body at epoch e1 + 2
    body2 = E.Body(B.nid, 3, A.body.prev, A.body.change_type, A.body.change, A.body.state_hash)
    v2 = B.cosign(E.SignedEntry(body2, A.approvals, None, 1, None))
    # 3: A's approvals on A's body built on e0 (another prev)
    body3 = E.Body(B.nid, A.body.epoch, B.e0_id, A.body.change_type, A.body.change, A.body.state_hash)
    v3 = B.cosign(E.SignedEntry(body3, A.approvals, None, 1, None))
    out = []
    for n, se in ((1, v1), (2, v2), (3, v3)):
        vd, why = B.verdict(se.encode())
        out.append(dict(n=n, bytes=H(se.encode()), verdict=vd, why=why,
                        approvals_verify_over_this_body=approvals_verify(B, B.st1, se)))
    return out


def neg_cn4(B):
    delta = B.lw.member_record("delta", "kd").encode()
    good = B.ordinary(B.st1, B.e1_id, 2, 0x01, delta, ["tokA", "tokB"])
    sh = good.body.state_hash
    v1 = B.ordinary(B.st1, B.e1_id, 2, 0x01, delta, ["tokA", "tokB"], state_hash=bytes([sh[0] ^ 1]) + sh[1:])
    v2 = good.encode() + b"\x00"
    # 3: the resulting state with two neighbouring member records swapped
    new = apply_change(B.st1, 0x01, delta)
    raw_members = [m.encode() for m in new.members]
    i = 0
    swapped = raw_members[:i] + [raw_members[i + 1], raw_members[i]] + raw_members[i + 2:]
    blocks = dict(new.blocks())
    raw = (blocks["header"] + blocks["authority"] + le(len(swapped), 2) + b"".join(swapped) + blocks["hubs"]
           + blocks["leases"] + blocks["removed"] + blocks["lifted"] + blocks["policy"])
    v3 = B.ordinary(B.st1, B.e1_id, 2, 0x01, delta, ["tokA", "tokB"], state_hash=HASH(b"k5r state", raw))
    try:
        decode_state(raw)
        swapped_state = "decodes (unexpected)"
    except Malformed as e:
        swapped_state = "the swapped state bytes are malformed: %s" % e
    # 4: n_approvals 7 (PROVISIONAL records)
    dg = E.approval_digest(good.body.encode(), 0x01)
    recs = [(i, B.w.tokens[t].sign_digest(dg)) for i, t in enumerate(("tokA", "tokB", "tokC"))] + [(i, bytes(64)) for i in range(3, 7)]
    v4 = B.cosign(E.SignedEntry(good.body, recs, None, 1, None))
    out = []
    for n, b, extra in ((1, v1.encode(), None), (2, v2, None), (3, v3.encode(), swapped_state), (4, v4.encode(), None)):
        vd, why = B.verdict(b)
        out.append(dict(n=n, bytes=H(b), verdict=vd, why=why, **({"note": extra} if extra else {})))
    return out


def neg_cn8(B):
    st = B.st1.copy()
    st.admin = [B.w.tokens["tokA"].record]
    v1 = B.reroot(st)
    st2 = B.st1.copy()
    st2.standby_present, st2.standby = 0, bytes(1984)
    v2 = B.reroot(st2)
    out = []
    for n, se in ((1, v1), (2, v2)):
        vd, why = B.verdict(se.encode())
        out.append(dict(n=n, bytes=H(se.encode()), verdict=vd, why=why))
    for ct in (0x09, 0x0A, 0x0B, 0x0C):
        body = E.Body(B.nid, 2, B.e1_id, ct, b"", B.st1.hash())
        se, _ = sign_entry(B.w, B.st1, body, ["tokA", "tokB"])
        vd, why = B.verdict(se.encode())
        out.append(dict(n="3 (0x%02X)" % ct, bytes=H(se.encode()), verdict=vd, why=why))
    return out


# --- §8.1 large entries: one fetch at a receiver ----------------------------------

MAX_BIG, PART = 16777216, 32768


class Fetcher:
    """§8.1 'Large entries', for one receiver (control draft 43). ENTRY_BIG announces; parts are
    asked for in order, one outstanding at a time; a part not asked for is dropped (a part at
    another offset of the entry being fetched is a miss against its sender: the authors' ruling).
    Misses count in a row (a correct part clears them); a part of the wrong length is a miss; 3
    bar the sender from large asks for 600 s. The whole must hash to the entry_id: a mismatch
    deletes it and bars the sender only if it alone supplied the bytes; from several, nobody is
    barred and the next fetch of that entry_id takes every part from one peer, from offset 0 if it
    has to change peer (64 such ids remembered, the oldest forgotten). At most 4 fetches at once,
    at most 1 of them announced only by one peer; past that an announcement waits (at most 16),
    and when a place frees a re-root above the head starts first; nothing running is pushed out."""

    RUNNING, WAITING, SUSPECTS, MISSES, BAR = 4, 16, 64, 3, 600

    def __init__(self):
        from .rerootcase import Bounded
        self.fetching = OrderedDict()   # entry_id -> dict(length, next, data, peer, announcers, from, one_peer)
        self.waiting = []               # [(entry_id, length, announcer, reroot_above_head)]
        self.misses = {}                # sender -> misses in a row
        self.banned = {}                # sender -> until
        self.suspects = Bounded(self.SUSPECTS)
        self.now = 0
        self.log = []

    def _sole(self, peer):
        return sum(1 for f in self.fetching.values() if f["announcers"] == [peer])

    def announce(self, sender, entry_id, length, reroot_above_head=False):
        if length > MAX_BIG:
            self.log.append("ENTRY_BIG of %d: over 16,777,216, not wanted; no GET_PART" % length)
            return None
        if self.banned.get(sender, -1) > self.now:
            self.log.append("ENTRY_BIG from a sender not asked for anything large now")
            return None
        f = self.fetching.get(entry_id)
        if f is not None:                                   # another announcer of the same bytes
            if sender not in f["announcers"]:
                f["announcers"].append(sender)
            return None
        if len(self.fetching) >= self.RUNNING or self._sole(sender) >= 1:
            if len(self.waiting) < self.WAITING:
                self.waiting.append((entry_id, length, sender, reroot_above_head))
                self.log.append("ENTRY_BIG waits: %d fetches running, or one announced only by that peer"
                                % len(self.fetching))
            else:
                self.log.append("ENTRY_BIG not taken: 16 announcements already wait")
            return None
        return self._start(entry_id, length, sender)

    def _start(self, entry_id, length, sender):
        self.fetching[entry_id] = dict(length=length, next=0, data=b"", peer=sender, announcers=[sender],
                                       sources=set(), one_peer=entry_id in self.suspects)
        return self.get_part(entry_id)

    def _free_place(self):
        """A place freed: a waiting re-root above the head starts first, else the oldest."""
        while self.waiting and len(self.fetching) < self.RUNNING:
            order = sorted(range(len(self.waiting)), key=lambda k: (not self.waiting[k][3], k))
            for k in order:
                eid, length, ann, _r = self.waiting[k]
                if self._sole(ann) < 1 and self.banned.get(ann, -1) <= self.now:
                    del self.waiting[k]
                    self._start(eid, length, ann)
                    break
            else:
                return

    def get_part(self, entry_id):
        f = self.fetching[entry_id]
        frame = bytes([0]) + entry_id + le(f["next"], 4)
        self.log.append("GET_PART offset %d" % f["next"])
        return frame

    def change_peer(self, entry_id):
        """A part did not come in 5 s: the next announcer is asked for the same offset; for an
        entry_id under suspicion (an earlier mismatch from several peers), from offset 0."""
        f = self.fetching[entry_id]
        rest = [a for a in f["announcers"] if a != f["peer"] and self.banned.get(a, -1) <= self.now]
        if not rest:
            del self.fetching[entry_id]
            self.log.append("no announcer is left: the fetch is given up")
            self._free_place()
            return None
        f["peer"] = rest[0]
        if f["one_peer"] and f["next"]:
            f["next"], f["data"], f["sources"] = 0, b"", set()
            self.log.append("every part from one peer: begins again from offset 0")
        return self.get_part(entry_id)

    def _miss(self, sender):
        self.misses[sender] = self.misses.get(sender, 0) + 1
        if self.misses[sender] >= self.MISSES:
            self.banned[sender] = self.now + self.BAR

    def part(self, sender, entry_id, offset, data):
        if offset % PART or not data:
            # §8.1 (draft 46): a part's offset is a multiple of 32,768 and a part is never empty
            self.log.append("ENTRY_PART malformed (offset %d, %d bytes of data): dropped" % (offset, len(data)))
            return "malformed"
        f = self.fetching.get(entry_id)
        if f is None:
            self.log.append("ENTRY_PART for an entry_id nothing was asked for: dropped, nothing written")
            return "dropped"
        if offset != f["next"]:
            self._miss(sender)
            self.log.append("ENTRY_PART at offset %d while offset %d is asked: dropped, a miss against its "
                            "sender (%d); still waiting for %d" % (offset, f["next"], self.misses[sender], f["next"]))
            return "dropped"
        want = min(PART, f["length"] - f["next"])
        if len(data) != want:
            self._miss(sender)
            self.log.append("ENTRY_PART of the wrong length: dropped, a miss against its sender (%d)" % self.misses[sender])
            return "dropped"
        self.misses[sender] = 0                             # a correct part clears its misses
        f["data"] += data
        f["next"] += len(data)
        f["sources"].add(sender)
        if f["next"] < f["length"]:
            self.get_part(entry_id)
            return "taken"
        del self.fetching[entry_id]
        try:
            se = E.SignedEntry.decode(f["data"])
            ok = E.entry_id(se.body.encode()) == entry_id
        except Malformed:
            ok = False
        if not ok:
            if len(f["sources"]) == 1:
                self.banned[sender] = self.now + self.BAR
                self.log.append("the joined bytes do not hash to entry_id: deleted, nothing treated as an ENTRY, "
                                "counted against the sender (no large asks for 600 s)")
            else:
                self.suspects.add(entry_id)
                self.log.append("the joined bytes do not hash to entry_id: deleted; the parts came from %d peers, so "
                                "nobody is barred, and the next fetch takes every part from one peer" % len(f["sources"]))
            self._free_place()
            return "deleted"
        self.suspects.discard(entry_id)                     # remembered until its bytes hash
        self.log.append("the joined bytes hash to entry_id: treated as an ENTRY")
        self._free_place()
        return "entry"


def big_reroot(B):
    """vectors-control 32fa18c: a two-token re-root on e1 of more than 196,608 bytes: the state
    after e1 with 60 more ordinary members, built as CV11's large entry was (names m04 to m63,
    role 2, v4 198.18.0.(10 + i), v6 2001:2:0:(16 + i)::1, every seed the byte 0x80 + i)."""
    st = _big_members(B.st1.copy())
    from .state import check_readme_state
    check_readme_state(st, "neg-cn31: the large re-root")
    return B.reroot(st).encode()


def _big_members(st, numbers=range(4, 64)):
    """60 more ordinary members (m04 to m63, role 2, v4 198.18.0.(10 + i), v6 2001:2:0:(16 + i)::1, every seed the byte
    0x80 + i), added to `st` (changed in place, and returned)."""
    from .state import Member
    from ..handshake import peer_id as derive_peer_id
    from ..primitives import KEM_keygen
    from ..primitives.curve25519 import public_key as x25519_public
    import ipaddress
    for i in numbers:
        seed = bytes([0x80 + i])
        dev = Hybrid(seed * 32)
        ek, _ = KEM_keygen(seed * 64)
        st.members.append(Member(peer_id=derive_peer_id(dev.ed_pk, dev.mldsa_pk), name=encode_name("m%02d" % i), role=2,
                                 flags=0, v4=ipaddress.IPv4Address("198.18.0.%d" % (10 + i)).packed,
                                 v6=ipaddress.IPv6Address("2001:2:0:%x::1" % (16 + i)).packed, ed=dev.ed_pk,
                                 mldsa=dev.mldsa_pk, S=x25519_public(seed * 32), ekS=ek, counter=0, suites=1))
    st.normalise()
    return st


def neg_cn31(B, _unused=None):
    big_bytes = big_reroot(B)
    se = E.SignedEntry.decode(big_bytes)
    eid = E.entry_id(se.body.encode())
    L = len(big_bytes)
    assert L > 196608
    parts = [big_bytes[i:i + PART] for i in range(0, L, PART)]
    intact = B.verdict(big_bytes)[0]
    out = []
    # 1
    f = Fetcher()
    f.announce("peer", eid, L)
    other = rep(0x77, 32)
    r = f.part("peer", other, 0, parts[0])
    out.append(dict(n=1, entry_length=L, parts=len(parts), entry_id=H(eid), intact_verdict=intact, result=r, log=f.log))
    out[-1][ST.KEY] = ST.given(("the entry_id the part names, of no entry announced (32 bytes)", other))
    # 2: the wrong offset, three times: a miss each; the third bars the sender for 600 s
    f = Fetcher()
    f.announce("peer", eid, L)
    f.part("peer", eid, 0, parts[0])
    r = f.part("peer", eid, 65536, parts[2])
    still = f.fetching[eid]["next"]
    f.part("peer", eid, 65536, parts[2])
    f.part("peer", eid, 65536, parts[2])
    out.append(dict(n=2, result=r, still_waiting_for=still, misses_after_three=f.misses.get("peer"),
                    barred_for=f.banned.get("peer", 0) - f.now, log=f.log))
    # 3: body byte 100 flipped
    f = Fetcher()
    f.announce("peer", eid, L)
    bad = [parts[0][:100] + bytes([parts[0][100] ^ 1]) + parts[0][101:]] + parts[1:]
    for k, p in enumerate(bad):
        r = f.part("peer", eid, k * PART, p)
    out.append(dict(n=3, result=r, barred_for=f.banned.get("peer", 0) - f.now, log=f.log))
    # 4: the co-signature's last byte flipped
    f = Fetcher()
    f.announce("peer", eid, L)
    bad = parts[:-1] + [parts[-1][:-1] + bytes([parts[-1][-1] ^ 1])]
    for k, p in enumerate(bad):
        r = f.part("peer", eid, k * PART, p)
    as_entry = B.verdict(b"".join(bad))
    out.append(dict(n=4, result=r, then_as_an_entry=as_entry[0], why=as_entry[1],
                    barred_for=f.banned.get("peer", 0) - f.now, log=f.log))
    # 5
    f = Fetcher()
    r = f.announce("peer", eid, 17 * (1 << 20))
    out.append(dict(n=5, result="no GET_PART" if r is None else "GET_PART", log=f.log))
    return out


# --- §4.1 limits on what is kept -------------------------------------------------

class Keeper:
    """§4.1 'Limits on what is kept', above the machine's last re-root: at most 2 bodies for any
    one position; at most 8 branches and 4,096 entries on each (the first ones: the authors' ruling);
    beyond that its own chain and every removal entry of every branch are kept, the rest dropped,
    and an alarm. A second valid body on a position of its own chain freezes it (§4.2)."""

    def __init__(self, B):
        self.B = B
        self.own = [B.e1_id]                   # its chain above e0
        self.state = {B.e1_id: B.st1}
        self.epoch = {B.e1_id: 1}
        self.parent = {}
        self.kept = OrderedDict()              # entry_id -> branch root id
        self.bodies = {}                       # prev -> [entry ids]
        self.branches = OrderedDict()          # root id -> count of entries
        self.frozen = False
        self.alarms = []

    def give(self, se):
        b = se.body
        eid = E.entry_id(b.encode())
        prev = b.prev
        if prev not in self.state:
            return "not judged (parent not held)"
        try:
            st = E.accept_ordinary(self.state[prev], prev, self.epoch[prev], self.B.nid, se)
        except (Rejected, Malformed) as e:
            return "rejected (%s)" % e
        at_pos = self.bodies.setdefault(prev, [])
        if len(at_pos) >= 2:
            return "not kept: 2 bodies already at that position"
        if prev == self.own[-1] and not self.frozen:
            self.own.append(eid)
            at_pos.append(eid)
            self._hold(eid, prev, st, b)
            return "accepted: the head"
        root = self.kept.get(prev, eid)          # a fork starts a branch; a child of a kept entry joins its branch
        if root == eid and len(self.branches) >= 8 and b.change_type != 0x02:
            self.alarms.append("a ninth branch: own chain and removal entries kept, the rest dropped")
            return "not kept: 8 branches already (alarm)"
        if root != eid and self.branches[root] >= 4096 and b.change_type != 0x02:
            if not any("4,096" in a for a in self.alarms):
                self.alarms.append("a branch over 4,096 entries: its first 4,096 kept, the rest dropped")
            return "not kept: its branch has 4,096 (alarm)"
        at_pos.append(eid)
        self.kept[eid] = root
        self.branches[root] = self.branches.get(root, 0) + 1
        self._hold(eid, prev, st, b)
        if prev in self.own and prev != self.own[-1] and not self.frozen:
            self.frozen = True
            return "kept: a fork proof on its own chain: frozen"
        return "kept"

    def _hold(self, eid, prev, st, b):
        self.state[eid] = st
        self.epoch[eid] = b.epoch
        self.parent[eid] = prev

    def held_max(self):
        return max((ep, i) for i, ep in self.epoch.items())


def _lease_entry(B, parent_state, prev_id, epoch, n):
    leases = list(parent_state.leases)
    leases[3] = 600 + n
    return B.ordinary(parent_state, prev_id, epoch, 0x07, encode_leases(leases), ["tokA", "tokB"])


def neg_cn32(B):
    out = []
    # 1: three bodies at the position after e1
    k = Keeper(B)
    res = [k.give(_lease_entry(B, B.st1, B.e1_id, 2, n)) for n in (1, 2, 3)]
    out.append(dict(n=1, results=res, frozen=k.frozen))
    # 2: nine branches
    k = Keeper(B)
    prev, st, ep = B.e1_id, B.st1, 1
    own = []
    for n in range(2, 11):
        se = _lease_entry(B, st, prev, ep + 1, n)
        k.give(se)
        own.append((prev, st, ep))
        prev, st, ep = E.entry_id(se.body.encode()), k.state[E.entry_id(se.body.encode())], ep + 1
    res = []
    for j, (p, s, e) in enumerate(own):
        res.append(k.give(_lease_entry(B, s, p, e + 1, 100 + j)))
    r4 = B.verdict(B.reroot(B.st1, epoch=(1 << 40) + 1).encode(), held_max=k.held_max())
    out.append(dict(n=2, branch_results=res, branches_kept=len(k.branches), alarms=k.alarms, frozen=k.frozen,
                    then_reroot=r4[0], reroot_why=r4[1]))
    # 3: 5,000 entries on one other branch
    k = Keeper(B)
    c2 = _lease_entry(B, B.st1, B.e1_id, 2, 1)
    k.give(c2)
    prev, st, ep = B.e1_id, B.st1, 1
    counts = {}
    first_dropped = None
    for n in range(1, 5001):
        se = _lease_entry(B, st, prev, ep + 1, 1000 + n)
        r = k.give(se)
        counts[r.split(":")[0]] = counts.get(r.split(":")[0], 0) + 1
        if r.startswith("not kept") and first_dropped is None:
            first_dropped = n
        prev, ep = E.entry_id(se.body.encode()), ep + 1
        st = apply_change(st, 0x07, se.body.change)
        if prev not in k.state:                    # dropped: keep building on it for the next body
            k.state[prev], k.epoch[prev] = st, ep
            k.kept.setdefault(prev, next(iter(k.branches)))
    r4 = B.verdict(B.reroot(B.st1, epoch=(1 << 40) + 1).encode(), held_max=k.held_max())
    out.append(dict(n=3, results=counts, first_entry_not_kept=first_dropped,
                    kept_on_branch=list(k.branches.values()), alarms=k.alarms, frozen=k.frozen,
                    then_reroot=r4[0], reroot_why=r4[1]))
    return out


def neg_cn58(B):
    out = []
    for n, t in ((1, (1 << 61) - 604800), (2, (1 << 61) - 604801)):
        se = B.reroot(B.st1, time=t)
        vd, why = B.verdict(se.encode())
        out.append(dict(n=n, time=t, bytes=H(se.encode()), verdict=vd, why=why))
    return out


def neg_cn64(B):
    out = []
    st = B.st1.copy()
    st.admin = sorted([B.w.tokens["tokA"].record, B.w.tokens["tokB"].record, bytes([4]) + B.w.tokens["tokC"].record[1:]])
    se = B.reroot(st)
    out.append(dict(n=1, bytes=H(se.encode()), verdict=B.verdict(se.encode())[0], why=B.verdict(se.encode())[1]))
    st = B.st1.copy()
    st.policy_reserved = (bytes(2), bytes(31) + b"\x01")
    se = B.reroot(st)
    out.append(dict(n=2, bytes=H(se.encode()), verdict=B.verdict(se.encode())[0], why=B.verdict(se.encode())[1]))
    # 3 and 4: a base like T2-KB-11's with FORMS 'with' only
    from .rerootcase import Keys
    K = Keys(B.w)
    base = B.st0.copy()
    base.admin = sorted([K.tok["t1"].record, K.tok["t2"].record, K.tok["rk"].record])
    base.hold_one, base.hold_with_recovery, base.hold_recovery_alone = 0, 86400, 0
    from .state import check_well_formed
    check_well_formed(base)
    for n, appr, admin in ((3, ["rk"], ["t7", "t8"]), (4, ["t1", "rk"], ["t1", "t9"])):
        st = base.copy()
        st.admin = sorted(K.tok[a].record for a in admin)
        st.hold_one, st.hold_with_recovery, st.hold_recovery_alone = 86400, 0, 0
        raw = st.encode()
        change = bytes([0]) + le(1000, 8) + le(0, 8) + bytes([0]) + raw     # draft 46: n_vetoes 0
        body = E.Body(B.nid, (1 << 40) + n, B.e1_id, E.REROOT, change, HASH(b"k5r state", raw))
        dg = E.approval_digest(body.encode(), E.REROOT)
        apps = sorted((K.tok[a].record, K.tok[a].sign_digest(dg)) for a in appr)
        se = E.SignedEntry(body, apps, None, 1, None)
        msg = E.cosign_message(body.encode(), se.approvals_bytes(), len(apps), None)
        se.cosign = B.w.hybrids["signer_active"].sign(b"k5r cosign", msg)
        try:
            rr, form = E.accept_reroot(base, (1, B.e1_id), B.nid, E.SignedEntry.decode(se.encode()),
                                       ever_signers={base.active, base.standby})
            vd, why = ("held for %d s (%s)" % (base.hold_with_recovery, form) if form != E.TWO_TOKENS else "accepted"), None
        except (Rejected, Malformed) as e:
            vd, why = "refused", str(e)
        out.append(dict(n=n, base="CV2's e1 state with the admin list t1, t2, rk and holds: hold_one 0, "
                                  "hold_with_recovery 86,400, hold_recovery_alone 0 (the base the case asks for)",
                        bytes=H(se.encode()), verdict=vd, why=why))
    return out


def neg_cn75(B):
    out = []
    policy48 = B.st1.policy()
    assert len(policy48) == 48
    body = E.Body(B.nid, 2, B.e1_id, 0x06, policy48, B.st1.hash())
    se, _ = sign_entry(B.w, B.st1, body, ["tokA", "tokB"])
    vd, why = B.verdict(se.encode())
    out.append(dict(n=1, bytes=H(se.encode()), verdict=vd, why=why))
    rec = B.lw.member_record("delta", "kd").clone(name=encode_name("alpha"))
    try:
        sh = apply_change(B.st1, 0x01, rec.encode()).hash()
    except (Rejected, Malformed) as e:
        sh = B.st1.hash()
        made = "its state is malformed (%s): state_hash is e1's" % e
    se = B.ordinary(B.st1, B.e1_id, 2, 0x01, rec.encode(), ["tokA", "tokB"], state_hash=sh)
    vd, why = B.verdict(se.encode())
    out.append(dict(n=2, bytes=H(se.encode()), verdict=vd, why=why, note=made))
    return out


def neg_cn98(B):
    out = []
    pp, bb = p256.p, p256.b
    x = 1
    while True:
        rhs = (x * x * x - 3 * x + bb) % pp
        if pow(rhs, (pp - 1) // 2, pp) != 1:
            break
        x += 1
    rec1 = bytes([2, 2]) + x.to_bytes(32, "big")
    real = B.w.tokens["tokC"].record
    rec2 = bytes([2, 4]) + real[2:34]
    for n, rec in ((1, rec1), (2, rec2)):
        st = B.st1.copy()
        st.admin = sorted([B.w.tokens["tokA"].record, B.w.tokens["tokB"].record, rec])
        se = B.reroot(st)
        vd, why = B.verdict(se.encode())
        out.append(dict(n=n, record=H(rec), bytes=H(se.encode()), verdict=vd, why=why,
                        **({"smallest_x_with_no_y": x} if n == 1 else {})))
    return out


# --- control draft 38: CN104 to CN110 -------------------------------------------

def _clone_member(st, who, **kw):
    st.members = [m.clone(**kw) if m.name == encode_name(who) else m for m in st.members]
    return st


def _reroot_variant(B, st, n, **extra):
    se = B.reroot(st, raw_state=st.encode())
    vd, why = B.verdict(se.encode())
    return dict(n=n, bytes=H(se.encode()), verdict=vd, why=why, **extra)


def neg_cn104(B):
    st = _clone_member(B.st1.copy(), "bravo", name=bytes(32))
    return [_reroot_variant(B, st, 1)]


def neg_cn105(B):
    out = []
    for n, suites in ((1, 0), (2, 4)):
        out.append(_reroot_variant(B, _clone_member(B.st1.copy(), "bravo", suites=suites), n, suites=suites))
    st = B.st1.copy()
    st.hubs = [h.clone(suites=0) for h in st.hubs]
    out.append(_reroot_variant(B, st, 3, suites=0))
    return out


def neg_cn106(B):
    st = B.st1.copy()
    st.v4_net = bytes([198, 18, 0, 1])
    v1 = _reroot_variant(B, st, 1, v4_net="c6120001", v4_len=st.v4_len)
    st = B.st1.copy()
    st.v4_len = 33
    v2 = _reroot_variant(B, st, 2, v4_net=H(st.v4_net), v4_len=33)
    return [v1, v2]


def _verdict_at(B, parent, head_id, head_epoch, b):
    try:
        E.accept_ordinary(parent, head_id, head_epoch, B.nid, E.SignedEntry.decode(b))
        return "accepted", None
    except (Rejected, Malformed) as e:
        return "rejected", "%s: %s" % (type(e).__name__, e)


def neg_cn107(B):
    g = B.g
    st3, e3_id = g.state_at("e3"), g.id_of("e3")
    e4 = g.chain["e4"][0]
    from .state import decode_member_or_hub
    old_pid, new = e4.body.change[:16], decode_member_or_hub(e4.body.change[16:])
    hub = st3.hubs[0]
    out = []
    hubrec = hub.clone(peer_id=new.peer_id, ed=new.ed, mldsa=new.mldsa)
    changes = [(1, old_pid + hubrec.encode()), (2, hub.peer_id + new.encode()), (3, e4.body.change[:-1])]
    for n, ch in changes:
        se = B.ordinary(st3, e3_id, 4, 0x04, ch, ["tokA", "tokB"], state_hash=st3.hash())
        vd, why = _verdict_at(B, st3, e3_id, 3, se.encode())
        out.append(dict(n=n, change_length="16 + %d" % (len(ch) - 16), bytes=H(se.encode()), verdict=vd, why=why))
    return out


def _pass_bytes(B, targets, approvers=("tokA", "tokB")):
    g, w = B.g, B.w
    b = g.cases["cv7"]["build"][0]
    from .tier1 import rep
    st8 = g.state_at("e8")
    u = (bytes([0x12, 1]) + B.nid + rep(b["pass_id"]) + le(b["epoch"], 8) + g.id_of("e8") + w.pid("dev_alpha")
         + le(b["dur"], 4) + bytes([len(targets)]) + b"".join(targets) + g.hb1)
    d = O.token_digest(b"k5r pass", u)
    apps = sorted((st8.key_index(w.tokens[t].record), w.tokens[t].sign_digest(d)) for t in approvers)
    return u + b"".join(bytes([i]) + sg for i, sg in apps)


def _charlie_at_e8(B):
    """Charlie's machine at e8 (CV7's world): its lease for alpha has run out, so only a pass lets
    them move data."""
    from .machine import Machine
    g = B.g
    chain = [(E.entry_id(g.e0.body.encode()), 0, bytes(32))]
    for i in range(1, 9):
        se = g.chain["e%d" % i][0]
        chain.append((g.id_of("e%d" % i), se.body.epoch, se.body.prev))
    log = []
    m = Machine("charlie", B.nid, chain, g.state_at("e8"), g.state0, 1000, {}, log)
    m.my_pid = B.w.pid("dev_charlie2")
    return m, log


def neg_cn108(B):
    w = B.w
    c2 = w.pid("dev_charlie2")
    st8 = B.g.state_at("e8")
    sig = next(m.peer_id for m in st8.members if m.name == encode_name("signer"))
    out = []
    good = _pass_bytes(B, [c2])
    m, log = _charlie_at_e8(B)
    m.give_pass(good, w.pid("dev_alpha"), "p1")
    assert log[-1].startswith("> PASSED"), log
    for n, targets in ((1, [c2, c2]), (2, sorted([c2, sig], reverse=True))):
        b = _pass_bytes(B, targets)
        m, log = _charlie_at_e8(B)
        m.give_pass(b, w.pid("dev_alpha"), "p")
        pass_id = b[34:42]
        out.append(dict(n=n, targets=[H(t) for t in targets], bytes=H(b), length=len(b),
                        verdict="refused" if log[-1].startswith("> REFUSE") else log[-1],
                        why=m.why[-1][2] if m.why else log[-1], pass_id_saved=pass_id in m.pass_seen,
                        passes_held=len(m.passes),
                        control="p1 rebuilt the same way (one target) is PASSED by the same machine"))
    return out


def neg_cn109(B):
    rec = B.lw.member_record("delta", "kd").clone(counter=1)
    st = B.st1.copy()
    st.members.append(rec)
    st.normalise()
    from .state import check_well_formed
    check_well_formed(st)
    se = B.ordinary(B.st1, B.e1_id, 2, 0x01, rec.encode(), ["tokA", "tokB"], state_hash=st.hash())
    vd, why = B.verdict(se.encode())
    return [dict(n=1, record=H(rec.encode()), state_hash=H(st.hash()), bytes=H(se.encode()), verdict=vd, why=why)]


def neg_cn110(B):
    from ..primitives import KEM_keygen
    from ..primitives.curve25519 import public_key as x25519_public
    g = B.g
    st, head, ep = g.state_at("e8"), g.id_of("e8"), 8
    hub = st.hubs[0]
    made = []
    for name, byte, ctr in (("h1", 0xD1, 1), ("h2", 0xD2, 2)):
        ek, _ = KEM_keygen(rep(byte, 64))
        ch = hub.peer_id + le(ctr, 8) + x25519_public(rep(byte, 32)) + ek + bytes([hub.suites])
        new = apply_change(st, 0x03, ch)
        body = E.Body(B.nid, ep + 1, head, 0x03, ch, new.hash())
        se, _ = sign_entry(B.w, st, body, [], device="dev_hub")
        E.accept_ordinary(st, head, ep, B.nid, se)
        made.append(dict(name=name, bytes=H(se.encode()), entry_id=H(E.entry_id(body.encode()))))
        st, head, ep = new, E.entry_id(body.encode()), ep + 1
    hub = st.hubs[0]
    assert hub.counter == 2
    out = []
    for n, ctr in ((1, 1), (2, 0), (3, 3), (4, 2)):
        rec = hub.clone(port4=hub.port4 + 1, counter=ctr)
        after = st.copy()
        after.hubs = [rec]
        se = B.ordinary(st, head, ep + 1, 0x05, rec.encode(), ["tokA", "tokB"], state_hash=after.hash())
        vd, why = _verdict_at(B, st, head, ep, se.encode())
        r = dict(n=n, counter=ctr, port4=rec.port4, bytes=H(se.encode()), verdict=vd, why=why)
        if n == 1:
            r["world"] = made
        if vd == "accepted":
            res = E.accept_ordinary(st, head, ep, B.nid, E.SignedEntry.decode(se.encode()))
            r["after"] = dict(port4=res.hubs[0].port4, counter=res.hubs[0].counter)
        out.append(r)
    return out


def main(cases_dir, out_dir):
    g = Gen(cases_dir)
    out = g.run()
    B = Base(g)
    runs = OrderedDict([("neg-cn1", neg_cn1), ("neg-cn4", neg_cn4), ("neg-cn8", neg_cn8),
                        ("neg-cn31", neg_cn31), ("neg-cn32", neg_cn32), ("neg-cn58", neg_cn58),
                        ("neg-cn64", neg_cn64), ("neg-cn75", neg_cn75), ("neg-cn98", neg_cn98),
                        ("neg-cn104", neg_cn104), ("neg-cn105", neg_cn105), ("neg-cn106", neg_cn106),
                        ("neg-cn107", neg_cn107), ("neg-cn108", neg_cn108), ("neg-cn109", neg_cn109),
                        ("neg-cn110", neg_cn110)])
    os.makedirs(out_dir, exist_ok=True)
    summary = OrderedDict()
    for name, fn in runs.items():
        with open(os.path.join(cases_dir, "tier1", name + ".json")) as f:
            case = json.load(f)
        res = fn(B)
        rec = OrderedDict([("case", case["id"]), ("spec", case.get("spec")), ("what", case.get("what")),
                           ("provisional", {k: v for k, v in PROVISIONAL.items() if k.split()[0] == name}),
                           ("variants", [OrderedDict([("expect", next((v["expect"] for v in case["variants"]
                                                                       if str(v["n"]) == str(r["n"]).split()[0]), None))]
                                                     + list(r.items())) for r in res])])
        with open(os.path.join(out_dir, name + ".json"), "w") as f:
            json.dump(rec, f, indent=1)
            f.write("\n")
        summary[name] = [(r["n"], r.get("verdict") or r.get("result") or r.get("results") or r.get("branch_results"))
                         for r in res]
    return summary
