"""Control §3: the roster state, its one encoding, its well-formedness and
the changes of §2.3 applied to it."""

import copy
import ipaddress

from ..handshake import peer_id as derive_peer_id
from ..primitives import ed25519, p256
from ..primitives.kdf import HASH
from ..primitives.mlkem import ek_check

MEMBER_LEN = 3279
HUB_LEN = 16 + 32 + 1952 + 32 + 1184 + 8 + 1 + 4 + 2 + 16 + 2     # 3249
RULE_LEN = 39
POLICY_LEN = 48
MAX_MEMBERS, MAX_HUBS, MAX_RULES, MAX_REMOVED = 4096, 8, 1024, 65535
HOLD_MIN, HOLD_MAX = 86400, 2592000
LEASE_MIN, LEASE_MAX = 60, 604800
ROLE_ADMIN, ROLE_SIGNER = 1, 5


class Malformed(Exception):
    """A byte string or a state that §0/§3 says MUST be rejected."""


class Rejected(Exception):
    """An entry that breaks a rule of §2.3/§2.4/§3 when applied."""


def le(n, size):
    return n.to_bytes(size, "little")


class Reader:
    def __init__(self, b):
        self.b, self.o = b, 0

    def take(self, n):
        if self.o + n > len(self.b):
            raise Malformed("truncated")
        out = self.b[self.o:self.o + n]
        self.o += n
        return out

    def u(self, n):
        return int.from_bytes(self.take(n), "little")

    def end(self):
        if self.o != len(self.b):
            raise Malformed("trailing bytes")


# --- records ---------------------------------------------------------------

def encode_name(name):
    raw = name.encode("ascii")
    if not 1 <= len(raw) <= 32:
        raise ValueError("name length")
    return raw + bytes(32 - len(raw))


def name_ok(b):
    raw = b.rstrip(b"\x00")
    if not raw or b"\x00" in raw:
        return False
    return all(c in b"abcdefghijklmnopqrstuvwxyz0123456789-" for c in raw)


class Member:
    FIELDS = ("peer_id", "name", "role", "flags", "v4", "v6", "ed", "mldsa", "S", "ekS", "counter", "suites")

    def __init__(self, **kw):
        for f in self.FIELDS:
            setattr(self, f, kw[f])

    def encode(self):
        return (self.peer_id + self.name + bytes([self.role, self.flags]) + self.v4 + self.v6
                + self.ed + self.mldsa + self.S + self.ekS + le(self.counter, 8) + bytes([self.suites]))

    @classmethod
    def decode(cls, b):
        if len(b) != MEMBER_LEN:
            raise Malformed("member record length")
        r = Reader(b)
        m = cls(peer_id=r.take(16), name=r.take(32), role=r.u(1), flags=r.u(1), v4=r.take(4),
                v6=r.take(16), ed=r.take(32), mldsa=r.take(1952), S=r.take(32), ekS=r.take(1184),
                counter=r.u(8), suites=r.u(1))
        r.end()
        return m

    def clone(self, **kw):
        c = copy.copy(self)
        for k, v in kw.items():
            setattr(c, k, v)
        return c


class Hub:
    FIELDS = ("peer_id", "ed", "mldsa", "S", "ekS", "counter", "suites", "addr4", "port4", "addr6", "port6")

    def __init__(self, **kw):
        for f in self.FIELDS:
            setattr(self, f, kw[f])

    def encode(self):
        return (self.peer_id + self.ed + self.mldsa + self.S + self.ekS + le(self.counter, 8)
                + bytes([self.suites]) + self.addr4 + le(self.port4, 2) + self.addr6 + le(self.port6, 2))

    @classmethod
    def decode(cls, b):
        if len(b) != HUB_LEN:
            raise Malformed("hub record length")
        r = Reader(b)
        h = cls(peer_id=r.take(16), ed=r.take(32), mldsa=r.take(1952), S=r.take(32), ekS=r.take(1184),
                counter=r.u(8), suites=r.u(1), addr4=r.take(4), port4=r.u(2), addr6=r.take(16), port6=r.u(2))
        r.end()
        return h

    def clone(self, **kw):
        c = copy.copy(self)
        for k, v in kw.items():
            setattr(c, k, v)
        return c


class Rule:
    def __init__(self, from_kind, from_, to_kind, to, proto, port_lo, port_hi):
        self.from_kind, self.from_, self.to_kind, self.to = from_kind, from_, to_kind, to
        self.proto, self.port_lo, self.port_hi = proto, port_lo, port_hi

    def encode(self):
        return (bytes([self.from_kind]) + self.from_ + bytes([self.to_kind]) + self.to
                + bytes([self.proto]) + le(self.port_lo, 2) + le(self.port_hi, 2))

    @classmethod
    def decode(cls, b):
        r = Reader(b)
        x = cls(r.u(1), r.take(16), r.u(1), r.take(16), r.u(1), r.u(2), r.u(2))
        r.end()
        return x

    def well_formed(self):
        for kind, v in ((self.from_kind, self.from_), (self.to_kind, self.to)):
            if kind == 0 and v != bytes(16):
                return False
            if kind == 1 and not (1 <= v[0] <= 4 and v[1:] == bytes(15)):
                return False
            if kind not in (0, 1, 2):
                return False
        if self.proto not in (0, 1, 6, 17) or self.port_lo > self.port_hi:
            return False
        if self.proto == 1 and (self.port_lo, self.port_hi) != (0, 0):
            return False
        return True


def encode_rules(rules):
    return le(len(rules), 2) + b"".join(x.encode() for x in rules)


def decode_rules(b):
    r = Reader(b)
    n = r.u(2)
    if n > MAX_RULES:
        raise Malformed("too many rules")
    rules = [Rule.decode(r.take(RULE_LEN)) for _ in range(n)]
    r.end()
    return rules


def encode_leases(leases):
    assert len(leases) == 6
    return b"".join(le(x, 4) for x in leases)


def decode_leases(b):
    r = Reader(b)
    out = [r.u(4) for _ in range(6)]
    r.end()
    return out


# --- the state -------------------------------------------------------------

class State:
    def __init__(self, **kw):
        self.v4_net = kw["v4_net"]            # 4 bytes
        self.v4_len = kw["v4_len"]
        self.v6_prefix = kw["v6_prefix"]      # 6 bytes
        self.admin = list(kw["admin"])        # 34-byte key records
        self.routine_need = kw["routine_need"]
        self.remove_need = kw["remove_need"]
        self.hold_one = kw["hold_one"]
        self.hold_with_recovery = kw["hold_with_recovery"]
        self.hold_recovery_alone = kw["hold_recovery_alone"]
        self.policy_reserved = kw.get("policy_reserved", (bytes(2), bytes(32)))
        self.header_reserved = kw.get("header_reserved", bytes(2))
        self.signer_gen = kw["signer_gen"]
        self.active = kw["active"]            # 1984 bytes: ed ‖ mldsa
        self.standby_present = kw.get("standby_present", 1)
        self.standby = kw["standby"]
        self.members = list(kw["members"])
        self.hubs = list(kw["hubs"])
        self.leases = list(kw["leases"])
        self.removed = list(kw["removed"])
        self.lifted = list(kw["lifted"])
        self.rules = list(kw["rules"])

    def copy(self):
        s = copy.copy(self)
        s.admin = list(self.admin)
        s.members = [m.clone() for m in self.members]
        s.hubs = [h.clone() for h in self.hubs]
        s.leases = list(self.leases)
        s.removed = list(self.removed)
        s.lifted = list(self.lifted)
        s.rules = list(self.rules)
        return s

    def normalise(self):
        """Put every list in its §3 order (a builder's convenience; a decoder
        checks the order instead)."""
        self.admin.sort()
        self.members.sort(key=lambda m: m.peer_id)
        self.hubs.sort(key=lambda h: h.peer_id)
        self.removed.sort()
        self.lifted.sort()
        return self

    # §3.1 .. §3.6, each block
    def header(self):
        return bytes([0x20, 1]) + self.v4_net + bytes([self.v4_len]) + self.v6_prefix + self.header_reserved

    def policy(self):
        r1, r2 = self.policy_reserved
        return (bytes([self.routine_need, self.remove_need]) + r1 + le(self.hold_one, 4)
                + le(self.hold_with_recovery, 4) + le(self.hold_recovery_alone, 4) + r2)

    def authority(self):
        return (bytes([len(self.admin)]) + b"".join(self.admin) + self.policy()
                + le(self.signer_gen, 4) + self.active + bytes([self.standby_present]) + self.standby)

    def members_block(self):
        return le(len(self.members), 2) + b"".join(m.encode() for m in self.members)

    def hubs_block(self):
        return bytes([len(self.hubs)]) + b"".join(h.encode() for h in self.hubs)

    def removed_block(self):
        return le(len(self.removed), 2) + b"".join(self.removed)

    def lifted_block(self):
        return le(len(self.lifted), 2) + b"".join(self.lifted)

    def blocks(self):
        return [("header", self.header()), ("authority", self.authority()),
                ("members", self.members_block()), ("hubs", self.hubs_block()),
                ("leases", encode_leases(self.leases)), ("removed", self.removed_block()),
                ("lifted", self.lifted_block()), ("policy", encode_rules(self.rules))]

    def encode(self):
        return b"".join(b for _, b in self.blocks())

    def hash(self):
        """§3.7."""
        return HASH(b"k5r state", self.encode())

    # lookups
    def member(self, pid):
        return next((m for m in self.members if m.peer_id == pid), None)

    def hub(self, pid):
        return next((h for h in self.hubs if h.peer_id == pid), None)

    def machine(self, pid):
        return self.member(pid) or self.hub(pid)

    def key_index(self, record):
        return self.admin.index(record)

    def tokens(self):
        return [k for k in self.admin if k[0] in (1, 2)]

    def recovery(self):
        r = [k for k in self.admin if k[0] == 3]
        return r[0] if r else None


def decode_state(b):
    r = Reader(b)
    if r.take(2) != bytes([0x20, 1]):
        raise Malformed("state type or version")
    kw = dict(v4_net=r.take(4), v4_len=r.u(1), v6_prefix=r.take(6), header_reserved=r.take(2))
    n_admin = r.u(1)
    if not 2 <= n_admin <= 6:
        raise Malformed("n_admin")
    kw["admin"] = [r.take(34) for _ in range(n_admin)]
    kw["routine_need"], kw["remove_need"] = r.u(1), r.u(1)
    res1 = r.take(2)
    kw["hold_one"], kw["hold_with_recovery"], kw["hold_recovery_alone"] = r.u(4), r.u(4), r.u(4)
    kw["policy_reserved"] = (res1, r.take(32))
    kw["signer_gen"] = r.u(4)
    kw["active"] = r.take(1984)
    kw["standby_present"] = r.u(1)
    kw["standby"] = r.take(1984)
    n = r.u(2)
    if n > MAX_MEMBERS:
        raise Malformed("too many members")
    kw["members"] = [Member.decode(r.take(MEMBER_LEN)) for _ in range(n)]
    n = r.u(1)
    if n > MAX_HUBS:
        raise Malformed("too many hubs")
    kw["hubs"] = [Hub.decode(r.take(HUB_LEN)) for _ in range(n)]
    kw["leases"] = [r.u(4) for _ in range(6)]
    n = r.u(2)
    kw["removed"] = [r.take(16) for _ in range(n)]
    n = r.u(2)
    kw["lifted"] = [r.take(8) for _ in range(n)]
    n = r.u(2)
    if n > MAX_RULES:
        raise Malformed("too many rules")
    kw["rules"] = [Rule.decode(r.take(RULE_LEN)) for _ in range(n)]
    r.end()
    s = State(**kw)
    check_well_formed(s)
    return s


def _strictly_ascending(xs):
    return all(a < b for a, b in zip(xs, xs[1:]))


def _key_record_ok(rec):
    alg, k = rec[0], rec[1:]
    if alg in (1, 3):
        return len(k) == 33 and k[32] == 0
    if alg == 2:
        return p256.decompress(k) is not None
    return False                     # alg 4 and every other value


def check_well_formed(s):
    """Every rule of §3 that makes a state malformed. Raises Malformed."""
    def bad(why):
        raise Malformed(why)

    if s.header_reserved != bytes(2):
        bad("header reserved")
    if not 0 <= s.v4_len <= 32:
        bad("v4_len")
    try:
        net4 = ipaddress.ip_network((bytes(s.v4_net), s.v4_len))   # strict: host bits zero (draft 38)
    except ValueError:
        bad("v4_net has a bit set below v4_len")
    net6 = ipaddress.ip_network((s.v6_prefix + bytes(10), 48))
    # §3.2 authority
    if not 2 <= len(s.admin) <= 6:
        bad("n_admin")
    if not _strictly_ascending(s.admin):
        bad("admin list not in ascending order, or a repeat")
    if not all(_key_record_ok(k) for k in s.admin):
        bad("a key record with alg 4, an unknown alg or a bad key")
    if len(s.tokens()) < 2:
        bad("fewer than two tokens")
    if sum(1 for k in s.admin if k[0] == 3) > 1:
        bad("two recovery keys")
    if s.routine_need not in (1, 2) or s.remove_need not in (1, 2):
        bad("routine_need or remove_need")
    if s.policy_reserved != (bytes(2), bytes(32)):
        bad("policy reserved bytes")
    for h in (s.hold_one, s.hold_with_recovery, s.hold_recovery_alone):
        if h != 0 and not HOLD_MIN <= h <= HOLD_MAX:
            bad("a hold out of range")
    if s.recovery() is None and (s.hold_with_recovery or s.hold_recovery_alone):
        bad("a recovery hold without a recovery key")
    if len(s.tokens()) < 3 and not (s.hold_one or s.hold_with_recovery or s.hold_recovery_alone):
        bad("fewer than three tokens and no held form")
    if s.standby_present != 1 or s.standby == s.active:
        bad("no standby, or the standby is the active key")
    # §3.3 members
    if len(s.members) > MAX_MEMBERS or len(s.hubs) > MAX_HUBS:
        bad("too many members or hubs")
    if not _strictly_ascending([m.peer_id for m in s.members]):
        bad("members out of order")
    if not _strictly_ascending([h.peer_id for h in s.hubs]):
        bad("hubs out of order")
    v4s, v6_64s, names = set(), set(), set()
    for m in s.members:
        if m.peer_id != derive_peer_id(m.ed, m.mldsa):
            bad("a member's peer_id doesn't match its device keys")
        if m.name == bytes(32):
            bad("a member's name is empty (at least one character, draft 38)")
        if not name_ok(m.name) or not 1 <= m.role <= 5 or m.flags & 1:
            bad("a member's name, role or flags")
        if m.suites not in (1, 2, 3):
            bad("a member's suites is not 1, 2 or 3")
        a4 = ipaddress.ip_address(bytes(m.v4))
        if a4 not in net4 or a4 in (net4.network_address, net4.broadcast_address):
            bad("a member's v4 outside v4_net, or its network or broadcast address")
        a6 = ipaddress.ip_address(bytes(m.v6))
        if a6 not in net6 or m.v6[8:] == bytes(8):
            bad("a member's v6 outside the prefix, or a zero interface id")
        if m.v4 in v4s or m.v6[:8] in v6_64s or m.name in names:
            bad("two members share a v4, a /64 or a name")
        v4s.add(m.v4)
        v6_64s.add(m.v6[:8])
        names.add(m.name)
    for h in s.hubs:
        if h.peer_id != derive_peer_id(h.ed, h.mldsa):
            bad("a hub's peer_id doesn't match its device keys")
        if h.suites not in (1, 2, 3):
            bad("a hub's suites is not 1, 2 or 3")
    # §1 (draft 30): every Ed25519 public key a state lists is canonical and not of small order
    eds = [k[1:33] for k in s.admin if k[0] in (1, 3)] + [s.active[:32], s.standby[:32]]
    eds += [x.ed for x in s.members + s.hubs]
    for k in eds:
        P = ed25519.decode_point(k)
        if P is None or ed25519.encode_point(P) != k or ed25519.is_small_order(P):
            bad("an Ed25519 public key that is not canonical, or is of small order")
    # §3.4 keys are never shared
    recs = s.members + s.hubs
    for attr in ("S", "ekS", "ed", "mldsa"):
        vals = [getattr(x, attr) for x in recs]
        if len(set(vals)) != len(vals):
            bad("two records share %s" % attr)
    # §3.5
    if not all(LEASE_MIN <= x <= LEASE_MAX for x in s.leases):
        bad("a lease out of range")
    # §3.6
    if len(s.removed) > MAX_REMOVED or not _strictly_ascending(s.removed):
        bad("removed list too long or out of order")
    if not _strictly_ascending(s.lifted) or len(s.lifted) > 65535:
        bad("lifted list out of order")
    ids = [x.peer_id for x in recs] + s.removed
    if len(set(ids)) != len(ids):
        bad("a peer_id in more than one of members, hubs, removed")
    if not all(x.well_formed() for x in s.rules):
        bad("a rule that isn't well formed")
    return s


# --- changes (§2.3), applied to the state at the parent --------------------

def binding_counter_ok(current, counter):
    """§2.4 step 4: a binding's counter is exactly the record's current counter + 1."""
    return counter == current + 1


def decode_member_or_hub(b):
    if len(b) == MEMBER_LEN:
        return Member.decode(b)
    if len(b) == HUB_LEN:
        return Hub.decode(b)
    raise Malformed("record length")


def target_of(change_type, change):
    """The peer_id an entry acts on, for §2.3's 'if the target is ...'."""
    if change_type in (0x02, 0x03, 0x04):
        return change[:16]
    return None


def apply_change(state, change_type, change):
    """The state after the change (a new object), or Rejected / Malformed.
    The result is checked for well-formedness here (§2.4 step 3)."""
    s = state.copy()
    if change_type == 0x01:
        m = Member.decode(change)
        if m.peer_id in s.removed or s.machine(m.peer_id):
            raise Rejected("a removed or reused peer_id")
        if m.counter != 0:
            raise Rejected("an added member's counter is not 0")
        s.members.append(m)
    elif change_type == 0x02:
        if len(change) != 16:
            raise Malformed("0x02 length")
        pid = change
        if s.member(pid):
            s.members = [m for m in s.members if m.peer_id != pid]
        elif s.hub(pid):
            s.hubs = [h for h in s.hubs if h.peer_id != pid]
        else:
            raise Rejected("no such member or hub")
        if len(s.removed) >= MAX_REMOVED:
            raise Rejected("the removed list is full")
        s.removed.append(pid)
    elif change_type == 0x03:
        r = Reader(change)
        pid, counter, S, ekS, suites = r.take(16), r.u(8), r.take(32), r.take(1184), r.u(1)
        r.end()
        old = s.machine(pid)
        if old is None:
            raise Rejected("no such member or hub")
        if not binding_counter_ok(old.counter, counter):
            raise Rejected("binding counter is not the record's + 1")
        if not ek_check(ekS):
            raise Rejected("ekS fails its input check")
        new = old.clone(counter=counter, S=S, ekS=ekS, suites=suites)
        _replace(s, old, new)
    elif change_type == 0x04:
        old_pid, new = change[:16], decode_member_or_hub(change[16:])
        old = s.machine(old_pid)
        if old is None or type(old) is not type(new):
            raise Rejected("no such machine, or a record of the other kind")
        if new.peer_id in s.removed or s.machine(new.peer_id):
            raise Rejected("the new peer_id is removed or in use")
        keep = [f for f in old.FIELDS if f not in ("peer_id", "ed", "mldsa")]
        if any(getattr(old, f) != getattr(new, f) for f in keep):
            raise Rejected("0x04 changes more than the device key")
        if len(s.removed) >= MAX_REMOVED:
            raise Rejected("the removed list is full")
        _replace(s, old, new)
        s.removed.append(old_pid)
    elif change_type == 0x05:
        h = Hub.decode(change)
        old = s.hub(h.peer_id)
        if old is not None:
            if h.counter != old.counter:
                raise Rejected("a 0x05 on an existing hub carries counter %d, not its current %d" % (h.counter, old.counter))
            _replace(s, old, h)
        else:
            if h.peer_id in s.removed or s.member(h.peer_id):
                raise Rejected("a removed or reused peer_id")
            s.hubs.append(h)
    elif change_type == 0x06:
        s.rules = decode_rules(change)
    elif change_type == 0x07:
        s.leases = decode_leases(change)
    elif change_type == 0x08:
        r = Reader(change)
        n = r.u(1)
        if not 1 <= n <= 16:
            raise Malformed("0x08 count")
        ids = [r.take(8) for _ in range(n)]
        r.end()
        for i in ids:
            if i not in s.lifted:
                s.lifted.append(i)
    else:
        raise Rejected("change_type %#x is not an ordinary change" % change_type)
    s.normalise()
    check_well_formed(s)
    return s


def _replace(s, old, new):
    if isinstance(old, Member):
        s.members = [new if m is old else m for m in s.members]
    else:
        s.hubs = [new if h is old else h for h in s.hubs]


# Every state a case builder makes from the README is checked against all of §3; a state §3
# calls malformed is a README fault, recorded and reported, never hidden.
README_FAULTS = []


def check_readme_state(st, where):
    try:
        check_well_formed(st)
    except Malformed as e:
        README_FAULTS.append("%s: malformed by §3 (%s)" % (where, e))
    return st
