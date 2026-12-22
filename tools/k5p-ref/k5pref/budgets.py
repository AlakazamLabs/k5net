"""Token buckets, the source budget's levels, the principal budgets and the
duplicate filter of §4.6."""

from collections import OrderedDict

from .wire import is_v4

TABLE_MAX = 65536
VERIFIED_MAX = 4096
VERIFIED_PER_PRINCIPAL = 8
PRINCIPAL_DEPTH, PRINCIPAL_RATE = 5, 5
FILTER_SECONDS = 240
FILTER_PER_PRINCIPAL = 64
FILTER_MAX_DRAFT26 = 65536    # removed by draft 27; kept only for N9k's counterfactual
ANSWERS_FIRST = 8
ANSWERS_OTHER = 8


class Bucket:
    def __init__(self, depth, rate, now):
        self.depth = depth
        self.rate = rate
        self.tokens = float(depth)
        self.last = now

    def refill(self, now):
        if now > self.last:
            self.tokens = min(self.depth, self.tokens + (now - self.last) * self.rate)
            self.last = now

    def full(self):
        return self.tokens >= self.depth


def source_levels(addr16, load_rate):
    """§4.6, top down: (key, depth, refill a second)."""
    if is_v4(addr16):
        a = addr16[12:]
        return [(("all",), load_rate, load_rate),
                (("v4/24", a[:3]), 80, 40),
                (("v4/32", a), 20, 10)]
    return [(("all",), load_rate, load_rate),
            (("v6/32", addr16[:4]), 320, 160),
            (("v6/48", addr16[:6]), 80, 40),
            (("v6/64", addr16[:8]), 20, 10)]


class SourceBudget:
    """One table per level, at most 65,536 buckets each. A full bucket is
    forgotten; levels are checked top down; take one from each or none."""

    def __init__(self, load_rate):
        self.load_rate = load_rate
        self.tables = {}   # level name -> {key: Bucket}

    def _table(self, key):
        return self.tables.setdefault(key[0], {})

    def peek(self, key):
        """The bucket for key, refilled, or None if it doesn't exist."""
        return self._table(key).get(key)

    def take(self, addr16, now):
        """True if a token was taken at every level; False (and nothing
        taken or created below a level that refused) otherwise."""
        plan = []
        for key, depth, rate in source_levels(addr16, self.load_rate):
            t = self._table(key)
            b = t.get(key)
            if b is not None:
                b.refill(now)
                if b.full():
                    del t[key]     # a full bucket is forgotten
                    b = None
            new = b is None
            if new:
                if len(t) >= TABLE_MAX and not self._has_full(t, now):
                    return False   # every bucket in the table is partly drained
                b = Bucket(depth, rate, now)
            if b.tokens < 1:
                return False
            plan.append((t, key, b, new))
        # Every level paid: only now are new buckets created.
        for t, key, b, new in plan:
            if new:
                if len(t) >= TABLE_MAX:
                    self._evict_full(t, now)
                t[key] = b
            b.tokens -= 1
        return True

    def _has_full(self, t, now):
        for b in t.values():
            b.refill(now)
            if b.full():
                return True
        return False

    def _evict_full(self, t, now):
        for k in list(t):
            b = t[k]
            b.refill(now)
            if b.full():
                del t[k]
                return True
        return False

    def tokens(self, key, now):
        b = self._table(key).get(key)
        if b is None:
            return None
        b.refill(now)
        return b.tokens


class PrincipalBudgets:
    """§4.6: unverified (principal) and verified ((principal, source IP))."""

    def __init__(self):
        self.unverified = {}
        self.verified = OrderedDict()

    def take_unverified(self, principal, now):
        b = self.unverified.get(principal)
        if b is None:
            b = self.unverified[principal] = Bucket(PRINCIPAL_DEPTH, PRINCIPAL_RATE, now)
        b.refill(now)
        if b.tokens < 1:
            return False
        b.tokens -= 1
        return True

    def take_verified(self, principal, addr16, now):
        # K5P §4.6 (draft 46): keyed by the address at the source budget's lowest level: an IPv4 address, or the
        # /64 of an IPv6 one (for a relayed name, its first 8 bytes: the pair, relay §5)
        k = (principal, addr16 if is_v4(addr16) else addr16[:8])
        b = self.verified.get(k)
        if b is None:
            mine = [x for x in self.verified if x[0] == principal]
            if len(mine) >= VERIFIED_PER_PRINCIPAL:
                del self.verified[mine[0]]
            elif len(self.verified) >= VERIFIED_MAX:
                self.verified.popitem(last=False)
            b = self.verified[k] = Bucket(PRINCIPAL_DEPTH, PRINCIPAL_RATE, now)
        self.verified.move_to_end(k)
        b.refill(now)
        if b.tokens < 1:
            return False
        b.tokens -= 1
        return True


class FilterEntry:
    def __init__(self, d, principal, first_src, now):
        self.d = d
        self.principal = principal
        self.first_src = first_src
        self.count_first = 1
        self.count_other = 0
        self.time = now


class DuplicateFilter:
    """§4.6 (draft 27): keyed by E_i; one fixed first source; two counts of 8.
    At most 64 entries per principal, the oldest of THAT principal evicted for its
    65th; no limit in all. `global_cap` exists only so a vector can show what the
    draft-26 rule (65,536 in all, oldest of anyone first) would have done."""

    def __init__(self, global_cap=None):
        self.entries = OrderedDict()          # E_i -> entry, oldest first
        self.by_principal = {}                # principal -> OrderedDict of E_i, oldest first
        self.global_cap = global_cap

    def _remove(self, E_i):
        e = self.entries.pop(E_i)
        q = self.by_principal.get(e.principal)
        if q is not None:
            q.pop(E_i, None)
            if not q:
                del self.by_principal[e.principal]
        return e

    def _expire(self, now):
        while self.entries:
            k, e = next(iter(self.entries.items()))
            if now - e.time >= FILTER_SECONDS:
                self._remove(k)
            else:
                break

    def get(self, E_i, now):
        self._expire(now)
        return self.entries.get(E_i)

    def answers_left(self, entry, src):
        if src == entry.first_src:
            return entry.count_first < ANSWERS_FIRST
        return entry.count_other < ANSWERS_OTHER

    def count(self, entry, src):
        if src == entry.first_src:
            entry.count_first += 1
        else:
            entry.count_other += 1

    def enter(self, E_i, d, principal, src, now):
        self._expire(now)
        mine = self.by_principal.setdefault(principal, OrderedDict())
        if len(mine) >= FILTER_PER_PRINCIPAL:
            self._remove(next(iter(mine)))        # the oldest of THAT principal
        if self.global_cap is not None and len(self.entries) >= self.global_cap:
            self._remove(next(iter(self.entries)))   # draft 26 only: the oldest of anyone
        self.entries[E_i] = FilterEntry(d, principal, src, now)
        self.by_principal.setdefault(principal, OrderedDict())[E_i] = True
