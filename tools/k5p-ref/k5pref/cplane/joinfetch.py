"""The joiner's fetch (control draft 83 and 84, §9.2 step 7 "The fetch.", L660) and record CN158.

The joiner asks GET_ENTRIES with want zero, from_epoch 0 and count 64. It takes an entry only when it is the next of its
chain (entry 0 first, then the entry whose prev is the last it has) and drops any other. It asks again, count 64, from the
epoch of the LAST entry it has (not one above: a re-root may stand at its parent's epoch):
- when 64 ENTRY or ENTRY_BIG frames have come since its last ask;
- when it has joined the parts of a large entry;
- when 5 seconds pass in which it took no entry.
The entry it has comes again, as ENTRY or as an ENTRY_BIG announcement, and is dropped: an announcement of an entry already
on its chain starts no fetch (draft 84). It stops asking when its add entry (the entry at the epoch J_DONE gave) is on its
chain, when the join stops, or when the join session ends.

Then step 7's checks (§9.2), with draft 82's rule: a re-root above the issuer's head stops the join. Then its first
heartbeat: one that came while it fetched is kept (the newest) and judged once it has the state (job 54).

Each trigger is a method of its own, so a test can put a mutation in place of each."""

import hashlib
import json
import os
from collections import OrderedDict

from . import entry as E
from . import objects as O
from .joinreroot import ASK_AGAIN
from .state import Malformed, Rejected, apply_change, encode_leases
from .tier1 import H, sign_entry
from .timecase import TimeMachine

COUNT = 64          # §9.2 step 7 (draft 83): count 64
IDLE_MS = 5000      # 5 seconds in which it took no entry
PART = O.PART_DATA


def get_entries_body(from_epoch, count=COUNT):
    return from_epoch.to_bytes(8, "little") + count.to_bytes(2, "little") + bytes(32)


class JoinerNode:
    """The joiner on its join session after J_DONE. `send(frame, what, body)` puts a frame on the join session; `clock()`
    gives the time in milliseconds (0 throughout where no time passes)."""

    def __init__(self, W, comp, log, send=None, clock=None, head=None, state0=None):
        self.W, self.comp, self.log = W, comp, log
        self.send = send
        self.clock = clock or (lambda: 0)
        self.head = W.head if head is None else head
        self.state0 = W.g.state0 if state0 is None else state0
        self.chain, self.ids = [], []           # [(name, SignedEntry)], their entry_ids
        self.state = self.base = None
        self.ever = set()
        self.reroots = []                       # chain positions of re-roots
        self.frames = 0                         # ENTRY and ENTRY_BIG frames since its last ask
        self.chain_at_ask = 0
        self.asks = 0
        self.last_take = self.last_ask = None
        self.add_epoch = None
        self.finished = False                   # its add entry is on its chain: it asks no more
        self.stopped = None                     # the join stopped, and why
        self.big = OrderedDict()                # entry_id -> {"name", "length", "data", "asked"}
        self.taken = {}                         # name -> times taken
        self.tm = None
        self.kept = None
        self.result = None

    def emit(self, *w):
        self.log.append("> " + " ".join(str(x) for x in w))

    # ---- asking
    def on_done(self, add_epoch):
        """J_DONE names the add's epoch; the fetch begins."""
        self.add_epoch = add_epoch
        self.ask()

    def ask_from(self):
        """From the epoch of the last entry it has (0 with none), not one above."""
        return self.chain[-1][1].body.epoch if self.chain else 0

    def ask(self):
        if self.finished or self.stopped:
            return
        self.asks += 1
        self.frames, self.chain_at_ask, self.last_ask = 0, len(self.chain), self.clock()
        f = self.ask_from()
        self.send("GET_ENTRIES", "from_epoch=%d count=%d want=0" % (f, COUNT), get_entries_body(f))

    def full(self):
        """64 ENTRY or ENTRY_BIG frames since its last ask."""
        return self.frames >= COUNT

    def after_frame(self):
        if not (self.finished or self.stopped) and self.full():
            self.ask()

    def idle_due(self):
        """The time at which 5 seconds will have passed with no entry taken (and none asked: the window starts again at an
        ask), or None if it is not asking."""
        if self.finished or self.stopped or self.last_ask is None:
            return None
        return max(x for x in (self.last_take, self.last_ask) if x is not None) + IDLE_MS

    def tick(self, now):
        d = self.idle_due()
        if d is not None and now >= d:
            self.emit("IDLE joiner", "(5 s with no entry taken)")
            self.ask()

    # ---- what comes
    def next_of_chain(self, se):
        if not self.chain:
            return se.body.change_type == E.BIRTH and se.body.prev == bytes(32)
        return se.body.prev == self.ids[-1]

    def on_entry(self, name, se):
        if self.finished or self.stopped:
            self.emit("DROP joiner", name, "(it asks no more)")
            return
        self.frames += 1
        if self.next_of_chain(se):
            self.take(name, se)
        else:
            self.emit("DROP joiner", name, "(not the next of its chain)")
        self.after_frame()

    def on_chain_announcement(self, eid):
        """Draft 84: an announcement of an entry already on its chain starts no fetch."""
        return eid in self.ids

    def on_big(self, name, eid, length):
        if self.finished or self.stopped:
            self.emit("DROP joiner", name, "(it asks no more)")
            return
        self.frames += 1
        if self.on_chain_announcement(eid):
            self.emit("DROP joiner", name, "(an announcement of an entry on its chain: no fetch)")
        elif eid in self.big:
            self.emit("DROP joiner", name, "(an announcement of an entry it is fetching: an announcer more)")
        else:
            self.big[eid] = {"name": name, "length": length, "data": b""}
            self.send("GET_PART", "%s offset=0" % name, (eid, 0))
        self.after_frame()

    def on_part(self, name, eid, offset, data):
        f = self.big.get(eid)
        if f is None or offset != len(f["data"]):
            self.emit("DROP joiner ENTRY_PART", name, offset, "(not asked)")
            return
        f["data"] += data
        if len(f["data"]) < f["length"]:
            self.send("GET_PART", "%s offset=%d" % (name, len(f["data"])), (eid, len(f["data"])))
            return
        del self.big[eid]
        se = E.SignedEntry.decode(f["data"])
        assert E.entry_id(se.body.encode()) == eid, "a large entry whose bytes don't hash to its entry_id"
        self.emit("JOINED joiner", name, "(%d bytes)" % f["length"])
        if self.finished or self.stopped:
            return
        if self.next_of_chain(se):
            self.take(name, se)
        else:
            self.emit("DROP joiner", name, "(not the next of its chain)")
        self.ask()                                             # it has joined a large entry's parts

    # ---- taking and step 7
    def take(self, name, se):
        nid = self.W.nid
        try:
            if not self.chain:
                st, _ = E.accept_birth(se, nid)                 # entry 0's id MUST be the join line's network_id
                self.state = self.base = st
                self.held_max = (0, E.entry_id(se.body.encode()))
            elif se.body.change_type == E.REROOT:
                rr, _form = E.accept_reroot(self.base, self.held_max, nid, se, ever_signers=self.ever)
                self.state = self.base = rr.state
                self.reroots.append(len(self.chain))
            else:
                prev = self.chain[-1][1]
                self.state = E.accept_ordinary(self.state, self.ids[-1], prev.body.epoch, nid, se)
        except (Rejected, Malformed) as e:
            self.stop_step = getattr(e, "step", None) if not self.chain else None   # control draft 101: entry 0's step
            self.stop("%s refused: %s" % (name, e))
            return
        eid = E.entry_id(se.body.encode())
        self.chain.append((name, se))
        self.ids.append(eid)
        self.held_max = (se.body.epoch, eid)
        self.ever |= {self.state.active, self.state.standby}
        self.last_take = self.clock()
        self.taken[name] = self.taken.get(name, 0) + 1
        self.emit("APPLY joiner", name)
        if self.add_epoch is not None and se.body.epoch == self.add_epoch:
            self.finished = True
            self.step7()

    def stop(self, why):
        self.stopped = why
        self.emit("STOP joiner", why)

    def step7(self):
        """§9.2 step 7's checks on the whole chain, and draft 82's: no re-root above the issuer's head."""
        W = self.W
        ids = self.ids
        res = OrderedDict([("entry 0's id is the join line's network_id", ids[0] == W.nid),
                           ("the hub is in the hub list with its S", any(h.S == W.hub_record.S for h in self.state.hubs)),
                           ("its own record is there exactly as completed",
                            any(m.encode() == self.comp.encode() for m in self.state.members)),
                           ("the chain contains head", self.head in ids)])
        if self.reroots:
            res["no re-root above head"] = self.head in ids and all(p <= ids.index(self.head) for p in self.reroots)
        self.result = res
        ok = all(res.values())
        if not ok:
            self.stop(ASK_AGAIN if res.get("no re-root above head") is False else
                      "step 7 fails: " + ", ".join(k for k, v in res.items() if not v))
            return False
        self.emit("STEP7 joiner passes")
        self.tm = TimeMachine(W.nid, ids, self.state, self.state0, True, 0, 0, [])
        self.tm.epochs = [se.body.epoch for _n, se in self.chain]
        if self.kept is not None:
            hb, self.kept = self.kept, None
            self.judge(hb)
        return True

    # ---- the first heartbeat (job 54)
    def on_heartbeat(self, hb, label):
        if self.tm is None:
            self.keep(hb, label)
        else:
            self.judge(hb, label)

    def keep(self, hb, label):
        """No state yet: the newest heartbeat is kept, to be judged with the state."""
        issued = int.from_bytes(hb[38:46], "little")
        if self.kept is None or issued > int.from_bytes(self.kept[0][38:46], "little"):
            self.kept = (hb, label)
        self.emit("HOLD joiner", label, "(no state yet: kept, judged once the log is applied)")

    def judge(self, hb, label=None):
        if isinstance(hb, tuple):
            hb, label = hb
        k0 = len(self.tm.log)
        self.tm.give_heartbeat(hb, label)
        self.log += [l.replace(" M ", " joiner ") for l in self.tm.log[k0:]]


# ---------------------------------------------------------------- a clocked site: a hub and a joiner

DELAY_MS = 10           # each frame is delivered 10 ms after it is sent, in the order sent
ENTRIES_PER_SECOND = 64  # §8.2: at most 64 entries a second per session
PARTS_PER_SECOND = 32    # §8.2: at most 32 parts a second per session


class Allowance:
    """§8.2 (control draft 87, L591), for one session and one kind (GET_ENTRIES or GET_PART): at most `per` items a
    second. An ask the second's allowance does not cover is not dropped: what the second allows goes at once, and the
    rest when the next second begins. One such ask is kept, the newest; an older one kept is dropped. A kept ask goes
    with its session. Seconds are those of the machine's clock (now // 1000)."""

    def __init__(self, per):
        self.per, self.second, self.used, self.kept, self.ended = per, None, 0, None, False

    def roll(self, now):
        s = now // 1000
        if s != self.second:
            self.second, self.used = s, 0

    def ask(self, now, label, items):
        """Returns (sent now, the label of a kept ask this one drops, or None)."""
        self.roll(now)
        k = min(self.per - self.used, len(items))
        self.used += k
        dropped = None
        if k < len(items):
            dropped = self.keep(label, items[k:])
        return items[:k], dropped

    def keep(self, label, rest):
        """One kept ask, the newest."""
        old = self.kept
        self.kept = (label, rest)
        return old[0] if old else None

    def release(self, now):
        """At the start of a second: the kept ask's rest, as far as the new second allows. Returns (label, items)."""
        self.roll(now)
        if self.kept is None:
            return None, []
        label, rest = self.kept
        k = min(self.per - self.used, len(rest))
        self.used += k
        self.kept = (label, rest[k:]) if k < len(rest) else None
        return label, rest[:k]

    def end(self):
        """The session ends: its kept ask goes with it."""
        self.ended = True
        self.kept = None


class ClockSite:
    def __init__(self):
        self.log, self.queue, self.n, self.now, self.seq = [], [], 0, 0, 0
        self.timers = []
        self.shown = None

    def at(self):
        if self.shown != self.now:
            self.log.append("AT %d" % self.now)
            self.shown = self.now

    def send(self, frm, to, frame, what, payload=None, lost=False):
        self.n += 1
        fid = "f%d" % self.n
        self.at()
        self.log.append("> SEND %s %s %s %s %s" % (fid, frm, to, frame, what))
        if lost:
            self.log.append("> LOST %s" % fid)
            return fid
        self.seq += 1
        self.queue.append((self.now + DELAY_MS, self.seq, fid, frm, to, frame, what, payload))
        self.queue.sort(key=lambda x: (x[0], x[1]))
        return fid

    def timer(self, t, fn):
        self.seq += 1
        self.timers.append((t, self.seq, fn))
        self.timers.sort(key=lambda x: (x[0], x[1]))

    def run(self, handler, joiner, until_ms):
        """In time order; at one time, a second's start first, then frames, then the joiner's 5 s."""
        fired = set()                                  # each idle deadline fires once (a joiner that does not ask stays)
        while True:
            nxt = self.queue[0][0] if self.queue else None
            tim = self.timers[0][0] if self.timers else None
            due = joiner.idle_due() if joiner is not None else None
            if due in fired:
                due = None
            first = min(x for x in (nxt, tim, due, until_ms + 1) if x is not None)
            if first > until_ms:
                break
            self.now = first
            if tim == first:
                _t, _s, fn = self.timers.pop(0)
                self.at()
                fn(self.now)
                continue
            if nxt == first:
                t, _s, fid, frm, to, frame, what, payload = self.queue.pop(0)
                self.at()
                self.log.append("DELIVER %s" % fid)
                self.current_fid = fid
                handler(frm, to, frame, what, payload)
                continue
            fired.add(due)
            self.at()
            joiner.tick(self.now)


class FetchHub:
    """The hub's side of the join session after J_DONE: it answers GET_ENTRIES (the next `count` entries on its chain
    whose epoch is from_epoch or higher, in chain order, §8.1) and GET_PART, within §8.2's allowance (draft 87)."""

    def __init__(self, site, chain, lose=()):
        self.site, self.chain = site, chain            # [(name, se bytes)]
        self.allow = {"GET_ENTRIES": Allowance(ENTRIES_PER_SECOND), "GET_PART": Allowance(PARTS_PER_SECOND)}
        self.lose = set(lose)                          # names of ENTRY frames lost the first time they are sent
        self.by_id = {E.entry_id(E.SignedEntry.decode(b).body.encode()): (n, b) for n, b in chain}
        self.timed = set()

    def _send_entry(self, name):
        b = dict(self.chain)[name]
        if len(b) > O.ENTRY_MAX:
            eid = E.entry_id(E.SignedEntry.decode(b).body.encode())
            self.site.send("hub", "joiner", "ENTRY_BIG", name, (eid, len(b)))
        else:
            lost = name in self.lose
            self.lose.discard(name)
            self.site.send("hub", "joiner", "ENTRY", name, b, lost=lost)

    def _send_part(self, item):
        eid, offset = item
        name, b = self.by_id[eid]
        self.site.send("hub", "joiner", "ENTRY_PART", "%s offset=%d" % (name, offset), (eid, offset, b[offset:offset + PART]))

    def _ask(self, kind, label, items, send):
        a = self.allow[kind]
        now_items, dropped = a.ask(self.site.now, label, items)
        if dropped is not None:
            self.site.log.append("> DROP hub %s %s (kept: a newer ask over the allowance replaces it)" % (kind, dropped))
        if a.kept is not None and a.kept[0] == label:
            self.site.log.append("> KEEP hub %s %s (%d over the second's allowance: at the next second)"
                                 % (kind, label, len(a.kept[1])))
            nxt = (self.site.now // 1000 + 1) * 1000
            if (kind, nxt) not in self.timed:
                self.timed.add((kind, nxt))
                self.site.timer(nxt, lambda now, k=kind, s=send: self._release(k, s, now))
        for x in now_items:
            send(x)

    def _release(self, kind, send, now):
        self.timed.discard((kind, now))
        a = self.allow[kind]
        label, items = a.release(now)
        if items:
            self.site.log.append("> RELEASE hub %s %s (%d, the next second)" % (kind, label, len(items)))
            for x in items:
                send(x)
        if a.kept is not None:
            nxt = (now // 1000 + 1) * 1000
            self.timed.add((kind, nxt))
            self.site.timer(nxt, lambda n, k=kind, s=send: self._release(k, s, n))

    def get_entries(self, fid, body):
        f, count = int.from_bytes(body[:8], "little"), int.from_bytes(body[8:10], "little")
        names = []
        for name, b in self.chain:
            if E.SignedEntry.decode(b).body.epoch >= f and len(names) < count:
                names.append(name)
        self._ask("GET_ENTRIES", fid, names, self._send_entry)

    def get_part(self, fid, eid, offset):
        self._ask("GET_PART", fid, [(eid, offset)], self._send_part)


# ---------------------------------------------------------------- CN158's log

def _grind_above(W, st, prev_se, state, approvers, time=1000):
    """A two-token re-root built on prev_se at prev_se's own epoch: its time is the first from `time` up that puts its
    entry_id above prev_se's (§4.3 step 1's order)."""
    prev_id = E.entry_id(prev_se.body.encode())
    while True:
        rr = E.Reroot(0, time, 0, state, [])
        body = E.Body(W.nid, prev_se.body.epoch, prev_id, E.REROOT, rr.encode(), state.hash())
        if E.entry_id(body.encode()) > prev_id:
            break
        time += 1
    se, _ = sign_entry(W.w, st, body, approvers)
    return E.SignedEntry.decode(se.encode()), time


def _lease(W, st, prev_se, value):
    l = list(st.leases)
    l[3] = value
    ch = encode_leases(l)
    new = apply_change(st, 0x07, ch)
    body = E.Body(W.nid, prev_se.body.epoch + 1, E.entry_id(prev_se.body.encode()), 0x07, ch, new.hash())
    se, _ = sign_entry(W.w, st, body, ["tokA", "tokB"][:st.routine_need])
    return E.SignedEntry.decode(se.encode()), new


BIG_NUMBERS = [i for i in range(4, 66) if i not in (17, 33)]
# CN39: 92 more members, a re-root over 300 KB; m82 and m98 are left out too (seeds 0xD2 and 0xE2 are a second hub's)
HUGE_NUMBERS = [i for i in range(4, 100) if i not in (17, 33, 82, 98)]
# m17's X25519 key (seed 0x91) and m33's ML-KEM key (seed 0xA1) are the joiner's: m64 and m65 in their places


def build_log(W, comp, big=False, numbers=None):
    """130 entries and the joiner's add: the tier 1 chain p0..p8 (e0..e8), lease changes p9..p63 (role 4's lease set to
    601, 602, ...), the re-root R at position 64 built on p63 AT p63's EPOCH (two tokens; its state p63's, with 60 more
    members if `big`), lease changes p65..p129 (p129 is the issuer's head), then the add on p129."""
    from .negbytes import _big_members
    g = W.g
    log = [("p0", g.e0)] + [("p%d" % i, g.chain["e%d" % i][0]) for i in range(1, 9)]
    st = g.chain["e8"][1]
    v = 600
    for i in range(9, 64):
        v += 1
        se, st = _lease(W, st, log[-1][1], v)
        log.append(("p%d" % i, se))
    rst = st.copy()
    if big:
        rst = _big_members(rst, numbers or BIG_NUMBERS)
    r, rtime = _grind_above(W, st, log[-1][1], rst, ["tokA", "tokB"])
    log.append(("R", r))
    st = rst
    for i in range(65, 130):
        v += 1
        se, st = _lease(W, st, log[-1][1], v)
        log.append(("p%d" % i, se))
    head = E.entry_id(log[-1][1].body.encode())
    new = apply_change(st, 0x01, comp.encode())
    body = E.Body(W.nid, log[-1][1].body.epoch + 1, head, 0x01, comp.encode(), new.hash())
    add, _ = sign_entry(W.w, st, body, ["tokA", "tokB"][:st.routine_need])
    log.append(("add", E.SignedEntry.decode(add.encode())))
    return log, head, rtime


# ---------------------------------------------------------------- a check of the fetch rules on a log, by itself

def check_fetch_log(log, epochs, add_name="add"):
    """Reads a record's log alone and checks draft 83/84's fetch at the joiner: each ask (after the first, from 0) is from
    the epoch of the last entry taken; an ask follows the 64th ENTRY/ENTRY_BIG frame since the last ask, a joined large
    entry, and 5 s with no entry taken; no ask after the add is taken; every entry taken once; no GET_PART for an entry
    on its chain. Returns a list of faults."""
    import re
    faults, sends, taken, last, frames, now = [], {}, [], None, 0, 0
    last_take = last_ask = None
    pending = None                                       # the reason an ask is due now
    for i, line in enumerate(log):
        m = re.match(r"AT (\d+)$", line)
        if m:
            if pending is not None:                      # an ask is made at once: before the clock moves on
                faults.append("an ask due (%s) at %d and not made before %s" % (pending, now, line))
                pending = None
            now = int(m.group(1))
            continue
        m = re.match(r"> SEND (f\d+) (\S+) (\S+) (\S+) (.*)", line)
        if m:
            fid, a, b, fr, what = m.groups()
            sends[fid] = (a, b, fr, what.split(" (at ")[0])
            if a == "joiner" and fr == "GET_ENTRIES":
                f = int(re.match(r"from_epoch=(\d+)", what).group(1))
                want = epochs[last] if last is not None else 0
                if f != want:
                    faults.append("%s asks from %d, not %d (the last entry's epoch)" % (fid, f, want))
                if add_name in taken:
                    faults.append("%s: an ask after the add is on its chain" % fid)
                if last_ask is not None and pending is None:
                    faults.append("%s: an ask with no reason" % fid)
                pending, frames, last_ask = None, 0, now
            if a == "joiner" and fr == "GET_PART" and what.split()[0] in taken:
                faults.append("%s: a fetch of %s, which is on its chain" % (fid, what.split()[0]))
            continue
        m = re.match(r"DELIVER (f\d+)", line)
        if m:
            if pending is not None:
                faults.append("%s due (%s) and not made before %s" % ("an ask", pending, line))
                pending = None
            if m.group(1) not in sends:
                faults.append("%s delivered and never sent" % m.group(1))
                continue
            a, b, fr, what = sends[m.group(1)]
            if b == "joiner" and fr in ("ENTRY", "ENTRY_BIG") and add_name not in taken:
                frames += 1
                if frames == 64:
                    pending = "64 frames"
            continue
        m = re.match(r"> APPLY joiner (\S+)", line)
        if m:
            n = m.group(1)
            if n in taken:
                faults.append("%s taken twice" % n)
            taken.append(n)
            last, last_take = n, now
            continue
        if line.startswith("> JOINED joiner") and add_name not in taken:
            pending = "a large entry joined"
            continue
        if line.startswith("> IDLE joiner"):
            if pending is not None:
                faults.append("an ask due (%s) and not made before the idle ask" % pending)
            q = max(x for x in (last_take, last_ask) if x is not None)
            if now - q != IDLE_MS:
                faults.append("an idle ask at %d, not 5 s after %d" % (now, q))
            pending = "5 s idle"
    if pending is not None:
        faults.append("an ask due (%s) at the end and not made" % pending)
    return faults


# ---------------------------------------------------------------- the records

def node_fetch(W, comp, big=False, lose=("p128",), until_ms=120000, numbers=None):
    huge = numbers is not None
    log, head, rtime = build_log(W, comp, big, numbers)
    names = [n for n, _ in log]
    add = log[-1][1]
    site = ClockSite()
    hub = FetchHub(site, [(n, se.encode()) for n, se in log], lose)
    joiner = JoinerNode(W, comp, site.log, send=lambda fr, what, body: site.send("joiner", "hub", fr, what, body),
                        clock=lambda: site.now, head=head)

    def handler(frm, to, frame, what, payload):
        if to == "hub" and frame == "GET_ENTRIES":
            hub.get_entries(site.current_fid, payload)
        elif to == "hub" and frame == "GET_PART":
            hub.get_part(site.current_fid, *payload)
        elif to == "joiner" and frame == "J_DONE":
            joiner.on_done(int.from_bytes(payload, "little"))
        elif to == "joiner" and frame == "ENTRY":
            joiner.on_entry(what, E.SignedEntry.decode(payload))
        elif to == "joiner" and frame == "ENTRY_BIG":
            joiner.on_big(what, *payload)
        elif to == "joiner" and frame == "ENTRY_PART":
            eid, off, data = payload
            joiner.on_part(what.split()[0], eid, off, data)

    site.log.append("JOIN joiner hub (the join session after J_DONE, K5P §4.9)")
    site.send("hub", "joiner", "J_DONE", "epoch=%d" % add.body.epoch, add.body.epoch.to_bytes(8, "little"))
    site.run(handler, joiner, until_ms)
    epochs = {n: se.body.epoch for n, se in log}
    faults = check_fetch_log(site.log, epochs)
    assert not faults, faults
    assert joiner.finished and joiner.result and all(joiner.result.values()), "the join completes"
    assert sorted(joiner.taken) == sorted(names) and set(joiner.taken.values()) == {1}, "every entry taken once"
    r = log[64][1]
    assert r.body.epoch == log[63][1].body.epoch and E.entry_id(r.body.encode()) > E.entry_id(log[63][1].body.encode())
    asks = [l for l in site.log if l.startswith("> SEND") and " joiner hub GET_ENTRIES " in l]
    if big:
        assert len(r.encode()) > O.ENTRY_MAX
        assert sum(1 for l in site.log if l.startswith("> SEND") and "ENTRY_BIG R" in l) >= 2, "R announced again"
        assert any(l.startswith("> JOINED joiner R ") for l in site.log), "R joined from its parts"
    if huge:
        assert len(r.encode()) >= 300 * 1024, "the re-root is over 300 KB"
        parts = [l for l in site.log if l.startswith("> SEND") and " hub joiner ENTRY_PART R " in l]
        assert len(parts) >= 2, "fetched in parts"
    return OrderedDict([
        ("record", "node-fetch-300k" if huge else "node-fetch-big" if big else "node-fetch"),
        ("rows", "CN39 (§9.2 step 7; §8.2 ENTRY_BIG and GET_PART on the join session): a 300 KB re-root" if huge else
                 "CN158 (§9.2 step 7, control drafts 83 and 84)" + (": the re-root made large" if big else "")),
        ("what", "a joiner's fetch on its join session after J_DONE. The hub's chain is 130 entries and the joiner's add "
                 "(p0 to p129, the issuer's head p129; R at position 64 is a two-token re-root built on p63 at p63's own "
                 "epoch, below the head; the add on p129). The joiner asks from epoch 0 with count 64, and again: after the "
                 "64th ENTRY or ENTRY_BIG frame since its last ask, after it has joined a large entry, and 5 s after it last "
                 "took an entry; each time from the epoch of the last entry it has. "
                 + ("R is over 300 KB (%d more members in its state, %d bytes): it comes as ENTRY_BIG on the join session "
                    "and is fetched there by GET_PART, in %d parts. " % (len(numbers or ()), len(log[64][1].encode()),
                                                                       -(-len(log[64][1].encode()) // PART)) if huge else "")
                 + ("R is large (60 more members in its state): it comes as ENTRY_BIG and is fetched by parts; asked "
                    "again, its announcement comes again and starts no fetch (draft 84). " if big and not huge else
                    "" if huge else "One ENTRY (p128) is lost: the entries after it are dropped, and 5 s after the last entry it took it asks "
                    "again from that entry's epoch. ")
                 + "The join completes with every entry taken once."),
        ("grammar", OrderedDict([
            ("AT <ms>", "the time of the lines after it, in milliseconds from J_DONE's sending"),
            ("> SEND <fid> <from> <to> <frame> <what>", "a frame sent; it is delivered 10 ms later, in the order sent"),
            ("> LOST <fid>", "that frame never arrives"),
            ("> KEEP hub <kind> <fid> (n ...)", "an ask, or its rest, over the second's allowance: kept for the next second"),
            ("> RELEASE hub <kind> <fid> (n, ...)", "a kept ask answered as the next second begins"),
            ("> DROP hub <kind> <fid> (...)", "a kept ask that a newer one replaces"),
            ("DELIVER <fid>", "that frame arrives"),
            ("> APPLY joiner <entry>", "taken: the next of its chain (by prev), verified (§2.4, §4.3)"),
            ("> DROP joiner <entry> (why)", "not taken"),
            ("> JOINED joiner <entry> (n bytes)", "a large entry's parts joined, its bytes hashing to its entry_id"),
            ("> IDLE joiner", "5 s with no entry taken: it asks again"),
            ("> STEP7 joiner passes", "§9.2 step 7's checks, and no re-root above the issuer's head (draft 82)")])),
        ("readings", ["the hub answers within §8.2's allowance as control draft 87 says: 64 entries and 32 parts a second on "
                      "the session, a second being one of its clock's (the record's milliseconds // 1000); what the second "
                      "does not cover is kept, one ask per kind, the newest, and sent when the next second begins (KEEP, "
                      "RELEASE); an older kept ask is dropped (DROP hub)",
                      "the 5 s are counted from the later of the last entry taken and the last ask, so that a joiner that "
                      "takes nothing asks once every 5 s",
                      "a re-root on the chain is checked against the issuer's head at step 7, when the whole chain is there "
                      "(draft 82); R is below it here",
                      "an entry that arrives after its add is on its chain is dropped, and no frame after that counts"]),
        ("provisional", OrderedDict([
            ("p0 to p8", "the tier 1 chain e0 to e8"),
            ("p9 to p63, p65 to p129", "lease changes (0x07): role 4's lease set to 601, 602, ... in turn, tokA and tokB, "
                                       "co-signed by the active key"),
            ("R", "a two-token re-root (tokA, tokB) built on p63 at p63's epoch %d, its time %d (the first from 1000 that "
                  "puts its entry_id above p63's)%s" % (log[63][1].body.epoch, rtime,
                                                         ", its state p63's with 92 more members (m04 to m99 but m17, m33, m82 "
                                                         "and m98, made as neg-cn31's large re-root's: m17's X25519 key and "
                                                         "m33's ML-KEM key are the joiner's, m82's and m98's seeds a second "
                                                         "hub's), %d bytes" % len(r.encode()) if huge else
                                                         ", its state p63's with 60 more members (m04 to m65 but m17 and m33, made as "
                                                         "neg-cn31's large re-root's: m17's X25519 key and m33's ML-KEM key "
                                                         "are the joiner's), %d bytes" % len(r.encode()) if big else
                                                         ", its state p63's")),
            ("the add", "SL-CN16's add (the completed record), on p129, R tokens, co-signed by the active key")])),
        ("entries", OrderedDict((n, OrderedDict([("epoch", se.body.epoch), ("entry_id", H(E.entry_id(se.body.encode()))),
                                                 ("signed", H(se.encode()))])) for n, se in log)),
        ("step 7", joiner.result),
        ("log", site.log),
        ("at the end", OrderedDict([("joiner", OrderedDict([
            ("head", "add (epoch %d)" % add.body.epoch), ("asks", len(asks)), ("entries taken", len(joiner.chain)),
            ("finished at (ms)", site.now)]))]))])


def main(out_dir, W=None, comp=None):
    if W is None:
        from .join import World, honest_run
        from .tier1 import Gen
        here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        g = Gen(os.path.join(here, "cases", "control"))
        W = World(g, g.run())
        comp = honest_run(W)[4]
    out = []
    for big, numbers in ((False, None), (True, None), (True, HUGE_NUMBERS)):
        rec = node_fetch(W, comp, big=big, lose=() if big else ("p128",), numbers=numbers)
        with open(os.path.join(out_dir, rec["record"] + ".json"), "w") as f:
            json.dump(rec, f, indent=1)
            f.write("\n")
        out.append((rec["record"], rec["at the end"]["joiner"]["asks"], rec["at the end"]["joiner"]["finished at (ms)"]))
    return out


# ---------------------------------------------------------------- CN160: an ask over the second's allowance (draft 87)

PER = {"GET_ENTRIES": ENTRIES_PER_SECOND, "GET_PART": PARTS_PER_SECOND}


def drive(events, until=3000):
    """A hub's allowances (one per session and kind) under timed events: ("ask", session, kind, label, n) asks for n items
    (entries, or one part); ("end", session) ends that session. Seconds begin at multiples of 1000 ms, where every kept ask
    is released as far as the new second allows. Returns the lines, and {(session, label): items sent}."""
    allow, lines, sent = {}, [], OrderedDict()
    times = sorted(set([t for t, *_ in events] + list(range(1000, until + 1, 1000))))
    for t in times:
        if t % 1000 == 0:
            for (sess, kind), a in allow.items():
                label, items = a.release(t)
                if items:
                    sent[(sess, label)] = sent.get((sess, label), 0) + len(items)
                    lines.append("%5d %s %s %s: %d sent (kept, the next second)%s" % (
                        t, sess, kind, label, len(items), " on a session that has ended" if a.ended else ""))
        for ev in [e for e in events if e[0] == t]:
            if ev[1] == "end":
                for (sess, kind), a in allow.items():
                    if sess == ev[2]:
                        a.end()
                lines.append("%5d %s ends" % (t, ev[2]))
                continue
            _t, _a, sess, kind, label, n = ev
            a = allow.setdefault((sess, kind), Allowance(PER[kind]))
            items = ["%s.%d" % (label, i) for i in range(n)]
            now_items, dropped = a.ask(t, label, items)
            if now_items:
                sent[(sess, label)] = sent.get((sess, label), 0) + len(now_items)
            kept = len(a.kept[1]) if a.kept is not None and a.kept[0] == label else 0
            lines.append("%5d %s %s %s asks %d: %d at once%s%s" % (
                t, sess, kind, label, n, len(now_items), ", %d kept" % kept if kept else "",
                ", %s dropped (a newer ask replaces it)" % dropped if dropped else ""))
    return lines, sent


def sl_cn160():
    cases = OrderedDict()

    def case(name, events, expect, check):
        lines, sent = drive(events)
        got = OrderedDict(("%s %s" % k, v) for k, v in sent.items())
        assert check(sent), (name, lines)
        cases[name] = OrderedDict([("expect", expect), ("events", [list(e) for e in events]), ("lines", lines),
                                   ("sent", got)])

    E_ = "GET_ENTRIES"
    case("an ask in a second whose allowance is used",
         [(0, "ask", "s1", E_, "a1", 64), (200, "ask", "s1", E_, "a2", 64)],
         "64 at once; the second ask nothing then, and its 64 when the next second begins",
         lambda s: s == {("s1", "a1"): 64, ("s1", "a2"): 64})
    case("two more asks in one second after the allowance is used",
         [(0, "ask", "s1", E_, "a1", 64), (300, "ask", "s1", E_, "a2", 64), (400, "ask", "s1", E_, "a3", 64)],
         "a2 is dropped; a3, the newer, is kept and answered at the next second",
         lambda s: s == {("s1", "a1"): 64, ("s1", "a3"): 64})
    case("an ask for 64 when 40 of the second are left",
         [(0, "ask", "s1", E_, "a1", 24), (100, "ask", "s1", E_, "a2", 64)],
         "40 at once, 24 at the next second",
         lambda s: s == {("s1", "a1"): 24, ("s1", "a2"): 64})
    case("40 GET_PART asks in one second",
         [(i * 10, "ask", "s1", "GET_PART", "q%d" % (i + 1), 1) for i in range(40)],
         "32 parts at once; of the other 8 only the newest (q40) is answered, at the next second",
         lambda s: set(s) == {("s1", "q%d" % i) for i in list(range(1, 33)) + [40]} and all(v == 1 for v in s.values()))
    case("another session of the same peer",
         [(0, "ask", "s1", E_, "a1", 64), (100, "ask", "s2", E_, "b1", 64)],
         "the other session has its own allowance: 64 at once on each",
         lambda s: s == {("s1", "a1"): 64, ("s2", "b1"): 64})
    case("a session that ends with a kept ask",
         [(0, "ask", "s1", E_, "a1", 64), (200, "ask", "s1", E_, "a2", 64), (500, "end", "s1")],
         "the kept ask goes with the session: a2 is never answered",
         lambda s: s == {("s1", "a1"): 64})
    return OrderedDict([
        ("case", "SL-CN160"), ("rows", "CN160 (control draft 87)"), ("spec", "8.2 (L591)"),
        ("what", "an ask over the second's allowance (64 entries and 32 parts a second per session) is held, not dropped: "
                 "what the second allows at once, the rest when the next second begins; one kept ask per session and kind, "
                 "the newest; a kept ask goes with its session"),
        ("from", "from the spec's text (L591, L904): no case file; the reference made it"),
        ("readings", ["a second is one of the hub's clock: from a multiple of 1000 ms to the next; times here are in ms",
                      "a kept ask that its next second cannot cover in full would keep its rest for the second after (with "
                      "count at most 64 and one part an ask, it never happens)",
                      "each event's line is the reference's; 'sent' counts the items answered for each ask"]),
        ("cases", cases)])


def main_cn160(out_dir):
    rec = sl_cn160()
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "sl-cn160.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return [(k, dict(v["sent"])) for k, v in rec["cases"].items()]
