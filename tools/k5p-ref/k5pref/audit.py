"""A check of every stepped record against the timers of §10 (reference job 49, K5P draft 57).

The stepped driver (scenarios.Machine) runs no timer between the instants a record names, and a bare Responder runs none
at all. So a draft that adds or changes a timer can leave a stepped record holding a state no clocked machine reaches
(draft 56 did so with N52). This walks every record of every vector set: it wraps the stepped machines' and the bare
responders' entry points that carry `now`, and at each instant a record touches one, before the touch, it checks what that
machine holds against the ends a clocked machine would have run by then:

- REJECT_AFTER (180 s of the session's age, §5; K5P draft 84: from its keys, at an initiator the RESP it took);
- RESTRICTED_AFTER (45 s, §8.5, draft 56): a restricted session that is the machine's only session with the peer (none
  counts), from the later of Established and when its last counting session stopped counting;
- KEEP_PREVIOUS (10 s from the later of its last packet and becoming previous, §5). K5P draft 94 keeps one kind of
  previous session longer (the peer's, replaced by this machine's own, until the peer uses a newer one); this check keeps
  the older, shorter limit, so a record it passes holds no session draft 94 would have ended;
- DEAD_AFTER (15 s from the first unanswered non-empty packet on the current session, §5): a clocked machine would have
  fired it, so the session would no longer count;
- the exchange's 30 s at R (§8.4: R abandons), and O's 630 s for its pending key;
- the 24 hours of a rotation (§2): a session made under an old static key, past its old key's end.

A timer that falls due exactly at an instant runs after that instant's deliveries (§10), so an end is passed only when
`now` is above it. Machines on the clock (clock.TMachine) run their timers and are not checked, nor are the responders they
own. Returns one flag per session or exchange and timer, at the first instant the record touched it past its end."""

import inspect
from collections import OrderedDict

REJECT_AFTER, RESTRICTED_AFTER, KEEP_PREVIOUS, DEAD_AFTER = 180.0, 45.0, 10.0, 15.0
R_ABANDON, O_PENDING = 30.0, 630.0

MACHINE_ENTRIES = ("receive", "_send", "send_data", "initiate", "tick", "release", "peer_suspended", "learns_suspended")
RESPONDER_ENTRIES = ("handle_init", "handle_conf", "handle_cookie_request", "expire_old_key_sessions")


class Audit:
    def __init__(self):
        self.flags = []
        self.seen = set()
        self.owner = {}                        # id(responder) -> its machine
        self.counting = {}                     # id(machine) -> (counted at its last look, when it stopped counting)
        self.where = None
        self._saved = []

    # ---- what a clocked machine would have ended by `now`
    def _flag(self, who, what, end, now, detail):
        key = (self.where, id(who), what, detail)
        if key in self.seen:
            return
        self.seen.add(key)
        self.flags.append(OrderedDict([("record set", self.where), ("machine", getattr(who, "name", type(who).__name__)),
                                       ("timer", what), ("what", detail), ("its end (s)", round(end, 3)),
                                       ("touched at (s)", round(now, 3))]))

    def _counts_any(self, sessions):
        from . import pairkey as PKM
        return any(PKM.counts(s) for s in sessions)

    def _track(self, m, sessions, now):
        counted, lost = self.counting.get(id(m), (False, None))
        c = self._counts_any(sessions)
        if counted and not c:
            lost = now
        self.counting[id(m)] = (c, lost)

    def _check_sessions(self, who, sessions, previous, current, now):
        _c, lost = self.counting.get(id(who), (False, None))
        only = not self._counts_any(sessions)
        for s in sessions:
            est = getattr(s, "established_at", None)
            if est is None:
                est = getattr(s, "created_at", None)
            if est is None:
                continue
            idx = s.local_index.hex()
            age0 = getattr(s, "keys_at", None) if getattr(s, "established_at", None) is not None else None
            age0 = est if age0 is None else age0          # K5P draft 84 (§5): the age counts from the keys
            if now > age0 + REJECT_AFTER:
                self._flag(who, "REJECT_AFTER", age0 + REJECT_AFTER, now, "%s session %s" % (s.kind, idx))
            if s.kind == "restricted" and only:
                start = max(est, lost) if lost is not None else est
                if now > start + RESTRICTED_AFTER:
                    self._flag(who, "RESTRICTED_AFTER", start + RESTRICTED_AFTER, now, "restricted session %s" % idx)
            if s in previous:
                quiet = max(getattr(s, "last_rx", est), getattr(s, "prev_at", None) or getattr(s, "last_rx", est))
                if now > quiet + KEEP_PREVIOUS:
                    self._flag(who, "KEEP_PREVIOUS", quiet + KEEP_PREVIOUS, now, "previous session %s" % idx)
            df = getattr(s, "dead_from", None)
            if s is current and df is not None and not getattr(s, "dead_fired", False) and now > df + DEAD_AFTER:
                self._flag(who, "DEAD_AFTER", df + DEAD_AFTER, now, "current session %s (it would no longer count)" % idx)
            until = getattr(s, "old_key_until", None)
            if until is not None and now > until:
                self._flag(who, "the 24 hours of a rotation", until, now, "session %s under an old static key" % idx)

    def look_machine(self, m, now):
        from .clock import TMachine
        if isinstance(m, TMachine) or now is None:
            return
        live = m.live()
        self._check_sessions(m, live, list(m.previous), m.current, now)
        pk = getattr(m, "pk", None)
        x = getattr(pk, "x", None)
        if x is not None and "begin" in x:
            if getattr(pk, "state", None) == "AwaitPK2" and now > x["begin"] + R_ABANDON:
                self._flag(m, "the exchange's 30 s (R)", x["begin"] + R_ABANDON, now, "exchange in AwaitPK2")
            if getattr(pk, "state", None) == "AwaitPK3" and now > x["begin"] + O_PENDING:
                self._flag(m, "O's 630 s", x["begin"] + O_PENDING, now, "pending key in AwaitPK3")
        self._track(m, live, now)

    def look_responder(self, r, now):
        if now is None or id(r) in self.owner:
            return                                   # a machine's responder: the machine's look covers it
        live = [s for s in r.sessions.values() if not s.erased]
        self._check_sessions(r, live, [], None, now)
        self._track(r, live, now)

    # ---- wrapping
    def _wrap(self, cls, name, look):
        orig = cls.__dict__.get(name)
        if orig is None:
            return
        params = list(inspect.signature(orig).parameters)
        pos = params.index("now") - 1 if "now" in params else None
        audit = self

        def f(obj, *a, **k):
            now = k.get("now", a[pos] if pos is not None and pos < len(a) else None)
            if isinstance(now, (int, float)):
                look(obj, float(now))
            return orig(obj, *a, **k)
        setattr(cls, name, f)
        self._saved.append((cls, name, orig))

    def __enter__(self):
        from .scenarios import Machine
        from .responder import Responder
        for n in MACHINE_ENTRIES:
            self._wrap(Machine, n, self.look_machine)
        for n in RESPONDER_ENTRIES:
            self._wrap(Responder, n, self.look_responder)
        orig_init = Machine.__init__
        audit = self

        def init(m, *a, **k):
            orig_init(m, *a, **k)
            audit.owner[id(m.resp)] = m
        Machine.__init__ = init
        self._saved.append((Machine, "__init__", orig_init))
        from .clock import TMachine
        orig_restart = TMachine.restart_responder

        def restart(m, *a, **k):
            r = orig_restart(m, *a, **k)
            audit.owner[id(m.resp)] = m
            return r
        TMachine.restart_responder = restart
        self._saved.append((TMachine, "restart_responder", orig_restart))
        return self

    def __exit__(self, *exc):
        for cls, name, orig in reversed(self._saved):
            setattr(cls, name, orig)
        return False


def run(sets=None):
    """Every vector set (vectors.all_sets()), each generated under the audit. Returns the flags."""
    from . import vectors as V
    a = Audit()
    with a:
        for name, fn in V.all_sets():
            if sets is not None and name not in sets:
                continue
            a.where = name
            fn()
    return a.flags


if __name__ == "__main__":
    import json
    print(json.dumps(run(), indent=1))
