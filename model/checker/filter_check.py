#!/usr/bin/env python3
"""An exhaustive explicit-state check of K5P's duplicate filter (spec/k5p-v1.md §4.6,
§4.1 steps 4 and 7), for the lockout property LK2 (§11).

WHAT IS TAKEN AS GIVEN. One fact here is cryptography and is NOT checked by this file:
only the holder of a principal's static key can make an INIT that passes §4.1 steps 5
and 6 as that principal. It is the symbolic model's result (model/RESULTS.md, step 1).
Everything else is state, and this file enumerates it.

WHAT THE ATTACKER CAN DO TO THE FILTER (the event alphabet; a reviewer should try to
name something a network attacker can do that is not one of these):
  D  deliver a genuine INIT of a principal: any INIT that principal ever made, any
     number of times, in any order, from any source address, with or without a valid
     mac2, while the responder is or isn't under load. (The principal makes its INITs
     whenever the attacker wants one; each has its own ephemeral key and its own bytes.)
  J  deliver junk with a right mac1: bytes no principal made, with a new ephemeral key
     or with the ephemeral key of one of a principal's INITs and other bytes; with or
     without a valid mac2; under load or not. Junk fails at step 5 or 6.
  W  let 120 seconds pass. (An entry is forgotten 240 seconds after it was entered.)
NOT in the alphabet, and why: dropping or delaying packets (it only removes events);
a principal that reuses one ephemeral key for two different INITs (an honest machine
never does; §4.1 step 7 drops the second); the source budget's levels and every
budget's COUNT (a charge is recorded as an event: LK2 is about who is charged).

HOW THE PROPERTIES ARE WRITTEN. Each assertion in violations() is stated from the
sentence of §11 (LK2) that claims it, and NEVER from the rule under test in §4.6. A
first version of this file took the filter's rule "65,536 entries in all, oldest
evicted first" as an allowed way for an entry to leave, and so checked that rule
against itself; it passed while the rule let other principals' INITs push a
principal's entry out, which §11 rules out. That rule is gone from the spec (K5P
draft 27) and is kept here as the mutation "global-cap", which must be caught.

THE BOUND. The state space is finite and is explored to its end, so sequences of ANY
length over the alphabet are covered, for: the principals, the pool of INITs each may
make, the sources, and the scaled limits of the configuration (the spec: 64 entries
per principal and no other limit, 8 answers for the first source counting the first, 8
for all others). It is not a proof for the spec's own numbers.

Usage:
  filter_check.py                 check every configuration and every mutation
  filter_check.py --walks FILE    also write walks that cover every transition, for
                                  the same events to be put through the real gate
"""
import sys
from collections import deque

# ---------------------------------------------------------------- configurations

class Config:
    def __init__(self, name, principals, pool, sources, per_principal, old_total, answers_first, answers_other):
        self.name = name
        self.principals = principals          # how many principals
        self.pool = pool                      # INITs each principal may make
        self.sources = sources                # source addresses
        self.per_principal = per_principal    # filter entries per principal
        self.old_total = old_total            # ONLY for the mutation "global-cap": the old rule's limit in all
        self.answers_first = answers_first    # answers for the first source, the first counted
        self.answers_other = answers_other    # answers for all other sources together

CONFIGS = [
    Config("A: one principal, 3 INITs, 3 sources; 2 entries; 2 and 1 answers",
           principals=1, pool=3, sources=3, per_principal=2, old_total=99, answers_first=2, answers_other=1),
    Config("B: two principals, 2 INITs each, 2 sources; 2 entries each; 1 and 1 answers",
           principals=2, pool=2, sources=2, per_principal=2, old_total=3, answers_first=1, answers_other=1),
    Config("C: one principal, 2 INITs, 2 sources; 1 entry; 3 and 2 answers",
           principals=1, pool=2, sources=2, per_principal=1, old_total=99, answers_first=3, answers_other=2),
]

# A state is (entries, loaded). entries: a tuple, oldest first, of
# (principal, init, first_source, first_answers, other_answers, age) with age 0 or 1
# (how many 120-second waits the entry has seen). loaded: the responder is under load
# (it stays so for 2 seconds after its cause, so until the next wait).
INITIAL = ((), False)

MUTATIONS = {
    "charge-on-repeat": "a repeat charges the principal's budget",
    "junk-enters": "junk with a remembered ephemeral key is entered in the filter",
    "one-count": "first-source and other-source answers share one count",
    "newest-evicted": "the newest entry of the principal is pushed out, not the oldest",
    "repeat-by-ephemeral": "a packet is a repeat if its ephemeral key is remembered, whatever its bytes",
    "expire-recharges-nothing": "an entry is never forgotten",
    "junk-free-under-load": "junk without mac2 is opened even under load",
    "global-cap": "the old rule: a limit on entries in all, the oldest of ANY principal evicted for room",
    # The five below are the second review's (audit/model-audit-2.md, section 6).
    "other-becomes-first": "a repeat from another source becomes the entry's first source",
    "answer-beyond-count": "a repeat is answered beyond its source group's count",
    "mac2-charged-unverified": "a new INIT with a valid mac2 is charged to the unverified budget",
    "forgotten-at-120": "an entry is forgotten after 120 s",
    "load-ignored": "the load rule ignored: a new INIT without mac2 under load is entered and charged",
}

def events(cfg):
    out = []
    for p in range(cfg.principals):
        for i in range(cfg.pool):
            for s in range(cfg.sources):
                for mac2 in (0, 1):
                    for load in (0, 1):
                        out.append(("D", p, i, s, mac2, load))
        for k in ["f"] + list(range(cfg.pool)):
            for mac2 in (0, 1):
                for load in (0, 1):
                    out.append(("J", p, k, 0, mac2, load))
    out.append(("W",))
    return out

def step(cfg, state, ev, mutation=None):
    """The transition function: §4.1 steps 4 and 7 and §4.6, as the gate applies them.
    Returns (new state, outcome, charges, effects). effects is a list of
    ('insert', p, i) and ('evict', p, i, why) in the order they happen."""
    entries, loaded = state
    if ev[0] == "W":
        kept = []
        effects = []
        for (p, i, fs, fa, oa, age) in entries:
            if (age + 1 >= 2 or mutation == "forgotten-at-120") and mutation != "expire-recharges-nothing":
                effects.append(("evict", p, i, "expired"))
            else:
                kept.append((p, i, fs, fa, oa, min(age + 1, 1) if mutation == "expire-recharges-nothing" else age + 1))
        return (tuple(kept), False), "W", "", effects

    kind, p, k, s, mac2, load = ev
    genuine = kind == "D"
    held = None
    for n, e in enumerate(entries):
        if e[0] == p and e[1] == k:
            held = n
    # Step 4, the duplicate filter: the same ephemeral key AND the same bytes.
    is_repeat = held is not None and (genuine or mutation == "repeat-by-ephemeral")
    if is_repeat:
        (ep, ei, fs, fa, oa, age) = entries[held]
        if mutation == "one-count":
            owed = fa + oa < cfg.answers_first
        elif s == fs:
            owed = fa < cfg.answers_first
        else:
            owed = oa < cfg.answers_other
        if mutation == "answer-beyond-count":
            owed = True
        if not owed:
            return state, "4", "", []
        if not genuine:
            # (only under the mutation) a remembered ephemeral with other bytes is opened
            # for nothing: it fails at step 5.
            return state, "o", "", []
        # Step 7: nothing is charged; the answer is counted for its source.
        if mutation == "one-count" or s == fs:
            fa += 1
        else:
            oa += 1
            if mutation == "other-becomes-first":
                fs = s
        new = list(entries)
        new[held] = (ep, ei, fs, fa, oa, age)
        charges = "v" if mutation == "charge-on-repeat" else ""
        return (tuple(new), loaded), "R", charges, []
    # Not a repeat: the load rule and the source budget.
    charges = ""
    if not mac2:
        if load:
            loaded = True
        if loaded and not (mutation == "junk-free-under-load" and not genuine) and not (
                mutation == "load-ignored" and genuine):
            return (entries, loaded), "C", "", []
    else:
        charges += "s"
    if not genuine:
        # Step 5 or 6 fails. Nothing more happens.
        if mutation == "junk-enters" and k != "f" and held is None:
            new, effects = enter(cfg, entries, p, k, s, mutation)
            return (new, loaded), "o", charges, effects
        return (entries, loaded), "o", charges, []
    # Step 7 for a new INIT of principal p: its budget, then the filter.
    charges += "v" if (mac2 and mutation != "mac2-charged-unverified") else "u"
    new, effects = enter(cfg, entries, p, k, s, mutation)
    return (new, loaded), "R", charges, effects

def enter(cfg, entries, p, i, s, mutation):
    entries = list(entries)
    effects = []
    mine = [n for n, e in enumerate(entries) if e[0] == p]
    if len(mine) >= cfg.per_principal:
        n = mine[-1] if mutation == "newest-evicted" else mine[0]
        gone = entries.pop(n)
        effects.append(("evict", gone[0], gone[1], "pushed"))
    if mutation == "global-cap":
        while len(entries) >= cfg.old_total:
            gone = entries.pop(0)
            effects.append(("evict", gone[0], gone[1], "total"))
    entries.append((p, i, s, 1, 0, 0))
    effects.append(("insert", p, i))
    return tuple(entries), effects

def violations(cfg, state, ev, new_state, outcome, charges, effects):
    """LK2 as assertions on one step, from the state before, the event, what the step
    reported, and the state after. Written without reference to step()'s code."""
    bad = []
    before, _ = state
    after, _ = new_state
    held_before = {(e[0], e[1]) for e in before}
    held_after = {(e[0], e[1]) for e in after}
    inserts = [(x[1], x[2]) for x in effects if x[0] == "insert"]
    evicts = [(x[1], x[2], x[3]) for x in effects if x[0] == "evict"]
    # The filter holds exactly what was entered and has not left it.
    expect = (held_before - {(p, i) for (p, i, _) in evicts}) | set(inserts)
    if held_after != expect:
        bad.append("the filter's contents are not what was entered and not evicted")
    if any(sum(1 for e in after if e[0] == p) > cfg.per_principal for p in range(cfg.principals)):
        bad.append("the filter holds more than its bounds")
    if ev[0] == "W":
        if charges or inserts or any(why != "expired" for (_, _, why) in evicts):
            bad.append("waiting did something other than forget old entries")
        for e in before:
            gone = (e[0], e[1]) not in held_after
            if gone != (e[5] + 1 >= 2):
                bad.append("an entry is forgotten at 240 seconds, not before and not after")
        return bad
    kind, p, k, s, mac2, load = ev
    genuine = kind == "D"
    was_held = genuine and (p, k) in held_before
    # LK2a: an INIT that is remembered is charged to nobody.
    if was_held and charges:
        bad.append("LK2a: a replay of a remembered INIT was charged (%s)" % charges)
    # LK2e: a repeat is answered, or dropped at step 4, and nothing else.
    if was_held and outcome not in ("R", "4"):
        bad.append("LK2e: a repeat was neither answered nor dropped at step 4")
    if was_held and (inserts or evicts):
        bad.append("LK2e: a repeat changed which INITs the filter holds")
    # LK2c and LK2h: junk never enters, is never a repeat, and pays its own way.
    if not genuine:
        if inserts or evicts or held_after != held_before:
            bad.append("LK2c: junk changed the filter")
        if any(x in charges for x in "vu"):
            bad.append("LK2d: junk charged a principal's budget")
        if outcome not in ("o", "C"):
            bad.append("LK2c: junk was treated as something else (%s)" % outcome)
        if outcome == "o" and mac2 and "s" not in charges:
            bad.append("LK2c: junk with mac2 reached step 5 without paying the source budget")
        if outcome == "o" and not mac2 and (load or state[1]):
            bad.append("LK2c: junk without mac2 reached step 5 under load")
        if any(a != b for a, b in zip(before, after)) or len(before) != len(after):
            bad.append("LK2c: junk changed an entry")
    # LK2d: a principal's budget is charged only by a new INIT of that principal.
    if any(x in charges for x in "vu"):
        if not genuine or was_held:
            bad.append("LK2d: a principal's budget was charged by something other than its own new INIT")
        if ("v" in charges) != bool(mac2) or ("u" in charges) == bool(mac2):
            bad.append("LK2d: the wrong one of the principal's two budgets was charged")
    # LK2b (§11: "its entry can leave the filter within 240 seconds only if 64 other
    # E_i values made with that principal's key arrive"): an entry of principal P
    # leaves early only at the moment a NEW INIT OF P ITSELF is entered, with P's own
    # entries at their limit; and it is P's oldest.
    for (ep, ei, why) in evicts:
        mine = [e for e in before if e[0] == ep]
        if not (genuine and not was_held and outcome == "R"):
            bad.append("LK2b: an entry left the filter without a new INIT being entered")
        elif ep != p:
            bad.append("LK2b: an entry of principal %d was pushed out by an INIT of principal %d" % (ep, p))
        elif len(mine) < cfg.per_principal:
            bad.append("LK2b: an entry was pushed out though its principal held fewer than its limit")
        elif (mine[0][0], mine[0][1]) != (ep, ei):
            bad.append("oldest first: the entry pushed out was not its principal's oldest")
    if len(evicts) > 1:
        bad.append("LK2b: one INIT pushed out more than one entry")
    # LK2f: each source group has its own count, and its own limit.
    if was_held:
        e0 = next(e for e in before if (e[0], e[1]) == (p, k))
        e1 = next((e for e in after if (e[0], e[1]) == (p, k)), None)
        first = s == e0[2]
        if outcome == "R":
            want = (e0[3] + 1, e0[4]) if first else (e0[3], e0[4] + 1)
            if e1 is None or (e1[3], e1[4]) != want:
                bad.append("LK2f: an answer was counted for the wrong source group")
            if (first and e0[3] >= cfg.answers_first) or (not first and e0[4] >= cfg.answers_other):
                bad.append("LK2f: more answers than its source group is owed")
        if outcome == "4":
            if (first and e0[3] < cfg.answers_first) or (not first and e0[4] < cfg.answers_other):
                bad.append("LK2f: a repeat was dropped though its source group was still owed an answer")
        if e1 is not None and e1[2] != e0[2]:
            bad.append("LK2f: an entry's first source changed")
    # A new INIT of a member that is not stopped by the load rule is answered and entered.
    if genuine and not was_held:
        # §4.1 step 4: "under load and not mac2_ok: send a cookie reply; stop". (The
        # second review's assertion: without it, ignoring the load rule passed.)
        if not mac2 and (load or state[1]) and (outcome != "C" or charges or inserts):
            bad.append("the load rule: a new INIT without mac2 under load was not sent a cookie reply alone")
        if outcome == "R" and inserts != [(p, k)]:
            bad.append("a new INIT was answered without being entered")
        if outcome == "C" and (mac2 or not (load or state[1])):
            bad.append("a cookie reply at step 4 without the load rule applying")
        if outcome not in ("R", "C"):
            bad.append("a new INIT got neither a RESP nor a cookie reply")
    return bad

def explore(cfg, mutation=None):
    """Every reachable state. Returns (states, transitions, first violation or None,
    parents). The first violation comes with the shortest sequence that reaches it."""
    evs = events(cfg)
    parent = {INITIAL: None}
    queue = deque([INITIAL])
    transitions = 0
    while queue:
        state = queue.popleft()
        for ev in evs:
            new, outcome, charges, effects = step(cfg, state, ev, mutation)
            transitions += 1
            bad = violations(cfg, state, ev, new, outcome, charges, effects)
            if bad:
                path = [(ev, outcome, charges)]
                cur = state
                while parent[cur] is not None:
                    prev, pev = parent[cur]
                    _, o, c, _ = step(cfg, prev, pev, mutation)
                    path.append((pev, o, c))
                    cur = prev
                return len(parent), transitions, (bad, list(reversed(path))), parent
            if new not in parent:
                parent[new] = (state, ev)
                queue.append(new)
    return len(parent), transitions, None, parent

def show(ev):
    if ev[0] == "W":
        return "wait 120 s"
    kind, p, k, s, mac2, load = ev
    what = "INIT %s of principal %d" % (k, p) if kind == "D" else (
        "junk for principal %d, new ephemeral" % p if k == "f" else "junk reusing the ephemeral of INIT %s of principal %d" % (k, p))
    return "%s from source %d, %s mac2%s" % (what, s, "with" if mac2 else "no", ", under load" if load else "")

def token(cfg, ev, state_after, outcome, charges):
    """One event of a walk, with what the checker says happens: for the real gate. The
    outcome; the budgets charged (s: the event's source; v, u: the event's principal;
    NOTHING ELSE is charged, of any principal or source); and the entries held then by
    EVERY principal."""
    if ev[0] == "W":
        return "W"
    kind, p, k, s, mac2, load = ev
    held = ".".join(str(sum(1 for e in state_after[0] if e[0] == q)) for q in range(cfg.principals))
    return "%s%d%s%d%d%d/%s%s/%s" % (kind, p, k, s, mac2, load, outcome, charges, held)

def walks(cfg, parent, limit=400):
    """Sequences from the start that between them take every transition once."""
    evs = events(cfg)
    covered = set()
    order = list(parent)  # breadth-first order: shortest paths first
    out = []
    for start in order:
        while True:
            todo = [ev for ev in evs if (start, ev) not in covered]
            if not todo:
                break
            path = []
            cur = start
            while parent[cur] is not None:
                prev, pev = parent[cur]
                path.append((prev, pev))
                cur = prev
            path.reverse()
            cur = start
            steps = 0
            while steps < limit:
                todo = [ev for ev in evs if (cur, ev) not in covered]
                if not todo:
                    break
                ev = todo[0]
                covered.add((cur, ev))
                path.append((cur, ev))
                cur = step(cfg, cur, ev)[0]
                steps += 1
            line = []
            for (st, ev) in path:
                new, outcome, charges, _ = step(cfg, st, ev)
                line.append(token(cfg, ev, new, outcome, charges))
            out.append(" ".join(line))
    return out

def main(argv):
    walk_file = argv[argv.index("--walks") + 1] if "--walks" in argv else None
    ok = True
    all_walks = []
    for n, cfg in enumerate(CONFIGS):
        states, transitions, bad, parent = explore(cfg)
        print("config %s" % cfg.name)
        print("  states=%d transitions=%d" % (states, transitions))
        if bad:
            ok = False
            print("  VIOLATION: %s" % "; ".join(bad[0]))
            for (ev, outcome, charges) in bad[1]:
                print("    %s -> %s %s" % (show(ev), outcome, charges))
        else:
            print("  LK2a to LK2f hold on every transition")
            if walk_file:
                lines = walks(cfg, parent)
                all_walks.append("# config %d %d %d %d %d %d %d" % (
                    n, cfg.principals, cfg.pool, cfg.sources, cfg.per_principal,
                    cfg.answers_first, cfg.answers_other))
                all_walks.extend(lines)
                print("  walks=%d steps=%d" % (len(lines), sum(len(l.split()) for l in lines)))
        for name, what in MUTATIONS.items():
            _, _, found, _ = explore(cfg, name)
            if found is None:
                # A mutation may be invisible in a configuration; it must be caught in at least one.
                print("  mutation %-26s not caught here" % name)
            else:
                print("  mutation %-26s caught in %d steps: %s" % (name, len(found[1]), found[0][0]))
            CAUGHT.setdefault(name, False)
            CAUGHT[name] = CAUGHT[name] or found is not None
            CAUGHT_IN[(name, n)] = found is not None
    if not CAUGHT_IN.get(("global-cap", 1)):
        ok = False
        print("MUTATION global-cap NOT CAUGHT IN CONFIGURATION B, where two principals share the old limit")
    for name, caught in CAUGHT.items():
        if not caught:
            ok = False
            print("MUTATION NEVER CAUGHT: %s (%s)" % (name, MUTATIONS[name]))
    if walk_file and ok:
        with open(walk_file, "w") as f:
            f.write("\n".join(all_walks) + "\n")
    print("RESULT: %s" % ("every configuration holds and every mutation is caught" if ok else "FAILED"))
    return 0 if ok else 1

CAUGHT = {}
CAUGHT_IN = {}

if __name__ == "__main__":
    sys.exit(main(sys.argv))
