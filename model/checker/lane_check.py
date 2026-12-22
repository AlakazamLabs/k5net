#!/usr/bin/env python3
"""An exhaustive explicit-state check of K5P's key update on one lane and direction
(spec/k5p-v1.md §7, and the replay rule of §6): the phase bookkeeping.

WHAT IS TAKEN AS GIVEN. Two facts here are cryptography and are NOT checked by this
file: (1) only the sender can make a packet that authenticates under a phase's key,
and a packet authenticates only under the key of the phase it was sealed in, with its
header (the phase byte and the counter) as it was sealed; (2) the keys of different
phases are different. They are the AEAD's property and KU1 and KU2
(model/RESULTS.md: ProVerif, k5p-ku-*.pv).

HOW THE PROPERTIES ARE WRITTEN. Each assertion in violations() is stated from a
sentence of the specification that CLAIMS something (quoted beside it), never from the
transition function below, which is the rule under test. The third review
(audit/model-audit-3.md, section 1) found four sentences with no assertion behind them
and an alphabet narrower than this text said; its four assertions, its G and T events
and its mutations are in this version.

WHAT THE ATTACKER CAN DO TO THE LANE (the event alphabet; a reviewer should try to
name something a network attacker can do that is not one of these):
  S   the sender sends a packet (in its current phase, with the next counter);
  A   the sender moves to its next phase;
  D   deliver a copy of any packet the sender ever sent, any number of times, in any
      order;
  F   deliver a packet the sender did not make, its phase byte anywhere from two below
      the receiver's phase to six above, its counter above every counter the receiver
      has accepted (Fa) or equal to the highest accepted (Fs);
  G   deliver a packet the sender did not make that REUSES THE COUNTER of one of the
      sender's packets (a genuine header with a changed body or phase byte; a counter
      in a gap of the window), its phase byte from one below the receiver's phase to
      four above;
  T   let 1 second pass;   W   let 3 seconds pass.
NOT in the alphabet, and why: dropping and delaying (they only remove events, and
delay is D after T); a fraction of a second (the forward budget is full again after
one second, and the previous key's 3 seconds are whole here); the limit of 8192
packets under one key, the replay window's width of 8192, 2^22 packets a phase, phase
numbers past 255 and the stop at 250 (out of reach of these bounds; the lane's own
tests cover them); reading a machine's memory (that is KU1 and KU2).
Configuration A leaves out G and the forgeries that spend the forward budget (they are
in B): with them A has 16 million transitions.

TWO THINGS THE SPEC ALLOWS EITHER WAY, so nothing is asserted (K5P draft 30, §6): a
packet whose counter the window has already seen may be dropped on a read-only look at
the window BEFORE its tag is checked, or after. The transition function below checks
the tag first. What is asserted is that the window is CHANGED only by a packet whose
tag verified. And a p + 1 packet whose counter is not above hi: a genuine one always
is, so a rule that dropped it earlier would be the same lane.

THE BOUND. The state space is finite and explored to its end, so sequences of any
length over the alphabet are covered, for the number of packets and phases of each
configuration. The lane's own numbers are the specification's and are not scaled: a
look-ahead of p + 2 to p + 5, a forward budget of 16 that one second refills.

Usage:
  lane_check.py                 check every configuration and every mutation
  lane_check.py --walks FILE    also write walks that cover every transition, for the
                                same events to be put through the real lane
"""
import sys
from collections import deque

BUDGET = 16

class Config:
    def __init__(self, name, packets, phases, forged, reuse):
        self.name = name
        self.packets = packets      # packets the sender may send
        self.phases = phases        # the sender's highest phase
        self.forged = forged        # F: (phase byte minus the receiver's phase, counter above hi)
        self.reuse = reuse          # G: phase byte minus the receiver's phase, for each packet's counter

EVERY_F = [(q, True) for q in (-2, -1, 0, 1, 2, 3, 4, 5, 6)] + [(q, False) for q in (2, 3, 4, 5)]
CONFIGS = [
    Config("A: 4 packets, phases 0 to 7; every forgery that spends no budget; no reused counters",
           packets=4, phases=7, forged=[f for f in EVERY_F if not (2 <= f[0] <= 5 and f[1])], reuse=[]),
    Config("B: 2 packets, phases 0 to 3; every forgery, and forgeries that reuse a packet's counter",
           packets=2, phases=3, forged=EVERY_F, reuse=[-1, 0, 1, 3, 4]),
]

# A state: (sender phase, phases of the packets sent (their index is their counter),
#           receiver phase, phase of the previous key held or None,
#           accepted packets (a frozenset of indexes),
#           whole seconds since the first packet under the current key: None (none yet), 0 to 3,
#           forward budget)
INITIAL = (0, (), 0, None, frozenset(), None, BUDGET)

MUTATIONS = {
    "no-replay-check": "a packet that authenticates is accepted whatever its counter",
    "stale-unchecked": "a far-ahead packet is tried though its counter is not above hi",
    "budget-free": "a far-ahead attempt takes no token",
    "two-tokens": "a far-ahead attempt takes two tokens",
    "budget-uncapped": "a second adds 16 tokens with no cap of 16 (capped at 48 to keep the space finite)",
    "previous-erased-lazily": "the previous key is erased only when the next current-phase packet arrives after 3 s",
    "previous-erased-early": "the previous key is erased by the first current-phase packet, before 3 s",
    "erase-on-any-tick": "the previous key is erased by any passing second, not at the third",
    "erase-only-on-3s-jump": "the previous key is erased when 3 s pass at once, never at the third single second",
    "erased-previous-tried": "a p - 1 packet whose key is erased is tried under the current key",
    "skip-keeps-old-previous": "after a skipped phase the old current key is kept as previous",
    "window-6": "a packet six phases ahead is tried like one five ahead",
    "hi-before-tag": "a packet's counter is recorded as the highest before its tag is checked",
    "window-updated-before-tag": "a forgery's counter is written into the window before its tag is checked",
    "window-reset-on-move": "the replay window is cleared when the phase moves",
}

def events(cfg):
    out = [("S",), ("A",), ("T",), ("W",)]
    out += [("D", i) for i in range(cfg.packets)]
    out += [("F", q, fresh) for (q, fresh) in cfg.forged]
    out += [("G", q, i) for q in cfg.reuse for i in range(cfg.packets)]
    return out

def step(cfg, state, ev, mutation=None):
    """The transition function: §7 "Sender" and "Receiver", and §6's replay rule.
    Returns (new state, outcome, AEAD attempts, tag failures) or None when the event is
    not possible in this state. Outcomes: '-' (not a delivery), 'ok', and the drops
    'P' (phase), 'S' (stale), 'B' (budget), 'A' (the tag), 'R' (replay)."""
    ps, sent, pr, prev, acc, age, budget = state
    kind = ev[0]
    if kind == "S":
        if len(sent) >= cfg.packets:
            return None
        return (ps, sent + (ps,), pr, prev, acc, age, budget), "-", 0, 0
    if kind == "A":
        if ps >= cfg.phases:
            return None
        return (ps + 1, sent, pr, prev, acc, age, budget), "-", 0, 0
    if kind in ("T", "W"):
        secs = 1 if kind == "T" else 3
        if mutation == "erase-on-any-tick" and age is not None:
            prev = None
        if age is not None:
            age = min(age + secs, 3)
            if age >= 3 and mutation != "previous-erased-lazily" and not (
                    mutation == "erase-only-on-3s-jump" and kind == "T"):
                prev = None           # 3 seconds after the first packet under the current key
        budget = min(budget + 16, 48) if mutation == "budget-uncapped" else BUDGET
        return (ps, sent, pr, prev, acc, age, budget), "-", 0, 0
    hi = max(acc) if acc else None
    if kind == "D":
        i = ev[1]
        if i >= len(sent):
            return None
        genuine, byte, above, ctr = sent[i], sent[i], hi is None or i > hi, i
    elif kind == "F":
        _, q, fresh = ev
        if pr + q < 0 or (not fresh and hi is None):
            return None
        genuine, byte, above, ctr = None, pr + q, fresh, (None if fresh else hi)
    else:
        _, q, i = ev
        if i >= len(sent) or pr + q < 0:
            return None
        genuine, byte, above, ctr = None, pr + q, hi is None or i > hi, i
    ahead = byte - pr
    far_limit = 6 if mutation == "window-6" else 5
    if ahead == 0:
        key_phase = pr
    elif ahead == -1:
        if prev is None:
            if mutation == "erased-previous-tried":
                key_phase = pr        # tried under the current key: the tag fails
            else:
                return state, "P", 0, 0
        else:
            key_phase = prev
    elif ahead == 1:
        key_phase = pr + 1
    elif 2 <= ahead <= far_limit:
        if not above and mutation != "stale-unchecked":
            return state, "S", 0, 0
        if budget < 1:
            return state, "B", 0, 0
        if mutation == "two-tokens":
            budget = max(budget - 2, 0)
        elif mutation != "budget-free":
            budget -= 1
        key_phase = byte
    else:
        return state, "P", 0, 0
    if genuine is None or genuine != key_phase:        # GIVEN (1): the tag fails
        if mutation == "hi-before-tag" and kind == "F" and above:
            acc = acc | frozenset(range(len(sent)))
        if mutation == "window-updated-before-tag" and kind == "G":
            acc = acc | {ctr}
        return (ps, sent, pr, prev, acc, age, budget), "A", 1, 1
    if ctr in acc and mutation != "no-replay-check":
        return (ps, sent, pr, prev, acc, age, budget), "R", 1, 0
    acc = acc | {ctr}
    if ahead >= 1:
        prev = pr if (mutation == "skip-keeps-old-previous" and ahead >= 2) else byte - 1
        pr = byte
        age = 0
        if mutation == "window-reset-on-move":
            acc = frozenset({ctr})
    elif ahead == 0:
        if age is None:
            age = 0
        if mutation == "previous-erased-early":
            prev = None
        if mutation == "previous-erased-lazily" and age >= 3:
            prev = None
    return (ps, sent, pr, prev, acc, age, budget), "ok", 1, 0

def violations(cfg, state, ev, new, outcome, attempts, failures):
    bad = []
    ps, sent, pr, prev, acc, age, budget = state
    ps2, sent2, pr2, prev2, acc2, age2, budget2 = new
    kind = ev[0]
    hi = max(acc) if acc else None
    # §7: "The two directions are independent ... follows the other side's phase byte":
    # the receiver is never in a phase the sender has not reached.
    if pr2 > ps2:
        bad.append("the receiver is in a phase the sender has not reached")
    # §7 look-ahead step 2: "a bucket that holds at most 16 tokens".
    if budget2 > BUDGET:
        bad.append("the forward budget holds more than 16 tokens")
    # §6: "The window is over the counter alone and is not reset by a key update."
    if not acc2 >= acc:
        bad.append("a counter recorded in the replay window was forgotten")
    if kind in ("S", "A", "T", "W"):
        if (pr2, acc2) != (pr, acc) or attempts or failures:
            bad.append("the receiver's phase or its accepted packets changed without a packet")
        if kind in ("S", "A") and (prev2, age2, budget2) != (prev, age, budget):
            bad.append("the receiver changed when the sender did something")
        if kind in ("T", "W"):
            secs = 1 if kind == "T" else 3
            due = age is not None and age + secs >= 3
            # §7: "The previous key is erased 3 seconds after the first packet
            # authenticated under the current one": then, and not before.
            if due and prev2 is not None:
                bad.append("the previous key is still held 3 s after the first packet under the current key")
            if not due and prev2 != prev:
                bad.append("the previous key was erased before 3 s had passed since the first packet under the current key")
            # "gains 16 a second": a second later it is full.
            if budget2 < BUDGET:
                bad.append("the forward budget is not full a second later")
        return bad
    if kind == "D":
        genuine, i = sent[ev[1]], ev[1]
        q, above = genuine - pr, (hi is None or i > hi)
    elif kind == "F":
        genuine, i, q, above = None, None, ev[1], ev[2]
    else:
        genuine, i, q, above = None, ev[2], ev[1], (hi is None or ev[2] > hi)
    accepted = outcome == "ok"
    # GIVEN (1), and §6 "never reused" / the replay window: what is accepted is a packet
    # the sender made, and each one at most once.
    if accepted and genuine is None:
        bad.append("a forged packet was accepted")
    if accepted and i in acc:
        bad.append("a packet was accepted twice")
    # §6 (draft 30): the window is CHANGED only by a packet whose tag verified.
    if accepted != (acc2 != acc) or (accepted and acc2 != acc | {i}):
        bad.append("the window was changed by something other than an accepted packet")
    # §7: "A packet marked p + 1 that authenticates makes p + 1 current"; "If it
    # verifies, that phase becomes current ... If it fails, nothing changes." So the
    # phase moves only on an accepted packet, forward, to that packet's phase.
    if pr2 != pr and not (accepted and genuine == pr2 and pr2 > pr):
        bad.append("the receiver's phase moved without an accepted packet of that later phase")
    if accepted and genuine > pr and pr2 != genuine:
        bad.append("an accepted packet of a later phase did not make that phase current")
    # "the one below it becomes previous, and everything older is erased."
    if pr2 != pr and prev2 != pr2 - 1:
        bad.append("after a move the previous key is not the key of the phase just below")
    # §7 "erased 3 seconds after ...": only the clock erases a previous key that is held
    # (the 8192-packet rule is out of reach of these bounds).
    if prev is not None and pr2 == pr and prev2 != prev:
        bad.append("the previous key was erased or replaced by a packet, before 3 s had passed")
    # A packet that is not accepted changes nothing but the forward budget.
    if not accepted and (pr2, prev2, acc2, age2) != (pr, prev, acc, age):
        bad.append("a packet that was not accepted changed the receiver")
    # §7: "A packet marked with any other phase is dropped before decryption."
    if not (-1 <= q <= 5) and (outcome != "P" or budget2 != budget or attempts):
        bad.append("a packet outside p - 1 ... p + 5 was not dropped before decryption")
    # N24b (§10): a p - 1 packet whose key is erased: "drop before decryption".
    if q == -1 and prev is None and (outcome != "P" or attempts):
        bad.append("a p - 1 packet whose key is erased was not dropped before decryption")
    # §7 look-ahead step 1: "its counter MUST be greater than hi, else drop before any
    # cryptography"; step 2: the forward budget "MUST have a token, else drop"; step 4:
    # "one AEAD attempt"; "a forged packet with a far-ahead phase costs at most one AEAD
    # attempt ... at most 16 at once and 16 more for each second".
    if 2 <= q <= 5:
        if not above and (outcome != "S" or budget2 != budget or attempts):
            bad.append("a far-ahead packet whose counter is not above hi was not dropped before cryptography")
        if above and budget < 1 and (outcome != "B" or attempts):
            bad.append("a far-ahead packet was tried with the forward budget empty")
        if above and budget >= 1 and (budget2 != budget - 1 or attempts != 1):
            bad.append("a far-ahead attempt did not take exactly one token for exactly one AEAD attempt")
    elif budget2 != budget:
        bad.append("the forward budget changed for a packet that is not far ahead")
    # At most one AEAD attempt for any packet; §7 Limits: the failure count is "touched
    # only when a tag fails": once for a tag that fails, and for nothing else.
    if attempts > 1:
        bad.append("more than one AEAD attempt for one packet")
    if failures != (1 if outcome == "A" else 0) or failures > attempts:
        bad.append("the failure count moved for something other than one failed tag")
    if outcome in ("P", "S", "B") and attempts:
        bad.append("a packet dropped before cryptography cost an AEAD attempt")
    # Old keys are gone: "everything older is erased".
    if accepted and genuine < pr - 1:
        bad.append("a packet of a phase older than the previous one was accepted")
    if accepted and genuine == pr - 1 and prev is None:
        bad.append("a packet of the previous phase was accepted without its key")
    # NO LOCKOUT (§7: the receiver follows the sender through p + 1, and through a lost
    # phase by the look-ahead): a packet of the sender's that was never accepted IS
    # accepted when it is of the current or next phase; of the previous phase while
    # that key is held; and of p + 2 ... p + 5 when its counter is above hi and the
    # budget has a token. Nothing the attacker did before changes that. (THE STATED
    # LIMIT, §7 draft 30: forgeries can keep the budget empty, so the last case can be
    # denied for as long as they keep coming; that is why it has the budget condition.)
    if genuine is not None and i not in acc:
        must = (q in (0, 1)) or (q == -1 and prev == pr - 1) or (2 <= q <= 5 and above and budget >= 1)
        if must and not accepted:
            bad.append("a new packet of the sender's that the receiver holds the key for was refused (%s)" % outcome)
    return bad

def explore(cfg, mutation=None):
    evs = events(cfg)
    parent = {INITIAL: None}
    queue = deque([INITIAL])
    transitions = 0
    while queue:
        state = queue.popleft()
        for ev in evs:
            r = step(cfg, state, ev, mutation)
            if r is None:
                continue
            new, outcome, attempts, failures = r
            transitions += 1
            bad = violations(cfg, state, ev, new, outcome, attempts, failures)
            if bad:
                path = [(ev, outcome)]
                cur = state
                while parent[cur] is not None:
                    prev, pev = parent[cur]
                    path.append((pev, step(cfg, prev, pev, mutation)[1]))
                    cur = prev
                return len(parent), transitions, (bad, list(reversed(path))), parent
            if new not in parent:
                parent[new] = (state, ev)
                queue.append(new)
    return len(parent), transitions, None, parent

def show(ev):
    if ev[0] == "S": return "the sender sends a packet"
    if ev[0] == "A": return "the sender moves to its next phase"
    if ev[0] == "T": return "1 s passes"
    if ev[0] == "W": return "3 s pass"
    if ev[0] == "D": return "deliver packet %d" % ev[1]
    if ev[0] == "G": return "forged packet with packet %d's counter, phase byte = receiver's %+d" % (ev[2], ev[1])
    return "forged packet, phase byte = receiver's %+d, counter %s" % (ev[1], "above hi" if ev[2] else "= hi")

def token(ev, new, outcome, attempts, failures):
    """One event of a walk with what the checker says the receiver then is: the outcome,
    its phase, whether it holds a previous key, the highest counter accepted, the forward
    budget's tokens, and this delivery's AEAD attempts and tag failures."""
    if ev[0] in ("S", "A", "T", "W"):
        return ev[0]
    _, _, pr, prev, acc, _, budget = new
    after = "%s/%d/%d/%s/%d/%d/%d" % (outcome, pr, 0 if prev is None else 1, max(acc) if acc else "-", budget, attempts, failures)
    if ev[0] == "D":
        return "D%d/%s" % (ev[1], after)
    if ev[0] == "G":
        return "G%d.%d/%s" % (ev[1] + 2, ev[2], after)
    return "F%d%s/%s" % (ev[1] + 2, "a" if ev[2] else "s", after)

def walks(cfg, parent, limit=400):
    evs = events(cfg)
    covered = set()
    out = []
    for start in list(parent):
        while True:
            if not any((start, ev) not in covered and step(cfg, start, ev) is not None for ev in evs):
                break
            path = []
            cur = start
            while parent[cur] is not None:
                prev, pev = parent[cur]
                path.append((prev, pev))
                cur = prev
            path.reverse()
            cur = start
            for _ in range(limit):
                todo = [ev for ev in evs if (cur, ev) not in covered and step(cfg, cur, ev) is not None]
                if not todo:
                    break
                covered.add((cur, todo[0]))
                path.append((cur, todo[0]))
                cur = step(cfg, cur, todo[0])[0]
            out.append(" ".join(token(ev, *step(cfg, st, ev)) for (st, ev) in path))
    return out

def main(argv):
    walk_file = argv[argv.index("--walks") + 1] if "--walks" in argv else None
    ok = True
    caught = {}
    all_walks = []
    for n, cfg in enumerate(CONFIGS):
        states, transitions, bad, parent = explore(cfg)
        print("config %s" % cfg.name)
        print("  states=%d transitions=%d" % (states, transitions))
        if bad:
            ok = False
            print("  VIOLATION: %s" % "; ".join(bad[0]))
            for (ev, outcome) in bad[1]:
                print("    %s -> %s" % (show(ev), outcome))
        else:
            print("  every property holds on every transition")
            if walk_file:
                lines = walks(cfg, parent)
                all_walks.append("# config %d" % n)
                all_walks.extend(lines)
                print("  walks=%d steps=%d" % (len(lines), sum(len(l.split()) for l in lines)))
        for name in MUTATIONS:
            _, _, found, _ = explore(cfg, name)
            if found is None:
                print("  mutation %-26s not caught here" % name)
            else:
                print("  mutation %-26s caught in %d steps: %s" % (name, len(found[1]), found[0][0]))
            caught[name] = caught.get(name, False) or found is not None
    for name, c in caught.items():
        if not c:
            ok = False
            print("MUTATION NEVER CAUGHT: %s (%s)" % (name, MUTATIONS[name]))
    if walk_file and ok:
        with open(walk_file, "w") as f:
            f.write("\n".join(all_walks) + "\n")
    print("RESULT: %s" % ("every configuration holds and every mutation is caught" if ok else "FAILED"))
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main(sys.argv))
