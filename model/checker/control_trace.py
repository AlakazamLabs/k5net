"""Shared by the control checker's parts: judging a trace file with a part's monitor, and
writing random walks of a part's (unmutated) rule model as trace files.

A trace file is the lines of the part's header, one world after another with a line
RESET between them. An implementation that logs the same lines can be judged by the same
monitor: `python3 <part>.py --monitor <file>`."""
import random


class Unreadable(Exception):
    """A line the judge cannot read: an unknown word, change kind or name."""


def not_judged(n, line, err):
    """What the judge says, and its exit status (2), when a line is not in the part's
    format: a clear message, never a Python traceback."""
    what = str(err) if isinstance(err, Unreadable) else "%s: %s" % (type(err).__name__, err)
    print("line %d: THE JUDGE CANNOT READ THIS LINE (%s)\n    %s" % (n, what, line.strip()))
    print("RESULT: NOT JUDGED: the log is not in this part's format (an unknown line, change kind or name), or this judge is older than the case")
    return 2


def judge(monitor_class, path, part):
    mon, failed, n, line = monitor_class(), 0, 0, ""
    try:
        with open(path) as f:
            for n, line in enumerate(f, 1):
                if line.strip() == "RESET":
                    for bad in mon.flush():
                        failed += 1
                        print("before line %d: %s" % (n, bad))
                    mon = monitor_class()
                    continue
                for bad in mon.feed(line):
                    failed += 1
                    print("line %d: %s\n    %s" % (n, bad, line.strip()))
        for bad in mon.flush():
            failed += 1
            print("at the end: %s" % bad)
    except Exception as err:                    # noqa: BLE001 - any fault of the log's form ends the judging, said plainly
        return not_judged(n, line, err)
    print("RESULT: %s" % ("the trace keeps the properties of part %s" % part if not failed else "%d VIOLATIONS" % failed))
    return 1 if failed else 0


def walks(start, events_of, configs, count, steps, seed, out):
    """`count` walks of `steps` events in each configuration. Each walk is judged as it is
    made: a walk of the unmutated model that the monitor faults is a failure of this run."""
    rng, written = random.Random(seed), 0
    with open(out, "w") as f:
        for cfg in configs:
            for _ in range(count):
                actor, mon, lines = start(cfg)
                for _ in range(steps):
                    evs = events_of(cfg, actor)
                    if not evs:
                        break
                    new = actor.step(rng.choice(evs))
                    for line in new:
                        bad = mon.feed(line)
                        if bad:
                            raise SystemExit("a walk of the unmutated model was faulted: %s\n  %s" % (bad[0], line))
                    bad = mon.flush()
                    if bad:
                        raise SystemExit("a walk of the unmutated model was faulted: %s" % bad[0])
                    lines += new
                f.write("\n".join(lines) + "\nRESET\n")
                written += 1
    print("WALKS: %d walks of at most %d events, seed %d, written to %s" % (written, steps, seed, out))
    return 0
