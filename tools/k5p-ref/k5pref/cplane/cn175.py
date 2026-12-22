"""Control draft 109, row CN175: a holder in a crash loop (§10, "At a start it counts 60 seconds against every pass it
holds"), as a node record.

H (bravo) and T (alpha) as in CN174. H starts, runs 120 seconds (a whole number of minutes) and takes the pass of CN174
(a) from a file, dur 3,600, with a session up with T, which accepts it. H is then stopped and started ten times, each
start at once: the first stop 30 seconds after it took the file, each later one 30 seconds after the start before it.
After each start a new session with T comes up. After the tenth start H is left running. (b) The same with a pass of
dur 600 (another pass_id).

The holder is passholder.Holder: it saves a pass when it takes it and on every minute of its running time (the seconds
since its own start; the authors' ruling), and at a start adds 60 to each pass's saved time, saves the sum, and deletes a pass
whose time has then run, before it presents anything (draft 109). T's side is its KD machine (machine.py)."""

import json
import os
from collections import OrderedDict

from . import cn174 as C

STARTS = 10
GAP = 30


def loop(g, dur, pid_byte):
    W, log, kd_h, holder, sent = C.control_holder(g)
    kd_t = C.kd_of(W, C.TARGET, log)
    h_pid, t_pid = W.pids[C.HOLDER], W.pids[C.TARGET]

    def present(s, b, label):
        sent.append([s, label])
        log.append("> SEND %s PASS %s (on %s)" % (C.HOLDER, label, s))
        kd_t.give_pass(b, h_pid, label)
    holder.send = present
    p = C.make(W, pid_byte, dur=dur)
    log.append("RUN %s 120 s (from its start)" % C.HOLDER)
    holder.runs(120)
    log.append("FILE %s p (dur %d), a session with %s up (s1)" % (C.HOLDER, dur, C.TARGET))
    holder.take_file(p, "p")
    rows = []
    t = 0
    for i in range(1, STARTS + 1):
        log.append("RUN %s %d s" % (C.HOLDER, GAP))
        holder.runs(GAP)
        t += GAP
        log.append("STOP %s; START %s at once (start %d, %d s after it took the file)" % (C.HOLDER, C.HOLDER, i, t))
        holder.restart(0)
        on_disk = [r for _b, r in holder.disk.values()]
        state = C.h_state(holder, kd_h, t_pid)
        sid = "s%d" % (i + 1)
        n = len(sent)
        holder.session_up(sid, t_pid)
        rows.append([i, t, on_disk, list(holder.passes), state, [x[1] for x in sent[n:]]])
    after = None
    if holder.passes:
        start = t
        while holder.passes:
            holder.runs(1)
            t += 1
        after = [t - start, t]
        log.append("(%s deleted p %d s after the tenth start, %d s after it took the file)" % (C.HOLDER, t - start, t))
    return OrderedDict([
        ("each start (n, s after the file, saved time on H's disk after the start, held, H's state for T, presented on "
         "the new session)", rows),
        ("left running: deleted (s after the tenth start, s after the file)", after),
        ("on H's disk at the end", list(holder.disk)),
        ("pass", C.HX(p)), ("lines", log)])


def cn175(g):
    a = loop(g, 3600, 0x95)
    b = loop(g, 600, 0x96)
    check(a, b)
    return OrderedDict([
        ("record", "node-pass-crash-loop"),
        ("rows", "CN175 (control draft 109, §10 \"At a start it counts 60 seconds against every pass it holds\")"),
        ("what", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("readings", ["no other save falls in a run of 30 seconds: the saves are on minutes of H's running time, which "
                      "each start begins again, and the take is 120 s after the first start",
                      "T accepted the pass on s1; on each later session it refuses it at step 8 (its id is in T's list)"]),
        ("(a) dur 3,600", a), ("(b) dur 600", b)])


def check(a, b):
    key = ("each start (n, s after the file, saved time on H's disk after the start, held, H's state for T, presented on "
           "the new session)")
    ra = a[key]
    assert [r[2] for r in ra] == [[60 * i] for i in range(1, 11)], ra
    assert all(r[3] == ["p"] and r[4] == "Passed" and r[5] == ["p"] for r in ra), ra
    assert ra[-1][1] == 300 and ra[-1][2] == [600], ra
    assert a["left running: deleted (s after the tenth start, s after the file)"] == [3000, 3300], a
    assert a["on H's disk at the end"] == [], a
    assert a["lines"].count("> PASSED alpha p") == 1 and a["lines"].count("> REFUSE alpha p") == 10, a["lines"]
    rb = b[key]
    assert [r[2] for r in rb[:9]] == [[60 * i] for i in range(1, 10)] and rb[8][2] == [540], rb
    assert rb[9][2:] == [[], [], "Expired", []], rb
    assert "> GONE bravo p (at the start: 540 saved and 60 counted, its dur 600 has run)" in b["lines"], b["lines"]
    assert b["left running: deleted (s after the tenth start, s after the file)"] is None, b
    assert b["on H's disk at the end"] == [], b


def main(out_dir, g=None):
    if g is None:
        from .tier1 import Gen
        here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        g = Gen(os.path.join(here, "cases", "control"))
        g.run()
    rec = cn175(g)
    with open(os.path.join(out_dir, "node-pass-crash-loop.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return rec["(a) dur 3,600"]["left running: deleted (s after the tenth start, s after the file)"]
