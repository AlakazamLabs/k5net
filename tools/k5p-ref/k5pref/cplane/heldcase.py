"""Part KH, the end of a hold (control §4.3 "When a hold ends", "Held re-roots", the veto; §5.4 the objection, drafts 65
and 70; §8.1 GET_HELD and HELD_END), from the spec, and a runner for the tier 2 cases t2-kh-* in the format of the
README's section "The log format of a hold's-end case".

The machine m1 (Machine):
- An answer to GET_HELD ends at its HELD_END, and only then: a HEAD never ends it, and frames may come in any order.
- A HELD_END counts only if its nonce is one m1 sent that hub on this session; and it counts for a held re-root only if its
  ask went out after THAT re-root's hold ended. One that counts for no re-root m1 still holds is IGNOREd.
- It is whole when the responder's base is another's; or, on m1's base, when m1 has everything it names: every named key
  vetoed in force here (by an object or by the base's list); every named objected key that binds (it approves a re-root m1
  holds under step 3's hold) objected here; every named re-root held, applied, or given. A named re-root never given is
  asked for by name. An answer that is not whole, if it answers m1's last ask to that hub, is followed by a new ask; one
  that becomes whole later (the missing piece arrives) is counted then.
- A held re-root is applied when the whole answers that count for it come from more than half of the hub list; a machine
  that is a hub counts what it holds itself as one (after CHECK). Applying drops every other held re-root.
- A veto of its base drops every step-2 hold its key approves; an objection valid for its base marks its two keys (each
  newly marked key a line) and drops every step-3 hold either key approves. Nothing is counted or evicted.

The hubs answer GET_HELD by §8.1: each veto object for their base, each objection, each held re-root, HEAD, then HELD_END
naming the vetoes in force (objects and their base's list), the objected keys, and the held re-roots. Each rule is a
method of its own, so a test can put a mutation in place of each."""

import json
import os
import re
from collections import OrderedDict


def _keys(s):
    return [] if s in ("-", "()") else [k for k in s.strip("()").replace("'", "").replace(" ", "").split(",") if k]


def _join(xs):
    return ",".join(xs) if xs else "-"


class Hub:
    def __init__(self, name, base, base_list):
        self.name, self.base, self.base_list = name, base, list(base_list)
        self.vetoes, self.objections, self.held = [], [], []     # keys; (re-root, keys); re-roots
        self.hostile = None

    def keep_objection(self, rr, keys):
        """§5.4: saved only if it marks a key not marked already; never evicted."""
        marked = {k for _r, ks in self.objections for k in ks}
        if all(k in marked for k in keys):
            return False
        self.objections.append((rr, list(keys)))
        return True

    def answer(self, n):
        """§8.1: OBJECTION frames (vetoes, then objections), the held re-roots, HEAD, HELD_END."""
        if self.hostile == "silent":
            return []
        if self.hostile == "withholds":
            return [("END", str(n), self.base, "-", "-", "-")]
        out = []
        if self.hostile != "names":
            out += [("VETO", k, self.base) for k in self.vetoes]
            out += [("OBJ", rr, _join(ks), self.base) for rr, ks in self.objections]
            out += [("RR", r) for r in self.held]
        out.append(("HEAD",))
        vet = sorted(set(self.vetoes) | set(self.base_list))
        obj = sorted({k for _r, ks in self.objections for k in ks})
        out.append(("END", str(n), self.base, _join(vet), _join(obj), _join(self.held)))
        return out


class Machine:
    def __init__(self, name, base, base_list, hublist, log):
        self.name, self.base, self.log = name, base, log
        self.vetoed = list(base_list)            # in force: the base's list, then objects as they come
        self.objected = []
        self.held = OrderedDict()                # re-root -> {"keys", "form", "ended": order or None}
        self.given = set()
        self.applied = None
        self.hublist = list(hublist)
        self.nonce = {}                          # hub -> last nonce sent
        self.asks = {}                           # (hub, n) -> the re-roots whose hold had ended when it went out
        self.pending = OrderedDict()             # (hub, n) -> the END's fields, not whole yet
        self.counted = []                        # (hub, n) counted
        self.counts = {}                         # re-root -> set of hubs whose whole answer counts for it
        self.asked_by_name = set()
        self.ended_order = 0

    def emit(self, *w):
        self.log.append("> " + " ".join(str(x) for x in w))

    # ---- the hold
    def hold(self, rr, keys, form, over):
        self.held[rr] = {"keys": list(keys), "form": form, "ended": None}
        if over:
            self.hold_ends(rr, quiet=True)

    def hold_ends(self, rr, quiet=False):
        if rr in self.held:
            self.ended_order += 1
            self.held[rr]["ended"] = self.ended_order

    def ask(self, hub, send):
        n = self.nonce.get(hub, 0) + 1
        self.nonce[hub] = n
        self.asks[(hub, n)] = {r for r, h in self.held.items() if h["ended"] is not None}
        send(self.name, hub, ("ASK", str(n)))

    # ---- frames from a hub
    def ends_answer(self, frame):
        """Only a HELD_END ends an answer."""
        return frame[0] == "END"

    def which_ask(self, hub, n):
        """The ask a HELD_END answers: the one with its nonce, which this machine sent that hub on this session; or
        None (dropped and counted)."""
        return n if (hub, n) in self.asks else None

    def binds(self, key):
        """A named objected key binds only when it approves a re-root held under step 3's hold."""
        return any(h["form"] == "new" and key in h["keys"] for h in self.held.values())

    def named_objected(self, objected):
        return objected

    def enough(self, count):
        """More than half of the hub list."""
        return count * 2 > len(self.hublist)

    def counts_for(self, hub, n):
        return [r for r in self.asks.get((hub, n), ()) if r in self.held]

    def whole(self, base, vetoes, objected, held):
        if base != self.base:
            return True
        if any(k not in self.vetoed for k in vetoes):
            return False
        if any(self.binds(k) and k not in self.objected for k in self.named_objected(objected)):
            return False
        return all(r in self.held or r == self.applied or r in self.given for r in held)

    def receive(self, hub, frame, send):
        kind = frame[0]
        if kind == "VETO":
            self.on_veto(frame[1], frame[2])
        elif kind == "OBJ":
            self.on_objection(frame[1], _keys(frame[2]), frame[3])
        elif kind == "RR":
            if frame[1] not in self.given and frame[1] not in self.held and frame[1] != self.applied:
                self.given.add(frame[1])
                self.emit("GIVEN", self.name, frame[1])
                self.recheck(send)
        elif self.ends_answer(frame):
            self.on_end(hub, frame, send)

    def on_veto(self, key, base):
        if base != self.base or key in self.vetoed:
            return
        self.vetoed.append(key)
        self.emit("VETOED", self.name, key)
        for r in [r for r, h in self.held.items() if h["form"] == "one" and key in h["keys"]]:
            self.drop(r)

    def on_objection(self, rr, keys, base):
        if base != self.base:
            return
        new = [k for k in keys if k not in self.objected]
        if not new:
            return
        for k in new:
            self.objected.append(k)
            self.emit("OBJECTED", self.name, k)
        for r in [r for r, h in self.held.items() if h["form"] == "new" and set(h["keys"]) & set(self.objected)]:
            self.drop(r)

    def drop(self, r):
        del self.held[r]
        self.emit("DROP", self.name, r)

    def on_end(self, hub, frame, send):
        if frame[0] == "END":
            _e, n, base, vetoes, objected, held = frame
            n = int(n)
        else:                                            # (a mutation: an answer ended by a HEAD)
            n = self.nonce.get(hub)
            if n is None:
                return
            base, vetoes, objected, held = self.base, "-", "-", "-"
        a = self.which_ask(hub, n)
        if a is None or not self.counts_for(hub, a):
            self.emit("IGNORE", self.name, hub, n)
            return
        n = a
        fields = (base, _keys(vetoes), _keys(objected), _keys(held))
        if self.whole(*fields):
            self.count(hub, n)
            return
        self.pending[(hub, n)] = fields
        for r in fields[3]:
            if r not in self.held and r != self.applied and r not in self.given and r not in self.asked_by_name:
                self.asked_by_name.add(r)
                send(self.name, hub, ("GET", r))
        if n == self.nonce.get(hub):
            self.ask(hub, send)

    def count(self, hub, n):
        self.pending.pop((hub, n), None)
        self.emit("WHOLE", self.name, hub, n)
        self.counted.append((hub, n))
        for r in self.counts_for(hub, n):
            self.counts.setdefault(r, set()).add(hub)
        self.try_apply()

    def recheck(self, send):
        for (hub, n), fields in list(self.pending.items()):
            if not self.counts_for(hub, n):
                continue
            if self.whole(*fields):
                self.count(hub, n)

    def check_self(self):
        """CHECK: a machine that is a hub counts what it holds itself as one whole answer, for each ended hold."""
        if self.name in self.hublist:
            for r, h in self.held.items():
                if h["ended"] is not None:
                    self.counts.setdefault(r, set()).add(self.name)
            self.try_apply()

    def try_apply(self):
        for r, h in list(self.held.items()):
            if h["ended"] is not None and self.enough(len(self.counts.get(r, ()))):
                del self.held[r]
                self.applied = r
                self.emit("APPLY", self.name, r)
                for other in list(self.held):
                    self.drop(other)
                return

    def restart(self):
        self.nonce, self.asks, self.pending, self.counted, self.counts = {}, {}, OrderedDict(), [], {}

    def session_end(self, hub):
        for k in [k for k in self.asks if k[0] == hub]:
            del self.asks[k]
            self.pending.pop(k, None)

    def end_state(self):
        return OrderedDict([("applied", self.applied), ("holds (held re-roots)", list(self.held)),
                            ("vetoed in force", sorted(self.vetoed)), ("objected keys", sorted(self.objected)),
                            ("answers counted (hub, nonce)", [[h, n] for h, n in self.counted])])


def fmt(frame):
    return " ".join(frame)


def run_case(case):
    defs = [d.split() for d in case["definitions"]]
    hublist = next(d[1] for d in defs if d[0] == "HUBLIST").split(",")
    parties = {d[1]: (d[2], _keys(d[3])) for d in defs if d[0] == "PARTY"}
    log = []
    base, blist = parties["m1"]
    m = Machine("m1", base, blist, hublist, log)
    hubs = {}
    for n, (b, bl) in parties.items():
        if n != "m1":
            hubs[n] = Hub(n, b, bl)
    for d in defs:
        if d[0] == "HELD" and d[1] == "m1":
            m.hold(d[2], _keys(d[3]), d[4], d[5] == "over")
        elif d[0] == "HUBHAS":
            h = hubs[d[1]]
            if d[2] == "veto":
                h.vetoes.append(d[3])
            elif d[2] == "held":
                h.held.append(d[3])
            elif d[2] == "obj":
                h.keep_objection(d[3], _keys(d[4]))
        elif d[0] == "HOSTILE":
            hubs[d[1]].hostile = d[2]
        elif d[0] == ">" and d[1] == "GIVEN":
            m.given.add(d[3])
    flight = []                                        # [(from, to, frame)]

    def send(frm, to, frame):
        log.append("> SEND %s %s %s" % (frm, to, fmt(frame)))
        flight.append((frm, to, frame))

    def take(frm, to, kind, arg):
        for i, (a, b, f) in enumerate(flight):
            if a == frm and b == to and f[0] == kind and (arg is None or f[1] == arg):
                return flight.pop(i)[2]
        raise AssertionError("no %s %s->%s %s in flight" % (kind, frm, to, arg))

    trace_inputs = [l for l in case["trace"] if l.startswith(("PUBLISH ",))]
    for ev in case["events"]:
        w = ev.split()
        if w[0] == "ASK":
            m.ask(w[1], send)
        elif w[0] == "OWNHEAD":
            log.append("OWNHEAD %s m1" % w[1])
            send(w[1], "m1", ("HEAD",))
        elif w[0] in ("RECV", "LOSE"):
            frm, to, kind = w[1], w[2], w[3]
            arg = w[4] if len(w) > 4 else None
            f = take(frm, to, kind, arg)
            if w[0] == "LOSE":
                log.append("LOSE %s %s %s" % (frm, to, fmt(f)))
                continue
            log.append("RECV %s %s %s" % (to, frm, fmt(f)))
            if to == "m1":
                m.receive(frm, f, send)
            else:
                h = hubs[to]
                if kind == "ASK":
                    for fr in h.answer(int(f[1])):
                        send(to, "m1", fr)
                elif kind == "GET" and f[1] in h.held:
                    send(to, "m1", ("RR", f[1]))
        elif w[0] == "PUBLISH":
            line = trace_inputs.pop(0)                 # the case's input line names the hub and the key
            _p, hub, key = line.split()
            log.append(line)
            h = hubs[hub]
            if key not in h.vetoes:
                h.vetoes.append(key)
                send(hub, "m1", ("VETO", key, h.base))  # §4.3: passed on at once
        elif w[0] == "FEED":
            hub, rr = w[1], w[2]
            keys = _keys(ev.split(None, 3)[3])
            log.append("FEED %s %s %s" % (hub, rr, _join(keys)))
            if hubs[hub].keep_objection(rr, keys):
                send(hub, "m1", ("OBJ", rr, _join(keys), hubs[hub].base))
        elif w[0] == "FORGE":
            hub = w[1]
            t = [x.strip(" '()") for x in ev.split(None, 2)[2].strip("()").split(",")]
            log.append("FORGE %s m1" % hub)
            send(hub, "m1", ("END", t[1], t[2], "-", "-", "-"))
        elif w[0] == "HOLDEND":
            log.append("HOLDEND m1 %s" % w[1])
            m.hold_ends(w[1])
        elif w[0] == "CHECK":
            log.append("CHECK m1")
            m.check_self()
        elif w[0] == "RESTART":
            log.append("RESTART m1")
            m.restart()
        elif w[0] == "SESSIONEND":
            log.append("SESSIONEND m1 %s" % w[2])
            m.session_end(w[2])
            flight[:] = [x for x in flight if {x[0], x[1]} != {"m1", w[2]}]
        else:
            raise AssertionError("an event this runner does not know: " + ev)
    return log, m.end_state()


def mine(lines):
    """The machine's own lines (the harness compares these)."""
    return [l for l in lines if re.match(r"> \S+ m1 ", l)]


def judge(case):
    log, end = run_case(case)
    want_end = case["at the end"]["m1"]
    return OrderedDict([("trace agrees", log == case["trace"]),
                        ("m1's lines agree", mine(log) == mine(case["trace"])),
                        ("at the end agrees", json.loads(json.dumps(end)) == want_end),
                        ("log", log), ("at the end", end)])


def main(cases_dir, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    summary = OrderedDict()
    t2 = os.path.join(cases_dir, "tier2")
    for fn in sorted(os.listdir(t2)):
        if not (fn.startswith("t2-kh-") and fn.endswith(".json")):
            continue
        with open(os.path.join(t2, fn)) as f:
            case = json.load(f)
        r = judge(case)
        ok = r["m1's lines agree"] and r["at the end agrees"]
        summary[case["id"]] = ("agrees" if ok else "DISAGREES") + ("" if r["trace agrees"] else " (the hubs' lines differ)")
        rec = OrderedDict([("case", case["id"]), ("rows", case.get("rows")), ("what", case["what"]),
                           ("trace agrees", r["trace agrees"]), ("m1's lines agree", r["m1's lines agree"]),
                           ("at the end agrees", r["at the end agrees"]), ("log", r["log"]), ("at the end", r["at the end"])])
        with open(os.path.join(out_dir, fn), "w") as f:
            json.dump(rec, f, indent=1)
            f.write("\n")
    return summary
