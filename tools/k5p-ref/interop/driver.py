#!/usr/bin/env python3
"""The interop driver (INTEROP.md §4): runs a scenario between two peers that serve the peer protocol, over UDP on
127.0.0.1 through its own relay sockets, on §10's clock (stepped) or the wall clock; records the transcript; checks the
wire against each sender's SENT lines and the scenario's own assertions; writes the oracle, or compares a run with it and
reports the first difference. Python standard library only.

  python3 -I interop/driver.py --scenario S1 --suite 2 --a "<peer A command>" --b "<peer B command>" [--oracle-out DIR]
  python3 -I interop/driver.py --all --oracle-out interop/oracle                 # ref-ref for every scenario: the oracle
  python3 -I interop/driver.py --all --compare interop/oracle --b "<k5-p peer>"   # a mixed run against the oracle
"""

import argparse
import json
import os
import select
import shlex
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
REF = "python3 -I %s" % shlex.quote(os.path.join(HERE, "peer_ref.py"))
LINE_TIMEOUT = 60.0


class Fault(Exception):
    """A fault of the driver or the environment (exit 2), or a peer's protocol error (a disagreement of kind protocol)."""

    def __init__(self, kind, text):
        super().__init__(text)
        self.kind = kind


class PeerProc:
    def __init__(self, name, command, rand, transcript):
        self.name = name
        self.errf = tempfile.TemporaryFile()
        self.p = subprocess.Popen(shlex.split(command), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=self.errf, text=True, bufsize=1, cwd=ROOT)
        self.fd = self.p.stdout.fileno()
        self.buf = b""
        self.rand = {k: list(v) for k, v in rand.items()}
        self.tr = transcript
        self.next = None
        self.port = None
        self.err = []

    def stderr_tail(self, n=4000):
        self.errf.seek(0)
        return self.errf.read()[-n:].decode("utf-8", "replace")

    def has_line(self):
        return b"\n" in self.buf

    def fill(self, timeout):
        """Read what the pipe holds into our own buffer (select sees the fd, never a text wrapper's hidden buffer)."""
        r, _w, _x = select.select([self.fd], [], [], timeout)
        if not r:
            return None
        chunk = os.read(self.fd, 1 << 20)
        self.buf += chunk
        return chunk

    def _readline(self):
        deadline = time.monotonic() + LINE_TIMEOUT
        while b"\n" not in self.buf:
            left = deadline - time.monotonic()
            if left <= 0:
                raise Fault("protocol", "peer %s: no line within %d s; its stderr ends:\n%s"
                            % (self.name, LINE_TIMEOUT, self.stderr_tail()))
            chunk = self.fill(left)
            if chunk == b"":
                raise Fault("protocol", "peer %s exited; its stderr ends:\n%s" % (self.name, self.stderr_tail()))
        line, self.buf = self.buf.split(b"\n", 1)
        return line.decode("utf-8")

    def give(self, label, n):
        q = self.rand.get(label)
        if not q:
            raise Fault("protocol", "peer %s asked for %s, which the scenario's table does not hold" % (self.name, label))
        v = q.pop(0) if len(q) > 1 else q[0]
        if len(v) != 2 * n:
            raise Fault("protocol", "peer %s asked for %s of %d bytes; the table's is %d" % (self.name, label, n, len(v) // 2))
        return v

    def cmd(self, line, t=None):
        """Write one command; read lines to its terminator, answering NEED; record every line."""
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()
        out = []
        while True:
            got = self._readline()
            w = got.split(" ")
            if w[0] == "NEED":
                self.tr.append([self.name, t, got])
                v = self.give(w[1], int(w[2]))
                self.p.stdin.write("GIVE %s\n" % v)
                self.p.stdin.flush()
                continue
            if w[0] == "ERR":
                self.tr.append([self.name, t, got])
                raise Fault("protocol", "peer %s answered %r to %r" % (self.name, got, line))
            if w[0] == "OK":
                return out
            out.append(got)
            if w[0] != "READY" and w[0] != "HELLO":
                self.tr.append([self.name, t, got])
            if w[0] == "END":
                kv = dict(x.split("=", 1) for x in w[1:])
                self.next = None if kv["next"] == "none" else int(kv["next"])
                return out

    def close(self):
        try:
            self.p.stdin.write("QUIT\n")
            self.p.stdin.flush()
            self.p.wait(timeout=5)
        except Exception:                 # noqa: BLE001
            self.p.kill()


def matches(rule, name, t, data, nth, nth_type):
    """A drop, duplicate or injection rule (scenario files, §7): every key it gives must hold of the datagram."""
    if rule.get("from") not in (None, name):
        return False
    checks = [("nth", nth), ("type", data[0] if data else None), ("nth_of_type", nth_type), ("at", t)]
    for k, v in checks:
        if k in rule and rule[k] != v:
            return False
    if "before_ms" in rule and not t < rule["before_ms"]:
        return False
    if "lane" in rule and (len(data) < 4 or data[2] != rule["lane"]):
        return False
    if "phase" in rule and (len(data) < 4 or data[3] != rule["phase"]):
        return False
    return True


class Run:
    def __init__(self, sc, suite, cmd_a, cmd_b):
        self.sc, self.suite = sc, suite
        self.tr = []                      # [peer, t, line]
        self.wire = []                    # dicts: n, t, from, to, bytes, fate
        self.cmds = {"A": cmd_a, "B": cmd_b}
        self.queue = []                   # [at, seq, dst peer, src logical, bytes]
        self.seq = 0
        self.sent_count = {"A": 0, "B": 0}
        self.type_count = {}
        self.by_sender = {"A": [], "B": []}

    # ------------------------------------------------------------------ setup
    def start(self):
        w = self.sc["world"]
        names = [n for n in ("A", "B") if n in w["peers"]]
        self.names = names
        addrs = [w["peers"][n]["logical"] for n in names] + list(w.get("attackers", []))
        self.relay = {}
        for a in addrs:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(("127.0.0.1", 0))
            s.setblocking(False)
            self.relay[a] = s
        self.owner = {w["peers"][n]["logical"]: n for n in names}
        self.peers = {}
        for n in names:
            cfg = w["peers"][n]
            p = PeerProc(n, self.cmds[n], self.sc["rand"].get(n, {}), self.tr)
            self.peers[n] = p
            p.cmd("HELLO 1")
            p.cmd("NETWORK id=%s epoch=%d head=%s" % (w["network"]["id"], w["network"]["epoch"], w["network"]["head"]))
            for iname, i in w["identities"].items():
                p.cmd("IDENTITY %s s=%s kem_seed=%s ed=%s mldsa=%s" % (iname, i["s"], i["kem_seed"], i["ed"], i["mldsa"]))
            for m in w.get("members", []):
                p.cmd("MEMBER %s" % m)
            for h in w.get("hubs", []):
                p.cmd("HUB %s" % h)
            for name, ans in cfg.get("admit", {}).items():
                p.cmd("ADMIT %s %s" % (name, ans))
            for pk in cfg.get("pairkeys", []):
                p.cmd("PAIRKEY " + " ".join("%s=%s" % kv for kv in pk.items()))
            for code in cfg.get("invites", []):
                p.cmd("INVITE code=%s" % code)
            for a in addrs:
                if a != cfg["logical"]:
                    p.cmd("MAP logical=%s real=127.0.0.1:%d" % (a, self.relay[a].getsockname()[1]))
            extra = (" join=%s" % cfg["join"]) if cfg.get("join") else ""
            own, held = self.lists(n)
            out = p.cmd("START name=%s me=%s peer=%s suites=%s peer_suites=%s lanes_offered=2 lanes_max=2 hub=%d "
                        "load_rate=%d clock=%s logical=%s%s"
                        % (n, cfg["me"], cfg["peer"], own, held, cfg.get("hub", 0), cfg.get("load_rate", 1000),
                           self.sc.get("clock", "stepped"), cfg["logical"], extra), t=0)
            p.port = int(next(x for x in out if x.startswith("READY")).split("=")[1])

    def lists(self, name):
        """K5P draft 88 (§4.1; INTEROP.md §3.3): each end's own list and the list of the record it holds for its peer. A
        run in suite 1 is one where both records list both suites; a run in suite 2 one where both list suite 2 alone
        (machines without hardware AES, control §3.3). Every peer here holds its peer's record: a joiner too, which is
        then a joiner that holds its hub's record (K5P L706: V3 in suite 1 is that)."""
        lst = "1,2" if self.suite == 1 else "2"
        return lst, lst

    # ------------------------------------------------------------------ the wire
    def _collect_sent(self, name, lines, t):
        """Each SENT line: the datagram must reach the relay socket of its destination, byte for byte (§4.1)."""
        for line in lines:
            w = line.split(" ")
            if w[0] != "SENT":
                continue
            kv = dict(x.split("=", 1) for x in w[1:])
            to, data = kv["to"], bytes.fromhex(kv["bytes"])
            sock = self.relay.get(to)
            if sock is None:
                raise Fault("protocol", "peer %s sent to %s, an address the scenario does not map" % (name, to))
            r, _w, _x = select.select([sock], [], [], 2.0)
            if not r:
                raise Fault("protocol", "peer %s's SENT to %s never arrived at the relay" % (name, to))
            got, src = sock.recvfrom(65535)
            if got != data or src[1] != self.peers[name].port:
                raise Fault("protocol", "the relay got %s from port %d; peer %s said SENT %s" % (got.hex(), src[1], name,
                                                                                                  data.hex()))
            self.sent_count[name] += 1
            nth = self.sent_count[name]
            key = (name, data[0] if data else None)
            self.type_count[key] = self.type_count.get(key, 0) + 1
            nth_type = self.type_count[key]
            entry = {"n": len(self.wire) + 1, "t": t, "from": name, "to": to, "bytes": kv["bytes"], "nth": nth}
            self.wire.append(entry)
            self.by_sender[name].append(data)
            dst = self.owner.get(to)
            if any(matches(d, name, t, data, nth, nth_type) for d in self.sc.get("drops", [])):
                entry["fate"] = "lost"
                continue
            if dst is None:
                entry["fate"] = "to an attacker's address"
                continue
            entry["fate"] = "delivered"
            src_logical = self.sc["world"]["peers"][name]["logical"]
            at = t + self.sc.get("latency_ms", 0)
            copies = 2 if any(matches(d, name, t, data, nth, nth_type) for d in self.sc.get("dups", [])) else 1
            if copies == 2:
                entry["fate"] = "delivered twice"
            for _ in range(copies):
                self.seq += 1
                self.queue.append([at, self.seq, dst, src_logical, data])

    def _inject(self, t):
        for inj in self.sc.get("injects", []):
            if inj["at"] == t and not inj.get("done"):
                inj["done"] = True
                if "bytes" in inj:
                    data = bytes.fromhex(inj["bytes"])
                elif "nth_of_type" in inj:
                    same = [d for d in self.by_sender[inj["of"]] if d[0] == inj["type"]]
                    if len(same) < inj["nth_of_type"]:
                        raise Fault("protocol", "the injection names %s's datagram of type %d no. %d, never sent"
                                    % (inj["of"], inj["type"], inj["nth_of_type"]))
                    data = same[inj["nth_of_type"] - 1]
                else:
                    data = self.by_sender[inj["of"]][inj["nth"] - 1]
                self.seq += 1
                self.queue.append([t, self.seq, inj["to"], inj["from"], data])
                self.wire.append({"n": len(self.wire) + 1, "t": t, "from": "driver",
                                  "to": self.sc["world"]["peers"][inj["to"]]["logical"], "as": inj["from"],
                                  "bytes": data.hex(), "fate": "injected"})

    # ------------------------------------------------------------------ the stepped schedule (§3.6, §10)
    def turn(self, name, t):
        p = self.peers[name]
        due = sorted([q for q in self.queue if q[2] == name and q[0] <= t], key=lambda q: q[1])
        hands = [h for h in self.sc.get("hand", []) if h[0] == t and h[1] == name and not (len(h) > 3 and h[3])]
        timer = p.next is not None and p.next <= t
        if not (due or hands or timer):
            return False
        for q in due:
            self.queue.remove(q)
            self.relay[q[3]].sendto(q[4], ("127.0.0.1", p.port))
        for h in hands:
            h.append(True)
            p.cmd("HAND %s" % h[2], t=t)
        lines = p.cmd("TURN t=%d recv=%d" % (t, len(due)), t=t)
        self._collect_sent(name, lines, t)
        return True

    def run_stepped(self):
        end = self.sc["end_ms"]
        t = 0
        while True:
            self._inject(t)
            for _ in range(10000):
                progressed = False
                for name in self.names:
                    progressed |= self.turn(name, t)
                if not progressed:
                    break
            else:
                raise Fault("protocol", "no quiescence at t=%d" % t)
            cands = [q[0] for q in self.queue] + [h[0] for h in self.sc.get("hand", []) if not (len(h) > 3 and h[3])]
            cands += [i["at"] for i in self.sc.get("injects", []) if not i.get("done")]
            cands += [p.next for p in self.peers.values() if p.next is not None]
            cands = [c for c in cands if c > t]
            if not cands or min(cands) > end:
                break
            t = min(cands)
        self.t_end = t

    # ------------------------------------------------------------------ the wall clock (S13)
    def run_wall(self):
        t0 = time.monotonic()
        end = self.sc["end_ms"] / 1000.0
        hands = sorted(self.sc.get("hand", []), key=lambda h: h[0])
        socks = list(self.relay.values())
        outs = {p.fd: p for p in self.peers.values()}
        while True:
            now = time.monotonic() - t0
            while hands and hands[0][0] / 1000.0 <= now:
                h = hands.pop(0)
                p = self.peers[h[1]]
                p.p.stdin.write("HAND %s\n" % h[2])
                p.p.stdin.flush()
            if now > end:
                break
            r, _w, _x = select.select(socks + list(outs), [], [], 0.01)
            for s in r:
                if s in outs:
                    p = outs[s]
                    if p.fill(0) == b"":
                        raise Fault("protocol", "peer %s exited; its stderr ends:\n%s" % (p.name, p.stderr_tail()))
                    while p.has_line():
                        line = p._readline()
                        if line.startswith("NEED"):
                            w = line.split(" ")
                            self.tr.append([p.name, None, line])
                            p.p.stdin.write("GIVE %s\n" % p.give(w[1], int(w[2])))
                            p.p.stdin.flush()
                        elif line.startswith("ERR"):
                            raise Fault("protocol", "peer %s: %s" % (p.name, line))
                        elif line and line != "OK":
                            self.tr.append([p.name, None, line])
                    continue
                data, src = s.recvfrom(65535)
                to = next(a for a, x in self.relay.items() if x is s)
                frm = next(n for n, p in self.peers.items() if p.port == src[1])
                self.wire.append({"n": len(self.wire) + 1, "t": int(now * 1000), "from": frm, "to": to, "bytes": data.hex(),
                                  "fate": "delivered"})
                dst = self.owner.get(to)
                if dst is not None:
                    self.relay[self.sc["world"]["peers"][frm]["logical"]].sendto(data, ("127.0.0.1", self.peers[dst].port))
        for p in self.peers.values():
            p.p.stdin.write("SYNC\n")
            p.p.stdin.flush()
            while True:
                line = p._readline()
                if line == "OK":
                    break
                if line:
                    self.tr.append([p.name, None, line])
        self.t_end = int(end * 1000)

    def inspect(self):
        for n in self.names:
            for c in ("HELD", "STATUS"):
                self.peers[n].cmd(c, t=self.t_end)

    def go(self):
        try:
            self.start()
            if self.sc.get("clock", "stepped") == "wall":
                self.run_wall()
            else:
                self.run_stepped()
            if self.sc.get("inspect", True):
                self.inspect()
        finally:
            for p in getattr(self, "peers", {}).values():
                p.close()
            for s in getattr(self, "relay", {}).values():
                s.close()
        return {"scenario": self.sc["id"], "suite": self.suite, "transcript": self.tr, "wire": self.wire}


# ------------------------------------------------------------------ comparison (§5) and the report (§6)

COMPARED_EVENTS = ("hs-start", "hs-resend", "hs-end", "est", "erase", "current", "phase", "deliver", "cookie", "small",
                   "load", "pk", "alarm")


def norm(line):
    """A line as §5 compares it: NEED by label and length; HELD as a set of names within its scope."""
    w = line.split(" ")
    if w[0] == "NEED":
        return " ".join(w[:3])
    if w[0] == "HELD":
        n = 3 if w[1] in ("handshake", "session") else 2
        return " ".join(w[:n] + sorted(w[n:]))
    return line


def canonical(transcript, name):
    """§5's order (the authors' ruling 5): a peer's lines cut into turns at END; in each turn the NEED lines are one ordered
    stream; the rest is cut into inputs at each RECV line, and within an input the SENT lines and the compared EVENT lines
    are two separate ordered streams. Returns [(t, text, index in the peer's transcript)] in the order compared."""
    mine = [(t, l, i + 1) for i, (t, l) in enumerate((t, l) for p, t, l in transcript if p == name)]
    turns, cur = [], []
    for x in mine:
        cur.append(x)
        if x[1].startswith("END "):
            turns.append(cur)
            cur = []
    if cur:
        turns.append(cur)
    out = []
    for turn in turns:
        out += [(t, norm(l), i) for t, l, i in turn if l.startswith("NEED ")]
        inputs = [[]]
        for x in turn:
            if x[1].startswith("RECV "):
                inputs.append([x])
            elif not x[1].startswith("NEED "):
                inputs[-1].append(x)
        for inp in inputs:
            heads = [x for x in inp if x[1].startswith("RECV ")]
            sent = [x for x in inp if x[1].startswith("SENT ")]
            ev = [x for x in inp if x[1].startswith("EVENT ") and x[1].split(" ")[2] in COMPARED_EVENTS]
            rest = [x for x in inp if x[1].split(" ")[0] in ("HELD", "STATUS", "END", "ERR")]
            out += [(t, norm(l), i) for t, l, i in heads + sent + ev + rest]
    return out


def compare(oracle, got):
    """The first compared item that differs (§5), peer A's lines first, then B's; None if equal."""
    for name in ("A", "B"):
        a, b = canonical(oracle["transcript"], name), canonical(got["transcript"], name)
        for i in range(max(len(a), len(b))):
            x = a[i] if i < len(a) else None
            y = b[i] if i < len(b) else None
            if (x and x[:2]) != (y and y[:2]):
                return {"peer": name, "line": (y or x)[2], "oracle": x and list(x[:2]), "got": y and list(y[:2]),
                        "before": [list(z[:2]) for z in a[max(0, i - 5):i]], "kind": kind_of(x, y)}
    return None


def kind_of(x, y):
    if x is None or y is None:
        return "missing" if y is None else "extra"
    a, b = x[1].split(" "), y[1].split(" ")
    if a[0] != b[0]:
        if "ERR" in (a[0], b[0]):
            return "protocol"
        if a[0] in ("SENT", "RECV"):
            return "missing"
        if b[0] in ("SENT", "RECV"):
            return "extra"
        return "event"
    if a[0] in ("SENT", "RECV"):
        da = dict(z.split("=", 1) for z in a[1:] if "=" in z)
        db = dict(z.split("=", 1) for z in b[1:] if "=" in z)
        if da.get("bytes") != db.get("bytes"):
            return "bytes"
        if da.get("verdict") != db.get("verdict"):
            return "verdict"
        if da.get("step") != db.get("step"):
            return "step"
        return "timing"
    return {"NEED": "need", "HELD": "held", "END": "timing"}.get(a[0], "event")


def first_diff_offset(a, b):
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            return i
    return min(len(a), len(b)) if len(a) != len(b) else None


def report(out_dir, sc, suite, run_name, diff):
    os.makedirs(out_dir, exist_ok=True)
    lines = ["scenario:   %s (%s), suite %d" % (sc["id"], sc["title"], suite), "run:        %s" % run_name,
             "where:      peer %s, line %d of its transcript, t = %s ms" % (diff["peer"], diff["line"],
                                                                         (diff["oracle"] or diff["got"])[0]),
             "kind:       %s" % diff["kind"],
             "oracle:     %s" % (diff["oracle"][1] if diff["oracle"] else "(nothing)"),
             "got:        %s" % (diff["got"][1] if diff["got"] else "(nothing)")]
    if diff["kind"] == "bytes":
        ba = bytes.fromhex(dict(z.split("=", 1) for z in diff["oracle"][1].split(" ")[1:] if "=" in z)["bytes"])
        bb = bytes.fromhex(dict(z.split("=", 1) for z in diff["got"][1].split(" ")[1:] if "=" in z)["bytes"])
        lines.append("first differing offset: %s" % first_diff_offset(ba, bb))
    lines.append("before it:")
    lines += ["    %s" % x[1] for x in diff["before"]]
    with open(os.path.join(out_dir, "REPORT.md"), "w") as f:
        f.write("\n".join(lines) + "\n")
    with open(os.path.join(out_dir, "REPORT.json"), "w") as f:
        json.dump(dict(diff, scenario=sc["id"], suite=suite, run=run_name), f, indent=1)
    return "\n".join(lines)


def load_scenario(sid):
    with open(os.path.join(HERE, "scenarios", "%s.json" % sid)) as f:
        return json.load(f)


def all_ids():
    return sorted(f[:-5] for f in os.listdir(os.path.join(HERE, "scenarios")) if f.endswith(".json"))


def main(argv=None):
    from interop import checks
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--suite", type=int)
    ap.add_argument("--a", default=REF)
    ap.add_argument("--b", default=REF)
    ap.add_argument("--oracle-out")
    ap.add_argument("--compare")
    ap.add_argument("--out", default="/tmp/k5p-interop")
    args = ap.parse_args(argv)
    ids = all_ids() if args.all else [args.scenario]
    failures = 0
    for sid in ids:
        sc0 = load_scenario(sid)
        for suite in ([args.suite] if args.suite else sc0["suites"]):
            sc = load_scenario(sid)
            label = "%s suite %d" % (sid, suite)
            try:
                res = Run(sc, suite, args.a, args.b).go()
            except Fault as e:
                print("FAULT %s: %s: %s" % (label, e.kind, e))
                failures += 1
                continue
            problems = checks.check(sc, suite, res)
            if problems:
                failures += 1
                print("CHECK FAILED %s:" % label)
                for p in problems:
                    print("    " + p)
            else:
                print("CHECKS PASS %s (%d datagrams, %d lines)" % (label, len(res["wire"]), len(res["transcript"])))
            if args.oracle_out and sc.get("clock", "stepped") == "stepped":     # a wall-clock run is not reproducible
                os.makedirs(args.oracle_out, exist_ok=True)
                with open(os.path.join(args.oracle_out, "%s-suite%d.json" % (sid, suite)), "w") as f:
                    json.dump(res, f, indent=1)
                    f.write("\n")
            if args.compare and sc.get("clock", "stepped") == "stepped":
                with open(os.path.join(args.compare, "%s-suite%d.json" % (sid, suite))) as f:
                    oracle = json.load(f)
                diff = compare(oracle, res)
                if diff is not None:
                    failures += 1
                    print(report(os.path.join(args.out, "%s-suite%d" % (sid, suite)), sc, suite,
                                 "A=%s B=%s" % (args.a, args.b), diff))
                else:
                    print("EQUAL TO THE ORACLE %s" % label)
    print("SCENARIO RUNS FAILED %d" % failures)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
