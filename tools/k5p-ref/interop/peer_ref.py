#!/usr/bin/env python3
"""The reference's interop peer: INTEROP.md §3 served from k5pref's clocked machine (k5pref.clock.TMachine).

It reads commands on stdin and writes lines on stdout; K5P datagrams go over one UDP socket on 127.0.0.1. Every random
value is asked of the driver (NEED/GIVE). Under clock=stepped it reads its socket only in a TURN; under clock=wall it runs
its own continuous clock. Python standard library only."""

import ipaddress
import os
import select
import socket
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from k5pref import clock as CK                      # noqa: E402
from k5pref import control as CT                    # noqa: E402
from k5pref import fixtures as F                    # noqa: E402
from k5pref import keyupdate as KU                  # noqa: E402
from k5pref import suites as SU                     # noqa: E402
from k5pref.handshake import INDEX_FURTHER_DRAWS, Identity, join_keys    # noqa: E402
from k5pref.mstime import ms                        # noqa: E402
from k5pref.responder import Roster, RosterEntry, Invite   # noqa: E402
from k5pref.wire import Drop, T_INIT, T_COOKIE_REQ, T_CONF, T_FRAG, T_DATA, T_RESP   # noqa: E402

LABELS = {"index_r": "index_r", "e_r": "e_r", "kem_m": "kem_m", "bk": "bk", "rk": "rk", "cookie_nonce": "cookie_nonce",
          "xid": "xid", "pair_m_R": "pair_m_R", "pair_m_O": "pair_m_O", "jitter": "jitter"}
# INTEROP.md §3.7 (the authors' ruling 4): a packet that authenticated and was then refused moved its replay window
REFUSED = ("4.9/ctype", "6/limited", "6/hub", "8.1", "8.1/ctype")
PAIR_KEY_CTYPES = range(0x01, 0x07)     # §3.7: pair-key frames get no deliver line


def step_code(step):
    """INTEROP.md §8 (the authors' ruling 3): one code for a packet to an index with no session, live or erased."""
    return "no-session" if step in ("4.5/no-session", "9.3") else step
REPLY_DESCS = ("RESP", "cookie reply", "ACK")
# tests/test_interop.py's mutants of this peer, to show the driver's comparison catches each kind of difference
MUTANT = sys.argv[sys.argv.index("--mutant") + 1] if "--mutant" in sys.argv else None       # handshake replies go where §4 says: to the source of what they answer


def addr_text(a):
    addr16, port = a
    ip = ipaddress.ip_address(addr16)
    if ip.version == 6 and ip.ipv4_mapped is not None:
        return "%s:%d" % (ip.ipv4_mapped, port)
    return ("[%s]:%d" if ip.version == 6 else "%s:%d") % (ip, port)


def parse_logical(text):
    host, port = text.rsplit(":", 1)
    host = host.strip("[]")
    return F.parse_addr(host), int(port)


def parse_real(text):
    host, port = text.rsplit(":", 1)
    return host.strip("[]"), int(port)


class Chan:
    """stdin read through our own buffer over the raw fd, so select (wall mode) never misses a line already read."""

    def __init__(self):
        self.out = sys.stdout
        self.fd = sys.stdin.fileno()
        self.buf = b""

    def write(self, line):
        self.out.write(line + "\n")
        self.out.flush()

    def has_line(self):
        return b"\n" in self.buf

    def readline(self):
        while b"\n" not in self.buf:
            chunk = os.read(self.fd, 1 << 20)
            if not chunk:
                raise SystemExit(0)
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        return line.decode("utf-8")

    def need(self, label, n):
        self.write("NEED %s %d" % (label, n))
        parts = self.readline().split(" ")
        if len(parts) != 2 or parts[0] != "GIVE":
            raise ProtocolError("give", "expected GIVE, got %r" % " ".join(parts))
        v = bytes.fromhex(parts[1]) if parts[1] != "-" else b""
        if len(v) != n:
            raise ProtocolError("give", "%s: %d bytes, %d wanted" % (label, len(v), n))
        return v


class ProtocolError(Exception):
    def __init__(self, word, text):
        super().__init__(text)
        self.word = word


class StubSim:
    """What TMachine asks of its Sim, with no tables: every value comes from the driver."""

    def __init__(self):
        self.k = 0
        self.ex = 0

    def hs_for_new(self, m):
        self.k += 1
        return self.k

    def ex_for_new(self, m):
        self.ex += 1
        return self.ex


class PeerMachine(CK.TMachine):
    def __init__(self, chan, *a, **kw):
        self.chan = chan
        super().__init__(*a, sim=StubSim(), **kw)

    def _rand(self, label, n):
        if MUTANT == "no-jitter" and label == "jitter":
            return b"\x00"                       # mutant: the jitter byte not asked for
        if label not in LABELS:
            raise ProtocolError("rand", "no interop label for %r" % label)
        return self.chan.need(LABELS[label], n)

    def _draw_index_i(self, k):
        """§4 (K5P drafts 65, 66): NEED index_i until it is unused locally, before anything else for the INIT; after 32
        further draws all in use, none (the machine stops)."""
        in_use = self.indexes_in_use()
        first = None
        for _ in range(1 + INDEX_FURTHER_DRAWS):
            idx = self.chan.need("index_i", 4)
            first = first or idx
            if idx not in in_use:
                return idx, first
        return None, first

    def _hs_inputs(self, k):
        """§4.1: the INIT's other fields in wire order, after its sender_index: E_i, the ML-KEM seed."""
        return {"e_i": self.chan.need("e_i", 32), "kem_seed": self.chan.need("kem_eph", 64)}


class Peer:
    def __init__(self):
        self.chan = Chan()
        self.idents = {}
        self.roster = Roster()
        self.admit = {}
        self.pairkeys = []
        self.invites = []
        self.real_of = {}          # logical (addr16, port) -> real (host, port)
        self.logical_of = {}       # real (host, port) -> logical
        self.m = None
        self.sock = None
        self.hand = []
        self.t = 0
        self.wall = False
        self.t0 = None
        self.snap = None

    # ------------------------------------------------------------------ lines
    def w(self, line):
        self.chan.write(line)

    def ok(self):
        self.w("OK")

    def run(self):
        while True:
            line = self.chan.readline()
            if not line.strip():
                continue
            words = line.split(" ")
            try:
                getattr(self, "cmd_" + words[0].replace("-", "_"))(words[1:])
            except ProtocolError as e:
                self.w("ERR %s %s" % (e.word, str(e).replace("\n", " ")))
            except AttributeError as e:
                if not hasattr(self, "cmd_" + words[0].replace("-", "_")):
                    self.w("ERR unknown %s" % words[0])
                else:
                    raise

    @staticmethod
    def kv(words):
        out = {}
        for x in words:
            if "=" in x:
                k, v = x.split("=", 1)
                out[k] = v
        return out

    # ------------------------------------------------------------------ opening and the world
    def cmd_HELLO(self, words):
        if words[:1] != ["1"]:
            raise ProtocolError("version", "only version 1")
        self.w("HELLO k5p-interop 1 impl=k5p-ref version=draft64")
        self.ok()

    def cmd_QUIT(self, words):
        self.ok()
        raise SystemExit(0)

    def cmd_NETWORK(self, words):
        kv = self.kv(words)
        if (bytes.fromhex(kv["id"]), int(kv["epoch"]), bytes.fromhex(kv["head"])) != (F.network_id, F.roster_epoch, F.roster_head):
            raise ProtocolError("unsupported", "the reference's machine is built on §10's network_id, epoch and head")
        self.ok()

    def cmd_IDENTITY(self, words):
        kv = self.kv(words[1:])
        self.idents[words[0]] = Identity(s=bytes.fromhex(kv["s"]), kem_seed=bytes.fromhex(kv["kem_seed"]),
                                         ed_pub=bytes.fromhex(kv["ed"]), mldsa_pub=bytes.fromhex(kv["mldsa"]))
        self.ok()

    def cmd_MEMBER(self, words):
        self.roster.add(RosterEntry(self.idents[words[0]], kind="member"))
        self.ok()

    def cmd_HUB(self, words):
        self.roster.add(RosterEntry(self.idents[words[0]], kind="hub"))
        self.ok()

    def cmd_ADMIT(self, words):
        self.admit[words[0]] = words[1]
        self.ok()

    def cmd_PAIRKEY(self, words):
        self.pairkeys.append(self.kv(words))
        self.ok()

    def cmd_INVITE(self, words):
        self.invites.append(self.kv(words)["code"])
        self.ok()

    def cmd_MAP(self, words):
        kv = self.kv(words)
        lg, real = parse_logical(kv["logical"]), parse_real(kv["real"])
        self.real_of[lg] = real
        self.logical_of[real] = lg
        self.ok()

    def cmd_START(self, words):
        kv = self.kv(words)
        me, peer = self.idents[kv["me"]], self.idents[kv["peer"]]
        if int(kv.get("lanes_offered", 2)) != 2 or int(kv.get("lanes_max", 2)) != 2:
            raise ProtocolError("unsupported", "the reference's machine offers and agrees 2 lanes")
        for name, ans in self.admit.items():
            pid = self.idents[name].peer_id
            if pid in self.roster.entries:
                self.roster.entries[pid].admit_answer = ans
        own = parse_logical(kv["logical"])
        self.m = PeerMachine(self.chan, kv["name"], me, peer, self.roster, addr=own)   # NEED bk, rk
        m = self.m
        # K5P draft 88 (§4.1): no setting chooses the suite; START gives the two lists it follows from (INTEROP.md §3.3)
        if "suite" in kv:
            raise ProtocolError("unsupported", "START gives each end's list (suites=, peer_suites=), not a suite (K5P draft 88)")
        try:
            m.suites = SU.parse(kv["suites"])
            m.peer_suites = None if kv["peer_suites"] == "-" else SU.parse(kv["peer_suites"])
        except (KeyError, ValueError) as e:
            raise ProtocolError("syntax", "START: suites= and peer_suites= are lists of suites (%s)" % e)
        if m.peer_suites is None and not kv.get("join"):
            raise ProtocolError("syntax", "START: peer_suites=- is for a joiner that holds no record of its hub")
        rate = int(kv.get("load_rate", 1000))
        if rate != m.resp.load_rate:
            from k5pref.responder import SourceBudget
            m.resp.load_rate = rate
            m.resp.source = SourceBudget(rate)
        m.resp.is_hub = kv.get("hub", "0") == "1"
        if kv.get("join"):
            m.join_code = kv["join"]
        for code in self.invites:
            iid, psk = join_keys(F.network_id, code)
            m.resp.invites[iid] = Invite(iid, psk)
        peers = [lg for lg in self.real_of if lg != own]
        m.peer_addr = peers[0] if peers else None
        for pk in self.pairkeys:
            from k5pref.pairkey import pair_key_id
            key = bytes.fromhex(pk["key"])
            setattr(m.store, pk["slot"], (key, pair_key_id(key)))
            m.pk.state = pk.get("state", "Idle")
            m.pk.key_made_at = 0.0
        self.wall = kv.get("clock", "stepped") == "wall"
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.snap = self.snapshot()
        self.w("READY port=%d" % self.sock.getsockname()[1])
        self.ok()
        if self.wall:
            self.t0 = time.monotonic()
            self.wall_loop()

    # ------------------------------------------------------------------ hand actions
    def cmd_HAND(self, words):
        if self.wall:
            self.do_hand(words, self.now())
            self.emit_diff(self.now())
        else:
            self.hand.append(words)
        self.ok()

    def do_hand(self, words, now):
        m = self.m
        what, kv = words[0], self.kv(words[1:])
        out = []
        if what == "HANDSHAKE":
            out = m.start_hs(now, "by hand")
        elif what == "SEND":
            out = self.send_data(int(kv["lane"]), int(kv["class"]), bytes.fromhex(kv["data"]), now)
        elif what == "CONTROL":
            out = self.send_control(int(kv["ctype"], 16), bytes.fromhex(kv["body"]) if kv["body"] != "-" else b"",
                                    kv.get("session"), now)
        elif what == "PHASE":
            s = m.current
            if s is not None:
                s.tx[int(kv["lane"])].sent_in_phase = KU.PHASE_PACKETS     # the next packet moves the phase (§7)
        elif what == "REFRESH":
            out = m._send(m.pk.trigger(now), now) if m.role == "R" else []
        elif what == "LOAD":
            m.resp.force_load = words[1] == "on"
        elif what == "SMALL":
            a = parse_logical(kv["addr"])
            if words[-1] == "on":
                m.small[a] = now
            else:
                m.small.pop(a, None)
        elif what == "ADMIT":
            name, ans = words[1], words[2]
            e = m.resp.roster.entries.get(self.idents[name].peer_id)
            if e is not None:
                e.admit_answer = ans
            if ans == "no":
                out = m.peer_suspended(now)
            else:
                out = m.admit_changed(ans, now)
        elif what == "LEASE":
            # INTEROP §3.5 (K5P drafts 69, 73): this machine's lease for that peer runs out or returns: admit(peer) is
            # control-only, or yes again (a control-only session made so by the lease is then normal, §5)
            ans = {"out": "control-only", "back": "yes"}[words[1]]
            e = m.resp.roster.entries.get(self.idents[kv["peer"]].peer_id)
            if e is not None:
                e.admit_answer = ans
            out = m.admit_changed(ans, now)
        elif what == "SUSPEND":
            # INTEROP §3.5 (K5P §2, drafts 69 and 72): a suspension comes into force, or ends, at this machine. At a hub
            # (peer=): its member is suspended (every session erased, the pair key kept) or the suspension ends (one
            # last HEAD on each door, then the door erased). At the member (me): it learns that it is suspended, or its
            # suspension ends (the door erased, and a handshake with the hub at once)
            on = words[-1] == "on"
            if "peer" in kv:
                if not m.resp.is_hub:
                    raise ProtocolError("unsupported", "SUSPEND peer= is a hub's (§2)")
                out = m.peer_suspended(now) if on else m.suspension_ended(now)
            elif words[1] == "me":
                out = m.learns_suspended(now) if on else m.member_suspension_ended(now)
            else:
                raise ProtocolError("hand", "SUSPEND needs peer=<name> or me")
        elif what == "RESTART":
            if kv.get("keep_keys", "1") != "1":
                raise ProtocolError("unsupported", "the reference's restart keeps the pair keys (§8.3)")
            m.restart_responder(now, b"", b"")      # the new responder draws bk and rk itself: NEED bk, NEED rk
            out = []
        else:
            raise ProtocolError("hand", "unknown hand action %s" % what)
        self.send_out(out or [], None)

    def send_data(self, lane, cls, data, now):
        m = self.m
        s = m.current
        if s is None or s.erased or m._expired(s, now):
            return self._no_session(now)
        if m.hub_ip_refused(s, now):
            # §6 (K5P draft 75): nothing is sent on a session with a hub; shown, not compared (§3.7)
            self.w("EVENT t=%d not-sent lane=%d class=%d step=6/hub" % (ms(now), lane, cls))
            return []
        if lane == 0 and cls == 0:
            return m._seal(s, data, now, "data")
        pkt = s.seal(data, lane=lane, flags=cls, now=now)
        s.ka_from = None
        if data and getattr(s, "dead_from", None) is None:
            s.dead_from = now
        return [("data", pkt)]

    def _no_session(self, now):
        m = self.m
        if m._any_session():
            return []
        if not m.want:
            m.want = True
        if m.hs is not None or not m._backoff_allows(now):
            return []
        return m.start_hs(now, "something to send, no session")

    def send_control(self, ctype, body, session, now):
        m = self.m
        if session:
            s = m.sessions.get(bytes.fromhex(session))
        else:
            s = m.control_session()                    # K5P draft 76, §5: which session carries a control frame
        if s is None or s.erased:
            self.w("EVENT t=%d not-sent ctype=%02x why=no-session" % (ms(now), ctype))
            return []
        try:
            return m._send([(s, ctype, body)], now)
        except Drop as d:
            self.w("EVENT t=%d not-sent ctype=%02x step=%s" % (ms(now), ctype, d.step))
            return []

    # ------------------------------------------------------------------ datagrams
    def send_out(self, out, reply_to):
        for desc, pkt in out:
            dst = reply_to if (reply_to is not None and (desc in REPLY_DESCS or desc.startswith("RESP fragment"))) \
                else self.m.peer_addr
            if MUTANT == "flip-conf" and pkt[0] == T_CONF:
                pkt = pkt[:-1] + bytes([pkt[-1] ^ 1])  # mutant: a CONF's last byte flipped
            self.w("SENT t=%d to=%s bytes=%s" % (ms(self.cur), addr_text(dst), pkt.hex()))
            self.sock.sendto(pkt, self.real_of[dst])

    def take(self, pkt, real, now):
        m = self.m
        src = self.logical_of.get(real)
        if src is None:
            raise ProtocolError("unmapped", "a datagram from %s:%d" % real)
        t = pkt[0] if pkt else -1
        desc = {T_INIT: "INIT", T_RESP: "RESP", T_CONF: "CONF", T_DATA: "data", T_COOKIE_REQ: "cookie request",
                T_FRAG: "fragment"}.get(t, "datagram")
        try:
            out = m.receive(desc, pkt, now, src=src)
            verdict = "verdict=%s" % ("taken" if MUTANT == "old-verdict" else "delivered")
        except Drop as d:
            code = step_code(d.step)
            out, verdict = [], "verdict=%s step=%s" % ("refused" if code in REFUSED else "dropped", code)
        self.w("RECV t=%d from=%s bytes=%s %s" % (ms(now), addr_text(src), pkt.hex(), verdict))
        self.emit_diff(now, pkt if t == T_DATA else None)
        self.send_out(out, src if t in (T_INIT, T_COOKIE_REQ, T_CONF, T_FRAG) else None)
        self.emit_diff(now)

    # ------------------------------------------------------------------ the stepped clock
    def cmd_TURN(self, words):
        kv = self.kv(words)
        now = int(kv["t"]) / 1000.0
        self.cur = now
        self.m.housekeeping(now)      # K5P §10 step (0) (draft 70): bk and rk (NEED bk, NEED rk), a static key's end
        n = int(kv["recv"])
        self.sock.settimeout(2.0)
        for _ in range(n):
            try:
                pkt, real = self.sock.recvfrom(65535)
            except socket.timeout:
                raise ProtocolError("recv", "fewer than %d datagrams arrived" % n)
            self.take(pkt, real, now)
        hand, self.hand = self.hand, []
        for words2 in hand:
            self.do_hand(words2, now)
            self.emit_diff(now)
        d = self.m.next_deadline()
        if d is not None and ms(d) <= ms(now):
            out = self.m.due(now)
            self.emit_diff(now)
            self.send_out(out, None)
            self.emit_diff(now)
        nd = self.m.next_deadline()
        self.w("END t=%d next=%s" % (ms(now), "none" if nd is None else str(ms(nd))))

    # ------------------------------------------------------------------ the wall clock
    def now(self):
        return int((time.monotonic() - self.t0) * 1000) / 1000.0

    def wall_loop(self):
        """§3.6, wall: the peer's own continuous clock; commands done at once; the socket read as datagrams come."""
        while True:
            now = self.now()
            self.cur = now
            self.m.rotate_keys(now)
            d = self.m.next_deadline()
            timeout = 0.05 if d is None else max(0.0, min(0.05, d - now))
            r, _w, _x = select.select([self.chan.fd, self.sock], [], [], 0 if self.chan.has_line() else timeout)
            now = self.now()
            self.cur = now
            if self.sock in r:
                pkt, real = self.sock.recvfrom(65535)
                self.take(pkt, real, now)
            if self.chan.has_line() or self.chan.fd in r:
                line = self.chan.readline()
                words = line.split(" ")
                if words[0] == "SYNC":
                    self.ok()
                elif words[0] == "QUIT":
                    self.ok()
                    raise SystemExit(0)
                else:
                    try:
                        getattr(self, "cmd_" + words[0])(words[1:])
                    except ProtocolError as e:
                        self.w("ERR %s %s" % (e.word, e))
            d = self.m.next_deadline()
            if d is not None and ms(d) <= ms(self.now()):
                now = self.now()
                self.cur = now
                out = self.m.due(now)
                self.emit_diff(now)
                self.send_out(out, None)
                self.emit_diff(now)

    # ------------------------------------------------------------------ inspection
    def cmd_HELD(self, words):
        m = self.m
        from k5pref.groupa81 import held_session
        if m.hs is not None:
            hs = m.hs
            names = [n for n in ("e_i", "dk_i", "rmk", "ss") if getattr(hs, n, None) is not None]
            if getattr(hs, "state_after_init", None) is not None or getattr(hs, "final_state", None) is not None:
                names += ["ck", "k"]
            if hs.state == "AwaitAck" and getattr(hs, "session", None) is not None:
                names += self.sess_words(hs.session)       # §3.8: from the CONF to the ACK, the handshake's scope
            self.w(("HELD handshake %s %s" % (hs.sender_index.hex(), " ".join(names))).rstrip())
        d = getattr(m.resp, "last_resp_detail", None) if not m.resp.tap else None
        resp_names = [k for k in ("e_r", "ss", "ck", "rmk", "psk") if d and d.get(k) is not None] + ["bk"]
        self.w("HELD responder %s" % " ".join(resp_names))
        for s in sorted(m.live(), key=lambda x: x.local_index):
            self.w("HELD session %s %s" % (s.local_index.hex(), " ".join(self.sess_words(s))))
        pk = []
        if m.role == "R" and m.pk.x is not None:
            pk.append("ss_R")
        if m.role == "O" and m.pk.x is not None:
            pk.append("tag_key")
        for slot in ("pending", "current", "previous"):
            if getattr(m.store, slot) is not None:
                pk.append(slot)
        self.w("HELD pairkey %s" % " ".join(pk))
        self.ok()

    @staticmethod
    def sess_words(s):
        words2 = [n for n in ("c_i2r", "c_r2i", "exporter") if vars(s).get(n) is not None]
        for L, tx in enumerate(s.tx):
            words2.append("send%d:ls%d" % (L, tx.phase))
            words2.append("key%ds:%d" % (L, tx.phase))
        for L, rx in enumerate(s.rx):
            words2 += ["recv%d:ls%d" % (L, q) for q in sorted(rx.ls)]
            if getattr(rx, "lookahead", None):
                words2 += ["recv%d:ls%d" % (L, q) for q in sorted(rx.lookahead)]
            words2 += ["key%dr:%d" % (L, q) for q in sorted(rx.keys)]
        return words2

    def cmd_STATUS(self, words):
        st = self.m.status()
        self.w("STATUS load_rate=%d" % st["LOAD_RATE"])
        self.w("STATUS load_rate_measured=%d" % int(st["LOAD_RATE measured"]))
        self.w("STATUS hand_handshakes=%d" % st["handshakes asked for by hand"])
        self.w("STATUS alarms=%d" % (len(self.m.alarms) + len(self.m.resp.alarms)))
        self.ok()

    # ------------------------------------------------------------------ events, by the change of state since the last step
    def snapshot(self):
        m = self.m
        sess = {}
        for idx, s in m.sessions.items():
            sess[idx] = dict(kind=s.kind, erased=s.erased, est=getattr(s, "established_at", None), role=getattr(s, "role", None),
                             remote=s.remote_index, lanes=s.lanes,
                             tx=[x.phase for x in s.tx], rx=[x.p for x in s.rx])
        hs = m.hs
        return dict(sess=sess, current=m.current.local_index if m.current is not None and not m.current.erased else None,
                    hs=(id(hs), hs.sender_index, getattr(hs, "reason", "")) if hs is not None else None,
                    pk=(m.pk.state, m.store.current[1] if m.store.current else None,
                        m.store.pending[1] if m.store.pending else None),
                    cookies={a: c[1] for a, c in m.cookies.items()}, small=set(m.small),
                    load=bool(m.resp.force_load or m.resp.load_until > self.cur),
                    alarms=(len(m.alarms), len(m.resp.alarms)), fired=len(m.fired), events=len(m.events),
                    delivered=len(m.delivered))

    def emit_diff(self, now, pkt=None):
        m, old = self.m, self.snap
        new = self.snapshot()
        t = ms(now)
        fired = [w for _t, w in m.fired[old["fired"]:]]
        logs = m.events[old["events"]:]
        text = fired + logs
        # a door is erased before the member's handshake that follows it (K5P §2, draft 69): its erase lines come first
        doors = [idx for idx in sorted(new["sess"]) if new["sess"][idx]["erased"] and old["sess"].get(idx) is not None
                 and not old["sess"][idx]["erased"] and any("erased the door session %s" % idx.hex() in x for x in text)]
        for idx in doors:
            self.w("EVENT t=%d erase local=%s why=door" % (t, idx.hex()))
        if new["hs"] != old["hs"]:
            if old["hs"] is not None and (new["hs"] is None or new["hs"][0] != old["hs"][0]):
                why = ("abandon" if any("abandoned" in x for x in text) else "admit" if any("erased the handshake" in x for x in text)
                       else "giveup" if any("given up" in x or "AwaitAck 5 s" in x for x in text) else "done")
                if why != "done":
                    self.w("EVENT t=%d hs-end index=%s why=%s" % (t, old["hs"][1].hex(), why))
            if new["hs"] is not None and (old["hs"] is None or new["hs"][0] != old["hs"][0]):
                r = new["hs"][2]
                why = ("hand" if r.startswith("by hand") else "door" if r.startswith("§2 (draft 69): the suspension ended")
                       else "rekey" if r.startswith("rekey") else "dead" if "DEAD_AFTER" in r
                       else "commit" if r.startswith("§8.5") else "want" if r.startswith("standing") else "phase250"
                       if r.startswith("phase 250") else "send")
                self.w("EVENT t=%d hs-start index=%s why=%s" % (t, new["hs"][1].hex(), why))
        for x in fired:
            if "INIT resend" in x or "resend at" in x:
                self.w("EVENT t=%d hs-resend index=%s what=%s" % (t, (m.hs.sender_index.hex() if m.hs else "-"),
                                                                   "fragments" if "small" in x else "init"))
            elif "CONF resend" in x:
                self.w("EVENT t=%d hs-resend index=%s what=conf" % (t, m.hs.sender_index.hex() if m.hs else "-"))
        for idx in sorted(new["sess"]):
            a, b = old["sess"].get(idx), new["sess"][idx]
            if b["est"] is not None and (a is None or a["est"] is None):
                self.w("EVENT t=%d est local=%s remote=%s kind=%s lanes=%d role=%s" % (t, idx.hex(), b["remote"].hex(), b["kind"],
                                                                                    b["lanes"], b["role"]))
        for idx in sorted(new["sess"]):
            a, b = old["sess"].get(idx), new["sess"][idx]
            if a is not None and a["kind"] == "control-only" and b["kind"] == "normal" and not b["erased"]:
                # INTEROP §3.7 (K5P drafts 69, 73): a control-only session made so by the lease is normal from now
                self.w("EVENT t=%d promote local=%s to=%s" % (t, idx.hex(), "current" if new["current"] == idx else "previous"))
        if new["current"] != old["current"] and new["current"] is not None:
            self.w("EVENT t=%d current local=%s" % (t, new["current"].hex()))
        for idx in sorted(new["sess"]):
            a, b = old["sess"].get(idx), new["sess"][idx]
            if b["erased"] and a is not None and not a["erased"] and idx not in doors:
                h = idx.hex()
                mine = [x for x in text if h in x]
                why = ("reject" if any("REJECT_AFTER" in x for x in mine) else "keep-previous" if any("KEEP_PREVIOUS" in x for x in mine)
                       else "restricted-after" if any("RESTRICTED_AFTER" in x for x in mine)
                       else "dead-after" if any("DEAD_AFTER: restricted session" in x for x in mine)   # K5P draft 103
                       else "normal-established" if any("normal session is Established" in x for x in mine)
                       else "fifth-previous" if any("fifth" in x for x in mine) else "admit" if any("the peer is" in x for x in mine)
                       else "slot" if a["kind"] == "restricted" else "other")
                self.w("EVENT t=%d erase local=%s why=%s" % (t, h, why))
        for idx in sorted(new["sess"]):
            a, b = old["sess"].get(idx), new["sess"][idx]
            if a is None:
                continue
            for L, (p0, p1) in enumerate(zip(a["tx"], b["tx"])):
                if p1 != p0:
                    self.w("EVENT t=%d phase local=%s lane=%d dir=send phase=%d" % (t, idx.hex(), L, p1))
            for L, (p0, p1) in enumerate(zip(a["rx"], b["rx"])):
                if p1 != p0:
                    self.w("EVENT t=%d phase local=%s lane=%d dir=recv phase=%d" % (t, idx.hex(), L, p1))
        for idx, kind, pt in m.delivered[old["delivered"]:]:
            lane, cls = (pkt[2], pkt[1] & 3) if pkt is not None else (0, 0)
            if kind == "control":
                try:
                    f = CT.parse(pt)
                    if f["ctype"] in PAIR_KEY_CTYPES:
                        continue                 # §3.7: pair-key frames are shown by pk events
                    data = (bytes([f["ctype"]]) + f["body"]).hex()
                except Drop:
                    data = pt.hex()
            elif kind == "ip":
                n = int.from_bytes(pt[2:4], "big") if pt[:1] and pt[0] >> 4 == 4 else len(pt)
                data = pt[:n].hex()
            else:
                data = "-"
            self.w("EVENT t=%d deliver local=%s lane=%d class=%d what=%s data=%s" % (t, idx.hex(), lane, cls, kind, data or "-"))
        for a in sorted(set(new["cookies"]) - set(old["cookies"])) + sorted(a for a in new["cookies"] if a in old["cookies"]
                                                                              and new["cookies"][a] != old["cookies"][a]):
            self.w("EVENT t=%d cookie stored addr=%s" % (t, addr_text(a)))
        for a in sorted(new["small"] - old["small"]):
            self.w("EVENT t=%d small addr=%s on" % (t, addr_text(a)))
        for a in sorted(old["small"] - new["small"]):
            self.w("EVENT t=%d small addr=%s off" % (t, addr_text(a)))
        if new["load"] != old["load"]:
            self.w("EVENT t=%d load %s" % (t, "on" if new["load"] else "off"))
        if new["pk"] != old["pk"]:
            st, cur, pend = new["pk"]
            key = cur if cur != old["pk"][1] and cur is not None else pend if pend != old["pk"][2] and pend is not None else None
            self.w("EVENT t=%d pk state=%s%s" % (t, st, (" key=%s" % key.hex()) if key else ""))
        for a in m.alarms[old["alarms"][0]:] + m.resp.alarms[old["alarms"][1]:]:
            self.w("EVENT t=%d alarm what=%s" % (t, "randomness" if a[0].startswith("randomness") else "wrong-tag"))
        self.snap = new


if __name__ == "__main__":
    # the machine's own state only: the vector printers' copies of secrets are off in a peer (HELD reads the machine)
    from k5pref.handshake import Initiator
    from k5pref.responder import Responder
    from k5pref import pairkey as PKM
    Initiator.tap = Responder.tap = PKM.Refresher.tap = PKM.Other.tap = False
    p = Peer()
    p.cur = 0.0
    try:
        p.run()
    except SystemExit:
        raise
