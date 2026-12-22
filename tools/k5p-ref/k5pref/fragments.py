"""Handshake fragments for paths under 1400 bytes (§4.8)."""

from collections import OrderedDict

from .primitives import HASH, MAC, ct_eq
from .handshake import INIT_LEN, RESP_LEN, resp_frag_key
from .wire import T_FRAG, T_INIT, T_RESP, VERSION, le32, rd32, Drop, is_v4, source_ok

SEEN_SECONDS = 240
SEEN_PER_SOURCE = 256
SEEN_PER_PREFIX = 4096
SEEN_MAX = 65536
REASM_MAX = 4096
REASM_PER_SOURCE = 4
REASM_PER_PREFIX = 16
REASM_SECONDS = 1.0


def chunk_len(L, total):
    return -(-L // total)


def slices(L, total):
    c = chunk_len(L, total)
    return [(i * c, min(L, (i + 1) * c)) for i in range(total)]


def frag_len(msg, index, total):
    L = INIT_LEN if msg == T_INIT else RESP_LEN
    a, b = slices(L, total)[index]
    return 12 + (b - a) + 16


def cut(msg_bytes, msg, frag_id, msg_id, total, key):
    """§4.8: every fragment of one message."""
    assert total in (2, 3, 4)
    out = []
    for index, (a, b) in enumerate(slices(len(msg_bytes), total)):
        hdr = bytes([T_FRAG, VERSION, msg, index * 16 + total]) + frag_id + msg_id
        body = hdr + msg_bytes[a:b]
        out.append(body + MAC(key, body))
    return out


def parse_header(pkt):
    """Header checks and the exact length (§4.8 step 1). Returns (msg, index, total)."""
    if len(pkt) < 12 + 16 or pkt[0] != T_FRAG or pkt[1] != VERSION or pkt[2] not in (T_INIT, T_RESP):
        raise Drop("4.8/1", "header")
    msg, ft = pkt[2], pkt[3]
    index, total = ft >> 4, ft & 0x0F
    if total not in (2, 3, 4) or index >= total:
        raise Drop("4.8/1", "index or total")
    if len(pkt) != frag_len(msg, index, total):
        raise Drop("4.8/1", "length")
    return msg, index, total


def source_ip_key(addr16):
    return addr16[12:] if is_v4(addr16) else addr16[:8]


def prefix_key(addr16):
    return ("v4/24", addr16[12:15]) if is_v4(addr16) else ("v6/48", addr16[:6])


RESP_ENTRIES = 2        # §4.8: at most 2 reassembly entries per handshake at the initiator


def fits(e, index, total):
    """§4.8 step 5: stored only if that index is empty and total equals the entry's."""
    return index not in e["parts"] and total == e["total"]


class FragmentResponder:
    """The responder's side of §4.8: the seen-set and the reassembly table."""

    def __init__(self, responder):
        self.r = responder
        self.seen = OrderedDict()      # digest -> (time, source ip key, prefix key)
        self.reasm = OrderedDict()     # (src, frag_id, msg_id) -> entry
        self.log = []
        self.gate = None               # fn(whole INIT): may raise Drop before the joined INIT is handled

    # -- seen-set (step 3)

    def _seen_expire(self, now):
        for k in list(self.seen):
            if now - self.seen[k][0] >= SEEN_SECONDS:
                del self.seen[k]
            else:
                break

    def _seen_add(self, dig, ipk, pfx, now):
        mine = [k for k, v in self.seen.items() if v[1] == ipk]
        if len(mine) >= SEEN_PER_SOURCE:
            del self.seen[mine[0]]
        pf = [k for k, v in self.seen.items() if v[2] == pfx]
        if len(pf) >= SEEN_PER_PREFIX:
            del self.seen[pf[0]]
        if len(self.seen) >= SEEN_MAX:
            counts = {}
            for v in self.seen.values():
                counts[v[2]] = counts.get(v[2], 0) + 1
            biggest = max(counts, key=counts.get)
            victim = next(k for k, v in self.seen.items() if v[2] == biggest)
            del self.seen[victim]
        self.seen[dig] = (now, ipk, pfx)

    # -- reassembly table (step 4)

    def _reasm_expire(self, now):
        for k in list(self.reasm):
            if now - self.reasm[k]["t"] >= REASM_SECONDS:
                del self.reasm[k]

    def _reasm_make(self, key, src, total, now):
        # §4.8 step 4 (draft 32): room is made by one erase, the first of these that applies.
        ipk, pfx = source_ip_key(src[0]), prefix_key(src[0])
        mine = [k for k, e in self.reasm.items() if e["ip"] == ipk]
        pf = [k for k, e in self.reasm.items() if e["pfx"] == pfx]
        if len(mine) >= REASM_PER_SOURCE:
            del self.reasm[mine[0]]
            self.log.append(("erased-oldest-of-source", mine[0]))
        elif len(pf) >= REASM_PER_PREFIX:
            del self.reasm[pf[0]]
            self.log.append(("erased-oldest-of-prefix", pf[0]))
        elif len(self.reasm) >= REASM_MAX:
            k0 = next(iter(self.reasm))
            del self.reasm[k0]
            self.log.append(("erased-oldest-of-table", k0))
        assert len([k for k, e in self.reasm.items() if e["ip"] == ipk]) < REASM_PER_SOURCE
        assert len([k for k, e in self.reasm.items() if e["pfx"] == pfx]) < REASM_PER_PREFIX
        assert len(self.reasm) < REASM_MAX, "one erase always suffices (§4.8 step 4)"
        e = {"t": now, "total": total, "parts": {}, "ip": ipk, "pfx": pfx}
        self.reasm[key] = e
        return e

    def handle(self, pkt, src, now, relayed=False, expect=None):
        source_ok(src, relayed)                  # K5P §4 (draft 46): no FF source outside an envelope
        msg, index, total = parse_header(pkt)
        if msg != T_INIT:
            raise Drop("4.8/1", "a responder takes only INIT fragments")
        # 2
        n = len(pkt) - 16
        if not any(ct_eq(MAC(c, pkt[:n]), pkt[n:]) for c in self.r.cookies_for(src)):
            raise Drop("4.8/2", "fmac")
        # 3
        self._seen_expire(now)
        dig = HASH(pkt)[:16]
        if dig in self.seen:
            raise Drop("4.8/3", "fragment already seen")
        self._seen_add(dig, source_ip_key(src[0]), prefix_key(src[0]), now)
        # 4
        self._reasm_expire(now)
        key = (src, pkt[4:8], pkt[8:12])
        e = self.reasm.get(key)
        if e is None:
            e = self._reasm_make(key, src, total, now)
        # 5
        if not fits(e, index, total):
            return []
        e["parts"][index] = pkt[12:n]
        # 6
        if len(e["parts"]) < total:
            return []
        del self.reasm[key]
        whole = b"".join(e["parts"][i] for i in range(total))
        if self.gate is not None:
            self.gate(whole)
        out = self.r.handle_init(whole, src, now, frag_total=total, relayed=relayed, expect=expect)
        # 7
        res = []
        for data, dst in out:
            if data[0] == T_RESP:
                fk = resp_frag_key(self.r.last_rmk)
                for f in cut(data, T_RESP, whole[4:8], data[4:8], total, fk):
                    res.append((f, dst))
            else:
                res.append((data, dst))   # a cookie reply is sent whole
        if not self.r.tap:
            self.r.last_rmk = None        # job 81: §4.8 step 7, nothing is kept afterwards
        return res


class RespReassembly:
    """The initiator's side for RESP fragments (§4.8): at most 2 entries per
    handshake, keyed by msg_id, each for 1 second."""

    def __init__(self, initiator):
        self.ini = initiator
        self.key = resp_frag_key(initiator.rmk)
        self.entries = OrderedDict()

    def handle(self, pkt, now, process=True):
        """With process=False the joined RESP is returned whole, for the caller to process (the clocked machine)."""
        msg, index, total = parse_header(pkt)
        if msg != T_RESP or pkt[4:8] != self.ini.sender_index or self.ini.state != "AwaitResp":
            raise Drop("4.8/initiator", "frag_id names no handshake in AwaitResp")
        n = len(pkt) - 16
        if not ct_eq(MAC(self.key, pkt[:n]), pkt[n:]):
            raise Drop("4.8/initiator", "fmac")
        for k in list(self.entries):
            if now - self.entries[k]["t"] >= REASM_SECONDS:
                del self.entries[k]
        mid = pkt[8:12]
        e = self.entries.get(mid)
        if e is None:
            if len(self.entries) >= RESP_ENTRIES:
                self.entries.popitem(last=False)
            e = self.entries[mid] = {"t": now, "total": total, "parts": {}}
        if index in e["parts"] or total != e["total"]:
            return None
        e["parts"][index] = pkt[12:n]
        if len(e["parts"]) < total:
            return None
        del self.entries[mid]
        whole = b"".join(e["parts"][i] for i in range(total))
        return self.ini.process_resp(whole) if process else whole
