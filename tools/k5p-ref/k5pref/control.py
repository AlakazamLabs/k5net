"""The control-frame container (§8.1)."""

from collections import OrderedDict

from .wire import le16, rd16, Drop

MARKER = b"\x00K5C"
MAX_UNFINISHED = 4
MAX_MESSAGE = 256 * 1024
UNFINISHED_SECONDS = 5.0


def known_ctype(c):
    """§8.1 ranges; 0x40-0x4F reserved, and everything past 0x4F is reserved too."""
    return 0x01 <= c <= 0x3F


def frame(ctype, msg_no, seg_index, seg_total, body):
    return MARKER + bytes([ctype, 0]) + le16(msg_no) + le16(seg_index) + le16(seg_total) + le16(len(body)) + body


def split(ctype, msg_no, body, seg_size=None):
    """§8.1: cut a message into segments of seg_size bytes, the last one
    shorter or equal. The size is the sender's choice; None sends it whole."""
    if seg_size is None or seg_size >= len(body):
        return [frame(ctype, msg_no & 0xFFFF, 0, 1, body)]
    seg_total = -(-len(body) // seg_size)
    assert 1 <= seg_total <= 256
    return [frame(ctype, msg_no & 0xFFFF, i, seg_total, body[i * seg_size:(i + 1) * seg_size])
            for i in range(seg_total)]


def parse(pt):
    """A control frame from a (padded) plaintext. Raises Drop."""
    if len(pt) < 14 or pt[:4] != MARKER:
        raise Drop("8.1", "not a control frame")
    ctype, res = pt[4], pt[5]
    msg_no, seg_index, seg_total, ln = rd16(pt, 6), rd16(pt, 8), rd16(pt, 10), rd16(pt, 12)
    if res != 0:
        raise Drop("8.1", "reserved byte")
    if not 1 <= seg_total <= 256 or seg_index >= seg_total:
        raise Drop("8.1", "seg_index or seg_total")
    if 14 + ln > len(pt):
        raise Drop("8.1", "len past the plaintext")
    if len(pt) - (14 + ln) >= 16 or any(pt[14 + ln:]):
        raise Drop("8.1", "16 or more bytes after the body, or a non-zero one")
    if not known_ctype(ctype):
        raise Drop("8.1/ctype", "unknown or reserved ctype (counted)")
    return {"ctype": ctype, "msg_no": msg_no, "seg_index": seg_index, "seg_total": seg_total,
            "body": pt[14:14 + ln]}


class Reassembler:
    """Per session and direction: at most 4 unfinished messages, 256 KB each, 5 s."""

    def __init__(self):
        self.msgs = OrderedDict()
        self.erased = []

    def add(self, f, now):
        for k in list(self.msgs):
            if now - self.msgs[k]["t"] > UNFINISHED_SECONDS:
                del self.msgs[k]
                self.erased.append(k)
        if f["seg_total"] == 1:
            return f["ctype"], f["body"]
        k = f["msg_no"]
        m = self.msgs.get(k)
        if m is None:
            if len(self.msgs) >= MAX_UNFINISHED:
                old = next(iter(self.msgs))
                del self.msgs[old]
                self.erased.append(old)
            m = self.msgs[k] = {"t": now, "ctype": f["ctype"], "total": f["seg_total"], "segs": {}, "size": 0}
        if f["ctype"] != m["ctype"] or f["seg_total"] != m["total"]:
            raise Drop("8.1", "segment does not match its message")
        if f["seg_index"] in m["segs"]:
            return None
        # §8.1: every segment but the last has the same len; the last is not longer.
        last = f["seg_index"] == m["total"] - 1
        ln = len(f["body"])
        if "seg_len" not in m and not last:
            m["seg_len"] = ln
        ref = m.get("seg_len")
        if ref is not None and ((not last and ln != ref) or (last and ln > ref)):
            raise Drop("8.1", "segment length differs from the others")
        if last and ref is None:
            m["last_len"] = ln
        if not last and m.get("last_len") is not None and m["last_len"] > ln:
            raise Drop("8.1", "last segment longer than the others")
        m["size"] += len(f["body"])
        if m["size"] > MAX_MESSAGE:
            del self.msgs[k]
            raise Drop("8.1", "message over 256 KB")
        m["segs"][f["seg_index"]] = f["body"]
        if len(m["segs"]) < m["total"]:
            return None
        del self.msgs[k]
        return m["ctype"], b"".join(m["segs"][i] for i in range(m["total"]))
