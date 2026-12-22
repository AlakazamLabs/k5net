"""Control §6.1 heartbeat, §7 notice, §10 pass, §9.1 invite and the values
derived from a join code (K5P §4.9), and §5.1's files."""

from ..control import Reassembler, parse, split
from ..wire import Drop
from ..primitives.kdf import HASH, hkdf_expand, hkdf_extract
from .keys import HYBRID_SIG_LEN, hybrid_verify, token_digest, token_verify
from .state import Malformed, Reader, le

HB_LEN = 86 + HYBRID_SIG_LEN            # 3459
INVITE_LEN = 234 + HYBRID_SIG_LEN       # 3607


# --- §6.1 ------------------------------------------------------------------

def heartbeat_unsigned(network_id, signer_gen, issued, epoch, head):
    return bytes([0x10, 1]) + network_id + le(signer_gen, 4) + le(issued, 8) + le(epoch, 8) + head


def heartbeat(signer, network_id, signer_gen, issued, epoch, head):
    if issued >= 1 << 61:
        raise ValueError("issued must be below 2^61")
    u = heartbeat_unsigned(network_id, signer_gen, issued, epoch, head)
    return u + signer.sign(b"k5r heartbeat", u)


def heartbeat_step1(hb, network_id):
    """§6.2 step 1 alone, no signature looked at: the fields, or None. (§8.2, control draft 121: a heartbeat shows its
    epoch once this passes, whatever becomes of it.)"""
    if len(hb) != HB_LEN or hb[:2] != bytes([0x10, 1]) or hb[2:34] != network_id:
        return None
    r = Reader(hb[34:86])
    g, issued, epoch, head = r.u(4), r.u(8), r.u(8), r.take(32)
    if issued >= 1 << 61:
        return None
    return dict(signer_gen=g, issued=issued, epoch=epoch, head=head)


def heartbeat_check(hb, network_id, gen, active):
    """§6.2 steps 1 and 2 (steps 3 and 4 need the machine's chain and top)."""
    if len(hb) != HB_LEN or hb[:2] != bytes([0x10, 1]) or hb[2:34] != network_id:
        return None
    r = Reader(hb[34:86])
    g, issued, epoch, head = r.u(4), r.u(8), r.u(8), r.take(32)
    if issued >= 1 << 61 or g != gen:
        return None
    if not hybrid_verify(active, b"k5r heartbeat", hb[:86], hb[86:]):
        return None
    return dict(signer_gen=g, issued=issued, epoch=epoch, head=head)


# --- §7 --------------------------------------------------------------------

def notice_head(network_id, notice_id, peer_id, epoch):
    """Bytes 0..66."""
    return bytes([0x11, 1]) + network_id + notice_id + peer_id + le(epoch, 8)


def notice(tokens, network_id, notice_id, peer_id, epoch):
    """One or two approvals: key record then sig, ascending by key record."""
    h = notice_head(network_id, notice_id, peer_id, epoch)
    d = token_digest(b"k5r suspend", h)
    recs = sorted((t.record, t.sign_digest(d)) for t in tokens)
    return h + bytes([len(recs)]) + b"".join(k + s for k, s in recs), d


def notice_decode(b):
    """Decodes and checks every signature under the key record beside it
    (§7's first two checks)."""
    r = Reader(b)
    if r.take(2) != bytes([0x11, 1]):
        raise Malformed("notice type")
    nid, notice_id, pid, epoch, n = r.take(32), r.take(8), r.take(16), r.u(8), r.u(1)
    if n not in (1, 2):
        raise Malformed("n_approvals")
    apps = [(r.take(34), r.take(64)) for _ in range(n)]
    r.end()
    recs = [k for k, _ in apps]
    if recs != sorted(set(recs)):
        raise Malformed("approvals out of order")
    d = token_digest(b"k5r suspend", b[:66])
    ok = all(token_verify(k, d, s) for k, s in apps)
    return dict(network_id=nid, notice_id=notice_id, peer_id=pid, epoch=epoch, approvals=apps, verified=ok)


# --- §10 -------------------------------------------------------------------

def pass_unsigned(network_id, pass_id, epoch, head, holder, dur, targets, hb):
    if not 1 <= len(targets) <= 32 or dur > 259200 or len(hb) != HB_LEN:
        raise ValueError("pass fields")
    t = sorted(targets)
    return (bytes([0x12, 1]) + network_id + pass_id + le(epoch, 8) + head + holder + le(dur, 4)
            + bytes([len(t)]) + b"".join(t) + hb)


def make_pass(state, tokens, **kw):
    u = pass_unsigned(**kw)
    d = token_digest(b"k5r pass", u)
    apps = sorted((state.key_index(t.record), t.sign_digest(d)) for t in tokens)
    assert len(apps) == 2
    return u + b"".join(bytes([i]) + s for i, s in apps), u, d


def pass_decode(b):
    """§10's layout, strictly: targets in strictly ascending order as byte strings, and the
    two approval records in strictly ascending key_index (§1); a repeat or another order of
    either is malformed (draft 38), refused here before any signature is looked at."""
    r = Reader(b)
    if r.take(2) != bytes([0x12, 1]):
        raise Malformed("type")
    nid, pass_id, epoch, head, holder, dur, n = r.take(32), r.take(8), r.u(8), r.take(32), r.take(16), r.u(4), r.u(1)
    if not 1 <= n <= 32:
        raise Malformed("n_targets")
    targets = [r.take(16) for _ in range(n)]
    if any(a >= b_ for a, b_ in zip(targets, targets[1:])):
        raise Malformed("targets repeated or not in ascending order (§10, draft 38)")
    hb = r.take(HB_LEN)
    apps = [(r.u(1), r.take(64)) for _ in range(2)]
    r.end()
    if apps[0][0] >= apps[1][0]:
        raise Malformed("approvals repeated or out of order (§1, draft 38)")
    return dict(network_id=nid, pass_id=pass_id, epoch=epoch, head=head, holder=holder, dur=dur,
                targets=targets, heartbeat=hb, approvals=apps)


def pass_check_approvals(state, b):
    n = b[2 + 32 + 8 + 8 + 32 + 16 + 4]
    ulen = 103 + 16 * n + HB_LEN
    if len(b) != ulen + 130:
        return False
    d = token_digest(b"k5r pass", b[:ulen])
    a = [(b[ulen + 65 * j], b[ulen + 65 * j + 1:ulen + 65 * (j + 1)]) for j in range(2)]
    if a[0][0] >= a[1][0] or a[1][0] >= len(state.admin):
        return False
    return all(state.admin[i][0] in (1, 2) and token_verify(state.admin[i], d, s) for i, s in a)


# --- §9.1 and K5P §4.9 -----------------------------------------------------

def join_values(network_id, code):
    code_b = code.encode("ascii")
    invite_id = HASH(b"k5p invite id", network_id, code_b)[:8]
    prk = hkdf_extract(network_id, code_b)
    join_psk = hkdf_expand(prk, b"k5p join psk" + invite_id, 32)
    check_key = hkdf_expand(prk, b"k5p check key" + invite_id, 32)
    return invite_id, join_psk, check_key


def invite_head(network_id, invite_id, psk_commit, name32, role, v4, v6, life, epoch, nonce, issuer):
    """Bytes 0..169."""
    if life > 600:
        raise ValueError("life")
    return (bytes([0x13, 1]) + network_id + invite_id + psk_commit + name32 + bytes([role]) + v4 + v6
            + le(life, 2) + le(epoch, 8) + nonce + issuer)


def invite(state, token, signer, **kw):
    h = invite_head(**kw)
    assert len(h) == 169
    d = token_digest(b"k5r invite", h)
    rec = bytes([state.key_index(token.record)]) + token.sign_digest(d)
    signed = h + rec
    return signed + signer.sign(b"k5r invite", signed), d, rec


# --- §5.1 files (draft 30) ---------------------------------------------------

FILE_SEGMENT = 32768


def write_file(messages):
    """§5.1: each control message in K5P §8.1's container, unpadded and unsealed,
    cut into segments of 32,768 bytes of body (the last shorter); msg_no 0 for the
    first message, one more for each after it."""
    out = b""
    for n, (ctype, body) in enumerate(messages):
        out += b"".join(split(ctype, n, body, FILE_SEGMENT))
    return out


def cut_as(messages, seg_size):
    """The same messages cut another way (an importer MAY accept any valid cut)."""
    return b"".join(b"".join(split(ctype, n, body, seg_size)) for n, (ctype, body) in enumerate(messages))


ENTRY, ENTRY_BIG, ENTRY_PART = 0x12, 0x26, 0x27
ENTRY_MAX, BIG_MAX, PART_DATA = 196608, 16777216, 32768


def entry_messages(entry, entry_id):
    """§5.1 (draft 37): an entry of at most 196,608 bytes is its ENTRY message; a larger one
    is its ENTRY_BIG message (§8.1: entry_id[32], length[4]) and then its ENTRY_PART messages
    in order (kind 1, entry_id[32], offset[4], data of 32,768 bytes, fewer in the last)."""
    if len(entry) <= ENTRY_MAX:
        return [(ENTRY, entry)]
    assert len(entry) <= BIG_MAX
    return [(ENTRY_BIG, entry_id + le(len(entry), 4))] + [
        (ENTRY_PART, bytes([1]) + entry_id + le(o, 4) + entry[o:o + PART_DATA]) for o in range(0, len(entry), PART_DATA)]


def import_file(b):
    """read_file, then each ENTRY_BIG and the ENTRY_PART messages after it joined into the
    entry, as a receiver joins a fetch (§8.1): every part names the announced entry_id, at the
    next offset, with exactly the bytes due there; the joined bytes must hash to entry_id; only
    then is the whole an ENTRY. Returns the list of (ctype, body) with each large entry as
    (ENTRY, its bytes). Anything else is Malformed."""
    from . import entry as E
    out, big = [], None
    for ct, body in read_file(b):
        if big is not None:
            if ct != ENTRY_PART or len(body) < 37 or body[0] != 1:
                raise Malformed("ENTRY_BIG not followed by its ENTRY_PART messages")
            eid, off, data = body[1:33], int.from_bytes(body[33:37], "little"), body[37:]
            if off % PART_DATA or not data:
                raise Malformed("an ENTRY_PART whose offset is not a multiple of 32,768, or that is empty (draft 46)")
            if eid != big["id"]:
                raise Malformed("an ENTRY_PART for another entry_id")
            if off != len(big["data"]):
                raise Malformed("an ENTRY_PART at offset %d where %d is due" % (off, len(big["data"])))
            if len(data) != min(PART_DATA, big["length"] - off):
                raise Malformed("an ENTRY_PART of the wrong length")
            big["data"] += data
            if len(big["data"]) == big["length"]:
                se = E.SignedEntry.decode(big["data"])
                if E.entry_id(se.body.encode()) != big["id"]:
                    raise Malformed("the joined bytes do not hash to entry_id")
                out.append((ENTRY, big["data"]))
                big = None
        elif ct == ENTRY_BIG:
            if len(body) != 36:
                raise Malformed("ENTRY_BIG of the wrong length")
            n = int.from_bytes(body[32:], "little")
            if not 0 < n <= BIG_MAX:
                raise Malformed("ENTRY_BIG of %d bytes" % n)
            big = dict(id=body[:32], length=n, data=b"")
        elif ct == ENTRY_PART:
            raise Malformed("an ENTRY_PART with no ENTRY_BIG before it")
        else:
            out.append((ct, body))
    if big is not None:
        raise Malformed("the file ends before the last ENTRY_PART")
    return out


def read_file(b):
    """Import: the frames one after another, joined as a K5P receiver joins them
    (K5P §8.1). Returns the list of (ctype, body). Anything left over, or a message
    left unfinished, is Malformed."""
    msgs, o, r = [], 0, Reassembler()
    while o < len(b):
        if len(b) - o < 14:
            raise Malformed("truncated frame header")
        n = int.from_bytes(b[o + 12:o + 14], "little")
        if o + 14 + n > len(b):
            raise Malformed("truncated frame")
        try:
            got = r.add(parse(b[o:o + 14 + n]), 0.0)
        except Drop as d:
            raise Malformed("frame: %s" % d.reason)
        if got is not None:
            msgs.append(got)
        o += 14 + n
    if r.msgs:
        raise Malformed("a message is unfinished")
    return msgs


def fork_proof_decode(b):
    """§8.1's FORK_PROOF: two signed entries, each preceded by its length[4], in ascending order of entry_id as byte
    strings; a proof in the other order (or equal ids, or bytes left over) is malformed. Returns the two entries' bytes."""
    from .entry import entry_id, SignedEntry
    r = Reader(b)
    a = r.take(r.u(4))
    c = r.take(r.u(4))
    r.end()
    ia, ic = entry_id(SignedEntry.decode(a).body.encode()), entry_id(SignedEntry.decode(c).body.encode())
    if not ia < ic:
        raise Malformed("a FORK_PROOF's halves not in ascending order of entry_id")
    return a, c


def fork_proof(a, c):
    return le(len(a), 4) + a + le(len(c), 4) + c
