"""A vector's inputs are stated (the authors' ruling on the N65 replay): every frame a record's driver gives by hand is in the
record, byte for byte.

Three kinds, each watched by capture():
  0. a control frame (§8.1) the driver puts on a K5P session: straight into a session's seal, or through a machine's
     _send, _seal or send_control. It is listed in the record's field KEY with its exact body.
  1. a relay frame the driver gives straight to a relay machine (relay.Hub.on_open, on_close, on_frame; a RelayPeer's
     on_frame, on_grant, on_refuse, on_close, on_size). Listed in KEY too, its bytes beside the fields they are built
     from.
  2. a frame the driver gives to the frame parser (control.parse, and so to a reassembler). Its bytes must appear in the
     record somewhere; a record that lacks them lists them in KEY.
A frame a machine makes on its own (a timer, an answer, sim.run) is no input; neither is a machine's frame that a driver
carries to the other end (a relay frame a relay machine returned, a plaintext a session opened, a pair-key machine's
frames inside machine_made()). checked() runs a record under capture() and refuses it if a frame it gave is not stated;
guard() refuses any frame given outside a checked record."""

import contextlib
import inspect
import os
import sys
from collections import OrderedDict

from . import control, stated as ST, transport
from .control import MARKER
from .wire import rd16

KEY = "input: frames given by hand"

# The spec's names, for reading only: K5P §8.2 (0x01-0x06), control §8.1 and §9 (0x10-0x2C), paths §7 (0x30, 0x31),
# relay §3 (0x38-0x3C)
NAMES = {0x01: "PK1", 0x02: "PK2", 0x03: "PK3", 0x04: "PK_REQ", 0x05: "PK_ACK", 0x06: "PK_PING",
         0x10: "HEAD", 0x11: "GET_ENTRIES", 0x12: "ENTRY", 0x13: "HEARTBEAT", 0x14: "FORK_PROOF", 0x15: "SUSPENSION",
         0x16: "PASS", 0x17: "SUBMIT", 0x18: "SUBMIT_RESULT", 0x19: "INVITE", 0x1A: "OBJECTION", 0x1B: "JOIN_WAITING",
         0x1C: "JOIN_NONCE", 0x1D: "JOIN_REVEAL", 0x1E: "JOIN_DECISION", 0x1F: "TIME", 0x20: "J_HELLO",
         0x21: "J_NONCE", 0x22: "J_REVEAL", 0x23: "J_DONE", 0x24: "J_REFUSED", 0x25: "GET_HELD", 0x26: "ENTRY_BIG",
         0x27: "GET_PART / ENTRY_PART", 0x28: "INVITE_RESULT", 0x29: "INVITE_SIGN", 0x2A: "INVITE_SIGNED",
         0x2B: "HELD_END", 0x2C: "INVITE_END", 0x30: "CAND", 0x31: "CAND_ACK", 0x38: "RELAY_OPEN",
         0x39: "RELAY_GRANT", 0x3A: "RELAY_REFUSE", 0x3B: "RELAY_CLOSE", 0x3C: "RELAY_SIZE"}


def ctype_name(c):
    return "0x%02x %s" % (c, NAMES[c]) if c in NAMES else "0x%02x" % c


LONG = 512                # a body longer than this, all one byte, is given as that byte and its count


def body_of(e):
    """The body an entry of KEY states."""
    if "body (hex)" in e:
        return bytes.fromhex(e["body (hex)"])
    r = e["body (one byte repeated)"]
    return bytes.fromhex(r["byte (hex)"]) * r["times"]


def given(at, by, ctype, body, on, unit="s", **extra):
    """One frame given by hand: when, by which end (or to which machine), its ctype, which session carries it, and its
    body byte for byte. A body that is all printable ASCII is also given as text, for reading only; the hex is the
    input. A long body of one byte repeated is given as that byte and its count. at is None in a stepped record, which
    has no clock. extra adds fields (case=, frame=, frame_header=, built_from=, ...), underscores read as spaces, and a bytes value is given in hex with " (hex)" after its name."""
    d = OrderedDict() if at is None else OrderedDict([("at (%s)" % unit, at)])
    d.update([("by", by), ("ctype", ctype_name(ctype)), ("on", on)])
    if len(body) > LONG and len(set(body)) == 1:
        d["body (one byte repeated)"] = OrderedDict([("byte (hex)", body[:1].hex()), ("times", len(body))])
    else:
        d["body (hex)"] = body.hex()
    if body and all(0x20 <= b < 0x7f for b in body):
        d["body as text"] = body.decode("ascii")
    for k, v in extra.items():
        if isinstance(v, (bytes, bytearray)):
            d[k.replace("_", " ") + " (hex)"] = v.hex()          # frame= is "frame (hex)", as stated() reads it
        else:
            d[k.replace("_", " ")] = v
    return d


def given_each(at, by, first, last, body, on, unit="s", **extra):
    """A frame of every ctype from first to last, each with the same body (N62's sweep)."""
    d = given(at, by, 0, body, on, unit, **extra)
    d["ctype"] = "each of 0x%02x to 0x%02x" % (first, last)
    return d


# ---------------------------------------------------------------------------------------------------------- capture

# kind 0: the ways a driver puts a control frame of its own on a session
ENTRIES = ("seal", "_seal", "_send", "send_control")
# kind 1: (class name, method) -> the ctype it takes, None when the method takes a ctype argument, or "frames" when it
# takes a list of (to, ctype, body): the relay clock's sim carrying frames to the hub or from it
RELAY_ENTRIES = {("Hub", "on_open"): 0x38, ("Hub", "on_close"): 0x3B, ("Hub", "on_frame"): None,
                 ("RelayPeer", "on_frame"): None, ("RelayPeer", "on_grant"): 0x39, ("RelayPeer", "on_refuse"): 0x3A,
                 ("RelayPeer", "on_close"): 0x3B, ("RelayPeer", "on_size"): 0x3C, ("RelaySim", "to_hub"): "frames",
                 ("RelaySim", "frames"): "frames"}

_stack = []           # the lists of the captures in force, innermost last
_made = set()         # bytes a machine produced in this capture: what a driver only carries
_quiet = [0]          # inside machine_made()
_undo = []


def _machine_types():
    from . import clock, fragments, handshake, keyupdate, pairkey, relay, relayclock, responder, scenarios
    from .cplane import machine
    # relayclock's sim and its drivers run the peers' own rules (§3's opens and resends): a machine, as clock.Sim is
    return (transport.Session, scenarios.Machine, scenarios.Net, clock.Sim, pairkey.Refresher, pairkey.Other,
            responder.Responder, handshake.Initiator, fragments.FragmentResponder, relay.Hub, relay.HubPeer,
            relay.PathSet, relay.RelayPeer, keyupdate.LaneSender, keyupdate.LaneReceiver, machine.Machine,
            relayclock.RelaySim, relayclock.Driver)


def _is_method(f, types):
    """A frame of a machine's own method (a subclass's too); a driver's functions and its own helper classes are not."""
    return isinstance(f.f_locals.get("self"), types)


def _outermost(f, types):
    """The outermost machine method in the run of them that f begins, and its caller (driver code, or None)."""
    while f.f_back is not None and _is_method(f.f_back, types):
        f = f.f_back
    return f, f.f_back


def _site(caller):
    return "%s:%d %s" % (caller.f_code.co_filename.rsplit("k5pref/", 1)[-1], caller.f_lineno, caller.f_code.co_name)


def _note(item):
    if _stack and not _quiet[0]:
        _stack[-1].append(item)


def _harvest(x, depth=0):
    """Every non-empty bytes value in what a machine returned."""
    if isinstance(x, (bytes, bytearray)):
        if x:
            _made.add(bytes(x))
    elif depth < 4 and isinstance(x, (list, tuple)):
        for v in x:
            _harvest(v, depth + 1)
    elif depth < 4 and isinstance(x, dict):
        for v in x.values():
            _harvest(v, depth + 1)


def _trim(pt):
    """A control frame without its zero padding (§6), when its header reads; else the bytes as they are."""
    if len(pt) >= 14 and pt[:4] == MARKER and 14 + rd16(pt, 12) <= len(pt):
        return bytes(pt[:14 + rd16(pt, 12)])
    return bytes(pt)


def _install():
    from . import relay, relayclock
    types = _machine_types()
    real_seal, real_open, real_parse = transport.Session.seal, transport.Session.open, control.parse

    def seal(self, plaintext, *a, **k):
        if plaintext[:4] == MARKER and len(plaintext) >= 14:
            f, caller = _outermost(sys._getframe(0), types)
            if f.f_code.co_name in ENTRIES and caller is not None:
                ln = rd16(plaintext, 12)
                _note((0, _site(caller), f.f_code.co_name, plaintext[4], bytes(plaintext[14:14 + ln]),
                       (("frame", bytes(plaintext[:14 + ln])),)))
        return real_seal(self, plaintext, *a, **k)

    def open_(self, *a, **k):
        r = real_open(self, *a, **k)
        if isinstance(r, tuple) and len(r) == 2 and isinstance(r[1], (bytes, bytearray)) and r[1]:
            _made.add(bytes(r[1]))
            _made.add(_trim(r[1]))
        return r

    def parse(pt):
        caller = sys._getframe(1)
        if not _is_method(caller, types) and bytes(pt) not in _made and _trim(pt) not in _made:
            _note((2, _site(caller), "parse", pt[4] if len(pt) > 4 else None, bytes(pt), ()))
        return real_parse(pt)

    _undo.append((transport.Session, "seal", real_seal))
    _undo.append((transport.Session, "open", real_open))
    transport.Session.seal, transport.Session.open = seal, open_
    for m in list(sys.modules.values()):
        if getattr(m, "__name__", "").startswith("k5pref"):
            for name, v in list(vars(m).items()):
                if v is real_parse:
                    _undo.append((m, name, v))
                    setattr(m, name, parse)

    # the reference's own file writer (control §5.1): what it writes is made from what the record states; a file read
    # that it did not write in this capture is given by hand, the file whole (its frames are not noted one by one)
    from .cplane import objects
    real_write, real_cut, real_read = objects.write_file, objects.cut_as, objects.read_file

    def made_by(fn):
        def w(*a, **k):
            r = fn(*a, **k)
            _harvest(r)
            return r
        return w

    def read_file(b, *a, **k):
        if bytes(b) not in _made:
            caller = sys._getframe(1)
            _note((2, _site(caller), "read_file", b[4] if len(b) > 4 else None, bytes(b), ()))
        _quiet[0] += 1
        try:
            return real_read(b, *a, **k)
        finally:
            _quiet[0] -= 1

    for real, new in ((real_write, made_by(real_write)), (real_cut, made_by(real_cut)), (real_read, read_file)):
        for m in list(sys.modules.values()):
            if getattr(m, "__name__", "").startswith("k5pref"):
                for name, v in list(vars(m).items()):
                    if v is real:
                        _undo.append((m, name, v))
                        setattr(m, name, new)

    for cls in (relay.Hub, relay.RelayPeer, relayclock.RelaySim):
        for name, fn in list(vars(cls).items()):
            if not inspect.isfunction(fn):
                continue
            entry = RELAY_ENTRIES.get((cls.__name__, name), "no")

            def wrap(fn=fn, name=name, entry=entry, cls_name=cls.__name__):
                sig = inspect.signature(fn)

                def w(self, *a, **k):
                    if entry != "no":
                        me = sys._getframe(0)
                        f, caller = _outermost(me, types)
                        if f is me and caller is not None:
                            args = sig.bind(self, *a, **k).arguments
                            if entry == "frames":
                                given = [(c, bytes(b)) for _to, c, b in args["frames"]]
                            else:
                                given = [(entry if entry is not None else args["ctype"], bytes(args["body"]))]
                            t = args.get("now", args.get("t"))
                            frm = args.get("a_pid", args.get("from_pid", args.get("frm")))
                            info = (("at (s)", t), ("from", frm.hex() if isinstance(frm, bytes) else frm),
                                    ("to", "%s.%s" % (cls_name, name)))
                            for ct, body in given:
                                if body not in _made:
                                    _note((1, _site(caller), name, ct, body, info))
                    r = fn(self, *a, **k)
                    _harvest(r)
                    return r
                return w
            _undo.append((cls, name, fn))
            setattr(cls, name, wrap())


def _uninstall():
    while _undo:
        owner, name, v = _undo.pop()
        setattr(owner, name, v)
    _made.clear()


@contextlib.contextmanager
def capture():
    """Yields a list that fills with (kind, site, entry, ctype, body) for each frame given by hand while it is the
    innermost capture in force."""
    global _made
    if not _stack:
        _install()
    got = []
    _stack.append(got)
    # what counts as made is what a machine made in this capture: a record run on its own, or inside a set's capture
    # after other records, states the same frames
    outer, _made = _made, set()
    try:
        yield got
    finally:
        _made = outer
        _stack.pop()
        if not _stack:
            _uninstall()


@contextlib.contextmanager
def machine_made():
    """Frames sealed in here are a machine's own, carried by the driver (vectors' pair-key exchange, whose record lists
    every frame with its body)."""
    _quiet[0] += 1
    try:
        yield
    finally:
        _quiet[0] -= 1


# ---------------------------------------------------------------------------------------------------------- checking

def stated(record):
    """(the (ctype, body) pairs the record's KEY fields list, the whole frames they list, every bytes value and hex
    string anywhere in the record)."""
    pairs, each, frames, blobs = set(), [], set(), []

    def walk(x):
        if isinstance(x, dict):
            for k, v in x.items():
                if k == KEY:
                    for e in v:
                        body = body_of(e)
                        if "frame (hex)" in e:
                            frames.add(bytes.fromhex(e["frame (hex)"]))
                        elif "frame header (hex)" in e:
                            frames.add(bytes.fromhex(e["frame header (hex)"]) + body)
                        c = e["ctype"]
                        if c.startswith("each of "):
                            lo, hi = c[len("each of "):].split(" to ")
                            each.append((int(lo, 16), int(hi, 16), body))
                        else:
                            pairs.add((int(c.split()[0], 16), body))
                        blobs.extend(str(v2) for v2 in e.values())
                else:
                    walk(v)
        elif isinstance(x, (list, tuple)):
            for v in x:
                walk(v)
        elif isinstance(x, (bytes, bytearray)):
            blobs.append(bytes(x).hex())
        elif isinstance(x, str):
            blobs.append(x.lower())
    walk(record)
    return pairs, each, frames, blobs


def missing(record, got):
    """What of got the record does not state: kinds 0 and 1 by (ctype, body) in a KEY field, kind 0 also by its whole
    frame (header and body) anywhere in the record; kind 2 by its bytes (with
    or without the padding) as a whole frame a KEY field lists, or anywhere in the record."""
    pairs, each, frames, blobs = stated(record)
    text = "\n".join(blobs)
    out = []
    for item in got:
        kind, _site, _entry, ct, body = item[:5]
        if kind in (0, 1):
            ok = (ct, body) in pairs or any(lo <= ct <= hi and body == b for lo, hi, b in each)
            if not ok and kind == 0:
                # a record that lists the frame whole (its header and body, as V11 lists its segments) states it
                fr = dict(item[5])["frame"]
                ok = fr in frames or fr.hex() in text
        else:
            ok = body in frames or _trim(body) in frames or body.hex() in text or _trim(body).hex() in text
        if not ok:
            out.append(item)
    return out


def show(item):
    kind, site, entry, ct, body = item[:5]
    h = body.hex() if len(body) <= 64 else "%s... (%d bytes)" % (body[:64].hex(), len(body))
    return "kind %d at %s (%s): %s, %s" % (kind, site, entry, ctype_name(ct) if ct is not None else "-", h)


def relay_fields(ct, body):
    """The fields a relay frame's body is built from, read by relay §3's table (L57-L61); integers little-endian."""
    u = lambda b: int.from_bytes(b, "little")
    n = len(body)
    if ct == 0x38 and n == 24:
        return OrderedDict([("req", u(body[:4])), ("peer_id", body[4:20].hex()), ("lanes", body[20]),
                            ("reserved", body[21:24].hex())])
    if ct == 0x39 and n >= 32 and n == 32 + 16 * body[20]:
        return OrderedDict([("req", u(body[:4])), ("peer_id", body[4:20].hex()), ("lanes", body[20]),
                            ("reserved", body[21:22].hex()), ("size", u(body[22:24])), ("set_no", body[24:32].hex()),
                            ("send_id, recv_id for each lane", [[body[32 + 16 * i:40 + 16 * i].hex(),
                                                                 body[40 + 16 * i:48 + 16 * i].hex()]
                                                                for i in range(body[20])])])
    if ct == 0x3A and n == 5:
        return OrderedDict([("req", u(body[:4])), ("code", body[4])])
    if ct == 0x3B and n == 24:
        return OrderedDict([("peer_id", body[:16].hex()), ("set_no", body[16:24].hex())])
    if ct == 0x3C and n == 28:
        return OrderedDict([("peer_id", body[:16].hex()), ("size", u(body[16:18])), ("reserved", body[18:20].hex()),
                            ("set_no", body[20:28].hex())])
    return "not of relay §3's layout for this ctype (%d bytes)" % n


def _entry_of(item):
    """A captured frame as an entry of KEY: for a relay frame, the time, sender and receiving machine the call gave,
    and the fields its bytes are built from."""
    kind, site, entry, ct, body, info = item
    info = OrderedDict(info)
    if kind == 1:
        d = given(info.pop("at (s)"), info.pop("from"), ct, body, "the relay layer: given to " + info.pop("to"))
        d["built from"] = relay_fields(ct, body)
        return d
    return given(None, "the driver (%s)" % site.split(" ")[-1], ct if ct is not None else 0, body,
                 "given to %s" % entry)


def run_stating(fn):
    """fn's record with KEY filled from what its driver gives by hand, as it gives it (the relay records: their frames
    are given through shared helpers, so the field is built where they are given). The field goes after the record's
    input."""
    with capture() as got:
        rec = fn()
    got = missing(rec, got)
    if got:
        entries, seen = [], set()
        for item in got:
            e = _entry_of(item)
            key = tuple((k, str(v)) for k, v in e.items())
            if key not in seen:
                seen.add(key)
                entries.append(e)
        if KEY in rec:
            rec[KEY] = list(rec[KEY]) + entries
            return rec
        items = list(rec.items())
        at = next((i + 1 for i, (k, _v) in enumerate(items) if k in ("input", "what")),
                  next((i + 1 for i, (k, _v) in enumerate(items) if k in ("id", "record")), 0))
        rec = OrderedDict(items[:at] + [(KEY, entries)] + items[at:])
    return rec


REPORT = [False]      # the scan's switch: a refusal is printed and counted, and the run goes on
_refused = []


def _refuse(msg):
    if not REPORT[0]:
        raise AssertionError(msg)
    print("REFUSED | " + msg.replace("\n", "\nREFUSED | "))
    _refused.append(msg)


def stating(fn):
    """fn as run_stating runs it, under fn's own name (a record whose relay frame is given through a shared helper)."""
    import functools
    return functools.wraps(fn)(lambda: run_stating(fn))


def checked(name, fn):
    """fn's record, refused if a frame its driver gave by hand is not stated in it, or if a value it made by hand
    (k5pref.stated: 8 bytes or more, not fixed by a spec) is not in it."""
    with capture() as got, ST.capture() as made:
        rec = fn()
    rec = ST.write_named(rec, made.named)
    miss = missing(rec, got)
    if miss:
        _refuse("%s: frames given by hand and not stated (a vector's inputs are stated):\n  %s"
                % (name, "\n  ".join(show(m) for m in miss)))
    un = ST.unstated(ST.text(rec), made)
    if un:
        _refuse("%s: values made by hand and not stated (a vector's inputs are stated):\n  %s"
                % (name, "\n  ".join(ST.show(v, s) for v, s in un.items())))
    return rec


def _files(out_dir):
    import os
    out = {}
    for root, _dirs, names in os.walk(out_dir):
        for n in names:
            p = os.path.join(root, n)
            out[p] = os.stat(p).st_mtime_ns
    return out


STATED_BEFORE = set()     # (value, site): stated in the files of an earlier generator of this run (a world it built is
                         # built again by a later one, which loads it from there)


def checked_call(name, fn, out_dir):
    """A generator that writes its records itself (fn writes files under out_dir): refused if a value it made by hand
    (k5pref.stated: 8 bytes or more, not fixed by a spec) is in none of the files it wrote, or if it gave a frame by
    hand (no generator checked this way states frames). A value an earlier generator made at the same site and stated is not asked
    for again: it is that generator's input, and a replay loads it from that record. Returns fn's result."""
    before = _files(out_dir) if os.path.isdir(out_dir) else {}
    with capture() as got, ST.capture() as made:
        r = fn()
    after = _files(out_dir)
    wrote = sorted(p for p, t in after.items() if before.get(p) != t)
    text = []
    for p in wrote:
        with open(p, encoding="utf-8", errors="replace") as f:
            text.append(f.read())
    text = "\n".join(text)
    un = ST.unstated(text, [(v, s) for v, s in made if (v, s) not in STATED_BEFORE])
    STATED_BEFORE.update((v, s) for v, s in made if v.hex() in text)
    if un:
        _refuse("%s: values made by hand and in none of the files it wrote (%d) (a vector's inputs are stated):\n  %s"
                % (name, len(wrote), "\n  ".join(ST.show(v, s) for v, s in un.items())))
    if got:
        _refuse("%s: frames given by hand, which a generator checked by its files cannot state:\n  %s"
                % (name, "\n  ".join(show(m) for m in got)))
    return r


def guard(name, fn):
    """fn run with no frame given by hand outside a checked record, and no value made by hand (k5pref.stated)
    outside one."""
    with capture() as got, ST.capture() as made:
        r = fn()
    if made:
        un = ST.unstated("", made)
        _refuse("%s: values made by hand outside any checked record (made at import, or by a record not checked):\n  %s"
                % (name, "\n  ".join(ST.show(v, s) for v, s in un.items())))
    if got:
        _refuse("%s: frames given by hand outside any checked record:\n  %s"
                % (name, "\n  ".join(show(m) for m in got)))
    return r


# ---------------------------------------------------------------------------------------------------------- moved?

def without_key(x):
    """x with every KEY field (and k5pref.stated's KEY) taken out, at any depth."""
    if isinstance(x, dict):
        return OrderedDict((k, without_key(v)) for k, v in x.items() if k not in (KEY, ST.KEY))
    if isinstance(x, list):
        return [without_key(v) for v in x]
    return x


def moved(old, new, where="$"):
    """Where new differs from old once new's KEY fields are taken out: the paths of what moved (order of fields
    included). Empty if the only change is the stated frames."""
    if isinstance(new, dict) and isinstance(old, dict):
        old, new = without_key(old), without_key(new)
        if list(old) != list(new):
            return ["%s: fields %s -> %s" % (where, list(old), list(new))]
        return [m for k in old for m in moved(old[k], new[k], "%s.%s" % (where, k))]
    if isinstance(new, list) and isinstance(old, list):
        if len(old) != len(new):
            return ["%s: %d items -> %d" % (where, len(old), len(new))]
        return [m for i, (a, b) in enumerate(zip(old, new)) for m in moved(a, b, "%s[%d]" % (where, i))]
    return [] if type(old) is type(new) and old == new else ["%s: %r -> %r" % (where, old, new)]


def moved_files(pairs):
    """pairs of (old path, new path): prints MOVED lines for any observed value that moved, and KEY ONLY for a file
    whose only change is its stated frames. Returns the number of files with a value moved."""
    import json
    bad = 0
    for old_p, new_p in pairs:
        with open(old_p) as f:
            old = json.load(f, object_pairs_hook=OrderedDict)
        with open(new_p) as f:
            new = json.load(f, object_pairs_hook=OrderedDict)
        ms = moved(old, new)
        if ms:
            bad += 1
            for m in ms[:20]:
                print("MOVED %s %s" % (new_p, m[:600]))
        else:
            print("KEY ONLY %s" % new_p)
    return bad


# ---------------------------------------------------------------------------------------------------------- the scan

def scan(commands=("vectors", "negbytes", "paths", "policy", "control", "mldsa-edge")):
    """run.py's generators, each as run.py runs it (under guard()), with every refusal printed instead of raised, so
    one run lists every frame not stated. Heavy: compute only."""
    import importlib.util
    import os
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "run.py")
    spec = importlib.util.spec_from_file_location("k5pref_run_py", path)
    run = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(run)
    REPORT[0] = True
    try:
        for c in commands:
            print("SCAN %s" % c)
            try:
                guard("run.py " + c, lambda: run.dispatch(c))
            except SystemExit as e:
                print("SCAN %s EXIT %r" % (c, e.code))
    finally:
        REPORT[0] = False
    print("REFUSED %d" % len(_refused))
    return len(_refused)


if __name__ == "__main__":
    sys.exit(1 if scan() else 0)
