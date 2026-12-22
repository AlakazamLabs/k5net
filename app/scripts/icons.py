#!/usr/bin/env python3
"""The k5net app's icons, drawn here: the app icon (PNG sizes and the macOS .icns) and
the menu-bar glyph in its three states (template images: black on transparent).

    python3 -I app/scripts/icons.py            write app/src-tauri/icons/
    python3 -I app/scripts/icons.py --check    fail if those files are not what this writes

The glyph is design.md §1's, in its 18 by 18 viewBox (the set the owner chose on 12-01,
the design's glyph-ideas/set.html):
- "on": the outline M9 3.2 3.4 13.4h11.2z (stroke 1.5, round joins) and three filled
  nodes, r 2.3, at (9, 3.2), (3.4, 13.4) and (14.6, 13.4);
- "note": "on" plus a badge dot, r 1.8 at (15.9, 3), in the empty top-right corner;
- "off" ("apart"): the same three nodes as hollow circles, r 2.2, stroke 1.4, and no
  lines between them.
The exit-node glyph (the inner fill) waits for that feature. `--check` also samples the
geometry (`self_test`), so a drawing that drifts from design.md fails as well. K2's icons are not used: they are K2's mark (K2's NOTICE: the MIT
License grants no trademark rights).

The glyph sits high in its own box (its ink runs from 0.9 to 15.7 of 18), so it is moved
down where it is drawn: 2 px in the 44-px menu-bar images, the same in all three states so
the icon never jumps, and to the tile's centre in the app icon. The glyph itself doesn't
change, and `self_test` measures the drawn images.

Pure Python (zlib and struct), so it runs anywhere with no package; the output is the same
bytes on every machine.
"""

import math
import os
import struct
import sys
import zlib

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src-tauri", "icons")

NODES = [(9.0, 3.2), (3.4, 13.4), (14.6, 13.4)]


def seg_dist(px, py, ax, ay, bx, by):
    dx, dy = bx - ax, by - ay
    t = ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)
    t = max(0.0, min(1.0, t))
    cx, cy = ax + t * dx, ay + t * dy
    return math.hypot(px - cx, py - cy)


STROKE_ON = 1.5
NODE_ON = 2.3
BADGE = (15.9, 3.0, 1.8)
STROKE_OFF = 1.4
NODE_OFF = 2.2

TRAY = 44
# How far down the menu-bar glyph is moved, in the image's pixels.
TRAY_DOWN = 2
# How far down the app icon's glyph is moved, in the 18-box's units: its middle to 9.
TILE_DOWN = 9.0 - (min(y for _, y in NODES) + max(y for _, y in NODES)) / 2


def glyph_cover(state):
    """A function (x, y) in the 18-box -> 0 or 1: is the point inked."""
    edges = [(NODES[0], NODES[1]), (NODES[1], NODES[2]), (NODES[2], NODES[0])]

    def on(x, y):
        for (cx, cy) in NODES:
            if math.hypot(x - cx, y - cy) <= NODE_ON:
                return 1
        for (a, b) in edges:
            if seg_dist(x, y, a[0], a[1], b[0], b[1]) <= STROKE_ON / 2:
                return 1
        if state == "note" and math.hypot(x - BADGE[0], y - BADGE[1]) <= BADGE[2]:
            return 1
        return 0

    def off(x, y):
        for (cx, cy) in NODES:
            if abs(math.hypot(x - cx, y - cy) - NODE_OFF) <= STROKE_OFF / 2:
                return 1
        return 0

    return off if state == "off" else on


def self_test():
    """design.md §1's geometry, sampled: each check names what it pins."""
    on, note, off = glyph_cover("on"), glyph_cover("note"), glyph_cover("off")
    mids = [((a[0] + b[0]) / 2, (a[1] + b[1]) / 2) for a, b in zip(NODES, NODES[1:] + NODES[:1])]
    checks = [
        ("on: the nodes are filled", all(on(x, y) for x, y in NODES)),
        ("on: the lines join them", all(on(x, y) for x, y in mids)),
        ("on: the top-right corner is empty", not on(*BADGE[:2])),
        ("note: the badge at (15.9, 3)", note(*BADGE[:2]) and note(BADGE[0] + 1.7, BADGE[1])),
        ("note: the badge is r 1.8", not note(BADGE[0] + 1.9, BADGE[1])),
        ("note: no dot at the lower right", not note(16.2, 16.4)),
        ("note: otherwise the same as on", all(
            note(x / 4, y / 4) == on(x / 4, y / 4)
            for x in range(72) for y in range(72)
            if math.hypot(x / 4 - BADGE[0], y / 4 - BADGE[1]) > BADGE[2]
        )),
        ("off: the nodes are hollow", not any(off(x, y) for x, y in NODES)),
        ("off: rings of r 2.2", all(off(x + NODE_OFF, y) and off(x, y - NODE_OFF) for x, y in NODES)),
        ("off: stroke 1.4", all(
            off(x + NODE_OFF + 0.65, y) and not off(x + NODE_OFF + 0.75, y) for x, y in NODES
        )),
        ("off: no lines between the nodes", not any(off(x, y) for x, y in mids)),
        ("off: no slash", not any(off(t, t) for t in (6.0, 7.5, 9.0, 10.5, 11.5))),
    ]
    bad = [name for name, ok in checks if not ok]
    if bad:
        sys.exit("icons: the glyph is not design.md §1's: " + "; ".join(bad))
    # Where the drawn glyph sits: its ink's vertical middle within 1 px of the image's, and
    # clear of the top and bottom edges.
    drawn = [(f"tray-{state}", TRAY, tray_rows(state), lambda p: p[3] > 0) for state in ("on", "note", "off")]
    # The tile is at most 0x2E: anything brighter is the glyph.
    drawn.append(("the app icon", 128, app_rows(128), lambda p: p[3] > 0 and p[0] > 0x40))
    for name, size, rows, inked in drawn:
        top, bottom = ink_span(rows, inked)
        if top <= 0 or bottom >= size:
            bad.append(f"{name}: the glyph touches the edge (rows {top} to {bottom} of {size})")
        if abs((top + bottom) / 2 - size / 2) > 1:
            bad.append(f"{name}: the glyph's middle is at {(top + bottom) / 2}, not {size / 2}")
    if bad:
        sys.exit("icons: the glyph is off centre: " + "; ".join(bad))


def ink_span(rows, inked):
    """The rows the glyph covers: the first one's top edge and the last one's bottom edge."""
    hit = [y for y, row in enumerate(rows) if any(inked(row[x : x + 4]) for x in range(0, len(row), 4))]
    return hit[0], hit[-1] + 1


def render(size, cover, box, fg, bg, ss=4, margin=0.0, down=0.0):
    """RGBA rows: `cover` (in a `box`-unit square, inset by `margin` units on each side and
    moved `down` units) drawn in `fg` over `bg`, `ss` by `ss` samples a pixel."""
    rows = []
    span = box + 2 * margin
    for py in range(size):
        row = bytearray()
        for px in range(size):
            hit = 0
            for sy in range(ss):
                for sx in range(ss):
                    x = (px + (sx + 0.5) / ss) / size * span - margin
                    y = (py + (sy + 0.5) / ss) / size * span - margin - down
                    hit += cover(x, y)
            a = hit / (ss * ss)
            if bg is None:
                row += bytes((fg[0], fg[1], fg[2], round(255 * a)))
            else:
                b = bg(px, py, size)
                if b is None:
                    row += bytes((fg[0], fg[1], fg[2], round(255 * a)))
                    continue
                r = round(fg[0] * a + b[0] * (1 - a))
                g = round(fg[1] * a + b[1] * (1 - a))
                bl = round(fg[2] * a + b[2] * (1 - a))
                row += bytes((r, g, bl, b[3]))
        rows.append(bytes(row))
    return rows


def png(rows):
    size_w = len(rows[0]) // 4
    raw = b"".join(b"\x00" + r for r in rows)

    def chunk(kind, data):
        c = struct.pack(">I", len(data)) + kind + data
        return c + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    head = struct.pack(">IIBBBBB", size_w, len(rows), 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", head)
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )


def squircle_bg(px, py, size):
    """The app icon's tile: a rounded square in the Glass dark surface, with a little
    room around it as macOS icons have; transparent outside."""
    inset = size * 0.1
    r = size * 0.18
    x, y = px + 0.5, py + 0.5
    lo, hi = inset, size - inset
    cx = min(max(x, lo + r), hi - r)
    cy = min(max(y, lo + r), hi - r)
    if math.hypot(x - cx, y - cy) > r:
        return None
    # A soft top-to-bottom shade of #2c2c2e to #1c1c1e.
    t = (y - lo) / (hi - lo)
    v = round(0x2C * (1 - t) + 0x1C * t)
    return (v, v, v + 2, 255)


def app_rows(size):
    # The glyph in white, inside the tile: the 18-box drawn with room around it.
    return render(size, glyph_cover("on"), 18.0, (255, 255, 255), squircle_bg, ss=3, margin=9.0, down=TILE_DOWN)


def app_icon(size):
    return png(app_rows(size))


def tray_rows(state):
    # 44 by 44: an 18-point menu-bar glyph at 2x with a little room, as K2's; then moved
    # down by whole pixels, so its edges stay as sharp as they were.
    rows = render(TRAY, glyph_cover(state), 18.0, (0, 0, 0), None, ss=4, margin=1.5)
    blank = bytes(4 * TRAY)
    if any(any(row[3::4]) for row in rows[TRAY - TRAY_DOWN :]):
        sys.exit(f"icons: tray-{state} would be cut off at the bottom")
    return [blank] * TRAY_DOWN + rows[: TRAY - TRAY_DOWN]


def icns(entries):
    body = b"".join(kind + struct.pack(">I", 8 + len(data)) + data for kind, data in entries)
    return b"icns" + struct.pack(">I", 8 + len(body)) + body


def build():
    files = {}
    for state in ("on", "note", "off"):
        files[f"tray-{state}.png"] = png(tray_rows(state))
    sizes = {}
    for s in (32, 64, 128, 256, 512, 1024):
        sizes[s] = app_icon(s)
    files["32x32.png"] = sizes[32]
    files["128x128.png"] = sizes[128]
    files["128x128@2x.png"] = sizes[256]
    files["icon.png"] = sizes[512]
    files["icon.icns"] = icns(
        [
            (b"ic11", sizes[32]),
            (b"ic12", sizes[64]),
            (b"ic07", sizes[128]),
            (b"ic13", sizes[256]),
            (b"ic08", sizes[256]),
            (b"ic14", sizes[512]),
            (b"ic09", sizes[512]),
            (b"ic10", sizes[1024]),
        ]
    )
    return files


def main():
    check = sys.argv[1:] == ["--check"]
    if sys.argv[1:] not in ([], ["--check"]):
        sys.exit("usage: icons.py [--check]")
    self_test()
    files = build()
    os.makedirs(OUT, exist_ok=True)
    bad = []
    for name, data in sorted(files.items()):
        path = os.path.join(OUT, name)
        if check:
            try:
                with open(path, "rb") as f:
                    if f.read() != data:
                        bad.append(name)
            except FileNotFoundError:
                bad.append(name)
        else:
            with open(path, "wb") as f:
                f.write(data)
    if bad:
        sys.exit("icons: not what icons.py draws: " + ", ".join(bad))
    print(f"icons: {len(files)} files {'checked' if check else 'written'}")


if __name__ == "__main__":
    main()
