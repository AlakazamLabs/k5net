"""The reference's §3.1 form check on the inputs the daemon's differential test gives
(`spec/k5net-policy-v1.md` §7: "§3.1 is also a fuzz target, with both implementations given
the same inputs and required to agree on pass or drop and on the reason"; AB6).

Each line on standard input is `<in|out> <hex>`, a packet at member B of §8's world on its
session with A. Each line out is `pass` or the reference's drop reason. Run with `python3
-B` (nothing written beside the reference), from the top of the repository."""

import os
import sys

sys.path.insert(0, os.path.join(os.getcwd(), "tools", "k5p-ref"))

from k5pref.policy import engine as EN  # noqa: E402
from k5pref.policy import policyvec as PV  # noqa: E402

net = PV.Net()
b = net.M["B"]
a = PV.PID["A"]
out = []
for line in sys.stdin:
    direction, hexed = line.split()
    try:
        b.form(direction, a, bytes.fromhex(hexed))
        out.append("pass")
    except EN.Drop as d:
        out.append(d.reason)
sys.stdout.write("\n".join(out) + "\n")
