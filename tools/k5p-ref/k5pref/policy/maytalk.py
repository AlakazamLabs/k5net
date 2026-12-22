"""`may_talk` (policy §1) and which sessions exist (policy §2), from spec/k5net-policy-v1.md draft 6 alone, and the AV5
vector (§8): `may_talk` for every pair of §8's fixed world.

§1, what a rule's `from` and `to` parts match, for a machine X:
- kind 0: X is any member whose role is not signer (5);
- kind 1: X's role equals the first byte of the part, a role from 1 to 4 (a kind-1 part can't name role 5);
- kind 2: X's `peer_id` equals the part; a part naming a `peer_id` that is not a member, the signer's machine or a hub
  matches nothing.
Roles and `peer_id`s are read from the machine's working state; a `peer_id` on the machine's carried-removal list is no
member of it (Control §4.3).

`may_talk(a, b)`: a and b are different members, neither is the signer's machine, and some rule's from and to parts match
F = a, T = b, or F = b, T = a. Protocol and ports are not looked at. Each rule of the section is a module function, so a
test can put a mutation in place of each."""

from ..wire import rep
import json
import os
from collections import OrderedDict

from ..cplane.state import Rule

SIGNER = 5


class World:
    """What `may_talk` reads: the working state's members (peer_id: role) and hubs, its rules, and the asking machine's
    carried-removal list. `names` give each peer_id its letter in the vector."""

    def __init__(self, members, hubs, rules, carried=(), names=None):
        self.members, self.hubs, self.rules, self.carried = OrderedDict(members), list(hubs), list(rules), set(carried)
        self.names = names or {}

    def name(self, pid):
        return self.names.get(pid, pid.hex())


def from_state(st, carried=(), names=None):
    """The policy world of a roster state (Control §3): its members' roles, its hubs, its rules in their order (named
    rule1, rule2, ...), and the asking machine's carried-removal list."""
    W = World([(m.peer_id, m.role) for m in st.members], [h.peer_id for h in st.hubs], st.rules, carried, names)
    W.rules_named = [("rule%d" % (i + 1), r) for i, r in enumerate(st.rules)]
    return W


def is_member(W, pid):
    """A member of the working state: listed as one, and not on the carried-removal list. A hub is not a member."""
    return pid in W.members and pid not in W.carried


def is_signer(W, pid):
    return is_member(W, pid) and W.members.get(pid) == SIGNER


def part_matches(kind, v, W, pid):
    """§1's table, one part (from or to) against one machine, clause by clause: kind 0 leaves the signer's machine out;
    kind 1 can't name role 5; a kind-2 part naming a machine that is not a member, the signer's machine or a hub
    matches nothing."""
    if kind == 0:
        return is_member(W, pid) and not is_signer(W, pid)
    if kind == 1:
        return is_member(W, pid) and 1 <= v[0] <= 4 and W.members.get(pid) == v[0]
    if kind == 2:
        return v == pid and is_member(W, pid) and not is_signer(W, pid)
    return False


def rule_connects(rule, W, f, t):
    """A rule's from and to parts match F = f, T = t (protocol and ports not looked at)."""
    return part_matches(rule.from_kind, rule.from_, W, f) and part_matches(rule.to_kind, rule.to, W, t)


def why_not_party(W, pid):
    """Why a machine can't be one side of `may_talk`, or None."""
    if is_member(W, pid):
        return "%s is the signer's machine (role 5)" % W.name(pid) if is_signer(W, pid) else None
    if pid in W.hubs:
        return "%s is a hub (may_talk is never asked about a hub)" % W.name(pid)
    if pid in W.carried:
        return "%s is on the carried-removal list (no member)" % W.name(pid)
    return "%s is not a member" % W.name(pid)


def may_talk(W, a, b):
    """Returns (bool, why): the rules that connect them (name and direction), or the reasons it is false."""
    if a == b:
        return False, ["the same machine"]
    nots = [r for r in (why_not_party(W, a), why_not_party(W, b)) if r]
    if nots:
        return False, nots
    hits = []
    for name, rule in W.rules_named:
        for f, t in orders(a, b):
            if rule_connects(rule, W, f, t):
                hits.append("%s %s->%s" % (name, W.name(f), W.name(t)))
    if not hits:
        return False, ["no rule connects them"]
    return True, hits


def orders(a, b):
    """§1: a rule counts for may_talk if it matches F = a, T = b, or F = b, T = a."""
    return ((a, b), (b, a))


def admit_at_most(W, me, peer):
    """§2's table, for `me` and the peer of a session: the row and `admit` at most."""
    if me == peer:
        return "no session with itself", None
    if me in W.hubs:
        return "at a hub, admit is the control plane's answer alone (not this table)", None
    if peer in W.hubs:
        return "the peer is a hub", "yes"
    if is_signer(W, peer) or is_signer(W, me):
        return "a member whose role is signer, or any member when this machine's role is signer", "no"
    if may_talk(W, me, peer)[0]:
        return "a member, and may_talk(self, peer)", "yes"
    return "any other member (no rule connects the two)", "no"


def rules_in_words(W, me):
    """§6: the rules that apply to this machine, in words, from the working state: each rule whose from or to part can
    match it."""
    def part(kind, v):
        if kind == 0:
            return "any member"
        if kind == 1:
            return "any member of role %d" % v[0]
        return "member %s" % W.name(v)

    def proto(r):
        if r.proto == 1:
            return "ICMP echo"
        name = {6: "TCP", 17: "UDP", 0: "TCP and UDP"}[r.proto]
        ports = "port %d" % r.port_lo if r.port_lo == r.port_hi else "ports %d-%d" % (r.port_lo, r.port_hi)
        extra = ", and ICMP echo" if r.proto == 0 and (r.port_lo, r.port_hi) == (0, 65535) else ""
        return "%s %s%s" % (name, ports, extra)
    out = []
    for name, r in W.rules_named:
        f, t = part_matches(r.from_kind, r.from_, W, me), part_matches(r.to_kind, r.to, W, me)
        if f:
            out.append("%s: this machine may open %s to %s" % (name, proto(r), part(r.to_kind, r.to)))
        if t:
            who = part(r.from_kind, r.from_)
            out.append("%s: %s may open %s to this machine" % (name, who[:1].upper() + who[1:], proto(r)))
    return out


def session_kind(table_admit, lease):
    """§2: 'A session that the lease has made control-only (Control §6.3) stays as the control spec says; this table only
    lowers.' `lease`: what the control plane's lease leaves the session ("normal" or "control-only"); `table_admit`:
    §2's row ("yes" or "no"). The table never raises a control-only session to normal."""
    if table_admit == "no":
        return "none"
    return lease


# §8's fixed state
PID = OrderedDict((n, rep(b, 16)) for n, b in (("A", 0xA1), ("B", 0xB2), ("C", 0xC3), ("D", 0xD4), ("E", 0xE5),
                                                        ("H", 0x48)))
ROLES = OrderedDict([("A", 1), ("B", 2), ("C", 4), ("D", 5), ("E", 3)])


def role(n):
    return bytes([n]) + bytes(15)


ANY = bytes(16)


def av5_rules():
    return OrderedDict([
        ("R1", (Rule(1, role(1), 0, ANY, 6, 22, 22), "role 1 -> any, TCP 22")),
        ("R2", (Rule(1, role(4), 1, role(2), 6, 443, 443), "role 4 -> role 2, TCP 443")),
        ("R3", (Rule(1, role(1), 0, ANY, 1, 0, 0), "role 1 -> any, ICMP echo")),
        ("R4", (Rule(2, PID["A"], 2, PID["B"], 17, 5000, 5010), "member A -> member B, UDP 5000-5010")),
        ("R5", (Rule(1, role(4), 1, role(2), 0, 8443, 8443), "role 4 -> role 2, proto 0, 8443-8443")),
    ])


def make_world(rules, extra_members=(), carried=()):
    members = [(PID[n], r) for n, r in ROLES.items()] + [(PID[n], r) for n, r in extra_members]
    W = World(members, [PID["H"]], [r for r, _ in rules.values()], carried, {v: k for k, v in PID.items()})
    W.rules_named = [(k, r) for k, (r, _) in rules.items()]
    for _k, (r, _d) in rules.items():
        assert r.well_formed(), _k
    return W


# §8: AV5's expected answer, by unordered pair of members
AV5_TRUE = {frozenset(p) for p in ("AB", "AC", "AE", "BC")}


def table(W, letters):
    rows = []
    for a in letters:
        for b in letters:
            ok, why = may_talk(W, PID[a], PID[b])
            row_, adm = admit_at_most(W, PID[a], PID[b])
            rows.append(OrderedDict([("a", a), ("b", b), ("may_talk", ok),
                                     ("rules" if ok else "why false", why),
                                     ("§2 at a, for a session with b", row_ if adm is None else "%s: admit at most %s" % (row_, adm))]))
    return rows


def av5():
    rules = av5_rules()
    W = make_world(rules)
    letters = list(PID)
    rows = table(W, letters)
    for r in rows:
        a, b = r["a"], r["b"]
        want = a != b and frozenset((a, b)) in AV5_TRUE
        assert r["may_talk"] == want, (a, b, r)
        assert may_talk(W, PID[b], PID[a])[0] == r["may_talk"], (a, b)          # either direction
    rows_ = {(r["a"], r["b"]): r["§2 at a, for a session with b"] for r in rows}
    assert rows_[("A", "H")].startswith("the peer is a hub: admit at most yes")
    assert rows_[("D", "H")].startswith("the peer is a hub: admit at most yes")
    assert rows_[("A", "D")].startswith("a member whose role is signer") and rows_[("D", "A")].startswith("a member whose role is signer")
    assert rows_[("B", "E")].startswith("any other member")

    # more (the reference's own, not AV5): §8's world with AN17's three kind-2 rules and a member on the carried-removal
    # list; and AN20's single rule any -> any
    X = rep(0x58, 16)                                                      # a peer_id that is not a member
    PID["F"] = rep(0xF6, 16)
    try:
        r2 = OrderedDict(rules)
        r2["R6"] = (Rule(2, X, 2, PID["E"], 6, 1, 1), "member X (not a member) -> member E, TCP 1")
        r2["R7"] = (Rule(2, PID["D"], 2, PID["E"], 6, 1, 1), "member D (the signer's machine) -> member E, TCP 1")
        r2["R8"] = (Rule(2, PID["H"], 2, PID["E"], 6, 1, 1), "member H (a hub) -> member E, TCP 1")
        W2 = make_world(r2, extra_members=[("F", 1)], carried=[PID["F"]])
        rows2 = table(W2, list(PID))
        for r in rows2:
            a, b = r["a"], r["b"]
            want = a != b and frozenset((a, b)) in AV5_TRUE
            assert r["may_talk"] == want, ("world 2", a, b, r)
        r3 = OrderedDict([("R9", (Rule(0, ANY, 0, ANY, 0, 0, 65535), "any -> any, proto 0, 0-65535"))])
        W3 = make_world(r3)
        letters3 = [n for n in PID if n != "F"]
        rows3 = table(W3, letters3)
        for r in rows3:
            a, b = r["a"], r["b"]
            want = a != b and "D" not in (a, b) and "H" not in (a, b)
            assert r["may_talk"] == want, ("world 3", a, b, r)
    finally:
        del PID["F"]

    def world_desc(W, rules, carried_names=()):
        return OrderedDict([
            ("members", OrderedDict((W.name(p), OrderedDict([("peer_id", p.hex()), ("role", r)])) for p, r in W.members.items())),
            ("hubs", OrderedDict((W.name(p), OrderedDict([("peer_id", p.hex())])) for p in W.hubs)),
            ("carried-removal list (of the machine asking)", list(carried_names)),
            ("rules", OrderedDict((k, OrderedDict([("rule", d), ("bytes", r.encode().hex())])) for k, (r, d) in rules.items()))])
    W2.names[X] = "X"
    return OrderedDict([
        ("case", "AV5"), ("spec", "k5net-policy-v1.md draft 6: §1 (may_talk), §2 (which sessions exist), §8 (AV5)"),
        ("what", "may_talk for every ordered pair of §8's fixed world, with the rules that connect the pair (and their "
                 "direction) or why it is false; and §2's row at a for a session with b"),
        ("provisional", OrderedDict([
            ("peer_ids", "§8 fixes none: each machine's peer_id is one byte repeated 16 times (A A1, B B2, C C3, D D4, "
                         "E E5, the hub H 48); the reference's choice"),
            ("addresses", "§8's addresses are not used: may_talk looks at no address"),
            ("pairs", "§8 says 'every pair': every ordered pair of A to E and H, a machine with itself included; "
                      "may_talk is never asked about a hub (§1), and its rows say so")])),
        ("expect (§8)", "true for A-B, A-C, A-E, B-C; false for every pair with D, and for B-E, C-E"),
        ("world", world_desc(W, rules)),
        ("pairs", rows),
        ("more (the reference's own, not AV5)", OrderedDict([
            ("world 2", OrderedDict([
                ("what", "§8's world with AN17's three kind-2 rules (a peer_id that is not a member, the signer's machine, "
                         "a hub) and a member F of role 1 that is on the asking machine's carried-removal list (still listed "
                         "in the state, as a re-root can list it, Control §4.3): the same answers as AV5, and F talks to no "
                         "one"),
                ("world", world_desc(W2, r2, ["F"])), ("pairs", rows2)])),
            ("world 3", OrderedDict([
                ("what", "§8's members and hub under AN20's single rule {any -> any, proto 0, 0-65535}: every pair of "
                         "different members is true but those with D; the hub's are false"),
                ("world", world_desc(W3, r3)), ("pairs", rows3)]))]))])


def main(out_dir):
    rec = av5()
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "av5.json"), "w") as f:
        json.dump(rec, f, indent=1, ensure_ascii=False)
        f.write("\n")
    return [(r["a"] + "-" + r["b"], r["may_talk"]) for r in rec["pairs"] if r["may_talk"]]
