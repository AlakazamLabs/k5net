"""Control draft 126, row CN182, its last sentence: every machine accepts the switch's re-root whether it removes the old
signer's machine or keeps it (§5.3, "A switch removes the old signer's machine": "A machine judges no re-root by it").
The reference has no admin tool and builds no switch from an admin's request, so the tool's half of the row is not here.

CN179's world (cn179.py): the chain E0 to E5 (epoch 5), K1 the active signer key (generation 1), K2 its standby. S is
CV2's member `signer`, the signer's machine (role 5). E6N adds N, the README's member `spare` (role 5, the warm spare),
as an ordinary entry at epoch 6 on E5 (0x01, by tokA and tokB, co-signed by K1): the head lists S and N. RS- and RS+ are
the standby switch on E6N at epoch 7 (§5.3): its state is E6N's with K2 active (generation 2) and CN179's new standby,
time 10,000, approved by tokA and tokB and co-signed by K2. RS- removes S (S is no member and is in the removed list, as
a re-root that removes a machine lists it, §2.3); RS+ keeps S, as a tool told to keep it builds it. Each is given to a
fresh M on E6N."""

import ipaddress
import json
import os
from collections import OrderedDict

from ..wire import rep
from . import entry as E
from .cn179 import World as World179
from ..handshake import peer_id as derive_peer_id
from ..primitives import KEM_keygen
from ..primitives.curve25519 import public_key as x25519_public
from .keys import Hybrid
from .state import Member, apply_change, encode_name
from .tier1 import H, sign_entry
from .timecase import TimeMachine

SEEDS = OrderedDict([            # made in World (a value made by hand is made inside the record that states it)
    ("spare device", (0x7A, 32)), ("spare ML-KEM", (0xAA, 64)), ("spare X25519", (0x9A, 32)),   # README L152
    ("new standby", (0x2A, 32))])                                                                # CN179's R'


class World(World179):
    def __init__(self):
        super().__init__()
        self.seeds = OrderedDict((k, rep(b, n)) for k, (b, n) in SEEDS.items())
        self.s_pid = self.g.w.pid("dev_signer")
        s = self.st5.member(self.s_pid)
        assert s is not None and s.role == 5
        dev = Hybrid(self.seeds["spare device"])
        ek, _dk = KEM_keygen(self.seeds["spare ML-KEM"])
        self.n = Member(peer_id=derive_peer_id(dev.ed_pk, dev.mldsa_pk), name=encode_name("spare"), role=5, flags=0,
                        v4=ipaddress.IPv4Address("198.18.0.30").packed, v6=ipaddress.IPv6Address("2001:2:0:30::1").packed,
                        ed=dev.ed_pk, mldsa=dev.mldsa_pk, S=x25519_public(self.seeds["spare X25519"]), ekS=ek, counter=0, suites=1)
        self.e6n, self.st6n = self.ordinary(self.e5, self.st5, 0x01, self.n.encode(), ["tokA", "tokB"])
        self.e6n_id = E.entry_id(self.e6n.body.encode())
        assert sorted(m.peer_id for m in self.st6n.members if m.role == 5) == sorted([self.s_pid, self.n.peer_id])
        self.new_standby = Hybrid(self.seeds["new standby"]).public
        self.switch = OrderedDict()
        for name, st in [("RS-", apply_change(self.st6n, 0x02, self.s_pid)), ("RS+", self.st6n.copy())]:
            st.active, st.signer_gen, st.standby = self.k2.public, 2, self.new_standby
            rr = E.Reroot(0, 10000, 0, st)
            body = E.Body(self.nid, 7, self.e6n_id, E.REROOT, rr.encode(), st.hash())
            se, _rec = sign_entry(self.g.w, self.st6n, body, ["tokA", "tokB"], cosigner="signer_standby")
            self.switch[name] = (se.encode(), st)


def one(W, name):
    log = []
    m = TimeMachine(W.nid, W.ids + [W.e6n_id], W.st6n, W.st0, False, 8999, 8999, log)
    m.hubs = ["ha", "hb"]
    m.why = []
    b, st = W.switch[name]
    log.append("GIVE M %s" % name)
    m.give_reroot(b, name)
    return OrderedDict([
        ("lines", log), ("head epoch", m.head_epoch),
        ("active signer key", "K2" if m.state.active == W.k2.public else "K1"), ("signer_gen", m.state.signer_gen),
        ("S is a member", m.state.member(W.s_pid) is not None), ("S is in the removed list", W.s_pid in m.state.removed),
        ("N is a member", m.state.member(W.n.peer_id) is not None),
        ("its state hash is the re-root's", m.state.hash() == E.SignedEntry.decode(b).body.state_hash),
        ("why (not part of the log)", [OrderedDict([("object", o), ("reason", r)]) for o, r in m.why])])


def run(W):
    return OrderedDict([("RS- (S removed)", one(W, "RS-")), ("RS+ (S kept)", one(W, "RS+"))])


def check(x):
    a, b = x["RS- (S removed)"], x["RS+ (S kept)"]
    for r, name in ((a, "RS-"), (b, "RS+")):
        assert r["lines"] == ["GIVE M %s" % name, "> APPLY M %s" % name] and r["head epoch"] == 7, x
        assert r["active signer key"] == "K2" and r["signer_gen"] == 2 and r["N is a member"], x
        assert r["its state hash is the re-root's"] and r["why (not part of the log)"] == [], x
    assert not a["S is a member"] and a["S is in the removed list"], x
    assert b["S is a member"] and not b["S is in the removed list"], x


REQUIRED = "Every machine accepts either re-root (§4.3 judges neither by this)"

READINGS = [
    "The tool's half of the row (the state it builds, the warning where it asks for the approvals) belongs to an admin "
    "tool; the reference has none and builds no switch from a request, so this record holds the row's last sentence only",
    "S is CV2's member signer (role 5), the signer's machine; N is the README's member spare (role 5), added at epoch 6 "
    "so the head lists both. RS- removes S as a re-root removes a machine: S is no member and its peer_id is in the "
    "removed list (§2.3, 'whose state lists the machine as removed')",
    "M is part KC's time machine on E6N, a member's view of §4.3 for a re-root of the form two tokens; the log is CN179's "
    "grammar (GIVE, APPLY)",
]


def cn182():
    W = World()
    x = run(W)
    check(x)
    return OrderedDict([
        ("record", "node-switch-old-signer"),
        ("rows", "CN182, its last sentence (control draft 126, §5.3: a switch removes the old signer's machine; a machine "
                 "judges no re-root by it)"),
        ("what", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("required", REQUIRED),
        ("readings", READINGS),
        ("network_id", H(W.nid)),
        ("M's chain (E0 to E6N entry_ids)", [H(i) for i in W.ids + [W.e6n_id]]),
        ("S (CV2's member signer, role 5) peer_id", H(W.s_pid)),
        ("N (the README's member spare, role 5)", OrderedDict([
            ("device seed (32 bytes)", H(W.seeds["spare device"])), ("ML-KEM seed (64 bytes)", H(W.seeds["spare ML-KEM"])),
            ("X25519 secret (32 bytes)", H(W.seeds["spare X25519"])), ("member record", H(W.n.encode()))])),
        ("new standby key's seed (32 bytes)", H(W.seeds["new standby"])),
        ("objects", OrderedDict([("E6N", H(W.e6n.encode()))] + [
            (n, OrderedDict([("signed entry", H(b)), ("state_hash", H(st.hash()))])) for n, (b, st) in W.switch.items()])),
        ("cases", x),
    ])


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    rec = cn182()
    with open(os.path.join(out_dir, "node-switch-old-signer.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return list(rec["cases"])
