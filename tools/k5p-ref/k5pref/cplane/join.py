"""The join (spec/k5p-control-v1.md §9) from the spec alone, and the spec-led cases of
vectors/control/spec-led/ (SL-CN15, 16, 22, 23, 33; and SL-CN97, a one-approval 0x05).
No model judges these: the record gives this reference's reading, step by step, and
says plainly where it differs from the case's.

The frames are §9.2's table, each the ctype and its body; a frame on the wire is K5P
§8.1's container around them (not needed to judge these steps). Values the text leaves
open are in PROVISIONAL (control draft 37 rules on them)."""

from ..wire import rep
from .. import stated as ST
import ipaddress
import json
import os
from collections import OrderedDict

from ..handshake import peer_id as derive_peer_id
from ..primitives import KEM_keygen
from ..primitives.curve25519 import public_key as x25519_public
from ..primitives.kdf import HASH, HMAC
from ..primitives.mlkem import ek_check
from . import entry as E
from . import objects as O
from .keys import Hybrid, hybrid_verify, token_verify
from .logcase import World as LogWorld
from .state import Hub, Malformed, Member, Rejected, apply_change, encode_name, le
from .tier1 import Gen, H, sign_entry

PROVISIONAL = {
    "the joiner": "its device and static keys: the log cases' delta (device seed 71…, X25519 secret 91…, ML-KEM seed "
                  "A1…), suites 1; n_J = 2A… (inputs.json)",
    "the join's source address": "198.18.0.200 port 40000 (draft 37 fixes the form: addr[16] as ::ffff:a.b.c.d, port[2])",
    "the hub's own record (SL-CN22)": "device seed 5B…, X25519 secret 5B…, ML-KEM seed 5B…; its n_J = 6B…",
    "the second body of SL-CN33's chain (b)": "at the position after e7 (where e8 is): a lease change (0x07, the role 4 "
                                              "lease set to 601), by tokA and tokB, co-signed by the active key; the "
                                              "joiner's add is built on it",
}
# Draft 37 (and the authors' ruling for 38) fix the rest: INVITE_RESULT (0x28) and its codes; J_REFUSED 4 for a
# wrong S, 3 for any other failure at step 2, neither ending the invite, both counted; the wrong-range
# frames dropped and counted with the session kept; a failed step 7 stops the joiner; SUBMIT_RESULT 3.

JOIN_RANGE = range(0x20, 0x25)          # joiner's frames: join sessions only
ISSUER_RANGE = range(0x1B, 0x1F)        # hub <-> issuer: member sessions only


def addr18(ip, port):
    return ipaddress.IPv6Address("::ffff:" + ip).packed + le(port, 2)


class Joiner:
    def __init__(self, W, device, x_secret, kem_seed, n_J):
        self.dev = device
        self.S = x25519_public(x_secret)
        self.ekS, _ = KEM_keygen(kem_seed)
        self.n_J = n_J
        self.W = W
        self.pid = derive_peer_id(device.ed_pk, device.mldsa_pk)

    def proposed(self):
        return Member(peer_id=self.pid, name=bytes(32), role=0, flags=0, v4=bytes(4), v6=bytes(16),
                      ed=self.dev.ed_pk, mldsa=self.dev.mldsa_pk, S=self.S, ekS=self.ekS, counter=0, suites=1)

    def hello(self, record=None, n_J=None, device=None):
        rec = (record or self.proposed()).encode()
        commit = HASH(b"k5p check commit", n_J or self.n_J, rec)
        sig = (device or self.dev).sign(b"k5r join", self.W.invite_id + self.W.nid + rec + commit)
        return rec + commit + sig


def completed(rec_bytes, inv):
    m = Member.decode(rec_bytes)
    return m.clone(name=inv["name"], role=inv["role"], v4=inv["v4"], v6=inv["v6"])


def check_code(check_key, nid, invite_id, n_J, n_A, head, completed_rec):
    mac = HMAC(check_key, b"k5p check" + nid + invite_id + n_J + n_A + head + HASH(completed_rec.encode()))
    return "%06d" % (int.from_bytes(mac[:4], "little") % 1000000)


class World:
    """CV8's world: the network after CV2's entries, at head e8, the invite inv1 by alpha."""

    def __init__(self, g, tier1_out):
        self.g, self.w = g, g.w
        self.nid = g.network_id
        self.st8 = g.chain["e8"][1]
        self.head = E.entry_id(g.chain["e8"][0].body.encode())
        o = tier1_out["cv8-invite"]["objects"]
        d = o[0]
        self.invite_id, self.join_psk, self.check_key = (bytes.fromhex(d[k]) for k in ("invite_id", "join_psk", "check_key"))
        self.inv1 = bytes.fromhex(o[1]["invite"])
        b = g.cases["cv8-invite"]["build"][1]
        self.inv = dict(name=encode_name(b["name_field"]), role=b["role"], v4=ipaddress.IPv4Address(b["v4"]).packed,
                        v6=ipaddress.IPv6Address(b["v6"]).packed)
        self.hub_record = self.st8.hub(g.w.pid("dev_hub"))
        self.alpha, self.bravo = g.w.pid("dev_alpha"), g.w.pid("dev_bravo")
        # the members at e8 are alpha (role 1), charlie (role 4; its peer_id after CV2's key
        # replacement) and the signer (5); bravo is removed
        self.charlie = next(m.peer_id for m in self.st8.members if m.name.rstrip(b"\0") == b"charlie")
        lw = LogWorld(g)
        n, dev, pid = lw.new["delta"]
        self.joiner = Joiner(self, dev, rep(0x91, 32), rep(0xA1, 64), rep(0x2A, 32))
        self.n_A = rep(0x2B, 32)


class HubJoin:
    """The hub's side of §9.1 and §9.2."""

    def __init__(self, W):
        self.W = W
        self.invites = {}              # invite_id -> dict
        self.nonces = set()            # §9.1 (draft 63): the nonces of the live invites ...
        self.ended = OrderedDict()     # ... and of the last 64 that ended (the oldest forgotten past that)
        self.withdrawn = OrderedDict() # draft 99: nonce -> (invite_id, issuer) of each withdrawn one, kept with the nonce
        self.state = W.st8             # the state at the hub's head (on disk)
        self.out = []                  # frames sent: (to, ctype name, body)
        self.counted = OrderedDict()   # what it dropped, by reason

    def invite(self, sender_pid, body, now=0):
        """§9.1. Returns 'held' or the reason it is refused. `now`: the hub's continuous clock at receipt."""
        W = self.W
        inv, psk = body[:3607], body[3607:]
        if len(body) != 3607 + 32:
            return self._result(inv[34:42], 2, "refused: length")
        issuer = inv[153:169]
        m = W.st8.member(issuer)
        if sender_pid != issuer:
            return self._result(inv[34:42], 1, "refused: not from the member named as issuer")
        if m is None or m.role != 1:
            return self._result(inv[34:42], 1, "refused: the issuer is not an admin member")
        rec = inv[169:234]
        if not (rec[0] < len(W.st8.admin) and W.st8.admin[rec[0]][0] in (1, 2)
                and token_verify(W.st8.admin[rec[0]], HASH(b"k5r invite", inv[:169]), rec[1:])):
            return self._result(inv[34:42], 2, "refused: the token approval doesn't verify")
        if not hybrid_verify(W.st8.active, b"k5r invite", inv[:234], inv[234:]):
            return self._result(inv[34:42], 2, "refused: the signer's signature doesn't verify")
        if HASH(b"k5p join commit", psk) != inv[42:74]:
            return self._result(inv[34:42], 3, "refused: HASH('k5p join commit' || join_psk) is not psk_commit")
        # §9.1 (draft 63): when more than one of the refusals below fits, the lowest code is the answer
        iid, name, v4, v6 = inv[34:42], inv[74:106], inv[107:111], inv[111:127]
        nonce = inv[137:153]
        live = {k: v for k, v in self.invites.items() if v["state"] != "ended"}
        fits = []
        # §9.1 (draft 64): free in §3.3's sense (a v6 inside a member's /64 is not free) ...
        if any(x.name == name or x.v4 == v4 or x.v6[:8] == v6[:8] for x in self.state.members):
            fits.append((4, "refused: the name or an address is in use"))
        # ... and, at a hub, not held by another of its live invites (under another invite_id)
        elif any(k != iid and (v["inv"][74:106] == name or v["inv"][107:111] == v4 or v["inv"][111:119] == v6[:8])
                 for k, v in live.items()):
            fits.append((4, "refused: the name or an address is held by another live invite at this hub"))
        if nonce in self.nonces or nonce in self.ended:
            fits.append((5, "refused: the hub has held this nonce"))
        elif iid in live:
            fits.append((5, "refused: a live invite has this invite_id (with another nonce); it is unchanged"))
        if self.full(live):
            fits.append((6, "refused: 64 live invites"))
        if fits:
            code, why = min(fits)
            return self._result(iid, code, why)
        self.nonces.add(nonce)
        self.invites[inv[34:42]] = dict(inv=inv, psk=psk, bound=None, state="waiting", hellos=0,
                                        ends_at=now + int.from_bytes(inv[127:129], "little"))
        return self._result(inv[34:42], 0, "held")

    def full(self, live):
        """§9.1: a hub holds at most 64 live invites."""
        return len(live) >= 64

    def invite_end(self, sender_pid, body, session="member"):
        """§9.1 "Withdrawing" (draft 66): INVITE_END (0x2C), invite_id[8], from the invite's issuer on its member
        session; no signature. Answered with INVITE_RESULT on a member session, in this order: 1 (a live invite with
        that id, the sender not its issuer), 8 (none, or bound), else 7 (it ends at once; its nonce is remembered)."""
        if session != "member":
            self._count("INVITE_END on a %s session" % session)
            return "dropped and counted: INVITE_END on a %s session; no answer" % session
        if len(body) != 8:
            # §8.1 (draft 67; CQ-66-1): a body that is not invite_id[8] is malformed: dropped and counted, no answer
            self._count("INVITE_END malformed")
            return "dropped and counted: INVITE_END malformed (not 8 bytes); no answer"
        iid = body
        iv = self.invites.get(iid)
        live = iv is not None and iv["state"] != "ended"
        if live and sender_pid != iv["inv"][153:169]:
            return self._result(iid, 1, "refused: the sender is not the invite's issuer; nothing changes")
        if not live and self.withdrawn_by(iid, sender_pid):
            # control draft 99, step 2: the repeat (§8) of an INVITE_END whose answer was lost: code 7 again
            return self._result(iid, 7, "ended by its issuer already (a repeat; step 2): code 7 again, nothing changes")
        if not live or iv["bound"] is not None:
            return self._result(iid, 8, "no unbound invite with this invite_id (none, or bound); nothing changes")
        self.end_invite(iid, "withdrawn by its issuer")
        return self._result(iid, 7, "ended by its issuer: its name and addresses are free here, its nonce remembered")

    def withdrawn_by(self, iid, sender_pid):
        """Draft 99, §9.1 "Withdrawing" step 2: this invite_id is one this sender withdrew, still remembered."""
        return (iid, sender_pid) in self.withdrawn.values()

    def forget_withdrawn(self):
        """The invite_id and issuer of a withdrawn invite go with its nonce, and no later (draft 99)."""
        for n in [n for n in self.withdrawn if n not in self.ended]:
            del self.withdrawn[n]

    def join_principal(self, invite_id, S_i):
        """K5P §4.9: a join INIT names a live invite that is unbound or bound to this S_i; else no principal."""
        iv = self.invites.get(invite_id)
        if iv is None or iv["state"] == "ended" or iv["bound"] not in (None, S_i):
            return None
        return iv

    def _count(self, why):
        self.counted[why] = self.counted.get(why, 0) + 1

    def end_invite(self, invite_id, why):
        """§9.1 (draft 63): an invite ends (used, given up, refused by its issuer, expired): its nonce leaves the live
        ones and is remembered among the last 64 that ended."""
        iv = self.invites[invite_id]
        iv["state"] = "ended"
        n = iv["inv"][137:153]
        self.nonces.discard(n)
        self.ended.pop(n, None)
        self.ended[n] = why
        if why.startswith("withdrawn"):
            self.withdrawn[n] = (invite_id, iv["inv"][153:169])
        while len(self.ended) > 64:
            self.ended.popitem(last=False)
        self.forget_withdrawn()

    def restart(self):
        """A restart loses the invites and their nonces (in memory); the state on disk stays."""
        self.invites, self.nonces, self.ended, self.withdrawn = {}, set(), OrderedDict(), OrderedDict()

    def _result(self, invite_id, code, why):
        """§8.1 (draft 37; draft 66): INVITE_RESULT (0x28) answers every INVITE, and every INVITE_END read on a member
        session: invite_id[8], code[1]."""
        self.out.append(("sender", "INVITE_RESULT", invite_id + bytes([code])))
        return "%s: INVITE_RESULT %d" % (why, code)

    def bind(self, invite_id, S_i):
        """K5P §4.9: the join CONF's step 5 binds an unbound live invite to S_i."""
        assert self.join_principal(invite_id, S_i) is not None
        self.invites[invite_id]["bound"] = S_i

    def j_hello(self, invite_id, body, src):
        """§9.2 step 2."""
        W = self.W
        iv = self.invites.get(invite_id)
        if iv is None or iv["state"] == "ended":
            return "dropped: no live invite"
        rec_b, commit, sig = body[:3279], body[3279:3311], body[3311:]
        try:
            rec = Member.decode(rec_b)
        except Malformed:
            return self._refuse(3, "the record doesn't decode")
        if rec.S != iv["bound"]:
            return self._refuse(4, "not this invite: the record's S is not the invite's bound S_i")
        if rec.peer_id != derive_peer_id(rec.ed, rec.mldsa):
            return self._refuse(3, "peer_id doesn't match the device keys")
        if not hybrid_verify(rec.ed + rec.mldsa, b"k5r join", invite_id + W.nid + rec_b + commit, sig):
            return self._refuse(3, "the device signature doesn't verify")
        if not ek_check(rec.ekS) or any(x.S == rec.S or x.ekS == rec.ekS or x.ed == rec.ed
                                        for x in W.st8.members + W.st8.hubs):
            return self._refuse(3, "a key fails its input check or clashes with a record (3.4)")
        jw = invite_id + body + src
        self.out.append(("issuer", "JOIN_WAITING", jw))
        return "JOIN_WAITING sent"

    def _refuse(self, code, why):
        """§9.2 step 2 (draft 37; the authors' ruling for 38 on code 3): counted, and the invite is not ended."""
        self.refusals = getattr(self, "refusals", 0) + 1
        self.out.append(("joiner", "J_REFUSED", bytes([code])))
        return "J_REFUSED %d (%s); counted; the invite stays live" % (code, why)

    def join_nonce(self, body):
        """Pass n_A to the joiner in J_NONCE with the invite's fields and its own hub record."""
        W = self.W
        iv = self.invites[body[:8]]
        inv = iv["inv"]
        jn = body[8:40] + body[40:72] + inv[74:106] + inv[106:107] + inv[107:127] + W.hub_record.encode()
        self.out.append(("joiner", "J_NONCE", jn))
        return jn

    def decision(self, body):
        iv = self.invites[body[:8]]
        if body[8] == 0:
            self.end_invite(body[:8], "JOIN_DECISION no")
            self.out.append(("joiner", "J_REFUSED", bytes([1])))
            return "the invite ends; J_REFUSED 1 to the joiner"
        iv["state"] = "yes"
        return "yes: the invite lives until the add is accepted (600 s at most)"


class CLI:
    """The issuer's CLI (§9.2 steps 3 to 6)."""

    def __init__(self, W):
        self.W = W
        self.waiting = {}              # invite_id -> (record bytes, commit)
        self.decided = set()
        self.revealed = {}             # control draft 96, §9.2 step 4: invite_id -> the n_J of its first JOIN_REVEAL
        self.alarms = []

    def join_waiting(self, body):
        W = self.W
        iid = body[:8]
        rec_b, commit, sig = body[8:8 + 3279], body[8 + 3279:8 + 3311], body[8 + 3311:8 + 3311 + 3373]
        if iid in self.decided:
            return None, "not answered (the CLI answers one JOIN_WAITING per invite; it has decided)"
        if iid in self.waiting:
            if self.waiting[iid] != (rec_b, commit):
                self.alarms.append("a second JOIN_WAITING for one invite with another record or commit")
                self.decided.add(iid)
                return iid + b"\x00", "alarm; JOIN_DECISION no"
            # control draft 97 (§8, L536): one that repeats it (the same record and commit) gets the same JOIN_NONCE again
            return iid + W.n_A + W.head, "the same JOIN_WAITING again: the same JOIN_NONCE again"
        rec = Member.decode(rec_b)
        if not hybrid_verify(rec.ed + rec.mldsa, b"k5r join", iid + W.nid + rec_b + commit, sig):
            return None, "the device signature doesn't verify: not answered"
        self.waiting[iid] = (rec_b, commit)
        return iid + W.n_A + W.head, "JOIN_NONCE"

    def join_reveal(self, body):
        W = self.W
        iid, n_J = body[:8], body[8:40]
        if self.revealed.get(iid) == n_J:
            # control draft 96, §9.2 step 4: the joiner sends J_REVEAL again, the hub passes each on; the CLI takes the
            # first and does nothing with one that repeats it
            return None, None, "a repeat of this invite's JOIN_REVEAL (the same n_J): nothing done"
        self.revealed.setdefault(iid, n_J)
        rec_b, commit = self.waiting[iid]
        if HASH(b"k5p check commit", n_J, rec_b) != commit:
            self.decided.add(iid)
            return None, iid + b"\x00", "the reveal doesn't open the commit: JOIN_DECISION no; no add entry"
        comp = completed(rec_b, W.inv)
        return check_code(W.check_key, W.nid, iid, n_J, W.n_A, W.head, comp), None, "check code computed"

    def add_entry(self, iid):
        """§9.2 step 6: from the invite it issued and the record it checked; R tokens."""
        W = self.W
        rec_b, _ = self.waiting[iid]
        comp = completed(rec_b, W.inv)
        st = W.st8
        new = apply_change(st, 0x01, comp.encode())
        body = E.Body(W.nid, 9, W.head, 0x01, comp.encode(), new.hash())
        se, _ = sign_entry(W.w, st, body, ["tokA", "tokB"][:st.routine_need])
        return se, comp


def honest_run(W):
    """The whole exchange, honest, to the add entry: the frames on both legs."""
    J, hub, cli = W.joiner, HubJoin(W), CLI(W)
    frames = OrderedDict()
    assert hub.invite(W.alpha, W.inv1 + W.join_psk).endswith("INVITE_RESULT 0")
    hub.bind(W.invite_id, J.S)
    jh = J.hello()
    frames["J_HELLO (0x20)"] = jh
    src = addr18("198.18.0.200", 40000)
    r = hub.j_hello(W.invite_id, jh, src)
    assert r == "JOIN_WAITING sent", r
    frames["JOIN_WAITING (0x1B)"] = hub.out[-1][2]
    jnb, why = cli.join_waiting(hub.out[-1][2])
    frames["JOIN_NONCE (0x1C)"] = jnb
    frames["J_NONCE (0x21)"] = hub.join_nonce(jnb)
    frames["J_REVEAL (0x22)"] = J.n_J
    frames["JOIN_REVEAL (0x1D)"] = W.invite_id + J.n_J
    code_cli, no, _ = cli.join_reveal(W.invite_id + J.n_J)
    jn = frames["J_NONCE (0x21)"]
    inv_fields = dict(name=jn[64:96], role=jn[96], v4=jn[97:101], v6=jn[101:117])
    code_j = check_code(W.check_key, W.nid, W.invite_id, J.n_J, jn[:32], jn[32:64], completed(jh[:3279], inv_fields))
    frames["JOIN_DECISION (0x1E)"] = W.invite_id + b"\x01"
    hub.decision(W.invite_id + b"\x01")
    add, comp = cli.add_entry(W.invite_id)
    frames["J_DONE (0x23)"] = le(add.body.epoch, 8)
    return frames, code_cli, code_j, add, comp


def sl_cn15(W):
    hub = HubJoin(W)
    bad_psk = bytes([W.join_psk[0] ^ 1]) + W.join_psk[1:]
    assert W.st8.member(W.bravo) is None and W.st8.member(W.charlie).role == 4
    steps = [(1, hub.invite(W.charlie, W.inv1 + W.join_psk)),
             (2, hub.invite(W.alpha, W.inv1 + bad_psk))]
    nonce_kept_after_2 = W.inv1[137:153] in hub.nonces
    steps.append((3, hub.invite(W.alpha, W.inv1 + W.join_psk)))
    before = dict(hub.invites[W.invite_id])
    steps.append((4, hub.invite(W.alpha, W.inv1 + W.join_psk)))
    unchanged = hub.invites[W.invite_id] == before and len(hub.invites) == 1
    out = [dict(step=n, mine=r, invite_result=H(hub.out[n - 1][2])) for n, r in steps]
    out[0]["sender"] = ("charlie (role 4, peer_id %s): the member at e8 that is not the issuer and not an admin. The case "
                        "names bravo, who is removed at e8 (the members there are alpha 1, charlie 4 and signer 5); the "
                        "outcome is the same (code 1: not from the member named as issuer)" % H(W.charlie))
    return (out, {"step 2: its nonce is remembered": nonce_kept_after_2, "step 4: the first stays held, unchanged": unchanged})


def other_keys():
    """The other joiner's keys (a hub playing the joiner, or a second joiner): X25519 secret, ML-KEM seed, n_J."""
    return (ST.state("the other joiner's X25519 secret (32 bytes)", rep(0x5B, 32)),
            ST.state("the other joiner's ML-KEM seed (64 bytes)", rep(0x5B, 64)),
            ST.state("the other joiner's n_J (32 bytes)", rep(0x6B, 32)))


def sl_cn16(W):
    J = W.joiner
    out = []
    for n in (1, 2):
        hub = HubJoin(W)
        hub.invite(W.alpha, W.inv1 + W.join_psk)
        hub.bind(W.invite_id, J.S)
        rec = J.proposed()
        if n == 1:
            rec = rec.clone(S=x25519_public(ST.state("the S put in the record's place: its X25519 secret (32 bytes)", rep(0x5A, 32))))
        else:
            rec = rec.clone(peer_id=bytes([rec.peer_id[0] ^ 1]) + rec.peer_id[1:])
        body = J.hello(record=rec)
        r = hub.j_hello(W.invite_id, body, addr18("198.18.0.200", 40000))
        out.append(dict(step=n, j_hello=H(body), mine=r, join_waiting_sent=any(x[1] == "JOIN_WAITING" for x in hub.out),
                        invite_still_live=hub.invites[W.invite_id]["state"] != "ended"))
    return out, {}


def sl_cn22(W):
    J = W.joiner
    out = []
    # 1: the hub forwards a record of its own, plays the joiner's part with its own n_J
    hub, cli = HubJoin(W), CLI(W)
    hub.invite(W.alpha, W.inv1 + W.join_psk)
    hdev = Hybrid(ST.state("the other joiner's device seed (32 bytes)", rep(0x5B, 32)))
    fake = Joiner(W, hdev, *other_keys())
    fbody = fake.hello()
    jw = W.invite_id + fbody + addr18("198.18.0.200", 40000)
    jnb, why = cli.join_waiting(jw)
    jn = hub.join_nonce(jnb)                       # the hub must still feed the real joiner a J_NONCE
    code_cli, _, _ = cli.join_reveal(W.invite_id + fake.n_J)
    inv_fields = dict(name=jn[64:96], role=jn[96], v4=jn[97:101], v6=jn[101:117])
    code_j = check_code(W.check_key, W.nid, W.invite_id, J.n_J, jn[:32], jn[32:64], completed(J.hello()[:3279], inv_fields))
    hub.decision(W.invite_id + b"\x00")
    out.append(dict(step=1, join_waiting_with_the_hubs_record=H(jw), cli_answer=why, cli_code=code_cli,
                    joiner_code=code_j, codes_differ=code_cli != code_j,
                    mine="the CLI's code (over the hub's record and its n_J) is %s, the joiner's (over its own) is %s: "
                         "they differ; the person sees it and the CLI sends JOIN_DECISION no; the invite ends"
                         % (code_cli, code_j)))
    # 2: a first JOIN_WAITING, then a second for the same invite_id with another record
    hub, cli = HubJoin(W), CLI(W)
    hub.invite(W.alpha, W.inv1 + W.join_psk)
    hub.bind(W.invite_id, J.S)
    hub.j_hello(W.invite_id, J.hello(), addr18("198.18.0.200", 40000))
    a1 = cli.join_waiting(hub.out[-1][2])[1]
    a2 = cli.join_waiting(jw)
    h = hub.decision(a2[0])
    a3 = cli.join_waiting(W.invite_id + J.hello() + addr18("198.18.0.200", 40000))[1]
    out.append(dict(step=2, first=a1, second=a2[1], hub=h, third=a3, alarms=cli.alarms))
    return out, {}


def sl_cn23(W):
    J = W.joiner
    out = []
    hub, cli = HubJoin(W), CLI(W)
    hub.invite(W.alpha, W.inv1 + W.join_psk)
    hub.bind(W.invite_id, J.S)
    hub.j_hello(W.invite_id, J.hello(), addr18("198.18.0.200", 40000))
    cli.join_waiting(hub.out[-1][2])
    bad = bytes([J.n_J[0] ^ 1]) + J.n_J[1:]
    code, decision, why = cli.join_reveal(W.invite_id + bad)
    out.append(dict(step=1, join_reveal=H(W.invite_id + bad), mine=why, decision=H(decision) if decision else None))
    hub, cli = HubJoin(W), CLI(W)
    hub.invite(W.alpha, W.inv1 + W.join_psk)
    hub.bind(W.invite_id, J.S)
    hub.j_hello(W.invite_id, J.hello(), addr18("198.18.0.200", 40000))
    cli.join_waiting(hub.out[-1][2])
    other = Joiner(W, Hybrid(ST.state("the other joiner's device seed (32 bytes)", rep(0x5B, 32))), *other_keys())
    a2 = cli.join_waiting(W.invite_id + other.hello() + addr18("198.18.0.200", 40000))
    out.append(dict(step=2, mine=a2[1], alarms=cli.alarms))
    for n, ctype, kind in ((3, 0x20, "member"), (4, 0x1C, "join")):
        allowed = (ctype in JOIN_RANGE and kind == "join") or (ctype in ISSUER_RANGE and kind == "member")
        out.append(dict(step=n, ctype="0x%02X" % ctype, session=kind,
                        mine="dropped and counted; nothing changes; the session is kept" if not allowed else "taken"))
    return out, {}


def sl_cn33(W, honest):
    """§9.2 step 7 (draft 37): (1) the real chain cut one entry before head; (2) the real chain to
    P = e7, a SECOND body at P's next position co-signed by the ACTIVE key, then the joiner's add on
    it. The joiner refuses both, stops and shows why (no retry)."""
    g = W.g
    frames, code_cli, code_j, add, comp = honest
    st7 = g.chain["e7"][1]
    e7_id = E.entry_id(g.chain["e7"][0].body.encode())
    leases = list(st7.leases)
    leases[3] = 601
    from .state import encode_leases
    stx = apply_change(st7, 0x07, encode_leases(leases))
    bx = E.Body(W.nid, 8, e7_id, 0x07, encode_leases(leases), stx.hash())
    x, _ = sign_entry(W.w, st7, bx, ["tokA", "tokB"])
    E.accept_ordinary(st7, e7_id, 7, W.nid, E.SignedEntry.decode(x.encode()))
    x_id = E.entry_id(bx.encode())
    new = apply_change(stx, 0x01, comp.encode())
    ba = E.Body(W.nid, 9, x_id, 0x01, comp.encode(), new.hash())
    addx, _ = sign_entry(W.w, stx, ba, ["tokA", "tokB"])
    E.accept_ordinary(stx, x_id, 8, W.nid, E.SignedEntry.decode(addx.encode()))

    def step7(entries, final_state):
        e0_id = E.entry_id(g.e0.body.encode())
        ids = [E.entry_id(se.body.encode()) for se in entries]
        res = OrderedDict([("entry 0's id is the join line's network_id", e0_id == W.nid),
                           ("the hub is in the hub list with its S", any(h.S == W.hub_record.S for h in final_state.hubs)),
                           ("its own record is there exactly as completed",
                            any(m.encode() == comp.encode() for m in final_state.members)),
                           ("the chain contains head", W.head in ids)])
        res["accepts"] = all(res.values())
        res["then"] = ("takes its first heartbeat, ends the join session, handshakes as a member" if res["accepts"] else
                       "stops and shows why (%s); takes no heartbeat, does not handshake as a member, does not retry"
                       % ", ".join("not: " + k for k, v in res.items() if v is False and k != "accepts"))
        return res
    ent_1 = [g.e0] + [g.chain["e%d" % i][0] for i in range(1, 8)]
    ent_2 = ent_1 + [x, addx]
    return [dict(step=1, chain="e0..e7 (the real chain cut one entry before head, e8)", mine=step7(ent_1, st7)),
            dict(step=2, chain="e0..e7, then X (a second body at e8's position) and the joiner's add on X, both "
                               "co-signed by the ACTIVE key", second_body=H(x.encode()), add_on_it=H(addx.encode()),
                 mine=step7(ent_2, new))], {}


def sl_cn97(g):
    from .tier2 import World2
    from .signer import Signer
    W2 = World2(g, 1, 1)
    w = g.w
    st = W2.state1
    hub2_dev = Hybrid(ST.state("the second hub's device seed (32 bytes)", rep(0xD2, 32)))
    ek2, _ = KEM_keygen(ST.state("the second hub's ML-KEM seed (64 bytes)", rep(0xF2, 64)))
    h2 = Hub(peer_id=derive_peer_id(hub2_dev.ed_pk, hub2_dev.mldsa_pk), ed=hub2_dev.ed_pk, mldsa=hub2_dev.mldsa_pk,
             S=x25519_public(ST.state("the second hub's static X25519 secret (32 bytes)", rep(0xE2, 32))), ekS=ek2, counter=0, suites=1,
             addr4=ipaddress.IPv4Address("198.19.0.2").packed, port4=5000,
             addr6=ipaddress.IPv6Address("2001:2:0:ffff::2").packed, port6=5000)
    old = st.hub(w.pid("dev_hub"))
    ekn, _ = KEM_keygen(ST.state("the hub's new ML-KEM seed (64 bytes)", rep(0x5D, 64)))
    changed = old.clone(S=x25519_public(ST.state("the hub's new static X25519 secret (32 bytes)", rep(0x5C, 32))), ekS=ekn)
    out = []

    def entry(rec, appr):
        new = apply_change(st, 0x05, rec.encode())
        body = E.Body(W2.network_id, 2, W2.e1_id, 0x05, rec.encode(), new.hash())
        return sign_entry(w, st, body, appr)[0], new

    def judge(se):
        try:
            E.accept_ordinary(st, W2.e1_id, 1, W2.network_id, E.SignedEntry.decode(se.encode()))
            return "accepted"
        except (Rejected, Malformed) as e:
            return "rejected (%s)" % e
    s1, _ = entry(h2, ["tokA"])
    out.append(dict(step=1, bytes=H(s1.encode()), mine=judge(s1)))
    s2, _ = entry(changed, ["tokA"])
    out.append(dict(step=2, bytes=H(s2.encode()), mine=judge(s2)))
    log = []
    sg = Signer(W2.network_id, [(0, W2.e0_id), (1, W2.e1_id)], st, W2.state0, W2.e0_id, 1000,
                w.hybrids["signer_active"], log)
    sg.base_epoch = 0
    sg.start(False)
    sg.head_from("h1", "behind", [], [], None)
    sub = E.SignedEntry.decode(E.SignedEntry(s1.body, s1.approvals, None, 0, None).encode())
    sg.submit("s1", sub, "net")
    out.append(dict(step=3, mine="the signer: %s (SUBMIT_RESULT %s)" % (log[-1][2:], sg.codes[-1][1] if sg.codes else "?"), code=sg.codes[-1][1] if sg.codes else None,
                    why=sg.codes[-1][2] if sg.codes else None))
    s4, new4 = entry(h2, ["tokA", "tokB"])
    out.append(dict(step=4, bytes=H(s4.encode()), mine=judge(s4), hubs_after=len(new4.hubs)))
    return out, {"world": W2.variant}


def main(cases_dir, out_dir):
    g = Gen(cases_dir)
    t1 = g.run()
    W = World(g, t1)
    honest = honest_run(W)
    frames, code_cli, code_j, add, comp = honest
    os.makedirs(out_dir, exist_ok=True)
    runs = OrderedDict([("sl-cn15", lambda: sl_cn15(W)), ("sl-cn16", lambda: sl_cn16(W)), ("sl-cn22", lambda: sl_cn22(W)),
                        ("sl-cn23", lambda: sl_cn23(W)), ("sl-cn33", lambda: sl_cn33(W, honest)),
                        ("sl-cn97", lambda: sl_cn97(g))])
    summary = OrderedDict()
    for name, fn in runs.items():
        with open(os.path.join(cases_dir, "spec-led", name + ".json")) as f:
            case = json.load(f)
        with ST.part() as got:
            steps, extra = fn()
        rec = OrderedDict([("case", case["id"]), ("spec", case["spec"]), ("what", case["what"]),
                           ("provisional", PROVISIONAL), ("steps", [OrderedDict(
                               [("do", next((s["do"] for s in case["sequence"] if str(s["step"]) == str(r["step"]).split()[0]), None)),
                                ("expect", next((s["expect"] for s in case["sequence"] if str(s["step"]) == str(r["step"]).split()[0]), None))]
                               + list(r.items())) for r in steps]), ("more", extra)])
        rec = ST.write_named(rec, got.named)
        if name in ("sl-cn15", "sl-cn16", "sl-cn22", "sl-cn23", "sl-cn33"):
            rec["the honest exchange's frames (ctype, body)"] = OrderedDict((k, H(v)) for k, v in frames.items())
            rec["the honest check code (CLI, joiner)"] = [code_cli, code_j]
        with open(os.path.join(out_dir, name + ".json"), "w") as f:
            json.dump(rec, f, indent=1)
            f.write("\n")
        summary[name] = [(r["step"], r.get("mine")) for r in steps]
    summary["honest codes"] = (code_cli, code_j)
    return summary
