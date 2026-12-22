"""Tier 1 of the control-plane vectors: the bytes of each object the case
files of vectors/control/tier1 name (spec/k5p-control-v1.md §12).

The case files decide outcomes; this decides bytes. Each case's `expect`
is checked here against the bytes made, and a disagreement stops the run.
"""

from ..wire import rep as wrep
from .. import stated as ST
import ipaddress
import json
import os

from ..handshake import peer_id as derive_peer_id
from ..primitives import KEM_keygen
from ..primitives.curve25519 import public_key as x25519_public
from ..primitives.kdf import HASH
from . import entry as E
from . import objects as O
from .keys import Hybrid, Token
from .keys import hybrid_verify, token_verify
from .state import Hub, Member, Rule, State, apply_change, encode_leases, encode_name, encode_rules, le

H = bytes.hex


def rep(v):
    """{repeat: XX, len: n} → bytes."""
    return bytes([int(v["repeat"], 16)]) * v["len"]


class World:
    """inputs.json made into keys, records and entry 0's state."""

    def __init__(self, inputs):
        self.inputs = inputs
        self.tokens, self.hybrids = {}, {}
        for name, k in inputs["keys"].items():
            if k["kind"] == "token":
                secret = rep(k["ed25519_seed"] if k["alg"] == 1 else k["p256_scalar"])
                self.tokens[name] = Token(k["alg"], secret)
            else:
                self.hybrids[name] = Hybrid(rep(k["seed"]))
        self.static = {}
        for name, s in inputs["static_keys"].items():
            if name == "about":
                continue
            ek, _dk = KEM_keygen(rep(s["mlkem768_dz"]))
            self.static[name] = (x25519_public(rep(s["x25519_secret"])), ek)

    def pid(self, device):
        h = self.hybrids[device]
        return derive_peer_id(h.ed_pk, h.mldsa_pk)

    def member(self, m):
        dev = self.hybrids[m["device"]]
        S, ek = self.static[m["static"]]
        return Member(peer_id=self.pid(m["device"]), name=encode_name(m["name"]), role=m["role"], flags=0,
                      v4=ipaddress.IPv4Address(m["v4"]).packed, v6=ipaddress.IPv6Address(m["v6"]).packed,
                      ed=dev.ed_pk, mldsa=dev.mldsa_pk, S=S, ekS=ek, counter=m["counter"], suites=m["suites"])

    def hub(self, h):
        dev = self.hybrids[h["device"]]
        S, ek = self.static[h["static"]]
        return Hub(peer_id=self.pid(h["device"]), ed=dev.ed_pk, mldsa=dev.mldsa_pk, S=S, ekS=ek,
                   counter=h["counter"], suites=h["suites"], addr4=ipaddress.IPv4Address(h["addr4"]).packed,
                   port4=h["port4"], addr6=ipaddress.IPv6Address(h["addr6"]).packed, port6=h["port6"])

    def rule(self, r, members=None):
        def side(kind, role=None, member=None):
            if kind == 0:
                return bytes(16)
            if kind == 1:
                return bytes([role]) + bytes(15)
            return members[member]
        return Rule(r["from_kind"], side(r["from_kind"], r.get("from_role"), r.get("from_member")),
                    r["to_kind"], side(r["to_kind"], r.get("to_role"), r.get("to_member")),
                    r["proto"], r["port_lo"], r["port_hi"])

    def state0(self):
        w = self.inputs["world"]
        net = ipaddress.IPv4Network("%s/%d" % (w["header"]["v4_net"], w["header"]["v4_len"]))
        v6 = ipaddress.IPv6Network(w["header"]["v6_prefix"])
        assert v6.prefixlen == 48
        p = w["policy_of_approval"]
        sig = w["signer"]
        st = State(v4_net=net.network_address.packed, v4_len=net.prefixlen, v6_prefix=v6.network_address.packed[:6],
                   admin=[self.tokens[k].record for k in w["admin"]["keys"]],
                   routine_need=p["routine_need"], remove_need=p["remove_need"], hold_one=p["hold_one"],
                   hold_with_recovery=p["hold_with_recovery"], hold_recovery_alone=p["hold_recovery_alone"],
                   signer_gen=sig["gen"], active=self.hybrids[sig["active"]].public,
                   standby=self.hybrids[sig["standby"]].public,
                   members=[self.member(m) for m in w["members"]], hubs=[self.hub(h) for h in w["hubs"]],
                   leases=w["leases"], removed=[], lifted=[], rules=[self.rule(r) for r in w["access_rules"]])
        assert w["removed"] == [] and w["lifted"] == []
        return st.normalise()

    def token_name(self, record):
        return next(n for n, t in self.tokens.items() if t.record == record)


# --- building signed entries ------------------------------------------------

def sign_entry(world, parent, body, approvers, device=None, cosigner="signer_active"):
    """Approvals (index form, or the 98-byte form for a re-root), then the
    device signature, then the co-signature. Returns the SignedEntry and a
    record of every intermediate value."""
    bb = body.encode()
    digest = E.approval_digest(bb, body.change_type)
    toks = [world.tokens[a] for a in approvers]
    if body.change_type == E.REROOT:
        apps = sorted((t.record, t.sign_digest(digest)) for t in toks)
    else:
        apps = sorted((parent.key_index(t.record), t.sign_digest(digest)) for t in toks)
    dsig = world.hybrids[device].sign(b"k5r device", bb) if device else None
    se = E.SignedEntry(body, apps, dsig, 1, None)
    msg = E.cosign_message(bb, se.approvals_bytes(), len(apps), dsig)
    se.cosign = (cosigner if isinstance(cosigner, Hybrid) else world.hybrids[cosigner]).sign(b"k5r cosign", msg)
    rec = {
        "body": H(bb),
        "entry_id": H(E.entry_id(bb)),
        "approval_digest": H(digest),
        "approval_digest_label": "k5r reroot" if body.change_type == E.REROOT else "k5r approve",
        "approvals": [{"key": world.token_name(k if isinstance(k, bytes) else parent.admin[k]),
                       ("key_record" if isinstance(k, bytes) else "key_index"): (H(k) if isinstance(k, bytes) else k),
                       "sig": H(s),
                       "record": H((k if isinstance(k, bytes) else bytes([k])) + s)} for k, s in apps],
        "device_sig": H(dsig) if dsig else None,
        "cosign_message": "k5r cosign (as ASCII, not repeated here) ‖ " + H(msg),
        "cosign_message_hex": H(b"k5r cosign" + msg),
        "cosign": H(se.cosign),
        "signed_entry": H(se.encode()),
    }
    return se, rec


def O_token_ok(record, head, sig):
    from .keys import token_digest
    return token_verify(record, token_digest(b"k5r object", head), sig)


def state_record(st):
    return {"state": H(st.encode()), "state_hash": H(st.hash()),
            "state_blocks": [{"block": n, "len": len(b)} for n, b in st.blocks()]}


def admin_order(world, st):
    return [{"key_index": i, "key": world.token_name(k), "key_record": H(k)} for i, k in enumerate(st.admin)]


# --- the cases -------------------------------------------------------------

class Gen:
    def __init__(self, cases_dir):
        with open(os.path.join(cases_dir, "inputs.json")) as f:
            self.inputs = json.load(f)
        self.cases = {}
        for n in sorted(x for x in os.listdir(os.path.join(cases_dir, "tier1")) if x.startswith("cv")):
            with open(os.path.join(cases_dir, "tier1", n)) as f:
                self.cases[n[:-5]] = json.load(f)
        self.w = World(self.inputs)
        self.out = {}

    # CV1
    def cv1(self):
        w, case = self.w, self.cases["cv1"]
        b = case["build"][0]
        st = w.state0()
        assert b["change_type"] == "0x00" and b["epoch"] == 0 and b["cosign"] == "signer_active"
        body = E.Body(bytes(32), 0, bytes(32), E.BIRTH, st.encode(), st.hash())
        se, rec = sign_entry(w, st, body, b["approvals"])
        # expect: a machine given e0 and the join line's network_id accepts it.
        nid = E.entry_id(body.encode())
        got, nid2 = E.accept_birth(E.SignedEntry.decode(se.encode()), nid)
        assert nid2 == nid and got.encode() == st.encode()
        self.state0, self.network_id, self.e0 = st, nid, se
        rec.update(state_record(st))
        rec["network_id"] = H(nid)
        self.out["cv1"] = {
            "case": "CV1", "spec": case["spec"],
            "admin_order": admin_order(w, st),
            "objects": [dict(name="e0", **rec)],
            "verdicts": {"a machine given e0 and the join line's network_id": "accepted; head e0; state_hash as computed"},
        }

    # CV2
    def cv2(self):
        w, case = self.w, self.cases["cv2"]
        builds = {b["name"]: b for b in case["build"]}
        st, head_id, head_epoch = self.state0, E.entry_id(self.e0.body.encode()), 0
        nid = self.network_id
        pids = {"alpha": w.pid("dev_alpha"), "bravo": w.pid("dev_bravo"), "signer": w.pid("dev_signer"),
                "hub": w.pid("dev_hub"), "charlie": w.pid("dev_charlie")}
        objs, self.chain = [], {"e0": (self.e0, st)}

        def change_of(name, b):
            ct = int(b["change_type"], 16)
            c = b["change"]
            if ct == 0x01:
                return w.member(c["member record"]).encode()
            if ct == 0x02:
                return pids[c["peer_id"]]
            if ct == 0x03:
                old = st.member(pids[c["peer_id"]])
                S, ek = w.static[c["static"]]
                assert c["counter"] == old.counter + 1
                return pids[c["peer_id"]] + le(c["counter"], 8) + S + ek + bytes([c["suites"]])
            if ct == 0x04:
                old = st.member(pids["charlie"])
                d2 = w.hybrids["dev_charlie2"]
                new = old.clone(peer_id=w.pid("dev_charlie2"), ed=d2.ed_pk, mldsa=d2.mldsa_pk)
                return old.peer_id + new.encode()
            if ct == 0x05:
                assert c["hub record"] == "the hub's record with port4 = port6 = 5001"
                return st.hub(pids["hub"]).clone(port4=5001, port6=5001).encode()
            if ct == 0x06:
                return encode_rules([w.rule(r, pids) for r in c["rules"]])
            if ct == 0x07:
                return encode_leases(c["leases"])
            if ct == 0x08:
                ids = [rep(x) for x in c["notice_ids"]]
                return bytes([len(ids)]) + b"".join(ids)
            raise AssertionError(name)

        for name in ["e%d" % i for i in range(1, 10)]:
            b = builds[name]
            ct = int(b["change_type"], 16)
            assert b["prev"] == "e%d" % (int(name[1:]) - 1) and b["cosign"] == "signer_active"
            if ct != E.REROOT:
                assert b["epoch"] == head_epoch + 1
                change = change_of(name, b)
                new = apply_change(st, ct, change)
                body = E.Body(nid, head_epoch + 1, head_id, ct, change, new.hash())
                se, rec = sign_entry(w, st, body, b["approvals"], device=b.get("device_sig"))
                got = E.accept_ordinary(st, head_id, head_epoch, nid, E.SignedEntry.decode(se.encode()))
                assert got.encode() == new.encode()
            else:
                assert b["epoch"] == "2^40 + 9" and b["change"]["base_epoch"] == 0
                epoch = (1 << 40) + 9
                new = st.copy()
                new.admin = [w.tokens[k].record for k in ("tokA", "tokB", "tokD")]
                new.normalise()
                rr = E.Reroot(b["change"]["flags"], b["change"]["time"], b["change"]["base_epoch"], new)
                body = E.Body(nid, epoch, head_id, E.REROOT, rr.encode(), new.hash())
                se, rec = sign_entry(w, st, body, b["approvals"])
                # §4.3: the base is the state of the last re-root, here entry 0's.
                got = E.accept_reroot_two_tokens(self.state0, (head_epoch, head_id), nid, E.SignedEntry.decode(se.encode()))
                assert got.state.encode() == new.encode()
                rec["reroot_change"] = {"flags": rr.flags, "time": rr.time, "base_epoch": rr.base_epoch,
                                        "change_prefix": H(rr.encode()[:17])}
                rec["admin_order_after"] = admin_order(w, new)
            rec.update(state_record(new))
            objs.append(dict(name=name, change_type="%#04x" % ct, epoch=body.epoch,
                             what=b["what"], **rec))
            # expect, after each
            if name == "e2":
                assert new.member(pids["bravo"]) is None and pids["bravo"] in new.removed
            if name == "e4":
                assert pids["charlie"] in new.removed and new.member(w.pid("dev_charlie2")) is not None
            self.chain[name] = (se, new)
            st, head_id, head_epoch = new, E.entry_id(body.encode()), body.epoch
        self.pids = dict(pids, charlie2=w.pid("dev_charlie2"))
        self.out["cv2"] = {
            "case": "CV2", "spec": case["spec"],
            "admin_order": admin_order(w, self.state0),
            "peer_ids": {k: H(v) for k, v in self.pids.items()},
            "objects": objs,
            "verdicts": {"a machine at e0 given e1..e9 in order":
                         "accepts each; after e2 bravo is not admitted and is in removed; after e4 charlie's "
                         "old peer_id is in removed; after e9 its base is e9 (checked: e1..e8 by §2.4 against "
                         "the state at the head, e9 by §4.3's four steps against entry 0's state as the base)"},
        }

    def state_at(self, name):
        return self.chain[name][1]

    def id_of(self, name):
        return E.entry_id(self.chain[name][0].body.encode())

    # CV4
    def cv4(self):
        w, b = self.w, self.cases["cv4"]["build"][0]
        assert b["head"] == "@CV2.e8.entry_id" and b["signed_by"] == "signer_active"
        st8 = self.state_at("e8")
        u = O.heartbeat_unsigned(self.network_id, b["signer_gen"], b["issued"], b["epoch"], self.id_of("e8"))
        hb = O.heartbeat(w.hybrids["signer_active"], self.network_id, b["signer_gen"], b["issued"], b["epoch"],
                         self.id_of("e8"))
        assert len(hb) == 3459 and hb[:86] == u
        # expect: a machine at e8 with top below 1000 accepts; top = 1000.
        top = 999
        got = O.heartbeat_check(hb, self.network_id, st8.signer_gen, st8.active)
        assert got and got["head"] == self.id_of("e8") and got["epoch"] >= 0 and got["issued"] > top
        self.hb1 = hb
        self.out["cv4"] = {
            "case": "CV4", "spec": self.cases["cv4"]["spec"],
            "objects": [{"name": "hb1", "bytes_0_86": H(u), "ed25519": H(hb[86:150]), "mldsa": H(hb[150:]),
                         "heartbeat": H(hb)}],
            "verdicts": {"a machine at e8 with top below 1000": "accepts; top = 1000"},
        }

    # CV6
    def cv6(self):
        w, case = self.w, self.cases["cv6"]
        st0 = self.state0
        objs = []
        for b in case["build"]:
            target = {"bravo": w.pid("dev_bravo"), "the hub": w.pid("dev_hub")}[b["peer_id"]]
            toks = [w.tokens[t] for t in b["approvals"]]
            nb, d = O.notice(toks, self.network_id, rep(b["notice_id"]), target, b["epoch"])
            assert len(nb) == b["length"]
            dec = O.notice_decode(nb)
            assert dec["verified"]
            # expect: a machine at e0 acts on it (§7's checks against e0's state).
            need = 2 if (st0.hub(target) or st0.member(target).role == 5) else 1
            assert dec["epoch"] == 0 and len(dec["approvals"]) >= need
            assert all(k in st0.admin and k[0] in (1, 2) for k, _ in dec["approvals"])
            assert dec["notice_id"] not in st0.lifted and st0.machine(target) is not None
            objs.append({"name": b["name"], "bytes_0_66": H(nb[:66]), "digest": H(d),
                         "approvals": [{"key": w.token_name(k), "key_record": H(k), "sig": H(s)}
                                       for k, s in dec["approvals"]],
                         "order": [w.token_name(k) for k, _ in dec["approvals"]],
                         "notice": H(nb), "length": len(nb)})
            if b["name"] == "n1":
                self.n1 = nb
        self.out["cv6"] = {"case": "CV6 (objects)", "spec": case["spec"], "objects": objs,
                           "verdicts": {"a machine at e0": "acts on n1 (bravo out) and on n2 (the hub out)"}}

    # CV7
    def cv7(self):
        w, b = self.w, self.cases["cv7"]["build"][0]
        st8 = self.state_at("e8")
        assert b["heartbeat"] == "@CV4.hb1" and b["targets"] == ["charlie (its second peer_id)"]
        pb, u, d = O.make_pass(st8, [w.tokens[t] for t in b["approvals"]], network_id=self.network_id,
                               pass_id=rep(b["pass_id"]), epoch=b["epoch"], head=self.id_of("e8"),
                               holder=w.pid("dev_alpha"), dur=b["dur"], targets=[w.pid("dev_charlie2")], hb=self.hb1)
        # expect: charlie's machine at e8 accepts it (§10 steps 2-8; step 1 is the session's).
        assert O.pass_check_approvals(st8, pb)
        assert st8.member(w.pid("dev_alpha")) is not None and w.pid("dev_charlie2") in [pb[103:119]]
        assert b["epoch"] == 0
        hbv = O.heartbeat_check(self.hb1, self.network_id, st8.signer_gen, st8.active)
        assert hbv and hbv["head"] == self.id_of("e8") and hbv["issued"] + 604800 >= 1000
        apps = [{"key_index": pb[len(u) + 65 * j], "key": w.token_name(st8.admin[pb[len(u) + 65 * j]]),
                 "record": H(pb[len(u) + 65 * j:len(u) + 65 * (j + 1)])} for j in range(2)]
        self.out["cv7"] = {"case": "CV7", "spec": self.cases["cv7"]["spec"],
                           "objects": [{"name": "p1", "before_approvals": H(u), "digest": H(d),
                                        "approvals": apps, "pass": H(pb), "length": len(pb)}],
                           "verdicts": {"charlie's machine at e8 (lease for alpha out), from alpha on a session "
                                        "with a pair key": "accepts; Passed for 3600 s"}}

    # CV8
    def cv8_invite(self):
        w, case = self.w, self.cases["cv8-invite"]
        b = case["build"][1]
        st8 = self.state_at("e8")
        code = self.inputs["join"]["code"]
        invite_id, join_psk, check_key = O.join_values(self.network_id, code)
        psk_commit = HASH(b"k5p join commit", join_psk)
        kw = dict(network_id=self.network_id, invite_id=invite_id, psk_commit=psk_commit,
                  name32=encode_name(b["name_field"]), role=b["role"],
                  v4=ipaddress.IPv4Address(b["v4"]).packed, v6=ipaddress.IPv6Address(b["v6"]).packed,
                  life=b["life"], epoch=b["epoch"], nonce=rep(b["nonce"]), issuer=w.pid("dev_alpha"))
        inv, d, rec = O.invite(st8, w.tokens["tokA"], w.hybrids["signer_active"], **kw)
        assert len(inv) == 3607
        # expect: the hub at e8 holds it (§9.1's checks).
        issuer = st8.member(kw["issuer"])
        assert issuer is not None and issuer.role == 1
        assert st8.admin[rec[0]][0] in (1, 2) and token_verify(st8.admin[rec[0]], d, rec[1:])
        assert hybrid_verify(st8.active, b"k5r invite", inv[:234], inv[234:])
        assert HASH(b"k5p join commit", join_psk) == inv[42:74]
        assert all(m.name != kw["name32"] and m.v4 != kw["v4"] and m.v6[:8] != kw["v6"][:8] for m in st8.members)
        self.out["cv8-invite"] = {
            "case": "CV8 (invite)", "spec": case["spec"], "code": code,
            "objects": [{"name": "derive", "invite_id": H(invite_id), "join_psk": H(join_psk),
                         "check_key": H(check_key), "psk_commit": H(psk_commit)},
                        {"name": "inv1", "bytes_0_169": H(inv[:169]), "digest": H(d),
                         "approval": {"key": "tokA", "key_index": rec[0], "record": H(rec)},
                         "signer_sig": H(inv[234:]), "invite": H(inv), "length": len(inv)}],
            "verdicts": {"the hub at e8 given INVITE by alpha": "holds it"}}

    # CV11 (draft 30)
    def _big(self, b):
        """`big`: a re-root at e8 whose state lists 30 members."""
        w = self.w
        assert b["epoch"] == "2^40 + 10" and b["prev"] == "@CV2.e8.entry_id" and b["change"]["base_epoch"] == 0
        st8 = self.state_at("e8")
        new = st8.copy()
        for i in range(4, 31):
            seed = bytes([0x80 + i])
            dev = Hybrid(seed * 32)
            ek, _dk = KEM_keygen(seed * 64)
            new.members.append(Member(
                peer_id=derive_peer_id(dev.ed_pk, dev.mldsa_pk), name=encode_name("m%02d" % i), role=2, flags=0,
                v4=ipaddress.IPv4Address("198.18.0.%d" % (10 + i)).packed,
                v6=ipaddress.IPv6Address("2001:2:0:%x::1" % (16 + i)).packed,
                ed=dev.ed_pk, mldsa=dev.mldsa_pk, S=x25519_public(seed * 32), ekS=ek, counter=0, suites=1))
        new.normalise()
        assert len(new.members) == 30
        rr = E.Reroot(b["change"]["flags"], b["change"]["time"], 0, new)
        body = E.Body(self.network_id, (1 << 40) + 10, self.id_of("e8"), E.REROOT, rr.encode(), new.hash())
        se, rec = sign_entry(w, st8, body, b["approvals"])
        rec.update(state_record(new))
        return se, rec

    def cv11(self):
        case = self.cases["cv11"]
        builds = {b["name"]: b for b in case["build"]}
        e1 = self.chain["e1"][0].encode()
        f1 = O.write_file([(0x12, e1)])
        f2 = O.write_file([(0x15, self.n1)])
        big, big_rec = self._big(builds["big"])
        big_b = big.encode()
        f3 = O.write_file([(0x12, big_b)])
        f3_1200 = O.cut_as([(0x12, big_b)], 1200)
        # §5.1's cut, by hand: segments of 32,768 bytes, msg_no 0
        segs, o = [], 0
        while o < len(f3):
            n = int.from_bytes(f3[o + 12:o + 14], "little")
            segs.append({"seg_index": int.from_bytes(f3[o + 8:o + 10], "little"),
                         "seg_total": int.from_bytes(f3[o + 10:o + 12], "little"),
                         "msg_no": int.from_bytes(f3[o + 6:o + 8], "little"), "len": n, "header": H(f3[o:o + 14])})
            o += 14 + n
        assert 98305 <= len(big_b) <= 131072, len(big_b)
        assert len(segs) == 4 and all(x["seg_total"] == 4 and x["msg_no"] == 0 for x in segs)
        assert [x["len"] for x in segs[:3]] == [32768] * 3 and sum(x["len"] for x in segs) == len(big_b)
        # expect
        (ct, body), = O.read_file(f1)
        assert ct == 0x12 and body == e1
        E.accept_ordinary(self.state0, E.entry_id(self.e0.body.encode()), 0, self.network_id, E.SignedEntry.decode(body))
        (ct, body), = O.read_file(f2)
        assert ct == 0x15 and O.notice_decode(body)["verified"]
        for blob in (f3, f3_1200):
            (ct, body), = O.read_file(blob)
            assert ct == 0x12 and body == big_b
            # a machine at e8 (no re-root yet: its base is entry 0's state; it holds entries up to epoch 8)
            got = E.accept_reroot_two_tokens(self.state0, (8, self.id_of("e8")), self.network_id, E.SignedEntry.decode(body))
            assert len(got.state.members) == 30
        # f4: an entry over 196,608 bytes (neg-cn31's re-root on e1 of 60 more members): ENTRY_BIG,
        # then its ENTRY_PART messages in order, msg_no 0, 1, ...; each cut as every file is cut
        from .negbytes import Base, big_reroot
        B = Base(self)
        g4 = big_reroot(B)
        se4 = E.SignedEntry.decode(g4)
        eid4 = E.entry_id(se4.body.encode())
        msgs4 = O.entry_messages(g4, eid4)
        f4 = O.write_file(msgs4)
        assert len(g4) > O.ENTRY_MAX and msgs4[0][0] == O.ENTRY_BIG
        segs4, o = [], 0
        while o < len(f4):
            n = int.from_bytes(f4[o + 12:o + 14], "little")
            segs4.append({"msg_no": int.from_bytes(f4[o + 6:o + 8], "little"), "ctype": "0x%02x" % f4[o + 4],
                          "seg_index": int.from_bytes(f4[o + 8:o + 10], "little"),
                          "seg_total": int.from_bytes(f4[o + 10:o + 12], "little"), "len": n,
                          "header": H(f4[o:o + 14])})
            o += 14 + n
        parts4 = [{"msg_no": k, "offset": int.from_bytes(b[33:37], "little"), "data_length": len(b) - 37,
                   "body_length": len(b), "segments": -(-len(b) // O.FILE_SEGMENT)}
                  for k, (ct, b) in enumerate(msgs4) if ct == O.ENTRY_PART]
        (ct, body), = O.import_file(f4)
        assert ct == 0x12 and body == g4
        v4 = B.verdict(body)
        assert v4 == ("accepted at once", None), v4
        self.out["cv11"] = {
            "case": "CV11", "spec": case["spec"],
            "frame_layout": "K5P §8.1's container, unpadded and unsealed (§5.1, draft 30): marker 00 4B 35 43, ctype[1], "
                            "reserved[1] = 0, msg_no[2], seg_index[2], seg_total[2], len[2] little-endian, body; "
                            "segments of 32,768 bytes of body, the last shorter; msg_no 0 for the file's first message",
            "objects": [
                {"name": "f1", "ctype": "0x12", "body": "@CV2.e1.signed_entry", "file": H(f1), "length": len(f1)},
                {"name": "f2", "ctype": "0x15", "body": "@CV6.n1.notice", "file": H(f2), "length": len(f2)},
                dict(name="big", change_type="0x0d", epoch=(1 << 40) + 10, members=30,
                     signed_entry_length=len(big_b), **big_rec),
                {"name": "f3", "ctype": "0x12", "body": "big's signed entry", "signed_entry_length": len(big_b),
                 "seg_total": len(segs), "segments": segs, "file": H(f3), "length": len(f3)},
                {"name": "f3 cut at 1,200 bytes", "seg_total": -(-len(big_b) // 1200),
                 "length": len(f3_1200), "sha256": H(HASH(f3_1200)),
                 "note": "not a file an exporter writes (§5.1 fixes 32,768); an importer MAY accept it, and this one does"},
                {"name": "big4", "change_type": "0x0d", "prev": "@CV2.e1.entry_id", "epoch": (1 << 40) + 1,
                 "members": len(E.Reroot.decode(se4.body.change).state.members),
                 "note": "neg-cn31's large re-root (vectors-control 32fa18c): the state after e1 with 60 more "
                         "members m04 to m63 built as big's, tokA and tokB, time 1000, signer_active co-signs",
                 "signed_entry": H(g4), "signed_entry_length": len(g4), "signed_entry_sha256": H(HASH(g4)),
                 "body_sha256": H(HASH(se4.body.encode())), "entry_id": H(eid4),
                 "entry_id_is": "SHA-256(\"k5r entry\" ‖ body) (§2.1)"},
                {"name": "f4", "body": "big4: ENTRY_BIG (0x26) then its ENTRY_PART (0x27) messages in order",
                 "spec": "§5.1 (draft 29: an entry of more than 196,608 bytes is its ENTRY_BIG message and then its "
                         "ENTRY_PART messages in order), §8.1's 0x26 and 0x27 rows; each message cut as every file is "
                         "cut, so a full part (37 + 32,768 bytes of body) takes two segments",
                 "entry_big": {"msg_no": 0, "body": H(msgs4[0][1]), "entry_id": H(eid4), "length": len(g4)},
                 "part_count": len(parts4), "parts": parts4, "message_count": len(msgs4),
                 "segment_count": len(segs4), "segments": segs4,
                 "file": H(f4), "length": len(f4), "sha256": H(HASH(f4))}],
            "verdicts": {"a machine at e0 that imports f1": "accepts e1 exactly as from a frame",
                         "a machine at e0 that imports f2": "acts on n1",
                         "a machine at e8 that imports f3": "joins the four segments and applies the re-root",
                         "the same machine given f3's bytes cut at 1,200 bytes of body": "the same",
                         "a machine at e1 that imports f4": "joins the ENTRY_BIG and its %d parts in order, finds the "
                                                            "joined {:,} bytes hash to entry_id, treats them as an ENTRY "
                                                            "and applies the re-root at once (two tokens)"
                                                            .replace("{:,}", "{:,}".format(len(g4))) % len(parts4)}}

    # CV10 and CV17 (case files of vectors-cv10-cv17 a7a85da): their objects, judged by the
    # re-root cases' machine (rerootcase.Machine), the same code tier 2 runs
    def _kb_machine(self, extra):
        """A machine whose base is entry 0, with CV2's e1..e8 deliverable as ordinary entries and
        `extra` ({name: SignedEntry}) as re-roots."""
        from types import SimpleNamespace
        from .rerootcase import Machine
        e0_id = E.entry_id(self.e0.body.encode())
        ent = {"e0": dict(se=self.e0, state=self.state0, id=e0_id, epoch=0, reroot=True)}
        for i in range(1, 9):
            se = self.chain["e%d" % i][0]
            ent["e%d" % i] = dict(se=se, id=self.id_of("e%d" % i), epoch=se.body.epoch, reroot=False)
        for n, se in extra.items():
            ent[n] = dict(se=se, id=E.entry_id(se.body.encode()), epoch=se.body.epoch, reroot=True)
        assert e0_id == self.network_id                  # entry 0's entry_id is the network_id (§2.1)
        W = SimpleNamespace(nid=self.network_id, ent=ent, by_id={v["id"]: k for k, v in ent.items()}, base0_id=e0_id)
        log = []
        m = Machine("m", W, log)
        m.why = []
        return m, log

    @staticmethod
    def _after(log, n0):
        return [x[2:] for x in log[n0:]]

    def cv10(self):
        from .rerootcase import SIGNER_SEEDS, objection_v2, OBJ_V2_HEAD, OBJ_V2_LEN
        w, case = self.w, self.cases["cv10"]
        b = {x["name"]: x for x in case["build"]}
        rb = b["rn"]
        assert rb["epoch"] == "2^40 + 20" and rb["prev"] == "@CV2.e8.entry_id" and rb["cosign"].startswith("n1")
        assert SIGNER_SEEDS["n1"] == 0x4A
        n1 = Hybrid(wrep(0x4A, 32))
        st8 = self.state_at("e8")
        new = st8.copy()
        assert new.signer_gen == 1 and n1.public not in (st8.active, st8.standby)
        new.active, new.signer_gen = n1.public, 2
        new.normalise()
        rr = E.Reroot(rb["change"]["flags"], rb["change"]["time"], rb["change"]["base_epoch"], new)
        body = E.Body(self.network_id, (1 << 40) + 20, self.id_of("e8"), E.REROOT, rr.encode(), new.hash())
        rn, rec = sign_entry(w, st8, body, rb["approvals"], cosigner=n1)
        rec["cosign_key"] = "n1 (cosign_key 1: the key rn's own state names as active, §2.1)"
        rec.update(state_record(new))
        rn_id = E.entry_id(body.encode())
        objs, obs = [], {}
        keys = sorted(k for k, _ in rn.approvals)             # §5.4 (draft 65): rn's two approving key records
        for name, signer in (("o1", "signer_active"), ("o2", "signer_standby")):
            hyb = w.hybrids[signer]
            ob = objection_v2(self.network_id, rn_id, keys, hyb)
            head = ob[:OBJ_V2_HEAD]
            assert b[name]["version"] == 2 and b[name]["length"] == len(ob) == OBJ_V2_LEN     # the case
            obs[name] = ob
            objs.append({"name": name, "by": signer, "version": 2, "keys": [H(keys[0]), H(keys[1])],
                         "keys_are": "tokA's and tokB's key records (rn's approvals), ascending",
                         "signer_ed": H(hyb.ed_pk), "bytes_0_166": H(head),
                         "signed_message": "k5r object (as ASCII) ‖ bytes 0..166", "ed25519": H(ob[166:230]),
                         "mldsa": H(ob[230:]), "objection": H(ob), "length": len(ob)})
        # expect
        m, log = self._kb_machine({"rn": rn})
        for i in range(1, 9):
            m.deliver("e%d" % i)
        assert m.head == "e8"
        k = len(log)
        m.deliver("rn")
        given_rn = self._after(log, k)
        assert given_rn == ["HOLD m rn", "ALARM m held rn"] and m.held["rn"]["form"] == E.BRAND_NEW, given_rn
        verdicts = {"a machine at e8 given rn": "holds it (%s; the hold is 86,400 s) and shows the alarm; it is not "
                                                "applied: %s" % (E.BRAND_NEW, "; ".join(given_rn))}
        for name in ("o1", "o2"):
            m2, log2 = self._kb_machine({"rn": rn})
            for i in range(1, 9):
                m2.deliver("e%d" % i)
            m2.deliver("rn")
            k = len(log2)
            m2.give_object(obs[name])
            m2.deliver("rn")
            got = self._after(log2, k)
            assert got == ["DROP m rn", "REFUSE m rn"] and "rn" not in m2.held and m2.head == "e8", got
            verdicts["the same machine, holding rn, given %s" % name] = (
                "drops rn for good: %s (rn offered again afterwards is refused)" % "; ".join(got))
        bad = bytearray(obs["o1"])
        bad[34] ^= 1
        m3, log3 = self._kb_machine({"rn": rn})
        for i in range(1, 9):
            m3.deliver("e%d" % i)
        m3.deliver("rn")
        k = len(log3)
        m3.give_object(bytes(bad))
        assert self._after(log3, k) == [] and "rn" in m3.held
        from .keys import hybrid_verify
        assert not hybrid_verify(w.hybrids["signer_active"].public, b"k5r object", bytes(bad[:OBJ_V2_HEAD]),
                                 bytes(bad[OBJ_V2_HEAD:]))
        verdicts["o1 with its entry_id changed by one bit"] = ("its signature does not verify; nothing changes "
                                                               "(rn is still held)")
        objs.append({"name": "o1 with bit 0 of entry_id's first byte flipped (byte 34)", "objection": H(bytes(bad))})
        more = {}
        # draft 65 (§5.4, CN148): the object by itself
        hyb = w.hybrids["signer_active"]
        v1h = bytes([0x14, 1]) + self.network_id + rn_id + hyb.ed_pk
        v1 = v1h + hyb.sign(b"k5r object", v1h)
        desc = objection_v2(self.network_id, rn_id, [keys[1], keys[0]], hyb)
        other_rn = wrep(0x5A, 32)
        o_other = objection_v2(self.network_id, other_rn, keys, hyb)
        for label, ob, want in (("version 1 (3,471 bytes, no keys)", v1, "refused: nothing is objected, rn still held"),
                                ("its two key records in descending order", desc, "refused: nothing is objected, rn still held"),
                                ("a valid one whose entry_id names a re-root the machine never held (5A...)", o_other,
                                 "taken: tokA and tokB are objected, and rn, which they approve, is dropped")):
            mx, lx = self._kb_machine({"rn": rn})
            for i in range(1, 9):
                mx.deliver("e%d" % i)
            mx.deliver("rn")
            k = len(lx)
            mx.give_object(ob)
            got = self._after(lx, k)
            held = "rn" in mx.held
            assert (got == [] and held) if want.startswith("refused") else (got == ["DROP m rn"] and not held), (label, got)
            more[label] = "%s (%s)" % (want, "; ".join(got) if got else "no line")
            objs.append({"name": label, "objection": H(ob), "length": len(ob)})
        mx, lx = self._kb_machine({"rn": rn})
        for i in range(1, 9):
            mx.deliver("e%d" % i)
        mx.give_object(obs["o1"])
        before = dict(mx.objected)
        mx.give_object(obs["o2"])
        assert mx.objected == before
        k = len(lx)
        mx.deliver("rn")
        got = self._after(lx, k)
        assert got == ["REFUSE m rn"] and "rn" not in mx.held, got
        more["o1 given before rn, then o2 (the same two keys)"] = (
            "o1 marks tokA and tokB; o2, both of whose keys are objected already, is dropped before its signature is "
            "verified and not saved; rn, when it arrives, is refused as one dropped for good, with no alarm: " + "; ".join(got))
        verdicts["draft 65 (§5.4, CN148): the object by itself"] = more
        self.out["cv10"] = {
            "case": "CV10 (its objects)", "spec": case["spec"],
            "keys": {"n1": {"seed": H(wrep(0x4A, 32)), "is": "a hybrid pair by §1 from the seed",
                            "ed25519": H(n1.ed_pk), "mldsa": H(n1.mldsa_pk)},
                     "signer_active_ed25519": H(w.hybrids["signer_active"].ed_pk),
                     "signer_standby_ed25519": H(w.hybrids["signer_standby"].ed_pk)},
            "objects": [dict(name="rn", change_type="0x0d", epoch=(1 << 40) + 20, gen=2, **rec)] + objs,
            "verdicts": verdicts}

    def cv17(self):
        from ..primitives import p256
        from .keys import token_digest
        w, case = self.w, self.cases["cv17"]
        e0_id = E.entry_id(self.e0.body.encode())
        assert e0_id == self.network_id                  # the base of a veto at entry 0 (§4.3: no re-root)
        st0 = self.state0
        objs, vb = [], {}

        def veto(vetoed, by):
            head = bytes([0x17, 2]) + self.network_id + e0_id + w.tokens[vetoed].record + w.tokens[by].record
            d = token_digest(b"k5r object", head)
            return head, d, head + w.tokens[by].sign_digest(d)

        helpers = {x["name"]: x for x in case["build"] if x["object"] == "entry"}
        for hn, (t, ep) in (("h1", (1001, "2^40 + 1031")), ("h2", (1002, "2^40 + 1032"))):
            hx = helpers[hn]
            assert (hx["change"]["time"], hx["epoch"], hx["cosign"], hx["prev"]) == (t, ep, "signer_active", "@CV1.e0.entry_id")
            assert hx["change"]["flags"] == 0 and hx["change"]["base_epoch"] == 0
        for x in case["build"]:
            if x["object"] != "veto":
                continue
            vetoed = {"tokC's key record": "tokC", "tokA's key record": "tokA"}[x["vetoed"]]
            by = {"tokA's key record": "tokA", "tokC's key record": "tokC"}[x["by"]]
            head, d, v = veto(vetoed, by)
            assert len(head) == 134 and len(v) == x["length"]
            sig = v[134:]
            r = {"name": x["name"], "vetoed": vetoed, "vetoed_record": H(w.tokens[vetoed].record), "by": by,
                 "by_record": H(w.tokens[by].record), "bytes_0_134": H(head),
                 "digest": H(d), "digest_is": "SHA-256(\"k5r object\" ‖ bytes 0..134)",
                 "sig": H(sig), "veto": H(v), "length": len(v)}
            if w.tokens[by].record[0] == 2:
                s_ = int.from_bytes(sig[32:], "big")
                assert s_ <= p256.HALF_N
                r["sig_form"] = "ECDSA P-256, RFC 6979 (SHA-256), the digest as the message hash, r ‖ s, s in the lower half"
            else:
                r["sig_form"] = "Ed25519 over the 32-byte digest"
            objs.append(r)
            vb[x["name"]] = v
        assert [k[0] for k in st0.admin] == [1, 1, 2] and st0.hold_one == 86400
        # helper re-roots on e0 for the verdicts (not objects of the case): one-token, held 86,400 s
        def one_token(tok, t):
            st = st0.copy()
            rr = E.Reroot(0, t, 0, st)
            body = E.Body(self.network_id, (1 << 40) + 30 + t, e0_id, E.REROOT, rr.encode(), st.hash())
            return sign_entry(w, st0, body, [tok])[0]
        verdicts = {}
        for name, tok in (("v1", "tokC"), ("v2", "tokA")):
            h1, h2 = one_token(tok, 1001), one_token(tok, 1002)
            m, log = self._kb_machine({"h1": h1, "h2": h2})
            m.deliver("h1")
            assert self._after(log, 0) == ["HOLD m h1", "ALARM m held h1"], log
            k = len(log)
            m.give_object(vb[name])
            m.deliver("h2")
            got = self._after(log, k)
            assert got == ["DROP m h1", "REFUSE m h2"] and m.vetoes == [(w.tokens[tok].record, w.tokens[
                "tokA" if name == "v1" else "tokC"].record)], got
            verdicts["a machine whose base is entry 0, given %s" % name] = (
                "saves it (in force against %s); a held re-root approved by %s alone that it holds is dropped, and "
                "one that arrives later is refused: %s" % (tok, tok, "; ".join(got)))
        v2 = vb["v2"]
        s_ = int.from_bytes(v2[166:], "big")
        hi = v2[:166] + (p256.n - s_).to_bytes(32, "big")
        m, log = self._kb_machine({})
        m.give_object(hi)
        assert m.vetoes == [] and not O_token_ok(w.tokens["tokC"].record, v2[:134], hi[134:])
        verdicts["v2 with s replaced by n - s"] = "its signature is refused (§1: s in the upper half); nothing is saved"
        objs.append({"name": "v2 with s replaced by n - s", "veto": H(hi)})
        head, d, same = veto("tokA", "tokA")
        m, log = self._kb_machine({})
        m.give_object(same)
        assert m.vetoes == []
        verdicts["v1 with `vetoed` equal to `by`"] = ("malformed (§4.3: `by` is not equal to `vetoed`): refused before "
                                                     "the signature; nothing is saved")
        objs.append({"name": "v1 with vetoed = by = tokA's record, signed again by tokA over its own bytes",
                     "veto": H(same)})
        self.out["cv17"] = {
            "case": "CV17 (a veto, its objects)", "spec": case["spec"],
            "keys": {t: {"record": H(w.tokens[t].record)} for t in ("tokA", "tokC")},
            "base": {"entry_id": H(e0_id), "is": "CV1's entry 0 (no re-root)"},
            "objects": objs,
            "helpers": "h1 and h2 of the case (not its objects): for each veto, one-token re-roots on entry 0 "
                       "approved by the vetoed key alone and co-signed by signer_active (time 1001 and 1002, epochs "
                       "2^40 + 1031 and 2^40 + 1032, the state of entry 0 unchanged)",
            "verdicts": verdicts}

    def run(self, own=False):
        """The tier 1 records. own: for tier 1's own files (main); any other generator builds this world again, and
        the values it makes are tier 1's inputs, stated in those files (k5pref.stated.built_again)."""
        if not own:
            with ST.built_again("vectors/control/tier1"):
                return self.run(own=True)
        self.cv1()
        self.cv2()
        self.cv4()
        self.cv6()
        self.cv7()
        self.cv8_invite()
        self.cv11()
        self.cv10()
        self.cv17()
        return self.out


# --- writing ---------------------------------------------------------------

HEADER = ("Control-plane vectors, tier 1, generated by the reference implementation from "
          "spec/k5p-control-v1.md draft 30 and the case files of vectors/control (vectors-control c2ecc78). "
          "Every byte is hex. ML-DSA-65 signs deterministically (rnd = 32 zero bytes), as section 12 says.")


def _txt(obj, indent=0):
    pad = "  " * indent
    lines = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                lines.append("%s%s:" % (pad, k))
                lines += _txt(v, indent + 1)
            else:
                lines += _field(pad, k, v)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            if isinstance(v, (dict, list)):
                lines.append("%s- [%d]" % (pad, i))
                lines += _txt(v, indent + 1)
            else:
                lines += _field(pad, "- [%d]" % i, v)
    return lines


def _field(pad, k, v):
    if isinstance(v, str) and len(v) > 96 and all(c in "0123456789abcdef" for c in v):
        n = len(v) // 2
        if n > 4096:
            return ["%s%s: (%d bytes; SHA-256 %s; whole in the .json)" % (pad, k, n, HASH(bytes.fromhex(v)).hex()),
                    "%s  first 64: %s" % (pad, v[:128])]
        out = ["%s%s: (%d bytes)" % (pad, k, n)]
        out += ["%s  %s" % (pad, v[i:i + 64]) for i in range(0, len(v), 64)]
        return out
    return ["%s%s: %s" % (pad, k, v)]


def main(cases_dir, out_dir):
    out = Gen(cases_dir).run(own=True)
    os.makedirs(out_dir, exist_ok=True)
    for name, rec in out.items():
        rec = dict(about=HEADER, **rec)
        with open(os.path.join(out_dir, name + ".json"), "w") as f:
            json.dump(rec, f, indent=1)
            f.write("\n")
        with open(os.path.join(out_dir, name + ".txt"), "w") as f:
            f.write("\n".join(_txt(rec)) + "\n")
    return out
