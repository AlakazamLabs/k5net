"""K5P draft 62's N63 (§4.6): the load rule counts the INITs that step 4 lets on to step 5, not only those step 5 then
finds good; it is judged where it is used, at a new INIT without a valid mac2. From the spec alone, on real bytes: the
reference's own responder (V3's identities, suite 1), LOAD_RATE set to 4 for the vector.

The five junk INITs and the sixth are made by anyone who knows S_r: V1's INIT bytes 0..8 with a new E_i (the X25519
public key of the private key 60..., 61..., ... sixty-five), every byte from 40 to 1367 replaced by junk (the byte 5a),
mac1 made again over that body, mac2 zero."""

from . import stated as ST
from .wire import rep
from collections import OrderedDict

from . import fixtures as F
from . import vectors as V
from .clock import fmt_addr
from .negatives import initiator, remac1
from .primitives import x25519_public
from .wire import Drop, T_COOKIE, T_RESP, parse_addr

H = bytes.hex
LOAD_RATE = 4


def junk_init(base, k, S_r):
    E_i = x25519_public(ST.state("junk INIT %d's ephemeral X25519 secret (32 bytes)" % k, rep(0x60 + k, 32)))
    body = base[:8] + E_i + rep(0x5A, 1368 - 40)
    return remac1(body + b"\0" * 32, S_r)[:1384] + b"\0" * 16


def n63():
    suite = 1
    I, R = V.identities()
    resp = V.make_responder(R, V.roster_of(I, R), load_rate=LOAD_RATE)
    base = initiator(I, R, suite=suite).init_packet()
    rows = []

    def give(t, label, pkt, src):
        runs = resp.step5_runs
        try:
            out = resp.handle_init(pkt, src, t)
            (ans, _dst), = out
            kind = {T_RESP: "RESP", T_COOKIE: "cookie reply"}.get(ans[0], "type 0x%02x" % ans[0])
            v = OrderedDict([("answer", kind), ("answer bytes", H(ans))])
        except Drop as d:
            v = OrderedDict([("dropped", "%s (%s)" % (d.step, d.reason)), ("answer", None)])
        v["taken to step 5"] = resp.step5_runs > runs
        rows.append(OrderedDict([("t", t), ("what", label), ("from", fmt_addr(src)), ("INIT", H(pkt))] + list(v.items())))
        return v

    for k in range(5):
        v = give(1.0 + k / 10.0, "junk INIT %d (new E_i, good mac1, no mac2, junk sealed fields)" % (k + 1),
                 junk_init(base, k, R.S), (parse_addr("198.18.9.%d" % (k + 1)), 40000))
        assert v["taken to step 5"] and v["answer"] is None and v["dropped"].startswith("4.1/5"), v
    v6 = give(1.5, "a sixth junk INIT", junk_init(base, 5, R.S), (parse_addr("198.18.9.6"), 40000))
    vm = give(1.6, "a member's own INIT without mac2 (V1's)", base, F.src)
    assert v6["answer"] == "cookie reply" and not v6["taken to step 5"], v6
    assert vm["answer"] == "cookie reply" and not vm["taken to step 5"], vm
    later = initiator(I, R, suite=suite, second=True).init_packet()
    vl = give(4.1, "a member's INIT without mac2, 2.5 s after the last of those (a second handshake's)", later, F.src)
    assert vl["answer"] == "RESP" and vl["taken to step 5"], vl
    return OrderedDict([
        ("id", "N63"), ("spec", "k5p-v1.md draft 62, §4.6"),
        ("what", "the load rule counts the INITs that step 4 lets on"),
        ("required", "each of the first five is taken to step 5 and dropped there, with no answer (the fifth makes it more "
                     "than LOAD_RATE in the last second); the sixth and the member's INIT each get a cookie reply and no "
                     "public-key work; the one 2.5 seconds later is answered with a RESP"),
        ("fixed inputs", "suite 1; V3's identities (A the initiator, B the responder); LOAD_RATE 4; the junk INITs as this "
                         "module's note says, from 198.18.9.1 to 198.18.9.6, port 40000; V1's INIT, then the second "
                         "handshake's (fixtures' e_i_2), from A's address; B's cookie nonce the fixtures'; time in seconds"),
        ("steps", rows)])


SETS = [("n63-load-rule", n63)]
