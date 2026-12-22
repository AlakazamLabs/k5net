"""Relay draft 27's row EN44 (§3's second case: a gap that ends on the old session), on the reference's relay peers and
hub (relay.py), with the instants of each step stated.

A and B hold a set through H, opened by A at 0 s (1 lane), and have traffic; their relayed paths are Validated. Every
datagram is 1 ms on its way; a relayed datagram is 1 ms from a peer to H and 1 ms from H to the other. A's leg to H is
cut from 10 s: A's first non-empty packet to H that nothing answers goes at 10 s, so K5P's DEAD_AFTER fires at A on its
session with H at T = 25 s. The cut is back at T, and A's handshake, started then, and the request that goes with its
first INIT (Paths §6) are lost to it. H keeps its sessions and its table. A's and B's relayed paths have been in Probing
since 11 s. A's next request on its path to H goes at T + 25 ms and is answered on the old session; the INIT's resend
at T + 1 s is answered, and A's new session with H is Established at T + 1.004 s."""

from collections import OrderedDict

from . import handgiven as HG
from . import relay as RL
from . import relayvec as X
from .relayneg import validate

T = 25.0
REQ_AT = 0.025                     # A's next request on its path to H after T
LAT = 0.001
INIT_RESEND = 1.0
HS_DONE = 0.004                    # the resend's handshake: INIT, RESP, CONF, ACK, 1 ms each


def r3(x):
    return round(x, 3)


def run(peer_cls=RL.RelayPeer):
    I, R, hub, hub_addr, pa, pb = X._world()
    if peer_cls is not RL.RelayPeer:
        for p in (pa, pb):
            p.__class__ = peer_cls
    X._open(I, R, hub, pa, pb, 1)
    validate(pa, pb)
    pa.wanted = {(X.HUB, R.peer_id): 1}
    peers = {I.peer_id: pa, R.peer_id: pb}
    name = {I.peer_id: "A", R.peer_id: "B"}
    lines, opens, grants, relayed = [], [], [], []

    def line(t, who, *w):
        lines.append([r3(t), who] + [str(x) for x in w])

    for p in (pa, pb):
        for k in p.paths:
            p.paths[k] = "Probing"
    line(11.0, "A and B", "their relayed paths go to Probing (the cut; their schedules' gaps grow)")
    line(T, "A", "DEAD_AFTER on its session with H: a handshake; its INIT and the request with it are lost to the cut")
    dead = True                                      # A's old session: DEAD_AFTER fired, nothing has authenticated since

    def to_hub(t, frames, session):
        for _to, ct, body in frames:
            if ct != RL.RELAY_OPEN:
                continue
            opens.append([r3(t), "A", session])
            line(t, "A", "RELAY_OPEN on its %s session with H" % session)
            at = t + LAT
            out = hub.on_open(I.peer_id, hub.peers[I.peer_id].current(), body, at)
            for to, ct2, b2 in out:
                if ct2 == RL.RELAY_GRANT:
                    grants.append([r3(at + LAT), name[to], RL.parse_grant(b2)["set_no"].hex()])
            X._deliver(out, peers, at + LAT)

    # the request at T + 25 ms, answered on the old session: something authenticates there, so it counts again
    t = T + REQ_AT + 2 * LAT
    line(T + REQ_AT, "A", "a request on its path to H (80 bytes)")
    line(t, "A", "the response authenticates on its old session with H: that session counts again")
    out = pa.hub_session_counts_again(X.HUB, not dead, X.REQ, t)
    dead = False
    to_hub(t, out, "old")
    # each restarted path: its first request goes at once and is answered through H (§3's first request; Paths §3)
    for p in (pa, pb):
        for at, k in p.restarts:
            back = at + 4 * LAT
            relayed.append([name[p.pid], r3(at), r3(back)])
            line(at, name[p.pid], "relayed path lane %d: its probing schedule starts again; its first request" % k[2])
            p.paths[k] = "Validated"
            line(back, name[p.pid], "relayed path lane %d Validated: that request answered" % k[2])
    # the INIT's resend at T + 1 s is answered; the new session is Established; A held a session that counts
    t2 = T + INIT_RESEND + HS_DONE
    line(t2, "A", "its new session with H is Established (the INIT's resend of T + 1 s answered)")
    out = pa.hub_session_established(X.HUB, not dead, X.REQ, t2)
    to_hub(t2, out, "new")
    return OrderedDict([
        ("RELAY_OPENs (t, by, on which session)", opens),
        ("grants (t, to, set_no)", grants),
        ("the set A held at 0 s", pa.sets[(X.HUB, R.peer_id)]["set_no"].hex()),
        ("relayed paths: schedule restarted, Validated (peer, t, t)", relayed),
        ("A's relayed path at the end", pa.paths[next(iter(pa.paths))]),
        ("B's relayed path at the end", pb.paths[next(iter(pb.paths))]),
        ("lines (t, who, what)", lines),
        ("A's log", pa.log[-4:]), ("B's log", pb.log[-2:]),
    ])


def check(x):
    t0 = T + REQ_AT + 2 * LAT
    assert x["RELAY_OPENs (t, by, on which session)"] == [[r3(t0), "A", "old"]], x       # once, on the old session
    g = x["grants (t, to, set_no)"]
    assert sorted(r[1] for r in g) == ["A", "B"] and all(r[2] == x["the set A held at 0 s"] for r in g), g
    rel = x["relayed paths: schedule restarted, Validated (peer, t, t)"]
    assert sorted(r[0] for r in rel) == ["A", "B"] and all(r[1] == r3(t0 + 2 * LAT) for r in rel), rel
    assert x["A's relayed path at the end"] == x["B's relayed path at the end"] == "Validated", x


def en44():
    x = run()
    check(x)
    return OrderedDict([
        ("id", "EN44"),
        ("rows", ["relay draft 27, §3's second case: the open after a gap also goes when a packet authenticates on a "
                  "session on which DEAD_AFTER had fired", "relay draft 27, §3 'The same set_no': a grant repeated for a "
                  "set restarts the probing of its paths in Probing", "§9's EN44"]),
        ("input", " ".join(__doc__.split("\n\n", 1)[1].split())),
        ("required", "when that response authenticates, A's old session with H counts again and A held none that "
                     "counted: A sends RELAY_OPEN for the pair at once, on that session. H holds the set and sends its "
                     "RELAY_GRANT again, to A and to B, with the same set_no. At A and at B the set's relayed paths, in "
                     "Probing since the cut, start their probing schedule again, and each is Validated by its first "
                     "request that is answered. When A's handshake completes, the new session is not after a gap (the old "
                     "one counts): A sends no second RELAY_OPEN"),
        ("readings", ["each relayed path's first request after the restart goes in the instant of the grant and is "
                      "answered through H 4 ms later (1 ms per hop); the paths' own probing is not run apart from that",
                      "A's request at T + 25 ms is its path's next after the lost one; its response authenticates on the "
                      "old session at T + 27 ms; the open reaches H 1 ms later, and its grants reach A and B 1 ms after",
                      "the INIT's resend's handshake takes 4 ms (1 ms a packet); the record does not carry its bytes"]),
        ("observed", x),
    ])


def relay_draft_27():
    return OrderedDict([("what", "relay draft 27: EN44 (a gap that ends on the old session; a grant with the same set_no "
                                 "restarts the probing of its paths in Probing)"),
                        ("rows", [HG.run_stating(en44)])])


SETS = [("relay-draft-27", relay_draft_27)]
