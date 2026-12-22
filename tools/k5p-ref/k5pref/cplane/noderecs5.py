"""CN154 (control draft 73) and CN155 (control draft 72) as node records, in the form of the others in vectors/control/node
(numbered frames in flight, delivered by events, each machine's lines, each machine's end).

1. node-hub-push (CN154): a hub's push of a new heartbeat, and the one peer it spares (§6.1 L421, draft 73). Every machine
   that holds a time is KC's time machine (timecase.TimeMachine), as in node-hub-heartbeat.
2. node-signer-window (CN155): the signer's 150 seconds for a network submission (§5.1 L341, draft 72) and the period of
   HEAD on a session with a hub (§4.1 L217, draft 72). The signer is the node signer of noderecs3."""

import json
import os
from collections import OrderedDict

from . import entry as E
from . import objects as O
from . import noderecs2 as N2
from .noderecs2 import COMMON, Site, _gen
from .noderecs3 import HeadClock, NodeHub, new_signer, ord_body, running, world as signer_world
from .tier1 import H
from .timecase import TimeMachine, build_world

SPEC = "spec/k5p-control-v1.md, draft 73"


# ---------------------------------------------------------------- 1. CN154: a hub's push

def node_hub_push(g):
    Wk = build_world(g)
    site = Site()
    t = OrderedDict()
    role = {"ha": 0, "M": 2, "P": 2, "S": 5}
    for n, top in (("ha", 900), ("M", 1000), ("P", 900)):
        x = TimeMachine(Wk["nid"], [Wk["e0_id"], Wk["e1_id"]], Wk["st1"], Wk["st0"], False, top, top, [])
        x.is_hub = n == "ha"
        x.hubs = [] if x.is_hub else ["ha"]
        t[n] = x
    hyb, gen = Wk["keys"]["s1"]

    def hb(issued):
        u = O.heartbeat_unsigned(Wk["nid"], gen, issued, 1, Wk["e1_id"])
        return u + hyb.sign(b"k5r heartbeat", u)
    h1000, h1060 = hb(1000), hb(1060)
    names = {h1000: "h1000", h1060: "h1060"}
    # M restarted: it saved h1000 with top 1000 and rule 7's flag (§6.1 L421, §6.3); since its start it has accepted no
    # heartbeat and applied no re-root, so a hub of its list can re-arm it (§6.3 rule 7). ha is behind: top 900, no heartbeat.
    t["M"].held_hb = h1000
    pushed = []

    def run_on(n, fn):
        x = t[n]
        k = len(x.log)
        fn(x)
        for line in x.log[k:]:
            w = line.split()
            site.log.append(" ".join(w[:2] + [n] + w[3:]) if len(w) > 2 and w[2] == "M" else line)

    def handler(frm, to, frame, what, payload):
        if to == "S":
            site.log.append("> DROP S HEARTBEAT %s (a signer takes no heartbeat)" % what)
            return
        before = t[to].held_hb
        run_on(to, lambda x: x.give_heartbeat(payload, what, via=frm if frm in t and t[frm].is_hub else None))
        if t[to].is_hub and t[to].held_hb != before:
            for p in N2.hub_push_targets(site.peers(to), frm, lambda x: role[x]):    # L421 (draft 73)
                pushed.append((what, frm, p))
                site.send(to, p, "HEARTBEAT", what, payload)
        elif t[to].is_hub:
            site.log.append("> PUSH ha %s: to nobody (it holds it already)" % what)

    site.log.append("(the sessions ha-P and ha-S predate the record; ha holds no heartbeat, P none)")
    site.sessions.add(frozenset(("ha", "P")))
    site.sessions.add(frozenset(("ha", "S")))
    # 1. M's session with ha comes up: M hands ha the newest it holds (L421); ha holds none to hand
    site.session("ha", "M")
    site.send("M", "ha", "HEARTBEAT", "h1000", h1000)
    site.run(handler)
    # 2. the signer's next heartbeat, on its session with ha (S's machine is role 5)
    site.log.append("SIGN S h1060 (the signer sends it to every hub)")
    site.send("S", "ha", "HEARTBEAT", "h1060", h1060)
    site.run(handler)
    # 3. P's session with ha starts again: each hands the newest it holds (L421); ha holds h1060 already
    site.session("ha", "P")
    site.send("ha", "P", "HEARTBEAT", "h1060", h1060)
    site.send("P", "ha", "HEARTBEAT", "h1060", h1060)
    site.run(handler)
    assert pushed == [("h1000", "M", "M"), ("h1000", "M", "P"), ("h1000", "M", "S"), ("h1060", "S", "M"),
                      ("h1060", "S", "P")], pushed
    assert "> REARM M h1000" in site.log and t["M"].rearmed, site.log
    assert "> PUSH ha h1060: to nobody (it holds it already)" in site.log
    end = OrderedDict((n, OrderedDict([("top", x.top), ("est", x.est), ("holds", names.get(x.held_hb, "nothing")),
                                       ("re-armed since its start", x.rearmed)])) for n, x in t.items())
    steps = OrderedDict([
        ("> SEND M ha HEARTBEAT h1000", "L421: peers pass the newest heartbeat they hold to each new session (M saved h1000 "
                                        "with top and the flag before its restart)"),
        ("> ACCEPT ha h1000, then its pushes", "§6.2: issued above its top; L421 (draft 73): a hub pushes each new heartbeat "
                                               "to every peer, the one it came from too"),
        ("> REARM M h1000", "§6.3 rule 7: handed by a hub in M's list, on its session with it, issued equal to top, after a "
                            "start with nothing accepted since; more than half of a one-hub list: re-armed (est + 60)"),
        ("> DROP S HEARTBEAT", "S's machine is role 5 and takes no heartbeat; the push to it is the one of a heartbeat it did "
                               "not send"),
        ("SIGN S h1060, then ha's pushes", "L421 (draft 73): to every peer except back to a member of role 5 it came from: "
                                           "to M and P, not to S"),
        ("> PUSH ha h1060: to nobody", "L421: a hub pushes each NEW heartbeat; one it holds already, handed again at P's new "
                                       "session, is refused (§6.2 step 4) and pushed to nobody"),
        ("row", "L894 (CN154)"),
    ])
    return OrderedDict([
        ("record", "node-hub-push"), ("rows", "CN154 (control draft 73)"), ("spec", SPEC),
        ("what", "KC's world (CV2's e0 and e1). A hub ha; members M and P (role 2), each KC's time machine with ha its one "
                 "hub; and S, the signer's machine (role 5). ha is behind: top and est 900, no heartbeat. M has restarted: it "
                 "saved h1000 (issued 1000) with top 1000 and rule 7's flag, and has accepted nothing since. P: top 900. "
                 "Sessions ha-P and ha-S are up; M's comes up; S signs h1060 and sends it to ha; P's session with ha starts "
                 "again"),
        ("notes", ["the sessions ha-P and ha-S predate the record, with nothing handed over at their start; M's comes up "
                   "in it, and P's starts again in it"]),
        ("grammar", OrderedDict(list(COMMON.items()) + [
            ("> ACCEPT / > REFUSE / > REARM <machine> <heartbeat>", "§6.2 and §6.3 rule 7, as the time cases write them"),
            ("SIGN S <heartbeat>", "the signer signs a heartbeat and sends it to every hub"),
            ("> PUSH ha <heartbeat>: to nobody", "a heartbeat ha holds already: no push"),
            ("> DROP S HEARTBEAT ...", "the signer's machine takes no heartbeat")])),
        ("steps, with the spec line each follows", steps),
        ("heartbeats", OrderedDict([("h1000", H(h1000)), ("h1060", H(h1060))])), ("log", site.log), ("at the end", end)])


# ---------------------------------------------------------------- 2. CN155: the window, and the period of HEAD

def _window_part(g, later):
    """S running at 1000 with a HEAD from hub this second showing nothing above its head; hub then falls silent (its HEADs
    are lost). `later` seconds after that HEAD, the network submits b1; at 151 it is refused and then typed at the console."""
    W, chain, st, _p = signer_world(g)
    site = Site()
    S = new_signer(W, chain, st, 1000, site.log, hubs=("hub",))
    running(S)
    site.sessions.add(frozenset(("hub", "S")))
    p0_se, p0_st = W.entries[W.p0]
    b1, _ = ord_body(W, p0_se, p0_st, 1)
    rid = E.entry_id(b1.body.encode())
    hc = HeadClock()
    hc.sent("S", "hub", 0)
    hc.sent("hub", "S", 0)
    codes = []

    def handler(frm, to, frame, what, payload):
        if to == "S" and frame in ("SUBMIT", "CONSOLE"):
            n = len(S.codes)
            S.submit("b1", E.SignedEntry.decode(payload), "net" if frame == "SUBMIT" else "console")
            code = S.codes[-1][1] if len(S.codes) > n else 0
            codes.append((frame, S.time, code))
            if code == 0:
                site.send("S", "hub", "ENTRY", "b1", b"")                  # L333: published to every hub
            if frame == "SUBMIT":
                site.send("S", "hub", "SUBMIT_RESULT", "b1 code=%d" % code, rid + bytes([code]))
        elif to == "hub":
            site.log.append("> GOT hub %s %s" % (frame, what))

    site.log.append("(the session S-hub predates the record; hub's HEAD at 1000 showed nothing above S's head)")
    site.log.append("TICKS %d (hub falls silent: each HEAD it sends is lost)" % later)
    for sec in range(1, later + 1):
        for kind, x in S.tick(["hub"]):
            site.send("S", "hub", "HEARTBEAT", "issued=%d" % S.time, x)
        for frm, to in hc.due(sec):
            hc.sent(frm, to, sec)
            fid = site.send(frm, to, "HEAD", "epoch=%d" % S.head[0], None)
            if frm == "hub":
                site.flight.pop(fid)
                site.log.append("LOST %s" % fid)
        if site.flight:
            site.run(handler)
    site.send("hub", "S", "SUBMIT", "b1", b1.encode())
    site.run(handler)
    if codes[-1][2] == 8:
        site.log.append("CONSOLE S b1 (typed at the signer's console)")
        handler("console", "S", "CONSOLE", "b1", b1.encode())
        site.run(handler)
    return S, site, codes


def _period_part(g):
    """S running; its session with hub comes up at 0 and with h2 at 20; 150 seconds."""
    W, chain, st, _p = signer_world(g)
    site = Site()
    S = new_signer(W, chain, st, 1000, site.log)
    running(S)
    p0_id = chain[-1][0]
    h1000 = O.heartbeat(W.w.hybrids["signer_active"], W.network_id, st.signer_gen, 1000, chain[-1][1], p0_id)
    hub_entries = [(n, W.entries[n][0]) for n in W.entries]
    hubs = {h: NodeHub(h, hub_entries, h1000, 1000, W.network_id, st, W.g.state0) for h in ("hub", "h2")}
    hc = HeadClock()
    heads = []

    def send_head(frm, to, now):
        hc.sent(frm, to, now)
        heads.append((now, frm, to))
        site.send(frm, to, "HEAD", "epoch=%d head=p0" % chain[-1][1], None)

    def handler(frm, to, frame, what, payload):
        if to == "S":
            if frame == "HEAD":
                S.last_head_at = S.time
            elif frame == "HEARTBEAT":
                site.log.append("> DROP S HEARTBEAT %s (a signer takes no heartbeat)" % what)
            return
        if frame == "HEARTBEAT":
            hub = hubs[to]
            top = hub.tm.top
            if hub.take(payload, what):
                site.log.append("> TAKE %s HEARTBEAT %s (its top now %d); pushed to nobody: its one peer is the role-5 "
                                "sender (L421)" % (to, what, hub.tm.top))
                assert N2.hub_push_targets(site.peers(to), "S", lambda x: 5 if x == "S" else 2) == []
            else:
                site.log.append("> REFUSE %s HEARTBEAT %s (§6.2 step 4: not above its top, %d)" % (to, what, top))

    site.log.append("TICKS 150 (sessions come up at 0 and 20)")
    for sec in range(0, 151):
        if sec:
            for h in hubs.values():
                h.tick()
            for kind, x in S.tick(sorted(site.peers("S"))):
                for h in site.peers("S"):
                    site.send("S", h, "HEARTBEAT", "issued=%d" % S.time, x)
        for h, at in (("hub", 0), ("h2", 20)):
            if sec == at:
                site.session("S", h)
                hubs[h].live = True
                send_head("S", h, sec)                                     # L217: at the session's start
                send_head(h, "S", sec)
                # L337 (draft 75): S is running; each hub's answer came whole after its start, so no GET_HELD now
                assert not S.held_ask(h)
                site.send(h, "S", "HEARTBEAT", "issued=1000", h1000)       # L421: its newest, to a new session
        for frm, to in hc.due(sec):
            send_head(frm, to, sec)                                        # L217: 60 s after its own last send there
        if site.flight:
            site.run(handler)
    return S, site, heads


def node_signer_window(g):
    S150, site150, c150 = _window_part(g, 150)
    S151, site151, c151 = _window_part(g, 151)
    Sp, sitep, heads = _period_part(g)
    assert c150 == [("SUBMIT", 1150, 0)], c150
    assert c151 == [("SUBMIT", 1151, 8), ("CONSOLE", 1151, 0)], c151
    by_session = OrderedDict()
    for now, frm, to in heads:
        by_session.setdefault("%s to %s" % (frm, to), []).append(now)
    assert by_session == {"S to hub": [0, 60, 120], "hub to S": [0, 60, 120], "S to h2": [20, 80, 140],
                          "h2 to S": [20, 80, 140]}, by_session
    steps = OrderedDict([
        ("(a) > COSIGN S b1 at 150 s", "L341 (draft 72): a network submission needs a HEAD from a hub in the last 150 "
                                       "seconds, with nothing delivered above its own head: the HEAD of 1000 is 150 s old"),
        ("(a) > REFUSE S b1 at 151 s, code 8", "L341: 151 s: SUBMIT_RESULT 8 (L538)"),
        ("(a) CONSOLE S b1, > COSIGN", "L342: the console skips the catch-up and the 150-second HEAD rule and nothing else"),
        ("(a) > SEND S hub ENTRY b1", "L333: each signed entry is published to every hub"),
        ("(a) LOST <fid>", "the hub's HEADs, 60 s after its last (L217), are lost: a HEAD is not sent again when lost (L341)"),
        ("(b) HEAD at 0, 60, 120 and 20, 80, 140", "L217 (draft 72): each side sends its HEAD at the session's start and again "
                                                   "60 seconds after it last sent one there: two sessions that came up 20 s "
                                                   "apart send theirs 20 s apart"),
        ("(b) > TAKE <hub> HEARTBEAT", "§6.2; L421 (draft 73): pushed to every peer except back to the role-5 member it came "
                                       "from, here S, the hub's one peer"),
        ("row", "L895 (CN155)"),
    ])
    grammar = OrderedDict(list(COMMON.items()) + [
        ("TICKS <n> (...)", "n seconds pass; what is sent in a second is delivered in that second"),
        ("LOST <fid>", "that frame is lost on the way"),
        ("CONSOLE S <body>", "the body typed at the signer's console"),
        ("> COSIGN / > REFUSE / > HEARTBEAT S ...", "the signer's lines"),
        ("> TAKE / > REFUSE <hub> HEARTBEAT ...", "a hub takes a heartbeat whose issued is above its top (§6.2)"),
        ("> DROP S HEARTBEAT ...", "the signer's machine takes no heartbeat"),
        ("> GOT hub <frame> <what>", "what reaches the hub")])
    return OrderedDict([
        ("record", "node-signer-window"), ("rows", "CN155 (control draft 72)"), ("spec", SPEC),
        ("what", "KC's signer world with two hubs (p0 = add-hub2). (a) S has been running at signer time 1000: caught up, its "
                 "TIME catch-up done, its last heartbeat signed this second, and a HEAD from hub this second showing nothing "
                 "above its head; from then hub's HEADs are lost. The network submits b1 (KC's ord body on p0) 150 seconds "
                 "later; in a second run, 151 seconds later, and then the same body is typed at the console. (b) S running "
                 "at 1000; its session with hub comes up at 0 and its session with h2 at 20 (seconds of the record); each hub "
                 "holds h1000; 150 seconds"),
        ("notes", ["(a): the session S-hub predates the record, with its last HEAD exchange at 1000",
                   "(b): both sessions come up in the record; each hub hands S its newest heartbeat at the start (L421)"]),
        ("grammar", grammar), ("steps, with the spec line each follows", steps),
        ("(a) at 150 seconds", OrderedDict([("log", site150.log), ("codes", ["%s at %d: %d" % c for c in c150])])),
        ("(a) at 151 seconds", OrderedDict([("log", site151.log), ("codes", ["%s at %d: %d" % c for c in c151])])),
        ("(b) the period of HEAD", OrderedDict([("log", sitep.log), ("HEAD sent at (seconds of the record)", by_session)])),
        ("frames", OrderedDict([("b1 (submitted)", H(ord_body(*_b1_args(g))[0].encode()))]))])


def _b1_args(g):
    W, _c, _s, _p = signer_world(g)
    p0_se, p0_st = W.entries[W.p0]
    return W, p0_se, p0_st, 1


def all_records():
    g, _out = _gen()
    return OrderedDict([("node-hub-push", node_hub_push(g)), ("node-signer-window", node_signer_window(g))])


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    for name, rec in all_records().items():
        with open(os.path.join(out_dir, name + ".json"), "w") as f:
            json.dump(rec, f, indent=1)
            f.write("\n")
