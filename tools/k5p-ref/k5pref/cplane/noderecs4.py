"""CN153 (control draft 70): an objection across a re-root, as a node record in the form of the others in
vectors/control/node (numbered frames in flight, delivered by events, each machine's lines, each machine's end). Every
machine is the reference's re-root machine of part KB (rerootcase.Machine), whose world is built from definitions in the
form of a re-root case file (rerootcase.World): the definitions are in the record.

§5.4 (draft 70, L371, L372): a key is objected at a machine while it holds an objection that names it and is valid for
its base. When the base changes, each objection held is judged against the new base: kept, with its marks, when the
signer key that made it is a signer key of the new base and both its keys are tokens of it; dropped otherwise."""

import json
import os
from collections import OrderedDict

from .noderecs2 import COMMON, Site, _gen
from .rerootcase import Machine, World, objection_check
from .tier1 import H

SPEC = "spec/k5p-control-v1.md, draft 70"

# Definitions in the form of a re-root case file (README "The log format of a re-root case"): DEF name epoch approvers
# co-signer admin signers [prev]. e0 is CV2's e1 (admin t1,t2,t3; signers s1 active, s2 standby).
DEFS = [
    "DEF e0 0 - s1 t1,t2,t3 s1,s2",
    "DEF sn 30 t1,t2 n1 t1,t2,t3 n1,n2",        # a re-root naming brand-new signer keys, approved by t1 and t2
    "DEF sx 31 t2,t3 n2 t1,t2,t3 n2,n1",        # another, approved by t2 and t3
    "DEF r1 10 t1,t2 s1 t1,t2,t3 s1,s2",        # (i) keeps t1, t2 and s1
    "DEF sn2 40 t1,t2 n1 t1,t2,t3 n1,n2 r1",    # (i) a brand-new-signer re-root by t1 and t2 on r1
    "DEF r2 10 t1,t2 s1 t1,t3,t4 s1,s2",        # (ii) replaces t2 by t4
    "DEF r3 10 t1,t2 s2 t1,t2,t3 s2,s5",        # (iii) the standby switch: co-signed by s2, which it makes active
]


def world(g):
    return World(g, {"id": "CN153", "definitions": DEFS})


def objected(m):
    names = [m.W.K.rec_name[k] for k in m.objected]
    return ",".join(sorted(names)) if names else "-"


def node_objection_reroot(g):
    W = world(g)
    site = Site()
    frames = OrderedDict()
    ms = OrderedDict()
    for n in ("m1", "m2", "m3"):
        m = Machine(n, W, site.log)
        m.why = []
        ms[n] = m
    obs = {"obj:sn@s1": W.veto("obj:sn@s1"), "obj:sx@s2": W.veto("obj:sx@s2")}
    for k, b in obs.items():
        frames["objection %s (marks %s, by %s)" % (k[4:].split("@")[0], "t1,t2" if "sn" in k else "t2,t3", k.split("@")[1])] \
            = H(b)
    for n in ("r1", "sn2", "r2", "r3"):
        frames["re-root %s" % n] = H(W.ent[n]["se"].encode())
    marks = {}

    def handler(frm, to, frame, what, payload):
        m = ms[to]
        if frame == "OBJECTION":
            before = objected(m)
            m.give_objection(payload)                                      # L371, L372
            after = objected(m)
            site.log.append("> OBJECTED %s %s%s" % (to, after, "" if after != before else " (unchanged: %s)" % (
                "not valid for its base" if objection_check(payload, W.nid, m.base) is None else "its keys are objected")))
        elif frame == "ENTRY":
            base = m.base_name
            m.deliver(what)                                                # §4.3; L372 at a re-root applied
            if m.base_name != base:
                site.log.append("> OBJECTED %s %s (judged against the new base, L372)" % (to, objected(m)))
        else:
            raise AssertionError(frame)
        marks.setdefault(to, []).append(objected(m))

    for n in ms:
        site.session("h", n)
    # (i) the re-root keeps t1, t2 and s1: the objection is kept; a brand-new-signer re-root by t1 and t2 is refused
    site.send("h", "m1", "OBJECTION", "obj:sn@s1", obs["obj:sn@s1"])
    site.send("h", "m1", "ENTRY", "r1")
    site.send("h", "m1", "ENTRY", "sn2")
    # (ii) the re-root replaces t2: dropped, and the same bytes given again are refused
    site.send("h", "m2", "OBJECTION", "obj:sn@s1", obs["obj:sn@s1"])
    site.send("h", "m2", "ENTRY", "r2")
    site.send("h", "m2", "OBJECTION", "obj:sn@s1", obs["obj:sn@s1"])
    # (iii) the standby switch: s1's objection is dropped; s2's, s2 now active, is kept
    site.send("h", "m3", "OBJECTION", "obj:sn@s1", obs["obj:sn@s1"])
    site.send("h", "m3", "OBJECTION", "obj:sx@s2", obs["obj:sx@s2"])
    site.send("h", "m3", "ENTRY", "r3")
    site.run(handler)
    m1, m2, m3 = ms["m1"], ms["m2"], ms["m3"]
    assert marks["m1"] == ["t1,t2", "t1,t2", "t1,t2"], marks["m1"]
    assert m1.base_name == "r1" and "> REFUSE m1 sn2" in site.log and "sn2" not in m1.held
    assert marks["m2"] == ["t1,t2", "-", "-"], marks["m2"]
    assert m2.base_name == "r2"
    assert marks["m3"] == ["t1,t2", "t1,t2,t3", "t2,t3"], marks["m3"]
    assert m3.base_name == "r3" and list(dict.fromkeys(m3.objected.values())) == [obs["obj:sx@s2"]]
    steps = OrderedDict([
        ("> OBJECTED <m> <keys> after an OBJECTION", "L372: an objection is saved, the first valid one for each key it marks; "
                                                     "L371: a key is objected while the machine holds an objection that "
                                                     "names it and is valid for its base"),
        ("> APPLY <m> <re-root>", "§4.3 step 2: two tokens, applied at once; step 3: co-signed by the base's active (r1, r2) "
                                  "or standby (r3, the switch of §5.3) signer key"),
        ("> OBJECTED <m> <keys> (judged against the new base)", "L372: when its base changes it judges each objection it "
                                                                "holds against the new base, keeps the valid ones with "
                                                                "their marks, and drops the rest"),
        ("(i) > REFUSE m1 sn2", "L371: while a key is objected, a re-root naming a brand-new signer key that it approves is "
                                "refused; L376: a re-root that keeps both tokens and that signer key keeps the marks"),
        ("(ii) m2's second OBJECTION", "L372: an objection ends when a re-root replaces either of its tokens; the same bytes "
                                       "on the new base are not valid there and mark nothing"),
        ("(iii) m3 at r3", "L372: s1, which made the first objection, is no signer key of r3: dropped; s2, which made the "
                           "second, is r3's active key, and t2 and t3 are tokens of it: kept, with both its marks"),
        ("row", "L893 (CN153)"),
    ])
    return OrderedDict([
        ("record", "node-objection-reroot"), ("rows", "CN153 (control draft 70)"), ("spec", SPEC),
        ("what", "the re-root machine of part KB at three machines m1, m2 and m3, each with a session with a hub h, on the "
                 "network the definitions build (e0: CV2's e1, admin t1,t2,t3, signer keys s1 active and s2 standby). The "
                 "objection obj:sn@s1 is s1's objection to sn and marks t1 and t2; obj:sx@s2 is s2's (the standby key) to sx "
                 "and marks t2 and t3. (i) m1 is given obj:sn@s1, then r1 (two tokens, co-signed by s1, keeping t1, t2 and "
                 "s1), then sn2 (on r1: brand-new signer keys, approved by t1 and t2). (ii) m2 is given obj:sn@s1, then r2 "
                 "(replacing t2 by t4), then obj:sn@s1 again. (iii) m3 is given both objections, then r3 (the standby "
                 "switch: co-signed by s2, which it makes active, with s5 the new standby)"),
        ("definitions (the form of a re-root case file)", DEFS),
        ("grammar", OrderedDict(list(COMMON.items()) + [
            ("> APPLY / > REFUSE / > HOLD / > DROP <m> <re-root>", "the KB machine's lines (tier 2's format)"),
            ("> OBJECTED <m> <keys>", "the keys objected at that machine after the frame ('-': none), and why, when "
                                      "unchanged or changed by a re-root")])),
        ("steps, with the spec line each follows", steps),
        ("frames", frames), ("log", site.log),
        ("at the end", OrderedDict((n, OrderedDict([("base", m.base_name), ("objected", objected(m)),
                                                    ("objections held", [("obj:sn@s1" if ob == obs["obj:sn@s1"] else
                                                                          "obj:sx@s2") for ob in
                                                                         dict.fromkeys(m.objected.values())])]))
                                   for n, m in ms.items()))])


def all_records():
    g, _out = _gen()
    return OrderedDict([("node-objection-reroot", node_objection_reroot(g))])


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    for name, rec in all_records().items():
        with open(os.path.join(out_dir, name + ".json"), "w") as f:
            json.dump(rec, f, indent=1)
            f.write("\n")
