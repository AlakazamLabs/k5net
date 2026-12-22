"""Entry point, safe under `python3 -I` (which leaves the script's directory
off sys.path):

    python3 -I run.py test        # every test, the primitive KATs first
    python3 -I run.py vectors     # regenerate vectors/ (runs the KATs first)
    python3 -I run.py control [full-kc-log]   # regenerate vectors/control/ from cases/control/
    python3 -I run.py negbytes    # the bytes negative rows (tier1/neg-cn*), about 4 minutes
    python3 -I run.py mldsa-edge  # the ML-DSA-65 edge fixtures (vectors/control/mldsa-edge), about 15 seconds
    python3 -I run.py policy      # regenerate vectors/policy/ (AV5, may_talk) from spec/k5net-policy-v1.md
    python3 -I run.py paths       # regenerate vectors/paths/ (paths §0 to §3 and §7.1) from spec/k5p-paths-v1.md
"""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def rec(name, fn):
    """A generator that writes its own records, run so that every value it makes by hand must be in a file it wrote
    (k5pref.handgiven.checked_call: the stated-values rule for the control, policy, negbytes and ML-DSA edge generators)."""
    from k5pref import handgiven as HG
    return HG.checked_call(name, fn, os.path.join(HERE, "vectors"))
sys.path.insert(0, HERE)


KATS = ("test_primitives.py", "test_control_primitives.py", "test_stdlib_kats.py")


def test():
    loader = unittest.defaultTestLoader
    kats = unittest.TestSuite()
    for p in KATS:
        kats.addTests(loader.discover(os.path.join(HERE, "tests"), pattern=p, top_level_dir=HERE))
    r = unittest.TextTestRunner(verbosity=1).run(kats)
    if not r.wasSuccessful() or r.testsRun == 0:
        sys.exit("a primitive known-answer test failed: nothing else runs")
    rest = unittest.TestSuite()
    for name in sorted(os.listdir(os.path.join(HERE, "tests"))):
        if name.startswith("test_") and name.endswith(".py") and name not in KATS:
            rest.addTests(loader.loadTestsFromName("tests." + name[:-3]))
    r = unittest.TextTestRunner(verbosity=1).run(rest)
    sys.exit(0 if r.wasSuccessful() else 1)


def dispatch(cmd):
    if cmd == "test":
        test()
    elif cmd == "interop":
        # INTEROP.md §4.2: the ref-ref runs of every scenario; the stepped ones written as the oracle (interop/oracle)
        from interop import driver
        sys.exit(driver.main(["--all", "--oracle-out", os.path.join(HERE, "interop", "oracle")]))
    elif cmd == "vectors":
        from k5pref.vectors import main
        main(sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "vectors"))
    elif cmd == "paths":
        from k5pref.pathsvec import main as paths_main
        for k, (rows, h) in paths_main(os.path.join(HERE, "vectors", "paths")).items():
            print(k, h, "|", ", ".join(rows))
    elif cmd == "policy":
        from k5pref.policy.maytalk import main as av5_main
        print("av5 may_talk true:", rec("av5_main", lambda: av5_main(os.path.join(HERE, "vectors", "policy"))))
        from k5pref.policy.policyvec import main as pv_main
        for k, h in rec("pv_main", lambda: pv_main(os.path.join(HERE, "vectors", "policy"))).items():
            print(k, "agrees", h)
    elif cmd == "mldsa-edge":
        from k5pref.mldsa_edge import main as edge_main        # TEST ONLY: the one place the z-check switch is used
        rec("edge_main", lambda: edge_main(os.path.join(HERE, "vectors", "control", "mldsa-edge")))
    elif cmd == "negbytes":
        from k5pref.cplane.negbytes import main as nb_main      # about 4 minutes (neg-cn32 builds 5,000 entries)
        for k, v in rec("nb_main", lambda: nb_main(os.path.join(HERE, "cases", "control"), os.path.join(HERE, "vectors", "control", "tier1-neg"))).items():
            print(k, v)
    elif cmd == "control":
        from k5pref.cplane.tier1 import main as control_main
        rec("control_main", lambda: control_main(os.path.join(HERE, "cases", "control"), os.path.join(HERE, "vectors", "control", "tier1")))
        from k5pref.cplane.tier2 import main as tier2_main, SKIP
        r = rec("tier2_main", lambda: tier2_main(os.path.join(HERE, "cases", "control"), os.path.join(HERE, "vectors", "control", "tier2"), SKIP))
        for k, v in r.items():
            print(k, v if isinstance(v, str) else "(diff)")
        from k5pref.cplane.sitecut import main as site_main
        rec("site_main", lambda: site_main(os.path.join(HERE, "vectors", "control", "node")))
        print("CN136 written (vectors/control/node)")
        from k5pref.cplane.nodesync import main as nodesync_main
        rec("nodesync_main", lambda: nodesync_main(os.path.join(HERE, "vectors", "control", "node")))
        print("node records written: catching up, a fork (vectors/control/node)")
        from k5pref.cplane.noderecs2 import main as noderecs2_main
        rec("noderecs2_main", lambda: noderecs2_main(os.path.join(HERE, "vectors", "control", "node")))
        print("node records written (job 36): a notice, a pass, a hub's heartbeat, the return path, a join")
        from k5pref.cplane.passholder import main as holder_main
        print("node record written: a pass at its holder (CN161)", rec("holder_main", lambda: holder_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.groupa78 import main as ga_main
        print("records written: control group A (job 78), vectors/control/node/audit78-group-a.json", rec("ga_main", lambda: ga_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.groupb78 import main as gb_main
        print("records written: control group B (job 78), vectors/control/node/audit78-group-b.json", rec("gb_main", lambda: gb_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.groupc80 import main as gc_main
        print("records written: control group C, the signer, and D (job 80 part 1), vectors/control/node/audit80-signer.json", rec("gc_main", lambda: gc_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.groupc80b import main as gc2_main
        print("records written: control group C, the machine side (job 80 part 2), vectors/control/node/audit80-machine.json", rec("gc2_main", lambda: gc2_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn165 import main as cn165_main
        print("node record written: a pass that waits for its entries (CN165), vectors/control/node/node-pass-waits.json",
              rec("cn165_main", lambda: cn165_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.joinpast import main as past_main
        print("records written: N61 (vectors/), CN164 (vectors/control/node)", rec("past_main", lambda: past_main(os.path.join(HERE, "vectors"))))
        from k5pref.cplane.joinwait import main_cn163
        print("node record written: a joiner never answered (CN163)", main_cn163(os.path.join(HERE, "vectors", "control", "node")))
        from k5pref.cplane.joinwait import main as silent_main
        print("node record written: a joiner that hears nothing (CN162)", rec("silent_main", lambda: silent_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.entry0rec import main as entry0_main
        print("node record written: entry 0 judged whole (job 90), vectors/control/node/node-entry0.json",
              rec("entry0_main", lambda: entry0_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn167 import main as cn167_main
        print("node record written: an INVITE_END sent again (CN167), vectors/control/node/node-invite-repeat.json",
              rec("cn167_main", lambda: cn167_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn176 import main as cn176_main
        print("node record written: a first answer that is late, and the repeat's answer after it (CN176), "
              "vectors/control/node/node-invite-late-answer.json", rec("cn176_main", lambda: cn176_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn177 import main as cn177_main
        print("node record written: an INVITE's answer after the invite was withdrawn (CN177), "
              "vectors/control/node/node-invite-answer-after-withdrawal.json",
              rec("cn177_main", lambda: cn177_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn178 import main as cn178_main
        print("node record written: an approval key enrolled by its typed fingerprint (CN178), "
              "vectors/control/node/node-enrol-fingerprint.json", rec("cn178_main", lambda: cn178_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn179 import main as cn179_main
        print("node record written: a heartbeat that comes before its entry is kept (CN179), "
              "vectors/control/node/node-heartbeat-before-entry.json", rec("cn179_main", lambda: cn179_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn180 import main as cn180_main
        print("node record written: a frozen machine restarts (CN180), "
              "vectors/control/node/node-frozen-restart.json", rec("cn180_main", lambda: cn180_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn181 import main as cn181_main
        print("node record written: a re-root below the epoch a machine was shown (CN181), "
              "vectors/control/node/node-reroot-below-shown.json", rec("cn181_main", lambda: cn181_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn182 import main as cn182_main
        print("node record written: the switch with the old signer's machine removed or kept (CN182), "
              "vectors/control/node/node-switch-old-signer.json", rec("cn182_main", lambda: cn182_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn183 import main as cn183_main
        print("node record written: a tool's signature is no object's (CN183), "
              "vectors/control/node/node-tool-label.json", rec("cn183_main", lambda: cn183_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn191 import main as cn191_main
        print("node record written: a machine that slept a day (CN191), vectors/control/node/node-slept-a-day.json",
              rec("cn191_main", lambda: cn191_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn192 import main as cn192_main
        print("node records written: a binding that is refused, a submitted key given up only on a word, a withdrawn "
              "rotation, and an answer of 0 that no entry follows (CN192 to CN195), vectors/control/node/"
              "node-binding-refused.json, node-binding-given-up-on-a-word.json, node-rotation-withdrawn.json, "
              "node-binding-answer-without-entry.json",
              rec("cn192_main", lambda: cn192_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn196 import main as cn196_main
        print("node record written: the machine whose device key is replaced (CN196), "
              "vectors/control/node/node-device-key-replaced.json",
              rec("cn196_main", lambda: cn196_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn197 import main as cn197_main
        print("node record written: the signer's binding limits across a device-key replacement (CN197), "
              "vectors/control/node/node-binding-limits-follow-the-machine.json",
              rec("cn197_main", lambda: cn197_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn198 import main as cn198_main
        print("node record written: a machine that is not in the roster it holds (CN198), "
              "vectors/control/node/node-not-in-its-roster.json",
              rec("cn198_main", lambda: cn198_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn199 import main as cn199_main
        print("node record written: the machine an entry removes is sent it first (CN199), "
              "vectors/control/node/node-removed-is-sent-it-first.json",
              rec("cn199_main", lambda: cn199_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn200 import main as cn200_main
        print("node record written: an entry above the head whose prev is not held starts a walk at once (CN200), "
              "vectors/control/node/node-walk-at-the-entry.json",
              rec("cn200_main", lambda: cn200_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn201 import main as cn201_main
        print("node record written: a suspended machine asks what is on hold (CN201), "
              "vectors/control/node/node-asks-behind-the-door.json",
              rec("cn201_main", lambda: cn201_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn184 import main as cn184_main
        print("node record written: a machine that holds the new key becomes the signer (CN184), "
              "vectors/control/node/node-signer-takes-new-key.json", rec("cn184_main", lambda: cn184_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn186 import main as cn186_main
        print("node record written: a machine that starts as the signer and was not the signer before (CN186), "
              "vectors/control/node/node-signer-first-start.json", rec("cn186_main", lambda: cn186_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn187 import main as cn187_main
        print("node record written: hubs hold sessions with each other (CN187), "
              "vectors/control/node/node-hubs-hold-sessions.json", rec("cn187_main", lambda: cn187_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn185 import main as cn185_main
        print("node record written: the second heartbeat slot (CN185), "
              "vectors/control/node/node-heartbeat-second-slot.json", rec("cn185_main", lambda: cn185_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn188 import main as cn188_main
        print("node records written: the signer's window after its catch-up, a HEAD that named a newer head, and a held "
              "re-root a hub applied first (CN188, CN189, CN190), vectors/control/node/node-signer-window-after-catch-up.json, "
              "node-signer-head-named-newer.json, node-signer-held-reroot-applied-first.json",
              rec("cn188_main", lambda: cn188_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn172 import main as cn172_main
        print("node record written: a machine behind the door carries notices (CN172), "
              "vectors/control/node/node-door-notices.json", rec("cn172_main", lambda: cn172_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn171 import main as cn171_main
        print("node record written: a suspended machine and the members that are not hubs (CN171), "
              "vectors/control/node/node-own-suspension.json", rec("cn171_main", lambda: cn171_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn173 import main as cn173_main
        print("node record written: the direct lease is the pair's (CN173), vectors/control/node/node-pair-lease.json",
              rec("cn173_main", lambda: cn173_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn174 import main as cn174_main
        print("node record written: a pass at its holder opens the holder's side (CN174), "
              "vectors/control/node/node-pass-holder-side.json", rec("cn174_main", lambda: cn174_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn175 import main as cn175_main
        print("node record written: a holder in a crash loop (CN175), vectors/control/node/node-pass-crash-loop.json",
              rec("cn175_main", lambda: cn175_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn168 import main as cn168_main
        print("node record written: back through the door (CN168), vectors/control/node/node-door-back.json",
              rec("cn168_main", lambda: cn168_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.makers import main as makers_main
        print("node record written: the makers' resends (job 88), vectors/control/node/node-makers.json",
              rec("makers_main", lambda: makers_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.heldclock import main as heldclock_main
        print("node records written: GET_HELD at a hold's end on a clock (job 88, CN170), vectors/control/node/"
              "node-held-clocked.json and node-held-heads.json",
              rec("heldclock_main", lambda: heldclock_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.cn166 import main as cn166_main
        print("node record written: which requests are sent again (CN166), vectors/control/node/node-resends.json",
              rec("cn166_main", lambda: cn166_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.joinfetch import main as fetch_main
        print("node records written: a joiner's fetch (CN158, CN39)", rec("fetch_main", lambda: fetch_main(os.path.join(HERE, "vectors", "control", "node"))))
        from k5pref.cplane.noderecs3 import main as noderecs3_main
        rec("noderecs3_main", lambda: noderecs3_main(os.path.join(HERE, "vectors", "control", "node")))
        print("node records written: a submission end to end, the signer's restart, the signer given a fork proof (CN151)")
        from k5pref.cplane.noderecs4 import main as noderecs4_main
        rec("noderecs4_main", lambda: noderecs4_main(os.path.join(HERE, "vectors", "control", "node")))
        print("node record written: an objection across a re-root (CN153)")
        from k5pref.cplane.noderecs5 import main as noderecs5_main
        rec("noderecs5_main", lambda: noderecs5_main(os.path.join(HERE, "vectors", "control", "node")))
        print("node records written: a hub's push (CN154), the signer's window and the period of HEAD (CN155)")
        from k5pref.cplane.timecase import main as kc_main
        r2 = rec("kc_main", lambda: kc_main(os.path.join(HERE, "cases", "control"), os.path.join(HERE, "vectors", "control", "tier2-kc"),
                     sys.argv[2] if len(sys.argv) > 2 else None))    # the full log, kept local: it is ~2 million lines
        for k, v in r2.items():
            print(k, v if isinstance(v, str) else "(diff)")
        r.update(r2)
        from k5pref.cplane.signer import main as ks_main
        r3 = rec("ks_main", lambda: ks_main(os.path.join(HERE, "cases", "control"), os.path.join(HERE, "vectors", "control", "tier2-ks")))
        for k, v in r3.items():
            print(k, (v[:60] + "...") if isinstance(v, str) else "(diff)")
        r.update(r3)
        from k5pref.cplane.logcase import main as ka_main
        r4 = rec("ka_main", lambda: ka_main(os.path.join(HERE, "cases", "control"), os.path.join(HERE, "vectors", "control", "tier2-ka")))
        for k, v in r4.items():
            print(k, v if isinstance(v, str) else "(diff)")
        r.update(r4)
        from k5pref.cplane.rerootcase import main as kb_main
        r5 = rec("kb_main", lambda: kb_main(os.path.join(HERE, "cases", "control"), os.path.join(HERE, "vectors", "control", "tier2-kb")))
        for k, v in r5.items():
            print(k, v if isinstance(v, str) else "(diff)")
        r.update(r5)
        from k5pref.cplane.heldcase import main as kh_main
        r6 = rec("kh_main", lambda: kh_main(os.path.join(HERE, "cases", "control"), os.path.join(HERE, "vectors", "control", "tier2-kh")))
        for k, v in r6.items():
            print(k, v)
        r.update(r6)
        from k5pref.cplane.join import main as sl_main
        for k, v in rec("sl_main", lambda: sl_main(os.path.join(HERE, "cases", "control"), os.path.join(HERE, "vectors", "control", "spec-led"))).items():
            print(k, v)
        from k5pref.cplane.joinline import main as jl_main
        print("sl-cn156", rec("jl_main", lambda: jl_main(os.path.join(HERE, "vectors", "control", "spec-led"))))
        from k5pref.cplane.joinfetch import main_cn160
        print("sl-cn160", main_cn160(os.path.join(HERE, "vectors", "control", "spec-led")))
        from k5pref.cplane.joinreroot import main as jr_main
        for k, v in rec("jr_main", lambda: jr_main(os.path.join(HERE, "cases", "control"), os.path.join(HERE, "vectors", "control", "spec-led"))):
            print("sl-cn157", k, "|", v)
        from k5pref.cplane.state import README_FAULTS
        print("README faults (states built from the README that §3 calls malformed):", README_FAULTS or "none")
        if any(isinstance(v, str) and v.startswith("DISAGREES") and "finding" not in v for v in r.values()):
            sys.exit("a tier 2 case disagrees with its trace: a spec question first")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else "test"
    if command in ("test", "interop"):
        dispatch(command)
    else:
        # a vector's inputs are stated: no frame is given by hand outside a record that states it (k5pref.handgiven)
        from k5pref import handgiven as HG
        HG.guard("run.py " + command, lambda: dispatch(command))
