"""Control draft 126, row CN183: a tool's signature is no object's (§1, the labels: a device or signer key may sign a
deployment's own objects only under a label that begins "k5net ", which no label of the spec does).

CN179's world (cn179.py): M on E5 (epoch 5), top 9,000, K1 the active signer key (generation 1). The tool's label is
"k5net tool". (a) A heartbeat: its 86 signed bytes are those of a heartbeat K1 has not signed (signer_gen 1, issued
9,060, epoch 5, head E5); K1 signs them under "k5net tool", that signature is put in the heartbeat's signature field,
and the heartbeat is given to M by ha. (b) An entry: CN179's E6 (an ordinary entry at epoch 6 on E5); K1 signs its
co-signed object (the bytes "k5r cosign" covers) under "k5net tool", that signature is put in its co-signature field,
and the entry is given to M. Each beside the same object signed under the spec's label, given to a fresh M."""

import json
import os
from collections import OrderedDict

from . import entry as E
from . import objects as O
from .cn179 import World as World179
from .keys import hybrid_verify
from .tier1 import H
from .timecase import TimeMachine

TOOL_LABEL = b"k5net tool"


class World(World179):
    def __init__(self):
        super().__init__()
        e5 = self.ids[5]
        self.hb_signed = O.heartbeat_unsigned(self.nid, 1, 9060, 5, e5)
        assert len(self.hb_signed) == 86
        self.hb_spec = self.hb_signed + self.k1.sign(b"k5r heartbeat", self.hb_signed)
        self.hb_tool = self.hb_signed + self.k1.sign(TOOL_LABEL, self.hb_signed)
        se = E.SignedEntry.decode(self.objs["E6"][1])
        bb = se.body.encode()
        self.cosigned = E.cosign_message(bb, se.approvals_bytes(), len(se.approvals), se.device_sig)
        assert hybrid_verify(self.k1.public, b"k5r cosign", self.cosigned, se.cosign)
        self.entry_spec = se.encode()
        se.cosign = self.k1.sign(TOOL_LABEL, self.cosigned)
        self.entry_tool = se.encode()


def fresh(W, log):
    m = TimeMachine(W.nid, W.ids, W.st5, W.st0, False, 8999, 8999, log)
    m.hubs = ["ha", "hb"]
    m.give_heartbeat(W.objs["H0"][1], "H0", via="ha")
    assert log == ["> ACCEPT M H0"] and m.top == 9000
    del log[:]
    m.why = []
    return m


def one(W, kind, b, label):
    log = []
    m = fresh(W, log)
    log.append("GIVE M %s" % label + (" (from ha)" if kind == "heartbeat" else ""))
    if kind == "heartbeat":
        m.give_heartbeat(b, label, via="ha")
    else:
        m.give_entry(b, label)
    return OrderedDict([("lines", log), ("top", m.top), ("head epoch", m.head_epoch),
                        ("why (not part of the log)", [OrderedDict([("object", o), ("reason", r)]) for o, r in m.why])])


def run(W):
    sig_hb = W.hb_tool[86:]
    sig_e = E.SignedEntry.decode(W.entry_tool).cosign
    return OrderedDict([
        ("(a) the heartbeat", OrderedDict([
            ("signed under \"k5net tool\"", one(W, "heartbeat", W.hb_tool, "Bt")),
            ("the same bytes signed under \"k5r heartbeat\" (beside it)", one(W, "heartbeat", W.hb_spec, "Bs")),
            ("the label is part of what is signed", OrderedDict([
                ("verifies under \"k5net tool\"", hybrid_verify(W.k1.public, TOOL_LABEL, W.hb_signed, sig_hb)),
                ("verifies under \"k5r heartbeat\"", hybrid_verify(W.k1.public, b"k5r heartbeat", W.hb_signed, sig_hb))]))])),
        ("(b) the entry", OrderedDict([
            ("co-signed under \"k5net tool\"", one(W, "entry", W.entry_tool, "Et")),
            ("the same entry co-signed under \"k5r cosign\" (CN179's E6, beside it)", one(W, "entry", W.entry_spec, "Es")),
            ("the label is part of what is signed", OrderedDict([
                ("verifies under \"k5net tool\"", hybrid_verify(W.k1.public, TOOL_LABEL, W.cosigned, sig_e)),
                ("verifies under \"k5r cosign\"", hybrid_verify(W.k1.public, b"k5r cosign", W.cosigned, sig_e))]))])),
    ])


def check(x):
    a, b = x["(a) the heartbeat"], x["(b) the entry"]
    t = a["signed under \"k5net tool\""]
    assert t["lines"] == ["GIVE M Bt (from ha)", "> REFUSE M Bt"] and t["top"] == 9000, x
    assert t["why (not part of the log)"][0]["reason"].startswith("§6.2 steps 1-2"), x                  # step 2
    s = a["the same bytes signed under \"k5r heartbeat\" (beside it)"]
    assert s["lines"] == ["GIVE M Bs (from ha)", "> ACCEPT M Bs"] and s["top"] == 9060, x
    assert list(a["the label is part of what is signed"].values()) == [True, False], x
    t = b["co-signed under \"k5net tool\""]
    assert t["lines"] == ["GIVE M Et", "> REFUSE M Et"] and t["head epoch"] == 5, x
    assert "co-signature" in t["why (not part of the log)"][0]["reason"], x                            # §2.4's check
    s = b["the same entry co-signed under \"k5r cosign\" (CN179's E6, beside it)"]
    assert s["lines"] == ["GIVE M Es", "> APPLY M Es"] and s["head epoch"] == 6, x
    assert list(b["the label is part of what is signed"].values()) == [True, False], x


REQUIRED = ("each is refused: the heartbeat at §6.2 step 2, the entry at §2.4's co-signature check. The label is part of "
            "what is signed")

READINGS = [
    "The tool's label is \"k5net tool\" (it begins \"k5net \"). The signature is K1's hybrid signature (Ed25519, then "
    "ML-DSA-65 with zero randomness, §1) over the label then the bytes, as every signature of §1 is made",
    "Each forged object is given to a fresh M (CN179's world, H0 accepted at top 8,999), and beside it the same object "
    "signed under the spec's label, which M takes: so the refusal is the label's and nothing else's",
    "(a)'s heartbeat names E5, which M holds, at epoch 5 with issued 9,060: under \"k5r heartbeat\" it passes all four "
    "steps. (b)'s co-signed object is §2.4's: the body, the approvals, their count and the device signature",
    "The log is CN179's grammar (GIVE, REFUSE, ACCEPT, APPLY)",
]


def cn183():
    W = World()
    x = run(W)
    check(x)
    return OrderedDict([
        ("record", "node-tool-label"),
        ("rows", "CN183 (control draft 126, §1: a tool's signature is no object's)"),
        ("what", __doc__.split("\n\n", 1)[1].replace("\n", " ")),
        ("required", REQUIRED),
        ("readings", READINGS),
        ("network_id", H(W.nid)),
        ("M's chain (E0 to E5 entry_ids)", [H(i) for i in W.ids]),
        ("tool label", TOOL_LABEL.decode()),
        ("objects", OrderedDict([
            ("H0", W.record_of("H0")),
            ("the heartbeat's 86 signed bytes", H(W.hb_signed)),
            ("Bt (signed under \"k5net tool\")", H(W.hb_tool)),
            ("Bs (signed under \"k5r heartbeat\")", H(W.hb_spec)),
            ("the entry's co-signed object", H(W.cosigned)),
            ("Et (co-signed under \"k5net tool\")", H(W.entry_tool)),
            ("Es (CN179's E6)", H(W.entry_spec))])),
        ("cases", x),
    ])


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    rec = cn183()
    with open(os.path.join(out_dir, "node-tool-label.json"), "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return list(rec["cases"])
