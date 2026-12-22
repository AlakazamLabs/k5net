"""Control §2 and §4.3: entry bodies, signed entries, what each signature
covers, and acceptance (§2.4 for an ordinary entry, entry 0's birth, and
the re-root's four steps for a two-token re-root applied at once)."""

from ..primitives.kdf import HASH
from .keys import HYBRID_SIG_LEN, hybrid_verify, token_digest, token_verify
from .state import (Malformed, Member, Reader, Rejected, ROLE_ADMIN, ROLE_SIGNER, apply_change,
                    check_well_formed, decode_state, le, target_of)

T_ENTRY = 0x01
REROOT = 0x0D
BIRTH = 0x00
ORDINARY = (0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08)
LIMIT_62 = 1 << 62
LIMIT_61 = 1 << 61


class Body:
    def __init__(self, network_id, epoch, prev, change_type, change, state_hash):
        self.network_id, self.epoch, self.prev = network_id, epoch, prev
        self.change_type, self.change, self.state_hash = change_type, change, state_hash

    def encode(self):
        return (bytes([T_ENTRY, 1]) + self.network_id + le(self.epoch, 8) + self.prev
                + bytes([self.change_type]) + le(len(self.change), 4) + self.change + self.state_hash)

    @classmethod
    def decode(cls, b):
        r = Reader(b)
        if r.take(2) != bytes([T_ENTRY, 1]):
            raise Malformed("entry type or version")
        nid, epoch, prev, ct, n = r.take(32), r.u(8), r.take(32), r.u(1), r.u(4)
        change = r.take(n)
        sh = r.take(32)
        r.end()
        return cls(nid, epoch, prev, ct, change, sh)


def entry_id(body_bytes):
    """§2.1."""
    return HASH(b"k5r entry", body_bytes)


def approval_digest(body_bytes, change_type):
    """§2.2 and §4.3: the digest a token signs for an entry."""
    label = b"k5r reroot" if change_type == REROOT else b"k5r approve"
    return token_digest(label, body_bytes)


def cosign_message(body_bytes, approvals_bytes, n, device_sig):
    """§2.2: "k5r cosign" ‖ body ‖ n_approvals ‖ approvals ‖ device_sig_present ‖ device_sig.
    Returned without the label (the hybrid signature adds it)."""
    return (body_bytes + bytes([n]) + approvals_bytes + bytes([1 if device_sig else 0])
            + (device_sig or b""))


class SignedEntry:
    def __init__(self, body, approvals, device_sig, cosign_key, cosign):
        self.body = body                      # Body
        self.approvals = approvals            # list of (key_index | key record, sig)
        self.device_sig = device_sig          # bytes or None
        self.cosign_key = cosign_key          # 0 or 1
        self.cosign = cosign                  # bytes or None

    def approvals_bytes(self):
        out = b""
        for k, sig in self.approvals:
            out += (bytes([k]) if isinstance(k, int) else k) + sig
        return out

    def encode(self):
        return (self.body.encode() + bytes([len(self.approvals)]) + self.approvals_bytes()
                + bytes([1 if self.device_sig else 0]) + (self.device_sig or b"")
                + bytes([self.cosign_key]) + (self.cosign or b""))

    @classmethod
    def decode(cls, b):
        # The body's own length field gives where it ends.
        if len(b) < 79:
            raise Malformed("truncated")
        n = int.from_bytes(b[75:79], "little")
        blen = 79 + n + 32
        body = Body.decode(b[:blen])
        r = Reader(b[blen:])
        na = r.u(1)
        if na > 6:
            raise Malformed("n_approvals above 6 (control draft 37: the admin list holds at most 6 keys)")
        rec = 98 if body.change_type == REROOT else 65
        approvals = []
        for _ in range(na):
            x = r.take(rec)
            approvals.append((x[:34], x[34:]) if rec == 98 else (x[0], x[1:]))
        keys = [a for a, _ in approvals]
        if keys != sorted(set(keys)):
            raise Malformed("approvals repeated or out of order (§1, draft 38: refused at decode)")
        present = r.u(1)
        if present not in (0, 1):
            raise Malformed("device_sig_present")
        dsig = r.take(HYBRID_SIG_LEN) if present else None
        ck = r.u(1)
        if ck not in (0, 1):
            raise Malformed("cosign_key")
        cosign = r.take(HYBRID_SIG_LEN) if ck else None
        r.end()
        return cls(body, approvals, dsig, ck, cosign)


def required_tokens(parent, change_type, change):
    """§2.3: how many token approvals an ordinary entry needs, from the
    state at the parent."""
    R, D = parent.routine_need, parent.remove_need
    tgt = target_of(change_type, change)
    m = parent.member(tgt) if tgt else None
    special = tgt is not None and (parent.hub(tgt) is not None
                                   or (m is not None and m.role in (ROLE_ADMIN, ROLE_SIGNER)))
    # 0x05 (draft 31) and 0x04 (draft 32) take two tokens whatever R is
    return {0x01: R, 0x02: 2 if special else D, 0x03: 0, 0x04: 2,
            0x05: 2, 0x06: R, 0x07: R, 0x08: 2}[change_type]


def _check_index_approvals(parent, body_bytes, approvals, need):
    """§1: exactly `need`, by different tokens, ascending key_index, each
    verifying. A recovery key is never valid here."""
    if len(approvals) != need:
        raise Rejected("%d approvals where exactly %d are required" % (len(approvals), need))
    idx = [k for k, _ in approvals]
    if any(not isinstance(i, int) for i in idx) or idx != sorted(set(idx)):
        raise Rejected("approvals repeated or out of order")
    digest = approval_digest(body_bytes, None)
    for i, sig in approvals:
        if i >= len(parent.admin):
            raise Rejected("key_index outside the admin list")
        rec = parent.admin[i]
        if rec[0] not in (1, 2):
            raise Rejected("an approval by a key that is not a token")
        if not token_verify(rec, digest, sig):
            raise Rejected("a token signature doesn't verify")


def accept_ordinary(parent, head_id, head_epoch, network_id, se, check_cosign=True, check_epoch=True):
    """§2.4 steps 1-4 against the state at the head. Returns the new state. With check_epoch
    False, step 1's epoch rule alone is not asked (control draft 46: a fork proof's half is held to
    steps 2 to 4; draft 47: an entry on the head that fails only the epoch rule is kept)."""
    b = se.body
    bb = b.encode()
    if b.change_type not in ORDINARY:
        raise Rejected("not an ordinary change type")
    if b.network_id != network_id or b.prev != head_id or (check_epoch and b.epoch != head_epoch + 1):
        raise Rejected("network_id, epoch or prev")
    if b.epoch >= LIMIT_62:
        raise Rejected("epoch 2^62 or more")
    need = required_tokens(parent, b.change_type, b.change)
    _check_index_approvals(parent, bb, se.approvals, need)
    if b.change_type == 0x03:
        target = parent.machine(b.change[:16])
        if target is None or se.device_sig is None:
            raise Rejected("a binding needs its machine's device signature")
        if not hybrid_verify(target.ed + target.mldsa, b"k5r device", bb, se.device_sig):
            raise Rejected("device signature")
    elif se.device_sig is not None:
        raise Rejected("a device signature where none belongs")
    if check_cosign:
        if se.cosign_key != 1 or se.cosign is None:
            raise Rejected("no co-signature")
        msg = cosign_message(bb, se.approvals_bytes(), len(se.approvals), se.device_sig)
        if not hybrid_verify(parent.active, b"k5r cosign", msg, se.cosign):
            raise Rejected("co-signature")
    new = apply_change(parent, b.change_type, b.change)
    if new.hash() != b.state_hash:
        raise Rejected("state_hash is not the hash of the state the change gives")
    return new


def birth_approvers(st):
    """§2.1, §2.3, §1 (job 90): entry 0 is approved by every token key its state lists, one approval each, in key_index
    order. A recovery key (alg 3) is no token and approves nothing (§1: never valid on any other entry)."""
    return [i for i, k in enumerate(st.admin) if k[0] in (1, 2)]


def birth_approvals_listed(se, st):
    if [k for k, _ in se.approvals] != birth_approvers(st):
        raise Rejected("entry 0 needs every listed token, in key_index order")


def birth_approvals_verify(se, st, bb):
    """§2.2: each over HASH("k5r approve" || body), the whole body."""
    digest = approval_digest(bb, BIRTH)
    for i, sig in se.approvals:
        if not token_verify(st.admin[i], digest, sig):
            raise Rejected("a token signature doesn't verify")


def birth_no_device_sig(se):
    """§2.2, §2.3: a device signature belongs on a binding only; a birth needs none, and carries none."""
    if se.device_sig is not None:
        raise Rejected("a device signature where none belongs")


def birth_cosigned(se):
    if se.cosign_key != 1 or se.cosign is None:
        raise Rejected("no co-signature")


def birth_cosign_verify(se, st, bb):
    """§2.2: the co-signature over body || approvals || device fields, under the ACTIVE signer key the state lists
    (cosign_key 1, §2.1); never the standby."""
    msg = cosign_message(bb, se.approvals_bytes(), len(se.approvals), se.device_sig)
    if not hybrid_verify(st.active, b"k5r cosign", msg, se.cosign):
        raise Rejected("co-signature")


def birth_id_check(bb, network_id_expected):
    """Control draft 101, §2.4 "Entry 0", E1: a machine told the network's id before it held any of the log (a joiner,
    by its join line) checks first that this entry's id is that id. A start from disk has none to hold it to."""
    if network_id_expected is not None and entry_id(bb) != network_id_expected:
        raise Rejected("entry 0's id is not the join line's network_id")


def accept_birth(se, network_id_expected=None):
    """Entry 0, judged whole (control draft 101, §2.4 "Entry 0"): by E1 to E6 in order, the first failure the reason.
    E1 the id (a joiner only); E2 the body (zeros, epoch 0, a birth, a well-formed state, gen 1, state_hash); E3 one
    approval per token key in key_index order and no other; E4 they verify; E5 no device signature; E6 a co-signature
    under the ACTIVE signer key. A refusal carries its step (`.step`). Returns (state, network_id)."""
    b = se.body
    bb = b.encode()
    step = "E1"
    try:
        birth_id_check(bb, network_id_expected)
        step = "E2"
        if b.change_type != BIRTH or b.network_id != bytes(32) or b.epoch != 0 or b.prev != bytes(32):
            raise Rejected("not an entry 0")
        st = decode_state(b.change)
        if st.signer_gen != 1:
            raise Rejected("entry 0's gen is not 1")
        if st.hash() != b.state_hash:
            raise Rejected("state_hash")
        step = "E3"
        birth_approvals_listed(se, st)
        step = "E4"
        birth_approvals_verify(se, st, bb)
        step = "E5"
        birth_no_device_sig(se)
        step = "E6"
        birth_cosigned(se)
        birth_cosign_verify(se, st, bb)
    except (Rejected, Malformed) as e:
        e.step = step
        raise
    return st, entry_id(bb)


class Reroot:
    """The change of a re-root (§4.3; draft 29's base_epoch; draft 46's veto list): flags[1],
    time[8], base_epoch[8], n_vetoes[1] (0 to 6) and that many pairs vetoed[34], by[34] in
    strictly ascending order of vetoed, then the full state."""

    MAX_VETOES = 6

    def __init__(self, flags, time, base_epoch, state, vetoes=()):
        self.flags, self.time, self.base_epoch, self.state = flags, time, base_epoch, state
        self.vetoes = sorted(vetoes)               # [(vetoed record, by record)]

    def encode(self):
        return (bytes([self.flags]) + le(self.time, 8) + le(self.base_epoch, 8) + bytes([len(self.vetoes)])
                + b"".join(v + by for v, by in self.vetoes) + self.state.encode())

    @classmethod
    def decode(cls, b):
        r = Reader(b)
        flags, time, base_epoch, n = r.u(1), r.u(8), r.u(8), r.u(1)
        if n > cls.MAX_VETOES:
            raise Malformed("a re-root's veto list holds more than 6 pairs")
        pairs = [(r.take(34), r.take(34)) for _ in range(n)]
        state = decode_state(b[18 + 68 * n:])
        vs = [v for v, _by in pairs]
        if any(x >= y for x, y in zip(vs, vs[1:])):
            raise Malformed("a re-root's veto list is not in strictly ascending order of vetoed")
        for v, by in pairs:
            if by[0] not in (1, 2):
                raise Malformed("a re-root's veto list has a by that is not a token")
            if by == v:
                raise Malformed("a re-root's veto list has a by equal to its vetoed")
            if v not in state.admin or by not in state.admin:
                raise Malformed("a re-root's veto list names a key not in the re-root's own admin list")
        rr = cls(flags, time, base_epoch, state, pairs)
        return rr


TWO_TOKENS, ONE_TOKEN, WITH_RECOVERY, RECOVERY_ALONE = "two tokens", "one token", "one token and the recovery key", "the recovery key alone"


BRAND_NEW = "two tokens, a brand-new signer key"


def accept_reroot(base, held_max, network_id, se, check_cosign=True, ever_signers=None):
    """§4.3's four steps for a re-root co-signed by the base's active or standby key.
    Returns (change, form): form "two tokens" is applied at once; the others are held
    for the base's hold of that form, which must not be 0. A brand-new signer key is
    refused here (step 3's held case is not yet a vector)."""
    b = se.body
    bb = b.encode()
    if b.change_type != REROOT or b.network_id != network_id:
        raise Rejected("not a re-root of this network")
    # step 1: entries are ordered by epoch and, at equal epochs, by entry_id as a byte
    # string, the higher above. held_max is (epoch, entry_id) of the highest entry held.
    if not (b.epoch, entry_id(bb)) > tuple(held_max) or b.epoch >= LIMIT_62:
        raise Rejected("not above every entry held ((epoch, entry_id) order), or epoch 2^62 or more")
    rr = Reroot.decode(b.change)
    if rr.flags & ~1:
        raise Malformed("re-root flags")
    if rr.time >= LIMIT_61 - 604800:
        raise Rejected("time")
    # step 2
    recs = [k for k, _ in se.approvals]
    if any(isinstance(k, int) for k in recs) or recs != sorted(set(recs)):
        raise Rejected("approvals not in ascending order of key record, or repeated")
    if not all(k in base.admin for k in recs):
        raise Rejected("an approving key is not in the base's admin list")
    digest = approval_digest(bb, REROOT)
    for k, sig in se.approvals:
        if not token_verify(k, digest, sig):
            raise Rejected("an approval doesn't verify")
    toks = [k for k in recs if k[0] in (1, 2)]
    recov = [k for k in recs if k[0] == 3]
    if len(toks) == 2 and not recov:
        form, hold = TWO_TOKENS, None
    elif len(toks) == 1 and len(recov) == 1:
        form, hold = WITH_RECOVERY, base.hold_with_recovery
    elif len(toks) == 1 and not recov:
        form, hold = ONE_TOKEN, base.hold_one
    elif not toks and len(recov) == 1:
        form, hold = RECOVERY_ALONE, base.hold_recovery_alone
    else:
        raise Rejected("not one of the four forms")
    if hold == 0:
        raise Rejected("a held form whose hold is 0 is not allowed")
    if recov and recov[0] in rr.state.admin:
        raise Rejected("a recovery key is used once: the state lists the recovery key that approved it")
    # step 3
    if se.device_sig is not None or (check_cosign and se.cosign_key != 1):
        raise Rejected("signatures")
    # §2.1: for a re-root, cosign_key 1 is the key its own state names as active.
    cosigner = rr.state.active
    if cosigner not in (base.active, base.standby):
        # step 3: a key some state the machine held named as a signer key is refused; a key it
        # has never seen is refused unless the form is "two tokens", and then held 86,400 s
        if ever_signers is None or cosigner in ever_signers:
            raise Rejected("co-signer is neither the base's active nor its standby key, and not brand-new")
        if form != TWO_TOKENS:
            raise Rejected("a brand-new signer key with a form other than two tokens")
        form = BRAND_NEW
    if check_cosign:
        msg = cosign_message(bb, se.approvals_bytes(), len(se.approvals), None)
        if not hybrid_verify(cosigner, b"k5r cosign", msg, se.cosign):
            raise Rejected("co-signature")
    # step 4
    check_well_formed(rr.state)
    if rr.state.hash() != b.state_hash:
        raise Rejected("state_hash")
    return rr, form



def accept_reroot_two_tokens(base, held_max, network_id, se):
    """§4.3 for a re-root applied at once: the form "two tokens". Returns the change."""
    rr, form = accept_reroot(base, held_max, network_id, se)
    if form != TWO_TOKENS:
        raise Rejected("not the two-token form (a held form)")
    return rr
