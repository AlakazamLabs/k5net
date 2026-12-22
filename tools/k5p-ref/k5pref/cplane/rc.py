"""Control §8.1's R/C column: which frames a restricted or a control-only session carries (K5P §8.5, §2; the join
session's frames are K5P §4.9's, N62; the suspended member's door is §7's, scenarios.door_in_takes)."""

YES = {0x10, 0x11, 0x12, 0x26, 0x27, 0x2B, 0x13, 0x14, 0x15, 0x1A, 0x25}
NO = {0x28, 0x29, 0x2A, 0x17, 0x18, 0x19, 0x2C, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F}
PASS = 0x16                     # control-only: yes; restricted: no
JOIN_ONLY = set(range(0x20, 0x25))
NAMES = {0x10: "HEAD", 0x11: "GET_ENTRIES", 0x12: "ENTRY", 0x26: "ENTRY_BIG", 0x27: "GET_PART/ENTRY_PART",
         0x28: "INVITE_RESULT", 0x29: "INVITE_SIGN", 0x2A: "INVITE_SIGNED", 0x2B: "HELD_END", 0x13: "HEARTBEAT",
         0x14: "FORK_PROOF", 0x15: "SUSPENSION", 0x16: "PASS", 0x17: "SUBMIT", 0x18: "SUBMIT_RESULT", 0x19: "INVITE",
         0x2C: "INVITE_END", 0x1A: "OBJECTION", 0x25: "GET_HELD", 0x1B: "JOIN_WAITING", 0x1C: "JOIN_NONCE",
         0x1D: "JOIN_REVEAL", 0x1E: "JOIN_DECISION", 0x1F: "TIME"}


def carried(ctype, kind):
    """Whether a control frame of `ctype` is taken on a session of `kind` ('normal', 'restricted', 'control-only').
    One that is not is dropped and counted (§8.1)."""
    if kind == "normal":
        return ctype not in JOIN_ONLY
    if ctype == PASS:
        return kind == "control-only"
    return ctype in YES
