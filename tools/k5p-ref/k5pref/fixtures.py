"""The fixed inputs of spec §10 (draft 16). A value written XX… is the byte XX
repeated to the field's length. The few values §10 still doesn't give are
marked CHOSEN and listed."""

from .wire import rep, parse_addr

# ---- given by §10, set 1
s_i = rep(0x01, 32)
s_r = rep(0x02, 32)
e_i = rep(0x03, 32)
e_r = rep(0x04, 32)
kem_seed_ephemeral = rep(0x05, 64)
kem_seed_static_i = rep(0x06, 64)
kem_seed_static_r = rep(0x07, 64)
m_handshake = rep(0x08, 32)
network_id = rep(0x09, 32)
index_i = bytes.fromhex("0A0B0C0D")     # §10: the four wire bytes in the order written
index_r = bytes.fromhex("0E0F1011")
m_pair_R = rep(0x0B, 32)
m_pair_O = rep(0x0C, 32)
bk = rep(0x12, 32)
biscuit_no = 1
rk = rep(0x13, 32)
cookie_nonce = rep(0x14, 24)
# §10 (draft 52): a machine that starts again in a vector is a new process, a restart (N58) or a reimage (N34b, N47,
# N48, N49, N59): these, biscuit_no from 1, the cookie nonce as before
restart_bk = rep(0x5C, 32)
restart_rk = rep(0x5B, 32)
ed_pub_i = rep(0x15, 32)                # §10: 15… and 17… are the initiator's; 16… and 18… the responder's
ed_pub_r = rep(0x16, 32)
mldsa_pub_i = rep(0x17, 1952)
mldsa_pub_r = rep(0x18, 1952)
xid = rep(0x19, 8)
join_code = "0123456789ABCDEFGHJK"
src_addr = parse_addr("192.0.2.1")
src_port = 51820
src = (src_addr, src_port)
roster_epoch = 7
suites = (1, 2)

# ---- the further fixed inputs of §10 (draft 16)
roster_head = rep(0x1A, 8)
lanes_offered = 2
lanes_max_r = 2
bk_next = rep(0x1B, 32)                 # made after the first RESP, first_no = 2 (V7)
rk_next = rep(0x1C, 32)                 # the cookie key after 13…


def transport_pt(p):
    """§10: for phase p, 32 bytes of the value 0xA0 + p."""
    return rep(0xA0 + p, 32)


# The second handshake between the same two machines (V2, V9, V12, V16, V17).
e_i_2 = rep(0x1D, 32)
e_r_2 = rep(0x1E, 32)
kem_seed_ephemeral_2 = rep(0x1F, 64)
m_handshake_2 = rep(0x20, 32)
index_i_2 = bytes.fromhex("21222324")
index_r_2 = bytes.fromhex("25262728")
# V13: the rotated responder.
s_r_new = rep(0x29, 32)
kem_seed_static_r_new = rep(0x2A, 64)
# N31: the IP packet (20-byte IPv4 header, padded to 32 by §6).
ip_packet = (bytes.fromhex("45000014000040004006") + b"\x00\x00"
             + parse_addr("198.18.0.1")[12:] + parse_addr("198.18.0.2")[12:])
# V11: the control message.
v11_ctype = 0x10
v11_msg_no = 0
v11_body = bytes(i % 251 for i in range(2500))
v11_segment = 1000

# ---- CHOSEN by k5p-ref (§10 gives no value; see)
other_src = (parse_addr("198.18.0.2"), 40000)   # a second source address, for negatives
other_src6 = (parse_addr("2001:2::2"), 40000)


class FixedRand:
    """rand(label, n) from a table; each label is a list consumed in order.
    An unexpected label is an error, never a silent random value."""

    def __init__(self, table):
        self.table = {k: list(v) if isinstance(v, (list, tuple)) else [v] for k, v in table.items()}
        self.used = []

    def __call__(self, label, n):
        q = self.table.get(label)
        if not q:
            raise KeyError("FixedRand: no value left for %r" % label)
        v = q.pop(0) if len(q) > 1 else q[0]
        if len(v) != n:
            raise ValueError("FixedRand: %r has %d bytes, %d wanted" % (label, len(v), n))
        self.used.append((label, v))
        return v
