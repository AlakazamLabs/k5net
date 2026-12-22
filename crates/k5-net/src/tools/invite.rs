//! `k5net add`: the issuer's tool (control §9.1), on an admin member's machine.
//!
//! ```text
//! k5net add <name> (--approver <name> | --token <key-file>) --network <network.conf>
//!           [--role R] [--v4 A] [--v6 B] [--life S] [--hub <peer id, 4+ hex digits>]
//!           [--out DIR] [--config PATH] [--approver-dir DIR]
//! ```
//!
//! The invite is approved by one approval key: an approver Mac's (`--approver`: the
//! Secure Enclave after Touch ID, the prompt built from the invite's own approved bytes,
//! `approver::Prepared::invite`), or on the test network a token key file (`--token`).
//!
//! From this machine's own roster it makes the join code (20 characters of Crockford's
//! base32 from the system's generator: 100 bits), derives the invite id, the join key and
//! the check key from it (k5-control's `JoinKeys`), and builds the invite: the name, the
//! role, the addresses (each free in the roster, §3.3's sense, and none that the
//! network's configuration names: given, or the first free ones), `life` (at most
//! 600 s), the head's epoch, a random nonce and this machine as `issuer`. One token
//! approves it from its key file (the test network's stand-in for an approver device,
//! [`super::BANNER`]); what the screen shows is built from the bytes the token signs
//! (k5-roster's `review_object`).
//!
//! **The network's configuration** (`--network`: the `network.conf` that `k5net network
//! create` made entry 0 from) is read for the tunnel addresses no roster holds: every
//! hub's (`hub-address`; a hub has none in the roster, control §3.4), and every
//! machine's of entry 0, the signer host's among them (a removed member's address is
//! free in the roster, and its machine may still have it). A new member given one of them
//! would clash with a machine that has it. The file must make this network's entry 0
//! (its body's id is the network id): another network's is refused.
//!
//! It writes, each new and mode 0600:
//! - `<name>.invite-request`: bytes 0..234 (the invite with the token's approval), for
//!   the signer's console: `k5net cosign-invite <it> <out-file>` on the signer host
//!   writes the whole co-signed invite. The signer never sees the code (§9.1);
//! - `<name>.code`: the join code, which `k5net invite issue` reads (the daemon derives
//!   the join key and the check key from it and keeps the check key);
//! - `<name>.join-line`: the join line (`k5n1:…`) through the hub chosen (`--hub`, or the
//!   roster's first), for the new machine's `k5net join <file>`. It holds the code: it is
//!   never printed, so it stays out of logs.
//!
//! Then, as the screen says: the signer's co-signature, `k5net invite issue`, the join,
//! the two check codes compared, `k5net invite decide … yes <add-file>`, and the add
//! entry approved by `k5net approve` and sent with `k5net publish 23`.

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use k5control::objects::{INVITE_MAX_LIFE, Invite, JoinKeys, JoinLine, normalize_code};
use k5control::state::State;
use k5p_crypto::{Provider, Zeroizing};
use k5roster::approve::{Object, review_object};

use super::approver::{ApprovalKey, KeySource, Prepared, approve_with};
use super::{
    BANNER, Fail, Opts, Token, load_config, name_text, own_machine, require_test_network,
    role_name, role_of, short, state_name, write_new,
};
use crate::config::Role;
use crate::hex;
use crate::node::run as node_run;

/// The usage.
pub const USAGE: &str = "usage: k5net add <name> (--approver <name> [--approver-dir DIR] | --token <key-file>) --network <network.conf> \
[--role admin|server|mini|laptop|signer] [--v4 A] [--v6 B] [--life SECONDS] [--hub <peer id>] [--out DIR] [--config PATH]
  --approver: an approver Mac's Enclave key (Touch ID); --token: a key file (the test network only)
  --network names the network's configuration: the hubs' tunnel addresses are read there (`hub-address`), so a hub added later must be added to network.conf too";

/// Crockford's base32 alphabet: what a join code is written in (K5P §4.9).
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A fresh join code: 20 characters, 5 bits each from the system's generator (100 bits).
pub fn fresh_code() -> Result<Zeroizing<[u8; 20]>, Fail> {
    let mut r = Zeroizing::new([0u8; 20]);
    crate::random::os_random(&mut r[..]).map_err(|e| Fail::no(format!("the generator: {e}")))?;
    let mut code = Zeroizing::new([0u8; 20]);
    for (c, b) in code.iter_mut().zip(r.iter()) {
        *c = CROCKFORD[usize::from(b & 31)];
    }
    Ok(code)
}

/// The code as a person reads it: four groups of five.
pub fn code_text(code: &[u8; 20]) -> Zeroizing<String> {
    let mut t = Zeroizing::new(String::with_capacity(24));
    for (i, c) in code.iter().enumerate() {
        if i > 0 && i % 5 == 0 {
            t.push('-');
        }
        t.push(char::from(*c));
    }
    t
}

/// A name is free in `st` (§3.3, §9.1): no member has it.
fn name_free(st: &State, name: &[u8; 32]) -> bool {
    st.members.iter().all(|m| &m.name != name)
}

/// The host addresses of `st`'s IPv4 network, lowest first, without its network and
/// broadcast addresses.
fn v4_hosts(st: &State) -> impl Iterator<Item = [u8; 4]> {
    let net = u32::from_be_bytes(st.header.v4_net);
    let len = u32::from(st.header.v4_len);
    let size: u64 = 1u64 << (32 - len.min(32));
    (1..size.saturating_sub(1)).map(move |i| net.wrapping_add(i as u32).to_be_bytes())
}

/// A `v4` is usable: inside the network, not its network or broadcast address, free in
/// the roster, and none of `named` (the network configuration's addresses).
fn v4_ok(st: &State, named: &[IpAddr], v4: [u8; 4]) -> bool {
    v4_hosts(st).any(|h| h == v4)
        && st.members.iter().all(|m| m.v4 != v4)
        && !named.contains(&IpAddr::V4(Ipv4Addr::from(v4)))
}

/// A `v6` is usable: inside the /48, a non-zero interface id, a /64 no member has, and
/// no /64 of an address in `named`.
fn v6_ok(st: &State, named: &[IpAddr], v6: [u8; 16]) -> bool {
    v6[..6] == st.header.v6_prefix
        && v6[8..] != [0; 8]
        && st.members.iter().all(|m| m.v6[..8] != v6[..8])
        && named.iter().all(|a| match a {
            IpAddr::V6(a) => a.octets()[..8] != v6[..8],
            IpAddr::V4(_) => true,
        })
}

/// The first free `v6`: the /48, the lowest unused subnet from 1, interface id 1.
fn first_v6(st: &State, named: &[IpAddr]) -> Option<[u8; 16]> {
    (1..=u16::MAX).find_map(|sub| {
        let mut a = [0u8; 16];
        a[..6].copy_from_slice(&st.header.v6_prefix);
        a[6..8].copy_from_slice(&sub.to_be_bytes());
        a[15] = 1;
        v6_ok(st, named, a).then_some(a)
    })
}

/// `k5net add …`: approver keys from this Mac's Enclave.
pub fn main(args: &[String], out: &mut dyn Write) -> Result<(), Fail> {
    let p = k5p_crypto::Selected::at_start_up().provider;
    run(&p, args, out, &super::approver::Enclave)
}

/// The key that approves the invite: an approver's, or a test network's key file.
enum Approver {
    Device(Box<dyn ApprovalKey>),
    File(Box<Token>),
}

/// `k5net add …` with approval keys from `source` (the program: this Mac's Enclave).
pub fn run<P: Provider>(
    p: &P,
    args: &[String],
    out: &mut dyn Write,
    source: &dyn KeySource,
) -> Result<(), Fail> {
    let o = Opts::parse(
        args,
        &[
            "token",
            "approver",
            "approver-dir",
            "network",
            "role",
            "v4",
            "v6",
            "life",
            "hub",
            "out",
            "config",
        ],
        &[],
    )?;
    let [name_word] = &o.words[..] else {
        return Err(Fail::usage(USAGE));
    };
    let name =
        state_name(name_word).ok_or_else(|| Fail::usage("a name is 1 to 32 of a-z, 0-9 and -"))?;
    let role = match o.one("role")? {
        None => 2,
        Some(r) => role_of(r).ok_or_else(|| Fail::usage(format!("--role {r}: {USAGE}")))?,
    };
    let life = match o.one("life")? {
        None => INVITE_MAX_LIFE,
        Some(l) => l
            .parse::<u16>()
            .ok()
            .filter(|l| (1..=INVITE_MAX_LIFE).contains(l))
            .ok_or_else(|| Fail::usage(format!("--life is 1 to {INVITE_MAX_LIFE} seconds")))?,
    };
    let (token_file, approver) = (o.one("token")?, o.one("approver")?);
    if token_file.is_some() == approver.is_some() {
        return Err(Fail::usage(format!(
            "the invite is approved by one token: --approver <name> (an approver Mac) or \
             --token <key-file> (the test network)\n{USAGE}"
        )));
    }
    let Some(network_conf) = o.one("network")? else {
        return Err(Fail::usage(format!(
            "the network's configuration names the hubs' tunnel addresses, which no roster \
             holds: --network <network.conf>\n{USAGE}"
        )));
    };
    let config = o.config()?;
    let cfg = load_config(&config)?;
    if cfg.role != Role::Member {
        return Err(Fail::no(
            "an invite is issued by an admin member's machine, and this one is a hub or the \
             signer's",
        ));
    }
    let machine = own_machine(p, &cfg)?;
    if token_file.is_some() {
        require_test_network(&cfg, &machine)?;
    }
    let log = machine.log();
    if let Some(at) = log.frozen() {
        return Err(Fail::no(format!(
            "this machine's roster is frozen at a fork (entry {}): nothing is issued until a \
             re-root ends it",
            short(&at)
        )));
    }
    let st = log.state();
    let network = log.network_id();
    let keys = cfg.state_dir.join("keys");
    let issuer = node_run::device_peer_id(p, &keys)
        .map_err(|e| Fail::no(format!("{}: {e}", keys.display())))?;
    if !st
        .members
        .iter()
        .any(|m| m.peer_id == issuer && m.role == 1)
    {
        return Err(Fail::no(format!(
            "this machine (peer {}) is not a member with the role admin: only an admin \
             member's machine issues an invite (control §9.1)",
            short(&issuer)
        )));
    }
    let plan = super::network::plan(p, Path::new(network_conf))?;
    if super::network::birth_body(p, &plan.state).entry_id(p) != network {
        return Err(Fail::no(format!(
            "{network_conf} does not make this network's entry 0 (network {}): name the \
             configuration this network was made from",
            short(&network)
        )));
    }
    let named = plan.named_addresses();
    if !name_free(st, &name) {
        return Err(Fail::no(format!("a member is named {name_word} already")));
    }
    let v4 = match o.one("v4")? {
        Some(a) => {
            let a: Ipv4Addr = a
                .parse()
                .map_err(|_| Fail::usage(format!("--v4 {a}: an IPv4 address")))?;
            if !v4_ok(st, &named, a.octets()) {
                return Err(Fail::no(format!(
                    "{a} is not free inside the network's {}/{} (a member's, a hub's or \
                     another address the network's configuration names, or its network or \
                     broadcast address)",
                    Ipv4Addr::from(st.header.v4_net),
                    st.header.v4_len
                )));
            }
            a.octets()
        }
        None => v4_hosts(st)
            .find(|a| v4_ok(st, &named, *a))
            .ok_or_else(|| Fail::no("no IPv4 address is free in the network"))?,
    };
    let v6 = match o.one("v6")? {
        Some(a) => {
            let a: Ipv6Addr = a
                .parse()
                .map_err(|_| Fail::usage(format!("--v6 {a}: an IPv6 address")))?;
            if !v6_ok(st, &named, a.octets()) {
                return Err(Fail::no(format!(
                    "{a} is not inside the network's /48 with a /64 that no member, hub or \
                     address the network's configuration names has, and a non-zero \
                     interface id"
                )));
            }
            a.octets()
        }
        None => {
            first_v6(st, &named).ok_or_else(|| Fail::no("no IPv6 /64 is free in the network"))?
        }
    };
    let hub = match o.one("hub")? {
        None => st.hubs.first(),
        Some(h) => {
            let h = h.to_ascii_lowercase();
            let found: Vec<_> = st
                .hubs
                .iter()
                .filter(|x| h.len() >= 4 && hex::encode(&x.peer_id).starts_with(&h))
                .collect();
            match found[..] {
                [one] => Some(one),
                _ => {
                    return Err(Fail::usage(format!(
                        "--hub {h}: no single hub's peer id begins so"
                    )));
                }
            }
        }
    }
    .ok_or_else(|| Fail::no("the roster lists no hub"))?;
    let token = match (token_file, approver) {
        (Some(f), _) => Approver::File(Box::new(Token::read(p, Path::new(f))?)),
        (_, Some(name)) => Approver::Device(source.open(&super::approver::dir_of(&o)?, name)?),
        _ => unreachable!("one of the two was given"),
    };
    let record = match &token {
        Approver::File(t) => t.record,
        Approver::Device(k) => k.record(),
    };
    let Some(index) = st.admin.iter().position(|r| r == &record) else {
        return Err(Fail::no(format!(
            "{}: its key is not in this network's admin list",
            token_file.or(approver).unwrap_or_default()
        )));
    };
    if !matches!(record[0], 1 | 2) {
        return Err(Fail::no(
            "a recovery key never approves an invite (control §1)",
        ));
    }
    let dir = o.one("out")?.map_or_else(PathBuf::new, PathBuf::from);
    let files = [
        dir.join(format!("{name_word}.invite-request")),
        dir.join(format!("{name_word}.code")),
        dir.join(format!("{name_word}.join-line")),
    ];
    for f in &files {
        if f.exists() {
            return Err(Fail::no(format!(
                "{} exists: a tool never writes over a file; move it or use --out",
                f.display()
            )));
        }
    }
    let code = fresh_code()?;
    let keys = JoinKeys::derive(p, &network, &code).map_err(|_| Fail::no("the join keys"))?;
    let mut nonce = [0u8; 16];
    crate::random::os_random(&mut nonce).map_err(|e| Fail::no(format!("the generator: {e}")))?;
    let mut invite = Invite {
        network_id: network,
        invite_id: keys.invite_id,
        psk_commit: keys.psk_commit(p),
        name,
        role,
        v4,
        v6,
        life,
        epoch: log.head_epoch(),
        nonce,
        issuer,
        approval: (index as u8, [0; 64]),
        signer_sig: Box::new([0; k5control::sig::HYBRID_SIG_LEN]),
    };
    // What the token signs is built from the bytes it covers, and the digest computed
    // here from them (control §1).
    let shown = review_object(p, &machine, &invite.approved_part(), &record)
        .map_err(|r| Fail::no(format!("the invite is not offered for approval: {r:?}")))?;
    let Object::Invite {
        name: s_name,
        role: s_role,
        v4: s_v4,
        v6: s_v6,
        life: s_life,
    } = shown.what
    else {
        return Err(Fail::no("the invite was read as another object"));
    };
    if shown.digest != invite.digest(p) {
        return Err(Fail::no(
            "the digest shown is not the invite's; nothing was signed",
        ));
    }
    let id = hex::encode(&invite.invite_id);
    // The screen first, before any Touch ID prompt: what the approval will sign, from the
    // bytes it covers (the review's fields, the nonce and epoch read from the invite, and
    // the fingerprint of the whole approved part, which the prompt gives too).
    if matches!(token, Approver::File(_)) {
        let _ = write!(out, "{BANNER}\n\n");
    }
    let _ = write!(
        out,
        "an invite for {} ({}) at {} and {}, for {} s unbound, epoch {}, nonce {}\n\
         invite {id} (fingerprint {}), to be approved by key {} of {}\n\
         it goes through hub {} at {}:{}\n",
        name_text(&s_name),
        role_name(s_role),
        Ipv4Addr::from(s_v4),
        Ipv6Addr::from(s_v6),
        s_life,
        invite.epoch,
        hex::encode(&invite.nonce),
        super::approver::invite_fp(p, &invite.approved_part()),
        index + 1,
        st.admin.len(),
        short(&hub.peer_id),
        Ipv4Addr::from(hub.addr4),
        hub.port4,
    );
    let _ = out.flush();
    invite.approval.1 = match &token {
        Approver::File(t) => t.sign(&shown.digest)?,
        Approver::Device(k) => {
            // The prompt and the digest from the same bytes (approver::Prepared), the
            // digest the one shown above.
            let prepared = Prepared::invite(p, &machine, &invite.approved_part(), &record)
                .map_err(|why| Fail::no(format!("{why}. Nothing was signed")))?;
            if prepared.digest() != &shown.digest {
                return Err(Fail::no(
                    "the digest prepared is not the invite's; nothing was signed",
                ));
            }
            approve_with(&**k, &prepared)?
        }
    };
    let mut addr = [0u8; 16];
    addr[10..12].copy_from_slice(&[0xff, 0xff]);
    addr[12..].copy_from_slice(&hub.addr4);
    let line = JoinLine {
        code: normalize_code(&code_text(&code)).ok_or_else(|| Fail::no("the code"))?,
        addr,
        port: hub.port4,
        hub_s: hub.s,
        network_id: network,
    }
    .write();
    let line = Zeroizing::new(line);
    let written = write_new(&files[0], &invite.signed_part(), 0o600)
        .and_then(|()| {
            write_new(
                &files[1],
                format!("{}\n", *code_text(&code)).as_bytes(),
                0o600,
            )
        })
        .and_then(|()| write_new(&files[2], format!("{}\n", *line).as_bytes(), 0o600));
    if let Err(f) = written {
        for file in &files {
            let _ = std::fs::remove_file(file);
        }
        return Err(f);
    }
    let request = files[0].display();
    let _ = write!(
        out,
        "approved; written (each mode 0600): {request}, {}, {} (the join line: not printed)\n\
         next:\n\
         \x20 1. on the signer host: `k5net cosign-invite {request} <signed-file>`; bring the \
         signed file back here\n\
         \x20 2. here: `k5net invite issue <signed-file> {}`\n\
         \x20 3. on the new machine: `k5net join <its copy of {}>` (mode 0600)\n\
         \x20 4. compare the CHECK CODE on both screens (`k5net node-status` here); then \
         `k5net invite decide {id} yes <add-file>`\n\
         \x20 5. `k5net approve <add-file> --approver <name>` on each approver Mac (or --token \
         … on the test network), and `k5net publish 23` what it writes\n",
        files[1].display(),
        files[2].display(),
        files[1].display(),
        files[2].display(),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_is_twenty_characters_that_read_back() {
        let a = fresh_code().unwrap();
        let b = fresh_code().unwrap();
        assert_ne!(*a, *b);
        assert!(a.iter().all(|c| CROCKFORD.contains(c)));
        let t = code_text(&a);
        assert_eq!(t.len(), 23);
        assert_eq!(*normalize_code(&t).unwrap(), *a);
    }
}
