//! A machine's device-key replacement (control §3.4, change `0x04`).
//!
//! ```text
//! k5net rekey request [--out FILE] [--config PATH]
//! ```
//!
//! On the machine whose device key is replaced, after `k5net key --device --next` made
//! the new key beside the one in use: the change, this machine's old `peer_id` and its
//! record with the new device key and everything else as the roster holds it (the name,
//! role and addresses, `S`, `ekS`, `counter` and `suites`), written to a new file (mode
//! 0600; default `./k5net-<name>.rekey`). The approvers build the entry from it on their
//! own head (`k5net approve rekey <file>`), which judges it against their own roster
//! ([`read_request`]): two approvals, whatever R is, and the signer. The daemon moves to
//! the new key when that entry is applied.
//!
//! **Not for a compromised device:** such a machine is removed and joins again (§3.4);
//! a replacement leaves its static keys in place.

use std::io::Write;
use std::path::{Path, PathBuf};

use k5control::apply::apply;
use k5control::entry::Change;
use k5control::state::{HybridPublic, State, peer_id};
use k5p_crypto::Provider;

use super::{Fail, Opts, hybrid_fp, load_config, name_text, own_machine, short, write_new};
use crate::node::KeyKind;
use crate::node::run as node_run;

const USAGE: &str = "usage: k5net rekey request [--out FILE] [--config PATH]";

/// A device key's public half from its seed file in `keys` (`device-key` or
/// `device-key-next`).
fn public_named<P: Provider>(p: &P, keys: &Path, name: &str) -> Result<HybridPublic, String> {
    let key = node_run::read_key_named(keys, name, &[0o600], "a key file is mode 0600")
        .map_err(|e| e.to_string())?;
    let seed: [u8; 32] = key
        .bytes()
        .try_into()
        .map_err(|_| "a key's seed is 32 bytes".to_string())?;
    let secret = k5control::sig::HybridSecret::from_seed(p, &seed).map_err(|e| format!("{e:?}"))?;
    Ok(secret.public().clone())
}

/// The next device key's public half (`keys/device-key-next`).
pub fn next_device_public<P: Provider>(p: &P, keys: &Path) -> Result<HybridPublic, String> {
    public_named(p, keys, node_run::NEXT_DEVICE_KEY)
}

/// The change that replaces the device key of the machine `old` in `state` with `next`:
/// its record with that key and the `peer_id` it gives, everything else kept.
pub fn replacement<P: Provider>(
    p: &P,
    state: &State,
    old: &[u8; 16],
    next: &HybridPublic,
) -> Result<Change, Fail> {
    let new_id = peer_id(p, next);
    let change = if let Some(m) = state.members.iter().find(|m| &m.peer_id == old) {
        let mut record = m.clone();
        record.device = next.clone();
        record.peer_id = new_id;
        Change::ReplaceMemberKey(*old, Box::new(record))
    } else if let Some(h) = state.hubs.iter().find(|h| &h.peer_id == old) {
        let mut record = h.clone();
        record.device = next.clone();
        record.peer_id = new_id;
        Change::ReplaceHubKey(*old, Box::new(record))
    } else {
        return Err(Fail::no(format!(
            "the machine {} is not in this roster",
            short(old)
        )));
    };
    apply(p, state, &change).map_err(|why| {
        Fail::no(format!(
            "the replacement does not apply to this roster: {why:?}"
        ))
    })?;
    Ok(change)
}

/// A request file's bytes judged against `state` (control §3.4): a change `0x04` whose old
/// `peer_id` is a member or a hub here, and whose new record is that machine's record
/// with another device key and the `peer_id` it gives, every other field as this roster
/// holds it. Anything else is refused, with what differs.
pub fn read_request<P: Provider>(p: &P, state: &State, bytes: &[u8]) -> Result<Change, Fail> {
    let change = Change::decode(p, 0x04, bytes)
        .map_err(|m| Fail::no(format!("not a device-key replacement (change 0x04): {m:?}")))?;
    let (old, device) = match &change {
        Change::ReplaceMemberKey(old, new) => (*old, new.device.clone()),
        Change::ReplaceHubKey(old, new) => (*old, new.device.clone()),
        _ => return Err(Fail::no("not a device-key replacement (change 0x04)")),
    };
    let expected = replacement(p, state, &old, &device)?;
    if expected != change {
        return Err(Fail::no(format!(
            "the request for {} changes more than its device key: a replacement keeps the \
             name, role, addresses, static keys, counter and suites as this roster holds them \
             (control §3.4); nothing was shown or signed",
            short(&old)
        )));
    }
    Ok(change)
}

/// The running daemon's status as JSON, from its control socket at `socket`; `None` if
/// no daemon answers there.
fn daemon_status(socket: &Path) -> Option<String> {
    std::os::unix::net::UnixStream::connect(socket).ok()?;
    let req = k5net_ctl::local::Request {
        command: k5net_ctl::local::Command::Status,
        json: true,
        all: false,
        param: 0,
        arg: String::new(),
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = k5net_ctl::cli::send(socket, &req, &mut out, &mut err);
    Some(if code == 0 {
        String::from_utf8_lossy(&out).into_owned()
    } else {
        String::new()
    })
}

/// Whether the running daemon, by its status (`None`: none is running), was given the
/// next device key `next` at its start (`device_key_next`): the daemon reads
/// `device-key-next` only when it starts, and one that was not given the key does not
/// take it up when the entry is applied until it restarts. Refused while it was not.
fn running_was_given(status: Option<&str>, next: &[u8; 16]) -> Result<(), Fail> {
    let Some(status) = status else {
        return Ok(());
    };
    let want = format!("\"device_key_next\":\"{}\"", crate::hex::encode(next));
    if status.contains(&want) {
        return Ok(());
    }
    Err(Fail::no(format!(
        "the running daemon was not given the next device key ({}): it reads \
         `device-key-next` only when it starts. Restart it first (`sudo systemctl restart \
         k5net`, or `sudo launchctl kickstart -k system/dev.k5net.daemon` on a Mac), check that \
         `k5net status` shows the next device key, then ask again; nothing was written",
        short(next)
    )))
}

/// `k5net rekey …`.
pub fn main(args: &[String], out: &mut dyn Write) -> Result<(), Fail> {
    let p = k5p_crypto::Selected::at_start_up().provider;
    let o = Opts::parse(args, &["out", "config"], &[])?;
    if o.words != ["request"] {
        return Err(Fail::usage(USAGE));
    }
    let cfg = load_config(&o.config()?)?;
    let machine = own_machine(&p, &cfg)?;
    let keys = cfg.state_dir.join("keys");
    let current = public_named(&p, &keys, node_run::key_name(KeyKind::Device))
        .map_err(|e| Fail::no(format!("this machine's device key: {e}")))?;
    let next = next_device_public(&p, &keys).map_err(|e| {
        Fail::no(format!(
            "no next device key ({e}): make it first with `sudo k5net key --device --next`"
        ))
    })?;
    let me = peer_id(&p, &current);
    running_was_given(daemon_status(&cfg.socket).as_deref(), &peer_id(&p, &next))?;
    let state = machine.log().state();
    let change = replacement(&p, state, &me, &next)?;
    let name = state
        .members
        .iter()
        .find(|m| m.peer_id == me)
        .map_or_else(|| short(&me), |m| name_text(&m.name));
    let (_, bytes) = change.encode();
    let path = o.one("out")?.map_or_else(
        || PathBuf::from(format!("k5net-{name}.rekey")),
        PathBuf::from,
    );
    write_new(&path, &bytes, 0o600)?;
    writeln!(
        out,
        "the device-key replacement of {name}: peer id {} becomes {}; the new device key's \
         fingerprint {}\nwritten to {}: carry it to an approver, who runs `k5net approve rekey {}` \
         (two approvals; control 3.4). This machine goes on with its current key until the \
         entry is applied.",
        short(&me),
        short(&peer_id(&p, &next)),
        hybrid_fp(&p, &next),
        path.display(),
        path.display()
    )
    .map_err(|e| Fail::no(e.to_string()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::running_was_given;

    /// `rekey request` against the running daemon: none running, or one whose status
    /// names the key, goes on; one given another key or none is refused, saying to
    /// restart it.
    #[test]
    fn a_request_waits_for_a_daemon_given_the_next_key() {
        let next = [0x5A; 16];
        let named = format!(
            "{{\"node\":{{\"device_key_next\":\"{}\"}}}}",
            crate::hex::encode(&next)
        );
        assert!(running_was_given(None, &next).is_ok(), "no daemon running");
        assert!(running_was_given(Some(&named), &next).is_ok());
        for status in [
            "{\"node\":{\"device_key_next\":\"\"}}".to_string(),
            named.replace("5a5a", "5b5b"),
            String::new(),
        ] {
            let refused = running_was_given(Some(&status), &next).expect_err("refused");
            assert!(
                refused.msg.contains("Restart it first"),
                "{status}: {refused:?}"
            );
        }
    }
}
