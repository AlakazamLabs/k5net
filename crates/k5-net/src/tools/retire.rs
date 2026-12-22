//! The retiring re-root after a switch (control §5.4; run
//! after every switch). The moved key, which was on the laptop and passed through its
//! memory, is replaced by a brand-new signer key made on the signer's host, where it will
//! be used and from which it never moves.
//!
//! ```text
//! the signer host:  k5net key --signer [--sealed] --next     the brand-new key, beside
//!                                                           the one in use
//! ADMIN:            k5net reroot build <plan>                plan line `signer new <file>`
//! two approvers:    k5net approve <file> --approver <name>   the "two tokens" form
//! the signer host:  k5net reroot cosign-new <approved-file>  co-signed by the brand-new key
//! ```
//!
//! **Said on every screen and prompt:** a brand-new signer key: two approvals, held one
//! day, and stopped if a signer key of this network objects. For those 86,400 seconds the
//! signer co-signs no ordinary entry (`SUBMIT_RESULT` 9); removal by suspension still works.
//! At the hold's end every machine applies it; the signer's daemon then signs with the
//! brand-new key (it lends the key the working state names as active) and the moved key
//! goes. After it, every copy of the moved seed opens a key every machine refuses (a key
//! that was a signer signs nothing that is accepted, and a re-root naming it again is
//! refused outright).

use std::fs;
use std::io::Write;
use std::path::PathBuf;

use k5control::entry::{Approval, Change, SignedEntry};
use k5control::sig::{HybridSecret, Rnd};
use k5p_crypto::Provider;

use super::{Fail, Opts, Os, load_config, own_machine, short, write_new};
use crate::hex;
use crate::node::run::{NEXT_SIGNER_KEY, read_key_named};

/// The sentence every screen and prompt of the retiring re-root carries, whole.
pub const BRAND_NEW: &str = "a brand-new signer key: two approvals, held one day, and stopped \
if a signer key of this network objects";

/// The note of the re-root positions the brand-new key has co-signed (one for each
/// `prev`, as the signer's own rule), in the state directory.
pub const NOTE: &str = "signer-next.record";

/// `k5net reroot cosign-new <approved-file> [--confirm <entry id>] [--out FILE]` on the
/// signer's host.
pub fn cosign_new<P: Provider>(p: &P, args: &[String], out: &mut dyn Write) -> Result<(), Fail> {
    let o = Opts::parse(args, &["confirm", "out", "config"], &[])?;
    let [approved] = &o.words[..] else {
        return Err(Fail::usage(super::reroot::USAGE));
    };
    let cfg = load_config(&o.config()?)?;
    let machine = own_machine(p, &cfg)?;
    let log = machine.log();
    let bytes = fs::read(approved).map_err(|e| Fail::no(format!("{approved}: {e}")))?;
    let mut entry = SignedEntry::decode(&bytes)
        .map_err(|m| Fail::no(format!("{approved}: not a signed entry ({m:?})")))?;
    if entry.cosign.is_some() {
        return Err(Fail::no(format!("{approved}: it is co-signed already")));
    }
    entry.cosign = None;
    // The brand-new key, as this host keeps it: sealed as the credential
    // `signer-key-next` beside the signer's, or the file `keys/signer-key-next`.
    let next = if cfg.signer_key_sealed {
        let path = cfg
            .signer_credential
            .parent()
            .unwrap_or(std::path::Path::new("/"))
            .join(format!("{NEXT_SIGNER_KEY}.cred"));
        let b = crate::sealed::open_named(&path, NEXT_SIGNER_KEY, crate::node::run::KEY_FILE_LEN)
            .map_err(Fail::no)?;
        if b.len() != crate::node::run::KEY_FILE_LEN || b[0] != crate::node::run::KEY_FILE_VERSION {
            return Err(Fail::no(format!("{}: not a signer key", path.display())));
        }
        crate::node::SigningKey::new(k5p_crypto::Zeroizing::new(b[1..].to_vec()))
    } else {
        let dir = cfg.state_dir.join("keys");
        read_key_named(&dir, NEXT_SIGNER_KEY, &[0o600], "a key file is mode 0600").map_err(|e| {
            Fail::no(format!(
                "{}: {e} (`k5net key --signer --next` makes it)",
                dir.join(NEXT_SIGNER_KEY).display()
            ))
        })?
    };
    let seed: &[u8; 32] = next
        .bytes()
        .try_into()
        .map_err(|_| Fail::no("the next signer key's seed is 32 bytes"))?;
    let key = HybridSecret::from_seed(p, seed)
        .map_err(|_| Fail::no("the next signer key made no key"))?;
    let Ok(Change::Reroot {
        state, base_epoch, ..
    }) = entry.body.change(p)
    else {
        return Err(Fail::no("not a re-root. Nothing was signed"));
    };
    if &state.signer != key.public() {
        return Err(Fail::no(
            "the re-root does not name this host's brand-new key as active. Nothing was signed",
        ));
    }
    if machine.signer_keys().contains(&state.signer) {
        return Err(Fail::no(
            "the key it names is one a state this machine holds named as a signer key: not \
             brand-new (control §4.3 step 3). Nothing was signed",
        ));
    }
    // The signer's own steps on its own head (control §4.3): its prev, base_epoch, vetoes
    // and lifts; two token approvals by keys of the base; the state well formed.
    if entry.body.prev != log.head() {
        return Err(Fail::no(format!(
            "its prev is not this machine's head ({}). Nothing was signed",
            short(&log.head())
        )));
    }
    if base_epoch != log.last_reroot_epoch() {
        return Err(Fail::no(
            "its base_epoch is not this machine's last re-root's. Nothing was signed",
        ));
    }
    let tokens = entry
        .approvals
        .iter()
        .filter(|a| matches!(a, Approval::Keyed(r, _) if matches!(r[0], 1 | 2)))
        .count();
    if tokens != 2 || entry.approvals.len() != 2 {
        return Err(Fail::no(
            "a brand-new signer key needs two token approvals and no other form (control §4.3 \
             step 3). Nothing was signed",
        ));
    }
    machine.judge_submitted_reroot(p, &entry).map_err(|why| {
        Fail::no(format!(
            "refused by the roster's own rule: {}. Nothing was signed",
            super::reroot::refusal_text(&why)
        ))
    })?;
    k5roster::approve::review(p, &machine, &entry.body.encode(), None).map_err(|r| {
        Fail::no(format!(
            "refused: {}. Nothing was signed",
            super::approve::refused_text(&r)
        ))
    })?;
    let id = entry.body.entry_id(p);
    let hex_id = hex::encode(&id);
    // One re-root for one prev, saved before the signature.
    let note = cfg.state_dir.join(NOTE);
    let noted = fs::read_to_string(&note).unwrap_or_default();
    let prev = hex::encode(&entry.body.prev);
    if let Some(other) = noted
        .lines()
        .filter_map(|l| l.split_once(' '))
        .find(|(p, e)| *p == prev && *e != hex_id)
    {
        return Err(Fail::no(format!(
            "the brand-new key co-signed another re-root on this head already ({}): never a \
             second. Nothing was signed",
            &other.1[..8.min(other.1.len())]
        )));
    }
    let shown = k5roster::approve::review(p, &machine, &entry.body.encode(), None)
        .map_err(|r| Fail::no(super::approve::refused_text(&r)))?;
    let view = super::reroot::Screen::of(p, &machine, &entry.body, &shown, BRAND_NEW);
    let _ = writeln!(
        out,
        "{}  co-sign with this host's brand-new key: {BRAND_NEW}",
        view.text()
    );
    let Some(confirm) = o.one("confirm")? else {
        let _ = writeln!(
            out,
            "nothing was signed. To co-sign exactly this re-root: the same command with \
             --confirm {hex_id}"
        );
        return Ok(());
    };
    if !confirm.eq_ignore_ascii_case(&hex_id) {
        return Err(Fail::no(format!(
            "--confirm {confirm} is not this re-root's entry id {hex_id}. Nothing was signed"
        )));
    }
    let file = o.one("out")?.map_or_else(
        || PathBuf::from(format!("k5net-{}.cosigned", &hex_id[..8])),
        PathBuf::from,
    );
    if !noted.contains(&format!("{prev} {hex_id}")) {
        let mut text = noted.clone();
        text.push_str(&format!("{prev} {hex_id}\n"));
        crate::node::disk::atomic_write(&cfg.state_dir, NOTE, text.as_bytes())
            .map_err(|e| Fail::no(format!("{}: {e}", note.display())))?;
    }
    let sig = key
        .sign(b"k5r cosign", &entry.cosign_object(), Rnd::fresh(&mut Os))
        .map_err(|_| Fail::no("the brand-new key could not sign"))?;
    entry.cosign = Some(sig);
    entry
        .verify_cosign(key.public())
        .map_err(|_| Fail::no("the co-signature does not verify: not used"))?;
    write_new(&file, &entry.encode(), 0o600)?;
    write_new(
        &PathBuf::from(format!("{}.file", file.display())),
        &super::handover::importable(p, &entry.encode())?,
        0o644,
    )?;
    let _ = writeln!(
        out,
        "co-signed by the brand-new key: {}\nnext: publish it (`k5net import {}.file`); every machine \
         holds it for 86,400 seconds, and its daemon here signs with the brand-new key once it \
         is applied",
        file.display(),
        file.display()
    );
    Ok(())
}
