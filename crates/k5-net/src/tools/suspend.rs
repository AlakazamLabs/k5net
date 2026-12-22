//! `k5net suspend` and `k5net reinstate`: the owner's side of a suspension (control §7).
//! A lost or stolen machine is cut off by one command and one approval, with the signer
//! down too; it is let back in by two approvals and the signer.
//!
//! ```text
//! k5net suspend <machine> --approver <name>    makes the notice, has it approved (Touch
//!                                              ID says which machine) and gives it to
//!                                              this machine's daemon
//! k5net suspend --from <file> [--approver …]   a notice from a file: approves it if it
//!                                              needs one more, then gives it
//! k5net reinstate <machine> --approver <name>  change 0x08, by `k5net approve`'s path
//! ```
//!
//! **What `suspend` does, in order.** Everything that can refuse comes before anyone is
//! asked to approve:
//! 1. it reads this machine's own verified roster and finds the machine in it: unknown,
//!    or suspended here already, is refused;
//! 2. it builds the notice (control §7): a random id, and the epoch of the last re-root
//!    this machine applied, never a held one's. Or it reads one from a file (§5.1) and
//!    checks every approval it carries;
//! 3. it judges the notice as this machine would once it is signed, less the approvals
//!    still to come (k5-roster's `judge_notice_unsigned`), which also says how many
//!    approvals the target needs: two for a hub or the signer's machine, one otherwise;
//! 4. cutting off this very machine, or one whose role is admin, needs a switch of its
//!    own (`--this-machine`, `--approver-machine`), and the refusal says what it means;
//! 5. **stale knowledge** (control §7): with no `HEAD` from a hub or the signer in the
//!    last [`HEAD_FRESH_S`] seconds nothing is signed, unless `--stale` says to go ahead;
//! 6. it shows the screen. An approver's Touch ID then says the same; with key files (the
//!    test network, which has no such prompt) `--confirm <peer id>` is the yes;
//! 7. signed whole, the notice is taken by this machine's own roster rule, written to a
//!    file, given to this machine's daemon, and what is KNOWN is said: that this daemon
//!    acted on it, and how many machines it has sent it to. A notice that still needs an
//!    approval is written as a `.partial` for the next approver.
//!
//! **Nothing here holds a key.** Approvals are `k5net approve`'s: an approver Mac's Secure
//! Enclave ([`KeySource`]) or the test network's key files ([`Token`]).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use k5control::entry::Change;
use k5control::file::{self, Message};
use k5control::objects::Notice;
use k5control::sig::TOKEN_SIG_LEN;
use k5control::state::{KEY_RECORD_LEN, State};
use k5net_ctl::cli;
use k5net_ctl::local::{Body, Command, Request2};
use k5p_crypto::Provider;
use k5roster::approve::Refused;
use k5roster::notice::{Noted, NoticeRefusal, Unsigned};
use k5roster::reroot::{Did, Machine};

use super::approver::{self, ApprovalKey, KeySource, Prepared, approve_with};
use super::{
    BANNER, Fail, Opts, Token, listed_key_fp, load_config, own_machine, require_test_network,
    short, state_name, who_text, write_new,
};
use crate::config::Config;
use crate::control::LAST_HEAD;
use crate::hex;
use crate::node::run::device_peer_id;
use crate::node::suspensions::{SUSPENSION, given_in, notices_in};

/// The usage.
pub const USAGE: &str = "\
usage (an approver Mac: --approver <name>; the test network: --token <key-file>...):
  k5net suspend <name | peer id> --approver <name>      cuts the machine off at once: one approval (two for a hub or the signer's machine)
  k5net suspend <name | peer id> --token <key-file>... --confirm <peer id>
  k5net suspend --from <file> [--approver <name> | --token <key-file>... --confirm <peer id>]      a notice from a file: adds an approval it still needs, then gives it to this machine's daemon
      --show              shows what it would do and stops: nothing is signed or given
      --stale             go ahead though no hub or signer was heard in the last 300 s
      --this-machine      the machine to cut off is this very one
      --approver-machine  the machine to cut off is an approver's own (role admin)
      --out FILE          where the notice's file goes (default: this machine's state directory)
      --file-only         writes the file and gives nothing to the daemon
      --config PATH, --approver-dir DIR
  k5net reinstate <name | peer id> (--approver <name> | --token <key-file>...) [--notice <id>]... [--confirm <entry id>] ...      lets it back in: two approvals and the signer (the options of `k5net approve`)";

/// How recently this machine must have heard a hub or the signer before a notice is
/// signed, in seconds (control §7, "The tool won't sign a notice on stale knowledge").
pub const HEAD_FRESH_S: u64 = 300;

/// The most notices one reinstate lists (control §2.3, `0x08`).
const MAX_LIFTED: usize = 16;

/// How long the tool waits to see the daemon send the notice on, once its state is saved.
const GIVEN_WAIT: Duration = Duration::from_secs(3);

/// `k5net suspend …`: approver keys from this Mac's Enclave.
pub fn main(args: &[String], out: &mut dyn Write) -> Result<(), Fail> {
    let p = k5p_crypto::Selected::at_start_up().provider;
    run(&p, args, out, &approver::Enclave)
}

/// `k5net reinstate …`: approver keys from this Mac's Enclave.
pub fn reinstate_main(args: &[String], out: &mut dyn Write) -> Result<(), Fail> {
    let p = k5p_crypto::Selected::at_start_up().provider;
    reinstate(&p, args, out, &approver::Enclave)
}

/// `k5net reinstate <machine> …` is `k5net approve reinstate <machine> …`: an ordinary
/// entry, approved and sent as every other.
pub fn reinstate<P: Provider>(
    p: &P,
    args: &[String],
    out: &mut dyn Write,
    keys: &dyn KeySource,
) -> Result<(), Fail> {
    let mut all = vec!["reinstate".to_string()];
    all.extend(args.iter().cloned());
    super::approve::run(p, &all, out, keys)
}

/// The machine `text` names in `st`: a member's whole name, or at least 4 digits a
/// member's or a hub's `peer_id` begins with.
pub fn machine_named(st: &State, text: &str) -> Result<[u8; 16], Fail> {
    if let Some(m) = state_name(text).and_then(|n| st.members.iter().find(|m| m.name == n)) {
        return Ok(m.peer_id);
    }
    let t = text.to_ascii_lowercase();
    let ids: Vec<[u8; 16]> = st
        .members
        .iter()
        .map(|m| m.peer_id)
        .chain(st.hubs.iter().map(|h| h.peer_id))
        .filter(|id| t.len() >= 4 && hex::encode(id).starts_with(&t))
        .collect();
    match ids[..] {
        [id] => Ok(id),
        [] => Err(Fail::no(format!(
            "{text}: this machine's roster has no single member of that name, and no member \
             or hub whose peer id begins so"
        ))),
        _ => Err(Fail::no(format!(
            "{text}: {} machines' peer ids begin so: give more digits",
            ids.len()
        ))),
    }
}

/// Why this machine would not act on a notice, in words.
pub fn unsigned_text(why: &Unsigned) -> String {
    match why {
        Unsigned::Refused(r) => refusal_text(r).into(),
        Unsigned::EpochAhead => "its epoch is above this machine's last re-root: it names a \
                                 re-root this machine does not have"
            .into(),
        Unsigned::KeyFull(key) => format!(
            "the approval key whose record is {} has 64 suspensions in force already, the \
             most one key may",
            hex::encode(key)
        ),
    }
}

fn refusal_text(r: &NoticeRefusal) -> &'static str {
    match r {
        NoticeRefusal::Malformed(_) => "the bytes are not a suspension notice",
        NoticeRefusal::Network => "it is for another network",
        NoticeRefusal::Signature => {
            "an approval in it does not verify: it was forged, or the notice was changed"
        }
        NoticeRefusal::Epoch => {
            "its epoch is not that of this machine's last re-root, nor the one that re-root \
             names as its base: a re-root has ended it"
        }
        NoticeRefusal::Approvals => {
            "it is not approved by enough approval keys of this network: one for an ordinary \
             member, two for a hub or the signer's machine"
        }
        NoticeRefusal::Lifted => "it was lifted by a reinstate, and a lifted notice stays dead",
        NoticeRefusal::Target => {
            "the machine it names is no member or hub of this network now (it was removed, or \
             its key was replaced)"
        }
        NoticeRefusal::Repeat => "that machine is suspended here already",
        NoticeRefusal::KeptFull => "this machine keeps no more notices of a re-root it lacks",
    }
}

/// What cutting `peer` off means beyond an ordinary member, one line each: for the
/// screen and the approver's prompt. `me`: this machine.
pub fn consequences(st: &State, me: Option<&[u8; 16]>, peer: &[u8; 16]) -> Vec<String> {
    let role = st
        .members
        .iter()
        .find(|m| &m.peer_id == peer)
        .map(|m| m.role);
    let mut lines = Vec::new();
    if me == Some(peer) {
        lines.push(
            "it is THIS MACHINE: it loses every other machine at once, and comes back only by a \
             reinstate that other approvers approve"
                .to_string(),
        );
    }
    if st.hubs.iter().any(|h| &h.peer_id == peer) {
        lines.push(
            "it is a HUB: every path through it ends at once; if no other hub is up, nothing \
             new reaches the other machines"
                .to_string(),
        );
    }
    match role {
        Some(5) => lines.push(
            "it is the SIGNER's machine: while it is cut off nothing can be added, changed or \
             reinstated over the network; the way on is its standby (`k5net standby`)"
                .to_string(),
        ),
        Some(1) => lines.push(
            "its role is admin, an APPROVER'S OWN MACHINE: this does not take its approval key \
             away; whoever can use that key can still approve until a re-root drops it (`k5net \
             reroot build`)"
                .to_string(),
        ),
        _ => {}
    }
    lines
}

/// The prompt of an approver's own unlock (Touch ID): which machine, that it is at once,
/// and what undoing takes. `have`: the approvals the notice carries already.
pub fn prompt_text(
    machine: &Machine,
    notice: &Notice,
    digest: &[u8; 32],
    have: usize,
    need: usize,
) -> String {
    let st = machine.log().state();
    approver::bounded_prompt(
        format!(
            "CUT OFF {} from k5net network {}, AT ONCE: every machine this reaches drops it. \
             Undoing it takes two approvals and the signer. Approval {} of {need}; notice {}, \
             epoch {}, digest {}",
            who_text(st, &notice.peer_id),
            short(&notice.network_id),
            have + 1,
            hex::encode(&notice.notice_id),
            notice.epoch,
            hex::encode(digest)
        ),
        &consequences(st, None, &notice.peer_id),
    )
}

/// The one notice in a file: the container of control §5.1, or the notice's bare bytes.
fn read_notice(path: &Path) -> Result<Notice, Fail> {
    let shown = path.display();
    let no = |what: String| Fail::no(format!("{shown}: {what}. Nothing was signed or given"));
    let meta = std::fs::metadata(path).map_err(|e| no(e.to_string()))?;
    if !meta.is_file() || meta.len() > 4096 {
        return Err(no("not a suspension notice's file".into()));
    }
    let bytes = std::fs::read(path).map_err(|e| no(e.to_string()))?;
    let body = match file::read(&bytes).as_deref() {
        Ok([m]) if m.ctype == SUSPENSION => m.body.clone(),
        Ok([_, ..]) => return Err(no("not one suspension notice and nothing else".into())),
        _ => bytes,
    };
    Notice::decode(&body).map_err(|m| no(format!("not a suspension notice ({m:?})")))
}

/// A notice as the file of control §5.1, which `k5net suspend --from` and `k5net import`
/// both read.
fn notice_file(notice: &Notice) -> Result<Vec<u8>, Fail> {
    file::write(&[Message {
        ctype: SUSPENSION,
        body: notice.encode(),
    }])
    .map_err(|m| Fail::no(format!("the notice does not fit a file ({m:?})")))
}

/// `k5net status` of this machine's daemon.
fn daemon_status(cfg: &Config) -> Result<String, String> {
    let args = [
        "--socket".to_string(),
        cfg.socket.display().to_string(),
        "status".to_string(),
    ];
    let (mut out, mut err) = (Vec::new(), Vec::new());
    if cli::run(&args, &mut out, &mut err) != 0 {
        return Err(format!(
            "this machine's daemon did not answer: {}",
            String::from_utf8_lossy(&err).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Why this machine's knowledge is stale, by its daemon's status; `None` if it heard a
/// hub or the signer lately enough.
fn stale(status: &Result<String, String>) -> Option<String> {
    let status = match status {
        Ok(t) => t,
        Err(why) => return Some(why.clone()),
    };
    let Some(said) = status
        .lines()
        .find_map(|l| l.trim_start().strip_prefix(LAST_HEAD))
    else {
        return Some("this machine's daemon does not say when it last heard a hub".into());
    };
    let digits: String = said.chars().take_while(char::is_ascii_digit).collect();
    match digits.parse::<u64>() {
        Ok(s) if s <= HEAD_FRESH_S => None,
        Ok(s) => Some(format!("the last HEAD came {s} s ago")),
        Err(_) => Some("no HEAD has come since this machine's daemon started".into()),
    }
}

/// Gives the notice to this machine's daemon: its words, or why it was not taken.
fn give(cfg: &Config, notice: &Notice) -> Result<(), String> {
    let req = Request2 {
        command: Command::Publish,
        json: false,
        all: false,
        param: u16::from(SUSPENSION),
        arg: String::new(),
        confirm: None,
        body: Body::Bytes(notice.encode()),
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = cli::send2(&cfg.socket, &req, &mut out, &mut err);
    let said = String::from_utf8_lossy(if code == 0 { &out } else { &err })
        .trim()
        .to_string();
    if code == 0 && (said.starts_with("acted on") || said == "held already") {
        Ok(())
    } else {
        Err(said)
    }
}

/// The hubs and the other machines the daemon has sent the notice to, once it has saved
/// it (it passes a notice on only then), or what it says after [`GIVEN_WAIT`].
fn given_to(cfg: &Config, notice: &Notice) -> Option<(usize, usize)> {
    let end = Instant::now() + GIVEN_WAIT;
    loop {
        let given = daemon_status(cfg)
            .ok()
            .and_then(|s| given_in(&s, &notice.notice_id));
        if given.is_some_and(|(h, o)| h + o > 0) || Instant::now() >= end {
            return given;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// "2 hubs and 1 other machine".
fn counted(hubs: usize, others: usize) -> String {
    let n = |n: usize, what: &str| format!("{n} {what}{}", if n == 1 { "" } else { "s" });
    format!("{} and {}", n(hubs, "hub"), n(others, "other machine"))
}

/// The keys an approval is asked of: one approver's, or the test network's key files.
enum Keys {
    Approver(Box<dyn ApprovalKey>, String),
    Files(Vec<Token>),
}

impl Keys {
    fn records(&self) -> Vec<[u8; KEY_RECORD_LEN]> {
        match self {
            Keys::Approver(k, _) => vec![k.record()],
            Keys::Files(t) => t.iter().map(|t| t.record).collect(),
        }
    }
}

/// `k5net suspend …` with approval keys from `keys` (the program: this Mac's Enclave).
pub fn run<P: Provider>(
    p: &P,
    args: &[String],
    out: &mut dyn Write,
    keys: &dyn KeySource,
) -> Result<(), Fail> {
    let o = Opts::parse(
        args,
        &[
            "token",
            "approver",
            "approver-dir",
            "confirm",
            "out",
            "config",
            "from",
        ],
        &[
            "show",
            "stale",
            "this-machine",
            "approver-machine",
            "file-only",
        ],
    )?;
    let from = o.one("from")?;
    let named = match (&o.words[..], from) {
        ([one], None) => Some(one.as_str()),
        ([], Some(_)) => None,
        _ => return Err(Fail::usage(USAGE)),
    };
    let approver_name = o.one("approver")?;
    let token_files = o.all("token");
    if approver_name.is_some() && !token_files.is_empty() {
        return Err(Fail::usage(format!(
            "--approver or --token, not both\n{USAGE}"
        )));
    }
    let cfg = load_config(&o.config()?)?;
    let machine = own_machine(p, &cfg)?;
    if !token_files.is_empty() {
        require_test_network(&cfg, &machine)?;
    }
    let log = machine.log();
    let st = log.state();
    let keys_dir = cfg.state_dir.join("keys");
    let me = device_peer_id(p, &keys_dir)
        .map_err(|e| Fail::no(format!("{}: {e}", keys_dir.display())))?;

    // ---- The notice: built here, or read.
    let mut notice = match (named, from) {
        (Some(word), _) => {
            let mut notice_id = [0u8; 8];
            crate::random::os_random(&mut notice_id)
                .map_err(|e| Fail::no(format!("the generator: {e}")))?;
            Notice {
                network_id: log.network_id(),
                notice_id,
                peer_id: machine_named(st, word)?,
                epoch: log.last_reroot_epoch(),
                approvals: Vec::new(),
            }
        }
        (None, Some(file)) => {
            let n = read_notice(Path::new(file))?;
            n.verify(p).map_err(|_| {
                Fail::no(format!(
                    "{file}: {}. Nothing was shown, signed or given",
                    refusal_text(&NoticeRefusal::Signature)
                ))
            })?;
            n
        }
        (None, None) => return Err(Fail::usage(USAGE)),
    };
    let peer = notice.peer_id;
    let who = who_text(st, &peer);
    if let Some(n) = machine.notices().iter().find(|n| n.peer_id == peer) {
        return Err(Fail::no(format!(
            "{who} is suspended already: notice {} is in force at this machine, and every new \
             session is given it. Nothing was signed or given. `k5net status` shows it; `k5net \
             export notice {} <file>` writes it to a file to carry by hand",
            hex::encode(&n.notice_id),
            hex::encode(&n.notice_id)
        )));
    }
    let need = machine.judge_notice_unsigned(p, &notice).map_err(|why| {
        Fail::no(format!(
            "refused: {}. Nothing was signed or given",
            unsigned_text(&why)
        ))
    })?;
    let have = notice.approvals.len();

    // ---- A yes of its own for this machine, and for an approver's.
    let meaning = consequences(st, Some(&me), &peer);
    let admin = st.members.iter().any(|m| m.peer_id == peer && m.role == 1);
    let switch = match (peer == me, admin) {
        (true, _) => Some("this-machine"),
        (false, true) => Some("approver-machine"),
        _ => None,
    };
    if let Some(switch) = switch.filter(|s| !o.has(s)) {
        return Err(Fail::no(format!(
            "{who}: {}. If that is what you want, give --{switch} too. Nothing was signed or \
             given",
            meaning.join("; and ")
        )));
    }

    // ---- Who approves, and on what knowledge.
    let signing = have < need;
    let left = need.saturating_sub(have);
    if signing && approver_name.is_none() && token_files.is_empty() {
        return Err(Fail::usage(format!(
            "cutting off {who} needs {need} approval(s), and {have} are given: --approver \
             <name> (an approver Mac) or --token <key-file>... (the test network)\n{USAGE}"
        )));
    }
    if !signing && (approver_name.is_some() || !token_files.is_empty()) {
        return Err(Fail::no(format!(
            "this notice has the {need} approval(s) it needs already: run it without an \
             approval key. Nothing was signed or given"
        )));
    }
    if signing && !token_files.is_empty() && token_files.len() != left {
        return Err(Fail::no(format!(
            "cutting off {who} needs exactly {left} more approval(s), and {} key file(s) were \
             given. Nothing was signed",
            token_files.len()
        )));
    }
    let mut going_ahead = None;
    if signing && let Some(why) = stale(&daemon_status(&cfg)) {
        if !o.has("stale") {
            return Err(Fail::no(format!(
                "refused on stale knowledge: {why}. With no HEAD from a hub or the signer in \
                 the last {HEAD_FRESH_S} s this machine may not know of a re-root, and a notice \
                 stamped below one ends when that re-root is applied (control §7). Nothing was \
                 signed. Wait until `k5net status` shows a fresh HEAD, or give --stale to go \
                 ahead all the same"
            )));
        }
        going_ahead = Some(why);
    }
    let asked = match (signing, approver_name) {
        (false, _) => None,
        (true, Some(name)) => Some(Keys::Approver(
            keys.open(&approver::dir_of(&o)?, name)?,
            name.to_string(),
        )),
        (true, None) => Some(Keys::Files(
            token_files
                .iter()
                .map(|f| Token::read(p, Path::new(f)))
                .collect::<Result<_, _>>()?,
        )),
    };
    let records = asked.as_ref().map_or_else(Vec::new, Keys::records);
    let mut prepared = Vec::new();
    for (i, record) in records.iter().enumerate() {
        if !st.admin.contains(record) || !matches!(record[0], 1 | 2) {
            return Err(Fail::no(format!(
                "the approval key {} is no approval key of this network. Nothing was shown or \
                 signed",
                listed_key_fp(p, log, record)
            )));
        }
        if records[..i].contains(record) || notice.approvals.iter().any(|(k, _)| k == record) {
            return Err(Fail::no(format!(
                "the approval key {} has approved this notice already: the {need} approvals are \
                 by different keys. Nothing was signed",
                listed_key_fp(p, log, record)
            )));
        }
        let (one, _) = Prepared::notice(p, &machine, &notice.signed_part(), record, have + i)
            .map_err(|r: Refused| {
                Fail::no(format!(
                    "refused: {}. Nothing was signed",
                    super::approve::refused_text(&r)
                ))
            })?;
        prepared.push(one);
    }

    // ---- The screen.
    let network = short(&notice.network_id);
    let mut screen = String::new();
    if matches!(asked, Some(Keys::Files(_))) {
        screen.push_str(&format!("{BANNER}\n\n"));
    }
    screen.push_str(&format!(
        "CUT OFF {who} from network {network}\n  its whole peer id: {}\n  at once: every machine \
         that gets this notice drops it, and carries nothing to it or from it\n  undoing it \
         takes two approvals and the signer (`k5net reinstate`)\n  what is already on that \
         machine is not erased or protected\n",
        hex::encode(&peer)
    ));
    for line in &meaning {
        screen.push_str(&format!("  {line}\n"));
    }
    screen.push_str(&format!(
        "  needs {need} approval(s); it has {have}\n  notice {}, epoch {} (this machine's last \
         re-root), digest {}\n",
        hex::encode(&notice.notice_id),
        notice.epoch,
        hex::encode(&notice.digest(p))
    ));
    for (key, _) in &notice.approvals {
        screen.push_str(&format!("  approved by {}\n", listed_key_fp(p, log, key)));
    }
    if let Some(why) = &going_ahead {
        screen.push_str(&format!(
            "  GOING AHEAD ON STALE KNOWLEDGE (--stale): {why}\n"
        ));
    }
    let _ = out.write_all(screen.as_bytes());
    if o.has("show") {
        let _ = writeln!(out, "nothing was signed or given (--show)");
        return Ok(());
    }
    let confirm = o.one("confirm")?;
    if let Some(c) = confirm
        && !c.eq_ignore_ascii_case(&hex::encode(&peer))
    {
        return Err(Fail::no(format!(
            "--confirm {c} is not the peer id of the machine shown. Nothing was signed or given"
        )));
    }
    if matches!(asked, Some(Keys::Files(_))) && confirm.is_none() {
        let _ = writeln!(
            out,
            "nothing was signed. To cut off exactly this machine: the same command with \
             --confirm {}",
            hex::encode(&peer)
        );
        return Ok(());
    }

    // ---- The approvals, and the notice's file.
    let mut saved_at = from.map(PathBuf::from);
    if let Some(asked) = &asked {
        let whole = have + records.len() >= need;
        let path = o.one("out")?.map_or_else(
            || {
                cfg.state_dir.join(format!(
                    "k5net-suspend-{}.{}",
                    hex::encode(&notice.notice_id),
                    if whole { "notice" } else { "partial" }
                ))
            },
            PathBuf::from,
        );
        if path.exists() {
            return Err(Fail::no(format!(
                "{} exists: a tool never writes over a file. Nothing was signed",
                path.display()
            )));
        }
        for (i, one) in prepared.iter().enumerate() {
            let sig: [u8; TOKEN_SIG_LEN] = match asked {
                Keys::Approver(key, _) => approve_with(&**key, one)?,
                Keys::Files(files) => files[i].sign(one.digest())?,
            };
            notice.approvals.push((*one.record(), sig));
        }
        notice.approvals.sort_by_key(|(key, _)| *key);
        notice
            .verify(p)
            .map_err(|_| Fail::no("the signed notice does not verify: it is not used"))?;
        if whole {
            taken_here(p, &cfg, &notice)?;
        }
        write_new(&path, &notice_file(&notice)?, 0o600)?;
        if !whole {
            let _ = writeln!(
                out,
                "approved by {} of the {need} approvals it needs{}: written to {}. {who} is NOT \
                 cut off yet\nnext: carry the file to another approver's machine and run there: \
                 `k5net suspend --from <file> --approver <name>`",
                notice.approvals.len(),
                match asked {
                    Keys::Approver(_, name) => format!(" ({name})"),
                    Keys::Files(_) => String::new(),
                },
                path.display()
            );
            return Ok(());
        }
        saved_at = Some(path);
    } else {
        taken_here(p, &cfg, &notice)?;
    }
    let saved = saved_at.map_or_else(String::new, |f| f.display().to_string());
    if o.has("file-only") {
        let _ = writeln!(
            out,
            "the notice is in {saved}, whole. Nothing was given to this machine's daemon \
             (--file-only): {who} is NOT cut off until a machine of the network takes the file \
             (`k5net suspend --from <file>`)"
        );
        return Ok(());
    }

    // ---- To this machine's daemon, which spreads it.
    give(&cfg, &notice).map_err(|why| {
        Fail::no(format!(
            "the notice is approved and is in {saved}, but this machine's daemon did not take \
             it: {why}. {who} is NOT cut off by this machine. Give it again with `k5net suspend \
             --from {saved}`, here or on any other machine of the network"
        ))
    })?;
    let _ = writeln!(
        out,
        "cut off at this machine: its daemon has acted on the notice and dropped {who}"
    );
    let _ = match given_to(&cfg, &notice) {
        Some((h, m)) if h + m > 0 => writeln!(
            out,
            "sent on to {}. Each acts on it when it arrives and passes it on; whether it \
             arrived is not known here. A machine that is off or out of reach gets it with its \
             next session",
            counted(h, m)
        ),
        _ => writeln!(
            out,
            "sent on to NO OTHER MACHINE yet: this one holds no session with any. Every new \
             session is given it; to be quicker, carry the file to another machine and run \
             `k5net suspend --from <file>` there"
        ),
    };
    let _ = writeln!(
        out,
        "the notice's file: {saved}\n`k5net status` shows the suspension; `k5net reinstate` \
         undoes it (two approvals and the signer)"
    );
    Ok(())
}

/// This machine's own roster rule takes the whole notice (its signatures, its epoch, its
/// approvals), or why not.
fn taken_here<P: Provider>(p: &P, cfg: &Config, notice: &Notice) -> Result<(), Fail> {
    let mut check = own_machine(p, cfg)?;
    let did = check.give_notice(p, &notice.encode(), None);
    if did.iter().any(|d| matches!(d, Did::Noted(Noted::Act(_)))) {
        return Ok(());
    }
    let why = did
        .iter()
        .find_map(|d| match d {
            Did::Noted(Noted::Refuse(_, r)) => Some(refusal_text(r).to_string()),
            Did::Noted(Noted::KeyFull(key, _)) => Some(unsigned_text(&Unsigned::KeyFull(*key))),
            _ => None,
        })
        .unwrap_or_else(|| format!("{did:?}"));
    Err(Fail::no(format!(
        "refused by this machine's own roster: {why}. Nothing was given"
    )))
}

/// The reinstate of `target` (change `0x08`): every notice known here against it. The one
/// in force in this machine's roster, the others its daemon has seen (another machine may
/// hold one of those in force, and it would come back), and those of `more` (`--notice`).
pub fn reinstatement(
    cfg: &Config,
    machine: &Machine,
    target: &str,
    more: &[&str],
    out: &mut dyn Write,
) -> Result<Change, Fail> {
    let st = machine.log().state();
    let peer = machine_named(st, target)?;
    let mut ids: Vec<[u8; 8]> = machine
        .notices()
        .iter()
        .filter(|n| n.peer_id == peer)
        .map(|n| n.notice_id)
        .collect();
    match daemon_status(cfg) {
        Ok(status) => ids.extend(notices_in(&status, &peer)),
        Err(why) => {
            let _ = writeln!(
                out,
                "note: {why}. Only the notice in this machine's saved roster is listed; if \
                 another machine shows another one against it, name it with --notice"
            );
        }
    }
    for id in more {
        ids.push(hex::decode::<8>(id).ok_or_else(|| {
            Fail::usage(format!(
                "--notice {id}: a notice id is 16 hex digits, as `k5net status` shows it"
            ))
        })?);
    }
    ids.sort_unstable();
    ids.dedup();
    ids.retain(|id| !st.lifted.contains(id));
    if ids.is_empty() {
        return Err(Fail::no(format!(
            "{} is not suspended here: no notice against it is in force at this machine, so \
             there is nothing to lift. If another machine's `k5net status` shows one, name it \
             with --notice <id>. Nothing was signed",
            who_text(st, &peer)
        )));
    }
    if ids.len() > MAX_LIFTED {
        return Err(Fail::no(format!(
            "{} notices are known against {}, and one reinstate lifts at most {MAX_LIFTED}. \
             Somebody is signing them: drop that approval key by a re-root (`k5net reroot \
             build`), which ends every notice it signed. Nothing was signed",
            ids.len(),
            who_text(st, &peer)
        )));
    }
    Ok(Change::Reinstate(ids))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The stale check reads the daemon's own line: fresh to 300 s, stale past it, with
    /// no HEAD, with no such line and with no answer.
    #[test]
    fn stale_knowledge_is_read_from_the_status() {
        let status = |said: &str| Ok(format!("up 9s\n  {LAST_HEAD}{said}\n  alarm: x"));
        assert_eq!(stale(&status("0 s ago")), None);
        assert_eq!(stale(&status("300 s ago")), None);
        for (said, want) in [
            ("301 s ago", "301 s ago"),
            ("none since this daemon started", "no HEAD has come"),
        ] {
            let why = stale(&status(said)).expect(said);
            assert!(why.contains(want), "{why}");
        }
        assert!(stale(&Ok("up 9s".into())).is_some());
        assert_eq!(stale(&Err("no daemon".into())), Some("no daemon".into()));
    }

    #[test]
    fn a_count_in_words() {
        assert_eq!(counted(1, 1), "1 hub and 1 other machine");
        assert_eq!(counted(2, 0), "2 hubs and 0 other machines");
    }
}
