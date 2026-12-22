//! The daemon, through the app's socket (`crates/k5-net-ctl/STATUS-JSON.md`): its status,
//! its doctor, the stream of status documents, and the one thing the app may change: the
//! tunnel off and on for the person at the screen (`up`, `down`), where the document says
//! `can_switch`. The daemon is the judge of who may; this app asks nothing else.
//!
//! Everything the windows get is one JSON object as text: a status or doctor document as
//! the daemon wrote it, or, when there is none, `{"app":<why>,"detail":<words>}` with
//! `why` one of `daemon_not_running` (no socket, or nobody answers on it), `refused` (the
//! daemon said no: this user is not the one at the console) or `error`; and, before the
//! stream's first answer, `waiting`, which the page shows as Loading, never as the error
//! (the design's glass-theme.md §6.5: no red flash on first open).
//!
//! **Names.** The daemon sends the roster's names; an older one says `"unknown"` for
//! every name, though it writes the members' names into the hosts file, between its
//! markers (`crates/k5-net/src/names.rs`). So a status document's `"unknown"`
//! name of this machine or a peer is filled from that block, by address
//! ([`with_names`]); a name the daemon sends is kept, and a hub (no address in the
//! document, and no name in the roster) keeps `"unknown"`. The
//! block is root's and judged by the daemon before it is written; the app reads only
//! the lines between the markers, and only `<address> <name>.k5net` lines with a name
//! control §3.3 allows. Nothing else in the document is changed, and doctor's never.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use k5net_ctl::json;
use k5net_ctl::local::{self, Command, Kind, MAX_RESPONSE, Request, Response};

/// The app's socket: the daemon's default `user-socket`.
pub fn socket_path() -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from("/var/run/k5net-app/k5net.sock")
    } else {
        PathBuf::from("/run/k5net-app/k5net.sock")
    }
}

/// The hosts file the daemon writes the names block into.
pub const HOSTS: &str = "/etc/hosts";

/// Where the app reads: the daemon's app socket, and the hosts file for the names. The
/// seam for tests (a stand-in socket and hosts file); the real one is [`Source::system`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// The daemon's app socket.
    pub socket: PathBuf,
    /// The hosts file holding the daemon's names block.
    pub hosts: PathBuf,
}

impl Source {
    /// The system's: [`socket_path`] and [`HOSTS`].
    pub fn system() -> Source {
        Source {
            socket: socket_path(),
            hosts: PathBuf::from(HOSTS),
        }
    }
}

/// How long one request may take.
const TIMEOUT: Duration = Duration::from_secs(10);
/// How long the stream waits between tries while the daemon isn't there.
pub const RETRY: Duration = Duration::from_secs(2);

/// `{"app":<why>,"detail":<detail>}`.
pub fn envelope(why: &str, detail: &str) -> String {
    format!(
        "{{\"app\":{},\"detail\":{}}}",
        json::string(why),
        json::string(detail)
    )
}

/// The envelope for a connection that failed.
fn unreachable(e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
            envelope("daemon_not_running", &e.to_string())
        }
        io::ErrorKind::PermissionDenied => envelope("refused", &e.to_string()),
        _ => envelope("error", &e.to_string()),
    }
}

/// The envelope for an answer that is not a document.
fn answer_envelope(r: &Response) -> String {
    match r.kind {
        Kind::Refused => envelope("refused", &r.text),
        _ => envelope("error", &r.text),
    }
}

fn request(command: Command) -> Vec<u8> {
    Request {
        command,
        json: true,
        all: false,
        param: 0,
        arg: String::new(),
    }
    .encode()
}

fn connect(socket: &Path) -> io::Result<UnixStream> {
    let s = UnixStream::connect(socket)?;
    s.set_read_timeout(Some(TIMEOUT))?;
    s.set_write_timeout(Some(TIMEOUT))?;
    Ok(s)
}

fn read(s: &mut UnixStream) -> io::Result<Response> {
    let body = local::read_frame(s, MAX_RESPONSE)?.ok_or_else(|| {
        io::Error::new(io::ErrorKind::UnexpectedEof, "the daemon closed the socket")
    })?;
    Response::decode(&body)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "a malformed answer"))
}

/// One request (`status` or `doctor`) to the system's daemon: the document, or an
/// envelope.
pub fn ask(command: Command) -> String {
    ask_from(&Source::system(), command)
}

/// One request (`status` or `doctor`) through `source`: the document (a status one with
/// its names filled, [`with_names`]), or an envelope.
pub fn ask_from(source: &Source, command: Command) -> String {
    let mut s = match connect(&source.socket) {
        Ok(s) => s,
        Err(e) => return unreachable(&e),
    };
    if let Err(e) = local::write_frame(&mut s, &request(command)) {
        return unreachable(&e);
    }
    match read(&mut s) {
        Ok(r) if matches!(r.kind, Kind::Done | Kind::Failed) && r.text.starts_with('{') => {
            if command == Command::Status {
                named(source, &r.text)
            } else {
                r.text
            }
        }
        Ok(r) => answer_envelope(&r),
        Err(e) => unreachable(&e),
    }
}

/// What came of a switch (`STATUS-JSON.md`, "The switch"), as the page reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Switched {
    /// The daemon did it (a `down` that left a route behind too), or it was so already.
    Done,
    /// Another `up` or `down` ended less than 2 s ago: nothing was done, ask again.
    Busy,
    /// Not from this app, or not from this user.
    Refused,
    /// It couldn't, or nobody answered.
    Failed,
}

impl Switched {
    /// The page's word.
    pub fn word(self) -> &'static str {
        match self {
            Switched::Done => "done",
            Switched::Busy => "busy",
            Switched::Refused => "refused",
            Switched::Failed => "failed",
        }
    }
}

/// How long the daemon may take to switch: its control plane has up to 5 s to let the
/// tunnel go, then the interface and the routes.
const SWITCH_TIMEOUT: Duration = Duration::from_secs(20);

/// Turns the tunnel on (`up`) or off (`down`) through `source`: the answer judged by its
/// kind first, and a refusal by the contract's `busy: `. The document follows by the
/// stream; this says only what the daemon answered.
pub fn switch_from(source: &Source, on: bool) -> Switched {
    let ask = || -> io::Result<Response> {
        let mut s = connect(&source.socket)?;
        s.set_read_timeout(Some(SWITCH_TIMEOUT))?;
        let command = if on { Command::Up } else { Command::Down };
        local::write_frame(&mut s, &request(command))?;
        read(&mut s)
    };
    match ask() {
        Ok(r) if r.kind == Kind::Done => Switched::Done,
        Ok(r) if r.kind == Kind::Refused && r.text.starts_with("busy: ") => Switched::Busy,
        Ok(r) if r.kind == Kind::Refused => Switched::Refused,
        // A `down` that left something behind failed, but the tunnel is down.
        Ok(r) if r.kind == Kind::Failed && changed(&r.text) => Switched::Done,
        Ok(_) | Err(_) => Switched::Failed,
    }
}

/// Whether an answer's JSON says the tunnel changed.
fn changed(text: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(text)
        .is_ok_and(|v| v["changed"] == serde_json::Value::Bool(true))
}

/// The daemon's names block's first marker line (`crates/k5-net/src/names.rs`, `BEGIN`).
pub const NAMES_BEGIN: &str = "# BEGIN k5net (managed by k5net: do not edit between these lines)";
/// Its last (`END`).
pub const NAMES_END: &str = "# END k5net";
/// Each name's suffix in the block.
pub const NAMES_SUFFIX: &str = ".k5net";
/// The most of the hosts file read (the daemon's own cap, `names::MAX_FILE`).
pub const MAX_HOSTS: u64 = 4 << 20;

/// Whether `name` is one control §3.3 allows: 1 to 32 of `a-z`, `0-9` and `-`.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The names in a hosts file's k5net block, by address. Nothing if the markers are not
/// one well-formed pair (a marker is a line that is exactly it, but for trailing white
/// space). Inside, only `<address> <name>.k5net` lines count; an address given two
/// different names counts for neither.
pub fn hosts_names(text: &str) -> BTreeMap<IpAddr, String> {
    let lines: Vec<&str> = text.lines().map(str::trim_end).collect();
    let begins: Vec<usize> = (0..lines.len())
        .filter(|&i| lines[i] == NAMES_BEGIN)
        .collect();
    let ends: Vec<usize> = (0..lines.len())
        .filter(|&i| lines[i] == NAMES_END)
        .collect();
    let (b, e) = match (begins.as_slice(), ends.as_slice()) {
        ([b], [e]) if b < e => (*b, *e),
        _ => return BTreeMap::new(),
    };
    let mut out: BTreeMap<IpAddr, String> = BTreeMap::new();
    let mut twice: Vec<IpAddr> = Vec::new();
    for l in &lines[b + 1..e] {
        let mut f = l.split_whitespace();
        let (Some(addr), Some(host), None) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        let (Ok(addr), Some(name)) = (addr.parse::<IpAddr>(), host.strip_suffix(NAMES_SUFFIX))
        else {
            continue;
        };
        if !valid_name(name) {
            continue;
        }
        if out.get(&addr).is_some_and(|n| n != name) {
            twice.push(addr);
        } else {
            out.insert(addr, name.to_string());
        }
    }
    for a in twice {
        out.remove(&a);
    }
    out
}

/// The names from `hosts` (the file), or none if it can't be read.
fn read_hosts_names(hosts: &Path) -> BTreeMap<IpAddr, String> {
    let mut text = String::new();
    match std::fs::File::open(hosts).map(|f| f.take(MAX_HOSTS).read_to_string(&mut text)) {
        Ok(Ok(_)) => hosts_names(&text),
        _ => BTreeMap::new(),
    }
}

/// A status document with its names filled from `source`'s hosts file.
fn named(source: &Source, doc: &str) -> String {
    with_names(doc, &read_hosts_names(&source.hosts))
}

/// `doc`, a version 1 status document, with each `"unknown"` name of this machine (by
/// its address, then its IPv6 address) and of each peer (by its address) filled from
/// `names`, and each peer's IPv6 address (`address6`, which version 1 has only for this
/// machine) from the block's line with the peer's own name. When this machine's name came
/// from the block, the document says so (`"names_from":"hosts"`): that daemon is one from
/// before names were sent, whose `cant_reach` also meant idle. Anything else (another
/// document, one that doesn't parse, nothing to fill) comes back as it was.
pub fn with_names(doc: &str, names: &BTreeMap<IpAddr, String>) -> String {
    if names.is_empty() {
        return doc.to_string();
    }
    let Ok(mut v) = serde_json::from_str::<serde_json::Value>(doc) else {
        return doc.to_string();
    };
    if v["contract"] != "k5net.app.status" || v["version"] != 1 {
        return doc.to_string();
    }
    let lookup = |m: &serde_json::Value, keys: &[&str]| -> Option<String> {
        keys.iter().find_map(|k| {
            m[*k]
                .as_str()
                .and_then(|a| a.parse::<IpAddr>().ok())
                .and_then(|a| names.get(&a).cloned())
        })
    };
    let v6_of = |name: &str| {
        names
            .iter()
            .find(|(a, n)| a.is_ipv6() && n.as_str() == name)
            .map(|(a, _)| a.to_string())
    };
    let mut filled = false;
    let fill = |m: &mut serde_json::Value, keys: &[&str], filled: &mut bool| {
        if m["name"] == "unknown"
            && let Some(n) = lookup(&*m, keys)
        {
            m["name"] = serde_json::Value::String(n);
            *filled = true;
        }
    };
    if v["this_machine"].is_object() {
        fill(
            &mut v["this_machine"],
            &["address", "address6"],
            &mut filled,
        );
        if filled {
            v["names_from"] = "hosts".into();
        }
    }
    if let Some(peers) = v["peers"].as_array_mut() {
        for p in peers.iter_mut().filter(|p| p.is_object()) {
            fill(p, &["address"], &mut filled);
            if p["address6"].is_null()
                && let Some(a) = p["name"].as_str().and_then(v6_of)
            {
                p["address6"] = a.into();
                filled = true;
            }
        }
    }
    if !filled {
        return doc.to_string();
    }
    serde_json::to_string(&v).unwrap_or_else(|_| doc.to_string())
}

/// The last document (or envelope) the stream gave, for a window that opens later; a
/// `waiting` envelope until the stream's first answer.
#[derive(Clone)]
pub struct Latest(Arc<Mutex<String>>);

/// What [`Latest`] holds before the stream's first answer.
pub fn waiting() -> String {
    envelope("waiting", "not asked yet")
}

impl Default for Latest {
    fn default() -> Latest {
        Latest(Arc::new(Mutex::new(waiting())))
    }
}

impl Latest {
    /// The last one.
    pub fn get(&self) -> String {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set(&self, text: String) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = text;
    }
}

/// The stream, for ever: `watch` on the socket, each line (its names filled,
/// [`with_names`]) given to `latest` and to `emit`; when the daemon isn't there (or
/// stops), an envelope, then a new try after [`RETRY`].
pub fn watch_forever(source: Source, latest: Latest, emit: impl Fn(&str)) {
    loop {
        let why = watch_once(&source, &latest, &emit);
        latest.set(why.clone());
        emit(&why);
        std::thread::sleep(RETRY);
    }
}

/// One connection's stream; returns the envelope that says why it ended.
fn watch_once(source: &Source, latest: &Latest, emit: &impl Fn(&str)) -> String {
    let mut s = match connect(&source.socket) {
        Ok(s) => s,
        Err(e) => return unreachable(&e),
    };
    if let Err(e) = local::write_frame(&mut s, &request(Command::Watch)) {
        return unreachable(&e);
    }
    // A line comes at least every 10 s (the daemon's refresh): a read that waits
    // longer means the daemon is gone or stuck.
    let _ = s.set_read_timeout(Some(Duration::from_secs(25)));
    loop {
        match read(&mut s) {
            Ok(r) if r.kind == Kind::Line && r.text.starts_with('{') => {
                let doc = named(source, &r.text);
                latest.set(doc.clone());
                emit(&doc);
            }
            Ok(r) if r.kind == Kind::Done => {
                return envelope("daemon_not_running", &r.text);
            }
            Ok(r) => return answer_envelope(&r),
            Err(e) => return unreachable(&e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelopes_are_json_with_their_words_escaped() {
        assert_eq!(
            envelope("refused", "a \"quoted\" word\n"),
            r#"{"app":"refused","detail":"a \"quoted\" word\n"}"#
        );
        let gone = io::Error::from(io::ErrorKind::NotFound);
        assert!(unreachable(&gone).starts_with(r#"{"app":"daemon_not_running","#));
        let refused = io::Error::from(io::ErrorKind::ConnectionRefused);
        assert!(unreachable(&refused).starts_with(r#"{"app":"daemon_not_running","#));
        let denied = io::Error::from(io::ErrorKind::PermissionDenied);
        assert!(unreachable(&denied).starts_with(r#"{"app":"refused","#));
        let r = Response::new(Kind::Refused, "for the user at the console");
        assert_eq!(
            answer_envelope(&r),
            r#"{"app":"refused","detail":"for the user at the console"}"#
        );
    }

    #[test]
    fn the_app_asks_only_what_the_socket_answers() {
        for c in [
            Command::Status,
            Command::Doctor,
            Command::Watch,
            Command::Up,
            Command::Down,
        ] {
            let r = Request::decode(&request(c)).unwrap();
            assert_eq!((r.command, r.json, r.all, r.param), (c, true, false, 0));
            assert!(r.arg.is_empty());
        }
    }

    #[test]
    fn the_socket_is_the_daemon_s_default() {
        let p = socket_path();
        assert!(p.ends_with("k5net-app/k5net.sock"), "{}", p.display());
        assert_eq!(Source::system().socket, p);
        assert_eq!(Source::system().hosts, PathBuf::from("/etc/hosts"));
    }

    // ── Against a stand-in app socket ─────────────────────────────────────────
    //
    // The stand-in speaks the daemon's protocol through the same crate the daemon
    // uses (`k5net_ctl::local`: its frames, its request and response bodies). Its
    // documents are the live daemon's, from a Mac on the network, with placeholder
    // ids, addresses and names (`ui/src/lib/testdata/`, which the page's tests read
    // too).

    const STATUS: &str = include_str!("../../ui/src/lib/testdata/status-live.json");
    const DOCTOR: &str = include_str!("../../ui/src/lib/testdata/doctor-live.json");
    const HOSTS: &str = include_str!("../../ui/src/lib/testdata/hosts-live.txt");

    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread::JoinHandle;

    /// A folder of its own for one test.
    fn scratch(test: &str) -> PathBuf {
        static N: AtomicUsize = AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!(
            "k5net-app-{}-{}-{}",
            std::process::id(),
            test,
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// The JSON as the daemon sends it: on one line.
    fn compact(doc: &str) -> String {
        serde_json::to_string(&serde_json::from_str::<serde_json::Value>(doc).unwrap()).unwrap()
    }

    /// A stand-in daemon on `dir/k5net.sock`, the hosts file `dir/hosts` holding
    /// `hosts`. For each connection in turn it reads one request and answers with that
    /// connection's responses, then closes. It gives back the requests it read.
    fn stand_in(
        dir: &Path,
        hosts: &str,
        answers: Vec<Vec<Response>>,
    ) -> (Source, JoinHandle<Vec<Request>>) {
        let source = Source {
            socket: dir.join("k5net.sock"),
            hosts: dir.join("hosts"),
        };
        std::fs::write(&source.hosts, hosts).unwrap();
        let listener = UnixListener::bind(&source.socket).unwrap();
        let served = std::thread::spawn(move || {
            let mut got = Vec::new();
            for responses in answers {
                let (mut s, _) = listener.accept().unwrap();
                let body = local::read_frame(&mut s, local::MAX_REQUEST)
                    .unwrap()
                    .expect("a request");
                got.push(Request::decode(&body).expect("a version 1 request"));
                for r in responses {
                    local::write_frame(&mut s, &r.encode()).unwrap();
                }
            }
            got
        });
        (source, served)
    }

    fn json(text: &str) -> serde_json::Value {
        serde_json::from_str(text).unwrap_or_else(|e| panic!("not JSON ({e}): {text}"))
    }

    #[test]
    fn hosts_names_reads_only_the_daemon_s_block() {
        let n = hosts_names(HOSTS);
        assert_eq!(n.len(), 12, "{n:?}");
        let v4: IpAddr = "198.18.0.21".parse().unwrap();
        assert_eq!(n[&v4], "mini-1");
        // IPv6 by value, not by its text.
        let v6: IpAddr = "2001:2:0:5:0:0:0:10".parse().unwrap();
        assert_eq!(n[&v6], "mac-1");
        // localhost is outside the block.
        assert!(!n.contains_key(&"127.0.0.1".parse::<IpAddr>().unwrap()));

        let block = |lines: &str| format!("127.0.0.1 x\n{NAMES_BEGIN}\n{lines}{NAMES_END}\n");
        // Lines that aren't "<address> <name>.k5net" with a name control §3.3 allows.
        let odd = block(concat!(
            "198.18.0.30 ok-name.k5net\n",
            "198.18.0.31 Upper.k5net\n",
            "198.18.0.32 no-suffix\n",
            "198.18.0.33 a.k5net extra\n",
            "not-an-address b.k5net\n",
            "198.18.0.34 .k5net\n",
            "198.18.0.35 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.k5net\n",
            "# a comment\n",
            "198.18.0.36 dup-a.k5net\n",
            "198.18.0.36 dup-b.k5net\n",
            "198.18.0.37 same.k5net\n",
            "198.18.0.37 same.k5net\n",
        ));
        let n = hosts_names(&odd);
        let names: Vec<(String, &str)> =
            n.iter().map(|(a, b)| (a.to_string(), b.as_str())).collect();
        assert_eq!(
            names,
            [
                ("198.18.0.30".to_string(), "ok-name"),
                ("198.18.0.37".to_string(), "same")
            ]
        );
        // Markers that are not one pair: nothing.
        let one = "198.18.0.30 a.k5net\n";
        for bad in [
            format!("{NAMES_BEGIN}\n{one}"),
            format!("{one}{NAMES_END}\n"),
            format!("{NAMES_END}\n{one}{NAMES_BEGIN}\n"),
            format!("{NAMES_BEGIN}\n{one}{NAMES_END}\n{NAMES_BEGIN}\n{one}{NAMES_END}\n"),
            format!("# BEGIN k5net\n{one}{NAMES_END}\n"),
            String::new(),
        ] {
            assert!(hosts_names(&bad).is_empty(), "{bad}");
        }
        // Trailing white space on a marker is allowed (as the daemon's own reader does).
        assert_eq!(
            hosts_names(&format!("{NAMES_BEGIN}  \n{one}{NAMES_END}\t\n")).len(),
            1
        );
    }

    #[test]
    fn status_through_the_stand_in_carries_the_hosts_names() {
        let dir = scratch("status");
        let (source, served) = stand_in(
            &dir,
            HOSTS,
            vec![vec![Response::new(Kind::Done, compact(STATUS))]],
        );
        let got = json(&ask_from(&source, Command::Status));
        let asked = served.join().unwrap();
        assert_eq!(asked.len(), 1);
        assert_eq!(
            (
                asked[0].command,
                asked[0].json,
                asked[0].all,
                asked[0].param
            ),
            (Command::Status, true, false, 0)
        );
        assert_eq!(got["this_machine"]["name"], "mac-1");
        let peers: Vec<(&str, &str)> = got["peers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| (p["address"].as_str().unwrap(), p["name"].as_str().unwrap()))
            .collect();
        assert_eq!(
            peers,
            [
                ("198.18.0.21", "mini-1"),
                ("198.18.0.11", "admin-1"),
                ("198.18.0.22", "mini-2"),
                ("198.18.0.23", "mini-3"),
            ]
        );
        // The hub has no address in the document: its name stays the daemon's.
        assert_eq!(got["hubs"][0]["name"], "unknown");
        // Nothing else changed.
        let mut want = json(STATUS);
        want["this_machine"]["name"] = got["this_machine"]["name"].clone();
        for (i, p) in want["peers"].as_array_mut().unwrap().iter_mut().enumerate() {
            p["name"] = got["peers"][i]["name"].clone();
            // The IPv6 address beside the same name in the block.
            let v4 = p["address"].as_str().unwrap();
            p["address6"] = format!("2001:2:0:5::{}", v4.rsplit('.').next().unwrap()).into();
        }
        want["names_from"] = "hosts".into();
        assert_eq!(got, want);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_name_the_daemon_sends_is_kept_and_an_unlisted_address_stays_unknown() {
        let mut doc = json(STATUS);
        doc["this_machine"]["name"] = "from-roster".into();
        // Only mini-1 in the block.
        let hosts = format!("{NAMES_BEGIN}\n198.18.0.21 mini-1.k5net\n{NAMES_END}\n");
        let got = json(&with_names(&doc.to_string(), &hosts_names(&hosts)));
        assert_eq!(got["this_machine"]["name"], "from-roster");
        // A daemon that sends its own name is not one of the older ones.
        assert!(got["names_from"].is_null());
        let names: Vec<&str> = got["peers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["mini-1", "unknown", "unknown", "unknown"]);
        // This machine by its IPv6 address when its IPv4 one isn't listed.
        let hosts = format!("{NAMES_BEGIN}\n2001:2:0:5::10 mac-1.k5net\n{NAMES_END}\n");
        let got = json(&with_names(STATUS, &hosts_names(&hosts)));
        assert_eq!(got["this_machine"]["name"], "mac-1");
        // Other documents, and text that isn't one, come back as they were.
        let names = hosts_names(HOSTS);
        assert_eq!(with_names(DOCTOR, &names), DOCTOR);
        let newer = STATUS.replacen("\"version\": 1,", "\"version\": 2,", 1);
        assert_ne!(newer, STATUS);
        assert_eq!(with_names(&newer, &names), newer);
        assert_eq!(with_names("{not json", &names), "{not json");
        // No block: as it was, byte for byte.
        assert_eq!(with_names(STATUS, &BTreeMap::new()), STATUS);
    }

    #[test]
    fn doctor_through_the_stand_in_is_the_daemon_s_own() {
        let dir = scratch("doctor");
        let doc = compact(DOCTOR);
        let (source, served) = stand_in(
            &dir,
            HOSTS,
            vec![vec![Response::new(Kind::Done, doc.clone())]],
        );
        assert_eq!(ask_from(&source, Command::Doctor), doc);
        assert_eq!(served.join().unwrap()[0].command, Command::Doctor);
        let _ = std::fs::remove_dir_all(&dir);
        // A failed check is kind 1, still the document.
        let failed = doc.replacen("\"ok\":true", "\"ok\":false", 1);
        assert_ne!(failed, doc);
        let dir = scratch("doctor-failed");
        let (source, served) = stand_in(
            &dir,
            "",
            vec![vec![Response::new(Kind::Failed, failed.clone())]],
        );
        assert_eq!(ask_from(&source, Command::Doctor), failed);
        served.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn watch_through_the_stand_in_names_each_line_and_ends_in_an_envelope() {
        let dir = scratch("watch");
        let line = compact(STATUS);
        let changed = line.replacen("\"up_seconds\":8550", "\"up_seconds\":8551", 1);
        assert_ne!(changed, line);
        let (source, served) = stand_in(
            &dir,
            HOSTS,
            vec![vec![
                Response::new(Kind::Line, line),
                Response::new(Kind::Line, changed),
                Response::new(Kind::Done, "the daemon is stopping"),
            ]],
        );
        let latest = Latest::default();
        let seen = Mutex::new(Vec::<String>::new());
        let end = watch_once(&source, &latest, &|d: &str| {
            seen.lock().unwrap().push(d.to_string())
        });
        assert_eq!(served.join().unwrap()[0].command, Command::Watch);
        let seen = seen.into_inner().unwrap();
        assert_eq!(seen.len(), 2);
        let ups: Vec<u64> = seen
            .iter()
            .map(|d| {
                let v = json(d);
                assert_eq!(v["this_machine"]["name"], "mac-1");
                assert_eq!(v["peers"][0]["name"], "mini-1");
                v["this_machine"]["up_seconds"].as_u64().unwrap()
            })
            .collect();
        assert_eq!(ups, [8550, 8551]);
        assert_eq!(latest.get(), seen[1]);
        assert_eq!(
            end,
            r#"{"app":"daemon_not_running","detail":"the daemon is stopping"}"#
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Before the stream's first answer the windows are told the app is waiting, not
    /// that the daemon is missing; only an answer (here, no socket) says that.
    #[test]
    fn before_the_first_answer_the_latest_is_waiting_not_an_error() {
        let latest = Latest::default();
        assert_eq!(
            latest.get(),
            r#"{"app":"waiting","detail":"not asked yet"}"#
        );
        assert!(!latest.get().contains("daemon_not_running"));
        let dir = scratch("waiting");
        let gone = Source {
            socket: dir.join("none.sock"),
            hosts: dir.join("hosts"),
        };
        let end = watch_once(&gone, &latest, &|_: &str| {});
        assert!(end.starts_with(r#"{"app":"daemon_not_running","#), "{end}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_switch_asks_up_or_down_and_judges_the_answer_by_its_kind() {
        let dir = scratch("switch");
        // The daemon's own answers: the contract's JSON, and the refusals' texts from the
        // socket that sends them, so this fails when either changes.
        let contract = include_str!("../../../crates/k5-net-ctl/STATUS-JSON.md");
        let socket = include_str!("../../../crates/k5-net/src/appsock.rs");
        let up = r#"{"ok":true,"changed":true,"interface":"utun7","lanes":1,"routes":["198.18.0.0/15"]}"#;
        let down = r#"{"ok":true,"changed":true,"interface":"utun7","lanes_stopped":1,"routes_removed":["198.18.0.0/15"],"left":[]}"#;
        let already = r#"{"ok":true,"changed":false}"#;
        for text in [up, down, already, r#"{"ok":false,"error":"…"}"#] {
            assert!(contract.contains(&format!("`{text}`")), "{text}");
        }
        let up_already = up.replace("\"changed\":true", "\"changed\":false");
        let left = down
            .replace("\"ok\":true", "\"ok\":false")
            .replace("\"left\":[]", "\"left\":[\"198.18.0.0/15\"]");
        let said = |name: &str| {
            let at = socket
                .find(&format!("pub const {name}: &str = \""))
                .unwrap();
            let text = socket[at..].split('"').nth(1).unwrap();
            // A string over several lines: each break and its indent is nothing.
            text.split("\\\n").map(str::trim_start).collect::<String>()
        };
        let (busy, no, not_here) = (said("SWITCH_BUSY"), said("SWITCH_OFF"), said("NOT_HERE"));
        assert_eq!(
            busy,
            "busy: the tunnel was switched a moment ago: try again in 2 seconds"
        );
        assert!(no.starts_with("refused: this machine's owner has turned the app's switch off ("));
        let not_yours = "refused: the app's socket is for the user at this machine's console";
        assert!(socket.contains(not_yours));
        let cases: [(bool, Kind, &str, &str); 11] = [
            (true, Kind::Done, up, "done"),
            (true, Kind::Done, &up_already, "done"),
            (false, Kind::Done, down, "done"),
            (false, Kind::Done, already, "done"),
            (false, Kind::Refused, &busy, "busy"),
            (false, Kind::Refused, &no, "refused"),
            (true, Kind::Refused, not_yours, "refused"),
            (true, Kind::Refused, &not_here, "refused"),
            // The tunnel is down, whatever stayed behind: never "nothing changed".
            (false, Kind::Failed, &left, "done"),
            // Judged by the kind, whatever the words are.
            (
                true,
                Kind::Failed,
                r#"{"ok":false,"error":"busy: not a refusal"}"#,
                "failed",
            ),
            (
                false,
                Kind::Failed,
                "the daemon is busy: try again in a moment",
                "failed",
            ),
        ];
        let answers = cases
            .iter()
            .map(|(_, kind, text, _)| vec![Response::new(*kind, *text)])
            .collect();
        let (source, served) = stand_in(&dir, HOSTS, answers);
        for (on, _, text, want) in &cases {
            assert_eq!(switch_from(&source, *on).word(), *want, "{text}");
        }
        let asked = served.join().unwrap();
        let commands: Vec<Command> = asked.iter().map(|r| r.command).collect();
        let want: Vec<Command> = cases
            .iter()
            .map(|c| if c.0 { Command::Up } else { Command::Down })
            .collect();
        assert_eq!(commands, want);
        // The contract's bytes, `--json` and nothing else.
        assert_eq!(request(Command::Up), [1, 1, 1, 0, 0, 0, 0]);
        assert_eq!(request(Command::Down), [1, 2, 1, 0, 0, 0, 0]);
        let gone = Source {
            socket: dir.join("none.sock"),
            hosts: dir.join("hosts"),
        };
        assert_eq!(switch_from(&gone, false), Switched::Failed);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The page says "This page changes by itself once it's running": with no daemon the
    /// stream says so and tries again, and when one comes up at the same path its document
    /// follows, with nobody asking.
    #[test]
    fn the_stream_finds_the_daemon_again_when_it_comes_back() {
        let dir = scratch("back");
        let source = Source {
            socket: dir.join("k5net.sock"),
            hosts: dir.join("hosts"),
        };
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        let latest = Latest::default();
        let (s, l) = (source.clone(), latest.clone());
        // For ever, as in the app: it ends with the test's process.
        std::thread::spawn(move || {
            watch_forever(s, l, move |d: &str| {
                let _ = tx.send(d.to_string());
            })
        });
        let wait = Duration::from_secs(20);
        let first = rx.recv_timeout(wait).unwrap();
        assert!(
            first.starts_with(r#"{"app":"daemon_not_running","#),
            "{first}"
        );
        // It starts, answers, stops, and starts once more.
        for up in [8550, 12] {
            let doc =
                compact(STATUS).replacen("\"up_seconds\":8550", &format!("\"up_seconds\":{up}"), 1);
            let _ = std::fs::remove_file(&source.socket);
            let (_, served) = stand_in(
                &dir,
                HOSTS,
                vec![vec![
                    Response::new(Kind::Line, doc),
                    Response::new(Kind::Done, "the daemon is stopping"),
                ]],
            );
            let back = loop {
                let d = rx.recv_timeout(wait).unwrap();
                if d.contains("k5net.app.status") {
                    break json(&d);
                }
            };
            assert_eq!(back["this_machine"]["up_seconds"], up);
            served.join().unwrap();
            let gone = rx.recv_timeout(wait).unwrap();
            assert!(
                gone.starts_with(r#"{"app":"daemon_not_running","#),
                "{gone}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_refusal_and_a_missing_socket_are_envelopes() {
        let dir = scratch("refused");
        let (source, served) = stand_in(
            &dir,
            HOSTS,
            vec![
                vec![Response::new(Kind::Refused, "for the user at the console")],
                vec![Response::new(Kind::Refused, "refused: read-only")],
            ],
        );
        assert_eq!(
            ask_from(&source, Command::Status),
            r#"{"app":"refused","detail":"for the user at the console"}"#
        );
        let latest = Latest::default();
        let lines = Mutex::new(0usize);
        let end = watch_once(&source, &latest, &|_: &str| *lines.lock().unwrap() += 1);
        assert_eq!(end, r#"{"app":"refused","detail":"refused: read-only"}"#);
        assert_eq!(lines.into_inner().unwrap(), 0, "no line was sent");
        served.join().unwrap();
        let gone = Source {
            socket: dir.join("none.sock"),
            hosts: dir.join("hosts"),
        };
        assert!(ask_from(&gone, Command::Status).starts_with(r#"{"app":"daemon_not_running","#));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
