//! Policy §8's vectors (`spec/k5net-policy-v1.md`, draft 9), judged by the daemon's packet
//! engine (`k5net_daemon::policy::engine::Engine`, the one the data loop runs on every
//! packet). The files are the reference's, imported byte for byte into `vectors/policy/`
//! (its README); "an implementation judges the packets of the files and makes none of its
//! own" (§8), so every packet here is a file's.
//!
//! One test per vector. Each builds §8's world from `world.json` (members, roles,
//! addresses, `peer_id`s, the rules' 39 bytes read as the node reads a state's), or
//! exactly the rules a vector names in place of R1 to R5 (draft 8), gives
//! every machine of the vector its own engine, and feeds each packet to the engine of the
//! machine the file names, at the end it names ("out" at the sender, peer the receiver;
//! "in" at the receiver, peer the sender). Of each judgement it compares everything the
//! file says, and holds that what the file does not say did not happen:
//! - the verdict, and how a packet passed ("a rule", "the flow", an ICMP error, the
//!   fragment table) or why it was dropped;
//! - the refusal record (§6): one, with the file's reason, at that time, for that peer and
//!   direction; or none when the file names none;
//! - the answer (§3.2): the refusal is one the data loop answers, and the ICMP
//!   "administratively prohibited" the daemon makes of the packet (`inner::icmp_prohibited`)
//!   goes where the file says, from the address it says; or no answer when it names none;
//! - the counters (§6): a dropped packet counted once, under its kind; a passed one not;
//! - the entries the file lists (state, openers, life), and the records it lists, with
//!   their protocol and ports: those only of a packet that passed §3.1 (draft 9, §6),
//!   which every judged record is held to as well.
//!
//! A file's member that no code here reads fails the test (`keys`), so nothing in a file is
//! passed over silently. What a file marks as outside the packet engine (AN13, AN14, AN18's
//! `RELAY_OPEN`, AN28) is tested as far as the daemon's own pieces reach: §2's row with
//! the function the node asks, and the relay's hub with the daemon's `may_talk`. The
//! `RELAY_OPEN` frames of AN14 and AN18 are the files' too ("input: frames given by hand"):
//! the hub is given the bytes a file states, decoded by the relay's own decoder.

#![cfg(any(target_os = "linux", target_os = "macos"))]

mod json;

use std::collections::{BTreeMap, HashMap};

use json::{Json, hex};
use k5control::policy::{Row, row};
use k5control::state::Rule as StateRule;
use k5net_daemon::inner;
use k5net_daemon::node::{Party, PolicyMember, Rule};
use k5net_daemon::policy::engine::{By, Engine, PeerCounts, Why};
use k5net_daemon::policy::flow::{End, Limits, State};
use k5net_daemon::policy::form::{Dir, Drop};
use k5net_daemon::policy::frag::FragRefused;
use k5net_daemon::policy::refusal::Reason;
use k5net_daemon::policy::{Kind, PeerId, Rules};
use k5net_daemon::relay::{Known, admitted_member};
use k5net_relay::frames::{Code, Frame, RELAY_OPEN};
use k5net_relay::hub::{Config, Hub, HubView, Random};

// ---------------------------------------------------------------------------------------
// The files
// ---------------------------------------------------------------------------------------

/// The 44 files of `vectors/policy/` this test reads, besides `ref/` and the README.
const FILES: [&str; 44] = [
    "world",
    "av1",
    "av2",
    "av3",
    "av4",
    "av5",
    "av6",
    "av7",
    "av8",
    "av9",
    "av10",
    "av11",
    "an1",
    "an2",
    "an3",
    "an4",
    "an5",
    "an6",
    "an7",
    "an8",
    "an9",
    "an10",
    "an11",
    "an12",
    "an13",
    "an14",
    "an15",
    "an16",
    "an17",
    "an18",
    "an19",
    "an20",
    "an21",
    "an22",
    "an23",
    "an24",
    "an25",
    "an26",
    "an27",
    "an28",
    "s6-record-fields",
    "s2-lease",
    "s4-lifetimes",
    "s6-rules-in-words",
];

fn dir() -> String {
    format!("{}/../../vectors/policy", env!("CARGO_MANIFEST_DIR"))
}

fn file(name: &str) -> Json {
    let path = format!("{}/{name}.json", dir());
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    Json::parse(&text)
}

/// The member of a vector's file that names its rules: exactly those, in place of R1 to
/// R5 (policy draft 8, §8).
const NAMED_RULES: &str = "rules (and no others)";

/// A vector's file: its id is the one asked for, and it has exactly the members `extra`
/// names beside the five every vector has (and its named rules, if it has any), so none
/// goes unread.
fn vector(name: &str, extra: &[&str]) -> Json {
    let v = file(name);
    assert_eq!(v.get("id").text(), name.to_uppercase(), "{name}: id");
    let mut want: Vec<&str> = vec!["id", "input", "required (§8)", "steps", "world"];
    want.extend_from_slice(extra);
    if v.opt(NAMED_RULES).is_some() {
        want.push(NAMED_RULES);
    }
    keys(name, &v, &want);
    if let Json::Text(w) = v.get("world") {
        assert_eq!(
            w, "the §8 world (world.json), unless the vector names other rules",
            "{name}: its world"
        );
    }
    v
}

/// The member of a vector's file that states the frames its words name and a person gave
/// by hand.
const HAND_FRAMES: &str = "input: frames given by hand";

/// The member of a vector's file that states the values its inputs were made from
/// (k5p-ref `0cd73a45`): payloads, and the hub's randomness.
const HAND_VALUES: &str = "input: values made by hand";

/// The values a vector's file states it made its inputs from, by name, in its order:
/// exactly the names `want`, each of the length its name says ("(N bytes)").
fn hand_values(what: &str, v: &Json, want: &[&str]) -> Vec<(String, Vec<u8>)> {
    let values = v.get(HAND_VALUES);
    keys(&format!("{what}: {HAND_VALUES}"), values, want);
    values
        .pairs()
        .iter()
        .map(|(name, value)| {
            let bytes = value.bytes();
            // "(N bytes)", wherever it is in the name (a second value of one name ends
            // " (2)").
            let stated = name
                .find(" bytes)")
                .and_then(|end| name[..end].rfind('(').map(|start| &name[start + 1..end]))
                .map(|n| n.replace(',', ""))
                .and_then(|n| n.parse::<usize>().ok())
                .unwrap_or_else(|| panic!("{what}: `{name}` says no length"));
            assert_eq!(bytes.len(), stated, "{what}: `{name}`");
            (name.clone(), bytes)
        })
        .collect()
}

/// Each packet a vector's steps give (a list of steps, or lists by name).
fn step_packets(steps: &Json) -> Vec<Vec<u8>> {
    let lists: Vec<&[Json]> = match steps {
        Json::Object(by_name) => by_name.iter().map(|(_, l)| l.list()).collect(),
        other => vec![other.list()],
    };
    lists
        .into_iter()
        .flatten()
        .filter_map(|s| s.opt("packet").map(Json::bytes))
        .collect()
}

/// A fragment's transport payload bytes and their offset in the payload of its datagram
/// or segment; `None` for a packet that is no fragment, or whose headers are cut short (it
/// carries none). `first` keeps, by (addresses, identification), the length of the
/// transport header and the extension headers before it that a first fragment showed;
/// a later fragment with no first fragment before it is taken to follow a UDP (8) or
/// TCP (20) header, by its protocol.
fn fragment_slice(p: &[u8], first: &mut HashMap<Vec<u8>, usize>) -> Option<(Vec<u8>, usize)> {
    let u16_at = |i: usize| u16::from_be_bytes([p[i], p[i + 1]]);
    let (key, data, off, proto) = if p[0] >> 4 == 4 {
        let ihl = usize::from(p[0] & 15) * 4;
        let fo = u16_at(6);
        let off = usize::from(fo & 0x1fff) * 8;
        if off == 0 && fo & 0x2000 == 0 {
            return None;
        }
        let mut key = p[12..20].to_vec();
        key.extend_from_slice(&p[4..6]);
        (key, &p[ihl..usize::from(u16_at(2))], off, p[9])
    } else {
        if p[6] != 44 {
            return None;
        }
        let off = usize::from(u16_at(42) >> 3) * 8;
        let mut key = p[8..40].to_vec();
        key.extend_from_slice(&p[44..48]);
        (key, &p[48..40 + usize::from(u16_at(4))], off, p[40])
    };
    let header = if off == 0 {
        // The first fragment: the extension headers (destination options) and the
        // transport header it begins with.
        let (mut at, mut next) = (0, proto);
        if next == 60 {
            if data.len() < 2 {
                return None;
            }
            next = data[0];
            at = (usize::from(data[1]) + 1) * 8;
        }
        let h = match next {
            17 => at + 8,
            6 if data.len() >= at + 20 => at + usize::from(data[at + 12] >> 4) * 4,
            _ => return None,
        };
        if data.len() < h {
            return None;
        }
        first.insert(key, h);
        h
    } else {
        match first.get(&key) {
            Some(h) => *h,
            None if proto == 17 => 8,
            None => 20,
        }
    };
    // Bytes of the headers a later fragment repeats (one below its entry's hdr_end) are
    // left out; the rest is payload.
    let skip = header.saturating_sub(off);
    (skip < data.len()).then(|| (data[skip..].to_vec(), (off + skip) - header))
}

/// AN7, AN10, AN26 and AV10: each fragment's payload is a slice of one of the values
/// the file states, at its offset, and every value is the payload of some fragment.
fn payloads_are_the_stated_values(what: &str, v: &Json, want: &[&str]) {
    let values = hand_values(what, v, want);
    let mut covered = vec![false; values.len()];
    let mut first = HashMap::new();
    let mut slices = 0;
    for p in step_packets(v.get("steps")) {
        let Some((bytes, off)) = fragment_slice(&p, &mut first) else {
            continue;
        };
        slices += 1;
        let Some(i) = values
            .iter()
            .position(|(_, val)| val.get(off..off + bytes.len()) == Some(&bytes[..]))
        else {
            panic!(
                "{what}: a fragment's payload at {off} ({} bytes) is no stated value's: {}",
                bytes.len(),
                hex(&p)
            );
        };
        covered[i] = true;
    }
    assert!(slices > 0, "{what}: no fragment carries a payload");
    for ((name, _), c) in values.iter().zip(covered) {
        assert!(c, "{what}: no fragment carries `{name}`");
    }
}

/// The hub's randomness as the file states it: the first 4 bytes of H's first set
/// number (its process part, relay §2), then each path id, in the order the file lists
/// them. A draw of another length, or past the last, fails.
struct Stated(std::collections::VecDeque<Vec<u8>>);

impl Random for Stated {
    fn fill(&mut self, buf: &mut [u8]) {
        let next = self
            .0
            .pop_front()
            .expect("a draw past the values the file states");
        assert_eq!(next.len(), buf.len(), "a draw of {} bytes", buf.len());
        buf.copy_from_slice(&next);
    }
}

/// AN14 and AN18: the hub of the file's stated values, with its first set number's
/// counter part as its first counter, and the path ids it states, in order.
fn stated_hub(what: &str, v: &Json) -> (Hub, Stated, [u8; 8], Vec<[u8; 8]>) {
    let mut names = vec!["H's first set number (8 bytes)".to_string()];
    names.extend((1..=8).map(|k| format!("H's path id {k} (8 bytes)")));
    let want: Vec<&str> = names.iter().map(String::as_str).collect();
    let values = hand_values(what, v, &want);
    let get = |name: &str| -> [u8; 8] {
        values
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, b)| b[..].try_into().expect("8 bytes"))
            .expect("named")
    };
    let set = get(&names[0]);
    let ids: Vec<[u8; 8]> = names[1..].iter().map(|n| get(n)).collect();
    let mut draws = std::collections::VecDeque::from(vec![set[..4].to_vec()]);
    draws.extend(ids.iter().map(|id| id.to_vec()));
    let mut rng = Stated(draws);
    let counter = u32::from_le_bytes(set[4..].try_into().expect("4 bytes"));
    let hub = Hub::with_first_counter(Config::default(), &mut rng, counter);
    (hub, rng, set, ids)
}

/// A frame given by hand, as a file states it: who gave it, and the frame its bytes are.
#[derive(Debug)]
struct Hand {
    by: PeerId,
    frame: Frame,
}

/// A file's frames given by hand. Each is a `RELAY_OPEN` given to the hub at 0 s; the
/// frame is read from the file's bytes by the relay's own decoder, and the fields the
/// file says the body was built from are the fields those bytes hold.
fn hand_frames(name: &str, v: &Json) -> Vec<Hand> {
    v.get(HAND_FRAMES)
        .list()
        .iter()
        .map(|f| {
            keys(
                HAND_FRAMES,
                f,
                &["at (s)", "by", "ctype", "on", "body (hex)", "built from"],
            );
            assert_eq!(f.get("at (s)").text(), "0.0", "{name}: when it was given");
            assert_eq!(
                f.get("ctype").text(),
                "0x38 RELAY_OPEN",
                "{name}: its ctype"
            );
            assert_eq!(
                f.get("on").text(),
                "the relay layer: given to Hub.on_open",
                "{name}: where it was given"
            );
            let body = f.get("body (hex)").bytes();
            let frame = Frame::decode(RELAY_OPEN, &body)
                .unwrap_or_else(|e| panic!("{name}: the body is no RELAY_OPEN: {e:?}"));
            assert_eq!(
                hex(&frame.encode()),
                hex(&body),
                "{name}: the body, encoded again"
            );
            let Frame::Open { req, peer, lanes } = frame else {
                panic!("{name}: not a RELAY_OPEN: {frame:?}");
            };
            let from = f.get("built from");
            keys("built from", from, &["req", "peer_id", "lanes", "reserved"]);
            assert_eq!(
                (
                    u64::from(req),
                    hex(&peer),
                    u64::from(lanes),
                    hex(&body[21..])
                ),
                (
                    from.get("req").number(),
                    hex(&from.get("peer_id").array::<16>()),
                    from.get("lanes").number(),
                    from.get("reserved").text().to_string()
                ),
                "{name}: the body is not what the file says it was built from"
            );
            Hand {
                by: f.get("by").array(),
                frame,
            }
        })
        .collect()
}

/// `j` has exactly the members `want`, in any order.
#[track_caller]
fn keys(what: &str, j: &Json, want: &[&str]) {
    let mut got = j.keys();
    got.sort_unstable();
    let mut want = want.to_vec();
    want.sort_unstable();
    assert_eq!(got, want, "{what}: the file's members");
}

/// The files present are exactly the 44 (and `ref/`, and the README).
#[test]
fn the_files_are_the_forty_four() {
    let mut got: Vec<String> = std::fs::read_dir(dir())
        .expect("vectors/policy")
        .map(|e| {
            e.expect("an entry")
                .file_name()
                .into_string()
                .expect("UTF-8")
        })
        .collect();
    got.sort();
    let mut want: Vec<String> = FILES.iter().map(|f| format!("{f}.json")).collect();
    want.push("README.md".into());
    want.push("ref".into());
    want.sort();
    assert_eq!(got, want);
}

// ---------------------------------------------------------------------------------------
// §8's world
// ---------------------------------------------------------------------------------------

struct World {
    /// Every machine's `peer_id`, members and the hub.
    ids: BTreeMap<char, PeerId>,
    /// The members, as the node gives them to the daemon (`Effect::Policy`).
    members: Vec<PolicyMember>,
    /// The members' roles.
    roles: BTreeMap<char, u8>,
    /// The hub.
    hub: char,
    /// R1 to R5, by name, as the state holds them.
    rules: Vec<(String, StateRule)>,
}

fn name_of(s: &str) -> char {
    let mut c = s.chars();
    let (Some(n), None) = (c.next(), c.next()) else {
        panic!("not a machine's name: {s:?}");
    };
    n
}

fn v4_of(s: &str) -> [u8; 4] {
    s.parse::<std::net::Ipv4Addr>()
        .unwrap_or_else(|_| panic!("not an IPv4 address: {s:?}"))
        .octets()
}

/// "2001:2:0:a::/64": the member's /64; its address is `::1` in it (§8).
fn v6_of(s: &str) -> [u8; 16] {
    let prefix = s
        .strip_suffix("/64")
        .unwrap_or_else(|| panic!("not a /64: {s:?}"));
    let mut a = prefix
        .parse::<std::net::Ipv6Addr>()
        .unwrap_or_else(|_| panic!("not an IPv6 prefix: {s:?}"))
        .octets();
    assert!(a[8..].iter().all(|b| *b == 0), "{s}: not a /64");
    a[15] = 1;
    a
}

fn world() -> World {
    let f = file("world");
    keys("world.json", &f, &["spec", "world", "fixed", "judged by"]);
    let w = f.get("world");
    keys("world.json world", w, &["members", "hub", "rules"]);
    let mut ids = BTreeMap::new();
    let mut members = Vec::new();
    let mut roles = BTreeMap::new();
    for (name, m) in w.get("members").pairs() {
        keys(name, m, &["peer_id", "role", "v4", "v6"]);
        let n = name_of(name);
        let id: PeerId = m.get("peer_id").array();
        let role = u8::try_from(m.get("role").number()).expect("a role");
        ids.insert(n, id);
        roles.insert(n, role);
        members.push(PolicyMember {
            peer: id,
            name: [0; 32],
            role,
            v4: v4_of(m.get("v4").text()),
            v6: v6_of(m.get("v6").text()),
            suspended: false,
        });
    }
    let hubs = w.get("hub").pairs();
    assert_eq!(hubs.len(), 1, "one hub");
    let hub = name_of(&hubs[0].0);
    ids.insert(hub, hubs[0].1.array());
    let rules = rules_of(w.get("rules"));
    // §8's fixed values, which the files keep to.
    assert_eq!(roles.len(), 5);
    for (n, b) in [
        ('A', 0xa1),
        ('B', 0xb2),
        ('C', 0xc3),
        ('D', 0xd4),
        ('E', 0xe5),
        ('H', 0x48),
    ] {
        assert_eq!(ids[&n], [b; 16], "{n}'s peer_id");
    }
    World {
        ids,
        members,
        roles,
        hub,
        rules,
    }
}

/// A rule as the node gives it to the daemon (k5-node: `Effect::Policy`).
fn node_rule(r: &StateRule) -> Rule {
    let party = |kind: u8, id: &[u8; 16]| match kind {
        1 => Party::Role(id[0]),
        2 => Party::Member(*id),
        _ => Party::Any,
    };
    Rule {
        from: party(r.from_kind, &r.from),
        to: party(r.to_kind, &r.to),
        proto: r.proto,
        port_lo: r.port_lo,
        port_hi: r.port_hi,
    }
}

/// Named rules as a file gives them (`world.json`'s R1 to R5, or a vector's own): each
/// `{"rule", "bytes"}`, the bytes a well-formed rule of the state.
fn rules_of(j: &Json) -> Vec<(String, StateRule)> {
    j.pairs()
        .iter()
        .map(|(name, r)| {
            keys(name, r, &["rule", "bytes"]);
            let bytes = r.get("bytes").bytes();
            let rule = StateRule::from_bytes(&bytes)
                .unwrap_or_else(|| panic!("{name}: not a well-formed rule"));
            (name.clone(), rule)
        })
        .collect()
}

/// A vector's rules: the ones it names, exactly, or else §8's R1 to R5.
fn vector_rules(w: &World, v: &Json) -> Vec<(String, StateRule)> {
    v.opt(NAMED_RULES).map_or_else(|| w.rules.clone(), rules_of)
}

/// The rules of a list, by value.
fn bare(rules: &[(String, StateRule)]) -> Vec<StateRule> {
    rules.iter().map(|(_, r)| *r).collect()
}

/// The rules of a list without the one named.
fn without(rules: &[(String, StateRule)], name: &str) -> Vec<StateRule> {
    assert!(rules.iter().any(|(n, _)| n == name), "no rule {name}");
    rules
        .iter()
        .filter(|(n, _)| n != name)
        .map(|(_, r)| *r)
        .collect()
}

impl World {
    fn id(&self, n: char) -> PeerId {
        *self.ids.get(&n).unwrap_or_else(|| panic!("no machine {n}"))
    }

    fn member(&self, n: char) -> &PolicyMember {
        let id = self.id(n);
        self.members
            .iter()
            .find(|m| m.peer == id)
            .unwrap_or_else(|| panic!("{n} is no member"))
    }

    /// §8's R1 to R5.
    fn r1_r5(&self) -> Vec<StateRule> {
        self.rules.iter().map(|(_, r)| *r).collect()
    }

    /// The daemon's rules: these, read against §8's members, with `suspended` suspended
    /// (`Effect::Policy`'s members carry it, interface v2.14).
    fn policy(&self, rules: &[StateRule], suspended: &[char]) -> Rules {
        let rules: Vec<Rule> = rules.iter().map(node_rule).collect();
        let suspended: Vec<PeerId> = suspended.iter().map(|n| self.id(*n)).collect();
        let members: Vec<PolicyMember> = self
            .members
            .iter()
            .map(|m| PolicyMember {
                suspended: suspended.contains(&m.peer),
                ..*m
            })
            .collect();
        Rules::from_node(&rules, &members)
    }

    /// A machine a record names: by its name, or by the hex of its `peer_id`'s first bytes
    /// (one machine only).
    fn peer_of(&self, s: &str) -> char {
        if s.chars().count() == 1 {
            let n = name_of(s);
            self.id(n);
            return n;
        }
        let found: Vec<char> = self
            .ids
            .iter()
            .filter(|(_, id)| hex(&id[..]).starts_with(s))
            .map(|(n, _)| *n)
            .collect();
        assert_eq!(found.len(), 1, "the machine {s:?}: {found:?}");
        found[0]
    }

    fn name(&self, id: &PeerId) -> char {
        *self
            .ids
            .iter()
            .find(|(_, v)| *v == id)
            .unwrap_or_else(|| panic!("no machine has {}", hex(id)))
            .0
    }
}

// ---------------------------------------------------------------------------------------
// The machines and their engines
// ---------------------------------------------------------------------------------------

struct Net<'w> {
    w: &'w World,
    rules: Rules,
    engines: BTreeMap<char, Engine>,
    /// The time of the step last run, in milliseconds.
    now: u64,
}

/// What a file requires of one judgement.
struct Want {
    pass: bool,
    by: Option<By>,
    why: Option<Why>,
    record: Option<Reason>,
    answer: Option<Dir>,
}

fn by_of(s: &str) -> By {
    match s {
        "a rule (a new entry, opened by this machine)" => By::Rule {
            end: End::Me,
            entry: true,
        },
        "a rule (a new entry, opened by the peer)" => By::Rule {
            end: End::Peer,
            entry: true,
        },
        "the flow" => By::Flow,
        "an ICMP error quoting a flow" => By::Error,
        "the fragment table" => By::Fragment,
        other => panic!("a way to pass this test does not know: {other:?}"),
    }
}

/// The engine's reason for a file's. Every reason a file gives is here; one that isn't
/// fails the test.
fn why_of(s: &str) -> Why {
    let form = Why::Form;
    match s {
        "no rule" => Why::NoRule,
        "the peer may not talk" => Why::MayNotTalk,
        "not a member" => Why::NotMember,
        "table full" => Why::TableFull,
        "bad source" => form(Drop::BadSource),
        "bad destination" => form(Drop::BadDestination),
        "not a carried protocol" => form(Drop::NotCarried),
        "an ICMP error that quotes no flow of this peer" => Why::ErrorNoFlow,
        "an echo reply that belongs to no flow it may be sent on" => Why::CannotOpen,
        "a later fragment with no entry in the fragment table" => {
            Why::Fragment(FragRefused::NoEntry)
        }
        "a later fragment below its entry's hdr_end" => Why::Fragment(FragRefused::Overlap),
        "form: truncated header" => form(Drop::Truncated),
        "form: total length" => form(Drop::V4TotalLength),
        "form: version" => form(Drop::Version),
        "form: IPv4 header length not 20 (options)" => form(Drop::V4HeaderLength),
        "form: payload length" => form(Drop::V6PayloadLength),
        "form: an extension header runs past the payload" => form(Drop::HeaderTruncated),
        "form: two fragment headers" => form(Drop::TwoFragmentHeaders),
        "form: hop-by-hop not first" => form(Drop::HopByHopNotFirst),
        "form: upper header too short" => form(Drop::UpperShort),
        "form: more than 8 extension headers" => form(Drop::TooManyHeaders),
        "form: a routing header" => form(Drop::RoutingHeader),
        "form: ICMP type" => form(Drop::IcmpType),
        "form: a first fragment that does not hold the headers" => form(Drop::FirstFragmentShort),
        other => panic!("a reason this test does not know: {other:?}"),
    }
}

fn reason_of(s: &str) -> Reason {
    [
        Reason::NoRule,
        Reason::MayNotTalk,
        Reason::NotMember,
        Reason::BadSource,
        Reason::BadDestination,
        Reason::NotCarried,
        Reason::TableFull,
    ]
    .into_iter()
    .find(|r| r.words() == s)
    .unwrap_or_else(|| panic!("not one of §6's reasons: {s:?}"))
}

fn answer_of(s: &str) -> Dir {
    match s {
        "ICMP administratively prohibited to the local sender, from the peer's address" => Dir::Out,
        "ICMP administratively prohibited to the peer, from this machine's address" => Dir::In,
        other => panic!("an answer this test does not know: {other:?}"),
    }
}

impl Want {
    fn of(what: &str, j: &Json) -> Want {
        let verdict = j.get("verdict").text();
        match verdict {
            "pass" => {
                keys(what, j, &["verdict", "by"]);
                Want {
                    pass: true,
                    by: Some(by_of(j.get("by").text())),
                    why: None,
                    record: None,
                    answer: None,
                }
            }
            "drop" => {
                let mut allowed = vec!["verdict", "reason"];
                for k in ["refusal record", "answer"] {
                    if j.opt(k).is_some() {
                        allowed.push(k);
                    }
                }
                keys(what, j, &allowed);
                Want {
                    pass: false,
                    by: None,
                    why: Some(why_of(j.get("reason").text())),
                    record: j.opt("refusal record").map(|r| reason_of(r.text())),
                    answer: j.opt("answer").map(|a| answer_of(a.text())),
                }
            }
            other => panic!("{what}: a verdict {other:?}"),
        }
    }

    /// A packet that passes, by whatever way.
    fn passes() -> Want {
        Want {
            pass: true,
            by: None,
            why: None,
            record: None,
            answer: None,
        }
    }
}

/// "at B (in)" or "at A (out)": the machine and the direction.
fn at_of(key: &str) -> (char, Dir) {
    let rest = key.strip_prefix("at ").unwrap_or_else(|| panic!("{key:?}"));
    let (m, d) = rest.split_once(' ').unwrap_or_else(|| panic!("{key:?}"));
    let dir = match d {
        "(in)" => Dir::In,
        "(out)" => Dir::Out,
        _ => panic!("{key:?}"),
    };
    (name_of(m), dir)
}

/// "B (in, the session with A)": the machine, the direction, the peer.
fn at_session(s: &str) -> (char, Dir, char) {
    let (m, rest) = s.split_once(" (").unwrap_or_else(|| panic!("{s:?}"));
    let (d, peer) = rest
        .strip_suffix(')')
        .and_then(|r| r.split_once(", the session with "))
        .unwrap_or_else(|| panic!("{s:?}"));
    let dir = match d {
        "in" => Dir::In,
        "out" => Dir::Out,
        _ => panic!("{s:?}"),
    };
    (name_of(m), dir, name_of(peer))
}

fn state_name(s: State) -> &'static str {
    match s {
        State::Opening => "opening",
        State::Unconfirmed => "unconfirmed",
        State::Open => "open",
        State::Closing => "closing",
        State::UdpOne => "UDP, one direction seen",
        State::UdpBoth => "UDP, both directions seen",
        State::Echo => "ICMP echo",
    }
}

/// An entry as a file lists it: its state, its openers, its life in seconds.
type Listed = (String, Vec<String>, u64);

fn listed(j: &Json) -> Vec<Listed> {
    let mut v: Vec<Listed> = j
        .list()
        .iter()
        .map(|e| {
            keys("an entry", e, &["state", "openers", "life"]);
            let mut openers: Vec<String> = e
                .get("openers")
                .list()
                .iter()
                .map(|o| o.text().to_string())
                .collect();
            openers.sort();
            (
                e.get("state").text().to_string(),
                openers,
                e.get("life").number(),
            )
        })
        .collect();
    v.sort();
    v
}

impl<'w> Net<'w> {
    fn new(w: &'w World, rules: Rules) -> Net<'w> {
        Net {
            w,
            rules,
            engines: BTreeMap::new(),
            now: 0,
        }
    }

    fn fresh(&self, n: char, now: u64) -> Engine {
        let mut e = Engine::new(self.w.id(n), Limits::default());
        e.set_rules(self.rules.clone(), now);
        e
    }

    fn engine(&mut self, n: char) -> &mut Engine {
        if !self.engines.contains_key(&n) {
            let e = self.fresh(n, 0);
            self.engines.insert(n, e);
        }
        self.engines.get_mut(&n).expect("just made")
    }

    /// A restart of `n`'s daemon at `now`: its tables are empty (§4.1).
    fn restart(&mut self, n: char, now: u64) {
        let e = self.fresh(n, now);
        self.engines.insert(n, e);
    }

    /// A new working state at `now`, at every machine (§4.2).
    fn apply(&mut self, rules: Rules, now: u64) {
        self.rules = rules;
        for e in self.engines.values_mut() {
            e.set_rules(self.rules.clone(), now);
        }
    }

    /// The entries alive at `n` now (with `peer` only, if named), as a file lists them.
    fn entries(&mut self, n: char, peer: Option<char>) -> Vec<Listed> {
        let now = self.now;
        let peer = peer.map(|p| self.w.id(p));
        let mut v: Vec<Listed> = self
            .engine(n)
            .flows()
            .alive(now)
            .filter(|(k, _)| peer.is_none_or(|p| k.peer == p))
            .map(|(_, e)| {
                let mut openers = Vec::new();
                if e.opener(End::Me) {
                    openers.push("me".to_string());
                }
                if e.opener(End::Peer) {
                    openers.push("peer".to_string());
                }
                (
                    state_name(e.state).to_string(),
                    openers,
                    e.state.life_ms() / 1000,
                )
            })
            .collect();
        v.sort();
        v
    }

    #[track_caller]
    fn same_entries(&mut self, what: &str, n: char, peer: Option<char>, want: &Json) {
        assert_eq!(self.entries(n, peer), listed(want), "{what}: {n}'s entries");
    }

    /// The refusal log at `n` (of `peer` only, if named), oldest first, against a file's
    /// list of records: each `{t, peer, protocol, ports, direction, reason}`, a `null`
    /// protocol and ports being a record of a packet that did not pass §3.1 (policy draft
    /// 9, §6), which the log holds as protocol 0 and ports (0, 0).
    #[track_caller]
    fn same_records(&mut self, what: &str, n: char, peer: Option<char>, want: &Json) {
        let w = self.w;
        let peer = peer.map(|p| w.id(p));
        let got: Vec<_> = self
            .engine(n)
            .log()
            .iter()
            .filter(|r| peer.is_none_or(|p| r.peer == p))
            .copied()
            .collect();
        let want = want.list();
        assert_eq!(got.len(), want.len(), "{what}: {n}'s records");
        for (i, (r, j)) in got.iter().zip(want).enumerate() {
            let what = format!("{what}: {n}'s record {i}");
            keys(
                &what,
                j,
                &["t", "peer", "protocol", "ports", "direction", "reason"],
            );
            let fields = match (j.get("protocol"), j.get("ports")) {
                (Json::Null, Json::Null) => (0, (0, 0)),
                (p, Json::List(ports)) => {
                    let p = u8::try_from(p.number()).expect("a protocol");
                    assert_ne!(p, 0, "{what}: a protocol of 0 is the record's none");
                    let port = |k: usize| u16::try_from(ports[k].number()).expect("a port");
                    assert_eq!(ports.len(), 2, "{what}");
                    (p, (port(0), port(1)))
                }
                other => panic!("{what}: protocol and ports {other:?}"),
            };
            let dir = match j.get("direction").text() {
                "in" => Dir::In,
                "out" => Dir::Out,
                other => panic!("{what}: direction {other:?}"),
            };
            assert_eq!(
                (r.at_ms, r.peer, (r.proto, r.ports), r.dir, r.reason),
                (
                    j.get("t").number() * 1000,
                    w.id(w.peer_of(j.get("peer").text())),
                    fields,
                    dir,
                    reason_of(j.get("reason").text()),
                ),
                "{what}"
            );
        }
    }

    /// One packet at machine `n`, going `dir` on its session with `peer`, judged against
    /// what the file wants.
    #[track_caller]
    fn judge(&mut self, what: &str, n: char, dir: Dir, peer: char, pkt: &[u8], want: &Want) {
        let now = self.now;
        let pid = self.w.id(peer);
        let e = self.engine(n);
        let before: PeerCounts = e.counts(&pid).cloned().unwrap_or_default();
        let recorded = e.log().recorded;
        let got = e.check_by(now, &pid, dir, pkt);
        let after: PeerCounts = e.counts(&pid).cloned().unwrap_or_default();
        let last = e.log().iter().last().copied();
        let what = format!("{what} (at {n}, {dir:?}, the session with {peer})");
        if want.pass {
            let by = got.unwrap_or_else(|why| panic!("{what}: dropped, {why:?}"));
            if let Some(b) = want.by {
                assert_eq!(by, b, "{what}: how it passed");
            }
            assert_eq!(after, before, "{what}: a packet that passes is not counted");
            assert_eq!(e.log().recorded, recorded, "{what}: no refusal record");
            return;
        }
        let why = match got {
            Ok(by) => panic!("{what}: passed by {by:?}, where the file drops it"),
            Err(w) => w,
        };
        assert_eq!(Some(why), want.why, "{what}: the reason");
        // Counted once, under its kind (§6).
        assert_eq!(
            after.dropped(),
            before.dropped() + 1,
            "{what}: counted once"
        );
        match why {
            Why::Form(d) => assert_eq!(after.form_of(d), before.form_of(d) + 1, "{what}"),
            Why::TableFull => assert_eq!(after.table_full, before.table_full + 1, "{what}"),
            Why::NotMember => assert_eq!(after.not_member, before.not_member + 1, "{what}"),
            _ => assert_eq!(after.flow, before.flow + 1, "{what}: §3.2's counter"),
        }
        // The refusal record (§6), or none.
        match want.record {
            Some(r) => {
                assert_eq!(e.log().recorded, recorded + 1, "{what}: one refusal record");
                let last = last.expect("a record");
                assert_eq!(
                    (last.reason, last.peer, last.dir, last.at_ms),
                    (r, pid, dir, now),
                    "{what}: the refusal record"
                );
                // Draft 9, §6: protocol and ports only for a packet that passed §3.1.
                let unparsed = matches!(why, Why::NotMember | Why::Form(_));
                assert_eq!(
                    (last.proto, last.ports) == (0, (0, 0)),
                    unparsed,
                    "{what}: the record's protocol and ports {:?}",
                    (last.proto, last.ports)
                );
            }
            None => assert_eq!(e.log().recorded, recorded, "{what}: no refusal record"),
        }
        // The answer (§3.2), or none.
        match want.answer {
            Some(to) => {
                assert!(why.answered(), "{what}: {why:?} is not answered");
                assert_eq!(dir, to, "{what}: the answer's way is the packet's");
                self.answer(&what, n, dir, peer, pkt);
            }
            None => assert!(!why.answered(), "{what}: {why:?} would be answered"),
        }
    }

    /// The ICMP "administratively prohibited" the daemon makes of a refused packet: from
    /// the peer's address to the local sender (out), or from this machine's address to the
    /// peer (in); IPv4 type 3 code 13, IPv6 type 1 code 1 (§3.2).
    #[track_caller]
    fn answer(&self, what: &str, n: char, dir: Dir, peer: char, pkt: &[u8]) {
        let mut out = vec![0u8; inner::ICMP_MAX];
        let len = inner::icmp_prohibited(pkt, &mut out)
            .unwrap_or_else(|| panic!("{what}: the daemon makes no answer"));
        let a = &out[..len];
        let (from, to) = match dir {
            Dir::Out => (peer, n),
            Dir::In => (n, peer),
        };
        let (from, to) = (self.w.member(from), self.w.member(to));
        match a[0] >> 4 {
            4 => {
                assert_eq!(
                    (&a[12..16], &a[16..20]),
                    (&from.v4[..], &to.v4[..]),
                    "{what}"
                );
                assert_eq!((a[9], a[20], a[21]), (1, 3, 13), "{what}");
            }
            6 => {
                assert_eq!(
                    (&a[8..16], &a[24..32]),
                    (&from.v6[..8], &to.v6[..8]),
                    "{what}"
                );
                assert_eq!((a[6], a[40], a[41]), (58, 1, 1), "{what}");
            }
            v => panic!("{what}: an answer of version {v}"),
        }
    }

    /// One step of a file: a packet judged at each end the step names, then the entries
    /// it lists after. Steps of other kinds are the tests' own.
    #[track_caller]
    fn step(&mut self, vid: &str, s: &Json) {
        let what = format!("{vid}: {}", s.get("what").text());
        if let Some(t) = s.opt("t") {
            self.now = t.number() * 1000;
        }
        let pkt = s.get("packet").bytes();
        let mut seen = vec!["t", "what", "packet"];
        if let Some(at) = s.opt("at") {
            let (n, dir, peer) = at_session(at.text());
            self.judge(
                &what,
                n,
                dir,
                peer,
                &pkt,
                &Want::of(&what, s.get("verdict")),
            );
            seen.extend(["at", "verdict"]);
        } else {
            let from = name_of(s.get("from").text());
            let to = name_of(s.get("to").text());
            seen.extend(["from", "to"]);
            let mut ends = 0;
            for (k, v) in s.pairs() {
                if !k.starts_with("at ") {
                    continue;
                }
                let (n, dir) = at_of(k);
                let peer = match dir {
                    Dir::Out => {
                        assert_eq!(n, from, "{what}: out is at the sender");
                        to
                    }
                    Dir::In => {
                        assert_eq!(n, to, "{what}: in is at the receiver");
                        from
                    }
                };
                self.judge(&what, n, dir, peer, &pkt, &Want::of(&what, v));
                seen.push(k);
                ends += 1;
            }
            assert!(ends > 0, "{what}: judged nowhere");
        }
        for (k, v) in s.pairs() {
            if let Some(m) = k.strip_suffix("'s entry after") {
                self.same_entries(&what, name_of(m), None, v);
                seen.push(k);
            }
        }
        if s.opt("t").is_none() {
            seen.retain(|k| *k != "t");
        }
        keys(&what, s, &seen);
    }

    /// Every step of a list of packet steps.
    #[track_caller]
    fn steps(&mut self, vid: &str, steps: &[Json]) {
        for s in steps {
            self.step(vid, s);
        }
    }
}

/// A vector whose steps are all packets, in §8's world.
fn run(name: &str, extra: &[&str]) -> (Json, Net<'static>) {
    let w: &'static World = Box::leak(Box::new(world()));
    let v = vector(name, extra);
    let mut net = Net::new(w, w.policy(&bare(&vector_rules(w, &v)), &[]));
    net.steps(&name.to_uppercase(), v.get("steps").list());
    (v, net)
}

// ---------------------------------------------------------------------------------------
// Positive
// ---------------------------------------------------------------------------------------

#[test]
fn av1() {
    let (v, mut net) = run("av1", &["B's entry"]);
    net.same_entries("AV1", 'B', None, v.get("B's entry"));
}

#[test]
fn av2() {
    run("av2", &[]);
}

#[test]
fn av3() {
    run("av3", &[]);
}

#[test]
fn av4() {
    run("av4", &[]);
}

/// `may_talk` for every ordered pair, by the daemon's rules; the rules that connect each
/// pair, with their direction; why it is false; and §2's row, by the function the node
/// asks (`k5control::policy::row`, which `no_session_by_policy` wraps).
#[test]
fn av5() {
    let w = world();
    let v = file("av5");
    keys(
        "av5",
        &v,
        &[
            "case",
            "spec",
            "what",
            "provisional",
            "world",
            "expect (§8)",
            "pairs",
            "more (the reference's own, not AV5)",
        ],
    );
    assert_eq!(v.get("case").text(), "AV5");
    // Its world is world.json's: the same ids, roles and rule bytes.
    let vw = v.get("world");
    for (name, m) in vw.get("members").pairs() {
        let n = name_of(name);
        assert_eq!(m.get("peer_id").array::<16>(), w.id(n), "{n}");
        assert_eq!(m.get("role").number(), u64::from(w.roles[&n]), "{n}");
    }
    for (name, h) in vw.get("hubs").pairs() {
        assert_eq!(h.get("peer_id").array::<16>(), w.id(name_of(name)));
    }
    assert!(
        vw.get("carried-removal list (of the machine asking)")
            .list()
            .is_empty()
    );
    let named: Vec<(String, Vec<u8>)> = vw
        .get("rules")
        .pairs()
        .iter()
        .map(|(n, r)| (n.clone(), r.get("bytes").bytes()))
        .collect();
    assert_eq!(named.len(), w.rules.len());
    for ((n, bytes), (wn, wr)) in named.iter().zip(&w.rules) {
        assert_eq!(n, wn);
        assert_eq!(StateRule::from_bytes(bytes).as_ref(), Some(wr), "{n}");
    }
    let rules = w.policy(&w.r1_r5(), &[]);
    let state_rules = w.r1_r5();
    let role_of = |p: &[u8; 16]| w.members.iter().find(|m| &m.peer == p).map(|m| m.role);
    let is_hub = |p: &[u8; 16]| *p == w.id(w.hub);
    // Each rule alone, with a kind it covers: does it run from `f` to `t`?
    let runs = |i: usize, f: &PeerId, t: &PeerId| {
        let r = &rules.rules()[i];
        let kind = match r.proto {
            17 => Kind::Udp(r.port_lo),
            1 => Kind::Echo,
            _ => Kind::Tcp(r.port_lo),
        };
        rules.matches(r, f, t, kind)
    };
    let pairs = v.get("pairs").list();
    assert_eq!(pairs.len(), 36, "every ordered pair of A to E and H");
    for p in pairs {
        let (a, b) = (name_of(p.get("a").text()), name_of(p.get("b").text()));
        let what = format!("AV5 {a}-{b}");
        let (ia, ib) = (w.id(a), w.id(b));
        let talk = p.get("may_talk").boolean();
        assert_eq!(rules.may_talk(&ia, &ib), talk, "{what}: may_talk");
        let mut extra = vec!["a", "b", "may_talk", "§2 at a, for a session with b"];
        if talk {
            extra.push("rules");
            let mut want: Vec<String> = p
                .get("rules")
                .list()
                .iter()
                .map(|r| r.text().to_string())
                .collect();
            want.sort();
            let mut got = Vec::new();
            for (i, (name, _)) in w.rules.iter().enumerate() {
                if runs(i, &ia, &ib) {
                    got.push(format!("{name} {a}->{b}"));
                }
                if runs(i, &ib, &ia) {
                    got.push(format!("{name} {b}->{a}"));
                }
            }
            got.sort();
            assert_eq!(got, want, "{what}: the rules that connect them");
        } else {
            extra.push("why false");
            let mut want: Vec<String> = p
                .get("why false")
                .list()
                .iter()
                .map(|r| r.text().to_string())
                .collect();
            want.sort();
            let mut got = Vec::new();
            if a == b {
                got.push("the same machine".to_string());
            } else {
                for n in [a, b] {
                    if w.roles.get(&n) == Some(&5) {
                        got.push(format!("{n} is the signer's machine (role 5)"));
                    }
                    if n == w.hub {
                        got.push(format!(
                            "{n} is a hub (may_talk is never asked about a hub)"
                        ));
                    }
                }
                if got.is_empty() {
                    got.push("no rule connects them".to_string());
                }
            }
            got.sort();
            got.dedup();
            assert_eq!(got, want, "{what}: why it is false");
        }
        keys(&what, p, &extra);
        let row_want = row_of(p.get("§2 at a, for a session with b").text());
        assert_eq!(
            row(&state_rules, role_of, is_hub, &ia, &ib),
            row_want,
            "{what}: §2's row"
        );
    }
}

fn row_of(s: &str) -> Row {
    match s {
        "no session with itself" => Row::Itself,
        "at a hub, admit is the control plane's answer alone (not this table)" => Row::AtHub,
        "the peer is a hub: admit at most yes" => Row::Hub,
        "a member whose role is signer, or any member when this machine's role is signer: admit at most no" => {
            Row::Signer
        }
        "a member, and may_talk(self, peer): admit at most yes" => Row::MayTalk,
        "any other member (no rule connects the two): admit at most no" => Row::NoRule,
        other => panic!("a row of §2 this test does not know: {other:?}"),
    }
}

/// The error makes no entry, at either end.
#[test]
fn av6() {
    let w = world();
    let v = vector("av6", &["entries made by the error"]);
    let steps = v.get("steps").list();
    assert_eq!(steps.len(), 2);
    let mut net = Net::new(&w, w.policy(&w.r1_r5(), &[]));
    net.step("AV6", &steps[0]);
    let before = (net.entries('A', None).len(), net.entries('B', None).len());
    net.step("AV6", &steps[1]);
    let made = v.get("entries made by the error").number() as usize;
    assert_eq!(
        (net.entries('A', None).len(), net.entries('B', None).len()),
        (before.0 + made, before.1 + made)
    );
}

#[test]
fn av7() {
    run("av7", &[]);
}

/// B's daemon restarts during AV1: A's next segment re-makes the entry as unconfirmed;
/// B's answer opens it.
#[test]
fn av8() {
    let w = world();
    let v = vector("av8", &["B's entry after A's segment", "after B's answer"]);
    let steps = v.get("steps").list();
    assert_eq!(steps.len(), 5);
    let mut net = Net::new(&w, w.policy(&w.r1_r5(), &[]));
    net.steps("AV8", &steps[..2]);
    let r = &steps[2];
    keys("AV8 restart", r, &["t", "what"]);
    assert_eq!(
        r.get("what").text(),
        "B's daemon restarts: its table is empty"
    );
    net.now = r.get("t").number() * 1000;
    net.restart('B', net.now);
    assert!(net.entries('B', None).is_empty());
    net.step("AV8", &steps[3]);
    net.same_entries("AV8", 'B', None, v.get("B's entry after A's segment"));
    net.step("AV8", &steps[4]);
    net.same_entries("AV8", 'B', None, v.get("after B's answer"));
}

#[test]
fn av9() {
    let (v, _) = run("av9", &["lifetimes (s)"]);
    let lives = v.get("lifetimes (s)");
    keys("AV9 lifetimes", lives, &["opening", "open", "closing"]);
    for (name, s) in [
        ("opening", State::Opening),
        ("open", State::Open),
        ("closing", State::Closing),
    ] {
        assert_eq!(lives.get(name).number() * 1000, s.life_ms(), "{name}");
    }
}

/// Three fragments of B's answer on AV4's flow, in order and with the last first.
#[test]
fn av10() {
    let w = world();
    let v = vector("av10", &[HAND_VALUES]);
    payloads_are_the_stated_values("AV10", &v, &["the datagram's UDP payload (2,992 bytes)"]);
    let orders = v.get("steps");
    keys("AV10", orders, &["in order", "the last before the middle"]);
    for (name, steps) in orders.pairs() {
        let mut net = Net::new(&w, w.policy(&w.r1_r5(), &[]));
        net.steps(&format!("AV10, {name}"), steps.list());
    }
}

#[test]
fn av11() {
    run("av11", &[]);
}

// ---------------------------------------------------------------------------------------
// Negative
// ---------------------------------------------------------------------------------------

#[test]
fn an1() {
    run("an1", &[]);
}

#[test]
fn an2() {
    run("an2", &[]);
}

#[test]
fn an3() {
    run("an3", &[]);
}

#[test]
fn an4() {
    run("an4", &[]);
}

#[test]
fn an5() {
    run("an5", &[]);
}

#[test]
fn an6() {
    run("an6", &[]);
}

#[test]
fn an7() {
    let (v, _) = run("an7", &[HAND_VALUES]);
    payloads_are_the_stated_values(
        "AN7",
        &v,
        &[
            "the fragmented datagram's UDP payload (2000 bytes)",
            "the IPv6 TCP segment's payload (64 bytes)",
            "the fragmented datagram's UDP payload (2000 bytes) (2)",
        ],
    );
}

/// Every malformed packet is dropped by its reason; "the daemon keeps running" is that
/// every check returned.
#[test]
fn an8() {
    let (v, _) = run("an8", &["the daemon keeps running"]);
    assert_eq!(
        v.get("the daemon keeps running").text(),
        "every check returned a verdict; none raised"
    );
}

#[test]
fn an9() {
    run("an9", &[]);
}

/// A new state removes R1 while AV1's connection is open: both entries go when it is
/// applied, the next segments either way are dropped, and so is a later fragment whose
/// first passed before.
#[test]
fn an10() {
    let w = world();
    let v = vector("an10", &[HAND_VALUES]);
    payloads_are_the_stated_values(
        "AN10",
        &v,
        &["the fragmented segment's TCP payload (2000 bytes)"],
    );
    let steps = v.get("steps").list();
    assert_eq!(steps.len(), 7);
    let mut net = Net::new(&w, w.policy(&w.r1_r5(), &[]));
    net.steps("AN10", &steps[..3]);
    let s = &steps[3];
    keys(
        "AN10 the new state",
        s,
        &["t", "what", "B's entry", "A's entry"],
    );
    assert_eq!(s.get("what").text(), "a new state removes R1");
    net.now = s.get("t").number() * 1000;
    net.apply(w.policy(&without(&w.rules, "R1"), &[]), net.now);
    net.same_entries("AN10", 'B', None, s.get("B's entry"));
    net.same_entries("AN10", 'A', None, s.get("A's entry"));
    net.steps("AN10", &steps[4..]);
}

/// A is suspended while AV1's connection is open: B's entry goes, and A's next segment
/// is "not a member", unparsed, its record with no protocol and no ports (draft 9). (That B's session with A goes is the control plane's, Control §7,
/// and policy §2 applied again by the node: not the packet engine's.)
#[test]
fn an11() {
    let w = world();
    let records = "B's refusal log, A's record";
    let v = vector("an11", &[records]);
    let steps = v.get("steps").list();
    assert_eq!(steps.len(), 4);
    let mut net = Net::new(&w, w.policy(&w.r1_r5(), &[]));
    net.steps("AN11", &steps[..2]);
    let s = &steps[2];
    keys(
        "AN11 suspended",
        s,
        &["t", "what", "B's entry", "B's session with A"],
    );
    assert_eq!(s.get("what").text(), "A is suspended");
    assert_eq!(
        s.get("B's session with A").text(),
        "gone (Control §7; policy §2 applied again)"
    );
    net.now = s.get("t").number() * 1000;
    net.apply(w.policy(&w.r1_r5(), &['A']), net.now);
    net.same_entries("AN11", 'B', None, s.get("B's entry"));
    net.step("AN11", &steps[3]);
    net.same_records("AN11", 'B', Some('A'), v.get(records));
}

/// 8,193 UDP flows from A to B port 5005, every packet the file's: the first 8,192 pass,
/// the last is "table full", counted and recorded; C's flow after is unaffected.
#[test]
fn an12() {
    let w = world();
    let v = vector("an12", &[]);
    let steps = v.get("steps").list();
    assert_eq!(steps.len(), 2);
    let s = &steps[0];
    let counter = "B's counter 'table full'";
    keys(
        "AN12 the flows",
        s,
        &[
            "t",
            "what",
            "packets",
            "the first 8,192",
            "the 8,193rd",
            counter,
        ],
    );
    assert_eq!(
        s.get("what").text(),
        "8,193 UDP packets from A to B port 5005, source ports 1 to 8,193 in that order, each judged at B (in)"
    );
    assert_eq!(s.get("the first 8,192").text(), "pass");
    let last = Want::of("AN12 the 8,193rd", s.get("the 8,193rd"));
    let mut net = Net::new(&w, w.policy(&bare(&vector_rules(&w, &v)), &[]));
    net.now = s.get("t").number() * 1000;
    let packets = s.get("packets").list();
    assert_eq!(packets.len(), 8_193);
    let pass = Want::passes();
    for (i, p) in packets.iter().enumerate() {
        let want = if i < 8_192 { &pass } else { &last };
        net.judge(
            &format!("AN12 packet {}", i + 1),
            'B',
            Dir::In,
            'A',
            &p.bytes(),
            want,
        );
    }
    let a = w.id('A');
    assert_eq!(
        net.engine('B').counts(&a).map(|c| c.table_full),
        Some(s.get(counter).number()),
        "AN12: {counter}"
    );
    net.step("AN12", &steps[1]);
}

/// §2 at B and D: no session, so no answer to an INIT; D's heartbeat reaches B through a
/// hub, B's session with which is normal. Judged by §2's row as the node asks it
/// (`k5control::policy::row`). That the node then answers no handshake is k5-node's
/// (`no_session_by_policy`; k5-node's tests/policy.rs, §2's table row by row), below the
/// packet engine.
#[test]
fn an13() {
    let w = world();
    let v = vector("an13", &[]);
    let steps = v.get("steps").list();
    assert_eq!(steps.len(), 4);
    let state_rules = w.r1_r5();
    let role_of = |p: &[u8; 16]| w.members.iter().find(|m| &m.peer == p).map(|m| m.role);
    let is_hub = |p: &[u8; 16]| *p == w.id(w.hub);
    for (s, (what, at, from)) in steps[..3].iter().zip([
        ("E (no rule to B) sends B an INIT", 'B', 'E'),
        ("D sends B an INIT", 'B', 'D'),
        ("B sends D an INIT", 'D', 'B'),
    ]) {
        keys(what, s, &["what", "at", "§2", "result"]);
        assert_eq!(s.get("what").text(), what);
        assert_eq!(name_of(s.get("at").text()), at);
        assert_eq!(s.get("result").text(), "no answer");
        let r = row(&state_rules, role_of, is_hub, &w.id(at), &w.id(from));
        assert_eq!(r, row_of(s.get("§2").text()), "{what}");
        assert!(!r.allows(), "{what}: admit at most no");
    }
    let s = &steps[3];
    keys("AN13 heartbeat", s, &["what", "result"]);
    assert_eq!(s.get("what").text(), "D's heartbeat");
    assert_eq!(
        s.get("result").text(),
        "reaches B through a hub: B's session with H is normal (the peer is a hub)"
    );
    let r = row(&state_rules, role_of, is_hub, &w.id('B'), &w.id(w.hub));
    assert_eq!(r, Row::Hub);
    assert!(r.allows());
}

/// The hub's side as the daemon gives it its questions: `admitted_member` from what the
/// control plane said (`relay::Known`), `may_talk` from the daemon's rules.
struct View<'a> {
    known: HashMap<PeerId, Known>,
    rules: &'a Rules,
}

impl HubView for View<'_> {
    fn admitted_member(&self, peer: &PeerId) -> bool {
        admitted_member(&self.known, peer)
    }
    fn may_talk(&self, a: &PeerId, b: &PeerId) -> bool {
        self.rules.may_talk(a, b)
    }
    fn normal_lanes(&self, peer: &PeerId) -> Option<u8> {
        self.known.contains_key(peer).then_some(1)
    }
    fn any_session(&self, peer: &PeerId) -> bool {
        self.known.contains_key(peer)
    }
    fn confirmed_size(&self, _: &PeerId) -> u16 {
        k5net_relay::size::FLOOR
    }
}

/// Every member admitted with a normal session at the hub, none suspended.
fn hub_view<'a>(w: &World, rules: &'a Rules) -> View<'a> {
    let known = w
        .members
        .iter()
        .map(|m| {
            (
                m.peer,
                Known {
                    hub: false,
                    suspended: false,
                },
            )
        })
        .collect();
    View { known, rules }
}

/// `RELAY_OPEN` from C naming E, and naming D: refused, code 2, by a hub asking the
/// daemon's `may_talk` (relay §3 step 3); the refusal's bytes are the file's.
#[test]
fn an14() {
    an14_of(&vector("an14", &[HAND_FRAMES, HAND_VALUES]));
}

/// AN14 on a file's value: each step's `RELAY_OPEN` is the frame the file states, given
/// to the hub from the machine the file says gave it.
fn an14_of(v: &Json) {
    let w = world();
    let steps = v.get("steps").list();
    assert_eq!(steps.len(), 2);
    let hand = hand_frames("AN14", v);
    assert_eq!(
        hand.len(),
        steps.len(),
        "AN14: one frame given for each step"
    );
    let rules = w.policy(&w.r1_r5(), &[]);
    let view = hub_view(&w, &rules);
    // The hub of the file's stated randomness: a refusal draws nothing more.
    let (mut hub, mut rng, _, _) = stated_hub("AN14", v);
    for ((s, (what, named)), given) in steps
        .iter()
        .zip([
            ("RELAY_OPEN from C naming E", 'E'),
            ("RELAY_OPEN from C naming D", 'D'),
        ])
        .zip(&hand)
    {
        keys(what, s, &["what", "RELAY_REFUSE", "code"]);
        assert_eq!(s.get("what").text(), what);
        let want = s.get("RELAY_REFUSE").bytes();
        let req = u32::from_le_bytes(want[..4].try_into().expect("4 bytes"));
        // The frame given is the step's: from C, naming the machine the step names, with
        // the request number the refusal answers.
        assert_eq!(given.by, w.id('C'), "{what}: who gave the frame");
        assert_eq!(
            given.frame,
            Frame::Open {
                req,
                peer: w.id(named),
                lanes: 1,
            },
            "{what}: the frame given"
        );
        let out = hub.frame(&given.by, true, &given.frame, 0, &view, &mut rng);
        assert_eq!(
            out,
            vec![(
                w.id('C'),
                Frame::Refuse {
                    req,
                    code: Code::MayNotTalk
                }
            )],
            "{what}"
        );
        assert_eq!(hex(&out[0].1.encode()), hex(&want), "{what}: the bytes");
        assert_eq!(s.get("code").number(), Code::MayNotTalk as u64, "{what}");
    }
    assert_eq!(rng.0.len(), 8, "AN14: no refusal drew a path id");
}

#[test]
fn an15() {
    let (v, mut net) = run("an15", &["A's entry with B, after"]);
    net.same_entries("AN15", 'A', Some('B'), v.get("A's entry with B, after"));
}

#[test]
fn an16() {
    run("an16", &[]);
}

/// The file's rules R6, R7 and R8 and no others: a `peer_id` that isn't a member, D, and
/// the hub, each named as F; each matches nothing, and D to B, TCP 22, is refused with
/// "the peer may not talk".
#[test]
fn an17() {
    let w = world();
    let mk = "R6, R7, R8 match (with F the machine each names, T = B, TCP 22)";
    let v = vector("an17", &[mk]);
    let rules = vector_rules(&w, &v);
    let names: Vec<&str> = rules.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["R6", "R7", "R8"]);
    let policy = w.policy(&bare(&rules), &[]);
    let matches = v.get(mk);
    keys(mk, matches, &["R6", "R7", "R8"]);
    for (i, (name, r)) in rules.iter().enumerate() {
        // F is the machine the rule names as its `from`, a kind-2 end.
        assert_eq!(r.from_kind, 2, "{name}");
        let f = r.from;
        assert_eq!(
            policy.matches(&policy.rules()[i], &f, &w.id('B'), Kind::Tcp(22)),
            matches.get(name).boolean(),
            "{name}"
        );
    }
    // R6's machine is no member; R7 names D, R8 the hub.
    assert!(w.members.iter().all(|m| m.peer != rules[0].1.from));
    assert_eq!((rules[1].1.from, rules[2].1.from), (w.id('D'), w.id(w.hub)));
    let mut net = Net::new(&w, policy);
    net.steps("AN17", v.get("steps").list());
}

/// On H's own session with B, no IP packet passes (policy drafts 8 and 9, §3 and §6): each
/// is dropped unparsed, counted, recorded with the reason "not a member" and no protocol
/// and no ports, and never answered. The `RELAY_OPEN` on B's session with H is processed
/// by a hub asking the daemon's `may_talk`: a grant to each.
#[test]
fn an18() {
    let records = "B's refusal log, H's records";
    an18_of(&vector("an18", &[records, HAND_FRAMES, HAND_VALUES]));
}

/// AN18 on a file's value: the `RELAY_OPEN` of its last step is the frame the file
/// states, given to the hub from the machine the file says gave it.
fn an18_of(v: &Json) {
    let w = world();
    let records = "B's refusal log, H's records";
    let steps = v.get("steps").list();
    assert_eq!(steps.len(), 4);
    let mut net = Net::new(&w, w.policy(&w.r1_r5(), &[]));
    for s in &steps[..3] {
        let (n, dir, peer) = at_session(s.get("at").text());
        assert_eq!((n, dir, peer), ('B', Dir::In, w.hub));
        net.step("AN18", s);
    }
    net.same_records("AN18", 'B', Some(w.hub), v.get(records));
    let s = &steps[3];
    keys("AN18 relay", s, &["what", "result"]);
    assert_eq!(
        s.get("what").text(),
        "a RELAY_OPEN on B's session with H naming A (a control frame, not a packet here)"
    );
    assert_eq!(
        s.get("result").text(),
        "processed: RELAY_GRANT to B and to A (the session is normal)"
    );
    let rules = w.policy(&w.r1_r5(), &[]);
    let view = hub_view(&w, &rules);
    let (mut hub, mut rng, set, ids) = stated_hub("AN18", v);
    // The frame given is the step's: one, on B's session, naming A.
    let hand = hand_frames("AN18", v);
    assert_eq!(hand.len(), 1, "AN18: one frame given by hand");
    let given = &hand[0];
    assert_eq!(given.by, w.id('B'), "AN18: who gave the frame");
    let Frame::Open {
        req,
        peer,
        lanes: 1,
    } = given.frame
    else {
        panic!("AN18: the frame given: {:?}", given.frame);
    };
    assert_eq!(peer, w.id('A'), "AN18: the machine the frame names");
    let out = hub.frame(&given.by, true, &given.frame, 0, &view, &mut rng);
    // The grant to the machine that asked carries its request's number; the other's, 0.
    let grants: Vec<(char, char, u32)> = out
        .iter()
        .map(|(to, f)| match f {
            Frame::Grant { req, peer, .. } => (w.name(to), w.name(peer), *req),
            other => panic!("AN18: {other:?}"),
        })
        .collect();
    assert_eq!(grants, vec![('B', 'A', req), ('A', 'B', 0)]);
    // The grants carry the file's stated values: its first set number, and its first two
    // path ids (one lane, the asker's direction first), each end's send id the other's
    // receive id.
    let lanes: Vec<([u8; 8], [u8; 8], [u8; 8])> = out
        .iter()
        .map(|(_, f)| match f {
            Frame::Grant { set_no, ids, .. } => (set_no.0, ids[0].send_id.0, ids[0].recv_id.0),
            other => panic!("AN18: {other:?}"),
        })
        .collect();
    assert_eq!(lanes[0].0, set, "AN18: B's grant's set number");
    assert_eq!(lanes[1].0, set, "AN18: A's grant's set number");
    let mut drawn = vec![lanes[0].1, lanes[0].2];
    drawn.sort_unstable();
    assert_eq!(
        drawn,
        ids[..2],
        "AN18: the path ids are the file's first two"
    );
    assert_eq!(
        (lanes[1].1, lanes[1].2),
        (lanes[0].2, lanes[0].1),
        "AN18: A's are B's swapped"
    );
    assert_eq!(
        rng.0.len(),
        6,
        "AN18: the six path ids the file states and no grant drew"
    );
}

/// A vector's file with texts in it replaced, for the tests that the frames given by hand
/// are read and replayed: each `old` must be in the file exactly once.
fn altered(name: &str, changes: &[(&str, &str)]) -> Json {
    let path = format!("{}/{name}.json", dir());
    let mut text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    for (old, new) in changes {
        assert_eq!(text.matches(old).count(), 1, "{name}: {old:?} once");
        text = text.replacen(old, new, 1);
    }
    Json::parse(&text)
}

/// A body that is not what its file says it was built from is refused: AN14's first
/// frame with E's `peer_id` made A's in the body alone.
#[test]
#[should_panic(expected = "AN14: the body is not what the file says it was built from")]
fn a_hand_frame_whose_body_is_not_what_it_was_built_from_is_refused() {
    an14_of(&altered(
        "an14",
        &[(
            "\"body (hex)\": \"09000000e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e501000000\"",
            "\"body (hex)\": \"09000000a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a101000000\"",
        )],
    ));
}

/// The frame AN14 gives the hub is the one its file states: with E's `peer_id` made A's
/// in the body and in what it was built from, the frame is no longer the step's.
#[test]
#[should_panic(expected = "RELAY_OPEN from C naming E: the frame given")]
fn an14_takes_its_frames_from_the_file() {
    an14_of(&altered(
        "an14",
        &[
            (
                "\"body (hex)\": \"09000000e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e501000000\"",
                "\"body (hex)\": \"09000000a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a101000000\"",
            ),
            (
                "\"peer_id\": \"e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5\"",
                "\"peer_id\": \"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1\"",
            ),
        ],
    ));
}

/// Who gave AN18's frame is the file's word: given by C, it is not B's.
#[test]
#[should_panic(expected = "AN18: who gave the frame")]
fn an18_takes_who_gave_its_frame_from_the_file() {
    an18_of(&altered(
        "an18",
        &[(
            "\"by\": \"b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2\"",
            "\"by\": \"c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3\"",
        )],
    ));
}

/// A member of a hand frame that no code here reads fails the test, as everywhere.
#[test]
#[should_panic(expected = "input: frames given by hand: the file's members")]
fn a_hand_frame_with_a_member_nobody_reads_is_refused() {
    an18_of(&altered(
        "an18",
        &[(
            "\"ctype\": \"0x38 RELAY_OPEN\",",
            "\"ctype\": \"0x38 RELAY_OPEN\", \"more\": 1,",
        )],
    ));
}

#[test]
fn an19() {
    run("an19", &[]);
}

/// The file's rule R9 alone, `{any -> any, proto 0, 0-65535}`: A to D and D to B are
/// refused with "the peer may not talk", not "no rule".
#[test]
fn an20() {
    let (v, _) = run("an20", &[]);
    let w = world();
    let names: Vec<String> = vector_rules(&w, &v).into_iter().map(|(n, _)| n).collect();
    assert_eq!(names, ["R9"]);
}

#[test]
fn an21() {
    run("an21", &[]);
}

#[test]
fn an22() {
    run("an22", &[]);
}

#[test]
fn an23() {
    run("an23", &[]);
}

/// AN24's steps, run on a net with the file's rules R10 and R11 and no others: returns the
/// net for AN27.
fn an24_run(w: &World) -> Net<'_> {
    let v = vector("an24", &["at B"]);
    assert_eq!(
        v.get("at B").text(),
        "the entry was made with both ends as openers (both rules allowed it then); the removal leaves B alone"
    );
    let rules = vector_rules(w, &v);
    let names: Vec<&str> = rules.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["R10", "R11"]);
    let mut net = Net::new(w, w.policy(&bare(&rules), &[]));
    let steps = v.get("steps").list();
    assert_eq!(steps.len(), 6);
    net.steps("AN24", &steps[..2]);
    let r = &steps[2];
    keys("AN24 restart", r, &["t", "what"]);
    assert_eq!(r.get("what").text(), "B's daemon restarts");
    net.now = r.get("t").number() * 1000;
    net.restart('B', net.now);
    net.step("AN24", &steps[3]);
    let s = &steps[4];
    keys(
        "AN24 removal",
        s,
        &["t", "what", "B's entry before", "B's entry after"],
    );
    assert_eq!(s.get("what").text(), "the A -> B rule (R10) is removed");
    net.now = s.get("t").number() * 1000;
    net.same_entries("AN24 before", 'B', None, s.get("B's entry before"));
    net.apply(w.policy(&without(&rules, "R10"), &[]), net.now);
    net.same_entries("AN24 after", 'B', None, s.get("B's entry after"));
    net.step("AN24", &steps[5]);
    net
}

#[test]
fn an24() {
    let w = world();
    an24_run(&w);
}

/// 10,000 TCP SYNs from C to B to ports no rule names, then A to B, TCP 23, every packet
/// the file's: each refused, "no rule"; B's log holds A's record and C's last 32, the
/// file's 33 records in order.
#[test]
fn an25() {
    let w = world();
    let v = vector("an25", &[]);
    let steps = v.get("steps").list();
    assert_eq!(steps.len(), 3);
    let mut net = Net::new(&w, w.policy(&bare(&vector_rules(&w, &v)), &[]));
    let s = &steps[0];
    keys("AN25 C", s, &["t", "what", "packets"]);
    assert_eq!(
        s.get("what").text(),
        "10,000 TCP SYNs from C to B, source port 40000, destination ports 10000 to 19999 in that order, each judged at B (in): dropped, no rule"
    );
    net.now = s.get("t").number() * 1000;
    let refused = Want {
        pass: false,
        by: None,
        why: Some(Why::NoRule),
        record: Some(Reason::NoRule),
        answer: Some(Dir::In),
    };
    let packets = s.get("packets").list();
    assert_eq!(packets.len(), 10_000);
    for (i, p) in packets.iter().enumerate() {
        net.judge(
            &format!("AN25 C {i}"),
            'B',
            Dir::In,
            'C',
            &p.bytes(),
            &refused,
        );
    }
    let s = &steps[1];
    keys("AN25 A", s, &["t", "what", "packet", "verdict"]);
    assert_eq!(
        s.get("what").text(),
        "A to B, TCP SYN to port 23, at B (in)"
    );
    net.now = s.get("t").number() * 1000;
    let want = Want::of("AN25 A", s.get("verdict"));
    net.judge("AN25 A", 'B', Dir::In, 'A', &s.get("packet").bytes(), &want);
    let s = &steps[2];
    keys(
        "AN25 the log",
        s,
        &["B's refusal log, by peer", "B's refusal log"],
    );
    let mut by_peer: BTreeMap<char, u64> = BTreeMap::new();
    for r in net.engine('B').log().iter() {
        *by_peer.entry(w.name(&r.peer)).or_default() += 1;
    }
    let want: BTreeMap<char, u64> = s
        .get("B's refusal log, by peer")
        .pairs()
        .iter()
        .map(|(n, c)| (name_of(n), c.number()))
        .collect();
    assert_eq!(by_peer, want);
    net.same_records("AN25", 'B', None, s.get("B's refusal log"));
}

#[test]
fn an26() {
    let (v, _) = run("an26", &[HAND_VALUES]);
    payloads_are_the_stated_values(
        "AN26",
        &v,
        &["the fragmented segment's TCP payload (76 bytes)"],
    );
}

/// AN24's connection after the A -> B rule is removed (AN24's steps first): A's fresh
/// SYN on the same four ports is "no rule".
#[test]
fn an27() {
    let w = world();
    let v = vector("an27", &[]);
    let mut net = an24_run(&w);
    net.steps("AN27", v.get("steps").list());
}

/// At hub H, `admit` for a member is the control plane's answer alone: §2's table is not
/// asked (its row at a hub), for B, for D and for C. That a suspended member gets K5P
/// §2's limited session is the node's and K5P's (k5-node's tests of the door); the daemon's
/// part is that its relay admits a suspended member to no relayed path.
#[test]
fn an28() {
    let w = world();
    let v = vector("an28", &["note"]);
    assert_eq!(
        v.get("note").text(),
        "at a hub admit is the control plane's answer alone (policy §2, K5P §2): a member or the signer's machine, not removed, gets a normal session; a suspended one the limited session"
    );
    let steps = v.get("steps").list();
    assert_eq!(steps.len(), 3);
    let state_rules = w.r1_r5();
    let role_of = |p: &[u8; 16]| w.members.iter().find(|m| &m.peer == p).map(|m| m.role);
    let is_hub = |p: &[u8; 16]| *p == w.id(w.hub);
    for (s, (what, peer, session)) in steps.iter().zip([
        ("at hub H, a handshake from member B", 'B', "normal"),
        (
            "at hub H, a handshake from the signer's machine D",
            'D',
            "normal",
        ),
        (
            "at hub H, a handshake from a suspended member (C)",
            'C',
            "K5P §2's limited session (a suspended member at a hub)",
        ),
    ]) {
        keys(what, s, &["what", "session"]);
        assert_eq!(s.get("what").text(), what);
        assert_eq!(s.get("session").text(), session, "{what}");
        assert_eq!(
            row(&state_rules, role_of, is_hub, &w.id(w.hub), &w.id(peer)),
            Row::AtHub,
            "{what}"
        );
    }
    let mut known = HashMap::new();
    known.insert(
        w.id('C'),
        Known {
            hub: false,
            suspended: true,
        },
    );
    assert!(!admitted_member(&known, &w.id('C')));
}

/// §3 and §6 of draft 9: "not a member" (a hub, a machine the working state does not
/// hold, a suspended member, this machine suspended) is refused before §3.1, unparsed;
/// a record carries the protocol and ports only of a packet that passed §3.1. Each case
/// in a world of its own, at B, inbound; the session's peer is the record's, and who is
/// suspended is the case's words (each case named here, so a new one fails the test).
#[test]
fn s6_record_fields() {
    let mut w = world();
    // "58 sixteen times, a machine the working state does not hold".
    let stranger = [0x58; 16];
    assert!(w.ids.values().all(|id| *id != stranger));
    w.ids.insert('X', stranger);
    let v = file("s6-record-fields");
    keys("S6", &v, &["id", "spec", "required", "cases"]);
    assert_eq!(v.get("id").text(), "S6-RECORD-FIELDS");
    let cases = v.get("cases").list();
    assert_eq!(cases.len(), 7);
    for c in cases {
        let what = format!("S6: {}", c.get("case").text());
        keys(&what, c, &["case", "at", "packet", "verdict", "the record"]);
        let suspended: &[char] = match c.get("case").text() {
            "on H's session with B: a UDP packet (a hub is no member)"
            | "from 58 sixteen times, a machine the working state does not hold"
            | "C to B, SCTP to port 8443: refused in §3.1 (step 4)"
            | "on C's session, a TCP SYN with A's source address: refused in §3.1 (step 2)"
            | "C to B, TCP SYN to port 23: passed §3.1, no rule" => &[],
            "from A, a suspended member" => &['A'],
            "at B while B itself is suspended: C to B, TCP 443" => &['B'],
            other => panic!("a case this test does not know: {other:?}"),
        };
        assert_eq!(c.get("at").text(), "B (in)", "{what}");
        let record = c.get("the record");
        let peer = w.peer_of(record.get("peer").text());
        let mut net = Net::new(&w, w.policy(&w.r1_r5(), suspended));
        net.now = record.get("t").number() * 1000;
        let want = Want::of(&what, c.get("verdict"));
        net.judge(&what, 'B', Dir::In, peer, &c.get("packet").bytes(), &want);
        net.same_records(&what, 'B', None, &Json::List(vec![record.clone()]));
    }
}

/// §2 (S2-LEASE): the table only lowers what the lease leaves. At C, for B (R2 and R5
/// connect them) the row is "a member, and may_talk": the session is what the lease left,
/// normal or control-only; for E (no rule) the row is "no rule": no session, whatever the
/// lease left. The row is the daemon's (`Rules::row`, `k5-control`'s, the one the node's
/// `admit` follows); "at most" is the row's `allows`.
#[test]
fn s2_lease() {
    let w = world();
    let v = file("s2-lease");
    keys("S2", &v, &["id", "input", "required (§8)", "steps"]);
    assert_eq!(v.get("id").text(), "S2-LEASE");
    let rules = w.policy(&w.r1_r5(), &[]);
    let is_hub = |p: &PeerId| *p == w.id(w.hub);
    let steps = v.get("steps").list();
    assert_eq!(steps.len(), 4);
    for st in steps {
        keys(
            "S2 step",
            st,
            &["at", "peer", "the lease leaves", "§2", "the session"],
        );
        let (at, peer) = (name_of(st.get("at").text()), name_of(st.get("peer").text()));
        let lease = st.get("the lease leaves").text();
        let what = format!("S2: at {at}, {peer}, the lease leaving {lease}");
        let row = rules.row(&w.id(at), &w.id(peer), is_hub);
        assert_eq!(row, row_of(st.get("§2").text()), "{what}: §2's row");
        let session = match (row.allows(), lease) {
            (false, "normal" | "control-only") => "none",
            (true, "normal") => "normal",
            (true, "control-only") => "control-only",
            other => panic!("{what}: {other:?}"),
        };
        assert_eq!(session, st.get("the session").text(), "{what}");
    }
}

/// §4.1 (S4-LIFETIMES): for each state, B's answering packet one second before the
/// entry's life passes at A, and at its life is dropped (no entry: a TCP or UDP packet
/// meets no rule, an echo reply opens nothing). The file names no packets, so each state
/// is made by the steps of the file that makes it, and B's packet is that file's ("an
/// implementation judges the packets of the files and makes none of its own", §8). The
/// reference makes the file with every packet that makes the state at 0 s and B's packet
/// at `t` (k5p-ref 34ab955d, `policyvec.py` `s4_lifetimes`), so here too: the steps run at
/// 0 s, whatever times their own files give them, and then, in a world of its own for
/// each time (a packet that passes extends the entry), B's packet is judged at A at `t`.
/// (Run at their own times, AV9's FIN from A at 10 s and B's at 11 s, the closing entry
/// at A is last extended at 10 s, by A's FIN: §4.1 extends on an opener's packet and the
/// first from the other end only. That is the engine reading §4.1 rightly, not a
/// lifetime that differs.)
#[test]
fn s4_lifetimes() {
    let w = world();
    let v = file("s4-lifetimes");
    keys("S4", &v, &["id", "spec", "what", "cases"]);
    assert_eq!(v.get("id").text(), "S4-LIFETIMES");
    // A file's step, moved to 0 s.
    let step = |name: &str, k: usize| match file(name).get("steps").list()[k].clone() {
        Json::Object(fields) => Json::Object(
            fields
                .into_iter()
                .map(|(key, val)| {
                    if key == "t" {
                        (key, Json::Number("0".into()))
                    } else {
                        (key, val)
                    }
                })
                .collect(),
        ),
        other => panic!("{name} step {k}: {other:?}"),
    };
    let av9 = |k: usize| step("av9", k);
    let cases = v.get("cases").pairs();
    assert_eq!(cases.len(), 5);
    for (name, c) in cases {
        keys(name, c, &["life (s)", "B's packet"]);
        // The steps that make the state, and B's packet.
        let (setup, b): (Vec<Json>, Json) = match name.as_str() {
            "TCP opening (a SYN, no answer yet)" => (vec![step("av1", 0)], step("av1", 1)),
            "UDP, one direction" => (vec![step("an16", 0)], step("an16", 1)),
            "ICMP echo" => (vec![step("av3", 0)], step("av3", 1)),
            "TCP open" => ((0..4).map(av9).collect(), av9(5)),
            "TCP closing" => ((0..6).map(av9).collect(), av9(6)),
            other => panic!("a state this test does not know: {other:?}"),
        };
        assert_eq!(b.get("from").text(), "B", "{name}: B's packet");
        let pkt = b.get("packet").bytes();
        let life = c.get("life (s)").number();
        let made = |vid: &str| {
            let mut net = Net::new(&w, w.policy(&w.r1_r5(), &[]));
            net.steps(vid, &setup);
            net
        };
        let mut net = made(name);
        let lives: Vec<u64> = net.entries('A', Some('B')).iter().map(|e| e.2).collect();
        assert_eq!(lives, vec![life], "{name}: A's entry and its life");
        let pid = w.id('B');
        let judged = c.get("B's packet").list();
        assert_eq!(judged.len(), 2, "{name}");
        for j in judged {
            keys(name, j, &["t", "at A (in)", "reason"]);
            let t = j.get("t").number();
            let what = format!("S4 {name}, B's packet at {t} s");
            let mut net = made(&what);
            let now = t * 1000;
            let got = net.engine('A').check_by(now, &pid, Dir::In, &pkt);
            match (j.get("at A (in)").text(), j.get("reason")) {
                ("pass", Json::Null) => {
                    assert!(got.is_ok(), "{what}: dropped, {got:?}");
                }
                ("drop", r) => assert_eq!(got, Err(why_of(r.text())), "{what}"),
                other => panic!("{what}: {other:?}"),
            }
        }
    }
}

/// §6 (S6-RULES-IN-WORDS): the rules that apply to each member, in words. The words are
/// the reference's and the spec fixes none, so what is compared is what they say: which
/// of R1 to R5 apply to the member, at which end ("this machine may open …" is out, "…
/// may open … to this machine" is in), and the protocol and ports, against the daemon's
/// own words (`Rules::describe`, which status shows): each rule alone, at that member.
#[test]
fn s6_rules_in_words() {
    let w = world();
    let v = file("s6-rules-in-words");
    keys("S6W", &v, &["id", "spec", "what", "rules in words"]);
    assert_eq!(v.get("id").text(), "S6-RULES-IN-WORDS");
    let words = v.get("rules in words");
    let names: Vec<char> = words.pairs().iter().map(|(n, _)| name_of(n)).collect();
    assert_eq!(names, vec!['A', 'B', 'C', 'D', 'E'], "every member");
    for (m, lines) in words.pairs() {
        let me = w.id(name_of(m));
        let lines: Vec<&str> = lines.list().iter().map(Json::text).collect();
        for (rule, r) in &w.rules {
            let what = format!("S6W {m}, {rule}");
            let theirs: Vec<&str> = lines
                .iter()
                .filter_map(|l| l.strip_prefix(&format!("{rule}: ")))
                .collect();
            let mine = w.policy(&[*r], &[]).describe(&me);
            if theirs.is_empty() {
                assert!(mine.is_empty(), "{what}: the daemon says {mine:?}");
                continue;
            }
            assert_eq!(mine.len(), 1, "{what}: {mine:?}");
            let mut ends: Vec<&str> = theirs
                .iter()
                .map(|l| {
                    if l.starts_with("this machine may open ") {
                        "out"
                    } else if l.ends_with(" to this machine") {
                        "in"
                    } else {
                        panic!("{what}: an end this test does not know: {l:?}")
                    }
                })
                .collect();
            ends.sort_unstable();
            let at = match ends.as_slice() {
                ["out"] => "(out)",
                ["in"] => "(in)",
                ["in", "out"] => "(out and in)",
                other => panic!("{what}: {other:?}"),
            };
            assert!(mine[0].ends_with(at), "{what}: {at} against {mine:?}");
            let said = mine[0]
                .split_once(": ")
                .and_then(|(_, x)| x.rsplit_once(" ("))
                .map(|(x, _)| x)
                .unwrap_or_else(|| panic!("{what}: {mine:?}"));
            for l in &theirs {
                assert!(
                    l.contains(said),
                    "{what}: {l:?} against the daemon's {said:?}"
                );
            }
        }
        // Nothing listed for a rule this world doesn't have.
        for l in &lines {
            assert!(
                w.rules
                    .iter()
                    .any(|(n, _)| l.starts_with(&format!("{n}: "))),
                "S6W {m}: {l:?}"
            );
        }
    }
}
