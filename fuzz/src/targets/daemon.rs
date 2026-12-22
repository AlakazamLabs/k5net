//! Targets 25 to 27: the daemon's three parsers of outside input, on arbitrary bytes.
//! Plain code (no socket is opened), so they run on every platform that builds the
//! daemon (Linux and macOS).
//!
//! **25, `daemon_config`:** the configuration file (`k5net_daemon::config`). Besides the
//! driver's oracles: a file that parses holds only what the rules allow (each address in
//! a mesh prefix, at most one of each family, no default-route mesh, a loopback metrics
//! address, every number in its range) and parses again the same; an error names a line
//! the file has (or 0 for the whole file) and says something.
//!
//! **26, `control_proto`:** the control socket's protocol and command line
//! (`k5net_ctl::local`, `k5net_ctl::cli::parse`). The input is cut into frames as the
//! daemon reads them; each frame is a request: one that decodes encodes back to exactly
//! its bytes (one encoding per request), and its fields are in range. Each frame read as
//! a response that decodes encodes back to its bytes. The input split at zero bytes is
//! also a command line: one the parser accepts makes a request that decodes back to
//! itself. Version 2 requests (frames up to `MAX_REQUEST_V2`) are held to the same: one
//! that decodes encodes back to its bytes, with a body only where its command takes one
//! and never over the bound.
//!
//! **27, `http_head`:** the metrics endpoint's request parser (`k5net_daemon::http`). A
//! head that parses ends at its blank line within [`MAX_HEAD`], its path starts with `/`,
//! and the bytes up to its end parse to the same head; one that is incomplete has no
//! blank line and is shorter than the bound. The answer to anything states its own body's
//! length exactly.

use k5net_ctl::cli::{self, Parsed};
use k5net_ctl::local::{
    self, Body, MAX_ARG, MAX_BODY, MAX_PATH, MAX_REQUEST, MAX_REQUEST_V2, Request, Request2,
    Response, param_range,
};
use k5net_daemon::config;
use k5net_daemon::http::{self, MAX_HEAD};

use crate::Target;
use crate::mutate::Shape;
use crate::reach::{Reached, hit};

fn daemon_config(data: &[u8]) {
    let first = config::parse_bytes(data);
    let again = config::parse_bytes(data);
    assert_eq!(first, again, "parsing is deterministic");
    match first {
        Ok(c) => {
            hit(Reached::ConfigParsed);
            assert!(!c.mesh.is_empty() && !c.addresses.is_empty());
            for a in &c.addresses {
                assert!(
                    c.mesh.iter().any(|m| m.contains(*a)),
                    "an address in no mesh"
                );
            }
            assert!(c.addresses.iter().filter(|a| a.is_ipv4()).count() <= 1);
            assert!(c.addresses.iter().filter(|a| a.is_ipv6()).count() <= 1);
            assert!(c.listen.iter().filter(|a| a.is_ipv4()).count() <= 1);
            assert!(c.listen.iter().filter(|a| a.is_ipv6()).count() <= 1);
            assert!(c.mesh.iter().all(|m| !m.is_default()));
            for (i, m) in c.mesh.iter().enumerate() {
                assert!(
                    c.mesh[..i].iter().all(|n| !n.overlaps(m)),
                    "overlapping mesh"
                );
            }
            assert!(
                c.metrics
                    .is_none_or(|m| m.ip().is_loopback() && m.port() != 0)
            );
            assert!((1280..=9000).contains(&c.mtu));
            assert!((1..=8).contains(&c.lanes));
            assert!((64..=8192).contains(&c.tx_slots));
            assert!(c.state_dir.is_absolute() && c.socket.is_absolute());
            assert!(c.address_map.is_empty() || c.static_peers.is_some());
            assert!(c.listen_addrs().len() <= 2);
        }
        Err(e) => {
            hit(Reached::ConfigRefused);
            let lines = data.iter().filter(|&&b| b == b'\n').count() + 1;
            assert!(e.line <= lines, "line {} of {lines}", e.line);
            assert!(!e.what.is_empty());
        }
    }
}

fn check_request(r: &Request) {
    let (lo, hi) = param_range(r.command);
    assert!(r.param >= lo && r.param <= hi);
    assert!(r.arg.len() <= MAX_ARG);
    // An argument exactly when the command takes one: a peer (ping, trace) or, since
    // command 7, a setting (dev-pacing); a non-peer argument with no other command.
    assert_eq!(r.command.takes_arg(), !r.arg.is_empty());
    if !r.arg.is_empty() && !r.command.takes_peer() {
        assert_eq!(r.command, local::Command::DevPacing);
    }
}

fn check_request2(r: &Request2) {
    let (lo, hi) = param_range(r.command);
    assert!(r.param >= lo && r.param <= hi);
    assert!(r.arg.len() <= MAX_ARG);
    match &r.body {
        Body::None => assert!(!r.command.needs_body()),
        Body::Bytes(b) => assert!(r.command.needs_body() && b.len() <= MAX_BODY),
        Body::Path(p) => {
            // A path where a body is needed, or where the daemon writes (export, and the
            // add entry of a join decision's yes).
            assert!(r.command.needs_body() || r.command.writes_path());
            assert!(p.starts_with('/') && p.len() <= MAX_PATH);
        }
    }
    assert!(r.confirm.is_none() || r.command.confirm_len().is_some());
    if let Some(v1) = r.as_v1() {
        check_request(&v1);
    }
}

fn control_proto(data: &[u8]) {
    if let Ok((frames, _)) = local::split_frames(data, MAX_REQUEST_V2) {
        for f in frames {
            if let Ok(r) = Request2::decode(f) {
                hit(Reached::CtlRequest2);
                check_request2(&r);
                assert_eq!(r.encode(), f, "one encoding per version 2 request");
            }
        }
    }
    match local::split_frames(data, MAX_REQUEST) {
        Ok((frames, rest)) => {
            assert!(
                rest.len() < 4
                    || rest.len()
                        < 4 + u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize
            );
            for f in frames {
                hit(Reached::CtlFrame);
                match Request::decode(f) {
                    Ok(r) => {
                        hit(Reached::CtlRequest);
                        check_request(&r);
                        assert_eq!(r.encode(), f, "one encoding per request");
                    }
                    Err(e) => {
                        hit(Reached::CtlRefused);
                        assert!(!e.to_string().is_empty());
                    }
                }
                if let Some(r) = Response::decode(f) {
                    hit(Reached::CtlResponse);
                    assert_eq!(r.encode(), f, "a response encodes back");
                }
            }
        }
        Err(n) => {
            hit(Reached::CtlRefused);
            assert!(n > MAX_REQUEST);
        }
    }
    // The bytes as a command line.
    let args: Vec<String> = data
        .split(|&b| b == 0)
        .take(16)
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect();
    match cli::parse(&args) {
        Parsed::Send(_, r) => {
            hit(Reached::CtlArgs);
            check_request(&r);
            assert_eq!(Request::decode(&r.encode()), Ok(r));
        }
        Parsed::Send2(_, r) => {
            hit(Reached::CtlArgs2);
            check_request2(&r);
            assert_eq!(Request2::decode(&r.encode()), Ok(*r));
        }
        // `join` with no file: only a join with no body, which the prompt fills.
        Parsed::PromptJoin(_, r) => {
            assert!(r.command == local::Command::Join && r.body == local::Body::None);
        }
        // `restart` runs a command as root: only for that word, alone but for `--json`.
        Parsed::Restart(json) => {
            assert_eq!(args.iter().filter(|a| *a == "restart").count(), 1);
            assert!(args.iter().all(|a| a == "restart" || a == "--json"));
            assert_eq!(json, args.iter().any(|a| a == "--json"));
        }
        Parsed::Help | Parsed::Refuse(..) => {}
    }
}

fn http_head(data: &[u8]) {
    let parsed = http::parse_head(data);
    match parsed {
        Ok(Some(h)) => {
            hit(Reached::HttpHead);
            assert!(h.len <= MAX_HEAD && h.len <= data.len());
            assert_eq!(&data[h.len - 4..h.len], b"\r\n\r\n");
            assert!(h.path.starts_with('/'));
            assert_eq!(
                http::parse_head(&data[..h.len]),
                Ok(Some(h)),
                "the head alone"
            );
        }
        Ok(None) => {
            hit(Reached::HttpIncomplete);
            assert!(data.len() < MAX_HEAD);
            assert!(!data.windows(4).any(|w| w == b"\r\n\r\n"));
        }
        Err(_) => hit(Reached::HttpRefused),
    }
    let out = http::respond(
        parsed.and_then(|h| h.ok_or(http::HttpError::TooLarge)),
        &mut || "k5net_up 1\n".to_string(),
    );
    let end = out
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("a response head")
        + 4;
    let head = std::str::from_utf8(&out[..end]).expect("an ASCII head");
    let len: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("Content-Length: "))
        .and_then(|v| v.trim().parse().ok())
        .expect("a length");
    assert!(head.contains("Connection: close\r\n"));
    let body = out.len() - end;
    assert!(
        body == len || body == 0,
        "the body is its stated length (or none, for HEAD)"
    );
}

fn config_seeds() -> Vec<Vec<u8>> {
    let id = "07".repeat(32);
    let base = format!("network-id {id}\naddress 198.18.0.1\nmesh 198.18.0.0/15\n");
    vec![
        base.clone().into_bytes(),
        format!(
            "# k5net\n{base}address 2001:2:0:5::1\nmesh 2001:2::/48\nlisten 0.0.0.0:51820\n\
             listen [::]:51820\nmtu 1400\nlanes 2\ntx-slots 512\nrx-bytes 1048576\n\
             send-buffer system\nrecv-buffer 4194304\nstate-dir /var/lib/k5net\n\
             socket /run/k5net/k5net.sock\nmetrics 127.0.0.1:9455\nlog debug\ninterface utun\n"
        )
        .into_bytes(),
        format!(
            "{base}dev-static-peers /etc/k5net/peers\ndev-address-map 127.0.0.1:1 198.19.0.1:1\n"
        )
        .into_bytes(),
        format!("{base}metrics 198.18.0.1:9455\n").into_bytes(),
        format!("{base}mtu 1400\nmtu 1400\n").into_bytes(),
        b"colour red\n".to_vec(),
        Vec::new(),
    ]
}

fn control_seeds() -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    let reqs = [
        Request {
            command: local::Command::Status,
            json: true,
            all: true,
            param: 0,
            arg: String::new(),
        },
        Request {
            command: local::Command::Ping,
            json: false,
            all: false,
            param: 3,
            arg: "198.18.0.2".into(),
        },
        Request {
            command: local::Command::Trace,
            json: true,
            all: false,
            param: 10,
            arg: "abcd".into(),
        },
        Request {
            command: local::Command::DevPacing,
            json: false,
            all: false,
            param: 0,
            arg: "on:4".into(),
        },
    ];
    let mut both = Vec::new();
    for r in &reqs {
        let mut f = Vec::new();
        local::write_frame(&mut f, &r.encode()).unwrap();
        both.extend_from_slice(&f);
        v.push(f);
    }
    v.push(both);
    let mut f = Vec::new();
    local::write_frame(
        &mut f,
        &Response::new(local::Kind::Line, "out lane0 transport").encode(),
    )
    .unwrap();
    v.push(f);
    v.push(vec![0, 0, 0x10, 0]);
    for r in [
        Request2 {
            command: local::Command::Submit,
            json: false,
            all: false,
            param: 0,
            arg: String::new(),
            confirm: Some(local::Confirm::Entry([3; 32])),
            body: Body::Bytes(vec![0x5a; 40]),
        },
        Request2 {
            command: local::Command::Export,
            json: true,
            all: false,
            param: 0,
            arg: "notice:0011223344556677".into(),
            confirm: None,
            body: Body::Path("/var/tmp/notice".into()),
        },
    ] {
        let mut f = Vec::new();
        local::write_frame(&mut f, &r.encode()).unwrap();
        v.push(f);
    }
    let args = |words: &[&str]| words.join("\u{0}").into_bytes();
    v.push(args(&["ping", "abcd", "--count", "5", "--json"]));
    v.push(args(&["status", "--all"]));
    v.push(args(&["trace", "198.18.0.2", "--seconds", "2"]));
    v.push(args(&["time", "settle", "--confirm", "77"]));
    v.push(args(&["import", "/var/tmp/file"]));
    v
}

fn http_seeds() -> Vec<Vec<u8>> {
    vec![
        b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: */*\r\n\r\n".to_vec(),
        b"HEAD /metrics?x=1 HTTP/1.0\r\n\r\n".to_vec(),
        b"GET /metrics HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello".to_vec(),
        b"POST /metrics HTTP/1.1\r\n\r\n".to_vec(),
        b"GET /metrics HTTP/1.1\r\nHost: x".to_vec(),
        b"GET /metrics HTTP/1.1\nHost: x\r\n\r\n".to_vec(),
    ]
}

/// Targets 25 to 27.
pub fn targets() -> Vec<Target> {
    vec![
        Target {
            name: "daemon_config",
            what: "k5-net: the daemon's configuration file; what parses keeps the rules, errors name a line",
            run: daemon_config,
            seeds: config_seeds,
            shape: Shape {
                fields: &[(0, 10), (11, 64), (76, 8), (84, 10), (95, 4), (99, 16)],
                lengths: &[0, 1, 76, 100, 1024, 1025, 4096],
                max_len: 8192,
            },
            max_alloc: 4 << 20,
        },
        Target {
            name: "control_proto",
            what: "k5-net-ctl: control-socket frames, requests, responses and the command line; one encoding each",
            run: control_proto,
            seeds: control_seeds,
            shape: Shape {
                fields: &[(0, 4), (4, 1), (5, 1), (6, 1), (7, 2), (9, 2), (11, 8)],
                lengths: &[0, 3, 4, 5, 10, 11, 12, 266, 267],
                max_len: 4096,
            },
            max_alloc: 1 << 20,
        },
        Target {
            name: "http_head",
            what: "k5-net: the metrics endpoint's HTTP/1.1 request head; heads end at their blank line, answers state their length",
            run: http_head,
            seeds: http_seeds,
            shape: Shape {
                fields: &[(0, 3), (3, 1), (4, 8), (12, 1), (13, 8), (21, 2), (23, 4)],
                lengths: &[0, 4, 20, 25, 8191, 8192, 8193],
                max_len: 9000,
            },
            max_alloc: 64 << 10,
        },
    ]
}
