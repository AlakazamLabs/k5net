//! A minimal HTTP/1.1 responder for the metrics endpoint: `GET /metrics` and nothing
//! else, on a loopback address only, bounded in time and memory.
//!
//! - **Loopback only.** [`MetricsServer::bind`] refuses any address that is not
//!   127.0.0.0/8 or ::1, before a socket is made, and each accepted connection's peer
//!   must be loopback too. (A policy rule may later open it to a named machine; that
//!   is phase 3, and not here.)
//! - **One connection at a time**, on its own thread; each gets at most [`DEADLINE`] in
//!   all and [`MAX_HEAD`] bytes of request head, then it is answered or closed.
//! - **What it understands:** a request line `GET <target> HTTP/1.1` (or 1.0, or `HEAD`),
//!   header lines `name: value`, the blank line. A body (`Content-Length` other than 0,
//!   any `Transfer-Encoding`), a folded header line, a bare LF, a control character, or a
//!   target that is not an absolute path is refused with 400. Every response says
//!   `Connection: close`, and the connection is closed after it.
//!
//! The parser ([`parse_head`]) is plain code on bytes, fuzzed (target 27).

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use k5net_io::linux::wait_readable;
#[cfg(target_os = "macos")]
use k5net_io::macos::wait_readable;

/// The longest request head read.
pub const MAX_HEAD: usize = 8192;
/// The most header lines.
pub const MAX_HEADERS: usize = 64;
/// The longest a connection is kept, from accept to close.
pub const DEADLINE: Duration = Duration::from_secs(2);

/// A request's method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// GET.
    Get,
    /// HEAD: the same answer without its body.
    Head,
}

/// A request head, parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head<'a> {
    /// The method.
    pub method: Method,
    /// The path, without any query.
    pub path: &'a str,
    /// The bytes the head took, the blank line included.
    pub len: usize,
}

/// Why a head was refused: the status to answer with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpError {
    /// 400.
    BadRequest(&'static str),
    /// 405: a method other than GET or HEAD.
    Method,
    /// 431: the head is longer than [`MAX_HEAD`], or has too many lines.
    TooLarge,
    /// 505: not HTTP/1.0 or 1.1.
    Version,
}

impl HttpError {
    /// The status line's code and reason.
    pub fn status(&self) -> (u16, &'static str) {
        match self {
            HttpError::BadRequest(_) => (400, "Bad Request"),
            HttpError::Method => (405, "Method Not Allowed"),
            HttpError::TooLarge => (431, "Request Header Fields Too Large"),
            HttpError::Version => (505, "HTTP Version Not Supported"),
        }
    }
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Parses the request head at the start of `buf`: `Ok(None)` if it isn't whole yet (and
/// `buf` is still under [`MAX_HEAD`]).
pub fn parse_head(buf: &[u8]) -> Result<Option<Head<'_>>, HttpError> {
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n");
    let Some(end) = end else {
        if buf.len() >= MAX_HEAD {
            return Err(HttpError::TooLarge);
        }
        // A bare LF ends nothing here, and is refused as soon as it is seen.
        if let Some(i) = buf.iter().position(|&b| b == b'\n')
            && (i == 0 || buf[i - 1] != b'\r')
        {
            return Err(HttpError::BadRequest("a bare LF"));
        }
        return Ok(None);
    };
    if end + 4 > MAX_HEAD {
        return Err(HttpError::TooLarge);
    }
    let head = &buf[..end];
    // Every line ends with CRLF; the last one's CR is the one the blank line follows.
    let count = head.iter().filter(|&&b| b == b'\n').count();
    if count > MAX_HEADERS {
        return Err(HttpError::TooLarge);
    }
    let mut lines = head.split(|&b| b == b'\n').enumerate().map(|(i, l)| {
        if i < count {
            l.strip_suffix(b"\r")
                .ok_or(HttpError::BadRequest("a bare LF"))
        } else {
            Ok(l)
        }
    });
    let first = lines
        .next()
        .ok_or(HttpError::BadRequest("no request line"))??;
    let mut parts = first.split(|&b| b == b' ');
    let (Some(m), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(HttpError::BadRequest(
            "the request line is not method, target, version",
        ));
    };
    if m.is_empty() || !m.iter().all(|&b| is_tchar(b)) {
        return Err(HttpError::BadRequest("a bad method"));
    }
    let method = match m {
        b"GET" => Method::Get,
        b"HEAD" => Method::Head,
        _ => return Err(HttpError::Method),
    };
    match version {
        b"HTTP/1.1" | b"HTTP/1.0" => {}
        v if v.starts_with(b"HTTP/") => return Err(HttpError::Version),
        _ => return Err(HttpError::BadRequest("not HTTP")),
    }
    if target.first() != Some(&b'/')
        || target.len() > 1024
        || !target.iter().all(|&b| b.is_ascii_graphic())
    {
        return Err(HttpError::BadRequest("the target is not an absolute path"));
    }
    let target = std::str::from_utf8(target).map_err(|_| HttpError::BadRequest("not ASCII"))?;
    let path = target.split('?').next().unwrap_or(target);
    for line in lines {
        let line = line?;
        if line.first().is_some_and(|&b| b == b' ' || b == b'\t') {
            return Err(HttpError::BadRequest("a folded header line"));
        }
        let colon = line
            .iter()
            .position(|&b| b == b':')
            .ok_or(HttpError::BadRequest("a header line with no colon"))?;
        let (name, value) = (&line[..colon], &line[colon + 1..]);
        if name.is_empty() || !name.iter().all(|&b| is_tchar(b)) {
            return Err(HttpError::BadRequest("a bad header name"));
        }
        if value.iter().any(|&b| b != b'\t' && (b < 0x20 || b == 0x7f)) {
            return Err(HttpError::BadRequest("a control character in a header"));
        }
        let value = value.trim_ascii();
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            return Err(HttpError::BadRequest("a request body"));
        }
        if name.eq_ignore_ascii_case(b"content-length") && value != b"0" {
            return Err(HttpError::BadRequest("a request body"));
        }
    }
    Ok(Some(Head {
        method,
        path,
        len: end + 4,
    }))
}

/// The whole response to `head` (or to a refused one): status line, headers, and the
/// body unless the method was HEAD. `body` is called only for `GET /metrics` and `HEAD
/// /metrics`.
pub fn respond(head: Result<Head<'_>, HttpError>, body: &mut dyn FnMut() -> String) -> Vec<u8> {
    let (code, reason, text, send_body) = match head {
        Ok(h) if h.path == "/metrics" => (200, "OK", body(), h.method == Method::Get),
        Ok(h) => (
            404,
            "Not Found",
            "only /metrics is here\n".to_string(),
            h.method == Method::Get,
        ),
        Err(e) => {
            let (code, reason) = e.status();
            let why = match e {
                HttpError::BadRequest(w) => w,
                _ => reason,
            };
            (code, reason, format!("{why}\n"), true)
        }
    };
    let ctype = if code == 200 {
        "text/plain; version=0.0.4; charset=utf-8"
    } else {
        "text/plain; charset=utf-8"
    };
    let mut out = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        text.len()
    )
    .into_bytes();
    if send_body {
        out.extend_from_slice(text.as_bytes());
    }
    out
}

/// What the endpoint has done, since it started.
#[derive(Debug, Default)]
pub struct ServerStats {
    /// Connections accepted.
    pub accepted: AtomicU64,
    /// Answered 200.
    pub ok: AtomicU64,
    /// Answered with an error status.
    pub refused: AtomicU64,
    /// Closed at the deadline, or on a read error, unanswered.
    pub timed_out: AtomicU64,
}

/// The metrics endpoint: a listener on a loopback address and its thread.
pub struct MetricsServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    stats: Arc<ServerStats>,
}

/// Refuses an address that is not loopback.
pub fn check_loopback(addr: SocketAddr) -> io::Result<()> {
    if !addr.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{addr} is not a loopback address: the metrics endpoint listens on localhost \
                 only (127.0.0.1 or [::1])"
            ),
        ));
    }
    Ok(())
}

impl MetricsServer {
    /// Binds `addr` (loopback only, else `PermissionDenied`) and serves `GET /metrics`
    /// with what `render` gives, on a thread of its own, until dropped.
    pub fn bind(
        addr: SocketAddr,
        render: impl FnMut() -> String + Send + 'static,
    ) -> io::Result<MetricsServer> {
        check_loopback(addr)?;
        let l = TcpListener::bind(addr)?;
        l.set_nonblocking(true)?;
        let addr = l.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(ServerStats::default());
        let (stop2, stats2) = (stop.clone(), stats.clone());
        let thread = std::thread::Builder::new()
            .name("k5net-metrics".into())
            .spawn(move || serve(l, &stop2, &stats2, render))?;
        Ok(MetricsServer {
            addr,
            stop,
            thread: Some(thread),
            stats,
        })
    }

    /// The address it listens on.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Its counters.
    pub fn stats(&self) -> &ServerStats {
        &self.stats
    }
}

impl Drop for MetricsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn serve(
    l: TcpListener,
    stop: &AtomicBool,
    stats: &ServerStats,
    mut render: impl FnMut() -> String,
) {
    while !stop.load(Ordering::Relaxed) {
        if !matches!(wait_readable(&[l.as_fd()], 100), Ok(true)) {
            continue;
        }
        let Ok((mut s, peer)) = l.accept() else {
            continue;
        };
        stats.accepted.fetch_add(1, Ordering::Relaxed);
        // Each connection is counted while it is still open, and closed after: a client
        // that has seen the close reads counters that include it.
        if !peer.ip().is_loopback() {
            stats.refused.fetch_add(1, Ordering::Relaxed);
        } else {
            match handle(&mut s, &mut render) {
                Some(true) => stats.ok.fetch_add(1, Ordering::Relaxed),
                Some(false) => stats.refused.fetch_add(1, Ordering::Relaxed),
                None => stats.timed_out.fetch_add(1, Ordering::Relaxed),
            };
        }
        let _ = s.shutdown(std::net::Shutdown::Both);
    }
}

/// Reads one request head (within the deadline and the size bound) and answers it; the
/// caller counts the outcome and then closes the connection. `Some(true)` for a 200,
/// `Some(false)` for an error status, `None` if it is to be closed unanswered.
fn handle(s: &mut TcpStream, render: &mut dyn FnMut() -> String) -> Option<bool> {
    let start = Instant::now();
    s.set_nonblocking(false).ok()?;
    let mut buf = [0u8; MAX_HEAD];
    let mut n = 0;
    let head = loop {
        let left = DEADLINE.checked_sub(start.elapsed())?;
        s.set_read_timeout(Some(left.max(Duration::from_millis(1))))
            .ok()?;
        match s.read(&mut buf[n..]) {
            Ok(0) => return None,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
        match parse_head(&buf[..n]) {
            Ok(None) => continue,
            Ok(Some(h)) => break Ok(h),
            Err(e) => break Err(e),
        }
    };
    let ok = matches!(head, Ok(h) if h.path == "/metrics");
    let out = respond(head, render);
    let left = DEADLINE.checked_sub(start.elapsed())?;
    s.set_write_timeout(Some(left.max(Duration::from_millis(1))))
        .ok()?;
    s.write_all(&out).ok()?;
    Some(ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_get_parses() {
        let req = b"GET /metrics?x=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: */*\r\n\r\nrest";
        let h = parse_head(req).unwrap().unwrap();
        assert_eq!(h.method, Method::Get);
        assert_eq!(h.path, "/metrics");
        assert_eq!(h.len, req.len() - 4);
        assert_eq!(
            parse_head(b"HEAD / HTTP/1.0\r\n\r\n")
                .unwrap()
                .unwrap()
                .method,
            Method::Head
        );
        assert_eq!(
            parse_head(b"GET /metrics HTTP/1.1\r\nHost: x").unwrap(),
            None
        );
        assert_eq!(
            parse_head(b"GET /metrics HTTP/1.1\r\nContent-Length: 0\r\n\r\n")
                .unwrap()
                .unwrap()
                .path,
            "/metrics"
        );
    }

    #[test]
    fn malformed_heads_get_their_status() {
        let cases: [(&[u8], u16); 16] = [
            (b"POST /metrics HTTP/1.1\r\n\r\n", 405),
            (b"G@T /metrics HTTP/1.1\r\n\r\n", 400),
            (b"GET /metrics HTTP/2.0\r\n\r\n", 505),
            (b"GET /metrics FTP/1.1\r\n\r\n", 400),
            (b"GET metrics HTTP/1.1\r\n\r\n", 400),
            (b"GET  /metrics HTTP/1.1\r\n\r\n", 400),
            (b"GET /metrics HTTP/1.1 x\r\n\r\n", 400),
            (b"GET /metrics HTTP/1.1\r\nHost\r\n\r\n", 400),
            (b"GET /metrics HTTP/1.1\r\n Host: x\r\n\r\n", 400),
            (b"GET /metrics HTTP/1.1\r\nHo st: x\r\n\r\n", 400),
            (b"GET /metrics HTTP/1.1\r\nX: a\x01b\r\n\r\n", 400),
            (b"GET /metrics HTTP/1.1\r\nContent-Length: 5\r\n\r\n", 400),
            (
                b"GET /metrics HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
                400,
            ),
            (b"GET /metrics HTTP/1.1\nHost: x\r\n\r\n", 400),
            (b"GET /m\xff HTTP/1.1\r\n\r\n", 400),
            (b"GET /metrics HTTP/1.1\nHost: x", 400),
        ];
        for (req, code) in cases {
            let e = parse_head(req).unwrap_err();
            assert_eq!(e.status().0, code, "{:?}", String::from_utf8_lossy(req));
        }
        let long = vec![b'a'; MAX_HEAD];
        assert_eq!(parse_head(&long), Err(HttpError::TooLarge));
        let mut many = b"GET / HTTP/1.1\r\n".to_vec();
        for _ in 0..=MAX_HEADERS {
            many.extend_from_slice(b"A: b\r\n");
        }
        many.extend_from_slice(b"\r\n");
        assert_eq!(parse_head(&many), Err(HttpError::TooLarge));
    }

    #[test]
    fn responses_say_their_length_and_close() {
        let mut body = || "k5net_up 1\n".to_string();
        let h = parse_head(b"GET /metrics HTTP/1.1\r\n\r\n")
            .unwrap()
            .unwrap();
        let r = String::from_utf8(respond(Ok(h), &mut body)).unwrap();
        assert!(r.starts_with("HTTP/1.1 200 OK\r\n"), "{r}");
        assert!(r.contains("Content-Length: 11\r\n") && r.contains("Connection: close\r\n"));
        assert!(r.ends_with("\r\n\r\nk5net_up 1\n"));
        let h = parse_head(b"HEAD /metrics HTTP/1.1\r\n\r\n")
            .unwrap()
            .unwrap();
        let r = String::from_utf8(respond(Ok(h), &mut body)).unwrap();
        assert!(
            r.ends_with("Content-Length: 11\r\nConnection: close\r\n\r\n"),
            "{r}"
        );
        let h = parse_head(b"GET /other HTTP/1.1\r\n\r\n").unwrap().unwrap();
        assert!(
            String::from_utf8(respond(Ok(h), &mut body))
                .unwrap()
                .starts_with("HTTP/1.1 404")
        );
        let r = String::from_utf8(respond(Err(HttpError::Method), &mut body)).unwrap();
        assert!(r.starts_with("HTTP/1.1 405 Method Not Allowed"));
    }

    #[test]
    fn a_non_loopback_address_is_refused_before_binding() {
        for a in ["0.0.0.0:0", "198.18.0.1:9455", "[::]:0", "[2001:2::1]:9455"] {
            let e = MetricsServer::bind(a.parse().unwrap(), String::new)
                .err()
                .unwrap();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{a}");
            assert!(e.to_string().contains("localhost only"));
        }
    }

    fn get(addr: SocketAddr, req: &[u8]) -> String {
        let mut c = TcpStream::connect(addr).unwrap();
        c.write_all(req).unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        out
    }

    #[test]
    fn the_server_answers_refuses_and_times_out() {
        let s =
            MetricsServer::bind("127.0.0.1:0".parse().unwrap(), || "k5net_up 1\n".into()).unwrap();
        let a = s.addr();
        assert!(a.ip().is_loopback());
        let r = get(a, b"GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(
            r.starts_with("HTTP/1.1 200 OK") && r.ends_with("k5net_up 1\n"),
            "{r}"
        );
        assert!(get(a, b"DELETE /metrics HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 405"));
        // A client that sends half a head and waits is closed at the deadline.
        let t0 = Instant::now();
        let mut c = TcpStream::connect(a).unwrap();
        c.write_all(b"GET /metrics HTTP/1.1\r\n").unwrap();
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        assert!(out.is_empty());
        let took = t0.elapsed();
        assert!(
            took >= DEADLINE - Duration::from_millis(100) && took < DEADLINE * 3,
            "{took:?}"
        );
        // And the next is served.
        assert!(get(a, b"GET /metrics HTTP/1.0\r\n\r\n").starts_with("HTTP/1.1 200"));
        assert_eq!(s.stats().ok.load(Ordering::Relaxed), 2);
        assert_eq!(s.stats().refused.load(Ordering::Relaxed), 1);
        assert_eq!(s.stats().timed_out.load(Ordering::Relaxed), 1);
        drop(s);
        assert!(TcpStream::connect(a).is_err(), "closed when dropped");
    }
}
