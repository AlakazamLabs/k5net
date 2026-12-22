//! Peers from a static file: development only, until the control plane (phase 3).
//!
//! Compiled only with the `dev-static-peers` feature, which a release build refuses. One
//! peer a line; `#` starts a comment; blank lines are skipped:
//!
//! ```text
//! peer id=<32 hex> key=<64 hex> kem=<2368 hex> endpoint=<ip:port> [also=<ip:port>[,…]] inner=<ip>[,<ip>…] [path=<bytes>]
//! ```
//!
//! - `id`, `key` and `kem` are the peer's `peer_id`, static X25519 public key and static
//!   ML-KEM encapsulation key: the line its own machine prints
//!   ([`NodeKey::public_line`](crate::keyfile::NodeKey::public_line)), with the rest
//!   added. A K5P peer needs all three.
//! - `endpoint` is the address of the peer's lane socket; `also` more addresses it can be
//!   reached at; `inner` its tunnel addresses. Together `endpoint` and `also` stand in
//!   for the peer's candidate list, and `endpoint` for a relayed path to it, until the
//!   control plane and hubs exist (`paths`).
//! - `path` is the largest path size the path manager may confirm to it (path MTU
//!   probing stops there), at least 1232, the size a new direct path starts at
//!   (`spec/k5p-paths-v1.md` §8); it sizes the lane's slots. It defaults to 1472, what
//!   UDP over IPv4 carries on a 1500-byte link: a ceiling only, since probing confirms no
//!   size a path has not carried. (A default of 1232, below the 1312 floor, sent every
//!   data packet with "don't fragment" clear and so without UDP GSO, and drew ICMP "too
//!   big" for every full-size packet of a 1400 MTU: half the throughput. Doctor warns of
//!   a ceiling below the MTU.)
//!
//! Every error names its line and is fatal: a peer file is never half read.

use std::net::{IpAddr, SocketAddr};

use k5p_crypto::KEM_EK_LEN;

use crate::{Peer, hex};

/// A new direct path's starting size (`spec/k5p-paths-v1.md` §8).
pub const DEFAULT_PATH: usize = 1232;
/// The path ceiling a static peer gets without `path`: UDP over IPv4 on a 1500-byte link.
pub const DEFAULT_CEILING: usize = 1472;
/// The largest path size the ladder of `spec/k5p-paths-v1.md` §8 reaches.
pub const MAX_PATH: usize = 8944;

/// The peers in `text`, or the first error, with its line number.
pub fn parse(text: &str) -> Result<Vec<Peer>, String> {
    let mut peers: Vec<Peer> = Vec::new();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let p = parse_line(line).map_err(|e| format!("line {}: {e}", n + 1))?;
        if peers
            .iter()
            .any(|q| q.id == p.id || q.static_key == p.static_key)
        {
            return Err(format!("line {}: a peer named twice", n + 1));
        }
        if let Some(a) = p
            .inner
            .iter()
            .find(|a| peers.iter().any(|q| q.inner.contains(a)))
        {
            return Err(format!(
                "line {}: inner address {a} is another peer's",
                n + 1
            ));
        }
        peers.push(p);
    }
    Ok(peers)
}

fn parse_line(line: &str) -> Result<Peer, String> {
    let mut words = line.split_whitespace();
    if words.next() != Some("peer") {
        return Err("a line must start with `peer`".into());
    }
    let (mut id, mut key, mut kem, mut endpoint, mut inner, mut path, mut also) =
        (None, None, None, None, None, None, None);
    for w in words {
        let (k, v) = w
            .split_once('=')
            .ok_or_else(|| format!("`{w}` is not name=value"))?;
        let slot = match k {
            "id" => &mut id,
            "key" => &mut key,
            "kem" => &mut kem,
            "endpoint" => &mut endpoint,
            "inner" => &mut inner,
            "path" => &mut path,
            "also" => &mut also,
            _ => return Err(format!("unknown field `{k}`")),
        };
        if slot.replace(v).is_some() {
            return Err(format!("field `{k}` given twice"));
        }
    }
    fn need<'a>(v: Option<&'a str>, k: &str) -> Result<&'a str, String> {
        v.ok_or_else(|| format!("field `{k}` is missing"))
    }
    let id = hex::decode::<16>(need(id, "id")?).ok_or("`id` is not 32 hex digits")?;
    let static_key = hex::decode::<32>(need(key, "key")?).ok_or("`key` is not 64 hex digits")?;
    let kem_key = Box::new(
        hex::decode::<KEM_EK_LEN>(need(kem, "kem")?)
            .ok_or_else(|| format!("`kem` is not {} hex digits", 2 * KEM_EK_LEN))?,
    );
    let endpoint: SocketAddr = need(endpoint, "endpoint")?
        .parse()
        .map_err(|_| "`endpoint` is not ip:port")?;
    if endpoint.port() == 0 || endpoint.ip().is_unspecified() {
        return Err("`endpoint` needs an address and a port".into());
    }
    let also = match also {
        None => Vec::new(),
        Some(v) => v
            .split(',')
            .map(|a| {
                a.parse::<SocketAddr>()
                    .ok()
                    .filter(|x| x.port() != 0 && !x.ip().is_unspecified())
                    .ok_or_else(|| format!("`{a}` in `also` is not ip:port"))
            })
            .collect::<Result<Vec<_>, _>>()?,
    };
    let inner = need(inner, "inner")?
        .split(',')
        .map(|a| {
            a.parse::<IpAddr>()
                .map_err(|_| format!("`{a}` is not an address"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let path_size = match path {
        None => DEFAULT_CEILING,
        Some(v) => v.parse().map_err(|_| "`path` is not a number")?,
    };
    if !(DEFAULT_PATH..=MAX_PATH).contains(&path_size) {
        return Err(format!("`path` must be {DEFAULT_PATH} to {MAX_PATH}"));
    }
    Ok(Peer {
        id,
        static_key,
        kem_key,
        endpoint,
        also,
        inner,
        path_size,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(id: u8, inner: &str, extra: &str) -> String {
        format!(
            "peer id={} key={} kem={} endpoint=198.18.0.{id}:51820 inner={inner}{extra}",
            hex::encode(&[id; 16]),
            hex::encode(&[id; 32]),
            hex::encode(&[id; KEM_EK_LEN]),
        )
    }

    #[test]
    fn two_peers_with_comments() {
        let text = format!(
            "# two peers\n\n{}  # the first\n{}\n",
            line(1, "198.18.1.1,2001:2:0:1::1", ""),
            line(
                2,
                "198.18.1.2",
                " path=1472 also=198.18.0.2:51821,[2001:2::2]:51820"
            )
        );
        let p = parse(&text).unwrap();
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].id, [1; 16]);
        assert_eq!(p[0].inner.len(), 2);
        assert_eq!(p[0].path_size, DEFAULT_CEILING);
        assert_eq!(p[1].path_size, 1472);
        assert_eq!(p[1].endpoint, "198.18.0.2:51820".parse().unwrap());
        assert_eq!(*p[1].kem_key, [2; KEM_EK_LEN]);
        assert!(p[0].also.is_empty());
        assert_eq!(
            p[1].also,
            vec![
                "198.18.0.2:51821".parse::<SocketAddr>().unwrap(),
                "[2001:2::2]:51820".parse().unwrap()
            ]
        );
    }

    #[test]
    fn every_error_names_its_line() {
        let good = line(1, "198.18.1.1", "");
        let cases = [
            (format!("{good}\n{good}"), "line 2: a peer named twice"),
            (
                format!("{good}\n{}", line(2, "198.18.1.1", "")),
                "line 2: inner address 198.18.1.1",
            ),
            ("node x=1".into(), "line 1: a line must start"),
            (format!("{good} color=red"), "unknown field `color`"),
            (format!("{good} path=1472 path=1472"), "given twice"),
            (good.replace(" inner=198.18.1.1", ""), "`inner` is missing"),
            (good.replace("51820", "0"), "needs an address and a port"),
            (format!("{good} path=1000"), "`path` must be"),
            (
                format!("{good} also=198.18.0.9:0"),
                "in `also` is not ip:port",
            ),
            (format!("{good} path=9000"), "`path` must be"),
            (good.replace("key=01", "key=zz"), "`key` is not 64"),
            (
                good.replace("inner=198.18.1.1", "inner=x"),
                "`x` is not an address",
            ),
            (
                format!("\n\n{}", good.replace("kem=01", "kem=1")),
                "line 3: `kem`",
            ),
        ];
        for (text, want) in cases {
            let e = parse(&text).unwrap_err();
            assert!(e.contains(want), "{e:?} lacks {want:?}");
        }
    }
}
