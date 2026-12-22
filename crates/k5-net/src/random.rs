//! The operating system's randomness, and the protocol's [`Entropy`] drawn from it.
//!
//! k5-p draws no randomness itself: every random value is handed to it. Here each one
//! comes from the kernel (`getrandom(2)` on Linux, `getentropy(2)` on macOS, through
//! `k5-net-io`, the one crate with `unsafe` code). A failure of the kernel's generator is
//! not something a tunnel can work around, so the [`Entropy`] methods, which can't
//! return an error, panic on it.

use std::io;

use k5p::endpoint::{Entropy, InitSecrets, RespSecrets};
use k5p::exchange::ExchangeRandom;
use k5p::handshake::{InitRandom, RespRandom};
use k5p::keys::Secret;
use k5p::responder::ResponderRandom;
use k5p_crypto::{XNONCE_LEN, Zeroizing};

/// Fills `buf` from the kernel's random number generator.
pub fn os_random(buf: &mut [u8]) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    return k5net_io::linux::os_random(buf);
    #[cfg(target_os = "macos")]
    return k5net_io::macos::os_random(buf);
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = buf;
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Random bytes from the kernel for the path manager's tokens and tags
/// (`k5net_path::Random`).
#[derive(Clone, Copy, Debug, Default)]
pub struct OsRandom;

impl k5net_path::Random for OsRandom {
    fn fill(&mut self, out: &mut [u8]) {
        os_random(out).expect("the kernel's random number generator failed");
    }
}

/// A relay hub's path ids and its process's `set_no` bytes (`k5net_relay::hub::Random`,
/// relay §2: the operating system's randomness).
impl k5net_relay::hub::Random for OsRandom {
    fn fill(&mut self, out: &mut [u8]) {
        os_random(out).expect("the kernel's random number generator failed");
    }
}

/// Where [`Drawn`] takes its bytes: one call is one read.
pub trait Source {
    /// Fills `buf` with random bytes, in one read.
    fn read(&mut self, buf: &mut [u8]);
}

/// The kernel, one `getrandom(2)` or `getentropy(2)` call a read.
impl Source for OsRandom {
    fn read(&mut self, buf: &mut [u8]) {
        os_random(buf).expect("the kernel's random number generator failed");
    }
}

/// [`Entropy`] read from one stream, each value its own read, at the moment k5-p asks
/// for it, so the stream is read in K5P §10's order (draft 70, N73): an INIT's index
/// first (4 bytes), another 4 for each index that is in use, and only then its
/// ephemeral values (96 bytes: `e_i` and the ML-KEM seed); a RESP's likewise (64 bytes:
/// `e_r` and the encapsulation's randomness); a cookie reply's nonce alone (24 bytes).
/// k5-p's bundled answers for a source that makes a message's values together would
/// draw the ephemeral values with the index, before it is known unused: here no method
/// leans on them.
#[derive(Clone, Copy, Debug, Default)]
pub struct Drawn<S>(pub S);

/// The daemon's [`Entropy`]: [`Drawn`] from the kernel.
pub type OsEntropy = Drawn<OsRandom>;

/// The one value of [`type@OsEntropy`], named as the type is, so that `OsEntropy` reads as a
/// value where one is handed over (a unit struct did this before the source was a
/// parameter).
#[allow(non_upper_case_globals)]
pub const OsEntropy: OsEntropy = Drawn(OsRandom);

impl<S: Source> Drawn<S> {
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut b = [0u8; N];
        self.0.read(&mut b);
        b
    }

    fn secret<const N: usize>(&mut self) -> Zeroizing<[u8; N]> {
        let mut b = Zeroizing::new([0u8; N]);
        self.0.read(&mut b[..]);
        b
    }

    fn index_read(&mut self) -> u32 {
        u32::from_le_bytes(self.bytes())
    }
}

/// Splits one read into its two halves, each a secret.
fn halves<const A: usize, const B: usize, const N: usize>(
    all: &Zeroizing<[u8; N]>,
) -> (Zeroizing<[u8; A]>, Zeroizing<[u8; B]>) {
    let mut a = Zeroizing::new([0u8; A]);
    let mut b = Zeroizing::new([0u8; B]);
    a.copy_from_slice(&all[..A]);
    b.copy_from_slice(&all[A..A + B]);
    (a, b)
}

impl<S: Source> Entropy for Drawn<S> {
    // Made together, as k5-p's `init` asks; the endpoint never calls it.
    fn init(&mut self) -> InitRandom {
        let sender_index = self.index_read();
        let InitSecrets { e_i, kem_seed } = self.init_secrets();
        InitRandom {
            sender_index,
            e_i,
            kem_seed,
        }
    }

    // Made together, as k5-p's `responder` asks; the endpoint never calls it.
    fn responder(&mut self) -> ResponderRandom {
        let sender_index = self.index_read();
        let RespSecrets {
            e_r,
            kem_randomness,
        } = self.resp_secrets();
        ResponderRandom {
            resp: RespRandom {
                sender_index,
                e_r,
                kem_randomness,
            },
            cookie_nonce: self.bytes(),
        }
    }

    fn init_index(&mut self) -> (u32, Option<InitSecrets>) {
        (self.index_read(), None)
    }

    fn init_secrets(&mut self) -> InitSecrets {
        let all = self.secret::<96>();
        let (e_i, kem_seed) = halves::<32, 64, 96>(&all);
        InitSecrets { e_i, kem_seed }
    }

    fn resp_index(&mut self) -> (u32, Option<RespSecrets>) {
        (self.index_read(), None)
    }

    fn resp_secrets(&mut self) -> RespSecrets {
        let all = self.secret::<64>();
        let (e_r, kem_randomness) = halves::<32, 32, 64>(&all);
        RespSecrets {
            e_r,
            kem_randomness,
        }
    }

    fn index(&mut self) -> u32 {
        self.index_read()
    }

    fn cookie_nonce(&mut self) -> [u8; XNONCE_LEN] {
        self.bytes()
    }

    fn exchange(&mut self) -> ExchangeRandom {
        ExchangeRandom {
            xid: self.bytes(),
            kem_randomness: self.secret(),
        }
    }

    fn rotation(&mut self) -> (Secret, Secret) {
        (self.secret(), self.secret())
    }

    fn jitter(&mut self) -> u8 {
        self.bytes::<1>()[0]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_differ_from_call_to_call() {
        let mut e = OsEntropy;
        let (a, b) = (e.init(), e.init());
        assert_ne!(*a.e_i, *b.e_i);
        assert_ne!(*a.kem_seed, *b.kem_seed);
        let (x, y) = e.rotation();
        assert_ne!(*x, *y);
        assert_ne!(e.exchange().xid, e.exchange().xid);
        let r = e.responder();
        assert_ne!(*r.resp.e_r, [0; 32]);
    }
}
