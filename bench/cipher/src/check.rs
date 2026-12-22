//! Correctness before timing. Any failure here ends the run with a non-zero
//! exit and no timings.
//!
//! 1. Known answers: every provider reproduces its algorithm's standard vector
//!    (kat.rs), opens it back, and rejects a flipped tag bit.
//! 2. Cross-provider: for each algorithm, over a deterministic corpus of
//!    sizes, AAD lengths and nonces, every provider seals; all ciphertexts and
//!    tags must be byte-identical; every provider must open every other
//!    provider's output; and every provider must reject a flipped bit in the
//!    ciphertext, the tag, the AAD and the nonce.
//! 3. Fingerprint: an FNV-1a hash over the corpus outputs, per algorithm. The
//!    corpus is a pure function of the code, so the same fingerprint must come
//!    out of every build on every machine. The run scripts compare them across
//!    builds (this is how the C and pure-Rust AEGIS builds are checked against
//!    each other, since they can't share a binary).

use crate::harness::{counter_nonce, fill};
use crate::kat;
use crate::providers::{DynAead, Entry, Suite, TAG_LEN};

pub struct Summary {
    pub kat: usize,
    pub agree: usize,
    pub open: usize,
    pub reject: usize,
    pub fingerprints: Vec<(Suite, u64)>,
}

const SIZES: &[usize] = &[
    0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255, 256, 576, 1407, 1408, 1409, 4096, 8192, 9000,
];
const AAD_LENS: &[usize] = &[0, 13, 16];

struct Fnv(u64);
impl Fnv {
    fn new() -> Self {
        Fnv(0xcbf2_9ce4_8422_2325)
    }
    fn update(&mut self, b: &[u8]) {
        for &x in b {
            self.0 ^= x as u64;
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
}

/// Small deterministic generator for picking which bit to flip.
struct Pick(u64);
impl Pick {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

fn case_seed(suite: Suite, size: usize, aad_len: usize, nonce_case: usize) -> u64 {
    let s = suite as u64;
    (s << 48)
        ^ ((size as u64) << 16)
        ^ ((aad_len as u64) << 8)
        ^ nonce_case as u64
        ^ 0x9e37_79b9_7f4a_7c15
}

pub fn run(entries: &[Entry]) -> Result<Summary, Vec<String>> {
    let mut fails: Vec<String> = Vec::new();
    let mut sum = Summary {
        kat: 0,
        agree: 0,
        open: 0,
        reject: 0,
        fingerprints: Vec::new(),
    };

    // 1. Known answers.
    for e in entries {
        let v = kat::vector(e.suite);
        let who = format!("{} {}", e.provider, e.suite.name());
        let a = (e.make)(&v.key);
        let mut buf = v.pt.clone();
        let t = a.seal(&v.nonce, &v.aad, &mut buf);
        if buf != v.ct {
            fails.push(format!(
                "KAT {who}: ciphertext differs from {}: got {} want {}",
                v.source,
                kat::to_hex(&buf),
                kat::to_hex(&v.ct)
            ));
        }
        if t != v.tag {
            fails.push(format!(
                "KAT {who}: tag differs from {}: got {} want {}",
                v.source,
                kat::to_hex(&t),
                kat::to_hex(&v.tag)
            ));
        }
        let mut c = v.ct.clone();
        if !a.open(&v.nonce, &v.aad, &mut c, &v.tag) {
            fails.push(format!(
                "KAT {who}: rejected the valid vector from {}",
                v.source
            ));
        } else if c != v.pt {
            fails.push(format!(
                "KAT {who}: opened the vector to the wrong plaintext"
            ));
        }
        let mut bad = v.tag;
        bad[TAG_LEN - 1] ^= 0x01;
        let mut c = v.ct.clone();
        if a.open(&v.nonce, &v.aad, &mut c, &bad) {
            fails.push(format!(
                "KAT {who}: accepted the vector with a flipped tag bit"
            ));
        }
        sum.kat += 1;
    }

    // 2. Cross-provider agreement and rejection; 3. fingerprints.
    let mut suites: Vec<Suite> = Vec::new();
    for e in entries {
        if !suites.contains(&e.suite) {
            suites.push(e.suite);
        }
    }
    for suite in suites {
        let group: Vec<&Entry> = entries.iter().filter(|e| e.suite == suite).collect();
        let nl = suite.nonce_len();
        let mut fp = Fnv::new();
        for &size in SIZES {
            for &aad_len in AAD_LENS {
                for nonce_case in 0..3 {
                    let seed = case_seed(suite, size, aad_len, nonce_case);
                    let mut key = vec![0u8; suite.key_len()];
                    fill(&mut key, seed ^ 0x01);
                    let mut aad = vec![0u8; aad_len];
                    fill(&mut aad, seed ^ 0x02);
                    let mut pt = vec![0u8; size];
                    fill(&mut pt, seed ^ 0x03);
                    let nonce: Vec<u8> = match nonce_case {
                        0 => {
                            let mut n = [0u8; 32];
                            counter_nonce(&mut n, nl, 0);
                            n[..nl].to_vec()
                        }
                        1 => {
                            let mut n = [0u8; 32];
                            counter_nonce(&mut n, nl, u64::MAX);
                            n[..nl].to_vec()
                        }
                        _ => {
                            let mut n = vec![0u8; nl];
                            fill(&mut n, seed ^ 0x04);
                            n
                        }
                    };
                    let case = format!(
                        "{} size={size} aad={aad_len} nonce_case={nonce_case}",
                        suite.name()
                    );

                    let insts: Vec<Box<dyn DynAead>> =
                        group.iter().map(|e| (e.make)(&key)).collect();
                    let mut sealed: Vec<(Vec<u8>, [u8; TAG_LEN])> = Vec::new();
                    for a in &insts {
                        let mut b = pt.clone();
                        let t = a.seal(&nonce, &aad, &mut b);
                        sealed.push((b, t));
                    }
                    for i in 1..sealed.len() {
                        if sealed[i] != sealed[0] {
                            fails.push(format!(
                                "{case}: {} and {} disagree on seal output",
                                group[0].provider, group[i].provider
                            ));
                        } else {
                            sum.agree += 1;
                        }
                    }
                    fp.update(&sealed[0].0);
                    fp.update(&sealed[0].1);

                    for (i, (ct, tag)) in sealed.iter().enumerate() {
                        for (j, b) in insts.iter().enumerate() {
                            let mut w = ct.clone();
                            if !b.open(&nonce, &aad, &mut w, tag) {
                                fails.push(format!(
                                    "{case}: {} rejected {}'s valid output",
                                    group[j].provider, group[i].provider
                                ));
                            } else if w != pt {
                                fails.push(format!(
                                    "{case}: {} opened {}'s output to the wrong plaintext",
                                    group[j].provider, group[i].provider
                                ));
                            } else {
                                sum.open += 1;
                            }
                        }
                    }

                    let (ct, tag) = &sealed[0];
                    let mut pick = Pick(seed | 1);
                    for (j, b) in insts.iter().enumerate() {
                        let p = group[j].provider;
                        let mut reject =
                            |what: &str, n: &[u8], ad: &[u8], c: &[u8], t: &[u8; TAG_LEN]| {
                                let mut w = c.to_vec();
                                if b.open(n, ad, &mut w, t) {
                                    fails.push(format!(
                                        "{case}: {p} accepted a packet with a flipped {what} bit"
                                    ));
                                } else {
                                    sum.reject += 1;
                                }
                            };
                        if !ct.is_empty() {
                            let mut c = ct.clone();
                            let bit = pick.below(c.len() * 8);
                            c[bit / 8] ^= 1 << (bit % 8);
                            reject("ciphertext", &nonce, &aad, &c, tag);
                        }
                        let mut t = *tag;
                        let bit = pick.below(TAG_LEN * 8);
                        t[bit / 8] ^= 1 << (bit % 8);
                        reject("tag", &nonce, &aad, ct, &t);
                        if !aad.is_empty() {
                            let mut ad = aad.clone();
                            let bit = pick.below(ad.len() * 8);
                            ad[bit / 8] ^= 1 << (bit % 8);
                            reject("AAD", &nonce, &ad, ct, tag);
                        }
                        let mut n = nonce.clone();
                        let bit = pick.below(nl * 8);
                        n[bit / 8] ^= 1 << (bit % 8);
                        reject("nonce", &n, &aad, ct, tag);
                    }
                }
            }
        }
        sum.fingerprints.push((suite, fp.0));
    }

    if fails.is_empty() {
        Ok(sum)
    } else {
        Err(fails)
    }
}
