//! Every fast provider against the development provider: each primitive gives the same
//! bytes on the same inputs, drawn from a fixed-seed generator, at the sizes that find
//! block and buffer edges (0, 1, 15, 16, 17, 1408, 65535 and random ones); each provider
//! opens what the other sealed; and each refuses a changed tag, ciphertext, associated
//! data or nonce.
//!
//! The development provider is named through `providers`, so the test cfg that renames
//! `RustCrypto` doesn't change what this compares against.

use k5p_crypto::providers::{AwsLc, Ring, RustCrypto, Selected};
use k5p_crypto::{
    AeadAlg, DH_LEN, HKDF_MAX_OUT, KEM_EK_LEN, KEY_LEN, NONCE_LEN, Provider, TAG_LEN, XNONCE_LEN,
};

const DEV: RustCrypto = RustCrypto;

/// The sizes every byte-string input is tried at, then random ones.
const EDGES: [usize; 7] = [0, 1, 15, 16, 17, 1408, 65535];

/// SplitMix64 (Steele, Lea and Flood, 2014): a fixed seed gives the same stream on every
/// machine.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }

    /// Random bytes, as many as one of `lens`, chosen at random.
    fn bytes_of(&mut self, lens: &[usize]) -> Vec<u8> {
        let n = lens[self.below(lens.len())];
        self.bytes(n)
    }

    /// Random bytes, fewer than `max`.
    fn bytes_below(&mut self, max: usize) -> Vec<u8> {
        let n = self.below(max);
        self.bytes(n)
    }

    fn arr<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        for b in &mut a {
            *b = self.next() as u8;
        }
        a
    }

    /// The edge sizes, then `extra` random sizes below `max`.
    fn sizes(&mut self, extra: usize, max: usize) -> Vec<usize> {
        let mut v = EDGES.to_vec();
        v.extend((0..extra).map(|_| self.below(max)));
        v
    }

    /// `data` cut into 1 to 4 parts at random points.
    fn split<'a>(&mut self, data: &'a [u8]) -> Vec<&'a [u8]> {
        let mut cuts: Vec<usize> = (0..self.below(4))
            .map(|_| self.below(data.len() + 1))
            .collect();
        cuts.sort_unstable();
        let mut parts = Vec::new();
        let mut at = 0;
        for c in cuts {
            parts.push(&data[at..c]);
            at = c;
        }
        parts.push(&data[at..]);
        parts
    }
}

/// How many comparisons each primitive made, so a run says what it covered.
#[derive(Default, Debug)]
struct Count {
    hash: u32,
    hmac: u32,
    extract: u32,
    expand: u32,
    mac: u32,
    aead: u32,
    xaead: u32,
    refused: u32,
    dh: u32,
    kem: u32,
}

fn flip(buf: &mut [u8], rng: &mut Rng) {
    let i = rng.below(buf.len());
    buf[i] ^= 1 << rng.below(8);
}

fn agree_with_dev<P: Provider>(p: &P, name: &str, seed: u64) -> Count {
    let mut rng = Rng(seed);
    let mut n = Count::default();

    for len in rng.sizes(24, 4096) {
        let data = rng.bytes(len);
        let parts = rng.split(&data);
        assert_eq!(
            p.hash(&parts),
            DEV.hash(&[&data]),
            "{name}: SHA-256 of {len} bytes"
        );
        n.hash += 1;

        let key_len = [0, 1, 32, 63, 64, 65, 200][rng.below(7)];
        let key = rng.bytes(key_len);
        assert_eq!(
            p.hmac(&key, &parts),
            DEV.hmac(&key, &[&data]),
            "{name}: HMAC of {len} bytes, key of {key_len}"
        );
        n.hmac += 1;

        let salt = rng.bytes_of(&[0, 1, 32, 64, 65]);
        assert_eq!(
            p.hkdf_extract(&salt, &data)[..],
            DEV.hkdf_extract(&salt, &data)[..],
            "{name}: HKDF-Extract of {len} bytes, salt of {}",
            salt.len()
        );
        n.extract += 1;

        let mac_len = 1 + rng.below(32);
        let mac_key = rng.bytes(mac_len);
        assert_eq!(
            p.mac(&mac_key, &parts),
            DEV.mac(&mac_key, &[&data]),
            "{name}: keyed BLAKE2s of {len} bytes, key of {}",
            mac_key.len()
        );
        n.mac += 1;
    }

    for bad in [0usize, 33, 64] {
        let key = rng.bytes(bad);
        assert!(
            p.mac(&key, &[b"x"]).is_err(),
            "{name}: MAC key of {bad} refused"
        );
        assert!(DEV.mac(&key, &[b"x"]).is_err());
    }

    let mut lens = vec![0, 1, 15, 16, 17, 31, 32, 33, 64, 255, 1408, HKDF_MAX_OUT];
    lens.extend((0..16).map(|_| rng.below(HKDF_MAX_OUT + 1)));
    for len in lens {
        let prk: [u8; KEY_LEN] = rng.arr();
        let info = rng.bytes_of(&[0, 1, 16, 100, 300]);
        let mut a = vec![0u8; len];
        let mut b = vec![0u8; len];
        p.hkdf_expand(&prk, &info, &mut a)
            .expect("a length the limit allows");
        DEV.hkdf_expand(&prk, &info, &mut b)
            .expect("a length the limit allows");
        assert_eq!(a, b, "{name}: HKDF-Expand to {len} bytes");
        n.expand += 1;
    }
    let mut too_long = vec![0u8; HKDF_MAX_OUT + 1];
    assert!(
        p.hkdf_expand(&[7; KEY_LEN], b"", &mut too_long).is_err(),
        "{name}: HKDF-Expand past 255 blocks refused"
    );

    for alg in [AeadAlg::Aes256Gcm, AeadAlg::ChaCha20Poly1305] {
        for len in rng.sizes(16, 9000) {
            let key: [u8; KEY_LEN] = rng.arr();
            let nonce: [u8; NONCE_LEN] = rng.arr();
            let aad = rng.bytes_of(&[0, 1, 16, 17, 40]);
            let plain = rng.bytes(len);

            let mut a = plain.clone();
            let mut b = plain.clone();
            let ta = p.aead_seal(alg, &key, &nonce, &aad, &mut a);
            let tb = DEV.aead_seal(alg, &key, &nonce, &aad, &mut b);
            assert_eq!(a, b, "{name}: {alg:?} ciphertext of {len} bytes");
            assert_eq!(ta, tb, "{name}: {alg:?} tag of {len} bytes");
            n.aead += 1;

            // Each opens what the other sealed.
            let mut x = b.clone();
            p.aead_open(alg, &key, &nonce, &aad, &mut x, &tb)
                .expect("opens the dev seal");
            assert_eq!(
                x, plain,
                "{name}: {alg:?} opens the development provider's seal"
            );
            let mut y = a.clone();
            DEV.aead_open(alg, &key, &nonce, &aad, &mut y, &ta)
                .expect("dev opens the seal");
            assert_eq!(y, plain);

            // A changed tag, ciphertext, associated data or nonce is refused.
            let mut tag = ta;
            flip(&mut tag, &mut rng);
            let mut c = a.clone();
            assert!(
                p.aead_open(alg, &key, &nonce, &aad, &mut c, &tag).is_err(),
                "{name}: {alg:?} changed tag"
            );
            if len > 0 {
                let mut c = a.clone();
                flip(&mut c, &mut rng);
                assert!(
                    p.aead_open(alg, &key, &nonce, &aad, &mut c, &ta).is_err(),
                    "{name}: {alg:?} changed ciphertext"
                );
            }
            let mut ad = aad.clone();
            if ad.is_empty() {
                ad.push(0);
            } else {
                flip(&mut ad, &mut rng);
            }
            let mut c = a.clone();
            assert!(
                p.aead_open(alg, &key, &nonce, &ad, &mut c, &ta).is_err(),
                "{name}: {alg:?} changed associated data"
            );
            let mut nn = nonce;
            flip(&mut nn, &mut rng);
            let mut c = a.clone();
            assert!(
                p.aead_open(alg, &key, &nn, &aad, &mut c, &ta).is_err(),
                "{name}: {alg:?} changed nonce"
            );
            n.refused += 4;
        }
    }

    for len in rng.sizes(8, 4096) {
        let key: [u8; KEY_LEN] = rng.arr();
        let nonce: [u8; XNONCE_LEN] = rng.arr();
        let aad = rng.bytes_below(48);
        let plain = rng.bytes(len);
        let mut a = plain.clone();
        let mut b = plain.clone();
        let ta = p.xaead_seal(&key, &nonce, &aad, &mut a);
        let tb = DEV.xaead_seal(&key, &nonce, &aad, &mut b);
        assert_eq!(
            (a.clone(), ta),
            (b, tb),
            "{name}: XChaCha20-Poly1305 of {len} bytes"
        );
        let mut x = a.clone();
        p.xaead_open(&key, &nonce, &aad, &mut x, &ta)
            .expect("opens");
        assert_eq!(x, plain);
        let mut tag = ta;
        flip(&mut tag, &mut rng);
        let mut c = a.clone();
        assert!(
            p.xaead_open(&key, &nonce, &aad, &mut c, &tag).is_err(),
            "{name}: XAEAD changed tag"
        );
        n.xaead += 1;
    }

    for _ in 0..64 {
        let sk: [u8; DH_LEN] = rng.arr();
        let pk: [u8; DH_LEN] = rng.arr();
        assert_eq!(
            p.dh_public(&sk),
            DEV.dh_public(&sk),
            "{name}: X25519 public key"
        );
        let a = p.dh(&sk, &pk).map(|s| *s);
        let b = DEV.dh(&sk, &pk).map(|s| *s);
        assert_eq!(a, b, "{name}: X25519 on a random point");
        let peer: [u8; DH_LEN] = rng.arr();
        let shared = p.dh(&sk, &DEV.dh_public(&peer)).expect("a real public key");
        assert_eq!(
            *shared,
            *DEV.dh(&peer, &p.dh_public(&sk)).expect("both ways"),
            "{name}: X25519 agrees both ways"
        );
        n.dh += 3;
    }
    // Low-order points give an all-zero secret, which every provider refuses (RFC 7748
    // §6.1; the u-coordinates of the curve's small-order points, and p and p + 1).
    let low_order: [[u8; 32]; 7] = [
        [0; 32],
        {
            let mut a = [0; 32];
            a[0] = 1;
            a
        },
        hex32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        hex32("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
        hex32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        hex32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        hex32("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    ];
    for pk in low_order {
        let sk: [u8; DH_LEN] = rng.arr();
        assert!(p.dh(&sk, &pk).is_err(), "{name}: low-order point refused");
        assert!(
            DEV.dh(&sk, &pk).is_err(),
            "the development provider refuses it too"
        );
        n.dh += 1;
    }

    for _ in 0..4 {
        let seed = rng.arr();
        let pa = p.kem_keygen(&seed);
        let pb = DEV.kem_keygen(&seed);
        assert_eq!(pa.ek, pb.ek, "{name}: ML-KEM-768 encapsulation key");
        assert_eq!(pa.dk[..], pb.dk[..], "{name}: ML-KEM-768 decapsulation key");
        let r = rng.arr();
        let (ca, sa) = p.kem_encaps(&pa.ek, &r).expect("a valid key");
        let (cb, sb) = DEV.kem_encaps(&pb.ek, &r).expect("a valid key");
        assert_eq!((ca, *sa), (cb, *sb), "{name}: ML-KEM-768 encapsulation");
        assert_eq!(
            *p.kem_decaps(&pa.dk, &ca),
            *sa,
            "{name}: ML-KEM-768 decapsulation"
        );
        n.kem += 1;
    }
    let bad_ek = [0xff; KEM_EK_LEN];
    assert!(
        p.kem_encaps(&bad_ek, &[0; 32]).is_err(),
        "{name}: an invalid encapsulation key refused"
    );

    n
}

fn hex32(s: &str) -> [u8; 32] {
    let mut a = [0u8; 32];
    for (i, b) in a.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex");
    }
    a
}

#[test]
fn ring_agrees_with_the_development_provider() {
    let n = agree_with_dev(&Ring, "ring", 0x5eed_0001);
    println!("ring: {n:?}");
}

#[test]
fn aws_lc_agrees_with_the_development_provider() {
    let n = agree_with_dev(&AwsLc, "aws-lc", 0x5eed_0002);
    println!("aws-lc: {n:?}");
}

#[test]
fn every_selectable_provider_agrees_with_the_development_provider() {
    assert_eq!(
        Selected::ALL.len(),
        3,
        "this test is built with both fast providers"
    );
    for (i, s) in Selected::ALL.iter().enumerate() {
        let n = agree_with_dev(s, s.name(), 0x5eed_0100 + i as u64);
        println!("selected {}: {n:?}", s.name());
        assert_eq!(Selected::from_name(s.name()), Some(*s));
    }
    assert_eq!(Selected::from_name("openssl"), None);
}

#[test]
fn the_machine_gets_the_benchmarked_provider() {
    let c = Selected::for_this_machine();
    println!("this machine: {} ({})", c.provider, c.reason);
    #[cfg(target_arch = "x86_64")]
    {
        let vaes = std::arch::is_x86_feature_detected!("vaes")
            && std::arch::is_x86_feature_detected!("vpclmulqdq");
        let want = if vaes {
            Selected::AwsLc
        } else {
            Selected::Ring
        };
        assert_eq!(c.provider, want);
    }
    #[cfg(all(target_arch = "aarch64", target_vendor = "apple"))]
    assert_eq!(c.provider, Selected::AwsLc);
    #[cfg(not(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_vendor = "apple")
    )))]
    assert_eq!(c.provider, Selected::Ring);
}

#[test]
fn tags_are_sixteen_bytes() {
    // The interface's constant and every provider's output agree.
    let mut b = [0u8; 3];
    assert_eq!(
        Ring.aead_seal(AeadAlg::Aes256Gcm, &[1; 32], &[2; 12], b"", &mut b)
            .len(),
        TAG_LEN
    );
    assert_eq!(
        AwsLc
            .aead_seal(AeadAlg::Aes256Gcm, &[1; 32], &[2; 12], b"", &mut b)
            .len(),
        TAG_LEN
    );
}

/// With a key set up once, `aead_seal_with` and `aead_open_with` give the
/// same bytes as `aead_seal` and `aead_open` with the raw key, for both algorithms, at
/// the edge sizes and random ones; each opens what the other sealed; a changed tag,
/// ciphertext, associated data or nonce is refused.
fn prepared_agrees<P: Provider>(p: &P, name: &str, seed: u64) -> u32 {
    let mut rng = Rng(seed);
    let mut checked = 0;
    for alg in [AeadAlg::Aes256Gcm, AeadAlg::ChaCha20Poly1305] {
        for len in rng.sizes(24, 4096) {
            let key: [u8; KEY_LEN] = rng.arr();
            let nonce: [u8; NONCE_LEN] = rng.arr();
            let aad = rng.bytes_of(&[0, 16, 17]);
            let plain = rng.bytes(len);
            let prepared = p
                .aead_key(alg, &key)
                .unwrap_or_else(|| panic!("{name}: makes a prepared key"));
            assert_eq!(prepared.alg(), alg, "{name}: the key's algorithm");

            let mut raw = plain.clone();
            let raw_tag = p.aead_seal(alg, &key, &nonce, &aad, &mut raw);
            let mut with = plain.clone();
            let with_tag = p
                .aead_seal_with(&prepared, &nonce, &aad, &mut with)
                .unwrap_or_else(|_| panic!("{name} {alg:?}: seals with its own key"));
            assert_eq!(with, raw, "{name} {alg:?}: ciphertext of {len} bytes");
            assert_eq!(with_tag, raw_tag, "{name} {alg:?}: tag of {len} bytes");
            let mut dev = plain.clone();
            assert_eq!(
                DEV.aead_seal(alg, &key, &nonce, &aad, &mut dev),
                with_tag,
                "{name} {alg:?}: the development provider's tag"
            );
            assert_eq!(
                dev, with,
                "{name} {alg:?}: the development provider's bytes"
            );

            let mut opened = with.clone();
            p.aead_open_with(&prepared, &nonce, &aad, &mut opened, &with_tag)
                .unwrap_or_else(|_| panic!("{name} {alg:?}: opens its own seal"));
            assert_eq!(opened, plain, "{name} {alg:?}: plaintext back");
            let mut opened = with.clone();
            p.aead_open(alg, &key, &nonce, &aad, &mut opened, &with_tag)
                .unwrap_or_else(|_| panic!("{name} {alg:?}: the raw open takes it"));
            assert_eq!(opened, plain);

            let mut bad_tag = with_tag;
            flip(&mut bad_tag, &mut rng);
            let mut b = with.clone();
            assert!(
                p.aead_open_with(&prepared, &nonce, &aad, &mut b, &bad_tag)
                    .is_err()
            );
            if !with.is_empty() {
                let mut b = with.clone();
                flip(&mut b, &mut rng);
                assert!(
                    p.aead_open_with(&prepared, &nonce, &aad, &mut b, &with_tag)
                        .is_err()
                );
            }
            if !aad.is_empty() {
                let mut a = aad.clone();
                flip(&mut a, &mut rng);
                let mut b = with.clone();
                assert!(
                    p.aead_open_with(&prepared, &nonce, &a, &mut b, &with_tag)
                        .is_err()
                );
            }
            let mut n2 = nonce;
            flip(&mut n2, &mut rng);
            let mut b = with.clone();
            assert!(
                p.aead_open_with(&prepared, &n2, &aad, &mut b, &with_tag)
                    .is_err()
            );
            checked += 1;
        }
    }
    println!("{name}: {checked} prepared-key seals and opens agree");
    checked
}

#[test]
fn a_prepared_aws_lc_key_agrees_with_the_raw_calls() {
    assert!(prepared_agrees(&AwsLc, "aws-lc", 0x5eed_0001) > 0);
    assert!(prepared_agrees(&Selected::AwsLc, "selected aws-lc", 0x5eed_0002) > 0);
}

/// A provider whose keys can't be wiped makes none; a key of one provider given to
/// another is refused, on open and on seal alike, with the buffer left as it was
/// (a seal never panics).
#[test]
fn only_aws_lc_makes_a_prepared_key_and_a_foreign_one_is_refused() {
    let key = [7u8; KEY_LEN];
    for alg in [AeadAlg::Aes256Gcm, AeadAlg::ChaCha20Poly1305] {
        assert!(Ring.aead_key(alg, &key).is_none(), "ring: none");
        assert!(
            DEV.aead_key(alg, &key).is_none(),
            "development provider: none"
        );
        assert!(Selected::Ring.aead_key(alg, &key).is_none());
        assert!(Selected::RustCrypto.aead_key(alg, &key).is_none());
        let theirs = AwsLc.aead_key(alg, &key).expect("aws-lc: one");
        let mut buf = vec![0x55u8; 64];
        let tag = AwsLc
            .aead_seal_with(&theirs, &[1; NONCE_LEN], b"aad", &mut buf)
            .expect("aws-lc seals with its own key");
        for p in [
            &Selected::Ring as &dyn Provider,
            &Ring,
            &DEV,
            &Selected::RustCrypto,
        ] {
            let mut b = buf.clone();
            assert!(
                p.aead_open_with(&theirs, &[1; NONCE_LEN], b"aad", &mut b, &tag)
                    .is_err(),
                "a foreign key is refused on open"
            );
            assert_eq!(b, buf, "and the buffer is left as it was");
            let mut plain = vec![0x55u8; 64];
            assert!(
                p.aead_seal_with(&theirs, &[1; NONCE_LEN], b"aad", &mut plain)
                    .is_err(),
                "a foreign key is refused on seal"
            );
            assert_eq!(plain, vec![0x55u8; 64], "and nothing was sealed");
        }
        assert!(format!("{theirs:?}").starts_with("AeadKey"));
        assert!(
            !format!("{theirs:?}").contains('7'),
            "the key is not printed"
        );
    }
}
