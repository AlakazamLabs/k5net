//! Known answers from the primitives' own specifications, and the checks K5P relies on.

// Built when the name `RustCrypto` exists: with the development provider, or with the
// test cfg that points the name at a fast one.
#![cfg(any(
    feature = "dev-provider",
    k5p_crypto_test_provider = "ring",
    k5p_crypto_test_provider = "aws-lc"
))]

use k5p_crypto::{AeadAlg, CryptoError, HKDF_MAX_OUT, Provider, RustCrypto, ct_eq};

fn hex(s: &str) -> Vec<u8> {
    let s: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert_eq!(s.len() % 2, 0, "hex strings have an even number of digits");
    s.chunks(2)
        .map(|p| {
            let hi = (p[0] as char).to_digit(16).expect("a hex digit");
            let lo = (p[1] as char).to_digit(16).expect("a hex digit");
            (hi * 16 + lo) as u8
        })
        .collect()
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    hex(s).try_into().expect("the stated length")
}

const P: RustCrypto = RustCrypto;

#[test]
fn sha256_of_abc() {
    // FIPS 180-4, appendix B.1.
    let want = hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert_eq!(P.hash(&[b"abc"]).to_vec(), want);
    assert_eq!(
        P.hash(&[b"a", b"", b"bc"]).to_vec(),
        want,
        "parts are concatenated"
    );
}

#[test]
fn hmac_rfc4231_case_1() {
    let key = [0x0b_u8; 20];
    let want = hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    assert_eq!(P.hmac(&key, &[b"Hi There"]).to_vec(), want);
    assert_eq!(P.hmac(&key, &[b"Hi ", b"There"]).to_vec(), want);
}

#[test]
fn hkdf_rfc5869_case_1() {
    let ikm = [0x0b_u8; 22];
    let salt = hex("000102030405060708090a0b0c");
    let info = hex("f0f1f2f3f4f5f6f7f8f9");
    let prk = P.hkdf_extract(&salt, &ikm);
    assert_eq!(
        prk.to_vec(),
        hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
    );
    let mut okm = [0u8; 42];
    P.hkdf_expand(&prk, &info, &mut okm)
        .expect("42 bytes is allowed");
    assert_eq!(
        okm.to_vec(),
        hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    );
}

#[test]
fn hkdf_expand_refuses_too_long_an_output() {
    let prk = [7u8; 32];
    let mut ok = vec![0u8; HKDF_MAX_OUT];
    assert!(P.hkdf_expand(&prk, b"", &mut ok).is_ok());
    let mut too_long = vec![0u8; HKDF_MAX_OUT + 1];
    assert_eq!(P.hkdf_expand(&prk, b"", &mut too_long), Err(CryptoError));
}

#[test]
fn x25519_rfc7748_section_6_1() {
    let a: [u8; 32] = arr("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let b: [u8; 32] = arr("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    let a_pub: [u8; 32] = arr("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let b_pub: [u8; 32] = arr("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let shared = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    assert_eq!(P.dh_public(&a), a_pub);
    assert_eq!(P.dh_public(&b), b_pub);
    assert_eq!(P.dh(&a, &b_pub).expect("a real point").to_vec(), shared);
    assert_eq!(P.dh(&b, &a_pub).expect("a real point").to_vec(), shared);
}

#[test]
fn x25519_refuses_low_order_points() {
    let sk = [0x42u8; 32];
    // The points of order 1, 2, 4 and 8 on Curve25519, and p and p - 1 and p + 1.
    let low_order = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];
    for p in low_order {
        let pk: [u8; 32] = arr(p);
        assert_eq!(
            P.dh(&sk, &pk).map(|s| s.to_vec()),
            Err(CryptoError),
            "point {p}"
        );
    }
}

#[test]
fn mac_is_keyed_16_bytes_and_bounded_in_key_length() {
    let k16 = [1u8; 16];
    let k32 = [1u8; 32];
    let a = P
        .mac(&k16, &[b"message"])
        .expect("a 16-byte key is allowed");
    assert_eq!(a.len(), 16);
    assert_eq!(
        P.mac(&k16, &[b"mess", b"age"]).expect("ok"),
        a,
        "parts are concatenated"
    );
    assert_ne!(
        P.mac(&k32, &[b"message"])
            .expect("a 32-byte key is allowed"),
        a
    );
    assert_ne!(P.mac(&k16, &[b"messagf"]).expect("ok"), a);
    assert_eq!(P.mac(&[], &[b"message"]), Err(CryptoError));
    assert_eq!(P.mac(&[1u8; 33], &[b"message"]), Err(CryptoError));
}

fn aead_round_trip(alg: AeadAlg) {
    let key = [3u8; 32];
    let nonce = [9u8; 12];
    let aad = b"header";
    for len in [0usize, 1, 15, 16, 17, 64, 1200] {
        let plain: Vec<u8> = (0..len).map(|i| i as u8).collect();
        let mut buf = plain.clone();
        let tag = P.aead_seal(alg, &key, &nonce, aad, &mut buf);
        if len > 0 {
            assert_ne!(buf, plain);
        }
        let sealed = buf.clone();

        let mut b = sealed.clone();
        P.aead_open(alg, &key, &nonce, aad, &mut b, &tag)
            .expect("opens");
        assert_eq!(b, plain);

        // A changed tag, key, nonce, associated data or ciphertext byte is refused.
        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        let mut b = sealed.clone();
        assert_eq!(
            P.aead_open(alg, &key, &nonce, aad, &mut b, &bad_tag),
            Err(CryptoError)
        );
        let mut b = sealed.clone();
        assert_eq!(
            P.aead_open(alg, &[4u8; 32], &nonce, aad, &mut b, &tag),
            Err(CryptoError)
        );
        let mut b = sealed.clone();
        assert_eq!(
            P.aead_open(alg, &key, &[8u8; 12], aad, &mut b, &tag),
            Err(CryptoError)
        );
        let mut b = sealed.clone();
        assert_eq!(
            P.aead_open(alg, &key, &nonce, b"headez", &mut b, &tag),
            Err(CryptoError)
        );
        if len > 0 {
            let mut b = sealed.clone();
            b[len - 1] ^= 0x80;
            assert_eq!(
                P.aead_open(alg, &key, &nonce, aad, &mut b, &tag),
                Err(CryptoError)
            );
        }
    }
}

#[test]
fn aes_gcm_round_trip_and_tamper() {
    aead_round_trip(AeadAlg::Aes256Gcm);
}

#[test]
fn chacha_round_trip_and_tamper() {
    aead_round_trip(AeadAlg::ChaCha20Poly1305);
}

#[test]
fn the_two_suites_do_not_open_each_other() {
    let key = [3u8; 32];
    let nonce = [9u8; 12];
    let mut buf = *b"sixteen byte msg";
    let tag = P.aead_seal(AeadAlg::Aes256Gcm, &key, &nonce, b"", &mut buf);
    assert_eq!(
        P.aead_open(AeadAlg::ChaCha20Poly1305, &key, &nonce, b"", &mut buf, &tag),
        Err(CryptoError)
    );
}

#[test]
fn chacha20poly1305_rfc8439_section_2_8_2() {
    let key: [u8; 32] = arr("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    let nonce: [u8; 12] = arr("070000004041424344454647");
    let aad = hex("50515253c0c1c2c3c4c5c6c7");
    let mut buf = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".to_vec();
    let tag = P.aead_seal(AeadAlg::ChaCha20Poly1305, &key, &nonce, &aad, &mut buf);
    assert_eq!(tag.to_vec(), hex("1ae10b594f09e26a7e902ecbd0600691"));
    assert_eq!(buf[..16].to_vec(), hex("d31a8d34648e60db7b86afbc53ef7ec2"));
}

#[test]
fn xaead_round_trip_and_tamper() {
    let key = [5u8; 32];
    let nonce = [6u8; 24];
    let cookie = [7u8; 16];
    let mut buf = cookie;
    let tag = P.xaead_seal(&key, &nonce, b"mac1 of the init", &mut buf);
    assert_ne!(buf, cookie);
    let sealed = buf;
    let mut b = sealed;
    P.xaead_open(&key, &nonce, b"mac1 of the init", &mut b, &tag)
        .expect("opens");
    assert_eq!(b, cookie);
    let mut b = sealed;
    assert_eq!(
        P.xaead_open(&key, &nonce, b"another mac1....", &mut b, &tag),
        Err(CryptoError)
    );
    let mut b = sealed;
    assert_eq!(
        P.xaead_open(&key, &[0u8; 24], b"mac1 of the init", &mut b, &tag),
        Err(CryptoError)
    );
}

#[test]
fn kem_round_trip_is_deterministic_and_sized() {
    let pair = P.kem_keygen(&[11u8; 64]);
    let again = P.kem_keygen(&[11u8; 64]);
    assert_eq!(
        pair.ek, again.ek,
        "key generation is a function of its seed"
    );
    assert_eq!(pair.dk[..], again.dk[..]);
    assert_ne!(P.kem_keygen(&[12u8; 64]).ek, pair.ek);

    let (ct, ss) = P
        .kem_encaps(&pair.ek, &[13u8; 32])
        .expect("a generated key passes the check");
    let (ct2, ss2) = P.kem_encaps(&pair.ek, &[13u8; 32]).expect("ok");
    assert_eq!(ct, ct2, "encapsulation is a function of its randomness");
    assert_eq!(ss[..], ss2[..]);
    assert_eq!(P.kem_decaps(&pair.dk, &ct)[..], ss[..]);

    // A ciphertext with one bit changed gives another secret, not an error.
    let mut bad = ct;
    bad[100] ^= 1;
    assert_ne!(P.kem_decaps(&pair.dk, &bad)[..], ss[..]);
    // The debug form shows no key bytes.
    assert_eq!(format!("{pair:?}"), "KemKeyPair { .. }");
}

#[test]
fn kem_encaps_refuses_a_key_that_fails_the_input_check() {
    // Every 12-bit coefficient set to 4095, which is not below the modulus 3329.
    let bad = [0xffu8; 1184];
    assert_eq!(
        P.kem_encaps(&bad, &[1u8; 32]).map(|(ct, _)| ct.to_vec()),
        Err(CryptoError)
    );
}

#[test]
fn ct_eq_compares_content_and_length() {
    assert!(ct_eq(b"same", b"same"));
    assert!(!ct_eq(b"same", b"samf"));
    assert!(!ct_eq(b"same", b"sam"));
    assert!(ct_eq(b"", b""));
}

#[test]
fn blake2s_keyed_known_answers() {
    // The BLAKE2 team's own vectors (testvectors/blake2s-kat.txt in the reference
    // repository): keyed, 32-byte output, key 00 01 .. 1f. They check the keyed mode of
    // the crate the provider's 16-byte MAC is built on. The 16-byte output is a different
    // function of the same mode (the output length is a parameter of BLAKE2), so its own
    // bytes are checked by the protocol's reference vectors.
    use blake2::digest::consts::U32;
    use blake2::digest::{KeyInit, Mac};
    let key: Vec<u8> = (0u8..32).collect();
    let cases = [
        (
            "",
            "48a8997da407876b3d79c0d92325ad3b89cbb754d86ab71aee047ad345fd2c49",
        ),
        (
            "00",
            "40d15fee7c328830166ac3f918650f807e7e01e177258cdc0a39b11f598066f1",
        ),
        (
            "0001",
            "6bb71300644cd3991b26ccd4d274acd1adeab8b1d7914546c1198bbe9fc9d803",
        ),
        (
            "000102",
            "1d220dbe2ee134661fdf6d9e74b41704710556f2f6e5a091b227697445dbea6b",
        ),
    ];
    for (input, want) in cases {
        let mut m =
            <blake2::Blake2sMac<U32> as KeyInit>::new_from_slice(&key).expect("a 32-byte key");
        m.update(&hex(input));
        assert_eq!(
            m.finalize().into_bytes().as_slice(),
            &hex(want)[..],
            "input {input:?}"
        );
    }
    // The provider's MAC under the same key is not a prefix of the 32-byte output.
    let short = P.mac(&key, &[b""]).expect("ok");
    assert_ne!(short.to_vec(), hex(cases[0].1)[..16].to_vec());
}
