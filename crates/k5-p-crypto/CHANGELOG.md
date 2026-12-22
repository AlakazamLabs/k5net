# Changelog

Changes to `k5-p-crypto`, newest first. Breaking changes are listed first in each version.

## 0.0.1

The first release. Experimental: K5P has not had an outside security review.

- The `Provider` interface: every primitive `spec/k5p-v1.md` §1 names (SHA-256, HKDF,
  HMAC, keyed BLAKE2s, AES-256-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305, X25519 and
  ML-KEM-768), as pure functions; every random input is an argument.
- Two fast providers, each behind a feature: `Ring` (`ring`) and `AwsLc` (`aws-lc`).
- `Selected`, the provider chosen at start-up for the CPU (`Selected::for_this_machine`,
  `Selected::at_start_up`), with `Choice` and `Cpu`.
- `AeadKey`, an AEAD key set up once (`Provider::aead_key`, `aead_seal_with`,
  `aead_open_with`): `AwsLc` makes one, and then allocates nothing per packet.
- The development provider `RustCrypto` (feature `dev-provider`), for testing and
  development only; `providers` names every provider; the test cfg
  `k5p_crypto_test_provider`.
