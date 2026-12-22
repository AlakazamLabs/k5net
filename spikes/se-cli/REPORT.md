# Spike: Secure Enclave keys from a plain CLI

Question: can a plain command-line tool on macOS, with no app bundle and no
special entitlements, create and use a non-exportable Secure Enclave (SE)
P-256 key for k5net's approver?

**Answer:** yes for an ephemeral key, and yes for a persistent key through
CryptoKit's SE-wrapped key blob kept in a file. No for a key stored in the
keychain: every stored SE key fails with -34018 (errSecMissingEntitlement).
An ad-hoc signature is enough for the first two. A keychain-stored key needs
a real signing identity and a provisioning profile, which in practice means
an app bundle.

## Setup

- **Hardware:** an Apple M1 Mac mini (Macmini9,1) compute node, macOS 26.4.1
  (25E253), Swift 6.3.1 from the Command Line Tools. It has no Touch ID
  sensor: LocalAuthentication reports `biometryType = touchID` with error -13
  "Biometric accessory is disconnected". So it supports a Touch ID keyboard,
  but none is attached.
- **Session:** the job ran as a non-root service user in launchd's `System`
  session. There is no GUI login and no login keychain. The data-protection
  keychain answers -25291 "No keychain is available" to queries.
- **Code:** `main.swift` (Security, CryptoKit and LocalAuthentication only),
  built with `xcrun swiftc -O`. `run.sh` builds four variants and runs every
  case with each.
- **Second run:** `create` runs every case, then a separate `reload` process
  finds the persistent keys again, signs with them and deletes them.
- **No prompts:** nothing could prompt.
  - `SecKeychainSetUserInteractionAllowed(false)` is set.
  - Every key carries an `LAContext` with `interactionNotAllowed = true`.
  - Each process runs under a 120 s alarm. A timeout stops the run and is
    reported as a possible prompt. None happened.
- **Expected vs actual:** every case has a prediction written before the
  first run. Any mismatch exits non-zero. All 13 cases (11 in `create`, 2 in
  `reload`) and both exec-time checks matched their predictions.

### Binary variants

| Variant | Signature | Exec result |
|---|---|---|
| linker-signed | what `swiftc` emits on arm64: `flags=0x20002(adhoc,linker-signed)` | runs |
| unsigned | `codesign --remove-signature` | **killed at exec, exit 137 (SIGKILL)**: arm64 macOS will not run unsigned code |
| adhoc | `codesign -s - -f` | runs; results identical to linker-signed |
| adhoc-ent | `codesign -s - -f --entitlements ent.plist` (keychain-access-groups) | **killed at exec, exit 137**: AMFI refuses a restricted entitlement without a provisioning profile |

So a truly unsigned binary is not an option on Apple silicon. The default
linker-signed binary is already ad-hoc signed and is all that's needed.

## Results

The same in both runnable variants (linker-signed and explicit ad-hoc).

| Case | Result | Exact error |
|---|---|---|
| control: software P-256, ephemeral | created, signed, checked | none |
| SE, ephemeral (`IsPermanent=false`), no access control | **created, signed, checked; export refused** | export: OSStatus -4 "export not implemented for key <SecKeyRef:('com.apple.setoken')>" (expected) |
| SE, ephemeral, `[.privateKeyUsage]` | **created, signed, checked; export refused** | export: -4 as above (expected) |
| SE, ephemeral, `[.privateKeyUsage, .biometryCurrentSet]` | create fails | OSStatus **-25293** "Failed to generate keypair" (no Touch ID present or enrolled) |
| SE, stored (`IsPermanent=true`), file keychain, no access control | create fails | OSStatus **-34018** "failed to add key to keychain: <SecKeyRef:('com.apple.setoken')>" |
| SE, stored, file keychain, `[.privateKeyUsage]` | create fails | **-34018**, as above |
| SE, stored, file keychain, `[.privateKeyUsage, .biometryCurrentSet]` | create fails | **-25293** (the biometric check fails before the keychain is reached) |
| SE, stored, `kSecUseDataProtectionKeychain=true`, no access control | create fails | **-34018**, as above |
| SE, stored, data-protection keychain, `[.privateKeyUsage]` | create fails | **-34018** |
| SE, stored, data-protection keychain, `[.privateKeyUsage, .biometryCurrentSet]` | create fails | **-25293** |
| CryptoKit `SecureEnclave.P256.Signing.PrivateKey`, `[.privateKeyUsage]`; `dataRepresentation` (311 B SE-wrapped blob) written to a file | created, signed, checked | none |
| second process: reload that blob from the file | **reloaded, same public key, signed, checked**; file deleted | none |
| second process: find a stored keychain key by application tag | nothing to find: no stored key could be created | n/a |

What each check covered:

- **Signing:** ECDSA P-256 over a 32-byte SHA-256 digest with
  `.ecdsaSignatureDigestX962SHA256`. The signatures were DER, 70 to 72
  bytes.
- **Verification:** each signature was checked twice: once with
  `SecKeyVerifySignature` and once, separately, with CryptoKit using the
  exported X9.63 public key. A digest with one bit flipped was rejected.
- **Token:** every SE key reported `kSecAttrTokenID = com.apple.setoken`.

### Answers to the four questions

1. **`SecKeyCreateRandomKey` with the SE token:**
   - (a) **ephemeral: works** from a linker-signed or ad-hoc-signed CLI;
   - (b) **stored: fails with -34018 errSecMissingEntitlement**, in both the
     file keychain and the data-protection keychain.

   Getting (b) to work needs a binary that can carry the
   `keychain-access-groups` (or `application-identifier`) entitlement. That
   means a Developer ID or Apple Development signature plus a provisioning
   profile that grants it. A provisioning profile is embedded in a bundle,
   so in practice the CLI has to live inside an `.app` (it can be a hidden
   helper app).

   We tested that an ad-hoc signature carrying that entitlement is killed at
   launch. We did not test the Developer ID route, because we have no
   certificate.
2. **Access control:**
   - `[.privateKeyUsage]`: creating the key and signing both work, with no
     prompt.
   - `[.privateKeyUsage, .biometryCurrentSet]`: creating the key fails
     cleanly with -25293 when no Touch ID sensor is present. No dialog
     appeared and nothing hung. Signing with such a key could not be tried
     here, because the key can't be made here.
3. **Signing a 32-byte digest and verifying it with the public key:** yes.
4. **Finding the key again in a second run, and deleting it:**
   - Keychain key by application tag: not possible from this CLI, because
     the key can't be stored.
   - CryptoKit blob: yes. A second process reloaded it, got the same public
     key, signed and checked. Deleting the blob file deletes the key: the
     SE holds no per-key state, and the blob is useless on any other machine.

## What k5net's approver needs

**An ad-hoc-signed CLI is enough**, as long as the approver keeps its key as
a CryptoKit SE blob in a file rather than in the keychain. That blob is the
SE-wrapped private key, created by and only usable inside this Mac's Secure
Enclave. The private key never leaves the SE, and export is refused.

Keeping the key in the keychain by tag would need a Developer ID signature, a
`keychain-access-groups` entitlement and a provisioning profile. In practice
that means an app bundle. We don't need that.

Design notes for the approver if it takes the blob route:

- The blob file is the key handle. With `[.privateKeyUsage]` alone, any
  process on that Mac that can read the file can sign with it. Protect it:
  0600, owned by the approver's user. Better still, add `.userPresence` or
  `.biometryCurrentSet` so that every signature needs a human.
- Revoking the key means deleting the blob. The public key is what gets
  enrolled in k5net.

## Still untested; needs a MacBook with Touch ID and a logged-in user

- Creating a key with `.biometryCurrentSet` when a finger is enrolled.
  Expected to succeed.
- Signing with that key: does a Touch ID sheet appear for a plain CLI, and
  what are the exact errors when the user cancels, or when the CLI is run
  over SSH with no GUI session?
- With `interactionNotAllowed = true` on a machine that does have Touch ID:
  is the error -25308 errSecInteractionNotAllowed, or an LAError?
- `.userPresence` (Touch ID or password) and `.devicePasscode`. These were
  not tried: on a headless node they could raise a password dialog, which is
  out of bounds for this spike.
- Whether the -34018 results are the same in a normal GUI login session. They
  were seen in a background service session with no keychain. -34018 is the
  entitlement check, so we expect the same, but it's not confirmed.
- Whether a different user account on the same Mac can use another user's
  blob.
- The Developer ID plus provisioning-profile route for a stored keychain key.
  It needs a certificate, which this spike was told not to request.

## Cleanup evidence

- **Naming:** every key's label and application tag was
  `k5net-spike-<random>-<variant>-<case>`.
- **Per-case cleanup:** stored-key cases call `SecItemDelete` by their exact
  tag after a failed create. The results were -25300 (not found) in the file
  keychain and -25291 in the data-protection keychain, so nothing was ever
  written. Each blob file was removed by the reload process.
- **Exit trap:** `run.sh` has an EXIT trap that sweeps both keychains with
  every runnable variant, then does a final listing.

Final listing from the run:

```
== final listing of keys with prefix k5net-spike-
  list legacy keychain: OSStatus -25300 (The specified item could not be found in the keychain.)
  list dp keychain: OSStatus -25291 (No keychain is available. You may need to restart your computer.)
  remaining count: 0
security dump-keychain lines with k5net-spike-: 0
leftover blob files: 0
FINAL: PASS
```

## Reproducing

```
<runner> run --os macos --mem 2G --sha <commit> --stall-timeout off -- \
  bash -c 'set -o pipefail; bash spikes/se-cli/run.sh'
```

The run takes about 4 s of wall time. `run.sh` exits non-zero on any
unexpected case, any exec surprise, a timeout, or any key left behind.
