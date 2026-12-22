> Experimental. K5P is a new protocol that has not had an outside security review. Don't rely on it to protect anything that matters until it has.

# k5-enclave

The k5net Mac approver's key (control §1): a P-256 key made in the Mac's
Secure Enclave, kept as the blob that Enclave wrapped it in, signing a 32-byte digest
only after Touch ID. `k5net approver` and `k5net approve --approver` (crate `k5-net`,
`src/tools/approver.rs`) are its only users.

No dependencies. The macOS part is hand-written FFI to Apple's own frameworks
(Security, CoreFoundation, LocalAuthentication, and the Objective-C runtime for
`LAContext`); every `unsafe` block says why it is sound. The rest (DER to `r ‖ s`, the
compressed point) is plain Rust and is tested on every system.

## How the key is kept

A key kept in the keychain needs a signed app with a keychain-access-group entitlement
and a provisioning profile: a command-line tool gets -34018 (the spike of job 94, step
0). So the key is **not permanent**: `SecKeyCreateRandomKey` with
`kSecAttrTokenIDSecureEnclave` and `kSecAttrIsPermanent = false` makes it in the Enclave,
and what is kept is its token handle, `kSecAttrTokenOID`: the private key wrapped by
this Mac's Enclave. It is useless to any other Mac, and the private key never leaves the
Enclave (export is refused). To sign, the blob is given back to the Enclave by
`SecKeyCreateRandomKey` with `kSecAttrTokenOID` set to it.

Its access control is `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` with one of two,
chosen at enrolment (`k5net approver enroll --unlock …`):

- **the default, `userPresence | privateKeyUsage`** (`--unlock touch-id-or-password`):
  Touch ID or the Mac's login password. The dialog offers "Use Password", and a finger
  added or removed does not kill the key;
- **the stricter, `biometryCurrentSet | privateKeyUsage`** (`--unlock touch-id`): Touch
  ID with the fingers enrolled when the key was made (a finger added later kills the
  key), and no fallback to the login password.

Never `biometryAny`, never `devicePasscode` alone. The key file keeps which one (its
access byte), the record file says it (`unlock …`), and every load reads the access
control back and refuses any other.

## The guards

1. **`kSecAttrTokenOID` is linked as the symbol it is** (`src/sys.rs`). If a later
   macOS removes it, the crate stops linking. A load without it does not fail: it makes
   a NEW key in the Enclave and would sign with that (the silent-new-key trap; job 94's
   probe also saw `SecKeyCreateWithData` give a new key). So every load compares the
   restored public key with the one the caller expects, and refuses (`NotThisKey`).
2. **Every signature is checked before it is used:** the caller (`approve_with` in
   k5-net) verifies it under the key file's own record over the digest that was shown.
   That catches a corrupted blob. (A blob with one byte changed in its middle still
   loaded in the probe: the wrapping covers the key, not every byte; the key file's
   hash refuses such a blob before the Enclave is asked.)
3. **DER to `r ‖ s` with `s` in the lower half** (`src/der.rs`, strict DER, with its
   vectors), because control §1 accepts no other form.
4. **The access control is read back** from the restored key (`kSecAttrAccessControl`)
   and compared with `CFEqual` to the one asked for; a different one is refused
   (`AccessControl`). Shown on the compute Macs for the test access controls (a key of
   private-key use alone is refused as a Touch ID key and as a user-presence one).
   That the read-back of a real `biometryCurrentSet` key matches is on the owner's
   checklist: such a key can't be made on a Mac with no Touch ID.
5. **One fresh `LAContext` per signature**, its `localizedReason` the prompt's text.

## The prompt, and who shows it

The Touch ID prompt is shown by macOS (LocalAuthentication's system dialog) on behalf of
the `k5net` process that asks for the signature: under `sudo k5net approve …
--approver <name>` in the owner's Terminal, that is the helper the root process runs as
the owner (below), the same `k5net` program. Its text (`localizedReason`) is built by
the root `k5net` process, and only from the object it is about to sign, against its own
roster, and the helper shows it unchanged: for an
entry, every effect k5-roster's review of the body found (for an add, the machine's
name, role, addresses and device key); for entry 0, the whole network; for an invite,
its name, role, addresses, life, epoch and nonce. The digest is computed by the same
code from the same bytes (`Prepared` in k5-net, whose fields no caller can set). This
crate never builds a digest or a prompt: it signs what it is handed, and k5-net hands it
only a `Prepared`.

What the prompt shows: every approval key by its enrolment fingerprint (control §1,
draft 117: 26 characters of base32), the signer and standby keys and each hub and member
record by a 128-bit fingerprint of the whole key or record, the rules by the fingerprint
of the whole policy block, and the entry's id. A prompt is at most 1,024 characters: the
id and every word of authority always fit, and the hubs, members or effects that do not
are counted ("and N more, on the screen"). The screen before it shows everything, each
rule in full.

**What the tool signs, and what the key signs, are not the same.** The `k5net` tool asks
the Enclave to sign only a digest it built itself, with a prompt built from the same
bytes. **The key signs whatever any process of the key file's user (root here) on that
Mac hands the Enclave, after one touch.** The blob gives no secrecy against such a
process: one that can read the key file can ask for a signature over any digest, with
any prompt text it likes. The only gate is the touch the Enclave asks for at every
signature (there is no "once per session"), and it is worth what the prompt shown with it
is worth: control §1, a device "is only as good as" the machine whose screen it relies
on. An approver Mac runs nothing as root that its owner does not trust.

## As root: the helper, as the user who ran sudo

A key bound to the enrolled fingers needs the biometric set of the user whose process
makes or uses it, and root has none: as uid 0 the Enclave refuses to make one (-25293,
under it LocalAuthentication -1000, "Failed to get bio catacomb UUID for user 0"). The
approver's commands run as root for their files, so when the program is root
(`src/asuser.rs`):

- the Enclave operation alone (make, restore and judge, sign, decrypt) runs in a child:
  the same program run again with a hidden command (`k5net __enclave-helper`), with the
  uid and gid of `SUDO_UID` and `SUDO_GID`, its supplementary groups emptied, its
  environment emptied, in `/`. The sudo user must be the user at the screen (the owner
  of `/dev/console`); with no sudo user, either id 0, or another user at the screen, the
  command refuses and says why;
- one request goes in on its standard input and one answer comes out on its standard
  output, in the frame of `src/frame.rs` (length-prefixed, versioned, strict; its
  vectors are its tests, and fuzz target 44 reads it);
- the files stay root's: the parent reads, judges and writes them as before, builds the
  digest and the prompt, checks every signature under the key file's record, and
  encrypts to a public key itself (no Enclave). The child opens no file, and refuses to
  run as root. Each signature and each decrypt is its own child, with a fresh
  `LAContext`.

For the moment it runs, the child is a process of the user's: another process of that
user could read the blob from it, and could then ask the Enclave for signatures, each
after its own touch, as any process of the key file's user can.

The daemon's own check at its start (does the sealed standby still load?) runs as root
in its own process, as it always has: launchd gives it no sudo user.

## The fallback: a Swift CryptoKit shim

`kSecAttrTokenOID` is undocumented. If Apple removes or changes it, the fallback is a
small Swift tool using CryptoKit's `SecureEnclave.P256.Signing.PrivateKey`: its
`dataRepresentation` is the Enclave's wrapped key, the same 311-byte blob this crate
keeps (the step 0 spike made and reloaded such a blob from a plain command-line tool),
and `init(dataRepresentation:authenticationContext:)` loads it. So no key would be
enrolled again. That the two forms are byte-for-byte the same is believed, not yet
shown: before the shim is relied on, load an enrolled blob with it and compare the
public key.

## What the tests show, and what they don't

On the compute Macs (no Touch ID, nobody at them), with the test-only access controls
of the `dev-no-biometry` feature (a release build refuses it; scripts/check.sh proves it
is in no shipped graph): a key is made, loads back as itself and signs what verifies
(the control vectors' P-256 case among them); every `s` leaves in the lower half;
another key's blob and another record are refused; the access control is read back and
must match; a key that needs the user, with nobody to ask, signs nothing
(LocalAuthentication -1004); a Touch ID key can't be made there (-25293).

The same operations run through the helper (k5-net's `tests/enclave_as_user.rs`): as
the node's user in the gate, and as root under sudo by `scripts/enclave-root-run.sh`,
where the helper must answer with the sudo user's uid.

They do not show the Touch ID prompt, its text, the code a Cancel gives, a finger added
killing the key, or macOS 27 (the compute Macs run macOS 26.4.1). Those are the owner's
checklist in `dist/v0.1/RUN-SHEET.md`. Nor do they show a Touch ID key made and used
through the helper as root: that is the owner's `sudo k5net approver enroll` and
`approver check`.

## crates.io

Not planned for crates.io: it is part of the k5net approver and stays `publish = false`.
