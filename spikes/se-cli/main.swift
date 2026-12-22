// Phase-0 spike: can a plain command-line tool create and use a
// non-exportable Secure Enclave P-256 key, without an app bundle?
//
// Modes:
//   se-cli create <statefile> <variant>   every case; permanent keys are left
//                                         for the second process to find
//   se-cli reload <statefile> <variant>   second process: find permanent keys
//                                         by tag, sign, verify, delete
//   se-cli sweep                          delete every key whose tag or label
//                                         starts with the prefix; list what's left
//   se-cli list                           list keys with the prefix; exit 1 if any
//
// Every case prints EXPECTED and ACTUAL separately. Any mismatch makes the
// process exit 1. Every OSStatus and CFError is printed in full.
// Nothing here may prompt: user interaction is turned off for the keychain,
// and every key gets an LAContext with interactionNotAllowed = true.

import CryptoKit
import Foundation
import LocalAuthentication
import Security

setvbuf(stdout, nil, _IOLBF, 0)

let prefix = "k5net-spike-"
let seToken = kSecAttrTokenIDSecureEnclave as String

// MARK: - error text

func osstatus(_ s: OSStatus) -> String {
    let msg = (SecCopyErrorMessageString(s, nil) as String?) ?? "no message"
    return "OSStatus \(s) (\(msg))"
}

func cfError(_ e: Unmanaged<CFError>?) -> String {
    guard let e = e else { return "no error object" }
    let ns = e.takeRetainedValue() as Error as NSError
    return "\(ns.domain) code \(ns.code): \(ns.localizedDescription)"
}

func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

func unhex(_ s: String) -> Data {
    var out = Data()
    var i = s.startIndex
    while i < s.endIndex {
        let j = s.index(i, offsetBy: 2)
        out.append(UInt8(s[i..<j], radix: 16)!)
        i = j
    }
    return out
}

// MARK: - outcome bookkeeping

enum Outcome: String {
    case allOk = "all-ok"                 // create, sign, verify all succeed
    case createFails = "create-fails"
    case signFails = "sign-fails"         // created, signing refused
    case verifyFails = "verify-fails"
    case notRun = "not-run"
}

var mismatches = 0
var rows: [String] = []

func report(_ name: String, expected: Outcome, actual: Outcome, detail: String) {
    let verdict = expected == actual ? "AS-EXPECTED" : "UNEXPECTED"
    if expected != actual { mismatches += 1 }
    let row = "RESULT | \(name) | expected=\(expected.rawValue) | actual=\(actual.rawValue) | \(verdict) | \(detail)"
    rows.append(row)
    print(row)
}

func check(_ cond: Bool, _ what: String) {
    if cond {
        print("  check ok: \(what)")
    } else {
        print("  CHECK FAILED: \(what)")
        mismatches += 1
    }
}

// MARK: - key operations

enum ACL: String { case none, pku, pkuBio = "pku+bio" }

func noPromptContext() -> LAContext {
    let ctx = LAContext()
    ctx.interactionNotAllowed = true
    return ctx
}

func accessControl(_ acl: ACL) -> (SecAccessControl?, String) {
    let flags: SecAccessControlCreateFlags
    switch acl {
    case .none: return (nil, "no access control")
    case .pku: flags = [.privateKeyUsage]
    case .pkuBio: flags = [.privateKeyUsage, .biometryCurrentSet]
    }
    var e: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &e)
    else {
        return (nil, "SecAccessControlCreateWithFlags failed: \(cfError(e))")
    }
    return (ac, "ok")
}

let message = Data("k5net-spike approval digest test".utf8)
let digest = SHA256.hash(data: message)
let digestData = Data(digest)

/// Sign the digest, verify with Security and independently with CryptoKit.
/// Returns (outcome, detail, publicKeyX963).
func signAndVerify(_ key: SecKey) -> (Outcome, String, Data?) {
    var detail: [String] = []

    // Non-exportable: the private key's external representation must be refused.
    var ee: Unmanaged<CFError>?
    if let raw = SecKeyCopyExternalRepresentation(key, &ee) {
        print("  CHECK FAILED: private key exported \((raw as Data).count) bytes")
        mismatches += 1
        detail.append("PRIVATE KEY EXPORTED")
    } else {
        let why = cfError(ee)
        print("  check ok: private key export refused: \(why)")
        detail.append("export refused (\(why))")
    }

    if let attrs = SecKeyCopyAttributes(key) as? [String: Any] {
        let tok = attrs[kSecAttrTokenID as String] as? String ?? "none"
        check(tok == seToken, "key token id is \(tok)")
    } else {
        print("  CHECK FAILED: SecKeyCopyAttributes returned nil")
        mismatches += 1
    }

    var se: Unmanaged<CFError>?
    guard let sig = SecKeyCreateSignature(
        key, .ecdsaSignatureDigestX962SHA256, digestData as CFData, &se) as Data?
    else {
        let why = cfError(se)
        print("  sign failed: \(why)")
        return (.signFails, "sign: \(why); " + detail.joined(separator: "; "), nil)
    }
    print("  signed: \(sig.count)-byte DER signature")

    guard let pub = SecKeyCopyPublicKey(key) else {
        return (.verifyFails, "SecKeyCopyPublicKey returned nil", nil)
    }
    var pe: Unmanaged<CFError>?
    guard let pubRaw = SecKeyCopyExternalRepresentation(pub, &pe) as Data? else {
        return (.verifyFails, "public key export failed: \(cfError(pe))", nil)
    }

    var ve: Unmanaged<CFError>?
    let okSec = SecKeyVerifySignature(
        pub, .ecdsaSignatureDigestX962SHA256, digestData as CFData, sig as CFData, &ve)
    if !okSec { return (.verifyFails, "Security verify: \(cfError(ve))", pubRaw) }

    // A wrong digest must not verify.
    var bad = digestData
    bad[0] ^= 0x01
    var be: Unmanaged<CFError>?
    let okBad = SecKeyVerifySignature(
        pub, .ecdsaSignatureDigestX962SHA256, bad as CFData, sig as CFData, &be)
    if okBad { return (.verifyFails, "a flipped digest verified", pubRaw) }
    _ = be?.takeRetainedValue()

    // Independent check with CryptoKit.
    do {
        let ck = try P256.Signing.PublicKey(x963Representation: pubRaw)
        let ckSig = try P256.Signing.ECDSASignature(derRepresentation: sig)
        if !ck.isValidSignature(ckSig, for: digest) {
            return (.verifyFails, "CryptoKit rejected the signature", pubRaw)
        }
    } catch {
        return (.verifyFails, "CryptoKit parse: \(error)", pubRaw)
    }
    detail.insert("signed \(sig.count)B DER; Security + CryptoKit verify ok; flipped digest rejected", at: 0)
    return (.allOk, detail.joined(separator: "; "), pubRaw)
}

func createAttrs(tag: String, token: Bool, permanent: Bool, dp: Bool, acl: ACL)
    -> ([String: Any]?, String)
{
    var priv: [String: Any] = [
        kSecAttrIsPermanent as String: permanent,
        kSecAttrApplicationTag as String: Data(tag.utf8),
        kSecAttrLabel as String: tag,
        kSecUseAuthenticationContext as String: noPromptContext(),
    ]
    let (ac, why) = accessControl(acl)
    if acl != .none {
        guard let ac = ac else { return (nil, why) }
        priv[kSecAttrAccessControl as String] = ac
    }
    var attrs: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeySizeInBits as String: 256,
        kSecAttrLabel as String: tag,
        kSecPrivateKeyAttrs as String: priv,
    ]
    if token { attrs[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave }
    if dp { attrs[kSecUseDataProtectionKeychain as String] = true }
    return (attrs, "ok")
}

func deleteByTag(_ tag: String, dp: Bool) -> String {
    var q: [String: Any] = [
        kSecClass as String: kSecClassKey,
        kSecAttrApplicationTag as String: Data(tag.utf8),
    ]
    if dp { q[kSecUseDataProtectionKeychain as String] = true }
    var results: [String] = []
    for _ in 0..<10 {
        let s = SecItemDelete(q as CFDictionary)
        results.append("\(s)")
        if s != errSecSuccess { break }
    }
    return "SecItemDelete(\(dp ? "dp" : "legacy")) -> [\(results.joined(separator: ","))]"
}

// MARK: - cases

struct Case {
    let name: String
    let token: Bool       // Secure Enclave or a software control key
    let permanent: Bool
    let dp: Bool          // kSecUseDataProtectionKeychain
    let acl: ACL
    let expected: Outcome
}

// Expectations are the predictions written before the first run.
// A mismatch is reported as UNEXPECTED and fails the process.
func cases(variant: String) -> [Case] {
    return [
        Case(name: "control-software-ephemeral", token: false, permanent: false, dp: false, acl: .none, expected: .allOk),
        Case(name: "se-ephemeral-noacl", token: true, permanent: false, dp: false, acl: .none, expected: .allOk),
        Case(name: "se-ephemeral-pku", token: true, permanent: false, dp: false, acl: .pku, expected: .allOk),
        Case(name: "se-ephemeral-pku+bio", token: true, permanent: false, dp: false, acl: .pkuBio, expected: .createFails),
        Case(name: "se-permanent-legacy-noacl", token: true, permanent: true, dp: false, acl: .none, expected: .createFails),
        Case(name: "se-permanent-legacy-pku", token: true, permanent: true, dp: false, acl: .pku, expected: .createFails),
        Case(name: "se-permanent-legacy-pku+bio", token: true, permanent: true, dp: false, acl: .pkuBio, expected: .createFails),
        Case(name: "se-permanent-dp-noacl", token: true, permanent: true, dp: true, acl: .none, expected: .createFails),
        Case(name: "se-permanent-dp-pku", token: true, permanent: true, dp: true, acl: .pku, expected: .createFails),
        Case(name: "se-permanent-dp-pku+bio", token: true, permanent: true, dp: true, acl: .pkuBio, expected: .createFails),
    ]
}

func randomHex(_ n: Int) -> String {
    var b = [UInt8](repeating: 0, count: n)
    let s = SecRandomCopyBytes(kSecRandomDefault, n, &b)
    precondition(s == errSecSuccess, "SecRandomCopyBytes: \(s)")
    return hex(Data(b))
}

func environmentReport() {
    print("== environment")
    print("  CryptoKit SecureEnclave.isAvailable = \(SecureEnclave.isAvailable)")
    let la = LAContext()
    var e: NSError?
    let bio = la.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &e)
    let bt: String
    switch la.biometryType {
    case .none: bt = "none"
    case .touchID: bt = "touchID"
    case .faceID: bt = "faceID"
    case .opticID: bt = "opticID"
    @unknown default: bt = "unknown"
    }
    print("  LAContext biometrics canEvaluate = \(bio), biometryType = \(bt), error = \(e.map { "\($0.domain) \($0.code): \($0.localizedDescription)" } ?? "none")")
    var e2: NSError?
    let owner = la.canEvaluatePolicy(.deviceOwnerAuthentication, error: &e2)
    print("  LAContext deviceOwnerAuthentication canEvaluate = \(owner), error = \(e2.map { "\($0.domain) \($0.code): \($0.localizedDescription)" } ?? "none")")
}

// MARK: - modes

func modeCreate(statePath: String, variant: String) -> Int32 {
    environmentReport()
    if !SecureEnclave.isAvailable {
        print("FATAL: no Secure Enclave on this machine; the spike means nothing here")
        return 1
    }
    let run = randomHex(6)
    var state: [[String: Any]] = []

    for c in cases(variant: variant) {
        let tag = "\(prefix)\(run)-\(variant)-\(c.name)"
        print("== case \(c.name) tag=\(tag)")
        let (attrsOpt, why) = createAttrs(tag: tag, token: c.token, permanent: c.permanent, dp: c.dp, acl: c.acl)
        guard let attrs = attrsOpt else {
            report(c.name, expected: c.expected, actual: .createFails, detail: why)
            continue
        }
        var ce: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &ce) else {
            let why = cfError(ce)
            print("  create failed: \(why)")
            report(c.name, expected: c.expected, actual: .createFails, detail: "create: \(why)")
            // Belt and braces: make sure nothing half-made is left.
            if c.permanent { print("  " + deleteByTag(tag, dp: c.dp)) }
            continue
        }
        print("  created")
        if !c.token {
            // The software control key is ephemeral: skip the SE token check.
            var se: Unmanaged<CFError>?
            let sig = SecKeyCreateSignature(key, .ecdsaSignatureDigestX962SHA256, digestData as CFData, &se)
            if sig == nil {
                report(c.name, expected: c.expected, actual: .signFails, detail: cfError(se))
            } else {
                var ve: Unmanaged<CFError>?
                let ok = SecKeyVerifySignature(SecKeyCopyPublicKey(key)!, .ecdsaSignatureDigestX962SHA256, digestData as CFData, sig!, &ve)
                report(c.name, expected: c.expected, actual: ok ? .allOk : .verifyFails, detail: ok ? "software key signs and verifies" : cfError(ve))
            }
            continue
        }
        let (outcome, detail, pub) = signAndVerify(key)
        report(c.name, expected: c.expected, actual: outcome, detail: detail)
        if c.permanent {
            // Left for the second process to find by tag; it deletes it.
            state.append(["case": c.name, "tag": tag, "dp": c.dp, "pub": pub.map(hex) ?? ""])
        }
    }

    // CryptoKit route: the SE key's dataRepresentation is an SE-wrapped blob,
    // useless off this machine's SE. Kept in a file, not the keychain.
    print("== case cryptokit-se-blob")
    do {
        let (ac, why) = accessControl(.pku)
        guard let ac = ac else { throw NSError(domain: "acl", code: 1, userInfo: [NSLocalizedDescriptionKey: why]) }
        let k = try SecureEnclave.P256.Signing.PrivateKey(accessControl: ac, authenticationContext: noPromptContext())
        let sig = try k.signature(for: digest)
        let ok = k.publicKey.isValidSignature(sig, for: digest)
        let blobPath = statePath + ".blob"
        try k.dataRepresentation.write(to: URL(fileURLWithPath: blobPath))
        print("  blob \(k.dataRepresentation.count) bytes written")
        state.append(["case": "cryptokit-se-blob", "blob": blobPath, "pub": hex(k.publicKey.x963Representation)])
        report("cryptokit-se-blob", expected: .allOk, actual: ok ? .allOk : .verifyFails, detail: "signed and verified; SE-wrapped blob \(k.dataRepresentation.count)B saved for reload")
    } catch {
        report("cryptokit-se-blob", expected: .allOk, actual: .createFails, detail: "\(error)")
    }

    do {
        let data = try JSONSerialization.data(withJSONObject: state, options: [.sortedKeys])
        try data.write(to: URL(fileURLWithPath: statePath))
    } catch {
        print("FATAL: cannot write state: \(error)")
        return 1
    }
    print("== create done: \(mismatches) unexpected")
    return mismatches == 0 ? 0 : 1
}

func modeReload(statePath: String, variant: String) -> Int32 {
    guard let data = FileManager.default.contents(atPath: statePath),
          let state = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]]
    else {
        print("FATAL: cannot read state \(statePath)")
        return 1
    }
    for entry in state {
        let name = entry["case"] as! String
        if name == "cryptokit-se-blob" {
            print("== reload cryptokit-se-blob")
            let blobPath = entry["blob"] as! String
            do {
                let blob = try Data(contentsOf: URL(fileURLWithPath: blobPath))
                let k = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob, authenticationContext: noPromptContext())
                let samePub = hex(k.publicKey.x963Representation) == (entry["pub"] as! String)
                let sig = try k.signature(for: digest)
                let ok = k.publicKey.isValidSignature(sig, for: digest) && samePub
                report("reload-cryptokit-se-blob", expected: .allOk, actual: ok ? .allOk : .verifyFails,
                       detail: "blob reloaded in a second process; same public key=\(samePub)")
            } catch {
                report("reload-cryptokit-se-blob", expected: .allOk, actual: .createFails, detail: "\(error)")
            }
            do {
                try FileManager.default.removeItem(atPath: blobPath)
                print("  blob file removed")
            } catch {
                print("  CHECK FAILED: blob removal: \(error)")
                mismatches += 1
            }
            continue
        }
        let tag = entry["tag"] as! String
        let dp = entry["dp"] as! Bool
        print("== reload \(name) tag=\(tag)")
        var q: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Data(tag.utf8),
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecReturnRef as String: true,
            kSecUseAuthenticationContext as String: noPromptContext(),
        ]
        if dp { q[kSecUseDataProtectionKeychain as String] = true }
        var out: CFTypeRef?
        let s = SecItemCopyMatching(q as CFDictionary, &out)
        if s != errSecSuccess || out == nil {
            report("reload-\(name)", expected: .allOk, actual: .createFails, detail: "find by tag: \(osstatus(s))")
        } else {
            let key = out as! SecKey
            let (outcome, detail, pub) = signAndVerify(key)
            let same = pub.map(hex) == (entry["pub"] as? String)
            check(same, "found key has the public key recorded at creation")
            report("reload-\(name)", expected: .allOk, actual: outcome, detail: detail)
        }
        print("  " + deleteByTag(tag, dp: dp))
        var q2: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Data(tag.utf8),
        ]
        if dp { q2[kSecUseDataProtectionKeychain as String] = true }
        let s2 = SecItemCopyMatching(q2 as CFDictionary, nil)
        check(s2 == errSecItemNotFound, "after delete, query by tag gives \(osstatus(s2))")
    }
    print("== reload done: \(mismatches) unexpected")
    return mismatches == 0 ? 0 : 1
}

/// Every key (both keychains) whose tag or label starts with the prefix.
func prefixed() -> [(tag: String, dp: Bool)] {
    var found: [(String, Bool)] = []
    for dp in [false, true] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnAttributes as String: true,
        ]
        if dp { q[kSecUseDataProtectionKeychain as String] = true }
        var out: CFTypeRef?
        let s = SecItemCopyMatching(q as CFDictionary, &out)
        print("  list \(dp ? "dp" : "legacy") keychain: \(osstatus(s))")
        guard s == errSecSuccess, let items = out as? [[String: Any]] else { continue }
        for it in items {
            let tag = (it[kSecAttrApplicationTag as String] as? Data).flatMap { String(data: $0, encoding: .utf8) } ?? ""
            let label = it[kSecAttrLabel as String] as? String ?? ""
            if tag.hasPrefix(prefix) || label.hasPrefix(prefix) {
                found.append((tag.isEmpty ? label : tag, dp))
            }
        }
    }
    return found
}

func modeSweep() -> Int32 {
    print("== sweep")
    for (tag, dp) in prefixed() {
        print("  deleting \(tag): " + deleteByTag(tag, dp: dp))
    }
    return modeList()
}

func modeList() -> Int32 {
    print("== list keys with prefix \(prefix)")
    let left = prefixed()
    for (tag, dp) in left { print("  REMAINING (\(dp ? "dp" : "legacy")): \(tag)") }
    print("  remaining count: \(left.count)")
    return left.isEmpty ? 0 : 1
}

// MARK: - main

// Never show a keychain dialog: fail instead.
let uiStatus = SecKeychainSetUserInteractionAllowed(false)
print("SecKeychainSetUserInteractionAllowed(false): \(osstatus(uiStatus))")

let args = CommandLine.arguments
guard args.count >= 2 else {
    print("usage: se-cli create|reload <statefile> <variant> | sweep | list")
    exit(2)
}
let rc: Int32
switch args[1] {
case "create" where args.count == 4: rc = modeCreate(statePath: args[2], variant: args[3])
case "reload" where args.count == 4: rc = modeReload(statePath: args[2], variant: args[3])
case "sweep": rc = modeSweep()
case "list": rc = modeList()
default:
    print("usage: se-cli create|reload <statefile> <variant> | sweep | list")
    rc = 2
}
if !rows.isEmpty {
    print("== summary")
    for r in rows { print(r) }
}
exit(rc)
