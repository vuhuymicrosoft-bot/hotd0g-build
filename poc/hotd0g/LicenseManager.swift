import CryptoKit
import Foundation
import Security
import UIKit

final class _XLM: ObservableObject {
    static let shared = _XLM()

    @Published var serverURL = ""
    @Published var activated = false
    @Published var licenseKey = ""
    @Published var token = ""
    @Published var dk = ""
    @Published var expiresAt: Date?
    @Published var activatedAt: Date?

    private static let validChars = CharacterSet(charactersIn: "0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    // This key is part of the application trust anchor. The server must never
    // be allowed to choose the key used to verify its own license response.
    private static let signingPublicKeyHex =
        "cb1aaec0d385fcc0d2ce088423cc52d231a572188782dade7f6b38bd67135145"

#if LICENSE_GATE_DISABLED
    // Debug-only fallback for the bundled test payload. Release builds do not
    // compile this key and always require an activated license.
    private static let debugPayloadKeyHex =
        "810385985e6fb4a62dcb50e21e2b9fc70fbb74fff62014c7228b4e741e2b9189"
#endif

    var isExpired: Bool {
        guard activated, let exp = expiresAt else { return false }
        return Date() > exp
    }

    var modeLabel: String { activated ? "OK" : "\u{2014}" }

    private init() {
        serverURL = kcGet("hd.server") ?? ""
        licenseKey = kcGet("hd.key") ?? ""
        token = kcGet("hd.token") ?? ""
        dk = kcGet("hd.dk") ?? ""
        if !token.isEmpty && !licenseKey.isEmpty && !dk.isEmpty,
           let s = kcGet("hd.exp"),
           let v = Double(s),
           v > 0 {
            activated = true
            expiresAt = Date(timeIntervalSince1970: v)
            if let s = kcGet("hd.at"), let v = Double(s) { activatedAt = Date(timeIntervalSince1970: v) }
        }
    }

    func saveServer() { kcSet(serverURL, "hd.server") }

    // MARK: - Key canonicalization

    private func canonicalize(_ raw: String) -> (formatted: String, error: String?) {
        var canon = raw.uppercased().filter { $0.isLetter || $0.isNumber }
        if canon.hasPrefix("HOTD0G") { canon = String(canon.dropFirst(6)) }
        canon = canon.replacingOccurrences(of: "O", with: "0")
            .replacingOccurrences(of: "I", with: "1")
            .replacingOccurrences(of: "L", with: "1")
            .replacingOccurrences(of: "U", with: "V")
        guard canon.count == 16 else {
            return ("", "Invalid key (\(canon.count) chars)")
        }
        let scalars = canon.unicodeScalars
        for s in scalars {
            guard Self.validChars.contains(s) else {
                return ("", "Invalid character in key")
            }
        }
        let formatted = "HOTD0G-\(canon.prefix(8))-\(canon.suffix(8))"
        return (formatted, nil)
    }

    // MARK: - Activation

    func activate(key: String, completion: @escaping (String?) -> Void) {
        let (formatted, keyErr) = canonicalize(key)
        if let keyErr = keyErr { completion(keyErr); return }

        let base = resolveURL(serverURL)
        guard !base.isEmpty, let url = URL(string: base + "/api/activate") else {
            completion("Bad server URL"); return
        }

        var rq = URLRequest(url: url)
        rq.httpMethod = "POST"
        rq.timeoutInterval = 20
        rq.addValue("application/json", forHTTPHeaderField: "Content-Type")

        let deviceID = UIDevice.current.identifierForVendor?.uuidString ?? "unknown"
        let body: [String: String] = ["key": formatted, "device": deviceID, "app": "1.0"]
        rq.httpBody = try? JSONSerialization.data(withJSONObject: body)

        URLSession.shared.dataTask(with: rq) { [weak self] data, resp, err in
            DispatchQueue.main.async {
                if let err = err {
                    completion("Network: \(err.localizedDescription)"); return
                }
                guard let data = data else {
                    completion("No data"); return
                }
                guard let http = resp as? HTTPURLResponse,
                      (200..<300).contains(http.statusCode) else {
                    let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
                    completion("Server unavailable (\(status))"); return
                }
                guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                    let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
                    let raw = String(data: data, encoding: .utf8) ?? "?"
                    completion("Parse error (\(status)): \(raw.prefix(120))"); return
                }
                guard json["ok"] as? Bool == true else {
                    completion(json["error"] as? String ?? "Server rejected"); return
                }
                guard let tk = json["token"] as? String, !tk.isEmpty,
                      let dkVal = json["dk"] as? String, !dkVal.isEmpty else {
                    completion("Missing token/dk"); return
                }
                guard let expVal = json["exp"] as? Int, expVal > Int(Date().timeIntervalSince1970) else {
                    completion("License response is expired"); return
                }
                guard let sigB64 = json["sig"] as? String, !sigB64.isEmpty else {
                    completion("License response is unsigned"); return
                }

                let msg = "\(tk)|\(dkVal)|\(expVal)"
                if let verifyErr = self?.verifySig(
                    message: msg,
                    sigBase64: sigB64,
                    pubHex: Self.signingPublicKeyHex
                ) {
                    completion(verifyErr); return
                }

                self?.licenseKey = formatted
                self?.token = tk
                self?.dk = dkVal
                self?.activated = true
                self?.activatedAt = Date()
                self?.expiresAt = Date(timeIntervalSince1970: Double(expVal))

                self?.kcSet(formatted, "hd.key")
                self?.kcSet(tk, "hd.token")
                self?.kcSet(dkVal, "hd.dk")
                self?.kcSet("\(Int(Date().timeIntervalSince1970))", "hd.at")
                self?.kcSet("\(expVal)", "hd.exp")

                completion(nil)
            }
        }.resume()
    }

    func deactivate() {
        licenseKey = ""; token = ""; dk = ""
        activated = false; activatedAt = nil; expiresAt = nil
        for k in ["hd.key", "hd.token", "hd.dk", "hd.at", "hd.exp"] { kcDel(k) }
    }

    // MARK: - Payload key

    static func payloadKey() -> Data? {
        #if LICENSE_GATE_DISABLED
        let hex = shared.dk.isEmpty ? debugPayloadKeyHex : shared.dk
        #else
        let hex = shared.dk
        #endif
        guard hex.count == 64 else { return nil }
        var out = [UInt8]()
        var i = hex.startIndex
        while i < hex.endIndex {
            guard let j = hex.index(i, offsetBy: 2, limitedBy: hex.endIndex),
                  let b = UInt8(hex[i..<j], radix: 16) else { return nil }
            out.append(b)
            i = j
        }
        guard out.count == 32 else { return nil }
        return Data(out)
    }

    // MARK: - Ed25519

    private func verifySig(message: String, sigBase64: String, pubHex: String) -> String? {
        guard let msgData = message.data(using: .utf8) else { return "sig: bad message" }
        guard let sigData = Data(base64Encoded: sigBase64) else { return "sig: bad base64" }
        let pubBytes = Self.hexToBytes(pubHex)
        guard pubBytes.count == 32 else { return "sig: bad pubkey (\(pubBytes.count))" }
        do {
            let pubKey = try Curve25519.Signing.PublicKey(rawRepresentation: Data(pubBytes))
            guard pubKey.isValidSignature(sigData, for: msgData) else { return "sig: verification failed" }
            return nil
        } catch {
            return "sig: \(error.localizedDescription)"
        }
    }

    private static func hexToBytes(_ hex: String) -> [UInt8] {
        var out = [UInt8]()
        var i = hex.startIndex
        while i < hex.endIndex {
            guard let j = hex.index(i, offsetBy: 2, limitedBy: hex.endIndex),
                  let b = UInt8(hex[i..<j], radix: 16) else { return [] }
            out.append(b)
            i = j
        }
        return out
    }

    // MARK: - URL resolution

    func resolveURL(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.hasPrefix("hd:") {
            let payload = String(s.dropFirst(3))
            let b64 = payload.replacingOccurrences(of: "-", with: "+")
                .replacingOccurrences(of: "_", with: "/")
            let pad = b64.count % 4
            let padded = pad == 0 ? b64 : b64 + String(repeating: "=", count: 4 - pad)
            if let data = Data(base64Encoded: padded) {
                let sub = String(data.map { Character(UnicodeScalar($0 ^ 0x7B)) })
                if !sub.isEmpty { s = "https://\(sub).trycloudflare.com" }
            }
        }
        while s.hasSuffix("/") { s.removeLast() }
        return s
    }

    // MARK: - Keychain

    private func kcSet(_ value: String, _ key: String) {
        let d = value.data(using: .utf8) ?? Data()
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: key
        ]
        SecItemDelete(q as CFDictionary)
        var add = q
        add[kSecValueData as String] = d
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        SecItemAdd(add as CFDictionary, nil)
    }

    private func kcGet(_ key: String) -> String? {
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: key,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var ref: AnyObject?
        guard SecItemCopyMatching(q as CFDictionary, &ref) == errSecSuccess,
              let d = ref as? Data else { return nil }
        return String(data: d, encoding: .utf8)
    }

    private func kcDel(_ key: String) {
        SecItemDelete([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: key
        ] as CFDictionary)
    }
}
