import Combine
import CryptoKit
import Foundation
import Security
import UIKit

final class _XM: ObservableObject {
    static let shared = _XM()

    @Published private(set) var key = ""
    @Published private(set) var token = ""
    @Published private(set) var dk = ""
    @Published private(set) var activated = false
    @Published private(set) var activatedAt: Date?
    @Published private(set) var expiresAt: Date?
    @Published private(set) var verifying = false
    @Published var server: String = "" {
        didSet { _kcSet(server, key: "hd.server") }
    }

    var isExpired: Bool {
        guard let exp = expiresAt else { return !activated }
        if Date() > exp { return true }
        if _clockRolledBack() { return true }
        return false
    }

    var modeLabel: String {
        activated ? (token.isEmpty ? "—" : "OK") : "—"
    }

    // MARK: - init

    private init() {
        server = _kcGet("hd.server") ?? ""
        if let stored = _kcGet("hd.key") {
            key = stored
            token = _kcGet("hd.token") ?? ""
            dk = _kcGet("hd.dk") ?? ""
            if !token.isEmpty {
                activated = true
                if let v = _kcGet("hd.activatedAt"), let t = Double(v) {
                    activatedAt = Date(timeIntervalSince1970: t)
                }
                if let v = _kcGet("hd.exp"), let t = Double(v) {
                    expiresAt = Date(timeIntervalSince1970: t)
                }
            }
        }
    }

    // MARK: - activate

    @MainActor
    func activate(_ input: String) async -> String? {
        let cleaned = input.uppercased().filter { $0.isLetter || $0.isNumber }
        var canon = cleaned
        if canon.hasPrefix("HOTD0G") { canon = String(canon.dropFirst(6)) }
        canon = canon.replacingOccurrences(of: "O", with: "0")
            .replacingOccurrences(of: "I", with: "1")
            .replacingOccurrences(of: "L", with: "1")
            .replacingOccurrences(of: "U", with: "V")
        guard canon.count == 16 else { return "Invalid key format" }

        let formatted = "HOTD0G-\(canon.prefix(8))-\(canon.suffix(8))"
        let base = _resolveServer(server)
        guard !base.isEmpty else { return "No server URL" }
        guard let url = URL(string: base + "/api/activate") else { return "Bad URL" }

        do {
            var rq = URLRequest(url: url)
            rq.httpMethod = "POST"
            rq.timeoutInterval = 15
            rq.setValue("application/json", forHTTPHeaderField: "Content-Type")
            let body: [String: String] = [
                "key": formatted,
                "device": Self._devID,
                "app": Self._appVer,
            ]
            rq.httpBody = try JSONSerialization.data(withJSONObject: body)
            let (data, resp) = try await URLSession.shared.data(for: rq)
            let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
            guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                return "Bad response (\(status))"
            }
            guard json["ok"] as? Bool == true else {
                return json["error"] as? String ?? "Failed (\(status))"
            }
            guard let tk = json["token"] as? String, !tk.isEmpty,
                  let dkv = json["dk"] as? String, !dkv.isEmpty else {
                return "Missing token/dk"
            }
            let expVal = json["exp"] as? Int ?? 0
            if let sig = json["sig"] as? String, let pub = json["pub"] as? String {
                guard _verifyEd25519(sig: sig, pub: pub, token: tk, dk: dkv, exp: expVal) else {
                    return "Signature verification failed"
                }
            }
            _store(key: formatted, token: tk, dk: dkv, exp: expVal)
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    // MARK: - revalidate

    @MainActor
    func revalidate() async {
        guard activated, !token.isEmpty, !verifying else { return }
        let base = _resolveServer(server)
        guard !base.isEmpty, let url = URL(string: base + "/api/validate") else { return }
        verifying = true
        defer { verifying = false }
        do {
            var rq = URLRequest(url: url)
            rq.httpMethod = "POST"
            rq.timeoutInterval = 15
            rq.setValue("application/json", forHTTPHeaderField: "Content-Type")
            let body: [String: String] = ["key": key, "token": token, "device": Self._devID]
            rq.httpBody = try JSONSerialization.data(withJSONObject: body)
            let (data, resp) = try await URLSession.shared.data(for: rq)
            let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
            if let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                if json["ok"] as? Bool != true, status == 403 || status == 404 {
                    _clear()
                } else {
                    _touchClock()
                }
            }
        } catch {}
    }

    // MARK: - deactivate

    @MainActor
    func deactivate() async {
        if activated, !token.isEmpty {
            let base = _resolveServer(server)
            if !base.isEmpty, let url = URL(string: base + "/api/deactivate") {
                var rq = URLRequest(url: url)
                rq.httpMethod = "POST"
                rq.timeoutInterval = 10
                rq.setValue("application/json", forHTTPHeaderField: "Content-Type")
                let body: [String: String] = ["key": key, "token": token]
                rq.httpBody = try? JSONSerialization.data(withJSONObject: body)
                _ = try? await URLSession.shared.data(for: rq)
            }
        }
        _clear()
    }

    // MARK: - ping

    @MainActor
    func ping() async -> String {
        let base = _resolveServer(server)
        guard !base.isEmpty, let url = URL(string: base + "/health") else { return "—" }
        do {
            var rq = URLRequest(url: url)
            rq.timeoutInterval = 10
            let (data, resp) = try await URLSession.shared.data(for: rq)
            let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
            if status == 200,
               let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               json["ok"] as? Bool == true { return "OK" }
            return "\(status)"
        } catch { return error.localizedDescription }
    }

    // MARK: - payload key

    static func _payloadKey() -> Data? {
        let dkv = shared.dk
        guard dkv.count == 64 else { return nil }
        var out = [UInt8]()
        var i = dkv.startIndex
        while i < dkv.endIndex {
            guard let j = dkv.index(i, offsetBy: 2, limitedBy: dkv.endIndex),
                  let b = UInt8(dkv[i..<j], radix: 16) else { return nil }
            out.append(b)
            i = j
        }
        guard out.count == 32 else { return nil }
        return Data(out)
    }

    // MARK: - Ed25519

    private func _verifyEd25519(sig: String, pub: String, token: String, dk: String, exp: Int) -> Bool {
        guard let sigData = Data(base64Encoded: sig) else { return false }
        var pubBytes = [UInt8]()
        var i = pub.startIndex
        while i < pub.endIndex {
            guard let j = pub.index(i, offsetBy: 2, limitedBy: pub.endIndex),
                  let b = UInt8(pub[i..<j], radix: 16) else { return false }
            pubBytes.append(b)
            i = j
        }
        guard pubBytes.count == 32 else { return false }
        let msg = Data("\(token)|\(dk)|\(exp)".utf8)
        do {
            let pubKey = try Curve25519.Signing.PublicKey(rawRepresentation: Data(pubBytes))
            return pubKey.isValidSignature(sigData, for: msg)
        } catch { return false }
    }

    // MARK: - server URL

    private func _resolveServer(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if let decoded = Self._decLink(s) { s = decoded }
        while s.hasSuffix("/") { s.removeLast() }
        return s
    }

    static func _norm(_ raw: String) -> String {
        shared._resolveServer(raw)
    }

    // MARK: - hd: link

    static func _decLink(_ input: String) -> String? {
        guard input.hasPrefix("hd:") else { return nil }
        let payload = String(input.dropFirst(3))
        let b64 = payload
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let r = b64.count % 4
        let padded = r == 0 ? b64 : b64 + String(repeating: "=", count: 4 - r)
        guard let data = Data(base64Encoded: padded) else { return nil }
        let xorKey: UInt8 = 0x7B
        let sub = String(data.map { Character(UnicodeScalar($0 ^ xorKey)) })
        guard !sub.isEmpty else { return nil }
        return "https://\(sub).trycloudflare.com"
    }

    // MARK: - Keychain

    private func _kcSet(_ value: String, key: String) {
        let d = value.data(using: .utf8) ?? Data()
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                 kSecAttrAccount as String: key]
        SecItemDelete(q as CFDictionary)
        var add = q
        add[kSecValueData as String] = d
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        SecItemAdd(add as CFDictionary, nil)
    }

    private func _kcGet(_ key: String) -> String? {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                 kSecAttrAccount as String: key,
                                 kSecReturnData as String: true,
                                 kSecMatchLimit as String: kSecMatchLimitOne]
        var ref: AnyObject?
        guard SecItemCopyMatching(q as CFDictionary, &ref) == errSecSuccess,
              let d = ref as? Data else { return nil }
        return String(data: d, encoding: .utf8)
    }

    private func _kcDel(_ key: String) {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                 kSecAttrAccount as String: key]
        SecItemDelete(q as CFDictionary)
    }

    // MARK: - storage

    private func _store(key: String, token: String, dk: String, exp: Int) {
        self.key = key; self.token = token; self.dk = dk
        activated = true; activatedAt = Date()
        if exp > 0 { expiresAt = Date(timeIntervalSince1970: Double(exp)) }
        _kcSet(key, key: "hd.key")
        _kcSet(token, key: "hd.token")
        _kcSet("\(Int(activatedAt!.timeIntervalSince1970))", key: "hd.activatedAt")
        _kcSet(dk, key: "hd.dk")
        if exp > 0 { _kcSet("\(exp)", key: "hd.exp") }
        _touchClock()
    }

    private func _clear() {
        key = ""; token = ""; dk = ""; activated = false; activatedAt = nil; expiresAt = nil
        for k in ["hd.key", "hd.token", "hd.activatedAt", "hd.dk", "hd.exp", "hd.server", "hd.lst"] {
            _kcDel(k)
        }
    }

    // MARK: - clock

    private func _clockRolledBack() -> Bool {
        guard let lst = _kcGet("hd.lst"), let prev = Double(lst) else { return false }
        return Date().timeIntervalSince1970 < prev - 300
    }

    private func _touchClock() {
        _kcSet("\(Int(Date().timeIntervalSince1970))", key: "hd.lst")
    }

    // MARK: - device

    static var _devID: String {
        UIDevice.current.identifierForVendor?.uuidString ?? "0"
    }

    static var _appVer: String {
        let i = Bundle.main.infoDictionary
        return "\(i?["CFBundleShortVersionString"] as? String ?? "0") (\(i?["CFBundleVersion"] as? String ?? "0"))"
    }
}
