import Combine
import CryptoKit
import Foundation
import os
import Security
import UIKit

final class _XLM: ObservableObject {
    static let shared = _XLM()

    @Published var serverURL = ""
    @Published private(set) var activated = false
    @Published private(set) var licenseKey = ""
    @Published private(set) var token = ""
    @Published private(set) var dk = ""
    @Published private(set) var expiresAt: Date?
    @Published private(set) var activatedAt: Date?

    fileprivate static let service = "com.wqteams.hotd0g.license"
    private static let licenseAccount = "license"
    private static let serverAccount = "server"
    private static let alphabet = Set("0123456789ABCDEFGHJKMNPQRSTVWXYZ")
    private static let log = Logger(subsystem: "com.wqteams.hotd0g", category: "license")

    private struct Response: Decodable {
        let ok: Bool
        let token: String?
        let dk: String?
        let exp: Int?
        let activatedAt: String?
        let error: String?

        enum CodingKeys: String, CodingKey {
            case ok, token, dk, exp, error
            case activatedAt = "activated_at"
        }
    }

    private struct Saved: Codable {
        let key: String
        let token: String
        let dk: String
        let expiresAt: Date
        let activatedAt: Date
    }

    private init() {
        serverURL = Keychain.text(for: Self.serverAccount) ?? ""
        if let data = Keychain.data(for: Self.licenseAccount),
           let saved = try? JSONDecoder().decode(Saved.self, from: data),
           Data(hex: saved.dk) != nil {
            apply(saved)
        }
    }

    var isExpired: Bool {
        guard activated, let exp = expiresAt else { return false }
        return exp <= Date()
    }

    var modeLabel: String { activated ? "OK" : "\u{2014}" }

    func saveServer() {
        Keychain.save(serverURL, for: Self.serverAccount)
    }

    func testServer(completion: @escaping (String) -> Void) {
        let base = resolveURL(serverURL)
        guard let url = URL(string: base + "/health"),
              url.scheme == "http" || url.scheme == "https" else {
            completion("Invalid server URL")
            return
        }
        Self.log.info("health request: \(url.absoluteString, privacy: .public)")
        print("[license] GET \(url.absoluteString)")
        URLSession.shared.dataTask(with: url) { data, response, error in
            DispatchQueue.main.async {
                if let error = error {
                    Self.log.error("health error: \(error.localizedDescription, privacy: .public)")
                    completion("Network error: \(error.localizedDescription)")
                    return
                }
                let status = (response as? HTTPURLResponse)?.statusCode ?? 0
                Self.log.info("health response: HTTP \(status)")
                print("[license] health HTTP \(status)")
                completion(status == 200 ? "Server OK" : "Server HTTP \(status)")
            }
        }.resume()
    }

    func activate(key rawKey: String, completion: @escaping (String?) -> Void) {
        guard let key = Self.normalize(rawKey) else {
            completion("Invalid license key")
            return
        }
        let base = resolveURL(serverURL)
        guard let url = URL(string: base + "/api/activate"),
              url.scheme == "http" || url.scheme == "https" else {
            completion("Enter a valid http or https server URL")
            return
        }

        Self.log.info("activate request: \(url.absoluteString, privacy: .public)")
        print("[license] POST \(url.absoluteString) key=\(key)")

        let requestBody: [String: String] = [
            "key": key,
            "device": UIDevice.current.identifierForVendor?.uuidString ?? UUID().uuidString,
            "app": "1.0"
        ]
        guard let body = try? JSONEncoder().encode(requestBody) else {
            completion("Could not create request")
            return
        }

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.timeoutInterval = 20
        request.httpBody = body
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")

        URLSession.shared.dataTask(with: request) { [weak self] data, response, error in
            DispatchQueue.main.async {
                if let error = error {
                    Self.log.error("activate network error: \(error.localizedDescription, privacy: .public)")
                    completion("Network error: \(error.localizedDescription)")
                    return
                }
                guard let data = data else {
                    Self.log.error("activate returned no data")
                    completion("Empty server response")
                    return
                }
                guard let reply = try? JSONDecoder().decode(Response.self, from: data) else {
                    Self.log.error("activate returned invalid JSON")
                    completion("Server returned invalid JSON")
                    return
                }
                let status = (response as? HTTPURLResponse)?.statusCode ?? 0
                Self.log.info("activate response: HTTP \(status) ok=\(reply.ok)")
                print("[license] response HTTP \(status) ok=\(reply.ok)")
                guard let http = response as? HTTPURLResponse,
                      (200..<300).contains(http.statusCode),
                      reply.ok else {
                    completion(reply.error ?? "License rejected")
                    return
                }
                guard let token = reply.token, !token.isEmpty,
                      let keyData = reply.dk, Data(hex: keyData) != nil else {
                    completion("Server did not return a usable license")
                    return
                }

                if let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                   let sig = json["sig"] as? String, !sig.isEmpty,
                   let pub = json["pub"] as? String, !pub.isEmpty {
                    let expVal = reply.exp ?? 0
                    let msg = Foundation.Data("\(token)|\(keyData)|\(expVal)".utf8)
                    guard let sigData = Foundation.Data(base64Encoded: sig),
                          let pubBytes = Foundation.Data(hex: pub),
                          pubBytes.count == 32,
                          let pubKey = try? Curve25519.Signing.PublicKey(rawRepresentation: pubBytes),
                          pubKey.isValidSignature(sigData, for: msg) else {
                        completion("Signature verification failed")
                        return
                    }
                }

                let now = Date()
                let expiry = reply.exp.map { Date(timeIntervalSince1970: TimeInterval($0)) }
                    ?? now.addingTimeInterval(7 * 24 * 60 * 60)
                let saved = Saved(
                    key: key,
                    token: token,
                    dk: keyData.lowercased(),
                    expiresAt: expiry,
                    activatedAt: now
                )
                guard let s = self, s.save(saved) else {
                    completion("Could not save license")
                    return
                }
                s.apply(saved)
                completion(nil)
            }
        }.resume()
    }

    func deactivate() {
        Keychain.remove(Self.licenseAccount)
        activated = false
        licenseKey = ""
        token = ""
        dk = ""
        expiresAt = nil
        activatedAt = nil
    }

    static func payloadKey() -> Data? {
        return Data(hex: shared.dk)
    }

    func resolveURL(_ value: String) -> String {
        var s = value.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.hasPrefix("hd:") {
            let payload = String(s.dropFirst(3))
            let b64 = payload.replacingOccurrences(of: "-", with: "+")
                .replacingOccurrences(of: "_", with: "/")
            let pad = b64.count % 4
            let padded = pad == 0 ? b64 : b64 + String(repeating: "=", count: 4 - pad)
            if let data = Foundation.Data(base64Encoded: padded) {
                let sub = String(data.map { Character(UnicodeScalar($0 ^ 0x7B)) })
                if !sub.isEmpty { s = "https://\(sub).trycloudflare.com" }
            }
        }
        while s.hasSuffix("/") { s.removeLast() }
        return s
    }

    private func save(_ saved: Saved) -> Bool {
        guard let data = try? JSONEncoder().encode(saved) else { return false }
        return Keychain.save(data, for: Self.licenseAccount)
    }

    private func apply(_ saved: Saved) {
        licenseKey = saved.key
        token = saved.token
        dk = saved.dk
        expiresAt = saved.expiresAt
        activatedAt = saved.activatedAt
        activated = true
    }

    private static func normalize(_ raw: String) -> String? {
        var value = raw.uppercased().filter { $0.isASCII && ($0.isLetter || $0.isNumber) }
        if value.hasPrefix("HOTD0G") { value.removeFirst(6) }
        value = value.replacingOccurrences(of: "O", with: "0")
            .replacingOccurrences(of: "I", with: "1")
            .replacingOccurrences(of: "L", with: "1")
            .replacingOccurrences(of: "U", with: "V")
        guard value.count == 16, value.allSatisfy({ alphabet.contains($0) }) else { return nil }
        return "HOTD0G-\(value.prefix(8))-\(value.suffix(8))"
    }
}

private enum Keychain {
    static func text(for account: String) -> String? {
        guard let data = data(for: account) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static func data(for account: String) -> Data? {
        var result: AnyObject?
        guard SecItemCopyMatching(query(account, returning: true) as CFDictionary, &result) == errSecSuccess else {
            return nil
        }
        return result as? Data
    }

    @discardableResult
    static func save(_ value: String, for account: String) -> Bool {
        guard let data = value.data(using: .utf8) else { return false }
        return save(data, for: account)
    }

    @discardableResult
    static func save(_ data: Data, for account: String) -> Bool {
        let item = query(account, returning: false)
        SecItemDelete(item as CFDictionary)
        var insert = item
        insert[kSecValueData as String] = data
        insert[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        return SecItemAdd(insert as CFDictionary, nil) == errSecSuccess
    }

    static func remove(_ account: String) {
        SecItemDelete(query(account, returning: false) as CFDictionary)
    }

    private static func query(_ account: String, returning: Bool) -> [String: Any] {
        var result: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: _XLM.service,
            kSecAttrAccount as String: account
        ]
        if returning {
            result[kSecReturnData as String] = true
            result[kSecMatchLimit as String] = kSecMatchLimitOne
        }
        return result
    }
}

extension Data {
    init?(hex: String) {
        guard hex.count == 64 else { return nil }
        var data = Data(capacity: 32)
        var index = hex.startIndex
        for _ in 0..<32 {
            let end = hex.index(index, offsetBy: 2)
            guard let value = UInt8(hex[index..<end], radix: 16) else { return nil }
            data.append(value)
            index = end
        }
        self = data
    }
}
