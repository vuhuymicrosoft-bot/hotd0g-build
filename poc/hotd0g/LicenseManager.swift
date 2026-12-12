//
//  LicenseManager.swift
//  hotd0g
//
//  Activation keys, checked against the license server (see server/).
//
//  A key is  HOTD0G-<serial>-<mac>: eight Crockford base32 characters of
//  serial plus eight characters of an HMAC-SHA256 over it. The server issues
//  keys into its database; the app sends the key to POST /api/activate and
//  keeps the token it gets back.
//
//  If the server field is left empty the app falls back to offline validation
//  of the embedded HMAC (the same keys tools/keygen.py mints).
//

import Combine
import CryptoKit
import Foundation
import UIKit

final class LicenseManager: ObservableObject {
    static let shared = LicenseManager()

    /// A trycloudflare quick tunnel gets a new hostname on every restart, so
    /// this default goes stale; the field in the License screen overrides it.
    static let defaultServerURL = ""

    private static let storageKey = "hotd0g.license.key"
    private static let storageTokenKey = "hotd0g.license.token"
    private static let storageDateKey = "hotd0g.license.activatedAt"
    private static let storageServerKey = "hotd0g.license.server"

    private static let secret: SymmetricKey = {
        let enc: [UInt8] = [
            0x2d,0x2a,0x31,0x21,0x75,0x22,0x68,0x29,0x2c,0x26,
            0x20,0x2b,0x36,0x20,0x68,0x33,0x74,0x7f,0x73,0x21,
            0x74,0x23,0x75,0x26,0x77,0x23,0x71,0x24,0x7d,0x27,
            0x71,0x72,0x20,0x7c,0x27,0x76,0x21,0x70,0x24,0x72,
            0x26,0x7c,0x20,0x74,0x23,0x77,0x24,0x71,0x27,0x73
        ]
        let key: UInt8 = 0x45
        return SymmetricKey(data: Data(enc.map { $0 ^ key }))
    }()
    /// Crockford base32: no I, L, O, U.
    private static let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    @Published private(set) var key = ""
    @Published private(set) var token = ""
    @Published private(set) var activated = false
    @Published private(set) var activatedAt: Date?
    @Published private(set) var verifying = false
    /// Server base URL, e.g. https://random-words.trycloudflare.com
    @Published var server: String {
        didSet { UserDefaults.standard.set(server, forKey: Self.storageServerKey) }
    }

    private init() {
        let defaults = UserDefaults.standard
        server = defaults.string(forKey: Self.storageServerKey) ?? Self.defaultServerURL
        if let stored = defaults.string(forKey: Self.storageKey),
           let canonical = Self.canonical(stored) {
            key = Self.format(canonical)
            token = defaults.string(forKey: Self.storageTokenKey) ?? ""
            if !token.isEmpty || Self.isValid(canonical) {
                activated = true
                activatedAt = defaults.object(forKey: Self.storageDateKey) as? Date
            }
        }
    }

    var modeLabel: String {
        guard activated else { return "Not activated" }
        return token.isEmpty ? "Activated (offline key)" : "Activated (server)"
    }

    // MARK: - actions

    /// Returns `nil` on success, otherwise a user-facing reason.
    @MainActor
    func activate(_ input: String) async -> String? {
        guard let canonical = Self.canonical(input) else {
            return "That is not a complete key. Expected HOTD0G-XXXXXXXX-XXXXXXXX."
        }
        let formatted = Self.format(canonical)
        let base = Self.normalize(server)

        if base.isEmpty {
            guard Self.isValid(canonical) else { return "This key is not valid." }
            store(formatted: formatted, token: "", server: "")
            return nil
        }

        guard let url = URL(string: base + "/api/activate") else {
            return "The server address is not a valid URL."
        }
        do {
            let (reply, status) = try await Self.post(url, body: [
                "key": formatted,
                "device": Self.deviceID,
                "app": Self.appVersion,
            ])
            guard reply.ok, let token = reply.token, !token.isEmpty else {
                return reply.error ?? "The server refused the key (HTTP \(status))."
            }
            store(formatted: formatted, token: token, server: base)
            return nil
        } catch {
            return "Server unreachable: \(error.localizedDescription)"
        }
    }

    /// Silent check on launch: only a server-side refusal clears the activation.
    @MainActor
    func revalidate() async {
        guard activated, !token.isEmpty, !verifying else { return }
        let base = Self.normalize(server)
        guard !base.isEmpty, let url = URL(string: base + "/api/validate") else { return }
        verifying = true
        defer { verifying = false }
        do {
            let (reply, status) = try await Self.post(url, body: [
                "key": key,
                "token": token,
                "device": Self.deviceID,
            ])
            if !reply.ok, status == 403 || status == 404 {
                clearLocal()
            }
        } catch {
            // Network failure: keep the stored activation.
        }
    }

    @MainActor
    func deactivate() async {
        if activated, !token.isEmpty {
            let base = Self.normalize(server)
            if !base.isEmpty, let url = URL(string: base + "/api/deactivate") {
                _ = try? await Self.post(url, body: ["key": key, "token": token])
            }
        }
        clearLocal()
    }

    @MainActor
    func ping() async -> String {
        let base = Self.normalize(server)
        guard !base.isEmpty else { return "No server address set — offline mode." }
        guard let url = URL(string: base + "/health") else {
            return "The server address is not a valid URL."
        }
        do {
            var request = URLRequest(url: url)
            request.timeoutInterval = 10
            let (data, response) = try await URLSession.shared.data(for: request)
            let status = (response as? HTTPURLResponse)?.statusCode ?? 0
            if status == 200,
               let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               obj["ok"] as? Bool == true {
                return "Server reachable."
            }
            return "Server answered HTTP \(status)."
        } catch {
            return "Server unreachable: \(error.localizedDescription)"
        }
    }

    // MARK: - storage

    private func store(formatted: String, token: String, server base: String) {
        key = formatted
        self.token = token
        activated = true
        activatedAt = Date()
        server = base
        let defaults = UserDefaults.standard
        defaults.set(formatted, forKey: Self.storageKey)
        defaults.set(token, forKey: Self.storageTokenKey)
        defaults.set(activatedAt, forKey: Self.storageDateKey)
    }

    private func clearLocal() {
        key = ""
        token = ""
        activated = false
        activatedAt = nil
        let defaults = UserDefaults.standard
        defaults.removeObject(forKey: Self.storageKey)
        defaults.removeObject(forKey: Self.storageTokenKey)
        defaults.removeObject(forKey: Self.storageDateKey)
    }

    // MARK: - server

    private struct ServerReply: Decodable {
        let ok: Bool
        let token: String?
        let error: String?
        let activatedAt: String?
        let expiresAt: String?

        enum CodingKeys: String, CodingKey {
            case ok, token, error
            case activatedAt = "activated_at"
            case expiresAt = "expires_at"
        }
    }

    private static func post(_ url: URL, body: [String: String]) async throws -> (ServerReply, Int) {
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.timeoutInterval = 15
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("hotd0g-ios", forHTTPHeaderField: "User-Agent")
        request.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, response) = try await URLSession.shared.data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard let reply = try? JSONDecoder().decode(ServerReply.self, from: data) else {
            throw URLError(.cannotParseResponse)
        }
        return (reply, status)
    }

    static func normalize(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if let decoded = decodeLink(s) { s = decoded }
        while s.hasSuffix("/") { s.removeLast() }
        return s
    }

    // MARK: - link codec

    private static let _k: UInt8 = 0x7B
    private static let _pfx: [UInt8] = [0x13,0x1f,0x41]
    private static let _scheme: [UInt8] = [0x13,0x0f,0x0f,0x0b,0x08,0x41,0x54,0x54]
    private static let _host: [UInt8] = [
        0x0f,0x09,0x02,0x18,0x17,0x14,0x0e,0x1f,0x1d,0x17,
        0x1a,0x09,0x1e,0x55,0x18,0x14,0x16
    ]

    private static func _d(_ a: [UInt8]) -> String {
        String(a.map { Character(UnicodeScalar($0 ^ _k)) })
    }

    static func decodeLink(_ input: String) -> String? {
        let pfx = _d(_pfx)
        guard input.hasPrefix(pfx) else { return nil }
        let payload = String(input.dropFirst(pfx.count))
        let b64 = payload
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let r = b64.count % 4
        let padded = r == 0 ? b64 : b64 + String(repeating: "=", count: 4 - r)
        guard let data = Data(base64Encoded: padded) else { return nil }
        let sub = String(data.map { Character(UnicodeScalar($0 ^ _k)) })
        guard !sub.isEmpty else { return nil }
        return "\(_d(_scheme))\(sub).\(_d(_host))"
    }

    static var deviceID: String {
        UIDevice.current.identifierForVendor?.uuidString ?? "unknown-device"
    }

    static var appVersion: String {
        let info = Bundle.main.infoDictionary
        let version = info?["CFBundleShortVersionString"] as? String ?? "0"
        let build = info?["CFBundleVersion"] as? String ?? "0"
        return "\(version) (\(build))"
    }

    // MARK: - key format

    /// Normalises typed input (case, spaces, dashes, Crockford aliases) to the
    /// 16-character serial+mac form. `nil` when the input cannot be a key.
    static func canonical(_ input: String) -> String? {
        var s = input.uppercased().filter { $0.isLetter || $0.isNumber }
        // The literal prefix contains an O, which is not in the alphabet, so it
        // is stripped before alias mapping. A bare serial can never start with
        // it (serial characters are drawn from the alphabet, which has no O).
        if s.hasPrefix("HOTD0G") { s.removeFirst(6) }
        s = s.replacingOccurrences(of: "O", with: "0")
            .replacingOccurrences(of: "I", with: "1")
            .replacingOccurrences(of: "L", with: "1")
            .replacingOccurrences(of: "U", with: "V")
        guard s.count == 16, s.allSatisfy({ alphabet.contains($0) }) else { return nil }
        return s
    }

    static func format(_ canonical: String) -> String {
        "HOTD0G-\(canonical.prefix(8))-\(canonical.suffix(8))"
    }

    static func isValid(_ canonical: String) -> Bool {
        guard canonical.count == 16 else { return false }
        let serial = String(canonical.prefix(8))
        guard let expected = mac(serial: serial) else { return false }
        return expected == String(canonical.suffix(8))
    }

    /// Eight Crockford base32 characters carrying the first 40 bits of
    /// HMAC-SHA256 over `"hotd0g|" + serial`.
    static func mac(serial: String) -> String? {
        guard serial.count == 8 else { return nil }
        let pfx = [UInt8]([0x2d,0x2a,0x31,0x21,0x75,0x22,0x39].map { $0 ^ 0x45 })
        let code = HMAC<SHA256>.authenticationCode(
            for: Data(pfx + Array(serial.utf8)),
            using: secret)
        return base32(Array(code.prefix(5)), count: 8)
    }

    private static func base32(_ bytes: [UInt8], count: Int) -> String? {
        var bits = 0
        var value = 0
        var out = ""
        for byte in bytes {
            value = (value << 8) | Int(byte)
            bits += 8
            while bits >= 5 {
                bits -= 5
                out.append(alphabet[(value >> bits) & 31])
                if out.count == count { return out }
            }
        }
        return nil
    }
}
