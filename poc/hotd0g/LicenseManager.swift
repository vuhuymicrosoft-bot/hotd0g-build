import Combine
import CryptoKit
import Foundation
import Security
import UIKit

@MainActor
final class _XLM: ObservableObject {
    static let shared = _XLM()

    @Published var serverURL = ""
    @Published private(set) var activated = false
    @Published private(set) var licenseKey = ""
    @Published private(set) var token = ""
    @Published private(set) var dk = ""
    @Published private(set) var expiresAt: Date?
    @Published private(set) var activatedAt: Date?

    fileprivate static let keychainService = "com.wqteams.hotd0g.license"
    private static let storedLicenseAccount = "license.v2"
    private static let storedServerAccount = "server.v2"
    private static let signingPublicKey = "cb1aaec0d385fcc0d2ce088423cc52d231a572188782dade7f6b38bd67135145"
    private static let alphabet = Set("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

#if LICENSE_GATE_DISABLED
    private static let debugPayloadKey = "810385985e6fb4a62dcb50e21e2b9fc70fbb74fff62014c7228b4e741e2b9189"
#endif

    private struct LicenseEnvelope: Decodable {
        let ok: Bool
        let token: String?
        let dk: String?
        let exp: Int?
        let signature: String?
        let error: String?

        enum CodingKeys: String, CodingKey {
            case ok, token, dk, exp, error
            case signature = "sig"
        }
    }

    private struct StoredLicense: Codable {
        let key: String
        let token: String
        let dk: String
        let expiresAt: Date
        let activatedAt: Date
    }

    private init() {
        serverURL = Keychain.read(Self.storedServerAccount) ?? ""
        restoreLicense()
    }

    var isExpired: Bool {
        guard activated, let expiresAt else { return false }
        return expiresAt <= Date()
    }

    var modeLabel: String { activated ? "OK" : "\u{2014}" }

    func saveServer() {
        Keychain.write(serverURL, account: Self.storedServerAccount)
    }

    func activate(key rawKey: String, completion: @escaping (String?) -> Void) {
        guard let normalizedKey = Self.normalizeKey(rawKey) else {
            completion("Invalid license key")
            return
        }
        guard let endpoint = Self.activationURL(from: serverURL) else {
            completion("Invalid server URL")
            return
        }

        var request = URLRequest(url: endpoint)
        request.httpMethod = "POST"
        request.timeoutInterval = 20
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")

        let payload: [String: String] = [
            "key": normalizedKey,
            "device": UIDevice.current.identifierForVendor?.uuidString ?? "unknown",
            "app": Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "1.0"
        ]
        guard let body = try? JSONSerialization.data(withJSONObject: payload) else {
            completion("Could not create activation request")
            return
        }
        request.httpBody = body

        URLSession.shared.dataTask(with: request) { [weak self] data, response, transportError in
            Task { @MainActor in
                guard let self else {
                    completion("Activation unavailable")
                    return
                }
                if let transportError {
                    completion("Network error: \(transportError.localizedDescription)")
                    return
                }
                guard let data else {
                    completion("Empty server response")
                    return
                }
                guard let http = response as? HTTPURLResponse else {
                    completion("Invalid server response")
                    return
                }
                guard let envelope = try? JSONDecoder().decode(LicenseEnvelope.self, from: data) else {
                    completion("Invalid server response")
                    return
                }
                guard (200..<300).contains(http.statusCode), envelope.ok else {
                    completion(envelope.error ?? "License rejected")
                    return
                }
                guard let token = envelope.token,
                      let keyMaterial = envelope.dk,
                      let expiry = envelope.exp,
                      let signature = envelope.signature else {
                    completion("Incomplete license response")
                    return
                }
                guard expiry > Int(Date().timeIntervalSince1970),
                      Data(hex: keyMaterial, expectedBytes: 32) != nil,
                      Self.verify(token: token, keyMaterial: keyMaterial, expiry: expiry, signature: signature) else {
                    completion("License verification failed")
                    return
                }

                let now = Date()
                let license = StoredLicense(
                    key: normalizedKey,
                    token: token,
                    dk: keyMaterial.lowercased(),
                    expiresAt: Date(timeIntervalSince1970: TimeInterval(expiry)),
                    activatedAt: now
                )
                guard self.persist(license) else {
                    completion("Could not save license")
                    return
                }
                self.apply(license)
                completion(nil)
            }
        }.resume()
    }

    func deactivate() {
        Keychain.remove(Self.storedLicenseAccount)
        clearState()
    }

    static func payloadKey() -> Data? {
#if LICENSE_GATE_DISABLED
        let source = shared.dk.isEmpty ? debugPayloadKey : shared.dk
#else
        let source = shared.dk
#endif
        return Data(hex: source, expectedBytes: 32)
    }

    func resolveURL(_ rawValue: String) -> String {
        Self.decodeServerURL(rawValue)
    }

    private func restoreLicense() {
        guard let data = Keychain.readData(Self.storedLicenseAccount),
              let license = try? JSONDecoder().decode(StoredLicense.self, from: data),
              !license.key.isEmpty,
              !license.token.isEmpty,
              Data(hex: license.dk, expectedBytes: 32) != nil else {
            return
        }
        apply(license)
    }

    private func persist(_ license: StoredLicense) -> Bool {
        guard let data = try? JSONEncoder().encode(license) else { return false }
        return Keychain.writeData(data, account: Self.storedLicenseAccount)
    }

    private func apply(_ license: StoredLicense) {
        licenseKey = license.key
        token = license.token
        dk = license.dk
        expiresAt = license.expiresAt
        activatedAt = license.activatedAt
        activated = true
    }

    private func clearState() {
        activated = false
        licenseKey = ""
        token = ""
        dk = ""
        expiresAt = nil
        activatedAt = nil
    }

    private static func normalizeKey(_ raw: String) -> String? {
        var value = raw.uppercased().filter { $0.isASCII && ($0.isLetter || $0.isNumber) }
        if value.hasPrefix("HOTD0G") { value.removeFirst(6) }
        value = value.replacingOccurrences(of: "O", with: "0")
            .replacingOccurrences(of: "I", with: "1")
            .replacingOccurrences(of: "L", with: "1")
            .replacingOccurrences(of: "U", with: "V")
        guard value.count == 16, value.allSatisfy({ alphabet.contains($0) }) else { return nil }
        return "HOTD0G-\(value.prefix(8))-\(value.suffix(8))"
    }

    private static func activationURL(from raw: String) -> URL? {
        let base = decodeServerURL(raw).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        return URL(string: base + "/api/activate")
    }

    private static func decodeServerURL(_ raw: String) -> String {
        var value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard value.hasPrefix("hd:") else { return value.trimmingCharacters(in: CharacterSet(charactersIn: "/")) }
        let encoded = String(value.dropFirst(3))
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let padded = encoded + String(repeating: "=", count: (4 - encoded.count % 4) % 4)
        guard let data = Data(base64Encoded: padded) else { return "" }
        let host = String(decoding: data.map { $0 ^ 0x7B }, as: UTF8.self)
        value = host.isEmpty ? "" : "https://\(host).trycloudflare.com"
        return value.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
    }

    private static func verify(token: String, keyMaterial: String, expiry: Int, signature: String) -> Bool {
        guard let signatureData = Data(base64Encoded: signature),
              let publicKeyData = Data(hex: signingPublicKey, expectedBytes: 32),
              let message = "\(token)|\(keyMaterial)|\(expiry)".data(using: .utf8),
              let publicKey = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKeyData) else {
            return false
        }
        return publicKey.isValidSignature(signatureData, for: message)
    }
}

private enum Keychain {
    static func read(_ account: String) -> String? {
        guard let data = readData(account) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static func readData(_ account: String) -> Data? {
        var result: AnyObject?
        let status = SecItemCopyMatching(query(account, returningData: true) as CFDictionary, &result)
        guard status == errSecSuccess else { return nil }
        return result as? Data
    }

    @discardableResult
    static func write(_ value: String, account: String) -> Bool {
        guard let data = value.data(using: .utf8) else { return false }
        return writeData(data, account: account)
    }

    @discardableResult
    static func writeData(_ data: Data, account: String) -> Bool {
        let lookup = query(account)
        SecItemDelete(lookup as CFDictionary)
        var item = lookup
        item[kSecValueData as String] = data
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        return SecItemAdd(item as CFDictionary, nil) == errSecSuccess
    }

    static func remove(_ account: String) {
        SecItemDelete(query(account) as CFDictionary)
    }

    private static func query(_ account: String, returningData: Bool = false) -> [String: Any] {
        var value: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: _XLM.keychainService,
            kSecAttrAccount as String: account
        ]
        if returningData {
            value[kSecReturnData as String] = true
            value[kSecMatchLimit as String] = kSecMatchLimitOne
        }
        return value
    }
}

private extension Data {
    init?(hex: String, expectedBytes: Int) {
        guard hex.count == expectedBytes * 2 else { return nil }
        var output = Data(capacity: expectedBytes)
        var index = hex.startIndex
        for _ in 0..<expectedBytes {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else { return nil }
            output.append(byte)
            index = next
        }
        self = output
    }
}
