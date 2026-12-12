import CryptoKit
import Foundation
import Security
import UIKit

final class LicenseStore: ObservableObject {
    static let shared = LicenseStore()

    @Published var serverURL = ""
    @Published var activated = false
    @Published var licenseKey = ""
    @Published var token = ""
    @Published var dk = ""
    @Published var expiresAt: Date?
    @Published var activatedAt: Date?

    var isExpired: Bool {
        guard activated else { return false }
        guard let exp = expiresAt else { return false }
        return Date() > exp
    }

    var modeLabel: String { activated ? "OK" : "—" }

    private init() {
        serverURL = kcGet("hd.server") ?? ""
        licenseKey = kcGet("hd.key") ?? ""
        token = kcGet("hd.token") ?? ""
        dk = kcGet("hd.dk") ?? ""
        if !token.isEmpty && !licenseKey.isEmpty {
            activated = true
            if let s = kcGet("hd.exp"), let v = Double(s) { expiresAt = Date(timeIntervalSince1970: v) }
            if let s = kcGet("hd.at"), let v = Double(s) { activatedAt = Date(timeIntervalSince1970: v) }
        }
    }

    func saveServer() { kcSet(serverURL, "hd.server") }

    func doActivate(key: String, completion: @escaping (String?) -> Void) {
        let clean = key.uppercased().filter { $0.isLetter || $0.isNumber }
        var canon = clean
        if canon.hasPrefix("HOTD0G") { canon = String(canon.dropFirst(6)) }
        canon = canon
            .replacingOccurrences(of: "O", with: "0")
            .replacingOccurrences(of: "I", with: "1")
            .replacingOccurrences(of: "L", with: "1")
            .replacingOccurrences(of: "U", with: "V")
        guard canon.count == 16 else {
            completion("Invalid key (\(canon.count) chars)")
            return
        }
        let formatted = "HOTD0G-\(canon.prefix(8))-\(canon.suffix(8))"
        let base = resolveURL(serverURL)
        guard !base.isEmpty, let url = URL(string: base + "/api/activate") else {
            completion("Bad server URL")
            return
        }
        var rq = URLRequest(url: url)
        rq.httpMethod = "POST"
        rq.timeoutInterval = 20
        rq.addValue("application/json", forHTTPHeaderField: "Content-Type")
        let deviceID = UIDevice.current.identifierForVendor?.uuidString ?? "unknown"
        let bodyDict: [String: String] = ["key": formatted, "device": deviceID, "app": "1.0"]
        rq.httpBody = try? JSONSerialization.data(withJSONObject: bodyDict)

        URLSession.shared.dataTask(with: rq) { [weak self] data, resp, err in
            DispatchQueue.main.async {
                if let err = err {
                    completion("Network: \(err.localizedDescription)")
                    return
                }
                guard let data = data else {
                    completion("No data received")
                    return
                }
                guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                    let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
                    let raw = String(data: data, encoding: .utf8) ?? "?"
                    completion("Parse error (\(status)): \(raw.prefix(100))")
                    return
                }
                guard json["ok"] as? Bool == true else {
                    completion(json["error"] as? String ?? "Server rejected")
                    return
                }
                guard let tk = json["token"] as? String, !tk.isEmpty,
                      let dkVal = json["dk"] as? String, !dkVal.isEmpty else {
                    completion("Missing token or dk in response")
                    return
                }
                let expVal = json["exp"] as? Int ?? 0

                self?.licenseKey = formatted
                self?.token = tk
                self?.dk = dkVal
                self?.activated = true
                self?.activatedAt = Date()
                if expVal > 0 { self?.expiresAt = Date(timeIntervalSince1970: Double(expVal)) }

                self?.kcSet(formatted, "hd.key")
                self?.kcSet(tk, "hd.token")
                self?.kcSet(dkVal, "hd.dk")
                self?.kcSet("\(Int(Date().timeIntervalSince1970))", "hd.at")
                if expVal > 0 { self?.kcSet("\(expVal)", "hd.exp") }

                completion(nil)
            }
        }.resume()
    }

    func deactivate() {
        licenseKey = ""; token = ""; dk = ""; activated = false; activatedAt = nil; expiresAt = nil
        for k in ["hd.key","hd.token","hd.dk","hd.at","hd.exp"] { kcDel(k) }
    }

    static func payloadKey() -> Data? {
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

    // MARK: - URL

    func resolveURL(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.hasPrefix("hd:") {
            let payload = String(s.dropFirst(3))
            let b64 = payload.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            let r = b64.count % 4
            let padded = r == 0 ? b64 : b64 + String(repeating: "=", count: 4 - r)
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
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrAccount as String: key]
        SecItemDelete(q as CFDictionary)
        var add = q
        add[kSecValueData as String] = d
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        SecItemAdd(add as CFDictionary, nil)
    }

    private func kcGet(_ key: String) -> String? {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                 kSecAttrAccount as String: key,
                                 kSecReturnData as String: true,
                                 kSecMatchLimit as String: kSecMatchLimitOne]
        var ref: AnyObject?
        guard SecItemCopyMatching(q as CFDictionary, &ref) == errSecSuccess,
              let d = ref as? Data else { return nil }
        return String(data: d, encoding: .utf8)
    }

    private func kcDel(_ key: String) {
        SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrAccount as String: key] as CFDictionary)
    }
}
