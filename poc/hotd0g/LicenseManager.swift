import CryptoKit
import Foundation
import Security
import UIKit

final class _XLM: ObservableObject {
    static let shared = _XLM()

    @Published var serverURL: String {
        didSet { UserDefaults.standard.set(serverURL, forKey: "hd_server") }
    }
    @Published var activated = false
    @Published var keyDraft = ""
    @Published var licenseKey = ""
    @Published var token = ""
    @Published var dk = ""
    @Published var expiresAt: Date?

    var isExpired: Bool {
        guard activated, let exp = expiresAt else { return false }
        return Date() > exp
    }

    var modeLabel: String { activated ? "OK" : "—" }

    private init() {
        let d = UserDefaults.standard
        serverURL = d.string(forKey: "hd_server") ?? ""
        licenseKey = d.string(forKey: "hd_key") ?? ""
        token = d.string(forKey: "hd_token") ?? ""
        dk = d.string(forKey: "hd_dk") ?? ""
        if !token.isEmpty && !licenseKey.isEmpty {
            activated = true
            let exp = d.double(forKey: "hd_exp")
            if exp > 0 { expiresAt = Date(timeIntervalSince1970: exp) }
        }
    }

    func activate(key rawKey: String, completion: @escaping (String?) -> Void) {
        let finish: (String?) -> Void = { msg in
            if Thread.isMainThread {
                DispatchQueue.main.async { completion(msg) }
            } else {
                DispatchQueue.main.async { completion(msg) }
            }
        }

        let canon = Self.canonicalize(rawKey)
        guard let canon = canon else {
            print("[hd] canonicalize failed for input length \(rawKey.count)")
            finish("Invalid key format")
            return
        }

        let base = Self.resolveServer(serverURL)
        guard !base.isEmpty else {
            print("[hd] server URL empty")
            finish("No server URL")
            return
        }
        guard let url = URL(string: base + "/api/activate") else {
            print("[hd] bad URL: \(base)/api/activate")
            finish("Invalid URL: \(base)/api/activate")
            return
        }

        let deviceID = UIDevice.current.identifierForVendor?.uuidString ?? "unknown"
        let bodyDict: [String: Any] = ["key": canon, "device": deviceID, "app": "1.0"]
        guard let bodyData = try? JSONSerialization.data(withJSONObject: bodyDict) else {
            finish("Failed to encode request")
            return
        }

        var rq = URLRequest(url: url)
        rq.httpMethod = "POST"
        rq.httpBody = bodyData
        rq.timeoutInterval = 20
        rq.setValue("application/json", forHTTPHeaderField: "Content-Type")

        print("[hd] POST \(url)")

        let task = URLSession.shared.dataTask(with: rq) { [weak self] data, resp, err in
            DispatchQueue.main.async {
                if let err = err {
                    print("[hd] network error: \(err)")
                    finish("Network: \(err.localizedDescription)")
                    return
                }
                guard let data = data else {
                    finish("No response data")
                    return
                }
                let statusCode = (resp as? HTTPURLResponse)?.statusCode ?? 0
                print("[hd] HTTP \(statusCode), \(data.count) bytes")

                guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                    let raw = String(data: data, encoding: .utf8) ?? "?"
                    finish("Bad JSON (\(statusCode)): \(raw.prefix(80))")
                    return
                }
                guard json["ok"] as? Bool == true else {
                    finish(json["error"] as? String ?? "Rejected (\(statusCode))")
                    return
                }
                guard let tk = json["token"] as? String, !tk.isEmpty,
                      let dkVal = json["dk"] as? String, !dkVal.isEmpty else {
                    finish("Missing token/dk")
                    return
                }
                let expVal = json["exp"] as? Int ?? 0

                let d = UserDefaults.standard
                d.set(canon, forKey: "hd_key")
                d.set(tk, forKey: "hd_token")
                d.set(dkVal, forKey: "hd_dk")
                if expVal > 0 { d.set(Double(expVal), forKey: "hd_exp") }

                self?.licenseKey = canon
                self?.token = tk
                self?.dk = dkVal
                self?.activated = true
                if expVal > 0 { self?.expiresAt = Date(timeIntervalSince1970: Double(expVal)) }

                print("[hd] Activated OK")
                finish(nil)
            }
        }
        task.resume()
    }

    func deactivate() {
        let d = UserDefaults.standard
        for k in ["hd_key", "hd_token", "hd_dk", "hd_exp"] { d.removeObject(forKey: k) }
        licenseKey = ""; token = ""; dk = ""
        activated = false; expiresAt = nil
    }

    static func payloadKey() -> Data? {
        let hex = shared.dk
        guard hex.count == 64 else { return nil }
        var out = [UInt8]()
        var idx = hex.startIndex
        while idx < hex.endIndex {
            guard let end = hex.index(idx, offsetBy: 2, limitedBy: hex.endIndex),
                  let b = UInt8(hex[idx..<end], radix: 16) else { return nil }
            out.append(b)
            idx = end
        }
        guard out.count == 32 else { return nil }
        return Data(out)
    }

    static func resolveServer(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.hasPrefix("hd:") {
            let payload = String(s.dropFirst(3))
            let b64 = payload
                .replacingOccurrences(of: "-", with: "+")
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

    private static func canonicalize(_ raw: String) -> String? {
        var s = raw.uppercased().filter { $0.isLetter || $0.isNumber }
        if s.hasPrefix("HOTD0G") { s = String(s.dropFirst(6)) }
        s = s.replacingOccurrences(of: "O", with: "0")
            .replacingOccurrences(of: "I", with: "1")
            .replacingOccurrences(of: "L", with: "1")
            .replacingOccurrences(of: "U", with: "V")
        guard s.count == 16 else { return nil }
        return "HOTD0G-\(s.prefix(8))-\(s.suffix(8))"
    }
}
