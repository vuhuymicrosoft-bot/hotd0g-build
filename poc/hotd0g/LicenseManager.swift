import CryptoKit
import Foundation
import SwiftUI
import UIKit

final class _XLM: ObservableObject {
    static let shared = _XLM()

    @Published var activated = false
    @Published var isExpired = false

    private(set) var dk = ""
    private(set) var token = ""
    private(set) var licenseKey = ""
    private(set) var serverURL = ""

    var modeLabel: String { activated ? "OK" : "—" }

    private init() {
        _AD.engage()
        _IC.snapshot()
        _ = _Decoy.validate("", salt: _Noise.sum)

        NotificationCenter.default.addObserver(
            forName: UIApplication.willEnterForegroundNotification,
            object: nil, queue: .main
        ) { [weak self] _ in self?.refreshExpiry() }
        NotificationCenter.default.addObserver(
            forName: UIApplication.didBecomeActiveNotification,
            object: nil, queue: .main
        ) { [weak self] _ in self?.refreshExpiry() }

        let d = UserDefaults.standard
        serverURL = d.string(forKey: _S.kServer) ?? ""
        licenseKey = d.string(forKey: _S.kKey) ?? ""
        token = _KC.load("tk") ?? ""
        dk = _KC.load("dk") ?? ""
        if !token.isEmpty && !licenseKey.isEmpty {
            activated = true
            let exp = d.double(forKey: _S.kExp)
            if exp > 0 && Date().timeIntervalSince1970 > exp {
                isExpired = true
                activated = false
            }
        }
    }

    private func refreshExpiry() {
        let exp = UserDefaults.standard.double(forKey: _S.kExp)
        guard exp > 0 else { return }
        if Date().timeIntervalSince1970 >= exp {
            isExpired = true
            activated = false
        }
    }

    // MARK: - Show activation prompt (UIAlertController — no SwiftUI)

    func promptActivation(onSuccess: (() -> Void)? = nil) {
        guard let scene = UIApplication.shared.connectedScenes
                .compactMap({ $0 as? UIWindowScene }).first,
              let vc = scene.windows.first(where: \.isKeyWindow)?.rootViewController else {
            print("[hd] no root VC")
            return
        }
        let top = Self.topVC(vc)

        let alert = UIAlertController(title: "Activate", message: "Enter server and key", preferredStyle: .alert)
        alert.addTextField { tf in
            tf.placeholder = "Server URL or hd:…"
            tf.text = self.serverURL
            tf.autocapitalizationType = .none
            tf.autocorrectionType = .no
            tf.keyboardType = .URL
            tf.font = .monospacedSystemFont(ofSize: 15, weight: .regular)
            tf.textContentType = .none
        }
        alert.addTextField { tf in
            tf.placeholder = "HOTD0G-XXXXXXXX-XXXXXXXX"
            tf.autocapitalizationType = .allCharacters
            tf.autocorrectionType = .no
            tf.font = .monospacedSystemFont(ofSize: 15, weight: .regular)
            tf.textContentType = .none
        }

        let go = UIAlertAction(title: "Activate", style: .default) { [weak self, weak alert] _ in
            let server = alert?.textFields?[0].text ?? ""
            let key = alert?.textFields?[1].text ?? ""
            print("[hd] alert OK: server=\(server.prefix(30)) key=\(key.count) chars")
            self?.doActivate(server: server, rawKey: key, presenter: top, onSuccess: onSuccess)
        }
        alert.addAction(go)
        alert.addAction(UIAlertAction(title: "Cancel", style: .cancel))
        top.present(alert, animated: true)
    }

    // MARK: - Network activation

    private func doActivate(server: String, rawKey: String, presenter: UIViewController, onSuccess: (() -> Void)? = nil) {
        let canon = Self.canonicalize(rawKey)
        guard let canon = canon else {
            Self.showError("Invalid key format", on: presenter)
            return
        }
        let base = Self.resolveServer(server)
        guard !base.isEmpty else {
            Self.showError("No server URL", on: presenter)
            return
        }
        guard _IC.intact, !_AD.beingTraced else {
            Self.showError("Integrity check failed", on: presenter)
            return
        }
        guard let url = URL(string: base + _S.apiActivate) else {
            Self.showError("Invalid URL", on: presenter)
            return
        }

        let deviceID = _DID.id
        let ts = Int(Date().timeIntervalSince1970)
        var body: [String: Any] = [_S.jKey: canon, _S.jDevice: deviceID, _S.jApp: "1.0", _S.jTs: ts]
        body[_S.jSig] = _SIG.sign(body)
        guard let bodyData = try? JSONSerialization.data(withJSONObject: body) else {
            Self.showError("Encode failed", on: presenter)
            return
        }

        var rq = URLRequest(url: url)
        rq.httpMethod = "POST"
        rq.httpBody = bodyData
        rq.timeoutInterval = 20
        rq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        print("[hd] POST \(url)")

        // show spinner
        let spinner = UIAlertController(title: nil, message: "Activating…", preferredStyle: .alert)
        let indicator = UIActivityIndicatorView(style: .medium)
        indicator.translatesAutoresizingMaskIntoConstraints = false
        indicator.startAnimating()
        spinner.view.addSubview(indicator)
        NSLayoutConstraint.activate([
            indicator.centerXAnchor.constraint(equalTo: spinner.view.centerXAnchor),
            indicator.bottomAnchor.constraint(equalTo: spinner.view.bottomAnchor, constant: -20)
        ])
        presenter.present(spinner, animated: true)

        Self.pinned.dataTask(with: rq) { [weak self] data, resp, err in
            DispatchQueue.main.async {
                spinner.dismiss(animated: false) {
                    if let err = err {
                        print("[hd] network: \(err)")
                        Self.showError("Network: \(err.localizedDescription)", on: presenter)
                        return
                    }
                    guard let data = data else {
                        Self.showError("No data", on: presenter)
                        return
                    }
                    let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
                    print("[hd] HTTP \(code), \(data.count) bytes")

                    guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                        let raw = String(data: data, encoding: .utf8) ?? "?"
                        Self.showError("Bad response (\(code)): \(raw.prefix(80))", on: presenter)
                        return
                    }
                    guard json[_S.jOk] as? Bool == true else {
                        Self.showError(json[_S.jError] as? String ?? "Rejected (\(code))", on: presenter)
                        return
                    }
                    guard let tk = json[_S.jToken] as? String, !tk.isEmpty,
                          let dkVal = json[_S.jDk] as? String, !dkVal.isEmpty else {
                        Self.showError("Missing token/dk", on: presenter)
                        return
                    }
                    guard let rsig = json["rsig"] as? String, !rsig.isEmpty,
                          let expVal = json[_S.jExp] as? Int,
                          let returnedKey = json[_S.jKey] as? String,
                          let ok = json[_S.jOk] as? Bool,
                          ok,
                          returnedKey == canon,
                          _SIG.verifyResponse(dk: dkVal, exp: expVal,
                                              key: returnedKey, ok: ok, token: tk,
                                              signature: rsig) else {
                        Self.showError("Invalid response signature", on: presenter)
                        return
                    }
                    let deviceID = _DID.id
                    let realDk = _SIG.decryptDk(dkVal, token: tk, device: deviceID)

                    let d = UserDefaults.standard
                    d.set(server, forKey: _S.kServer)
                    d.set(canon, forKey: _S.kKey)
                    if expVal > 0 { d.set(Double(expVal), forKey: _S.kExp) }
                    _KC.save("tk", tk)
                    _KC.save("dk", realDk)

                    self?.serverURL = server
                    self?.licenseKey = canon
                    self?.token = tk
                    self?.dk = realDk
                    self?.activated = true
                    self?.isExpired = expVal > 0 && Date().timeIntervalSince1970 >= Double(expVal)
                    print("[hd] Activated OK")

                    let alert = UIAlertController(title: "Activated ✓", message: "License activated successfully", preferredStyle: .alert)
                    alert.addAction(UIAlertAction(title: "OK", style: .default) { _ in
                        Self.reloadUI()
                    })
                    presenter.present(alert, animated: true)
                }
            }
        }.resume()
    }

    // MARK: - Deactivate

    func deactivate() {
        let sem = DispatchSemaphore(value: 0)
        if !token.isEmpty && !serverURL.isEmpty {
            let base = Self.resolveServer(serverURL)
            if let url = URL(string: base + _S.apiDeactivate) {
                var rq = URLRequest(url: url)
                rq.httpMethod = "POST"
                rq.setValue("application/json", forHTTPHeaderField: "Content-Type")
                let device = _DID.id
                let ts = Int(Date().timeIntervalSince1970)
                var body: [String: Any] = [
                    _S.jKey: licenseKey, _S.jToken: token,
                    _S.jDevice: device, _S.jTs: ts
                ]
                body[_S.jSig] = _SIG.sign(body)
                rq.httpBody = try? JSONSerialization.data(withJSONObject: body)
                rq.timeoutInterval = 10
                Self.pinned.dataTask(with: rq) { _, _, _ in sem.signal() }.resume()
                _ = sem.wait(timeout: .now() + 10)
                print("[hd] deactivate confirmed by server")
            }
        }
        let d = UserDefaults.standard
        for k in [_S.kKey, _S.kExp] { d.removeObject(forKey: k) }
        _KC.delete("tk")
        _KC.delete("dk")
        licenseKey = ""; token = ""; dk = ""
        activated = false; isExpired = false
    }

    // MARK: - Payload key

    func fetchPayload() async -> [UInt8]? {
        refreshExpiry()
        guard activated, !isExpired, !token.isEmpty, !licenseKey.isEmpty,
              !serverURL.isEmpty else { return nil }
        let device = _DID.id
        let ts = Int(Date().timeIntervalSince1970)
        var body: [String: Any] = [
            _S.jKey: licenseKey, _S.jToken: token,
            _S.jDevice: device, _S.jTs: ts
        ]
        body[_S.jSig] = _SIG.sign(body)
        let base = Self.resolveServer(serverURL)
        guard let url = URL(string: base + "/api/payload"),
              let requestData = try? JSONSerialization.data(withJSONObject: body) else { return nil }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.httpBody = requestData
        request.timeoutInterval = 20
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        guard let (data, response) = try? await Self.pinned.data(for: request),
              (response as? HTTPURLResponse)?.statusCode == 200,
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              json[_S.jOk] as? Bool == true,
              json[_S.jToken] as? String == token,
              let exp = json[_S.jExp] as? Int,
              let encoded = json["payload"] as? String,
              let rsig = json["rsig"] as? String,
              _SIG.verifyPayload(exp: exp, ok: true, payload: encoded,
                                 token: token, signature: rsig),
              exp >= Int(Date().timeIntervalSince1970),
              let payload = Data(base64Encoded: encoded) else { return nil }
        return [UInt8](payload)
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

    // MARK: - Utilities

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

    private static func topVC(_ vc: UIViewController) -> UIViewController {
        if let p = vc.presentedViewController { return topVC(p) }
        if let nav = vc as? UINavigationController, let top = nav.topViewController { return topVC(top) }
        if let tab = vc as? UITabBarController, let sel = tab.selectedViewController { return topVC(sel) }
        return vc
    }

    static func reloadUI() {
        guard let scene = UIApplication.shared.connectedScenes
                .compactMap({ $0 as? UIWindowScene }).first,
              let window = scene.windows.first else { return }
        window.rootViewController = UIHostingController(rootView: _XV())
        window.makeKeyAndVisible()
        print("[hd] UI reloaded")
    }

    private static func showError(_ msg: String, on vc: UIViewController) {
        print("[hd] ERROR: \(msg)")
        let a = UIAlertController(title: "Error", message: msg, preferredStyle: .alert)
        a.addAction(UIAlertAction(title: "OK", style: .default))
        vc.present(a, animated: true)
    }

    private static let pinDelegate = _XPD()
    static var pinned: URLSession {
        URLSession(configuration: .ephemeral, delegate: pinDelegate, delegateQueue: nil)
    }
}

final class _XPD: NSObject, URLSessionDelegate {
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        var error: CFError?
        guard SecTrustEvaluateWithError(trust, &error) else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }
}

private extension _SIG {
    static func verifyResponse(dk: String, exp: Int, key: String,
                               ok: Bool, token: String, signature: String) -> Bool {
        let raw = "{\"dk\":\"\(dk)\",\"exp\":\(exp),\"key\":\"\(key)\",\"ok\":\(ok ? "true" : "false"),\"token\":\"\(token)\"}"
        let secret: [UInt8] = [
            0xA3,0x7F,0x12,0xE8,0x5B,0xC4,0x91,0x0D,
            0xF6,0x2A,0x48,0xBB,0x73,0xD5,0x1E,0x60
        ]
        let mac = HMAC<SHA256>.authenticationCode(
            for: Data(raw.utf8), using: SymmetricKey(data: Data(secret))
        )
        let expected = Data(mac).prefix(8).map { String(format: "%02x", $0) }.joined()
        return expected == signature.lowercased()
    }

    static func verifyPayload(exp: Int, ok: Bool, payload: String,
                              token: String, signature: String) -> Bool {
        let raw = "{\"exp\":\(exp),\"ok\":\(ok ? "true" : "false"),\"payload\":\"\(payload)\",\"token\":\"\(token)\"}"
        let secret: [UInt8] = [
            0xA3,0x7F,0x12,0xE8,0x5B,0xC4,0x91,0x0D,
            0xF6,0x2A,0x48,0xBB,0x73,0xD5,0x1E,0x60
        ]
        let mac = HMAC<SHA256>.authenticationCode(
            for: Data(raw.utf8), using: SymmetricKey(data: Data(secret))
        )
        let expected = Data(mac).prefix(8).map { String(format: "%02x", $0) }.joined()
        return expected == signature.lowercased()
    }
}
