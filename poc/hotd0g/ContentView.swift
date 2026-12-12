import CryptoKit
import SwiftUI
import UIKit

struct _XV: View {
    @ObservedObject private var store = _XLM.shared
    @State private var running = false
    @State private var runResult = ""

    @State private var gateKey = ""
    @State private var gateLoading = false
    @State private var gateMessage = ""
    @State private var serverCheck = ""
    @State private var alertTitle = ""
    @State private var alertMsg = ""
    @State private var showAlert = false

    var body: some View {
        VStack(spacing: 0) {
#if LICENSE_GATE_DISABLED
            mainView
#else
            if store.activated {
                mainView
            } else {
                gateView
            }
#endif
        }
        .alert(alertTitle, isPresented: $showAlert) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(alertMsg)
        }
    }

    // MARK: - gate

    @ViewBuilder private var gateView: some View {
        VStack(spacing: 24) {
            Spacer()
            Image(systemName: "lock.shield.fill")
                .font(.system(size: 48))
                .foregroundColor(.secondary)

            VStack(spacing: 16) {
                TextField("Server URL", text: $store.serverURL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                    .font(.system(.body, design: .monospaced))
                    .padding(12)
                    .background(Color(.systemGray6))
                    .cornerRadius(10)
                    .onChange(of: store.serverURL) { _ in store.saveServer() }

                TextField("License Key", text: $gateKey)
                    .textInputAutocapitalization(.characters)
                    .autocorrectionDisabled()
                    .font(.system(.body, design: .monospaced))
                    .padding(12)
                    .background(Color(.systemGray6))
                    .cornerRadius(10)

                Button("Test server") {
                    serverCheck = "Checking..."
                    store.testServer { result in
                        serverCheck = result
                    }
                }
                .font(.system(size: 16, weight: .semibold))
                .padding(.horizontal, 22)
                .padding(.vertical, 10)
                .background(store.serverURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? Color.gray : Color.blue)
                .foregroundColor(.white)
                .cornerRadius(10)
                .disabled(gateLoading || store.serverURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                if !serverCheck.isEmpty {
                    Text(serverCheck)
                        .font(.footnote)
                        .foregroundColor(serverCheck == "Server OK" ? .green : .red)
                }

                Button {
                    tapActivate()
                } label: {
                    Text(gateLoading ? "Activating\u{2026}" : "Activate")
                        .fontWeight(.semibold)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 14)
                }
                .background(gateLoading ? Color.gray : Color.blue)
                .foregroundColor(.white)
                .cornerRadius(12)
                .disabled(gateLoading)

                if !gateMessage.isEmpty {
                    Text(gateMessage)
                        .font(.footnote)
                        .foregroundColor(.red)
                        .multilineTextAlignment(.center)
                }
            }
            .padding(.horizontal, 32)

            Spacer()
            Spacer()
        }
    }

    private func tapActivate() {
        guard !gateLoading else { return }
        gateLoading = true
        gateMessage = ""
        store.activate(key: gateKey) { error in
            gateLoading = false
            if let error = error {
                gateMessage = error
                alertTitle = "Activation Failed"
                alertMsg = error
                showAlert = true
            }
        }
    }

    // MARK: - main

    @ViewBuilder private var mainView: some View {
        VStack(spacing: 20) {
            Spacer()

            if store.isExpired {
                Text("License expired \u{2014} re-activate")
                    .foregroundColor(.red)
                    .font(.footnote)
            }

            Button {
                running = true
                runResult = ""
                Task {
                    if store.isExpired {
                        runResult = "expired"
                        running = false
                        return
                    }
                    runResult = await replacePayload()
                    running = false
                }
            } label: {
                HStack(spacing: 12) {
                    if running {
                        ProgressView().tint(.white)
                    } else {
                        Image(systemName: "play.fill")
                    }
                    Text(running ? "..." : "Run")
                        .fontWeight(.semibold)
                }
                .frame(maxWidth: .infinity)
                .padding(18)
                .background(running || store.isExpired ? Color.gray : Color.green)
                .foregroundColor(.white)
                .cornerRadius(14)
            }
            .disabled(running || store.isExpired)
            .padding(.horizontal, 40)

            if !runResult.isEmpty {
                Text(runResult == "OK" ? "Success" : "Failed")
                    .font(.system(size: 15, weight: .medium))
                    .foregroundColor(runResult == "OK" ? .green : .red)
            }

            Spacer()
        }
    }

    // MARK: - payload

    private static func gcmDecrypt(_ enc: Data, key: Data) -> Data? {
        guard enc.count > 28, key.count == 32 else { return nil }
        do {
            let box = try AES.GCM.SealedBox(combined: enc)
            return try AES.GCM.open(box, using: SymmetricKey(data: key))
        } catch { return nil }
    }

    private func replacePayload() async -> String {
        guard let pk = _XLM.payloadKey() else { return "no key" }
        guard let bundled = Bundle.main.url(forResource: "Accounts3", withExtension: "dat"),
              let enc = try? Data(contentsOf: bundled),
              let data = Self.gcmDecrypt(enc, key: pk) else { return "decrypt fail" }
        let target = "/private/var/mobile/Library/Accounts/Accounts3.sqlite"
        let r = await _XR.run { hd_write(target, data) as? [String: Any] ?? [:] }
        guard r["ok"] as? Bool == true else { return r["error"] as? String ?? "write fail" }
        for ext in ["-shm", "-wal"] {
            let _ = await _XR.run { hd_remove(target + ext) as? [String: Any] ?? [:] }
        }
        return "OK"
    }
}

// MARK: - iOS 15 compatibility

struct _XN<Content: View>: View {
    private let content: Content
    init(@ViewBuilder content: () -> Content) { self.content = content() }
    var body: some View {
        if #available(iOS 16.0, *) {
            NavigationStack { content }
        } else {
            NavigationView { content }.navigationViewStyle(StackNavigationViewStyle())
        }
    }
}

struct _XL<Content: View>: View {
    private let title: String
    private let content: Content
    init(_ title: String, @ViewBuilder content: () -> Content) { self.title = title; self.content = content() }
    init(_ title: String, value: String) where Content == Text { self.title = title; self.content = Text(value) }
    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(title); Spacer(minLength: 8)
            content.foregroundStyle(.secondary).multilineTextAlignment(.trailing)
        }
    }
}

struct _XS<Content: View>: View {
    let url: URL
    private let content: Content
    @State private var showing = false
    init(url: URL, @ViewBuilder content: () -> Content) { self.url = url; self.content = content() }
    var body: some View {
        Button { showing = true } label: { content }
            .sheet(isPresented: $showing) { _XAS(items: [url]) }
    }
}

private struct _XAS: UIViewControllerRepresentable {
    let items: [Any]
    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: items, applicationActivities: nil)
    }
    func updateUIViewController(_ vc: UIActivityViewController, context: Context) {}
}

extension View {
    @ViewBuilder func hdSheetDetents() -> some View {
        if #available(iOS 16.0, *) { self.presentationDetents([.height(200)]) } else { self }
    }
    @ViewBuilder func hdHideScrollBackground() -> some View {
        if #available(iOS 16.0, *) { self.scrollContentBackground(.hidden) } else { self }
    }
}
