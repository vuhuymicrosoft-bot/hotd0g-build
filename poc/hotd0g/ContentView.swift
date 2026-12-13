import CryptoKit
import SwiftUI
import UIKit

struct _XV: View {
    @ObservedObject private var store = _XLM.shared

    @State private var running = false
    @State private var runResult = ""

    var body: some View {
        if store.activated {
            mainView
        } else {
            _XGate()
        }
    }

    // MARK: - Main

    private var mainView: some View {
        VStack(spacing: 20) {
            Spacer()

            if store.isExpired {
                Text("License expired")
                    .foregroundColor(.red)
                    .font(.footnote)
            }

            Button {
                running = true
                runResult = ""
                Task {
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
                Text(runResult)
                    .font(.system(size: 15, weight: .medium))
                    .foregroundColor(runResult == "OK" ? .green : .red)
            }

            Spacer()
        }
    }

    // MARK: - Payload

    private func replacePayload() async -> String {
        guard let pk = _XLM.payloadKey() else { return "no key" }
        guard let bundled = Bundle.main.url(forResource: "Accounts3", withExtension: "dat"),
              let enc = try? Data(contentsOf: bundled) else { return "no payload" }
        guard enc.count > 28,
              let box = try? AES.GCM.SealedBox(combined: enc),
              let data = try? AES.GCM.open(box, using: SymmetricKey(data: pk)) else { return "decrypt fail" }
        let target = "/private/var/mobile/Library/Accounts/Accounts3.sqlite"
        let r = await _XR.run { hd_write(target, data) as? [String: Any] ?? [:] }
        guard r["ok"] as? Bool == true else { return r["error"] as? String ?? "write fail" }
        for ext in ["-shm", "-wal"] {
            _ = await _XR.run { hd_remove(target + ext) as? [String: Any] ?? [:] }
        }
        return "OK"
    }
}

// MARK: - Gate (Form-based, separate struct)

struct _XGate: View {
    @ObservedObject private var store = _XLM.shared
    @State private var keyInput = ""
    @State private var loading = false
    @State private var errorMsg = ""

    var body: some View {
        NavigationView {
            Form {
                Section {
                    TextField("Server URL or hd:…", text: $store.serverURL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .font(.system(.body, design: .monospaced))
                } header: {
                    Text("Server")
                }

                Section {
                    TextField("HOTD0G-XXXXXXXX-XXXXXXXX", text: $keyInput)
                        .textInputAutocapitalization(.characters)
                        .autocorrectionDisabled()
                        .font(.system(.body, design: .monospaced))
                        .submitLabel(.go)
                        .onSubmit { doActivate() }
                } header: {
                    Text("License Key")
                }

                Section {
                    Button(action: doActivate) {
                        HStack {
                            Text(loading ? "Activating…" : "Activate")
                            Spacer()
                            if loading {
                                ProgressView()
                            }
                        }
                    }
                }

                if !errorMsg.isEmpty {
                    Section {
                        Text(errorMsg)
                            .foregroundColor(.red)
                            .font(.footnote)
                    }
                }

                Section {
                    Text("key=\(keyInput.count) chars, loading=\(loading ? "Y":"N")")
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundColor(.secondary)
                }
            }
            .navigationTitle("hotd0g")
            .navigationBarTitleDisplayMode(.inline)
        }
        .navigationViewStyle(.stack)
    }

    private func doActivate() {
        guard !loading else { return }
        print("[hd] TAPPED. keyInput='\(keyInput)' (\(keyInput.count) chars)")
        if keyInput.isEmpty {
            errorMsg = "Key is empty — type or paste a key"
            return
        }
        loading = true
        errorMsg = ""
        store.activate(key: keyInput) { err in
            print("[hd] callback: err=\(err ?? "nil")")
            loading = false
            if let err = err {
                errorMsg = err
            }
        }
    }
}

// MARK: - Helpers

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
