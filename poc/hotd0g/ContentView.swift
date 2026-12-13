import CryptoKit
import SwiftUI
import UIKit

struct _XV: View {
    private let store = _XLM.shared

    @State private var activated = _XLM.shared.activated
    @State private var expired = _XLM.shared.isExpired
    @State private var running = false
    @State private var runResult = ""

    var body: some View {
        VStack(spacing: 20) {
            HStack {
                Spacer()
                Button {
                    store.deactivate()
                    activated = false
                    expired = false
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
                        store.promptActivation()
                    }
                } label: {
                    Image(systemName: "arrow.counterclockwise.circle")
                        .font(.title3)
                        .foregroundColor(.secondary)
                }
                .padding()
            }

            Spacer()

            if !activated {
                Text("Not activated")
                    .foregroundColor(.secondary)
                    .font(.footnote)
            }

            if expired {
                Text("License expired")
                    .foregroundColor(.red)
                    .font(.footnote)
            }

            Button {
                if !activated {
                    store.promptActivation()
                    return
                }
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
                        Image(systemName: activated ? "play.fill" : "lock.fill")
                    }
                    Text(running ? "..." : activated ? "Run" : "Activate")
                        .fontWeight(.semibold)
                }
                .frame(maxWidth: .infinity)
                .padding(18)
                .background(activated && !expired && !running ? Color.green : Color.accentColor)
                .foregroundColor(.white)
                .cornerRadius(14)
            }
            .disabled(running)
            .padding(.horizontal, 40)

            if !runResult.isEmpty {
                Text(runResult)
                    .font(.system(size: 15, weight: .medium))
                    .foregroundColor(runResult == "OK" ? .green : .red)
            }

            Spacer()
        }
        .onAppear {
            if !activated {
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
                    store.promptActivation()
                }
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: _XLM.activationNotification)) { _ in
            activated = store.activated
            expired = store.isExpired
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
