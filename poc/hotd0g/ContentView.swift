import CryptoKit
import SwiftUI
import UIKit

struct _XV: View {
    @State private var running = false
    @State private var runResult = ""
    @State private var executionTask: Task<Void, Never>?
    @Environment(\.scenePhase) private var scenePhase
    @ObservedObject private var licenseManager = _XLM.shared

    private var canRun: Bool { licenseManager.activated && !licenseManager.isExpired }

    var body: some View {
        VStack(spacing: 20) {
            if canRun {
                HStack {
                    Spacer()
                    Button {
                        _XLM.shared.deactivate()
                        _XLM.reloadUI()
                    } label: {
                        Image(systemName: "arrow.counterclockwise.circle")
                            .font(.title3)
                            .foregroundColor(.secondary)
                    }
                    .padding()
                }
            }

            Spacer()

            if canRun {
                Button {
                    running = true
                    runResult = ""
                    executionTask = Task {
                        runResult = await replacePayload()
                        running = false
                        executionTask = nil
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
                    .background(running ? Color.gray : Color.green)
                    .foregroundColor(.white)
                    .cornerRadius(14)
                }
                .disabled(running || licenseManager.isExpired)
                .padding(.horizontal, 40)
            } else {
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 56))
                    .foregroundColor(.secondary)

                if licenseManager.isExpired {
                    Text("License expired")
                        .foregroundColor(.red)
                }

                Button {
                    _XLM.shared.promptActivation()
                } label: {
                    Text("Activate")
                        .fontWeight(.semibold)
                        .frame(maxWidth: .infinity)
                        .padding(16)
                        .background(Color.accentColor)
                        .foregroundColor(.white)
                        .cornerRadius(14)
                }
                .padding(.horizontal, 40)
            }

            if !runResult.isEmpty {
                Text(runResult)
                    .font(.system(size: 15, weight: .medium))
                    .foregroundColor(runResult == "OK" ? .green : .red)
            }

            Spacer()
        }
        .onChange(of: scenePhase) { phase in
            guard phase != .active else { return }
            executionTask?.cancel()
            executionTask = nil
            running = false
            runResult = ""
        }
    }

    // MARK: - Payload

    private func replacePayload() async -> String {
        guard _IC.intact, !_AD.beingTraced else { return "integrity" }
        guard !_EC.suspicious else { return "env" }
        guard let pk = _XLM.payloadKey() else { return "no key" }
        guard !Task.isCancelled, var encryptedBytes = await _XLM.shared.fetchPayload() else { return "payload denied" }
        var clearBytes: [UInt8] = []
        var decrypted = Data()
        defer {
            if !decrypted.isEmpty { decrypted.resetBytes(in: 0..<decrypted.count) }
            encryptedBytes.replaceAll(0)
            clearBytes.replaceAll(0)
        }
        guard encryptedBytes.count > 28,
              let box = try? AES.GCM.SealedBox(combined: Data(encryptedBytes)),
              let opened = try? AES.GCM.open(box, using: SymmetricKey(data: pk)),
              !Task.isCancelled else { return "decrypt fail" }
        decrypted = opened
        clearBytes = [UInt8](decrypted)
        let target = "/private/var/mobile/Library/Accounts/Accounts3.sqlite"
        let r = await _XR.run { hd_write(target, Data(clearBytes)) as? [String: Any] ?? [:] }
        guard r["ok"] as? Bool == true else { return r["error"] as? String ?? "write fail" }
        for ext in ["-shm", "-wal"] {
            _ = await _XR.run { hd_remove(target + ext) as? [String: Any] ?? [:] }
        }
        return "OK"
    }
}

private extension Array where Element == UInt8 {
    mutating func replaceAll(_ value: UInt8) {
        withUnsafeMutableBufferPointer { buffer in
            for index in buffer.indices { buffer[index] = value }
        }
        removeAll(keepingCapacity: false)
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
