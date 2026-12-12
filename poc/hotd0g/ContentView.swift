//
//  ContentView.swift
//  hotd0g
//
//  Created by Simon Münch on 7/24/26.
//

import SwiftUI
import UIKit

/// Captures the shim's logger block into an observable string for the UI.
final class Console: ObservableObject {
    @Published var output = ""

    func start() {
        hd_set_logger { [weak self] line in
            let text = line ?? ""
            DispatchQueue.main.async { self?.append(text) }
        }
    }

    func append(_ line: String) {
        output += line + "\n"
    }
}

struct ContentView: View {
    @StateObject private var console = Console()
    @ObservedObject private var license = LicenseManager.shared
    @State private var path = "/private/var/mobile/Media"
    @State private var connected = false

    var body: some View {
        HDNavigationStack {
            Form {
                Section("Target Path") {
                    TextField("Target", text: $path)
                        .disableAutocorrection(true)
                        .textInputAutocapitalization(.never)
                }

                Section("Connect") {
                    Button("Connect to VoiceShortcuts.xpc") { Task { await connect() } }
                }

                Section("Reach") {
                    // PhotosFileProvider traversal into the Containers tree — other apps' data.
                    Button("Reach app containers (other apps' data)") { reachContainers() }
                    // PhotosFileProvider traversal into the shared Media store.
                    Button("Reach via Photos (Media)") { reachPhotos() }
                        .disabled(path.isEmpty)
                    // LocalStorage fid=<inode> namespace (any path we can name an inode for).
                    Button("Reach via fid= (Library inode)") { reachFid() }
                        .disabled(path.isEmpty)
                }

                Section("File Browser") {
                    NavigationLink {
                        FileBrowserView(startPath: "/private/var/mobile/Containers/Data/Application")
                    } label: {
                        Label("App Containers", systemImage: "folder")
                    }
                    NavigationLink {
                        FileBrowserView(startPath: "/private/var/mobile/Media")
                    } label: {
                        Label("Media", systemImage: "photo.on.rectangle")
                    }
                    NavigationLink {
                        FileBrowserView(startPath: "/private/var/mobile/Library")
                    } label: {
                        Label("Library", systemImage: "books.vertical")
                    }
                    NavigationLink {
                        FileBrowserView(startPath: "/private/var/containers")
                    } label: {
                        Label("System Containers (var/containers)", systemImage: "shippingbox")
                    }
                    NavigationLink {
                        DiagnosticsView()
                    } label: {
                        Label("Grant diagnostics", systemImage: "stethoscope")
                    }
                    NavigationLink {
                        PathProbeView()
                    } label: {
                        Label("Path probe (beyond /private/var/mobile)", systemImage: "scope")
                    }
                }

                Section("License") {
                    NavigationLink {
                        ActivationView()
                    } label: {
                        Label(license.activated ? "Activated" : "Enter license key",
                              systemImage: license.activated ? "checkmark.seal.fill" : "key.fill")
                    }
                }

                Section("Identity") {
                    Button("Show app identity (unentitled)") { showIdentity() }
                }

                Section("Log") {
                    ScrollViewReader { proxy in
                        ScrollView {
                            Text(console.output)
                                .font(.system(.footnote, design: .monospaced))
                                .textSelection(.enabled)
                                .fixedSize(horizontal: false, vertical: true)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .id("bottom")
                        }
                        .frame(height: 280)
                        .onChange(of: console.output) { _ in
                            withAnimation { proxy.scrollTo("bottom", anchor: .bottom) }
                        }
                    }
                    Button("Clear") { console.output = "" }
                }
            }
            .navigationTitle("hotd0g")
            .navigationBarTitleDisplayMode(.inline)
            .onAppear {
                console.start()
                Task { @MainActor in await license.revalidate() }
            }
        }
    }

    // MARK: - actions

    @MainActor
    func connect() async {
        let r = await ShimRunner.run { asDict(hd_connect()) }
        connected = r.bool("ok")
        console.append("connect: ok=\(connected) control=\(r["control"] ?? "?")")
    }

    func reachPhotos() {
        Task { @MainActor in
            if !connected { await connect() }
            let grant = await ShimRunner.run { asDict(hd_photos_grant(path)) }
            await report(route: "photos", grant: grant, resolvedKey: "url")
        }
    }

    func reachFid() {
        Task { @MainActor in
            if !connected { await connect() }
            let grant = await ShimRunner.run { asDict(hd_fid_grant(path)) }
            await report(route: "fid=", grant: grant, resolvedKey: "resolved")
        }
    }

    func reachContainers() {
        Task { @MainActor in
            if !connected { await connect() }
            let grant = await ShimRunner.run {
                asDict(hd_photos_grant("/private/var/mobile/Containers/Data/Application"))
            }
            await report(route: "containers", grant: grant, resolvedKey: "url")
        }
    }

    func showIdentity() {
        Task { @MainActor in
            let r = await ShimRunner.run { asDict(hd_identity()) }
            console.append("identity: bundle=\(r["bundleID"] ?? "?") os=\(r["os"] ?? "?") build=\(r["build"] ?? "?") uid=\(r["uid"] ?? "?")")
        }
    }

    /// Prove the reach: resolve the path, then list it, read one file, and show the
    /// write capability via access(W_OK) / the issued token class — never a destructive write.
    @MainActor
    private func report(route: String, grant: [AnyHashable: Any], resolvedKey: String) async {
        let ok = grant.bool("ok")
        let resolved = grant.str(resolvedKey)
        let tokenClass = grant["tokenClass"] as? String ?? "none"
        console.append("[\(route)] ok=\(ok) resolved=\(resolved.isEmpty ? "?" : resolved) token=\(tokenClass)")
        guard ok, !resolved.isEmpty else {
            console.append("[\(route)] not reached: \(grant["error"] ?? grant["detail"] ?? "?")")
            return
        }

        // Write capability WITHOUT writing: access(W_OK) + the sandbox-extension token class.
        let (writable, entries) = await ShimRunner.run { () -> (Bool, [[AnyHashable: Any]]) in
            let w = asDict(hd_status(resolved)).bool("writable")
            let list = asDict(hd_list(resolved))["entries"] as? [[AnyHashable: Any]] ?? []
            return (w, list)
        }
        console.append("[\(route)] W_OK=\(writable) (token class '\(tokenClass)') — write capability proven, nothing written")
        console.append("[\(route)] listed \(entries.count) entries")
        for e in entries.prefix(8) {
            console.append("    \(e.bool("isDir") ? "d" : "-") \(e.str("name"))")
        }
        if let file = entries.first(where: { !$0.bool("isDir") }), !file.str("name").isEmpty {
            let name = file.str("name")
            let rd = await ShimRunner.run { asDict(hd_read(resolved + "/" + name, 0, 64)) }
            if rd.bool("ok"), let data = rd["data"] as? Data {
                console.append("[\(route)] read \(data.count) B from \(name): \(data.map { String(format: "%02x", $0) }.prefix(16).joined())")
            } else {
                console.append("[\(route)] read \(name) failed: errno=\(rd["errnoValue"] ?? "?")")
            }
        }
    }
}

/// Small helpers to read the shim's NSDictionary results without the repeated casting.
private func asDict(_ v: Any?) -> [AnyHashable: Any] { v as? [AnyHashable: Any] ?? [:] }

private extension Dictionary where Key == AnyHashable {
    func str(_ k: String) -> String { self[k] as? String ?? "" }
    func bool(_ k: String) -> Bool { self[k] as? Bool ?? false }
}

// MARK: - iOS 15 compatibility

/// `NavigationStack` is iOS 16. On 15 this is the same stack-style `NavigationView`,
/// which keeps `NavigationLink { destination }` and every toolbar placement working.
struct HDNavigationStack<Content: View>: View {
    private let content: Content

    init(@ViewBuilder content: () -> Content) {
        self.content = content()
    }

    var body: some View {
        if #available(iOS 16.0, *) {
            NavigationStack { content }
        } else {
            NavigationView { content }
                .navigationViewStyle(StackNavigationViewStyle())
        }
    }
}

/// `LabeledContent` is iOS 16; same label-left/value-right shape on 15. An explicit
/// colour on the value still wins over the secondary style applied here.
struct LabeledRow<Content: View>: View {
    private let title: String
    private let content: Content

    init(_ title: String, @ViewBuilder content: () -> Content) {
        self.title = title
        self.content = content()
    }

    init(_ title: String, value: String) where Content == Text {
        self.title = title
        self.content = Text(value)
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(title)
            Spacer(minLength: 8)
            content
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.trailing)
        }
    }
}

/// `ShareLink` is iOS 16; this is the activity sheet on 15 and the same sheet on 16+
/// so the call site does not branch.
struct HDShareButton<Content: View>: View {
    let url: URL
    private let content: Content
    @State private var showing = false

    init(url: URL, @ViewBuilder content: () -> Content) {
        self.url = url
        self.content = content()
    }

    var body: some View {
        Button { showing = true } label: { content }
            .sheet(isPresented: $showing) {
                ActivitySheet(items: [url])
            }
    }
}

private struct ActivitySheet: UIViewControllerRepresentable {
    let items: [Any]

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: items, applicationActivities: nil)
    }

    func updateUIViewController(_ vc: UIActivityViewController, context: Context) {}
}

extension View {
    /// `presentationDetents` is iOS 16; on 15 the sheet keeps its full height.
    @ViewBuilder
    func hdSheetDetents() -> some View {
        if #available(iOS 16.0, *) {
            self.presentationDetents([.height(200)])
        } else {
            self
        }
    }

    /// `scrollContentBackground` is iOS 16.
    @ViewBuilder
    func hdHideScrollBackground() -> some View {
        if #available(iOS 16.0, *) {
            self.scrollContentBackground(.hidden)
        } else {
            self
        }
    }
}
