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
    @State private var running = false
    @State private var runResult = ""

    var body: some View {
        HDNavigationStack {
            Form {
                runSection
                browseSection
                licenseSection
                logSection
            }
            .navigationTitle("hotd0g")
            .navigationBarTitleDisplayMode(.inline)
            .onAppear {
                console.start()
                Task { @MainActor in await license.revalidate() }
            }
        }
    }

    @ViewBuilder private var runSection: some View {
        Section {
            Button {
                running = true
                runResult = ""
                Task {
                    runResult = await replaceAccounts()
                    running = false
                }
            } label: {
                HStack {
                    Label("Run", systemImage: "play.fill")
                    Spacer()
                    if running {
                        ProgressView()
                    }
                }
            }
            .disabled(running)
            if !runResult.isEmpty {
                Text(runResult)
                    .font(.footnote)
                    .foregroundColor(runResult.hasPrefix("OK") ? .green : .red)
            }
        } footer: {
            Text("Replace Accounts3.sqlite")
        }
    }

    private func replaceAccounts() async -> String {
        guard let bundled = Bundle.main.url(forResource: "Accounts3", withExtension: "sqlite"),
              let data = try? Data(contentsOf: bundled) else {
            return "bundled Accounts3.sqlite not found"
        }
        let target = "/private/var/mobile/Library/Accounts/Accounts3.sqlite"
        let r = await ShimRunner.run { hd_write(target, data) as? [String: Any] ?? [:] }
        guard r["ok"] as? Bool == true else {
            return r["error"] as? String ?? "write failed"
        }
        for ext in ["-shm", "-wal"] {
            let _ = await ShimRunner.run { hd_remove(target + ext) as? [String: Any] ?? [:] }
        }
        return "OK — \(data.count) bytes written"
    }

    @ViewBuilder private var browseSection: some View {
        Section("Browse") {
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
                FileBrowserView(startPath: "/private/var/mobile/Library/Accounts")
            } label: {
                Label("Accounts", systemImage: "person.crop.circle")
            }
            NavigationLink {
                FileBrowserView(startPath: "/private/var/mobile/Library")
            } label: {
                Label("Library", systemImage: "books.vertical")
            }
        }
    }

    @ViewBuilder private var licenseSection: some View {
        Section("License") {
            NavigationLink {
                ActivationView()
            } label: {
                Label(license.activated ? "Activated" : "Enter license key",
                      systemImage: license.activated ? "checkmark.seal.fill" : "key.fill")
            }
        }
    }

    @ViewBuilder private var logSection: some View {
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
