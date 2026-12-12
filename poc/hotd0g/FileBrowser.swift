import SwiftUI

/// One row of `hd_list`, flattened so the UI never touches NSDictionary again.
struct BrowserEntry: Identifiable, Hashable {
    let name: String
    let path: String
    let isDir: Bool
    let isLink: Bool
    let linkTarget: String
    let size: UInt64
    let readable: Bool
    let writable: Bool

    var id: String { path }
}

/// Snapshot of a small read for the preview sheet.
struct FilePreview: Identifiable {
    let id = UUID()
    let path: String
    let totalSize: UInt64
    let data: Data?
    let error: String?
}

/// What the resolveBookmarkData call handed back for this directory.
struct GrantInfo {
    let ok: Bool
    let route: String
    let detail: String
    let tokenClass: String
    let tokenBytes: Int
    let writable: Bool
}

private let mediaRoot = "/private/var/mobile/Media"
private let containersRoot = "/private/var/mobile/Containers"

/// Directory browser over the extension the shim already has.
/// Each directory is granted on its own: resolveBookmarkData issues a per-path
/// extension, so listing a child without granting it first comes back EPERM.
struct FileBrowserView: View {
    let startPath: String

    @State private var entries: [BrowserEntry] = []
    @State private var loading = true
    @State private var grant: GrantInfo?
    @State private var errorText: String?
    @State private var preview: FilePreview?
    @State private var reloadToken = 0
    @State private var totalEntries = 0

    var body: some View {
        List {
            Section("Grant") {
                Text(startPath)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                if loading {
                    HStack(spacing: 8) {
                        ProgressView()
                        Text("granting + listing…").foregroundStyle(.secondary)
                    }
                } else {
                    if let g = grant {
                        LabeledContent("Route", value: g.route)
                        LabeledContent("Token") {
                            Text(g.tokenClass)
                                .font(.system(.caption, design: .monospaced))
                                .foregroundStyle(g.tokenClass == "read-write" ? Color.green : Color.secondary)
                        }
                        LabeledContent("Writable") {
                            Text(g.writable ? "yes" : "no")
                                .font(.system(.caption, design: .monospaced))
                                .foregroundStyle(g.writable ? Color.green : Color.orange)
                        }
                        LabeledContent("Token bytes", value: "\(g.tokenBytes)")
                        if !g.detail.isEmpty {
                            Text(g.detail)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                    if let errorText = errorText {
                        Text(errorText).font(.footnote).foregroundStyle(.red)
                    }
                }
            }

            Section {
                if entries.isEmpty && !loading {
                    Text("Empty").foregroundStyle(.secondary)
                }
                ForEach(entries) { entry in
                    if entry.isDir {
                        NavigationLink {
                            FileBrowserView(startPath: entry.path)
                        } label: {
                            row(entry)
                        }
                    } else {
                        Button {
                            open(entry)
                        } label: {
                            row(entry)
                        }
                    }
                }
            } header: {
                Text(totalEntries > entries.count
                     ? "\(entries.count) of \(totalEntries) entries"
                     : "\(entries.count) entries")
            }
        }
        .navigationTitle((startPath as NSString).lastPathComponent)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button {
                    reloadToken += 1
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
            }
        }
        .task(id: reloadToken) {
            await load()
        }
        .sheet(item: $preview) { item in
            FilePreviewSheet(item: item)
        }
    }

    @ViewBuilder
    private func row(_ entry: BrowserEntry) -> some View {
        HStack(spacing: 10) {
            Image(systemName: entry.isDir ? "folder" : "doc")
                .foregroundStyle(entry.isDir ? Color.accentColor : Color.secondary)
            VStack(alignment: .leading, spacing: 2) {
                Text(entry.name)
                    .lineLimit(1)
                    .truncationMode(.middle)
                HStack(spacing: 6) {
                    if !entry.isDir {
                        Text(ByteCountFormatter.string(fromByteCount: Int64(entry.size), countStyle: .file))
                    }
                    if entry.isLink {
                        Text("→ \(entry.linkTarget)")
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }
                .font(.caption2)
                .foregroundStyle(.secondary)
            }
            Spacer(minLength: 4)
            if !entry.readable {
                Image(systemName: "lock").font(.caption).foregroundStyle(.secondary)
            } else {
                Text(entry.writable ? "RW" : "R")
                    .font(.system(.caption2, design: .monospaced).weight(.semibold))
                    .foregroundStyle(entry.writable ? Color.green : Color.orange)
            }
        }
    }

    @MainActor
    private func load() async {
        loading = true
        errorText = nil
        entries = []
        totalEntries = 0
        grant = nil
        let path = startPath

        // Grant + list run as one block on the shim queue: no other view can
        // touch the proxy or the extension handle between the two calls.
        let outcome = await ShimRunner.run { () -> (String?, GrantInfo, [BrowserEntry], Int) in
            let g = browseGrant(path)
            guard g.ok else {
                return ("Grant failed", g, [], 0)
            }
            let raw = hd_list(path) as? [String: Any] ?? [:]
            let ok = raw["ok"] as? Bool ?? false
            let errno = raw["errnoValue"] as? Int ?? 0
            let rows = raw["entries"] as? [[String: Any]] ?? []
            let all: [BrowserEntry] = rows.map { e in
                BrowserEntry(
                    name: e["name"] as? String ?? "?",
                    path: e["path"] as? String ?? "",
                    isDir: (e["isDir"] as? Bool ?? false) || (e["linkIsDir"] as? Bool ?? false),
                    isLink: e["isLink"] as? Bool ?? false,
                    linkTarget: e["linkTarget"] as? String ?? "",
                    size: (e["size"] as? NSNumber)?.uint64Value ?? 0,
                    readable: e["readable"] as? Bool ?? false,
                    writable: e["writable"] as? Bool ?? false
                )
            }
            // Very large directories (Media/DCIM, app containers) make SwiftUI
            // diff thousands of rows per frame; 3000 is enough to navigate.
            let shown = Array(all.prefix(3000))
            if !ok { return ("List failed: errno \(errno)", g, shown, all.count) }
            return (nil, g, shown, all.count)
        }

        errorText = outcome.0
        grant = outcome.1
        entries = outcome.2
        totalEntries = outcome.3
        loading = false
    }

    @MainActor
    private func open(_ entry: BrowserEntry) {
        preview = FilePreview(path: entry.path, totalSize: entry.size, data: nil, error: nil)
        let path = entry.path
        Task { @MainActor in
            let r = await ShimRunner.run { hd_read(path, 0, 4096) as? [String: Any] ?? [:] }
            let ok = r["ok"] as? Bool ?? false
            let total = (r["size"] as? NSNumber)?.uint64Value ?? 0
            let data = r["data"] as? Data
            let err = ok ? nil : "read failed: errno \((r["errnoValue"] as? NSNumber)?.intValue ?? -1)"
            self.preview = FilePreview(path: path, totalSize: total, data: data, error: err)
        }
    }
}

/// pick the route that can reach this path: Photos traversal for Media/Containers,
/// LocalStorage inode for everything else (Library).
private func browseGrant(_ path: String) -> GrantInfo {
    // A consumed extension is process-wide and never released, so a second grant
    // for the same path is pure loss — one XPC round trip, and for Library a
    // possible re-entry into the inode sweep. Only the writable flag is re-stat'd.
    if let cached = ShimCache.grants[path] {
        let st = hd_status(path) as? [String: Any] ?? [:]
        let writable = st["writable"] as? Bool ?? cached.writable
        return GrantInfo(ok: cached.ok, route: cached.route, detail: cached.detail,
                         tokenClass: cached.tokenClass, tokenBytes: cached.tokenBytes,
                         writable: writable)
    }

    let inMedia = path == mediaRoot || path.hasPrefix(mediaRoot + "/")
    let inContainers = path.hasPrefix(containersRoot + "/")
    let route: String
    let raw: [String: Any]
    if inMedia || inContainers {
        route = "PhotosFileProvider"
        raw = hd_photos_grant(path) as? [String: Any] ?? [:]
    } else {
        route = "LocalStorage fid"
        raw = hd_fid_grant(path) as? [String: Any] ?? [:]
    }
    let ok = raw["ok"] as? Bool ?? false
    let tokenClass = raw["tokenClass"] as? String ?? "none"
    let tokenBytes = (raw["tokenBytes"] as? NSNumber)?.intValue ?? 0
    var detail = (raw["error"] as? String) ?? (raw["detail"] as? String) ?? ""
    if detail.isEmpty,
       let openErr = (raw["afterOpenError"] as? NSNumber)?.intValue, openErr != 0 {
        detail = "open errno \(openErr)"
    }
    // The token's class names what was issued; the stat after consuming it says
    // what the process can actually do with the path right now.
    let st = hd_status(path) as? [String: Any] ?? [:]
    let writable = st["writable"] as? Bool ?? (raw["writable"] as? Bool ?? false)
    let info = GrantInfo(ok: ok, route: route, detail: detail,
                         tokenClass: tokenClass, tokenBytes: tokenBytes, writable: writable)
    if ok { ShimCache.grants[path] = info }
    return info
}

struct FilePreviewSheet: View {
    let item: FilePreview

    @Environment(\.dismiss) private var dismiss
    @State private var mode = 0

    var body: some View {
        NavigationStack {
            Group {
                if let error = item.error {
                    Text(error).foregroundStyle(.red).padding()
                } else if let data = item.data {
                    VStack(spacing: 0) {
                        Picker("View", selection: $mode) {
                            Text("Hex").tag(0)
                            Text("Text").tag(1)
                        }
                        .pickerStyle(.segmented)
                        .padding(.horizontal)
                        .padding(.vertical, 8)

                        ScrollView([.horizontal, .vertical]) {
                            Text(mode == 0 ? hexDump(data) : (String(data: data, encoding: .utf8) ?? "— binary —"))
                                .font(.system(.caption2, design: .monospaced))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(8)
                        }
                    }
                } else {
                    ProgressView().padding()
                }
            }
            .navigationTitle((item.path as NSString).lastPathComponent)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done") { dismiss() }
                }
                ToolbarItem(placement: .bottomBar) {
                    Text("\(ByteCountFormatter.string(fromByteCount: Int64(item.totalSize), countStyle: .file)) · \(item.path)")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }
        }
    }

    private func hexDump(_ data: Data) -> String {
        let bytes = [UInt8](data.prefix(2048))
        var out = ""
        var i = 0
        while i < bytes.count {
            let n = min(16, bytes.count - i)
            let hex = bytes[i..<(i + n)].map { String(format: "%02x", $0) }.joined(separator: " ")
            let asc = bytes[i..<(i + n)].map { b -> Character in
                (b >= 0x20 && b < 0x7f) ? Character(UnicodeScalar(b)) : "."
            }
            out += String(format: "%08x  ", i)
            out += hex.padding(toLength: 47, withPad: " ", startingAt: 0)
            out += "  " + String(asc) + "\n"
            i += n
        }
        return out
    }
}
