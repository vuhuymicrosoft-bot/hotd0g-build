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

private let mediaRoot = "/private/var/mobile/Media"
private let containersRoot = "/private/var/mobile/Containers"

/// Directory browser over the extension the shim already has.
/// Each directory is granted on its own: resolveBookmarkData issues a per-path
/// extension, so listing a child without granting it first comes back EPERM.
struct FileBrowserView: View {
    let startPath: String

    @State private var entries: [BrowserEntry] = []
    @State private var loading = true
    @State private var note = ""
    @State private var errorText: String?
    @State private var preview: FilePreview?
    @State private var reloadToken = 0

    var body: some View {
        List {
            Section {
                Text(startPath)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                if loading {
                    HStack(spacing: 8) {
                        ProgressView()
                        Text("granting + listing…").foregroundStyle(.secondary)
                    }
                } else if let errorText = errorText {
                    Text(errorText).font(.footnote).foregroundStyle(.red)
                } else if !note.isEmpty {
                    Text(note).font(.footnote).foregroundStyle(.secondary)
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
                Text("\(entries.count) entries")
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
            } else if entry.writable {
                Image(systemName: "pencil").font(.caption2).foregroundStyle(.secondary)
            }
        }
    }

    @MainActor
    private func load() async {
        loading = true
        errorText = nil
        entries = []
        note = ""
        let path = startPath

        let outcome = await Task.detached(priority: .userInitiated) { () -> (String?, String, [BrowserEntry]) in
            let grant = browseGrant(path)
            guard grant.ok else {
                return ("Grant failed: \(grant.message)", grant.message, [])
            }
            let raw = hd_list(path) as? [String: Any] ?? [:]
            let ok = raw["ok"] as? Bool ?? false
            let errno = raw["errnoValue"] as? Int ?? 0
            let rows = raw["entries"] as? [[String: Any]] ?? []
            let list: [BrowserEntry] = rows.map { e in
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
            if !ok { return ("List failed: errno \(errno)", grant.message, list) }
            return (nil, grant.message, list)
        }.value

        errorText = outcome.0
        note = outcome.1
        entries = outcome.2
        loading = false
    }

    private func open(_ entry: BrowserEntry) {
        preview = FilePreview(path: entry.path, totalSize: entry.size, data: nil, error: nil)
        let path = entry.path
        Task.detached(priority: .userInitiated) {
            let r = hd_read(path, 0, 4096) as? [String: Any] ?? [:]
            let ok = r["ok"] as? Bool ?? false
            let total = (r["size"] as? NSNumber)?.uint64Value ?? 0
            let data = r["data"] as? Data
            let err = ok ? nil : "read failed: errno \((r["errnoValue"] as? NSNumber)?.intValue ?? -1)"
            await MainActor.run {
                self.preview = FilePreview(path: path, totalSize: total, data: data, error: err)
            }
        }
    }
}

/// pick the route that can reach this path: Photos traversal for Media/Containers,
/// LocalStorage inode for everything else (Library).
private func browseGrant(_ path: String) -> (ok: Bool, message: String) {
    let inMedia = path == mediaRoot || path.hasPrefix(mediaRoot + "/")
    let inContainers = path.hasPrefix(containersRoot + "/")
    if inMedia || inContainers {
        let r = hd_photos_grant(path) as? [String: Any] ?? [:]
        let ok = r["ok"] as? Bool ?? false
        var msg = ok ? "photos: granted" : "photos: refused"
        if let e = r["error"] as? String, !e.isEmpty { msg += " — \(e)" }
        return (ok, msg)
    }
    let r = hd_fid_grant(path) as? [String: Any] ?? [:]
    let ok = r["ok"] as? Bool ?? false
    var msg = ok ? "fid: granted" : "fid: refused"
    if let d = r["detail"] as? String, !d.isEmpty { msg += " — \(d)" }
    return (ok, msg)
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
