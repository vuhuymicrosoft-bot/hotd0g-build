import SwiftUI
import UniformTypeIdentifiers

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
    /// Filled in only under Containers/*/Application, where `name` is a UUID.
    var appName: String = ""
    var bundleId: String = ""

    var id: String { path }
    /// What the row shows: the app's name when we could resolve one.
    var displayName: String { appName.isEmpty ? name : appName }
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

/// Both app-container roots list UUIDs as their directory names, and the system
/// container root spells "containers" lowercase.
private func isApplicationDir(_ path: String) -> Bool {
    let lower = path.lowercased()
    return lower.hasSuffix("/containers/data/application")
        || lower.hasSuffix("/containers/bundle/application")
}

/// Rename / duplicate / new-folder all end in "name a new directory entry", so they
/// share one prompt sheet. `directory` is the parent that receives the entry.
private struct NamePrompt: Identifiable {
    enum Mode { case rename, duplicate, newFolder, newFile }
    let id = UUID()
    let mode: Mode
    let directory: String
    let original: String

    var title: String {
        switch mode {
        case .rename: return "Rename"
        case .duplicate: return "Duplicate"
        case .newFolder: return "New Folder"
        case .newFile: return "New File"
        }
    }
    var initialText: String {
        switch mode {
        case .rename: return original
        case .duplicate: return "\(original) copy"
        case .newFolder: return "untitled folder"
        case .newFile: return "untitled.txt"
        }
    }
}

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
    @State private var namePrompt: NamePrompt?
    @State private var deleteTarget: BrowserEntry?
    @State private var actionError: String?
    @State private var busy = false
    @State private var importing = false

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
                    Group {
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
                    .contextMenu { menu(for: entry) }
                    .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                        Button(role: .destructive) {
                            deleteTarget = entry
                        } label: {
                            Label("Delete", systemImage: "trash")
                        }
                        Button {
                            prompt(.rename, for: entry)
                        } label: {
                            Label("Rename", systemImage: "pencil")
                        }
                        .tint(.blue)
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
            ToolbarItemGroup(placement: .topBarTrailing) {
                Menu {
                    Button {
                        importing = true
                    } label: {
                        Label("Import from Files", systemImage: "square.and.arrow.down")
                    }
                    Button {
                        namePrompt = NamePrompt(mode: .newFolder, directory: startPath, original: "")
                    } label: {
                        Label("New Folder", systemImage: "folder.badge.plus")
                    }
                    Button {
                        namePrompt = NamePrompt(mode: .newFile, directory: startPath, original: "")
                    } label: {
                        Label("New File", systemImage: "doc.badge.plus")
                    }
                } label: {
                    Image(systemName: "ellipsis.circle")
                }
                Button {
                    reloadToken += 1
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
            }
        }
        .overlay {
            if busy {
                ProgressView()
                    .padding(20)
                    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
            }
        }
        .disabled(busy)
        .task(id: reloadToken) {
            await load()
        }
        .sheet(item: $preview) { item in
            FilePreviewSheet(item: item) { reloadToken += 1 }
        }
        .sheet(item: $namePrompt) { p in
            NamePromptSheet(prompt: p) { newName in commit(p, newName) }
        }
        .confirmationDialog("Delete \(deleteTarget?.name ?? "")?",
                            isPresented: Binding(get: { deleteTarget != nil },
                                                 set: { if !$0 { deleteTarget = nil } }),
                            titleVisibility: .visible,
                            presenting: deleteTarget) { entry in
            Button("Delete", role: .destructive) { performDelete(entry) }
        } message: { entry in
            Text(entry.isDir ? "The folder and everything inside it is removed."
                             : "The file is removed.")
        }
        .alert("Operation failed",
               isPresented: Binding(get: { actionError != nil },
                                    set: { if !$0 { actionError = nil } })) {
            Button("OK", role: .cancel) { actionError = nil }
        } message: {
            Text(actionError ?? "")
        }
        .fileImporter(isPresented: $importing,
                      allowedContentTypes: [.data],
                      allowsMultipleSelection: true) { result in
            importFiles(result)
        }
    }

    @ViewBuilder
    private func menu(for entry: BrowserEntry) -> some View {
        Button {
            prompt(.rename, for: entry)
        } label: {
            Label("Rename", systemImage: "pencil")
        }
        Button {
            prompt(.duplicate, for: entry)
        } label: {
            Label("Duplicate", systemImage: "doc.on.doc")
        }
        Button(role: .destructive) {
            deleteTarget = entry
        } label: {
            Label("Delete", systemImage: "trash")
        }
    }

    @ViewBuilder
    private func row(_ entry: BrowserEntry) -> some View {
        HStack(spacing: 10) {
            Image(systemName: entry.isDir ? "folder" : "doc")
                .foregroundStyle(entry.isDir ? Color.accentColor : Color.secondary)
            VStack(alignment: .leading, spacing: 2) {
                Text(entry.displayName)
                    .lineLimit(1)
                    .truncationMode(.middle)
                HStack(spacing: 6) {
                    if !entry.bundleId.isEmpty {
                        Text(entry.bundleId)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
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
            // The Application container dirs list bare UUIDs; resolve them to app
            // names in the same block so the rows are labelled on first paint.
            let apps: [String: Any] = isApplicationDir(path)
                ? (hd_app_map(path) as? [String: Any] ?? [:]) : [:]
            let all: [BrowserEntry] = rows.map { e in
                let name = e["name"] as? String ?? "?"
                let app = apps[name] as? [String: Any]
                return BrowserEntry(
                    name: name,
                    path: e["path"] as? String ?? "",
                    isDir: (e["isDir"] as? Bool ?? false) || (e["linkIsDir"] as? Bool ?? false),
                    isLink: e["isLink"] as? Bool ?? false,
                    linkTarget: e["linkTarget"] as? String ?? "",
                    size: (e["size"] as? NSNumber)?.uint64Value ?? 0,
                    readable: e["readable"] as? Bool ?? false,
                    writable: e["writable"] as? Bool ?? false,
                    appName: app?["name"] as? String ?? "",
                    bundleId: app?["bundleId"] as? String ?? ""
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
            // 256 KB: enough for the editor to hold a whole plist or config file.
            let r = await ShimRunner.run { hd_read(path, 0, 262144) as? [String: Any] ?? [:] }
            let ok = r["ok"] as? Bool ?? false
            let total = (r["size"] as? NSNumber)?.uint64Value ?? 0
            let data = r["data"] as? Data
            let err = ok ? nil : "read failed: errno \((r["errnoValue"] as? NSNumber)?.intValue ?? -1)"
            self.preview = FilePreview(path: path, totalSize: total, data: data, error: err)
        }
    }

    private func prompt(_ mode: NamePrompt.Mode, for entry: BrowserEntry) {
        namePrompt = NamePrompt(mode: mode,
                                directory: (entry.path as NSString).deletingLastPathComponent,
                                original: entry.name)
    }

    @MainActor
    private func commit(_ p: NamePrompt, _ newName: String) {
        let name = newName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, !name.contains("/"), name != ".", name != ".." else {
            actionError = "Invalid name: \(name)"
            return
        }
        guard !busy else { return }
        let dest = (p.directory as NSString).appendingPathComponent(name)
        busy = true
        Task { @MainActor in
            let result = await ShimRunner.run { () -> [String: Any] in
                switch p.mode {
                case .rename:
                    let src = (p.directory as NSString).appendingPathComponent(p.original)
                    let r = hd_rename(src, dest) as? [String: Any] ?? [:]
                    if r["ok"] as? Bool == true { ShimCache.forget(src, dest) }
                    return r
                case .duplicate:
                    let src = (p.directory as NSString).appendingPathComponent(p.original)
                    return hd_copy(src, dest) as? [String: Any] ?? [:]
                case .newFolder:
                    return hd_mkdir(dest) as? [String: Any] ?? [:]
                case .newFile:
                    // hd_write truncates, so refuse here instead of silently
                    // emptying a file the user meant to create fresh.
                    if (hd_status(dest)["exists"] as? Bool) == true {
                        return ["ok": false, "error": "\(name) already exists"]
                    }
                    return hd_write(dest, Data()) as? [String: Any] ?? [:]
                }
            }
            busy = false
            if result["ok"] as? Bool == true {
                reloadToken += 1
            } else {
                actionError = result["error"] as? String ?? "operation failed"
            }
        }
    }

    @MainActor
    private func performDelete(_ entry: BrowserEntry) {
        guard !busy else { return }
        busy = true
        let path = entry.path
        Task { @MainActor in
            let result = await ShimRunner.run { () -> [String: Any] in
                let r = hd_remove(path) as? [String: Any] ?? [:]
                if r["ok"] as? Bool == true { ShimCache.forget(path) }
                return r
            }
            busy = false
            if result["ok"] as? Bool == true {
                reloadToken += 1
            } else {
                actionError = result["error"] as? String ?? "delete failed"
            }
        }
    }

    /// Copy files picked in the document picker into the directory being browsed.
    /// The read happens on the shim queue with the security scope held, so a large
    /// file does not block the UI and the scope stays valid for the whole copy.
    /// An existing entry with the same name is replaced: hd_write truncates.
    @MainActor
    private func importFiles(_ result: Result<[URL], Error>) {
        guard !busy else { return }
        switch result {
        case .failure(let e):
            actionError = e.localizedDescription
        case .success(let urls):
            guard !urls.isEmpty else { return }
            busy = true
            let directory = startPath
            Task { @MainActor in
                var failure: String?
                for url in urls {
                    let outcome = await ShimRunner.run { () -> [String: Any] in
                        let scoped = url.startAccessingSecurityScopedResource()
                        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                        guard let data = try? Data(contentsOf: url) else {
                            return ["ok": false,
                                    "error": "cannot read \(url.lastPathComponent) from Files"]
                        }
                        let dest = (directory as NSString)
                            .appendingPathComponent(url.lastPathComponent)
                        return hd_write(dest, data) as? [String: Any] ?? [:]
                    }
                    if outcome["ok"] as? Bool != true {
                        failure = outcome["error"] as? String ?? "import failed"
                    }
                }
                busy = false
                if let failure = failure {
                    actionError = failure
                } else {
                    reloadToken += 1
                }
            }
        }
    }
}

/// pick the route that can reach this path: Photos traversal for Media/Containers,
/// LocalStorage inode for everything else (Library).
private func browseGrant(_ path: String) -> GrantInfo {
    // A consumed extension is process-wide and never released, so a second grant
    // for the same path is pure loss: an XPC round trip, and for a deep Library path
    // a walk down the inode tree. Only the writable flag is re-stat'd.
    if let cached = ShimCache.grants[path] {
        let st = hd_status(path) as? [String: Any] ?? [:]
        let writable = st["writable"] as? Bool ?? cached.writable
        return GrantInfo(ok: cached.ok, route: cached.route, detail: cached.detail,
                         tokenClass: cached.tokenClass, tokenBytes: cached.tokenBytes,
                         writable: writable)
    }

    let inMedia = path == mediaRoot || path.hasPrefix(mediaRoot + "/")
    let inContainers = path.hasPrefix(containersRoot + "/")
    let systemContainers = "/private/var/containers"
    let inSystemContainers = path == systemContainers || path.hasPrefix(systemContainers + "/")
    let route: String
    let raw: [String: Any]
    if inMedia || inContainers || inSystemContainers {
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
    var onSaved: () -> Void = {}

    @Environment(\.dismiss) private var dismiss
    @State private var mode = 0
    @State private var data: Data?
    @State private var editing = false

    init(item: FilePreview, onSaved: @escaping () -> Void = {}) {
        self.item = item
        self.onSaved = onSaved
        _data = State(initialValue: item.data)
    }

    /// Editing is only safe when the read covered the whole file: writing back a
    /// 256 KB prefix of a larger file would truncate it.
    private var editableText: String? {
        guard let data = data, UInt64(data.count) >= item.totalSize else { return nil }
        return String(data: data, encoding: .utf8)
    }

    var body: some View {
        NavigationStack {
            Group {
                if let error = item.error {
                    Text(error).foregroundStyle(.red).padding()
                } else if let data = data {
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
                ToolbarItem(placement: .topBarLeading) {
                    if editableText != nil {
                        Button {
                            editing = true
                        } label: {
                            Label("Edit", systemImage: "pencil")
                        }
                    }
                }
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
        .sheet(isPresented: $editing) {
            TextEditorSheet(title: (item.path as NSString).lastPathComponent,
                            path: item.path,
                            initial: editableText ?? "") {
                reloadPreview()
                onSaved()
            }
        }
    }

    private func reloadPreview() {
        let path = item.path
        Task { @MainActor in
            let r = await ShimRunner.run { hd_read(path, 0, 262144) as? [String: Any] ?? [:] }
            if let d = r["data"] as? Data { data = d }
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

/// Name prompt shared by rename, duplicate and new folder.
private struct NamePromptSheet: View {
    let prompt: NamePrompt
    let commit: (String) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var text: String

    init(prompt: NamePrompt, commit: @escaping (String) -> Void) {
        self.prompt = prompt
        self.commit = commit
        _text = State(initialValue: prompt.initialText)
    }

    var body: some View {
        NavigationStack {
            Form {
                TextField("Name", text: $text)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .font(.system(.body, design: .monospaced))
            }
            .navigationTitle(prompt.title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        let name = text.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !name.isEmpty else { return }
                        commit(name)
                        dismiss()
                    }
                    .disabled(text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
        .presentationDetents([.height(200)])
    }
}

/// Full-file text editor. Saving goes through hd_write, which grants the parent
/// directory first, so a read-only token surfaces as EACCES/EPERM here.
private struct TextEditorSheet: View {
    let title: String
    let path: String
    let initial: String
    let onSaved: () -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var text: String
    @State private var saving = false
    @State private var errorText: String?

    init(title: String, path: String, initial: String, onSaved: @escaping () -> Void) {
        self.title = title
        self.path = path
        self.initial = initial
        self.onSaved = onSaved
        _text = State(initialValue: initial)
    }

    var body: some View {
        NavigationStack {
            TextEditor(text: $text)
                .font(.system(.body, design: .monospaced))
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)
                .scrollContentBackground(.hidden)
                .padding(4)
                .navigationTitle(title)
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") { dismiss() }
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        if saving {
                            ProgressView()
                        } else {
                            Button("Save") { save() }
                        }
                    }
                }
                .overlay(alignment: .bottom) {
                    if let e = errorText {
                        Text(e)
                            .font(.caption)
                            .foregroundStyle(.red)
                            .padding(8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(.bar)
                    }
                }
        }
        .interactiveDismissDisabled(saving)
    }

    private func save() {
        guard !saving else { return }
        saving = true
        errorText = nil
        let payload = Data(text.utf8)
        let target = path
        Task { @MainActor in
            let r = await ShimRunner.run { hd_write(target, payload) as? [String: Any] ?? [:] }
            saving = false
            if r["ok"] as? Bool == true {
                onSaved()
                dismiss()
            } else {
                errorText = r["error"] as? String ?? "save failed"
            }
        }
    }
}
