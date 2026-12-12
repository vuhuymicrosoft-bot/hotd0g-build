import SwiftUI

/// Exploration surface for the grant routes. The browser stops at /private/var/mobile
/// because that is what M7C10 whitellists; this screen asks the same ladder about any
/// path, and asks the LocalStorage provider to name fids the inode walk never visits.
struct PathProbeView: View {
    @State private var path = "/private/var/root"
    @State private var probing = false
    @State private var result: [String: Any] = [:]

    @State private var fromText = "1"
    @State private var toText = "128"
    @State private var sweeping = false
    @State private var sweepHits: [[String: Any]] = []
    @State private var sweepError: String?

    @State private var workaroundBusy = false
    @State private var workaround: [String: Any] = [:]
    @State private var reportURL: URL?

    private static let presets = [
        "/private/var", "/private/var/root", "/private/var/db",
        "/private/var/containers", "/private/var/containers/Bundle",
        "/private/var/containers/Bundle/Application",
        "/private/var/containers/Shared/SystemGroup",
        "/private/etc", "/private/etc/hosts", "/private/preboot",
        "/System/Library", "/usr/lib", "/Applications", "/Library", "/"
    ]

    var body: some View {
        Form {
            Section("Path") {
                TextField("/absolute/path", text: $path)
                    .font(.system(.body, design: .monospaced))
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                Button {
                    probe()
                } label: {
                    if probing {
                        HStack(spacing: 8) { ProgressView(); Text("probing…") }
                    } else {
                        Text("Probe every route")
                    }
                }
                .disabled(probing || path.isEmpty)
            }

            Section("Presets") {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(Self.presets, id: \.self) { p in
                            Button(p) { path = p }
                                .font(.caption.monospaced())
                                .buttonStyle(.bordered)
                        }
                    }
                    .padding(.vertical, 2)
                }
            }

            if !result.isEmpty { resultSection }

            workaroundSection

            Section("fid sweep") {
                HStack {
                    TextField("from", text: $fromText).keyboardType(.numberPad)
                    TextField("to", text: $toText).keyboardType(.numberPad)
                }
                .font(.system(.body, design: .monospaced))
                Button {
                    sweep()
                } label: {
                    if sweeping {
                        HStack(spacing: 8) { ProgressView(); Text("sweeping…") }
                    } else {
                        Text("Ask LocalStorage for fids in range")
                    }
                }
                .disabled(sweeping)
                if let sweepError = sweepError {
                    Text(sweepError).font(.caption).foregroundStyle(.red)
                }
                Text("At most 512 fids per run; each hit is a path the provider can name.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            if !sweepHits.isEmpty {
                Section("fid hits (\(sweepHits.count))") {
                    ForEach(Array(sweepHits.enumerated()), id: \.offset) { _, h in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(h.str("path"))
                                .font(.system(.caption, design: .monospaced))
                                .textSelection(.enabled)
                            Text("fid \(h.str("fid")) · \(h.str("tokenClass")) · \(h.str("tokenBytes"))B · openable=\(h.bool("openable") ? "yes" : "no")")
                                .font(.caption2)
                                .foregroundStyle(h.bool("openable") ? Color.green : Color.secondary)
                        }
                    }
                }
            }
        }
        .navigationTitle("Path probe")
        .navigationBarTitleDisplayMode(.inline)
    }

    @ViewBuilder
    private var workaroundSection: some View {
        Section("Workarounds for this path") {
            Button {
                runWorkaround(.forged)
            } label: {
                Label("Forge a bookmark to this path", systemImage: "bookmark")
            }
            .disabled(workaroundBusy || path.isEmpty)
            Button {
                runWorkaround(.symlink)
            } label: {
                Label("Symlink escape via Media", systemImage: "link")
            }
            .disabled(workaroundBusy || path.isEmpty)
            if workaroundBusy {
                HStack(spacing: 8) { ProgressView(); Text("attempting…") }
            }
            if !workaround.isEmpty {
                workaroundSummary
                workaroundRecords
                workaroundChildren
                workaroundAttempts
                workaroundRoutes
            }
        }
    }

    @ViewBuilder
    private var workaroundSummary: some View {
        Text(workaround.bool("ok") ? "unlocked" : "no luck")
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(workaround.bool("ok") ? Color.green : Color.orange)
        if let e = workaround["error"] as? String, !e.isEmpty {
            Text(e).font(.caption2).foregroundStyle(.secondary)
        }
        if let url = reportURL {
            ShareLink(item: url) {
                Label("Share report (.txt)", systemImage: "square.and.arrow.up")
            }
            Text(url.lastPathComponent)
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private var workaroundRecords: some View {
        if let records = workaround["records"] as? [[String: Any]], !records.isEmpty {
            DisclosureGroup("Bookmark records (\(records.count))") {
                ForEach(Array(records.enumerated()), id: \.offset) { _, rec in
                    recordRow(rec)
                }
            }
        }
        if let keys = workaround["pathKeys"] as? [Any], !keys.isEmpty {
            Text("path records: \(keys.map { hexKey($0) }.joined(separator: " "))")
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private func recordRow(_ rec: [String: Any]) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text("key \(hexKey(rec["key"])) · type \(hexType(rec["type"])) · \(text(rec["len"]))B")
            let t = text(rec["text"])
            if !t.isEmpty {
                Text(t).textSelection(.enabled)
            } else {
                Text(text(rec["preview"])).foregroundStyle(.secondary)
            }
        }
        .font(.caption2.monospaced())
    }

    @ViewBuilder
    private var workaroundChildren: some View {
        if let arrays = workaround["children"] as? [[String: Any]], !arrays.isEmpty {
            DisclosureGroup("Path component records (\(arrays.count))") {
                ForEach(Array(arrays.enumerated()), id: \.offset) { _, arr in
                    childArrayRow(arr)
                }
            }
        }
    }

    @ViewBuilder
    private func childArrayRow(_ arr: [String: Any]) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text("array \(hexKey(arr["key"])) · off \(hexKey(arr["off"]))")
                .foregroundStyle(.secondary)
            ForEach(Array((arr["children"] as? [[String: Any]] ?? []).enumerated()), id: \.offset) { i, c in
                childRow(i, c)
            }
        }
        .font(.caption2.monospaced())
    }

    @ViewBuilder
    private func childRow(_ i: Int, _ c: [String: Any]) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            Text("[\(i)] off \(hexKey(c["off"])) · \(hexType(c["type"])) · \(text(c["len"]))B")
                .foregroundStyle(.secondary)
            let t = text(c["text"])
            if !t.isEmpty {
                Text(t).textSelection(.enabled)
            } else {
                Text(text(c["preview"]))
            }
        }
    }

    @ViewBuilder
    private var workaroundAttempts: some View {
        if let attempts = workaround["attempts"] as? [[String: Any]] {
            ForEach(Array(attempts.enumerated()), id: \.offset) { _, a in
                attemptRow(a)
            }
        }
    }

    @ViewBuilder
    private func attemptRow(_ a: [String: Any]) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            let child = (a["child"] as? NSNumber).map { " · child \(hexKey($0))" } ?? ""
            Text("key \(hexKey(a["key"]))\(child) · \(text(a["candidate"])) → \(text(a["state"]))")
            if a["targetOpenable"] != nil {
                Text("target=\(yesNo(a["targetOpenable"])) resolved=\(yesNo(a["resolvedOpenable"]))")
                    .foregroundStyle(.secondary)
            }
            let detail = text(a["resolved"])
            if !detail.isEmpty {
                Text(detail).foregroundStyle(.secondary).textSelection(.enabled)
            }
            let err = text(a["error"])
            if !err.isEmpty { Text(err).foregroundStyle(.red) }
        }
        .font(.caption2.monospaced())
    }

    @ViewBuilder
    private var workaroundRoutes: some View {
        if let routes = workaround["routes"] as? [String: Any] {
            ForEach(["plain", "photos", "fid"], id: \.self) { key in
                if let r = routes[key] as? [String: Any] {
                    workaroundRouteRow(key, r)
                }
            }
        }
    }

    @ViewBuilder
    private func workaroundRouteRow(_ key: String, _ r: [String: Any]) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text("\(key) → \(text(r["state"]))")
            if !text(r["item"]).isEmpty {
                Text("item \(text(r["item"]))").foregroundStyle(.secondary)
            }
            if !text(r["resolved"]).isEmpty {
                Text("resolved \(text(r["resolved"]))")
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
            if r["targetOpenable"] != nil || r["linkOpenable"] != nil {
                Text("target=\(yesNo(r["targetOpenable"])) link=\(yesNo(r["linkOpenable"]))")
                    .foregroundStyle(.secondary)
            }
            if !text(r["tokenClass"]).isEmpty && text(r["tokenClass"]) != "none" {
                Text("token \(text(r["tokenClass"])) · \(text(r["tokenBytes"]))B")
                    .foregroundStyle(.secondary)
            }
            let err = text(r["error"])
            if !err.isEmpty { Text(err).foregroundStyle(.red) }
        }
        .font(.caption2.monospaced())
    }

    @ViewBuilder
    private var resultSection: some View {
        Section("Result") {
            LabeledContent("Statable", value: yesNo(result["statable"]))
            LabeledContent("Openable before", value: yesNo(result["openableBefore"]))
            LabeledContent("Openable after", value: yesNo(result["openableAfter"]))
            if let won = result["won"] as? [String], !won.isEmpty {
                LabeledContent("Routes that worked", value: won.joined(separator: ", "))
            } else if let e = result["error"] as? String, !e.isEmpty {
                Text(e).font(.caption).foregroundStyle(.orange)
            }
            routeRow("Photos traversal", "photos")
            routeRow("fid = LocalStorage", "fid")
            routeRow("Plain bookmark", "plain")
        }
    }

    @ViewBuilder
    private func routeRow(_ title: String, _ key: String) -> some View {
        if let routes = result["routes"] as? [String: Any],
           let r = routes[key] as? [String: Any] {
            let state = r["state"] as? String ?? "—"
            VStack(alignment: .leading, spacing: 3) {
                HStack {
                    Text(title).font(.subheadline.weight(.semibold))
                    Spacer()
                    Text(state)
                        .font(.caption.monospaced())
                        .foregroundStyle(state == "granted" ? Color.green : Color.secondary)
                }
                if let item = r["item"] as? String {
                    Text("item \(item)").font(.caption2.monospaced()).foregroundStyle(.secondary)
                }
                if let fid = r["fid"] as? NSNumber {
                    Text("fid \(fid)").font(.caption2.monospaced()).foregroundStyle(.secondary)
                }
                if let resolved = r["path"] as? String, !resolved.isEmpty, key != "photos" {
                    Text("resolved \(resolved)")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
                if let tc = r["tokenClass"] as? String, tc != "none" {
                    Text("token \(tc) · \(r["tokenBytes"] as? NSNumber ?? 0)B · target openable=\(yesNo(r["openableAfter"]))")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    if let resolvedOpen = r["resolvedOpenable"] {
                        Text("resolved path openable=\(yesNo(resolvedOpen))")
                            .font(.caption2)
                            .foregroundStyle((resolvedOpen as? Bool) == true ? Color.green : Color.secondary)
                    }
                }
                if let e = r["error"] as? String, !e.isEmpty {
                    Text(e).font(.caption2).foregroundStyle(.red)
                }
            }
            .padding(.vertical, 2)
        }
    }

    private func yesNo(_ v: Any?) -> String {
        (v as? Bool) == true ? "yes" : "no"
    }

    private func probe() {
        guard !probing else { return }
        probing = true
        let target = path
        Task { @MainActor in
            result = await ShimRunner.run { hd_probe_path(target) as? [String: Any] ?? [:] }
            probing = false
        }
    }

    private func sweep() {
        guard !sweeping else { return }
        sweeping = true
        sweepHits = []
        sweepError = nil
        let from = UInt64(fromText) ?? 1
        let to = UInt64(toText) ?? 128
        Task { @MainActor in
            let r = await ShimRunner.run { hd_fid_sweep(from, to) as? [String: Any] ?? [:] }
            sweeping = false
            if (r["ok"] as? Bool) == true {
                sweepHits = r["hits"] as? [[String: Any]] ?? []
                if sweepHits.isEmpty { sweepError = "no fid in this range resolved to a path" }
            } else {
                sweepError = r["error"] as? String ?? "sweep failed"
            }
        }
    }

    private enum Kind { case forged, symlink }

    private func runWorkaround(_ kind: Kind) {
        guard !workaroundBusy else { return }
        workaroundBusy = true
        workaround = [:]
        reportURL = nil
        let target = path
        Task { @MainActor in
            let r = await ShimRunner.run {
                switch kind {
                case .forged: return hd_probe_forged_bookmark(target) as? [String: Any] ?? [:]
                case .symlink: return hd_probe_symlink(target) as? [String: Any] ?? [:]
                }
            }
            workaround = r
            switch kind {
            case .forged: reportURL = writeReport(kind: kind, target: target, dict: r)
            case .symlink: break
            }
            workaroundBusy = false
        }
    }

    /// One readable .txt in Documents: summary, every attempt, the component arrays, and
    /// the raw JSON. ShareLink hands it to AirDrop/Files/Messages as-is.
    private func writeReport(kind: Kind, target: String, dict: [String: Any]) -> URL? {
        let fmt = DateFormatter()
        fmt.dateFormat = "yyyyMMdd-HHmmss"
        fmt.locale = Locale(identifier: "en_US_POSIX")
        let stamp = fmt.string(from: Date())
        let slug = target.replacingOccurrences(of: "/", with: "_")
            .trimmingCharacters(in: CharacterSet(charactersIn: "_"))
        let kindName: String
        switch kind {
        case .forged: kindName = "forge"
        case .symlink: kindName = "workaround"
        }
        let name = "\(kindName)-\(slug.isEmpty ? "root" : slug)-\(stamp).txt"
        guard let dir = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
        else { return nil }
        let url = dir.appendingPathComponent(name)

        var out = """
        hotd0g bookmark workaround report
        date: \(ISO8601DateFormatter().string(from: Date()))
        target: \(target)
        result: \(dict.bool("ok") ? "unlocked" : "no luck")
        error: \(text(dict["error"]))

        """

        if let base = dict["base"] as? String, !base.isEmpty {
            out += "base: \(base)\n\n"
        }
        if let id = dict["idRecord"] as? NSNumber {
            out += String(format: "file id: record 0x%llx · base ino 0x%llx · target ino 0x%llx\n\n",
                          id.uint64Value,
                          (dict["baseIno"] as? NSNumber)?.uint64Value ?? 0,
                          (dict["targetIno"] as? NSNumber)?.uint64Value ?? 0)
            let copies = (dict["idOffsets"] as? [Any])?.count ?? 0
            let entries = (dict["tocEntries"] as? NSNumber)?.intValue ?? 0
            out += "copies of 0x2012: \(copies) · TOC entries: \(entries)\n\n"
        }
        if let probe = dict["idProbe"] as? [String: Any] {
            out += "[id namespace]\n"
            for name in ["base", "target"] {
                guard let d = probe[name] as? [String: Any] else { continue }
                var line = "\(name): st_ino=\(text(d["st_ino"]))"
                line += " file_id=\(text(d["file_id"]))"
                if !text(d["st_ino_errno"]).isEmpty { line += " st_ino_errno=\(text(d["st_ino_errno"]))" }
                if !text(d["file_id_errno"]).isEmpty { line += " file_id_errno=\(text(d["file_id_errno"]))" }
                out += line + "\n"
            }
            for name in ["recordIDPath", "baseInoPath", "targetInoPath"] {
                out += "\(name): \(text(probe[name]))\n"
            }
            out += "\n"
        }
        if let attempts = dict["attempts"] as? [[String: Any]], !attempts.isEmpty {
            out += "[attempts \(attempts.count)]\n"
            for a in attempts {
                out += "key \(hexKey(a["key"]))"
                if a["child"] != nil { out += " child \(hexKey(a["child"]))" }
                out += " · \(text(a["candidate"])) → \(text(a["state"]))"
                out += " · target=\(yesNo(a["targetOpenable"])) resolved=\(yesNo(a["resolvedOpenable"]))\n"
                let res = text(a["resolved"])
                if !res.isEmpty { out += "    resolved: \(res)\n" }
                let tc = text(a["tokenClass"])
                if !tc.isEmpty && tc != "none" { out += "    token: \(tc) \(text(a["tokenBytes"]))B\n" }
                let e = text(a["error"])
                if !e.isEmpty { out += "    error: \(e)\n" }
            }
            out += "\n"
        }
        if let arrays = dict["children"] as? [[String: Any]], !arrays.isEmpty {
            out += "[path component arrays]\n"
            for arr in arrays {
                out += "array \(hexKey(arr["key"])) off \(hexKey(arr["off"]))\n"
                for (i, c) in (arr["children"] as? [[String: Any]] ?? []).enumerated() {
                    let t = text(c["text"])
                    let shown = t.isEmpty ? text(c["preview"]) : t
                    out += "  [\(i)] off \(hexKey(c["off"])) \(hexType(c["type"])) \(text(c["len"]))B \(shown)\n"
                }
            }
            out += "\n"
        }
        if let records = dict["records"] as? [[String: Any]], !records.isEmpty {
            out += "[TOC records]\n"
            for rec in records {
                let t = text(rec["text"])
                let shown = t.isEmpty ? text(rec["preview"]) : t
                out += "key \(hexKey(rec["key"])) \(hexType(rec["type"])) \(text(rec["len"]))B \(shown)\n"
            }
            out += "\n"
        }
        if let data = try? JSONSerialization.data(withJSONObject: dict,
                                                  options: [.prettyPrinted, .sortedKeys]),
           let json = String(data: data, encoding: .utf8) {
            out += "[raw json]\n\(json)\n"
        }

        do {
            try out.write(to: url, atomically: true, encoding: .utf8)
            return url
        } catch {
            return nil
        }
    }

    private func hexType(_ v: Any?) -> String {
        guard let n = v as? NSNumber else { return "—" }
        return String(format: "0x%04X", n.uint32Value)
    }

    private func hexKey(_ v: Any?) -> String {
        guard let n = v as? NSNumber else { return "—" }
        return String(format: "0x%04X", n.uint32Value)
    }

    private func text(_ v: Any?) -> String {
        switch v {
        case let s as String: return s
        case let b as Bool: return b ? "yes" : "no"
        case let n as NSNumber: return n.stringValue
        case let a as [Any]: return a.map { text($0) }.joined(separator: ",")
        case .none: return ""
        default: return "\(v!)"
        }
    }
}

private extension Dictionary where Key == String, Value == Any {
    func str(_ k: String) -> String { self[k] as? String ?? "" }
    func bool(_ k: String) -> Bool { (self[k] as? Bool) ?? false }
}
