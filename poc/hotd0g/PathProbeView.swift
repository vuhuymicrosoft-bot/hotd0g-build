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
}

private extension Dictionary where Key == String, Value == Any {
    func str(_ k: String) -> String { self[k] as? String ?? "" }
    func bool(_ k: String) -> Bool { (self[k] as? Bool) ?? false }
}
