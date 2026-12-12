import SwiftUI
import UIKit

/// Runs hd_diag() and shows each precondition line. When a grant fails on a new
/// iOS build, this says which step broke (test-by-test) instead of "failed".
struct DiagnosticsView: View {
    @State private var lines: [String] = []
    @State private var running = false
    @State private var copied = false

    var body: some View {
        List {
            Section {
                if running {
                    HStack(spacing: 8) {
                        ProgressView()
                        Text("running checks…").foregroundStyle(.secondary)
                    }
                } else if lines.isEmpty {
                    Text("No results yet").foregroundStyle(.secondary)
                } else {
                    ForEach(Array(lines.enumerated()), id: \.offset) { _, line in
                        Text(line)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }
            } header: {
                Text("Checks")
            } footer: {
                Text("Each line is one precondition: daemon connection, carrier bookmark, and whether the target roots can be stat'd.")
            }
        }
        .navigationTitle("Diagnostics")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .navigationBarTrailing) {
                Button {
                    copy()
                } label: {
                    Image(systemName: copied ? "checkmark" : "doc.on.doc")
                }
                .disabled(lines.isEmpty)
            }
            ToolbarItem(placement: .navigationBarTrailing) {
                Button("Run") { run() }.disabled(running)
            }
        }
        .task {
            if lines.isEmpty { run() }
        }
    }

    private func run() {
        guard !running else { return }
        running = true
        Task { @MainActor in
            let result = await ShimRunner.run { () -> [String] in
                let raw = hd_diag() as? [String: Any] ?? [:]
                return raw["lines"] as? [String] ?? ["hd_diag returned no lines"]
            }
            lines = result
            running = false
        }
    }

    private func copy() {
        UIPasteboard.general.string = lines.joined(separator: "\n")
        copied = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { copied = false }
    }
}
