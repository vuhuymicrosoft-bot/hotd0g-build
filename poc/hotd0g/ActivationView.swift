import SwiftUI

struct ActivationView: View {
    @ObservedObject private var license = LicenseManager.shared
    @State private var input = ""
    @State private var busy = false
    @State private var message = ""
    @State private var messageIsError = false
    @State private var serverMessage = ""

    private static let dateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .medium
        f.timeStyle = .short
        return f
    }()

    var body: some View {
        Form {
            statusSection
            serverSection
            keyEntrySection
            messageSection
            manageSection
        }
        .navigationTitle("License")
        .navigationBarTitleDisplayMode(.inline)
        .hdHideScrollBackground()
    }

    @ViewBuilder private var statusSection: some View {
        Section("Status") {
            LabeledRow("License", value: license.modeLabel)
            if license.activated {
                LabeledRow("Key", value: license.key)
                if let date = license.activatedAt {
                    LabeledRow("Activated", value: Self.dateFormatter.string(from: date))
                }
            }
            if license.verifying {
                LabeledRow("Server", value: "...")
            }
        }
    }

    @ViewBuilder private var serverSection: some View {
        Section {
            TextField("hd:…", text: $license.server)
                .textInputAutocapitalization(.never)
                .disableAutocorrection(true)
                .keyboardType(.URL)
                .font(.system(.footnote, design: .monospaced))
            Button("Test") { testServer() }
                .disabled(busy || license.server.trimmingCharacters(in: .whitespaces).isEmpty)
            if !serverMessage.isEmpty {
                Text(serverMessage)
                    .font(.footnote)
                    .foregroundColor(.secondary)
            }
        } header: {
            Text("Server")
        } footer: {
            Text("Required.")
        }
    }

    @ViewBuilder private var keyEntrySection: some View {
        Section {
            TextField("XXXXXXXX-XXXXXXXX", text: $input)
                .textInputAutocapitalization(.characters)
                .disableAutocorrection(true)
                .font(.system(.body, design: .monospaced))
            Button(busy ? "..." : (license.activated ? "Replace" : "Activate")) {
                activate()
            }
            .disabled(busy || input.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                      || license.server.trimmingCharacters(in: .whitespaces).isEmpty)
        } header: {
            Text("Key")
        }
    }

    @ViewBuilder private var messageSection: some View {
        if !message.isEmpty {
            Section {
                Text(message)
                    .font(.footnote)
                    .foregroundColor(messageIsError ? .red : .green)
            }
        }
    }

    @ViewBuilder private var manageSection: some View {
        if license.activated {
            Section {
                if !license.token.isEmpty {
                    Button("Check") { checkWithServer() }
                        .disabled(busy)
                }
                Button("Deactivate") { deactivate() }
                    .disabled(busy)
            }
        }
    }

    // MARK: - actions

    private func activate() {
        busy = true
        message = ""
        Task { @MainActor in
            let error = await license.activate(input)
            busy = false
            if let error = error {
                message = error
                messageIsError = true
            } else {
                input = ""
                message = "OK"
                messageIsError = false
                serverMessage = ""
            }
        }
    }

    private func testServer() {
        busy = true
        serverMessage = "..."
        Task { @MainActor in
            serverMessage = await license.ping()
            busy = false
        }
    }

    private func checkWithServer() {
        busy = true
        message = ""
        Task { @MainActor in
            await license.revalidate()
            busy = false
            message = license.activated ? "OK" : "—"
            messageIsError = !license.activated
        }
    }

    private func deactivate() {
        busy = true
        Task { @MainActor in
            await license.deactivate()
            busy = false
            input = ""
            message = "—"
            messageIsError = false
        }
    }
}
