//
//  ActivationView.swift
//  hotd0g
//
//  License-key screen: activation state, key entry, server address, and the
//  server round-trips (activate / revalidate / deactivate).
//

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
            keyEntrySection
            serverSection
            messageSection
            manageSection
            infoSection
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
                LabeledRow("Server", value: "Checking…")
            }
        }
    }

    @ViewBuilder private var keyEntrySection: some View {
        Section("Activation key") {
            TextField("HOTD0G-XXXXXXXX-XXXXXXXX", text: $input)
                .textInputAutocapitalization(.characters)
                .disableAutocorrection(true)
                .font(.system(.body, design: .monospaced))
            Button(busy ? "Working…" : (license.activated ? "Replace key" : "Activate")) {
                activate()
            }
            .disabled(busy || input.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }
    }

    @ViewBuilder private var serverSection: some View {
        Section {
            TextField("https://…trycloudflare.com", text: $license.server)
                .textInputAutocapitalization(.never)
                .disableAutocorrection(true)
                .keyboardType(.URL)
                .font(.system(.footnote, design: .monospaced))
            Button("Test server") { testServer() }
                .disabled(busy || license.server.trimmingCharacters(in: .whitespaces).isEmpty)
            if !serverMessage.isEmpty {
                Text(serverMessage)
                    .font(.footnote)
                    .foregroundColor(.secondary)
            }
        } header: {
            Text("Server")
        } footer: {
            Text("Leave the address empty to validate keys on-device with the embedded "
                 + "HMAC instead. A trycloudflare quick tunnel changes hostname every "
                 + "restart, so paste the current URL from license_server.py / cloudflared.")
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
                    Button("Check with server") { checkWithServer() }
                        .disabled(busy)
                }
                Button("Deactivate") { deactivate() }
                    .disabled(busy)
            } footer: {
                Text(license.token.isEmpty
                     ? "The stored key is removed from this device."
                     : "Deactivation is reported to the server, freeing the device slot.")
            }
        }
    }

    @ViewBuilder private var infoSection: some View {
        Section {
            Text("Keys are checked on-device and against the license server; no account "
                 + "is needed. Activation data (key, server token, date) is stored in this "
                 + "app's preferences and survives relaunches. Reinstalling the app asks "
                 + "for the key again.")
                .font(.footnote)
                .foregroundColor(.secondary)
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
                message = license.token.isEmpty
                    ? "Activated offline. The key is valid on this device."
                    : "Activated. The server accepted this key."
                messageIsError = false
                serverMessage = ""
            }
        }
    }

    private func testServer() {
        busy = true
        serverMessage = "Contacting server…"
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
            if license.activated {
                message = "The server still has this activation."
                messageIsError = false
            } else {
                message = "The server no longer recognises this activation."
                messageIsError = true
            }
        }
    }

    private func deactivate() {
        busy = true
        Task { @MainActor in
            await license.deactivate()
            busy = false
            input = ""
            message = "Activation removed."
            messageIsError = false
        }
    }
}
