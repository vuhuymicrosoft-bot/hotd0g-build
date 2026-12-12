import SwiftUI

struct _XAV: View {
    @ObservedObject private var store = _XLM.shared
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
            _XL("License", value: store.modeLabel)
            if store.activated {
                _XL("Key", value: store.licenseKey)
                if let date = store.activatedAt {
                    _XL("Activated", value: Self.dateFormatter.string(from: date))
                }
                if let exp = store.expiresAt {
                    _XL("Expires", value: Self.dateFormatter.string(from: exp))
                }
                if store.isExpired {
                    Text("Expired").font(.footnote).foregroundColor(.red)
                }
            }
        }
    }

    @ViewBuilder private var serverSection: some View {
        Section {
            TextField("hd:\u{2026} or https://\u{2026}", text: $store.serverURL)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .keyboardType(.URL)
                .font(.system(.footnote, design: .monospaced))
                .onChange(of: store.serverURL) { _ in store.saveServer() }

            Button("Test Server") { testServer() }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .disabled(busy || store.serverURL.trimmingCharacters(in: .whitespaces).isEmpty)

            if !serverMessage.isEmpty {
                Text(serverMessage)
                    .font(.footnote)
                    .foregroundColor(.secondary)
            }
        } header: {
            Text("Server")
        }
    }

    @ViewBuilder private var keyEntrySection: some View {
        Section {
            TextField("XXXXXXXX-XXXXXXXX", text: $input)
                .textInputAutocapitalization(.characters)
                .autocorrectionDisabled()
                .font(.system(.body, design: .monospaced))

            Button(busy ? "..." : (store.activated ? "Replace" : "Activate")) {
                doActivate()
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(busy || input.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                      || store.serverURL.trimmingCharacters(in: .whitespaces).isEmpty)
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
        if store.activated {
            Section {
                Button("Deactivate", role: .destructive) { doDeactivate() }
                    .disabled(busy)
            }
        }
    }

    // MARK: - Actions

    private func doActivate() {
        busy = true
        message = ""
        store.activate(key: input) { error in
            busy = false
            if let error = error {
                message = error
                messageIsError = true
            } else {
                input = ""
                message = "OK"
                messageIsError = false
            }
        }
    }

    private func testServer() {
        busy = true
        serverMessage = "..."
        let base = store.resolveURL(store.serverURL)
        guard !base.isEmpty, let url = URL(string: base + "/health") else {
            serverMessage = "Bad URL"
            busy = false
            return
        }
        URLSession.shared.dataTask(with: url) { data, resp, err in
            DispatchQueue.main.async {
                busy = false
                if let err = err { serverMessage = err.localizedDescription; return }
                let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
                serverMessage = status == 200 ? "OK" : "\(status)"
            }
        }.resume()
    }

    private func doDeactivate() {
        store.deactivate()
        input = ""
        message = ""
    }
}
