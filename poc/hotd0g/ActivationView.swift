import SwiftUI

struct _XAV: View {
    @ObservedObject private var store = _XLM.shared
    @State private var input = ""
    @State private var busy = false
    @State private var message = ""
    @State private var messageIsError = false

    var body: some View {
        Form {
            Section("Status") {
                _XL("License", value: store.modeLabel)
                if store.activated {
                    _XL("Key", value: store.licenseKey)
                }
            }

            Section("Server") {
                TextField("Server URL or hd:…", text: $store.serverURL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                    .font(.system(.footnote, design: .monospaced))
            }

            Section("Key") {
                TextField("XXXXXXXX-XXXXXXXX", text: $input)
                    .textInputAutocapitalization(.characters)
                    .autocorrectionDisabled()
                    .font(.system(.body, design: .monospaced))

                Button(store.activated ? "Replace" : "Activate") {
                    busy = true; message = ""
                    store.activate(key: input) { err in
                        busy = false
                        if let err = err {
                            message = err; messageIsError = true
                        } else {
                            input = ""; message = "OK"; messageIsError = false
                        }
                    }
                }
                .disabled(busy || input.isEmpty)
            }

            if !message.isEmpty {
                Section {
                    Text(message)
                        .font(.footnote)
                        .foregroundColor(messageIsError ? .red : .green)
                }
            }

            if store.activated {
                Section {
                    Button("Deactivate", role: .destructive) {
                        store.deactivate(); message = ""
                    }
                }
            }
        }
        .navigationTitle("License")
        .navigationBarTitleDisplayMode(.inline)
    }
}
