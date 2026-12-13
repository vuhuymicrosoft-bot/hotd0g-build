import SwiftUI

struct _XAV: View {
    @ObservedObject private var store = _XLM.shared

    var body: some View {
        Form {
            Section("Status") {
                _XL("License", value: store.modeLabel)
                if store.activated {
                    _XL("Key", value: store.licenseKey)
                }
            }

            Section {
                Button(store.activated ? "Change License" : "Activate") {
                    store.promptActivation()
                }
            }

            if store.activated {
                Section {
                    Button("Deactivate", role: .destructive) {
                        store.deactivate()
                    }
                }
            }
        }
        .navigationTitle("License")
        .navigationBarTitleDisplayMode(.inline)
    }
}
