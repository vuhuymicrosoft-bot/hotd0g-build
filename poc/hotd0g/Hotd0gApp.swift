import Network
import SwiftUI

@main
struct _XA: App {
    init() {
        LocalNetworkAccess.request()
    }

    var body: some Scene {
        WindowGroup { _XV() }
    }
}

private enum LocalNetworkAccess {
    static func request() {
        let browser = NWBrowser(
            for: .bonjour(type: "_http._tcp", domain: nil),
            using: NWParameters()
        )
        browser.stateUpdateHandler = { _ in }
        browser.start(queue: .main)
        DispatchQueue.main.asyncAfter(deadline: .now() + 2) {
            browser.cancel()
        }
    }
}
