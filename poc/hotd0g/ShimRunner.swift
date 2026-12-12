import Foundation

enum _XR {
    private static let queue = DispatchQueue(label: "q.0", qos: .userInitiated)

    static func run<T>(_ body: @escaping () -> T) async -> T {
        await withCheckedContinuation { (cont: CheckedContinuation<T, Never>) in
            queue.async {
                cont.resume(returning: body())
            }
        }
    }
}

enum _XC {
    static var grants: [String: _XG] = [:]

    static func forget(_ paths: String...) {
        for p in paths {
            grants = grants.filter { $0.key != p && !$0.key.hasPrefix(p + "/") }
        }
    }
}
