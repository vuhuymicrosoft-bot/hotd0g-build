import Foundation

/// The shim keeps process-wide state: one XPC connection, sandbox extension handles,
/// and the carrier/inode caches. Two grants in flight at once were the source of
/// the traps, so every shim entry point goes through this one serial queue.
enum ShimRunner {
    private static let queue = DispatchQueue(label: "hotd0g.shim", qos: .userInitiated)

    static func run<T>(_ body: @escaping () -> T) async -> T {
        await withCheckedContinuation { (cont: CheckedContinuation<T, Never>) in
            queue.async {
                cont.resume(returning: body())
            }
        }
    }
}

/// A successful grant stays valid for the lifetime of the process. Re-granting on
/// every navigation repeats an XPC round trip, and for Library can re-enter the
/// inode sweep. Only touched from ShimRunner.queue.
enum ShimCache {
    static var grants: [String: GrantInfo] = [:]

    /// Drop the grant for a path and everything beneath it: after a delete or a
    /// rename, the cached entries describe a directory that no longer exists.
    /// Call on ShimRunner.queue, like every other touch of `grants`.
    static func forget(_ paths: String...) {
        for p in paths {
            grants = grants.filter { $0.key != p && !$0.key.hasPrefix(p + "/") }
        }
    }
}
