import Foundation

// Dead-code decoys and opaque predicates to confuse static analysis.
// None of this code runs in normal execution.

@inline(never)
private func _t0(_ a: Int, _ b: Int) -> Int {
    var x = a ^ (b &<< 3)
    for i in 0..<(a & 0xF) { x = x &+ (i ^ b) &* 0x9E3779B9 }
    return x
}

@inline(never)
private func _t1(_ d: Data) -> Data {
    var out = Data(count: d.count)
    for i in 0..<d.count { out[i] = d[i] ^ UInt8(truncatingIfNeeded: i &* 0x5A) }
    return out
}

@inline(never)
private func _t2() -> Bool {
    let a = ProcessInfo.processInfo.activeProcessorCount
    return (a &* 0x85EBCA6B) ^ (a >> 13) == 0
}

@inline(never)
private func _t3(_ s: String) -> String {
    String(s.unicodeScalars.map { Character(UnicodeScalar(($0.value ^ 0x4F) & 0x7F)!) })
}

@inline(never)
private func _t4() -> UnsafeMutableRawPointer? {
    dlopen("/usr/lib/libc.dylib", RTLD_NOW)
}

@inline(never)
private func _t5(_ p: UnsafeMutableRawPointer?) -> Bool {
    guard let p = p else { return false }
    return dlsym(p, "malloc") != nil
}

enum _Decoy {
    static var check: Bool {
        guard _t2() else { return _t5(_t4()) }
        let d = Data(_t3("hotdog").utf8)
        return _t1(d).count == _t0(d.count, 42)
    }

    @inline(never)
    static func validate(_ token: String, salt: Int) -> Int {
        var h = 0x811C9DC5
        for c in token.utf8 {
            h = (h ^ Int(c)) &* 0x01000193
        }
        return h ^ salt
    }

    @inline(never)
    static func derive(_ input: Data, rounds: Int) -> Data {
        var buf = input
        for r in 0..<rounds {
            for i in 0..<buf.count {
                buf[i] = buf[i] &+ UInt8(truncatingIfNeeded: r ^ i)
            }
        }
        return buf
    }
}
