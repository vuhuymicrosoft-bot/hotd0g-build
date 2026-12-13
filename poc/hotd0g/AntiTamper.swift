import CryptoKit
import Foundation
import MachO
import Security

// MARK: - String obfuscation (compile-time XOR, runtime decode)

enum _S {
    static func d(_ b: [UInt8], _ k: UInt8) -> String {
        String(b.map { Character(UnicodeScalar($0 ^ k)) })
    }

    // UserDefaults keys (key 0x3C)
    static var kServer: String { d([0x54,0x58,0x63,0x4f,0x59,0x4e,0x4a,0x59,0x4e], 0x3C) }
    static var kKey: String    { d([0x54,0x58,0x63,0x57,0x59,0x45], 0x3C) }
    static var kToken: String  { d([0x54,0x58,0x63,0x48,0x53,0x57,0x59,0x52], 0x3C) }
    static var kDk: String     { d([0x54,0x58,0x63,0x58,0x57], 0x3C) }
    static var kExp: String    { d([0x54,0x58,0x63,0x59,0x44,0x4c], 0x3C) }

    // API paths (key 0x5A)
    static var apiActivate: String   { d([0x75,0x3b,0x2a,0x33,0x75,0x3b,0x39,0x2e,0x33,0x2c,0x3b,0x2e,0x3f], 0x5A) }
    static var apiDeactivate: String { d([0x75,0x3b,0x2a,0x33,0x75,0x3e,0x3f,0x3b,0x39,0x2e,0x33,0x2c,0x3b,0x2e,0x3f], 0x5A) }

    // JSON keys (key 0x71)
    static var jOk: String    { d([0x1e,0x1a], 0x71) }
    static var jToken: String { d([0x05,0x1e,0x1a,0x14,0x1f], 0x71) }
    static var jDk: String    { d([0x15,0x1a], 0x71) }
    static var jError: String { d([0x14,0x03,0x03,0x1e,0x03], 0x71) }
    static var jKey: String   { d([0x1a,0x14,0x08], 0x71) }
    static var jDevice: String { d([0x15,0x14,0x07,0x18,0x12,0x14], 0x71) }
    static var jApp: String   { d([0x10,0x01,0x01], 0x71) }
    static var jExp: String   { d([0x14,0x09,0x01], 0x71) }
    static var jTs: String    { d([0x05,0x02], 0x71) }
    static var jSig: String   { d([0x02,0x18,0x16], 0x71) }
}

// MARK: - Anti-debug

enum _AD {
    static func engage() {
        typealias PtraceFn = @convention(c) (CInt, pid_t, UnsafeMutableRawPointer?, CInt) -> CInt
        let RTLD_DEFAULT = UnsafeMutableRawPointer(bitPattern: -2)
        guard let sym = dlsym(RTLD_DEFAULT, "ptrace") else { return }
        let fn = unsafeBitCast(sym, to: PtraceFn.self)
        _ = fn(31, 0, nil, 0) // PT_DENY_ATTACH
    }

    static var beingTraced: Bool {
        var info = kinfo_proc()
        var sz = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        guard sysctl(&mib, 4, &info, &sz, nil, 0) == 0 else { return true }
        return (info.kp_proc.p_flag & P_TRACED) != 0
    }
}

// MARK: - Integrity check (SHA256 of main executable Mach-O header region)

enum _IC {
    private static var expected: Data?

    static func snapshot() {
        expected = execHash()
    }

    static var intact: Bool {
        guard let e = expected else { return true }
        return execHash() == e
    }

    private static func execHash() -> Data? {
        guard let header = _dyld_get_image_header(0) else { return nil }
        let slide = _dyld_get_image_vmaddr_slide(0)
        let ptr = UnsafeRawPointer(header)
        guard header.pointee.magic == MH_MAGIC_64 else { return nil }
        let h64 = ptr.assumingMemoryBound(to: mach_header_64.self)
        let cmdStart = ptr + MemoryLayout<mach_header_64>.size
        var cmdPtr = cmdStart
        for _ in 0..<h64.pointee.ncmds {
            let cmd = cmdPtr.assumingMemoryBound(to: segment_command_64.self)
            let name = withUnsafePointer(to: cmd.pointee.segname) {
                $0.withMemoryRebound(to: CChar.self, capacity: 16) { String(cString: $0) }
            }
            if name == "__TEXT" {
                let addr = UnsafeRawPointer(bitPattern: Int(cmd.pointee.vmaddr) + slide)!
                let sz = Int(cmd.pointee.vmsize)
                let buf = UnsafeBufferPointer(start: addr.assumingMemoryBound(to: UInt8.self), count: sz)
                return Data(SHA256.hash(data: buf))
            }
            cmdPtr += Int(cmd.pointee.cmdsize)
        }
        return nil
    }
}

// MARK: - Keychain

enum _KC {
    private static func svc() -> String { _S.d([0x5f,0x53,0x51,0x12,0x4b,0x4d,0x48,0x59,0x5d,0x51,0x4f,0x12,0x54,0x53,0x48,0x58,0x0c,0x5b], 0x3C) }

    static func save(_ key: String, _ value: String) {
        let data = Data(value.utf8)
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: svc(),
            kSecAttrAccount as String: key,
        ]
        SecItemDelete(q as CFDictionary)
        var add = q
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(add as CFDictionary, nil)
    }

    static func load(_ key: String) -> String? {
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: svc(),
            kSecAttrAccount as String: key,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var ref: AnyObject?
        guard SecItemCopyMatching(q as CFDictionary, &ref) == errSecSuccess,
              let data = ref as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static func delete(_ key: String) {
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: svc(),
            kSecAttrAccount as String: key,
        ]
        SecItemDelete(q as CFDictionary)
    }
}

// MARK: - Persistent device ID (survives reinstall)

enum _DID {
    private static let acct = "hd_did"

    static var id: String {
        if let saved = _KC.load(acct) { return saved }
        let fresh = UUID().uuidString
        _KC.save(acct, fresh)
        return fresh
    }
}

// MARK: - HMAC request signing

enum _SIG {
    private static let secret: [UInt8] = [
        0xA3,0x7F,0x12,0xE8,0x5B,0xC4,0x91,0x0D,
        0xF6,0x2A,0x48,0xBB,0x73,0xD5,0x1E,0x60
    ]

    static func sign(_ body: [String: Any]) -> String {
        let filtered = body.filter { $0.key != "sig" }
        let sorted = filtered.sorted { $0.key < $1.key }
        var parts = [String]()
        for (k, v) in sorted {
            let vs: String
            if let s = v as? String { vs = "\"\(s)\"" }
            else if let n = v as? Int { vs = "\(n)" }
            else { vs = "\"\(v)\"" }
            parts.append("\"\(k)\":\(vs)")
        }
        let raw = "{\(parts.joined(separator: ","))}"
        let key = SymmetricKey(data: Data(secret))
        let mac = HMAC<SHA256>.authenticationCode(for: Data(raw.utf8), using: key)
        return Data(mac).prefix(8).map { String(format: "%02x", $0) }.joined()
    }

    static func decryptDk(_ enc: String, token: String, device: String) -> String {
        guard enc.count == 64 else { return enc }
        let key = SymmetricKey(data: Data(secret))
        let mac = HMAC<SHA256>.authenticationCode(
            for: Data((token + device).utf8), using: key
        )
        let sessionKey = Data(mac)
        var encBytes = [UInt8]()
        var idx = enc.startIndex
        while idx < enc.endIndex {
            guard let end = enc.index(idx, offsetBy: 2, limitedBy: enc.endIndex),
                  let b = UInt8(enc[idx..<end], radix: 16) else { return enc }
            encBytes.append(b)
            idx = end
        }
        let dec = zip(encBytes, sessionKey.prefix(32)).map { $0 ^ $1 }
        return dec.map { String(format: "%02x", $0) }.joined()
    }
}

// MARK: - Environment checks

enum _EC {
    static var suspicious: Bool {
        let fm = FileManager.default
        let paths: [[UInt8]] = [
            [0x8a,0xe4,0xd5,0xd5,0xc9,0xcc,0xc6,0xc4,0xd1,0xcc,0xca,0xcb,0xd6,0x8a,0xe6,0xdc,0xc1,0xcc,0xc4,0x8b,0xc4,0xd5,0xd5], // /Applications/Cydia.app
            [0x8a,0xd0,0xd6,0xd7,0x8a,0xc7,0xcc,0xcb,0x8a,0xc7,0xc4,0xd6,0xcd], // /usr/bin/bash
            [0x8a,0xd0,0xd6,0xd7,0x8a,0xd6,0xc7,0xcc,0xcb,0x8a,0xd6,0xd6,0xcd,0xc1], // /usr/sbin/sshd
            [0x8a,0xc0,0xd1,0xc6,0x8a,0xc4,0xd5,0xd1], // /etc/apt
        ]
        let k: UInt8 = 0xA5
        for enc in paths {
            let p = String(enc.map { Character(UnicodeScalar($0 ^ k)) })
            if fm.fileExists(atPath: p) { return true }
        }
        if fm.isWritableFile(atPath: "/") { return true }
        return false
    }
}
