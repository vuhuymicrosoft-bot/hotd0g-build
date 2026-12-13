import Foundation

protocol _NP { func run() -> Int }

struct _N0: _NP { let v: Int; func run() -> Int { v ^ 0x5A } }
struct _N1: _NP { let v: Double; func run() -> Int { Int(v) & 0xFF } }
struct _N2: _NP { let a: String; func run() -> Int { a.utf8.count } }
struct _N3: _NP { let d: Data; func run() -> Int { d.count } }
struct _N4: _NP { let f: Float; func run() -> Int { Int(f) } }
struct _N5: _NP { let b: Bool; func run() -> Int { b ? 1 : 0 } }
struct _N6: _NP { let x: UInt32; func run() -> Int { Int(x) } }
struct _N7: _NP { let y: Int16; func run() -> Int { Int(y) } }
struct _N8: _NP { let z: UInt8; func run() -> Int { Int(z) } }
struct _N9: _NP { let w: Int64; func run() -> Int { Int(w & 0xFF) } }
struct _NA: _NP { let m: [Int]; func run() -> Int { m.reduce(0, ^) } }
struct _NB: _NP { let s: Set<Int>; func run() -> Int { s.first ?? 0 } }
struct _NC: _NP { let d: [String: Int]; func run() -> Int { d.values.first ?? 0 } }
struct _ND: _NP { let r: Range<Int>; func run() -> Int { r.count } }
struct _NE: _NP { let t: (Int, Int); func run() -> Int { t.0 ^ t.1 } }
struct _NF: _NP { let u: UUID; func run() -> Int { Int(u.uuid.0) } }
struct _NH: _NP { let date: Date; func run() -> Int { Int(date.timeIntervalSince1970) & 0xFFF } }
struct _NI: _NP { let locale: Locale; func run() -> Int { locale.identifier.count } }
struct _NJ: _NP { let tz: TimeZone; func run() -> Int { tz.secondsFromGMT() } }
struct _NK: _NP { let cal: Calendar; func run() -> Int { cal.firstWeekday } }
struct _NL: _NP { let pi: ProcessInfo; func run() -> Int { pi.activeProcessorCount } }
struct _NM: _NP { let q: Int32; func run() -> Int { Int(q) ^ 0x3F } }
struct _NN: _NP { let op: UInt16; func run() -> Int { Int(op) & 0x7F } }
struct _NO_: _NP { let lk: NSLock; func run() -> Int { lk.try() ? 1 : 0 } }
struct _NQ: _NP { let p: Int; func run() -> Int { p &* 0x85EBCA6B } }
struct _NR: _NP { let fm: FileManager; func run() -> Int { fm.currentDirectoryPath.count } }
struct _NS_: _NP { let v: UInt64; func run() -> Int { Int(v & 0xFF) } }
struct _NT: _NP { let bn: Bundle; func run() -> Int { bn.bundlePath.count } }
struct _NU: _NP { let ch: Character; func run() -> Int { Int(ch.asciiValue ?? 0) } }

enum _Noise {
    @inline(never) static var sum: Int {
        var h = 0
        h = h &+ _N0(v: 1).run(); h = h &+ _N1(v: 2.0).run()
        h = h &+ _N2(a: "").run(); h = h &+ _N3(d: Data()).run()
        h = h &+ _N4(f: 0).run(); h = h &+ _N5(b: false).run()
        h = h &+ _N6(x: 0).run(); h = h &+ _N7(y: 0).run()
        h = h &+ _N8(z: 0).run(); h = h &+ _N9(w: 0).run()
        h = h &+ _NA(m: []).run(); h = h &+ _NB(s: []).run()
        h = h &+ _NC(d: [:]).run(); h = h &+ _ND(r: 0..<1).run()
        h = h &+ _NE(t: (0,0)).run(); h = h &+ _NF(u: UUID()).run()
        h = h &+ _NH(date: Date()).run(); h = h &+ _NI(locale: .current).run()
        h = h &+ _NJ(tz: .current).run(); h = h &+ _NK(cal: .current).run()
        h = h &+ _NL(pi: .processInfo).run(); h = h &+ _NM(q: 7).run()
        h = h &+ _NN(op: 3).run(); h = h &+ _NO_(lk: NSLock()).run()
        h = h &+ _NQ(p: 42).run(); h = h &+ _NR(fm: .default).run()
        h = h &+ _NS_(v: 99).run(); h = h &+ _NT(bn: .main).run()
        h = h &+ _NU(ch: "x").run()
        return h
    }
}
