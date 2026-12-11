import Foundation

/// Pure-Swift, zero-dependency BLAKE3 implementation (standard hash, `deriveKey`, and streaming XOF).
/// Byte-for-byte compatible with the Rust `blake3` crate across arbitrary input lengths.
public struct BLAKE3: Sendable {
    private static let iv: [UInt32] = [
        0x6A09_E667, 0xBB67_AE85, 0x3C6E_F372, 0xA54F_F53A,
        0x510E_527F, 0x9B05_688C, 0x1F83_D9AB, 0x5BE0_CD19,
    ]

    private static let msgPerm: [Int] = [
        2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8,
    ]

    private static let blockLen = 64
    private static let chunkLen = 1024

    private static let flagChunkStart: UInt32 = 1 << 0
    private static let flagChunkEnd: UInt32 = 1 << 1
    private static let flagParent: UInt32 = 1 << 2
    private static let flagRoot: UInt32 = 1 << 3
    private static let flagDeriveKeyContext: UInt32 = 1 << 5
    private static let flagDeriveKeyMaterial: UInt32 = 1 << 6

    private struct Output {
        let inputCV: [UInt32]
        let blockWords: [UInt32]
        let counter: UInt64
        let blockLen: UInt32
        let flags: UInt32

        func chainingValue() -> [UInt32] {
            let state = BLAKE3.compress(
                cv: inputCV,
                blockWords: blockWords,
                counter: counter,
                blockLen: blockLen,
                flags: flags
            )
            return Array(state[0..<8])
        }

        func rootOutputBytes(length: Int) -> Data {
            var out = Data()
            out.reserveCapacity(length)
            var outBlockCounter: UInt64 = 0
            while out.count < length {
                let words = BLAKE3.compress(
                    cv: inputCV,
                    blockWords: blockWords,
                    counter: outBlockCounter,
                    blockLen: blockLen,
                    flags: flags | BLAKE3.flagRoot
                )
                for w in words {
                    if out.count >= length { break }
                    var le = w.littleEndian
                    withUnsafeBytes(of: &le) { ptr in
                        let remain = length - out.count
                        out.append(ptr.bindMemory(to: UInt8.self).baseAddress!, count: min(4, remain))
                    }
                }
                outBlockCounter &+= 1
            }
            return out
        }
    }

    private struct ChunkState {
        var cv: [UInt32]
        var chunkCounter: UInt64
        var block: [UInt8] = Array(repeating: 0, count: 64)
        var blockLen: Int = 0
        var blocksCompressed: Int = 0
        let flags: UInt32

        init(keyWords: [UInt32], chunkCounter: UInt64, flags: UInt32) {
            self.cv = keyWords
            self.chunkCounter = chunkCounter
            self.flags = flags
        }

        var len: Int {
            BLAKE3.blockLen * blocksCompressed + blockLen
        }

        func startFlag() -> UInt32 {
            blocksCompressed == 0 ? BLAKE3.flagChunkStart : 0
        }

        mutating func update(_ slice: ArraySlice<UInt8>) {
            var idx = slice.startIndex
            while idx < slice.endIndex {
                if blockLen == BLAKE3.blockLen {
                    let words = BLAKE3.wordsFromLEBytes(block)
                    let state = BLAKE3.compress(
                        cv: cv,
                        blockWords: words,
                        counter: chunkCounter,
                        blockLen: UInt32(BLAKE3.blockLen),
                        flags: flags | startFlag()
                    )
                    cv = Array(state[0..<8])
                    blocksCompressed += 1
                    block = Array(repeating: 0, count: 64)
                    blockLen = 0
                }
                let want = BLAKE3.blockLen - blockLen
                let take = min(want, slice.endIndex - idx)
                for i in 0..<take {
                    block[blockLen + i] = slice[idx + i]
                }
                blockLen += take
                idx += take
            }
        }

        func output() -> Output {
            let words = BLAKE3.wordsFromLEBytes(block)
            return Output(
                inputCV: cv,
                blockWords: words,
                counter: chunkCounter,
                blockLen: UInt32(blockLen),
                flags: flags | startFlag() | BLAKE3.flagChunkEnd
            )
        }
    }

    private var chunkState: ChunkState
    private let keyWords: [UInt32]
    private var cvStack: [[UInt32]] = []
    private let flags: UInt32

    public init() {
        self.keyWords = Self.iv
        self.flags = 0
        self.chunkState = ChunkState(keyWords: Self.iv, chunkCounter: 0, flags: 0)
    }

    public init(deriveKeyContext context: String) {
        var ctxHasher = BLAKE3(keyWords: Self.iv, flags: Self.flagDeriveKeyContext)
        ctxHasher.update(Data(context.utf8))
        let ctxKey = ctxHasher.finalize()
        let derivedWords = Self.wordsFromLEBytes(Array(ctxKey))
        self.keyWords = derivedWords
        self.flags = Self.flagDeriveKeyMaterial
        self.chunkState = ChunkState(keyWords: derivedWords, chunkCounter: 0, flags: Self.flagDeriveKeyMaterial)
    }

    private init(keyWords: [UInt32], flags: UInt32) {
        self.keyWords = keyWords
        self.flags = flags
        self.chunkState = ChunkState(keyWords: keyWords, chunkCounter: 0, flags: flags)
    }

    public mutating func update(_ data: Data) {
        update(Array(data))
    }

    public mutating func update(_ bytes: [UInt8]) {
        var idx = 0
        while idx < bytes.count {
            if chunkState.len == Self.chunkLen {
                let chunkCV = chunkState.output().chainingValue()
                let totalChunks = chunkState.chunkCounter + 1
                addChunkCV(chunkCV, totalChunks: totalChunks)
                chunkState = ChunkState(keyWords: keyWords, chunkCounter: totalChunks, flags: flags)
            }
            let want = Self.chunkLen - chunkState.len
            let take = min(want, bytes.count - idx)
            chunkState.update(bytes[idx..<(idx + take)])
            idx += take
        }
    }

    public func finalize() -> Data {
        finalizeXOF(length: 32)
    }

    public func finalizeXOF(length: Int) -> Data {
        var output = chunkState.output()
        var parentIdx = cvStack.count
        while parentIdx > 0 {
            parentIdx -= 1
            output = parentOutput(leftCV: cvStack[parentIdx], rightCV: output.chainingValue())
        }
        return output.rootOutputBytes(length: length)
    }

    public static func hash(_ data: Data) -> Data {
        var h = BLAKE3()
        h.update(data)
        return h.finalize()
    }

    public static func deriveKey(context: String, material: Data) -> Data {
        var h = BLAKE3(deriveKeyContext: context)
        h.update(material)
        return h.finalize()
    }

    private mutating func addChunkCV(_ newCV: [UInt32], totalChunks: UInt64) {
        var cv = newCV
        var chunks = totalChunks
        while (chunks & 1) == 0 {
            let left = cvStack.removeLast()
            cv = parentOutput(leftCV: left, rightCV: cv).chainingValue()
            chunks >>= 1
        }
        cvStack.append(cv)
    }

    private func parentOutput(leftCV: [UInt32], rightCV: [UInt32]) -> Output {
        var blockWords = Array(repeating: UInt32(0), count: 16)
        for i in 0..<8 {
            blockWords[i] = leftCV[i]
            blockWords[8 + i] = rightCV[i]
        }
        return Output(
            inputCV: keyWords,
            blockWords: blockWords,
            counter: 0,
            blockLen: UInt32(Self.blockLen),
            flags: Self.flagParent | flags
        )
    }

    @inline(__always)
    private static func rotr(_ x: UInt32, _ n: UInt32) -> UInt32 {
        (x >> n) | (x << (32 - n))
    }

    @inline(__always)
    private static func g(_ s: inout [UInt32], _ a: Int, _ b: Int, _ c: Int, _ d: Int, _ mx: UInt32, _ my: UInt32) {
        s[a] = s[a] &+ s[b] &+ mx
        s[d] = rotr(s[d] ^ s[a], 16)
        s[c] = s[c] &+ s[d]
        s[b] = rotr(s[b] ^ s[c], 12)
        s[a] = s[a] &+ s[b] &+ my
        s[d] = rotr(s[d] ^ s[a], 8)
        s[c] = s[c] &+ s[d]
        s[b] = rotr(s[b] ^ s[c], 7)
    }

    private static func round(_ s: inout [UInt32], _ m: [UInt32]) {
        g(&s, 0, 4, 8, 12, m[0], m[1])
        g(&s, 1, 5, 9, 13, m[2], m[3])
        g(&s, 2, 6, 10, 14, m[4], m[5])
        g(&s, 3, 7, 11, 15, m[6], m[7])
        g(&s, 0, 5, 10, 15, m[8], m[9])
        g(&s, 1, 6, 11, 12, m[10], m[11])
        g(&s, 2, 7, 8, 13, m[12], m[13])
        g(&s, 3, 4, 9, 14, m[14], m[15])
    }

    private static func compress(
        cv: [UInt32],
        blockWords: [UInt32],
        counter: UInt64,
        blockLen: UInt32,
        flags: UInt32
    ) -> [UInt32] {
        var s: [UInt32] = [
            cv[0], cv[1], cv[2], cv[3],
            cv[4], cv[5], cv[6], cv[7],
            iv[0], iv[1], iv[2], iv[3],
            UInt32(truncatingIfNeeded: counter),
            UInt32(truncatingIfNeeded: counter >> 32),
            blockLen,
            flags,
        ]
        var m = blockWords
        for r in 0..<7 {
            round(&s, m)
            if r < 6 {
                var next = Array(repeating: UInt32(0), count: 16)
                for i in 0..<16 { next[i] = m[msgPerm[i]] }
                m = next
            }
        }
        for i in 0..<8 {
            s[i] ^= s[i + 8]
            s[i + 8] ^= cv[i]
        }
        return s
    }

    private static func wordsFromLEBytes(_ bytes: [UInt8]) -> [UInt32] {
        let count = bytes.count / 4
        var words = Array(repeating: UInt32(0), count: count)
        for i in 0..<count {
            let b = i * 4
            words[i] = UInt32(bytes[b])
                | (UInt32(bytes[b + 1]) << 8)
                | (UInt32(bytes[b + 2]) << 16)
                | (UInt32(bytes[b + 3]) << 24)
        }
        return words
    }
}
