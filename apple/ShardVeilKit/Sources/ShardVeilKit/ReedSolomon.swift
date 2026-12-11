import Foundation

/// Pure-Swift systematic GF(2^8) Reed-Solomon erasure coder (`0x11D` primitive polynomial).
/// Uses the exact same Vandermonde-derived systematic generator matrix as Rust `reed-solomon-erasure` v6
/// so Swift and Rust shards are 100% interoperable byte-for-byte.
public struct ReedSolomonGF256: Sendable {
    public let dataShards: Int
    public let parityShards: Int
    public var totalShards: Int { dataShards + parityShards }

    /// Full `totalShards x dataShards` systematic coding matrix (top `dataShards` rows = identity).
    private let matrix: [[UInt8]]

    // GF(2^8) log/exp lookup tables for primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
    private static let gfTables: (exp: [UInt8], log: [Int]) = {
        var exp = [UInt8](repeating: 0, count: 512)
        var log = [Int](repeating: 0, count: 256)
        var x = 1
        for i in 0..<255 {
            exp[i] = UInt8(x)
            exp[i + 255] = UInt8(x)
            log[x] = i
            x <<= 1
            if (x & 0x100) != 0 {
                x ^= 0x11D
            }
        }
        return (exp, log)
    }()

    @inline(__always)
    private static func gfMul(_ a: UInt8, _ b: UInt8) -> UInt8 {
        if a == 0 || b == 0 { return 0 }
        let idx = gfTables.log[Int(a)] + gfTables.log[Int(b)]
        return gfTables.exp[idx]
    }

    @inline(__always)
    private static func gfDiv(_ a: UInt8, _ b: UInt8) throws -> UInt8 {
        guard b != 0 else { throw ShardVeilError.shardFailure("GF(2^8) division by zero") }
        if a == 0 { return 0 }
        var diff = gfTables.log[Int(a)] - gfTables.log[Int(b)]
        if diff < 0 { diff += 255 }
        return gfTables.exp[diff]
    }

    @inline(__always)
    private static func gfExp(_ base: UInt8, _ power: Int) -> UInt8 {
        if power == 0 { return 1 }
        if base == 0 { return 0 }
        let logBase = gfTables.log[Int(base)]
        return gfTables.exp[(logBase * power) % 255]
    }

    public init(dataShards: Int, parityShards: Int) throws {
        guard dataShards >= 1, parityShards >= 1, dataShards + parityShards <= 255 else {
            throw ShardVeilError.shardFailure(
                "invalid Reed-Solomon parameters: data=\(dataShards), parity=\(parityShards)"
            )
        }
        self.dataShards = dataShards
        self.parityShards = parityShards

        // 1. Vandermonde matrix V (total x data): V[r][c] = r^c in GF(2^8)
        let total = dataShards + parityShards
        var v = [[UInt8]](repeating: [UInt8](repeating: 0, count: dataShards), count: total)
        for r in 0..<total {
            for c in 0..<dataShards {
                v[r][c] = Self.gfExp(UInt8(r), c)
            }
        }
        // 2. Invert top (data x data) square submatrix
        let top = Array(v[0..<dataShards])
        let topInv = try Self.invertMatrix(top)
        // 3. Coding matrix M = V * top^{-1} (top data rows become identity)
        self.matrix = Self.multiplyMatrices(v, topInv)
    }

    /// Generate `parityShards` parity buffers matching `dataShards` equal-length data buffers.
    public func encodeParity(data: [Data]) throws -> [Data] {
        guard data.count == dataShards else {
            throw ShardVeilError.shardFailure("expected \(dataShards) data shards, got \(data.count)")
        }
        let shardLen = data[0].count
        guard data.allSatisfy({ $0.count == shardLen }) else {
            throw ShardVeilError.shardFailure("all RS data shards must have equal length")
        }

        let dataArrays = data.map { Array($0) }
        var parities: [Data] = []
        parities.reserveCapacity(parityShards)

        for p in 0..<parityShards {
            let row = matrix[dataShards + p]
            var out = [UInt8](repeating: 0, count: shardLen)
            for c in 0..<dataShards {
                let coeff = row[c]
                if coeff == 0 { continue }
                let src = dataArrays[c]
                if coeff == 1 {
                    for i in 0..<shardLen {
                        out[i] ^= src[i]
                    }
                } else {
                    let logCoeff = Self.gfTables.log[Int(coeff)]
                    let expTable = Self.gfTables.exp
                    let logTable = Self.gfTables.log
                    for i in 0..<shardLen {
                        let b = src[i]
                        if b != 0 {
                            out[i] ^= expTable[logCoeff + logTable[Int(b)]]
                        }
                    }
                }
            }
            parities.append(Data(out))
        }
        return parities
    }

    /// Reconstruct missing systematic data shards in-place given `shards` of length `dataShards + parityShards`.
    public func reconstructData(_ shards: inout [Data?]) throws {
        guard shards.count == totalShards else {
            throw ShardVeilError.shardFailure("expected \(totalShards) coded shard slots")
        }
        var missingData: [Int] = []
        for i in 0..<dataShards where shards[i] == nil {
            missingData.append(i)
        }
        if missingData.isEmpty { return }

        var presentIndices: [Int] = []
        var shardLen: Int?
        for i in 0..<totalShards {
            if let s = shards[i] {
                if let expected = shardLen {
                    guard s.count == expected else {
                        throw ShardVeilError.shardFailure("inconsistent shard lengths in RS reconstruction")
                    }
                } else {
                    shardLen = s.count
                }
                presentIndices.append(i)
                if presentIndices.count == dataShards { break }
            }
        }

        guard presentIndices.count == dataShards, let len = shardLen else {
            throw ShardVeilError.shardFailure(
                "insufficient coded shards for RS recovery: need \(dataShards), have \(presentIndices.count)"
            )
        }

        // Build K x K submatrix from the K present rows and invert it
        var subMatrix: [[UInt8]] = []
        subMatrix.reserveCapacity(dataShards)
        var presentData: [[UInt8]] = []
        presentData.reserveCapacity(dataShards)
        for idx in presentIndices {
            subMatrix.append(matrix[idx])
            presentData.append(Array(shards[idx]!))
        }

        let decodeMatrix = try Self.invertMatrix(subMatrix)
        let expTable = Self.gfTables.exp
        let logTable = Self.gfTables.log

        for missingIdx in missingData {
            let row = decodeMatrix[missingIdx]
            var recovered = [UInt8](repeating: 0, count: len)
            for c in 0..<dataShards {
                let coeff = row[c]
                if coeff == 0 { continue }
                let src = presentData[c]
                if coeff == 1 {
                    for i in 0..<len {
                        recovered[i] ^= src[i]
                    }
                } else {
                    let logCoeff = logTable[Int(coeff)]
                    for i in 0..<len {
                        let b = src[i]
                        if b != 0 {
                            recovered[i] ^= expTable[logCoeff + logTable[Int(b)]]
                        }
                    }
                }
            }
            shards[missingIdx] = Data(recovered)
        }
    }

    // MARK: - Matrix Algebra over GF(2^8)

    private static func multiplyMatrices(_ a: [[UInt8]], _ b: [[UInt8]]) -> [[UInt8]] {
        let rows = a.count
        let inner = b.count
        let cols = b[0].count
        var out = [[UInt8]](repeating: [UInt8](repeating: 0, count: cols), count: rows)
        for r in 0..<rows {
            for c in 0..<cols {
                var acc: UInt8 = 0
                for k in 0..<inner {
                    acc ^= gfMul(a[r][k], b[k][c])
                }
                out[r][c] = acc
            }
        }
        return out
    }

    private static func invertMatrix(_ input: [[UInt8]]) throws -> [[UInt8]] {
        let n = input.count
        var aug = [[UInt8]](repeating: [UInt8](repeating: 0, count: 2 * n), count: n)
        for r in 0..<n {
            for c in 0..<n {
                aug[r][c] = input[r][c]
            }
            aug[r][n + r] = 1
        }

        // Gauss-Jordan elimination over GF(2^8)
        for col in 0..<n {
            // Find non-zero pivot
            var pivot = col
            while pivot < n && aug[pivot][col] == 0 {
                pivot += 1
            }
            guard pivot < n else {
                throw ShardVeilError.shardFailure("singular GF(2^8) matrix during RS inversion")
            }
            if pivot != col {
                aug.swapAt(col, pivot)
            }

            let pivotVal = aug[col][col]
            if pivotVal != 1 {
                let inv = try gfDiv(1, pivotVal)
                for j in col..<(2 * n) {
                    aug[col][j] = gfMul(aug[col][j], inv)
                }
            }

            for r in 0..<n where r != col {
                let factor = aug[r][col]
                if factor != 0 {
                    for j in col..<(2 * n) {
                        aug[r][j] ^= gfMul(factor, aug[col][j])
                    }
                }
            }
        }

        return aug.map { Array($0[n..<(2 * n)]) }
    }
}
