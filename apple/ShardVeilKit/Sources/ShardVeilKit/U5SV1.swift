import Compression
import CryptoKit
import Foundation

/// U5SV1 Inner Double-Layer Authenticated Encryption (Layer 1: AES-256-GCM, Layer 2: ChaCha20-Poly1305).
/// Zero-FFI pure Swift CryptoKit implementation byte-for-byte compatible with Rust `shardveil-core::u5sv1`.
public enum MessageKind: UInt8, Codable, Sendable {
    case text = 0x01
    case binary = 0x02
    case file = 0x03
    case tunnelData = 0x10
    case tunnelControl = 0x11
    case heartbeat = 0x20
}

public struct PlainMessage: Equatable, Sendable {
    public let kind: MessageKind
    public let epoch: UInt64
    public let seq: UInt64
    public let timestampMs: UInt64
    public let envelopeId: Data
    public let senderEd25519Pub: Data
    public let body: Data
}

public enum U5SV1 {
    public static let magic = Data("U5SV1".utf8)
    public static let version: UInt8 = 0x01
    public static let suitePlaintextNone: UInt8 = 0x00
    public static let suiteAes256GcmChaCha20Poly1305: UInt8 = 0x01
    public static let headerLen = 76
    private static let plaintextMetaLen = 9 // kind (1B) + timestampMs (8B)
    private static let flagCompressed: UInt8 = 0x01
    private static let flagHasPsk: UInt8 = 0x02
    private static let compressMinBytes = 256

    private static let kdfSaltDomain = Data("U5SV1-KDF-SALT-v1".utf8)
    private static let kdfInfo = Data("U5SV1-DOUBLE-AEAD-KEYS-v1".utf8)
    private static let sigDomain = Data("U5SV1-INNER-ED25519-SIG-v1".utf8)
    private static let l1AadPrefix = Data("U5SV1:L1:AES256GCM:".utf8)
    private static let l2AadPrefix = Data("U5SV1:L2:CHACHA20POLY1305:".utf8)

    public static func seal(
        sender: IdentityKeyPair,
        recipient: PublicIdentity,
        channelId: String,
        epoch: UInt64,
        seq: UInt64,
        kind: MessageKind,
        plaintext: Data,
        psk: Data? = nil,
        minPadding: Int = 32,
        envelopeId explicitId: Data? = nil
    ) throws -> (envelope: Data, envelopeId: Data) {
        let envelopeId: Data
        if let explicitId {
            guard explicitId.count == 16 else {
                throw ShardVeilError.cryptoFailure("envelopeId must be 16 bytes")
            }
            envelopeId = explicitId
        } else {
            envelopeId = try randomBytes(16)
        }

        let ephPriv = Curve25519.KeyAgreement.PrivateKey()
        let ephPub = ephPriv.publicKey.rawRepresentation
        let recipientX = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: recipient.x25519Pub)
        let ephShared = try ephPriv.sharedSecretFromKeyAgreement(with: recipientX)
            .withUnsafeBytes { Data($0) }
        guard !ephShared.allSatisfy({ $0 == 0 }) else {
            throw ShardVeilError.lowOrderSharedSecret
        }
        let staticShared = try sender.staticDH(peer: recipient)

        let keys = deriveLayerKeys(
            ephShared: ephShared,
            staticShared: staticShared,
            psk: psk,
            channelId: channelId,
            epoch: epoch,
            seq: seq,
            envelopeId: envelopeId,
            ephPub: ephPub
        )

        var innerFlags: UInt8 = 0
        var payloadBytes = plaintext
        if plaintext.count >= compressMinBytes,
           let compressed = rawDeflateCompress(plaintext),
           compressed.count < plaintext.count
        {
            innerFlags |= flagCompressed
            payloadBytes = compressed
        }

        let extraPad = Int.random(in: 0..<64)
        let padLen = min(minPadding + extraPad, Int(UInt16.max))
        let padding = try randomBytes(padLen)
        let timestampMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000.0))

        var innerFrame = Data()
        innerFrame.append(kind.rawValue)
        innerFrame.append(innerFlags)
        innerFrame.append(uint64BE(timestampMs))
        innerFrame.append(uint64BE(seq))
        innerFrame.append(sender.publicIdentity.ed25519Pub)
        innerFrame.append(uint32BE(UInt32(payloadBytes.count)))
        innerFrame.append(payloadBytes)
        innerFrame.append(uint16BE(UInt16(padLen)))
        innerFrame.append(padding)

        let sigDigest = buildSigDigest(
            channelId: channelId,
            epoch: epoch,
            seq: seq,
            envelopeId: envelopeId,
            ephPub: ephPub,
            innerBodyWithoutSig: innerFrame
        )
        let sig = try sender.sign(sigDigest)
        innerFrame.append(sig)

        // Layer 1 AEAD: AES-256-GCM
        let l1Aad = buildL1Aad(channelId: channelId, epoch: epoch, seq: seq, envelopeId: envelopeId, ephPub: ephPub)
        let l1Sealed = try AES.GCM.seal(
            innerFrame,
            using: SymmetricKey(data: keys.kInner),
            nonce: AES.GCM.Nonce(data: keys.nonceInner),
            authenticating: l1Aad
        )
        var l1CipherWithTag = Data()
        l1CipherWithTag.append(l1Sealed.ciphertext)
        l1CipherWithTag.append(l1Sealed.tag)

        // Outer 76-byte header
        let outerFlags: UInt8 = psk != nil ? flagHasPsk : 0
        let outerCtLen = UInt32(l1CipherWithTag.count + 16)
        var header = Data(capacity: headerLen)
        header.append(magic)
        header.append(version)
        header.append(outerFlags)
        header.append(suiteAes256GcmChaCha20Poly1305)
        header.append(uint64BE(epoch))
        header.append(uint64BE(seq))
        header.append(envelopeId)
        header.append(ephPub)
        header.append(uint32BE(outerCtLen))

        // Layer 2 AEAD: ChaCha20-Poly1305
        let l2Aad = buildL2Aad(header: header)
        let l2Sealed = try ChaChaPoly.seal(
            l1CipherWithTag,
            using: SymmetricKey(data: keys.kOuter),
            nonce: ChaChaPoly.Nonce(data: keys.nonceOuter),
            authenticating: l2Aad
        )

        var out = Data(capacity: header.count + l2Sealed.ciphertext.count + 16)
        out.append(header)
        out.append(l2Sealed.ciphertext)
        out.append(l2Sealed.tag)
        return (out, envelopeId)
    }

    public static func open(
        recipient: IdentityKeyPair,
        expectedSender: PublicIdentity,
        channelId: String,
        psk: Data? = nil,
        envelope: Data
    ) throws -> PlainMessage {
        guard envelope.count >= headerLen + 32 else {
            throw ShardVeilError.cryptoFailure("U5SV1 envelope truncated")
        }
        let header = envelope.subdata(in: 0..<headerLen)
        guard constantTimeEqual(header.subdata(in: 0..<5), magic) else {
            throw ShardVeilError.cryptoFailure("invalid U5SV1 magic")
        }
        guard header[5] == version else {
            throw ShardVeilError.cryptoFailure("unsupported U5SV1 version \(header[5])")
        }
        let outerFlags = header[6]
        guard header[7] == suiteAes256GcmChaCha20Poly1305 else {
            throw ShardVeilError.cryptoFailure("unsupported U5SV1 suite \(header[7])")
        }
        let hasPsk = (outerFlags & flagHasPsk) != 0
        guard hasPsk == (psk != nil) else {
            throw ShardVeilError.cryptoFailure("U5SV1 PSK mismatch")
        }

        let epoch = readUInt64BE(header, at: 8)
        let seq = readUInt64BE(header, at: 16)
        let envelopeId = header.subdata(in: 24..<40)
        let ephPub = header.subdata(in: 40..<72)
        let outerCtLen = Int(readUInt32BE(header, at: 72))

        let outerCt = envelope.subdata(in: headerLen..<envelope.count)
        guard outerCt.count == outerCtLen, outerCt.count >= 16 else {
            throw ShardVeilError.cryptoFailure("U5SV1 outer ciphertext length mismatch")
        }

        let peerEph = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: ephPub)
        let ephShared = try recipient.x25519Private.sharedSecretFromKeyAgreement(with: peerEph)
            .withUnsafeBytes { Data($0) }
        guard !ephShared.allSatisfy({ $0 == 0 }) else {
            throw ShardVeilError.lowOrderSharedSecret
        }
        let staticShared = try recipient.staticDH(peer: expectedSender)

        let keys = deriveLayerKeys(
            ephShared: ephShared,
            staticShared: staticShared,
            psk: psk,
            channelId: channelId,
            epoch: epoch,
            seq: seq,
            envelopeId: envelopeId,
            ephPub: ephPub
        )

        // Open Layer 2: ChaCha20-Poly1305
        let l2Box = try ChaChaPoly.SealedBox(
            nonce: ChaChaPoly.Nonce(data: keys.nonceOuter),
            ciphertext: outerCt.subdata(in: 0..<(outerCt.count - 16)),
            tag: outerCt.subdata(in: (outerCt.count - 16)..<outerCt.count)
        )
        let l1Ct = try ChaChaPoly.open(
            l2Box,
            using: SymmetricKey(data: keys.kOuter),
            authenticating: buildL2Aad(header: header)
        )
        guard l1Ct.count >= 16 else {
            throw ShardVeilError.cryptoFailure("U5SV1 Layer 1 ciphertext truncated")
        }

        // Open Layer 1: AES-256-GCM
        let l1Box = try AES.GCM.SealedBox(
            nonce: AES.GCM.Nonce(data: keys.nonceInner),
            ciphertext: l1Ct.subdata(in: 0..<(l1Ct.count - 16)),
            tag: l1Ct.subdata(in: (l1Ct.count - 16)..<l1Ct.count)
        )
        let inner = try AES.GCM.open(
            l1Box,
            using: SymmetricKey(data: keys.kInner),
            authenticating: buildL1Aad(channelId: channelId, epoch: epoch, seq: seq, envelopeId: envelopeId, ephPub: ephPub)
        )

        let minInner = 1 + 1 + 8 + 8 + 32 + 4 + 2 + 64
        guard inner.count >= minInner else {
            throw ShardVeilError.cryptoFailure("U5SV1 inner frame truncated")
        }
        let sigOff = inner.count - 64
        let innerBody = inner.subdata(in: 0..<sigOff)
        let sig = inner.subdata(in: sigOff..<inner.count)

        guard let kind = MessageKind(rawValue: innerBody[0]) else {
            throw ShardVeilError.cryptoFailure("unknown message kind \(innerBody[0])")
        }
        let innerFlags = innerBody[1]
        let timestampMs = readUInt64BE(innerBody, at: 2)
        let innerSeq = readUInt64BE(innerBody, at: 10)
        guard innerSeq == seq else {
            throw ShardVeilError.cryptoFailure("inner/outer seq mismatch")
        }
        let senderEd = innerBody.subdata(in: 18..<50)
        guard constantTimeEqual(senderEd, expectedSender.ed25519Pub) else {
            throw ShardVeilError.cryptoFailure("inner sender key mismatch")
        }

        let sigDigest = buildSigDigest(
            channelId: channelId,
            epoch: epoch,
            seq: seq,
            envelopeId: envelopeId,
            ephPub: ephPub,
            innerBodyWithoutSig: innerBody
        )
        try expectedSender.verifySignature(sig, for: sigDigest)

        let payloadLen = Int(readUInt32BE(innerBody, at: 50))
        let payloadEnd = 54 + payloadLen
        guard payloadEnd + 2 <= innerBody.count else {
            throw ShardVeilError.cryptoFailure("invalid inner payload bounds")
        }
        let rawPayload = innerBody.subdata(in: 54..<payloadEnd)
        let padLen = Int(readUInt16BE(innerBody, at: payloadEnd))
        guard payloadEnd + 2 + padLen == innerBody.count else {
            throw ShardVeilError.cryptoFailure("invalid padding length")
        }

        let body: Data
        if (innerFlags & flagCompressed) != 0 {
            body = try rawDeflateDecompress(rawPayload)
        } else {
            body = rawPayload
        }

        return PlainMessage(
            kind: kind,
            epoch: epoch,
            seq: seq,
            timestampMs: timestampMs,
            envelopeId: envelopeId,
            senderEd25519Pub: senderEd,
            body: body
        )
    }

    /// Frame a plaintext payload WITHOUT encryption (`suite = 0x00`) for private-ACL cloud buckets.
    public static func sealPlaintext(
        sender: IdentityKeyPair,
        epoch: UInt64,
        seq: UInt64,
        kind: MessageKind,
        plaintext: Data,
        envelopeId explicitId: Data? = nil
    ) throws -> (envelope: Data, envelopeId: Data) {
        let envelopeId: Data
        if let explicitId {
            guard explicitId.count == 16 else {
                throw ShardVeilError.cryptoFailure("envelopeId must be 16 bytes")
            }
            envelopeId = explicitId
        } else {
            envelopeId = try randomBytes(16)
        }

        var outerFlags: UInt8 = 0
        var payloadBytes = plaintext
        if plaintext.count >= compressMinBytes,
           let compressed = rawDeflateCompress(plaintext),
           compressed.count < plaintext.count
        {
            outerFlags |= flagCompressed
            payloadBytes = compressed
        }

        let timestampMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000.0))
        let frameLen = UInt32(plaintextMetaLen + payloadBytes.count)

        var out = Data(capacity: headerLen + plaintextMetaLen + payloadBytes.count)
        out.append(magic)
        out.append(version)
        out.append(outerFlags)
        out.append(suitePlaintextNone)
        out.append(uint64BE(epoch))
        out.append(uint64BE(seq))
        out.append(envelopeId)
        out.append(sender.publicIdentity.ed25519Pub)
        out.append(uint32BE(frameLen))
        out.append(kind.rawValue)
        out.append(uint64BE(timestampMs))
        out.append(payloadBytes)
        return (out, envelopeId)
    }

    /// Open an unencrypted `U5SV1` plaintext frame (`suite = 0x00`).
    /// Only invoked when the local channel explicitly opts into `EncryptionMode.none`.
    public static func openPlaintext(
        expectedSender: PublicIdentity,
        envelope: Data
    ) throws -> PlainMessage {
        guard envelope.count >= headerLen + plaintextMetaLen else {
            throw ShardVeilError.cryptoFailure("U5SV1 plaintext frame truncated")
        }
        let header = envelope.subdata(in: 0..<headerLen)
        guard constantTimeEqual(header.subdata(in: 0..<5), magic) else {
            throw ShardVeilError.cryptoFailure("invalid U5SV1 magic")
        }
        guard header[5] == version else {
            throw ShardVeilError.cryptoFailure("unsupported U5SV1 version \(header[5])")
        }
        let outerFlags = header[6]
        guard header[7] == suitePlaintextNone else {
            throw ShardVeilError.cryptoFailure("expected plaintext suite 0x00, got \(header[7])")
        }

        let epoch = readUInt64BE(header, at: 8)
        let seq = readUInt64BE(header, at: 16)
        let envelopeId = header.subdata(in: 24..<40)
        let senderEd = header.subdata(in: 40..<72)
        guard constantTimeEqual(senderEd, expectedSender.ed25519Pub) else {
            throw ShardVeilError.cryptoFailure("U5SV1 plaintext sender identity mismatch")
        }
        let frameLen = Int(readUInt32BE(header, at: 72))
        let frame = envelope.subdata(in: headerLen..<envelope.count)
        guard frame.count == frameLen, frame.count >= plaintextMetaLen else {
            throw ShardVeilError.cryptoFailure("U5SV1 plaintext frame length mismatch")
        }

        guard let kind = MessageKind(rawValue: frame[0]) else {
            throw ShardVeilError.cryptoFailure("unknown message kind \(frame[0])")
        }
        let timestampMs = readUInt64BE(frame, at: 1)
        let rawPayload = frame.subdata(in: plaintextMetaLen..<frame.count)
        let body: Data
        if (outerFlags & flagCompressed) != 0 {
            body = try rawDeflateDecompress(rawPayload)
        } else {
            body = rawPayload
        }

        return PlainMessage(
            kind: kind,
            epoch: epoch,
            seq: seq,
            timestampMs: timestampMs,
            envelopeId: envelopeId,
            senderEd25519Pub: senderEd,
            body: body
        )
    }

    private struct LayerKeys {
        let kInner: Data
        let nonceInner: Data
        let kOuter: Data
        let nonceOuter: Data
    }

    private static func deriveLayerKeys(
        ephShared: Data,
        staticShared: Data,
        psk: Data?,
        channelId: String,
        epoch: UInt64,
        seq: UInt64,
        envelopeId: Data,
        ephPub: Data
    ) -> LayerKeys {
        var ikm = Data()
        ikm.append(ephShared)
        ikm.append(staticShared)
        if let psk { ikm.append(psk) }

        var h = SHA256()
        h.update(data: kdfSaltDomain)
        let chBytes = Data(channelId.utf8)
        h.update(data: uint32BE(UInt32(chBytes.count)))
        h.update(data: chBytes)
        h.update(data: uint64BE(epoch))
        h.update(data: uint64BE(seq))
        h.update(data: envelopeId)
        h.update(data: ephPub)
        let salt = Data(h.finalize())

        let okm = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: ikm),
            salt: salt,
            info: kdfInfo,
            outputByteCount: 88
        ).withUnsafeBytes { Data($0) }

        return LayerKeys(
            kInner: okm.subdata(in: 0..<32),
            nonceInner: okm.subdata(in: 32..<44),
            kOuter: okm.subdata(in: 44..<76),
            nonceOuter: okm.subdata(in: 76..<88)
        )
    }

    private static func buildL1Aad(channelId: String, epoch: UInt64, seq: UInt64, envelopeId: Data, ephPub: Data) -> Data {
        var out = Data()
        out.append(l1AadPrefix)
        let ch = Data(channelId.utf8)
        out.append(uint32BE(UInt32(ch.count)))
        out.append(ch)
        out.append(uint64BE(epoch))
        out.append(uint64BE(seq))
        out.append(envelopeId)
        out.append(ephPub)
        return out
    }

    private static func buildL2Aad(header: Data) -> Data {
        var out = Data()
        out.append(l2AadPrefix)
        out.append(header)
        return out
    }

    private static func buildSigDigest(
        channelId: String,
        epoch: UInt64,
        seq: UInt64,
        envelopeId: Data,
        ephPub: Data,
        innerBodyWithoutSig: Data
    ) -> Data {
        var h = SHA256()
        h.update(data: sigDomain)
        let ch = Data(channelId.utf8)
        h.update(data: uint32BE(UInt32(ch.count)))
        h.update(data: ch)
        h.update(data: uint64BE(epoch))
        h.update(data: uint64BE(seq))
        h.update(data: envelopeId)
        h.update(data: ephPub)
        h.update(data: innerBodyWithoutSig)
        return Data(h.finalize())
    }

    /// RFC 1951 raw DEFLATE using Apple Compression (`COMPRESSION_ZLIB` has no zlib wrapper).
    private static func rawDeflateCompress(_ input: Data) -> Data? {
        guard !input.isEmpty else { return Data() }
        let dstCapacity = max(input.count + 64, 1024)
        var dst = Data(count: dstCapacity)
        let written: Int = dst.withUnsafeMutableBytes { dstPtr in
            input.withUnsafeBytes { srcPtr in
                guard let d = dstPtr.bindMemory(to: UInt8.self).baseAddress,
                      let s = srcPtr.bindMemory(to: UInt8.self).baseAddress else { return 0 }
                return compression_encode_buffer(d, dstCapacity, s, input.count, nil, COMPRESSION_ZLIB)
            }
        }
        guard written > 0 else { return nil }
        dst.count = written
        return dst
    }

    private static func rawDeflateDecompress(_ input: Data) throws -> Data {
        guard !input.isEmpty else { return Data() }
        var capacity = max(input.count * 4, 4096)
        let maxCap = 64 * 1024 * 1024
        while capacity <= maxCap {
            var dst = Data(count: capacity)
            let decoded: Int = dst.withUnsafeMutableBytes { dstPtr in
                input.withUnsafeBytes { srcPtr in
                    guard let d = dstPtr.bindMemory(to: UInt8.self).baseAddress,
                          let s = srcPtr.bindMemory(to: UInt8.self).baseAddress else { return 0 }
                    return compression_decode_buffer(d, capacity, s, input.count, nil, COMPRESSION_ZLIB)
                }
            }
            if decoded > 0 && decoded < capacity {
                dst.count = decoded
                return dst
            }
            capacity *= 2
        }
        throw ShardVeilError.cryptoFailure("DEFLATE decompression failed or exceeded limit")
    }
}
