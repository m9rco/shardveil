import CryptoKit
import Foundation

/// Full AWS Signature Version 4 (`AWS4-HMAC-SHA256`) request signing for S3 & S3-compatible clouds.
public enum SigV4 {
    public static let algorithm = "AWS4-HMAC-SHA256"
    public static let s3Service = "s3"
    public static let unsignedPayload = "UNSIGNED-PAYLOAD"

    public struct SignedHeaders: Sendable {
        public let authorization: String
        public let amzDate: String
        public let contentSha256: String
    }

    public static func awsUriEncode(_ input: String) -> String {
        var out = String()
        out.reserveCapacity(input.utf8.count)
        for byte in input.utf8 {
            let isUnreserved = (byte >= 0x41 && byte <= 0x5A) // A-Z
                || (byte >= 0x61 && byte <= 0x7A) // a-z
                || (byte >= 0x30 && byte <= 0x39) // 0-9
                || byte == 0x2D // -
                || byte == 0x5F // _
                || byte == 0x2E // .
                || byte == 0x7E // ~
            if isUnreserved {
                out.append(Character(UnicodeScalar(byte)))
            } else {
                out.append(String(format: "%%%02X", byte))
            }
        }
        return out
    }

    public static func encodeKeyPath(_ key: String) -> String {
        let trimmed = key.drop(while: { $0 == "/" })
        return trimmed.split(separator: "/", omittingEmptySubsequences: false)
            .map { awsUriEncode(String($0)) }
            .joined(separator: "/")
    }

    public static func canonicalUri(_ rawPath: String) -> String {
        if rawPath.isEmpty || rawPath == "/" {
            return "/"
        }
        let segments = rawPath.split(separator: "/", omittingEmptySubsequences: false).map { seg -> String in
            let s = String(seg)
            let decoded = s.removingPercentEncoding ?? s
            return awsUriEncode(decoded)
        }
        let joined = segments.joined(separator: "/")
        return joined.hasPrefix("/") ? joined : "/\(joined)"
    }

    public static func canonicalQueryString(_ rawQuery: String) -> String {
        if rawQuery.isEmpty { return "" }
        var pairs: [(String, String)] = []
        for part in rawQuery.split(separator: "&") {
            if part.isEmpty { continue }
            let s = String(part)
            let (kRaw, vRaw): (String, String)
            if let eqIdx = s.firstIndex(of: "=") {
                kRaw = String(s[..<eqIdx])
                vRaw = String(s[s.index(after: eqIdx)...])
            } else {
                kRaw = s
                vRaw = ""
            }
            let kDec = kRaw.removingPercentEncoding ?? kRaw
            let vDec = vRaw.removingPercentEncoding ?? vRaw
            pairs.append((awsUriEncode(kDec), awsUriEncode(vDec)))
        }
        pairs.sort { lhs, rhs in
            lhs.0 == rhs.0 ? lhs.1 < rhs.1 : lhs.0 < rhs.0
        }
        return pairs.map { "\($0.0)=\($0.1)" }.joined(separator: "&")
    }

    public static func sha256Hex(_ data: Data) -> String {
        Data(SHA256.hash(data: data)).hexString
    }

    private static func hmacSha256(key: Data, data: Data) -> Data {
        let mac = HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key))
        return Data(mac)
    }

    public static func deriveSigningKey(
        secretKey: String,
        dateStamp: String,
        region: String,
        service: String = s3Service
    ) -> Data {
        let kDate = hmacSha256(key: Data("AWS4\(secretKey)".utf8), data: Data(dateStamp.utf8))
        let kRegion = hmacSha256(key: kDate, data: Data(region.utf8))
        let kService = hmacSha256(key: kRegion, data: Data(service.utf8))
        return hmacSha256(key: kService, data: Data("aws4_request".utf8))
    }

    private static func trimAllHeaderValue(_ val: String) -> String {
        let trimmed = val.trimmingCharacters(in: .whitespaces)
        var out = String()
        out.reserveCapacity(trimmed.count)
        var prevSpace = false
        for ch in trimmed {
            if ch == " " || ch == "\t" {
                if !prevSpace {
                    out.append(" ")
                    prevSpace = true
                }
            } else {
                out.append(ch)
                prevSpace = false
            }
        }
        return out
    }

    public static func signRequest(
        method: String,
        rawPath: String,
        rawQuery: String,
        hostHeader: String,
        extraHeaders: [(String, String)],
        payloadSha256: String,
        accessKey: String,
        secretKey: String,
        region: String,
        now: Date = Date()
    ) -> SignedHeaders {
        let amzFmt = DateFormatter()
        amzFmt.locale = Locale(identifier: "en_US_POSIX")
        amzFmt.timeZone = TimeZone(secondsFromGMT: 0)
        amzFmt.dateFormat = "yyyyMMdd'T'HHmmss'Z'"
        let amzDate = amzFmt.string(from: now)

        let dateFmt = DateFormatter()
        dateFmt.locale = Locale(identifier: "en_US_POSIX")
        dateFmt.timeZone = TimeZone(secondsFromGMT: 0)
        dateFmt.dateFormat = "yyyyMMdd"
        let dateStamp = dateFmt.string(from: now)

        var headerMap: [String: [String]] = [
            "host": [trimAllHeaderValue(hostHeader)],
            "x-amz-content-sha256": [payloadSha256],
            "x-amz-date": [amzDate],
        ]

        for (k, v) in extraHeaders {
            let lk = k.lowercased()
            if lk == "authorization" || lk == "host" || lk == "x-amz-date" || lk == "x-amz-content-sha256" {
                continue
            }
            headerMap[lk, default: []].append(trimAllHeaderValue(v))
        }

        let sortedKeys = headerMap.keys.sorted()
        var canonicalHeaders = ""
        for k in sortedKeys {
            let joined = (headerMap[k] ?? []).joined(separator: ",")
            canonicalHeaders += "\(k):\(joined)\n"
        }
        let signedHeadersStr = sortedKeys.joined(separator: ";")

        let canonUri = canonicalUri(rawPath)
        let canonQs = canonicalQueryString(rawQuery)
        let canonicalRequest = "\(method.uppercased())\n\(canonUri)\n\(canonQs)\n\(canonicalHeaders)\n\(signedHeadersStr)\n\(payloadSha256)"

        let scope = "\(dateStamp)/\(region)/\(s3Service)/aws4_request"
        let stringToSign = "\(algorithm)\n\(amzDate)\n\(scope)\n\(sha256Hex(Data(canonicalRequest.utf8)))"
        let signingKey = deriveSigningKey(secretKey: secretKey, dateStamp: dateStamp, region: region, service: s3Service)
        let signature = hmacSha256(key: signingKey, data: Data(stringToSign.utf8)).hexString

        let authorization = "\(algorithm) Credential=\(accessKey)/\(scope), SignedHeaders=\(signedHeadersStr), Signature=\(signature)"
        return SignedHeaders(
            authorization: authorization,
            amzDate: amzDate,
            contentSha256: payloadSha256
        )
    }
}
