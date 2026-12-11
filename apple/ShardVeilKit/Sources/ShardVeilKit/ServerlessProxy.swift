import Foundation

/// Serverless & WebSocket proxy exit modes supported across ShardVeil desktop and Apple clients.
public enum ServerlessExitMode: String, Codable, CaseIterable, Identifiable, Sendable {
    /// Entry 1C: Standard Shadowsocks AEAD (`aes-256-gcm`) over WebSocket (`v2ray-plugin` / SIP003).
    case ssWs = "ss_ws"
    /// Entry 1B: Direct Worker WebSocket binary framing (`Bearer` token auth).
    case cfWorkerWs = "cf_worker"
    /// Entry 1A: Pure S3 / R2 object long-poll (`U5SV1` + `AONT` + `.idex`).
    case r2S3LongPoll = "s3_channel"

    public var id: String { rawValue }

    public var displayTitle: String {
        switch self {
        case .ssWs:
            return "Entry 1C · SS-over-WS"
        case .cfWorkerWs:
            return "Entry 1B · Worker WS"
        case .r2S3LongPoll:
            return "Entry 1A · R2 S3 对象代理"
        }
    }

    public var shortBadge: String {
        switch self {
        case .ssWs: return "1C SS-WS"
        case .cfWorkerWs: return "1B Direct WS"
        case .r2S3LongPoll: return "1A R2 S3"
        }
    }

    public var summaryDescription: String {
        switch self {
        case .ssWs:
            return "标准 Shadowsocks AEAD (aes-256-gcm) + v2ray-plugin WebSocket。可直接生成 ss:// 二维码供 Shadowrocket / Stash / Surge / Clash Mi 扫码免签全局代理，也可配合自建 `shardveil ss-server` 使用。"
        case .cfWorkerWs:
            return "Cloudflare Workers 原生 WebSocket 出口（Bearer Token 鉴权 + 零磁盘直连）。适合在 macOS / Windows / Linux 上通过 `shardveil-desktop` 或 `shardveil proxy-client --cf-worker` 直连。"
        case .r2S3LongPoll:
            return "纯 S3 / R2 对象中继出口（U5SV1 + AONT + .idex），客户端仅访问云对象存储域名，适合极高隐蔽度场景。"
        }
    }
}

/// Persisted Serverless Proxy Exit profile shared between ShardVeilApp and the optional
/// `NEPacketTunnelProvider` App Group (`group.io.github.m9rco.shardveil`).
public struct ServerlessProxyProfile: Codable, Identifiable, Equatable, Hashable, Sendable {
    public var id: UUID
    public var name: String
    public var mode: ServerlessExitMode
    public var endpointUrl: String
    public var passwordOrToken: String
    public var s3ChannelName: String
    public var localListenPort: Int

    public init(
        id: UUID = UUID(),
        name: String = "ShardVeil-Exit",
        mode: ServerlessExitMode = .ssWs,
        endpointUrl: String = "",
        passwordOrToken: String = "",
        s3ChannelName: String = "cf-exit",
        localListenPort: Int = 10808
    ) {
        self.id = id
        self.name = name
        self.mode = mode
        self.endpointUrl = endpointUrl
        self.passwordOrToken = passwordOrToken
        self.s3ChannelName = s3ChannelName
        self.localListenPort = localListenPort
    }

    public static let `default` = ServerlessProxyProfile()
}

/// Standard Shadowsocks + `v2ray-plugin` (SIP002/SIP003) configuration bundle exported for
/// Shadowrocket, Stash, Surge, Clash Meta / Mihomo, Sing-box, and v2rayN.
public struct SSClientExportBundle: Equatable, Sendable {
    public let cipher: String
    public let server: String
    public let port: Int
    public let tls: Bool
    public let path: String
    public let ssUri: String
    public let clashYaml: String
    public let singboxJson: String
}

public enum ServerlessProxyError: Error, LocalizedError, Equatable {
    case emptyEndpoint
    case invalidURL(String)
    case unsupportedScheme(String)
    case missingHost
    case emptyPassword

    public var errorDescription: String? {
        switch self {
        case .emptyEndpoint:
            return "请填写出口端点 URL（例如 wss://sv.example.com/ss）"
        case .invalidURL(let raw):
            return "无效的 URL：\(raw)"
        case .unsupportedScheme(let scheme):
            return "不支持的协议 '\(scheme)'，请使用 wss://、ws://、https:// 或 http://"
        case .missingHost:
            return "URL 缺少有效主机名"
        case .emptyPassword:
            return "Shadowsocks 密码不能为空"
        }
    }
}

public enum ServerlessProxyExporter {
    public static let ssCipher = "aes-256-gcm"

    /// RFC 3986 unreserved characters (`A-Z a-z 0-9 - _ . ~`), matching JS `encodeURIComponent`
    /// and Rust `URI_COMPONENT` so `v2ray-plugin` preserves its literal hyphen.
    public static func percentEncodeURIComponent(_ value: String) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-_.~")
        return value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value
    }

    /// Normalize `https://`, `http://`, `wss://`, or `ws://` into a WebSocket URL with a default path.
    public static func normalizeWsURL(_ raw: String, defaultPath: String = "/ss") throws -> URL {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw ServerlessProxyError.emptyEndpoint
        }
        guard var comps = URLComponents(string: trimmed) else {
            throw ServerlessProxyError.invalidURL(trimmed)
        }
        let scheme = (comps.scheme ?? "").lowercased()
        switch scheme {
        case "wss", "ws":
            comps.scheme = scheme
        case "https":
            comps.scheme = "wss"
        case "http":
            comps.scheme = "ws"
        default:
            throw ServerlessProxyError.unsupportedScheme(scheme)
        }
        guard let host = comps.host, !host.isEmpty else {
            throw ServerlessProxyError.missingHost
        }
        if comps.path.isEmpty || comps.path == "/" {
            comps.path = defaultPath.hasPrefix("/") ? defaultPath : "/\(defaultPath)"
        }
        guard let url = comps.url else {
            throw ServerlessProxyError.invalidURL(trimmed)
        }
        return url
    }

    /// Build byte-for-byte compatible SIP002/SIP003 `ss://` URI, Clash Meta YAML, and Sing-box JSON.
    public static func buildSSBundle(
        endpointUrl: String,
        password: String,
        tag: String = "ShardVeil-CF"
    ) throws -> SSClientExportBundle {
        let cleanPassword = password.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanPassword.isEmpty else {
            throw ServerlessProxyError.emptyPassword
        }
        let normalized = try normalizeWsURL(endpointUrl, defaultPath: "/ss")
        guard let comps = URLComponents(url: normalized, resolvingAgainstBaseURL: false),
              let host = comps.host, !host.isEmpty
        else {
            throw ServerlessProxyError.missingHost
        }

        let tls = normalized.scheme?.lowercased() == "wss"
        let port = comps.port ?? (tls ? 443 : 80)
        let path = comps.path.isEmpty ? "/ss" : comps.path
        let cleanTag = tag.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? "ShardVeil-CF"
            : tag.trimmingCharacters(in: .whitespacesAndNewlines)

        let rawUserinfo = "\(ssCipher):\(cleanPassword)"
        let userinfoB64 = Data(rawUserinfo.utf8)
            .base64EncodedString()
            .replacingOccurrences(of: "=", with: "")

        var pluginParts = ["v2ray-plugin"]
        if tls {
            pluginParts.append("tls")
        }
        pluginParts.append("mux=0")
        pluginParts.append("mode=websocket")
        pluginParts.append("host=\(host)")
        pluginParts.append("path=\(path)")

        let pluginEnc = percentEncodeURIComponent(pluginParts.joined(separator: ";"))
        let tagEnc = percentEncodeURIComponent(cleanTag)
        let ssUri = "ss://\(userinfoB64)@\(host):\(port)/?plugin=\(pluginEnc)#\(tagEnc)"

        let clashYaml = """
        - name: "\(cleanTag)"
          type: ss
          server: \(host)
          port: \(port)
          cipher: \(ssCipher)
          password: "\(cleanPassword)"
          udp: false
          plugin: v2ray-plugin
          plugin-opts:
            mode: websocket
            tls: \(tls ? "true" : "false")
            host: \(host)
            path: "\(path)"
            mux: false
        """

        let pluginOptsSb = tls
            ? "tls;mux=0;mode=websocket;host=\(host);path=\(path)"
            : "mux=0;mode=websocket;host=\(host);path=\(path)"

        let singboxObj: [String: Any] = [
            "type": "shadowsocks",
            "tag": cleanTag,
            "server": host,
            "server_port": port,
            "method": ssCipher,
            "password": cleanPassword,
            "plugin": "v2ray-plugin",
            "plugin_opts": pluginOptsSb,
        ]
        let sbData = try JSONSerialization.data(
            withJSONObject: singboxObj,
            options: [.prettyPrinted, .sortedKeys]
        )
        let singboxJson = String(data: sbData, encoding: .utf8) ?? "{}"

        return SSClientExportBundle(
            cipher: ssCipher,
            server: host,
            port: port,
            tls: tls,
            path: path,
            ssUri: ssUri,
            clashYaml: clashYaml,
            singboxJson: singboxJson
        )
    }

    /// Generate the equivalent desktop CLI command for cross-device handoff.
    public static func desktopCliCommand(for profile: ServerlessProxyProfile) -> String {
        let port = max(1, min(65535, profile.localListenPort))
        switch profile.mode {
        case .ssWs:
            let url = profile.endpointUrl.trimmingCharacters(in: .whitespacesAndNewlines)
            let pass = profile.passwordOrToken.trimmingCharacters(in: .whitespacesAndNewlines)
            return "shardveil proxy-client --ss-ws \"\(url)\" --ss-password \"\(pass)\" --listen 127.0.0.1:\(port)"
        case .cfWorkerWs:
            let url = profile.endpointUrl.trimmingCharacters(in: .whitespacesAndNewlines)
            let tok = profile.passwordOrToken.trimmingCharacters(in: .whitespacesAndNewlines)
            return "shardveil proxy-client --cf-worker \"\(url)\" --worker-token \"\(tok)\" --listen 127.0.0.1:\(port)"
        case .r2S3LongPoll:
            let ch = profile.s3ChannelName.trimmingCharacters(in: .whitespacesAndNewlines)
            return "shardveil proxy-client \(ch.isEmpty ? "cf-exit" : ch) --listen 127.0.0.1:\(port)"
        }
    }
}

/// Live reachability probe result for `/_shardveil/healthz` and WebSocket upgrade.
public struct EdgeProbeResult: Equatable, Sendable {
    public let healthOk: Bool
    public let healthStatusCode: Int?
    public let healthRttMs: Int?
    public let wsUpgradeOk: Bool
    public let wsRttMs: Int?
    public let serviceName: String?
    public let detail: String
}

/// Performs live HTTP `/_shardveil/healthz` RTT and WebSocket handshake checks directly from iOS / macOS.
public enum ServerlessEdgeProbe {
    public static func probe(profile: ServerlessProxyProfile) async -> EdgeProbeResult {
        if profile.mode == .r2S3LongPoll {
            return EdgeProbeResult(
                healthOk: true,
                healthStatusCode: nil,
                healthRttMs: nil,
                wsUpgradeOk: false,
                wsRttMs: nil,
                serviceName: "s3-object-relay",
                detail: "Entry 1A 通过左侧「多云 P2P 通道」验证 S3 / R2 桶连通性，无需 WebSocket 端点。"
            )
        }

        let defaultPath = profile.mode == .ssWs ? "/ss" : "/ws"
        guard let wsUrl = try? ServerlessProxyExporter.normalizeWsURL(
            profile.endpointUrl,
            defaultPath: defaultPath
        ) else {
            return EdgeProbeResult(
                healthOk: false,
                healthStatusCode: nil,
                healthRttMs: nil,
                wsUpgradeOk: false,
                wsRttMs: nil,
                serviceName: nil,
                detail: "端点 URL 无效，请填写如 wss://sv.example.com\(defaultPath)"
            )
        }

        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 10
        config.timeoutIntervalForResource = 12
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }

        // 1. Probe `/_shardveil/healthz`
        var healthOk = false
        var healthStatus: Int? = nil
        var healthMs: Int? = nil
        var serviceName: String? = nil
        var notes: [String] = []

        if var healthComps = URLComponents(url: wsUrl, resolvingAgainstBaseURL: false) {
            healthComps.scheme = (wsUrl.scheme?.lowercased() == "wss") ? "https" : "http"
            healthComps.path = "/_shardveil/healthz"
            healthComps.query = nil
            if let healthUrl = healthComps.url {
                let t0 = Date()
                do {
                    let (data, resp) = try await session.data(from: healthUrl)
                    healthMs = Int(Date().timeIntervalSince(t0) * 1000)
                    if let httpResp = resp as? HTTPURLResponse {
                        healthStatus = httpResp.statusCode
                        healthOk = (200..<300).contains(httpResp.statusCode)
                        if !healthOk {
                            notes.append("healthz 返回 HTTP \(httpResp.statusCode)")
                        }
                    }
                    if let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                       let svc = json["service"] as? String
                    {
                        serviceName = svc
                    }
                } catch {
                    notes.append("healthz 请求失败：\(error.localizedDescription)")
                }
            }
        }

        // 2. Probe WebSocket upgrade & Ping handshake
        var wsOk = false
        var wsMs: Int? = nil
        var wsReq = URLRequest(url: wsUrl)
        wsReq.timeoutInterval = 10
        if profile.mode == .cfWorkerWs {
            let tok = profile.passwordOrToken.trimmingCharacters(in: .whitespacesAndNewlines)
            if !tok.isEmpty {
                wsReq.setValue("Bearer \(tok)", forHTTPHeaderField: "Authorization")
            }
        }

        let wsTask = session.webSocketTask(with: wsReq)
        let wsStart = Date()
        wsTask.resume()
        let pingErr: Error? = await withCheckedContinuation { cont in
            wsTask.sendPing { err in
                cont.resume(returning: err)
            }
        }
        wsMs = Int(Date().timeIntervalSince(wsStart) * 1000)
        wsTask.cancel(with: .normalClosure, reason: nil)

        if let pingErr {
            notes.append("WS 握手未就绪：\(pingErr.localizedDescription)")
        } else {
            wsOk = true
        }

        let summary: String
        if healthOk && wsOk {
            summary = "出口在线：healthz \(healthMs ?? 0) ms，WebSocket 握手 \(wsMs ?? 0) ms"
        } else if notes.isEmpty {
            summary = "探测完成"
        } else {
            summary = notes.joined(separator: " · ")
        }

        return EdgeProbeResult(
            healthOk: healthOk,
            healthStatusCode: healthStatus,
            healthRttMs: healthMs,
            wsUpgradeOk: wsOk,
            wsRttMs: wsMs,
            serviceName: serviceName,
            detail: summary
        )
    }
}
