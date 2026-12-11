import Foundation
import NetworkExtension
import os.log

/// Optional Apple `NEPacketTunnelProvider` skeleton for running ShardVeil Serverless / SS-over-WS
/// traffic interception as a native system VPN on iOS 17+ / macOS 14+.
///
/// NOTE: Kept outside the default unsigned CI build target (`apple/project.yml`) because Apple
/// requires a paid Developer Team ID with the `com.apple.developer.networking.networkextension`
/// (`packet-tunnel-provider`) entitlement and matching App Group (`group.io.github.m9rco.shardveil`).
/// See `apple/ShardVeilTunnelExtension/README.md` for activation steps.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let logger = Logger(subsystem: "io.github.m9rco.shardveil.tunnel", category: "PacketTunnel")
    private let appGroupId = "group.io.github.m9rco.shardveil"
    private let profileKey = "serverless_proxy_profile"

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        logger.info("Starting ShardVeil NEPacketTunnelProvider...")

        let profileData = UserDefaults(suiteName: appGroupId)?.data(forKey: profileKey)
        let localPort = extractLocalPort(from: profileData) ?? 10808

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "198.18.0.1")
        let ipv4 = NEIPv4Settings(addresses: ["198.18.0.2"], subnetMasks: ["255.255.255.0"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4
        settings.mtu = 1420

        // Route HTTP/HTTPS apps through the in-extension loopback proxy listener once embedded core
        // (UniFFI / Rust staticlib or Swift WebSocket bridge) binds `127.0.0.1:<localPort>`.
        let proxySettings = NEProxySettings()
        proxySettings.httpEnabled = true
        proxySettings.httpServer = NEProxyServer(address: "127.0.0.1", port: localPort)
        proxySettings.httpsEnabled = true
        proxySettings.httpsServer = NEProxyServer(address: "127.0.0.1", port: localPort)
        proxySettings.matchDomains = [""]
        settings.proxySettings = proxySettings

        let dns = NEDNSSettings(servers: ["1.1.1.1", "8.8.8.8"])
        dns.matchDomains = [""]
        settings.dnsSettings = dns

        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error {
                self?.logger.error("Failed to apply tunnel settings: \(error.localizedDescription, privacy: .public)")
                completionHandler(error)
                return
            }
            self?.logger.info("ShardVeil tunnel settings applied (local proxy port=\(localPort))")
            completionHandler(nil)
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        logger.info("Stopping ShardVeil NEPacketTunnelProvider (reason=\(reason.rawValue))")
        completionHandler()
    }

    override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        if let msg = String(data: messageData, encoding: .utf8), msg == "status" {
            let reply = Data("{\"running\":true,\"provider\":\"ShardVeilTunnelExtension\"}".utf8)
            completionHandler?(reply)
            return
        }
        completionHandler?(nil)
    }

    private func extractLocalPort(from data: Data?) -> Int? {
        guard let data,
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let port = json["localListenPort"] as? Int,
              (1024...65535).contains(port)
        else {
            return nil
        }
        return port
    }
}
