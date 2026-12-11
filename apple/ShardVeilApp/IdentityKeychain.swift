import Foundation
import Security
import ShardVeilKit

enum IdentityStore {
    private static let service = "io.github.m9rco.shardveil.identity"
    private static let account = "master-seed-v1"
    private static let fallbackDefaultsKey = "shardveil.master_seed.fallback.b64"

    static func loadOrCreate() -> IdentityKeyPair {
        if let seed = loadSeedFromKeychain(), let id = try? IdentityKeyPair(masterSeed: seed) {
            return id
        }
        if let b64 = UserDefaults.standard.string(forKey: fallbackDefaultsKey),
           let id = try? IdentityKeyPair.fromMasterSeedBase64(b64)
        {
            return id
        }
        let fresh = try! IdentityKeyPair.generate()
        save(fresh)
        return fresh
    }

    static func save(_ identity: IdentityKeyPair) {
        let seed = identity.masterSeed
        let deleteQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(deleteQuery as CFDictionary)

        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: seed,
        ]
        let status = SecItemAdd(addQuery as CFDictionary, nil)
        if status != errSecSuccess {
            // Fallback for unsigned local/CI builds without Keychain entitlements
            UserDefaults.standard.set(identity.masterSeedBase64, forKey: fallbackDefaultsKey)
        } else {
            UserDefaults.standard.removeObject(forKey: fallbackDefaultsKey)
        }
    }

    private static func loadSeedFromKeychain() -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else { return nil }
        return result as? Data
    }
}

enum ClipboardHelper {
    static func copy(_ text: String) {
        #if os(iOS)
        UIPasteboard.general.string = text
        #elseif os(macOS)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        #endif
    }

    static func paste() -> String? {
        #if os(iOS)
        return UIPasteboard.general.string
        #elseif os(macOS)
        return NSPasteboard.general.string(forType: .string)
        #endif
    }
}

#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif
