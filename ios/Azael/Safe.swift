import CryptoKit
import Foundation
import Security

/// Protects the stored pairing with a key in the Keychain. That key stays on this
/// iPhone: it goes into no backup and to no other device.
enum Safe {
    private static let item: [CFString: Any] = [
        kSecClass: kSecClassGenericPassword,
        kSecAttrService: "com.azael.companion",
        kSecAttrAccount: "pairing",
    ]

    private static func key(make: Bool) -> SymmetricKey? {
        var query = item
        query[kSecReturnData] = true
        var found: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &found)
        if status == errSecSuccess, let data = found as? Data, data.count == 32 { return SymmetricKey(data: data) }
        guard make, status == errSecItemNotFound else { return nil }
        let new = SymmetricKey(size: .bits256)
        var add = item
        add[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        add[kSecValueData] = new.withUnsafeBytes { Data($0) }
        return SecItemAdd(add as CFDictionary, nil) == errSecSuccess ? new : nil
    }

    static func lock(_ data: Data) -> Data? {
        guard let key = key(make: true) else { return nil }
        return try? AES.GCM.seal(data, using: key).combined
    }

    static func open(_ data: Data) -> Data? {
        guard let key = key(make: false), let box = try? AES.GCM.SealedBox(combined: data) else { return nil }
        return try? AES.GCM.open(box, using: key)
    }
}
