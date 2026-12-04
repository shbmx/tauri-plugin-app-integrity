// The App Attest key id stored per key tag in the Keychain, and whether Apple attested it.
//
// Items are generic passwords (service `<bundle id>.app-integrity`, account = key tag), readable
// after first unlock, never synced and never restored to another device: App Attest keys do not
// survive a restore or migration either.

import Foundation
import Security

struct StoredKey: Codable {
  let keyId: String
  let attested: Bool
}

enum KeyStoreError: Error, CustomStringConvertible {
  case status(OSStatus)

  var description: String {
    switch self {
    case .status(let status):
      let text = SecCopyErrorMessageString(status, nil) as String? ?? "OSStatus \(status)"
      return "Keychain error: \(text)"
    }
  }
}

struct KeyStore {
  let service: String

  init() {
    service = "\(Bundle.main.bundleIdentifier ?? "app").app-integrity"
  }

  private func query(_ tag: String) -> [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: tag,
    ]
  }

  func load(_ tag: String) throws -> StoredKey? {
    var item = query(tag)
    item[kSecReturnData as String] = true
    item[kSecMatchLimit as String] = kSecMatchLimitOne
    var result: AnyObject?
    let status = SecItemCopyMatching(item as CFDictionary, &result)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess else { throw KeyStoreError.status(status) }
    // An item that does not decode is deleted and treated as absent, so it cannot wedge `attest`.
    guard let data = result as? Data, let key = try? JSONDecoder().decode(StoredKey.self, from: data)
    else {
      try delete(tag)
      return nil
    }
    return key
  }

  /// Writes the key and checks that the write succeeded: a silently failed write would attest a
  /// new key on every call.
  func save(_ key: StoredKey, tag: String) throws {
    let data = try JSONEncoder().encode(key)
    let update = SecItemUpdate(
      query(tag) as CFDictionary, [kSecValueData as String: data] as CFDictionary)
    if update == errSecSuccess { return }
    guard update == errSecItemNotFound else { throw KeyStoreError.status(update) }
    var item = query(tag)
    item[kSecValueData as String] = data
    item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    item[kSecAttrSynchronizable as String] = false
    let add = SecItemAdd(item as CFDictionary, nil)
    guard add == errSecSuccess else { throw KeyStoreError.status(add) }
  }

  func delete(_ tag: String) throws {
    let status = SecItemDelete(query(tag) as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else {
      throw KeyStoreError.status(status)
    }
  }
}
