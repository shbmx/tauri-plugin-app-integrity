// Device attestation for Tauri on iOS: App Attest (DCAppAttestService).
//
// The web side calls these through `plugin:app-integrity|<command>` (see guest-js/index.ts); the
// Rust side through `app.app_integrity()`. Client data arrives as base64 and is hashed here with
// SHA-256 (the App Attest clientDataHash). Rejections carry `code` and, for DeviceCheck errors,
// `platformCode` (the DCError code):
//   UNSUPPORTED          App Attest is unavailable (simulator, extension, iOS < 14, ...)
//   INVALID_INPUT        bad key id or client data
//   INVALID_KEY          App Attest rejected the key: generate and attest a new one
//   SERVICE_UNAVAILABLE  Apple's server could not be reached: retry later with the same key
//   KEY_STORAGE          the Keychain could not store the key id
//   UNKNOWN              anything else
// Play Integrity calls reject with UNSUPPORTED.

import CryptoKit
import DeviceCheck
import Foundation
import SwiftRs
import Tauri
import UIKit
import WebKit

struct KeyedClientDataArgs: Decodable {
  let keyId: String
  let clientData: String
}

struct AttestArgs: Decodable {
  let clientData: String
  let keyTag: String?
}

struct ResetKeyArgs: Decodable {
  let keyTag: String?
}

struct PluginError: Error {
  let code: String
  let message: String
  var platformCode: Int? = nil

  static func invalid(_ message: String) -> PluginError {
    PluginError(code: "INVALID_INPUT", message: message)
  }

  static let unsupported = PluginError(
    code: "UNSUPPORTED", message: "App Attest is not available on this device")
  static let playOnly = PluginError(
    code: "UNSUPPORTED", message: "Play Integrity is only available on Android")
}

/// Most bytes of client data a call accepts (before base64); matches the Rust side.
private let maxClientDataBytes = 64 * 1024

class AppIntegrityPlugin: Plugin {
  private let keys = KeyStore()

  // MARK: Support

  @objc public func getSupport(_ invoke: Invoke) {
    var supported = false
    if #available(iOS 14.0, *) { supported = DCAppAttestService.shared.isSupported }
    invoke.resolve(["platform": "apple", "appAttest": supported, "playIntegrity": false])
  }

  // MARK: App Attest, low level

  @objc public func generateKey(_ invoke: Invoke) {
    run(invoke) { ["keyId": try await AppAttest.generateKey()] }
  }

  @objc public func attestKey(_ invoke: Invoke) {
    run(invoke) {
      let args = try parse(invoke, KeyedClientDataArgs.self)
      let hash = try clientDataHash(args.clientData)
      let attestation = try await AppAttest.attest(try keyId(args.keyId), hash: hash)
      return ["attestation": attestation.base64EncodedString()]
    }
  }

  @objc public func generateAssertion(_ invoke: Invoke) {
    run(invoke) {
      let args = try parse(invoke, KeyedClientDataArgs.self)
      let hash = try clientDataHash(args.clientData)
      let assertion = try await AppAttest.assert(try keyId(args.keyId), hash: hash)
      return ["assertion": assertion.base64EncodedString()]
    }
  }

  // MARK: App Attest, high level

  /// An assertion with the key stored under `keyTag`, attesting a new key first when there is
  /// none, its attestation never finished, or App Attest rejected it (`rotated: true`).
  @objc public func attest(_ invoke: Invoke) {
    run(invoke) {
      let args = try parse(invoke, AttestArgs.self)
      let tag = try keyTag(args.keyTag)
      let hash = try clientDataHash(args.clientData)
      guard let stored = try self.load(tag) else {
        return try await self.attestNew(tag: tag, hash: hash, pending: nil, rotated: false)
      }
      guard stored.attested else {
        do {
          return try await self.attestNew(
            tag: tag, hash: hash, pending: stored.keyId, rotated: false)
        } catch let error as PluginError where error.code == "INVALID_KEY" {
          // A pending key left over from before a reinstall: attestNew deleted it; start afresh.
          return try await self.attestNew(tag: tag, hash: hash, pending: nil, rotated: true)
        }
      }
      do {
        let assertion = try await AppAttest.assert(stored.keyId, hash: hash)
        return [
          "kind": "apple-assertion", "keyId": stored.keyId,
          "assertion": assertion.base64EncodedString(),
        ]
      } catch let error as PluginError where error.code == "INVALID_KEY" {
        try self.delete(tag)
        return try await self.attestNew(tag: tag, hash: hash, pending: nil, rotated: true)
      }
    }
  }

  @objc public func resetKey(_ invoke: Invoke) {
    run(invoke) {
      let args = try parse(invoke, ResetKeyArgs.self)
      try self.delete(try keyTag(args.keyTag))
      return [:]
    }
  }

  /// Attests `pending` (a key whose attestation failed with SERVICE_UNAVAILABLE) or a new key,
  /// stores it and signs the client data hash with it. On any failure but SERVICE_UNAVAILABLE the
  /// key is forgotten, so the next call starts with a new one rather than asserting with a key the
  /// server never saw.
  private func attestNew(tag: String, hash: Data, pending: String?, rotated: Bool) async throws
    -> JsonObject
  {
    let keyId: String
    if let pending = pending {
      keyId = pending
    } else {
      keyId = try await AppAttest.generateKey()
      try save(StoredKey(keyId: keyId, attested: false), tag: tag)
    }
    let attestation: Data
    do {
      attestation = try await AppAttest.attest(keyId, hash: hash)
    } catch let error as PluginError where error.code == "SERVICE_UNAVAILABLE" {
      throw error  // Apple: retry later with the same key, so the key stays pending.
    } catch {
      try delete(tag)
      throw error
    }
    try save(StoredKey(keyId: keyId, attested: true), tag: tag)
    let assertion: Data
    do {
      assertion = try await AppAttest.assert(keyId, hash: hash)
    } catch {
      // The attestation never reaches the server, so the key must not be used for assertions.
      try delete(tag)
      throw error
    }
    return [
      "kind": "apple-attestation", "keyId": keyId,
      "attestation": attestation.base64EncodedString(),
      "assertion": assertion.base64EncodedString(), "rotated": rotated,
    ]
  }

  // MARK: Play Integrity (Android only)

  @objc public func prepareIntegrityToken(_ invoke: Invoke) { reject(invoke, .playOnly) }
  @objc public func requestIntegrityToken(_ invoke: Invoke) { reject(invoke, .playOnly) }
  @objc public func requestClassicIntegrityToken(_ invoke: Invoke) { reject(invoke, .playOnly) }
  @objc public func showRemediationDialog(_ invoke: Invoke) { reject(invoke, .playOnly) }

  // MARK: Helpers

  private func load(_ tag: String) throws -> StoredKey? {
    do { return try keys.load(tag) } catch { throw keyStorage(error) }
  }

  private func save(_ key: StoredKey, tag: String) throws {
    do { try keys.save(key, tag: tag) } catch { throw keyStorage(error) }
  }

  private func delete(_ tag: String) throws {
    do { try keys.delete(tag) } catch { throw keyStorage(error) }
  }

  private func keyStorage(_ error: Error) -> PluginError {
    PluginError(code: "KEY_STORAGE", message: "Could not store the App Attest key: \(error)")
  }

  /// Runs `work` and resolves with its result, or rejects with its PluginError.
  private func run(_ invoke: Invoke, _ work: @escaping () async throws -> JsonObject) {
    Task {
      do {
        invoke.resolve(try await work())
      } catch let error as PluginError {
        self.reject(invoke, error)
      } catch {
        self.reject(invoke, PluginError(code: "UNKNOWN", message: "\(error)"))
      }
    }
  }

  private func reject(_ invoke: Invoke, _ error: PluginError) {
    var data: JsonObject = [:]
    if let platformCode = error.platformCode { data["platformCode"] = platformCode }
    invoke.reject(error.message, code: error.code, data: .dictionary(data))
  }
}

// MARK: DeviceCheck

/// DCAppAttestService with async calls and errors mapped to the plugin's codes. Tauri may compile
/// this package for an older deployment target than Package.swift states, so every entry point
/// checks for iOS 14 at run time as well.
enum AppAttest {
  @available(iOS 14.0, *)
  static func service() throws -> DCAppAttestService {
    guard DCAppAttestService.shared.isSupported else { throw PluginError.unsupported }
    return DCAppAttestService.shared
  }

  static func generateKey() async throws -> String {
    guard #available(iOS 14.0, *) else { throw PluginError.unsupported }
    let service = try service()
    return try await withCheckedThrowingContinuation { continuation in
      service.generateKey { keyId, error in
        continuation.resume(with: result(keyId, error, "key id"))
      }
    }
  }

  static func attest(_ keyId: String, hash: Data) async throws -> Data {
    guard #available(iOS 14.0, *) else { throw PluginError.unsupported }
    let service = try service()
    return try await withCheckedThrowingContinuation { continuation in
      service.attestKey(keyId, clientDataHash: hash) { attestation, error in
        continuation.resume(with: result(attestation, error, "attestation"))
      }
    }
  }

  static func assert(_ keyId: String, hash: Data) async throws -> Data {
    guard #available(iOS 14.0, *) else { throw PluginError.unsupported }
    let service = try service()
    return try await withCheckedThrowingContinuation { continuation in
      service.generateAssertion(keyId, clientDataHash: hash) { assertion, error in
        continuation.resume(with: result(assertion, error, "assertion"))
      }
    }
  }

  private static func result<T>(_ value: T?, _ error: Error?, _ what: String) -> Result<
    T, Error
  > {
    if let error = error { return .failure(map(error)) }
    guard let value = value else {
      return .failure(PluginError(code: "UNKNOWN", message: "App Attest returned no \(what)"))
    }
    return .success(value)
  }

  static func map(_ error: Error) -> PluginError {
    let nsError = error as NSError
    let message = nsError.localizedDescription
    guard nsError.domain == DCErrorDomain else {
      return PluginError(code: "UNKNOWN", message: message)
    }
    let code: String
    switch nsError.code {
    case DCError.Code.featureUnsupported.rawValue: code = "UNSUPPORTED"
    case DCError.Code.invalidInput.rawValue: code = "INVALID_INPUT"
    case DCError.Code.invalidKey.rawValue: code = "INVALID_KEY"
    case DCError.Code.serverUnavailable.rawValue: code = "SERVICE_UNAVAILABLE"
    default: code = "UNKNOWN"
    }
    return PluginError(code: code, message: message, platformCode: nsError.code)
  }
}

// MARK: Arguments

private func parse<T: Decodable>(_ invoke: Invoke, _ type: T.Type) throws -> T {
  do { return try invoke.parseArgs(type) } catch {
    throw PluginError.invalid("Invalid arguments: \(error)")
  }
}

/// SHA-256 of the base64 client data, the App Attest clientDataHash.
private func clientDataHash(_ base64: String) throws -> Data {
  guard let data = Data(base64Encoded: base64), !data.isEmpty, data.count <= maxClientDataBytes
  else {
    throw PluginError.invalid("client data must be 1 to \(maxClientDataBytes) bytes of base64")
  }
  return Data(SHA256.hash(data: data))
}

private func keyId(_ keyId: String) throws -> String {
  guard !keyId.isEmpty, keyId.count <= 256 else {
    throw PluginError.invalid("keyId must be the id from generateKey")
  }
  return keyId
}

private func keyTag(_ tag: String?) throws -> String {
  let tag = tag ?? "default"
  let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "._-"))
  guard (1...64).contains(tag.count), tag.unicodeScalars.allSatisfy({ $0.isASCII && allowed.contains($0) })
  else {
    throw PluginError.invalid("keyTag must be 1 to 64 of A-Z a-z 0-9 . _ -")
  }
  return tag
}

@_cdecl("init_plugin_app_integrity")
func initPlugin() -> Plugin {
  return AppIntegrityPlugin()
}
