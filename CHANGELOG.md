# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

Planned as 0.1.0.

### Added

- Apple App Attest on iOS 14+ (Swift): `generateKey`, `attestKey`, `generateAssertion`, and the
  high-level `attest` that keeps one key id per tag in the Keychain (checked writes), replaces a
  key App Attest rejects and keeps an unattested key when Apple's server is unreachable.
- App Attest on macOS 27+ (Rust on `objc2-device-check`), gated on `isSupported` at run time,
  with the key id in the data protection keychain (after first unlock, this device only, not
  synchronizable). Needs `minimumSystemVersion` 10.15 or later.
- `attest` forgets a key whose first assertion fails, replaces an invalid pending key in the same
  call, and treats an unreadable stored key as absent.
- Google Play Integrity on Android (Kotlin, `com.google.android.play:integrity:1.6.0`): Standard
  requests with a prepared, self-renewing token provider; Classic requests with a server nonce;
  Standard remediation dialogs.
- One hashing contract on every platform: `SHA-256(clientData)` for App Attest,
  `base64url-nopad(SHA-256(clientData))` for the Play Integrity request hash.
- Typed error codes (`UNSUPPORTED`, `INVALID_KEY`, `PROVIDER_INVALID`, ...) with the raw platform
  code (`platformCode`, on macOS too), a remediation `errorId` and `retryable`, in Rust and in
  `tauri-plugin-app-integrity-api`.
- Plugin config `cloudProjectNumber` and `prepareOnLoad`.
- Example app.
