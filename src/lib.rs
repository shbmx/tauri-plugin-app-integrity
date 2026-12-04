//! Device attestation for Tauri apps: Apple App Attest on iOS 14+ (and macOS 27+), Google Play
//! Integrity on Android.
//!
//! - iOS: Swift (`ios/Sources/AppIntegrityPlugin.swift`) on `DCAppAttestService`.
//! - Android: Kotlin (`android/src/main/java`) on the Play Integrity library, Standard and Classic.
//! - macOS: Rust through the `objc2-device-check` bindings. App Attest only works on macOS 27+ in a
//!   signed `.app` with the App Attest opt-in entitlement; elsewhere `get_support` reports `false`.
//! - Every other platform: the plugin registers so one codebase ships everywhere, `get_support`
//!   reports nothing available and every other call fails with [`Error::Unsupported`]
//!   (error code `UNSUPPORTED`).
//!
//! # Hashing contract
//!
//! Every call takes *client data*: the bytes your server will rebuild (for example a canonical
//! string with the request method, path, body hash and a one-time server challenge). The plugin
//! hashes it natively, the same way on every platform:
//!
//! - App Attest `clientDataHash` = `SHA-256(client data)`.
//! - Play Integrity `requestHash` = `base64url-nopad(SHA-256(client data))`.
//!
//! # Setup
//!
//! ```rust,ignore
//! tauri::Builder::default()
//!   .plugin(tauri_plugin_app_integrity::init())
//!   .run(tauri::generate_context!())
//!   .expect("error while running tauri application");
//! ```
//!
//! Then allow the commands in a capability (`"app-integrity:default"`), add the App Attest
//! capability to the Apple app and, for Standard Play Integrity, set `cloudProjectNumber` under
//! `plugins > app-integrity` in `tauri.conf.json`. See the README for the full setup.
//!
//! # From Rust
//!
//! ```rust,ignore
//! use tauri_plugin_app_integrity::{AppIntegrityExt, AttestResult};
//!
//! async fn proof<R: tauri::Runtime>(app: tauri::AppHandle<R>, client_data: &[u8]) {
//!   match app.app_integrity().attest(client_data, None).await {
//!     Ok(AttestResult::PlayIntegrity { token }) => { /* send the token */ }
//!     Ok(other) => { /* register the attestation and/or send the assertion */ }
//!     Err(error) => eprintln!("{:?}: {error}", error.code()),
//!   }
//! }
//! ```

use base64::{Engine as _, engine::general_purpose::STANDARD};
use tauri::{
  Manager, Runtime,
  plugin::{Builder, TauriPlugin},
};

#[cfg(target_os = "macos")]
mod apple_flow;
#[cfg(not(any(target_os = "ios", target_os = "android")))]
mod commands;
mod error;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(target_os = "ios", target_os = "android"))]
mod mobile;
mod models;
#[cfg(not(any(target_os = "ios", target_os = "android", target_os = "macos")))]
mod unsupported;

pub use error::*;
pub use models::*;

#[cfg(target_os = "macos")]
pub use macos::AppIntegrity;
#[cfg(any(target_os = "ios", target_os = "android"))]
pub use mobile::AppIntegrity;
#[cfg(not(any(target_os = "ios", target_os = "android", target_os = "macos")))]
pub use unsupported::AppIntegrity;

/// Extensions to [`tauri::App`], [`tauri::AppHandle`], [`tauri::WebviewWindow`] and any other
/// [`Manager`] to access the attestation APIs.
pub trait AppIntegrityExt<R: Runtime> {
  /// The plugin's API. Panics if the plugin was not registered with [`init`].
  fn app_integrity(&self) -> &AppIntegrity<R>;
}

impl<R: Runtime, T: Manager<R>> AppIntegrityExt<R> for T {
  fn app_integrity(&self) -> &AppIntegrity<R> {
    self.state::<AppIntegrity<R>>().inner()
  }
}

/// Initializes the plugin. Register it with [`tauri::Builder::plugin`].
pub fn init<R: Runtime>() -> TauriPlugin<R, Option<Config>> {
  let builder = Builder::<R, Option<Config>>::new("app-integrity");
  // On iOS and Android the commands have no Rust handler: Tauri forwards them to Swift or Kotlin.
  #[cfg(not(any(target_os = "ios", target_os = "android")))]
  let builder = builder.invoke_handler(tauri::generate_handler![
    commands::get_support,
    commands::generate_key,
    commands::attest_key,
    commands::generate_assertion,
    commands::prepare_integrity_token,
    commands::request_integrity_token,
    commands::request_classic_integrity_token,
    commands::show_remediation_dialog,
    commands::attest,
    commands::reset_key,
  ]);
  builder
    .setup(|app, api| {
      #[cfg(any(target_os = "ios", target_os = "android"))]
      let integrity = mobile::init(app, api)?;
      #[cfg(target_os = "macos")]
      let integrity = macos::init(app, api)?;
      #[cfg(not(any(target_os = "ios", target_os = "android", target_os = "macos")))]
      let integrity = unsupported::init(app, api)?;
      app.manage(integrity);
      Ok(())
    })
    .build()
}

/// Checks client data size: at least one byte, at most [`MAX_CLIENT_DATA_BYTES`].
pub(crate) fn check_client_data(client_data: &[u8]) -> Result<()> {
  if client_data.is_empty() || client_data.len() > MAX_CLIENT_DATA_BYTES {
    return Err(Error::InvalidInput(format!(
      "client data must be 1 to {MAX_CLIENT_DATA_BYTES} bytes"
    )));
  }
  Ok(())
}

/// Base64 (standard alphabet) to client data bytes, checked with [`check_client_data`].
#[cfg_attr(any(target_os = "ios", target_os = "android"), allow(dead_code))]
pub(crate) fn decode_client_data(client_data: &str) -> Result<Vec<u8>> {
  let bytes = STANDARD
    .decode(client_data)
    .map_err(|_| Error::InvalidInput("client data must be standard base64".into()))?;
  check_client_data(&bytes)?;
  Ok(bytes)
}

/// Client data bytes to the base64 string the native side expects.
#[cfg_attr(not(any(target_os = "ios", target_os = "android")), allow(dead_code))]
pub(crate) fn encode_client_data(client_data: &[u8]) -> Result<String> {
  check_client_data(client_data)?;
  Ok(STANDARD.encode(client_data))
}

/// The key tag to use: `default` when none is given; rejects malformed tags.
// Only the macOS implementation picks the key itself; Swift does it on iOS.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn key_tag(tag: Option<&str>) -> Result<&str> {
  let tag = tag.unwrap_or(DEFAULT_KEY_TAG);
  if is_valid_key_tag(tag) {
    Ok(tag)
  } else {
    Err(Error::InvalidInput(
      "keyTag must be 1 to 64 of A-Z a-z 0-9 . _ -".into(),
    ))
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn client_data_is_bounded() {
    assert!(decode_client_data("aGk=").is_ok());
    assert!(decode_client_data("").is_err());
    assert!(decode_client_data("not base64!").is_err());
    assert!(encode_client_data(&vec![0; MAX_CLIENT_DATA_BYTES + 1]).is_err());
    assert_eq!(encode_client_data(b"hi").ok().as_deref(), Some("aGk="));
  }

  #[test]
  fn key_tag_defaults_and_validates() {
    assert_eq!(key_tag(None).ok(), Some(DEFAULT_KEY_TAG));
    assert!(key_tag(Some("bad tag")).is_err());
  }
}
