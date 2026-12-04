//! macOS: App Attest through the `objc2-device-check` bindings. Tauri's Swift plugins are
//! mobile-only, so this mirrors `ios/Sources/AppIntegrityPlugin.swift` in Rust: same commands, same
//! results, same error codes. Play Integrity calls fail with `UNSUPPORTED`.
//!
//! App Attest works on macOS 27 and later, and only for a signed `.app` running in the user's
//! session with the App Attest opt-in entitlement; daemons, extensions and bare binaries (such as
//! `tauri dev`) get `isSupported == false`. DeviceCheck calls back on its own queue, so nothing here
//! needs the main thread; each call waits for its answer on a oneshot channel.

use std::sync::Mutex;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use block2::RcBlock;
use objc2_device_check::{DCAppAttestService, DCError, DCErrorDomain};
use objc2_foundation::{NSData, NSError, NSOperatingSystemVersion, NSProcessInfo, NSString};
use security_framework::{
  access_control::{ProtectionMode, SecAccessControl},
  passwords::{
    PasswordOptions, delete_generic_password_options, generic_password,
    set_generic_password_options,
  },
};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Runtime, plugin::PluginApi};
use tokio::sync::oneshot;

use crate::{
  AttestResult, DialogResult, Error, INVALID_INPUT, INVALID_KEY, Platform, RemediationRequest,
  Result, SERVICE_UNAVAILABLE, Support, UNKNOWN,
  apple_flow::{self, AttestService, KeyVault, StoredKey},
  check_client_data,
};

/// `errSecItemNotFound`.
const ITEM_NOT_FOUND: i32 = -25300;
/// `errSecMissingEntitlement`: the process may not use the data protection keychain (an unsigned
/// or unprovisioned build), so it cannot hold an item either.
const MISSING_ENTITLEMENT: i32 = -34018;

pub fn init<R: Runtime, C: DeserializeOwned>(
  app: &AppHandle<R>,
  _api: PluginApi<R, C>,
) -> Result<AppIntegrity<R>> {
  let service = format!("{}.app-integrity", app.config().identifier);
  Ok(AppIntegrity {
    _app: app.clone(),
    keys: KeyStore { service },
  })
}

/// Access to the attestation APIs. Get it with [`AppIntegrityExt::app_integrity`](crate::AppIntegrityExt::app_integrity).
pub struct AppIntegrity<R: Runtime> {
  _app: AppHandle<R>,
  keys: KeyStore,
}

impl<R: Runtime> AppIntegrity<R> {
  /// Which attestation services this Mac offers. `app_attest` is false before macOS 27 and for
  /// processes App Attest does not serve.
  pub async fn get_support(&self) -> Result<Support> {
    Ok(Support {
      platform: Platform::Apple,
      app_attest: app_attest_supported(),
      play_integrity: false,
    })
  }

  /// Creates an App Attest key in the Secure Enclave and returns its id (base64). Store it.
  pub async fn generate_key(&self) -> Result<String> {
    DeviceCheck.generate_key().await
  }

  /// Asks Apple to attest `key_id`, binding `SHA-256(client_data)`. Returns the base64
  /// attestation object. Once per key.
  pub async fn attest_key(&self, key_id: &str, client_data: &[u8]) -> Result<String> {
    DeviceCheck.attest_key(key_id, client_data).await
  }

  /// Signs `SHA-256(client_data)` with an attested key. Returns the base64 assertion.
  pub async fn generate_assertion(&self, key_id: &str, client_data: &[u8]) -> Result<String> {
    DeviceCheck.generate_assertion(key_id, client_data).await
  }

  /// Play Integrity is Android-only.
  pub async fn prepare_integrity_token(&self, _cloud_project_number: Option<u64>) -> Result<()> {
    Err(play_only())
  }

  /// Play Integrity is Android-only.
  pub async fn request_integrity_token(
    &self,
    _client_data: &[u8],
    _opt_out_app_access_risk: bool,
  ) -> Result<String> {
    Err(play_only())
  }

  /// Play Integrity is Android-only.
  pub async fn request_classic_integrity_token(
    &self,
    _nonce: &str,
    _cloud_project_number: Option<u64>,
  ) -> Result<String> {
    Err(play_only())
  }

  /// Play Integrity is Android-only.
  pub async fn show_remediation_dialog(
    &self,
    _request: RemediationRequest,
  ) -> Result<DialogResult> {
    Err(play_only())
  }

  /// An assertion with the key stored under `key_tag`, attesting a new key first when there is
  /// none, its attestation never finished, or App Attest rejected it (`rotated: true`).
  pub async fn attest(&self, client_data: &[u8], key_tag: Option<&str>) -> Result<AttestResult> {
    check_client_data(client_data)?;
    let tag = crate::key_tag(key_tag)?;
    service()?;
    apple_flow::attest(&DeviceCheck, &self.keys, tag, client_data).await
  }

  /// Forgets the stored App Attest key for `key_tag` (default `default`).
  pub async fn reset_key(&self, key_tag: Option<&str>) -> Result<()> {
    self.keys.delete(crate::key_tag(key_tag)?)
  }
}

/// The DeviceCheck calls, for the shared flow in `apple_flow`.
struct DeviceCheck;

impl AttestService for DeviceCheck {
  async fn generate_key(&self) -> Result<String> {
    start_generate_key()?
      .await
      .map_err(|_| Error::Interrupted)?
  }

  async fn attest_key(&self, key_id: &str, client_data: &[u8]) -> Result<String> {
    start_data_call(Call::Attest, key_id, client_data)?
      .await
      .map_err(|_| Error::Interrupted)?
  }

  async fn generate_assertion(&self, key_id: &str, client_data: &[u8]) -> Result<String> {
    start_data_call(Call::Assert, key_id, client_data)?
      .await
      .map_err(|_| Error::Interrupted)?
  }
}

/// Generic-password items in the data protection keychain (the iOS-style keychain, not the legacy
/// file-based login keychain): service `<bundle id>.app-integrity`, account = key tag, readable after
/// first unlock, never synced and never migrated to another Mac, like `ios/Sources/KeyStore.swift`.
struct KeyStore {
  service: String,
}

impl KeyStore {
  /// The query that finds the item: data protection keychain, not synchronizable.
  fn options(&self, tag: &str) -> PasswordOptions {
    let mut options = PasswordOptions::new_generic_password(&self.service, tag);
    options.use_protected_keychain();
    options.set_access_synchronized(Some(false));
    options
  }
}

fn keychain_error(error: security_framework::base::Error) -> Error {
  Error::KeyStorage(format!("{error} (OSStatus {})", error.code()))
}

impl KeyVault for KeyStore {
  /// An item that does not decode is deleted and treated as absent, so it cannot wedge the flow.
  fn load(&self, tag: &str) -> Result<Option<StoredKey>> {
    let bytes = match generic_password(self.options(tag)) {
      Ok(bytes) => bytes,
      Err(error) if matches!(error.code(), ITEM_NOT_FOUND | MISSING_ENTITLEMENT) => {
        return Ok(None);
      }
      Err(error) => return Err(keychain_error(error)),
    };
    match serde_json::from_slice(&bytes) {
      Ok(key) => Ok(Some(key)),
      Err(_) => {
        self.delete(tag)?;
        Ok(None)
      }
    }
  }

  /// Replaces the item (delete, then add with the access attributes) and checks both steps: a
  /// silently failed write would attest a new key on every call.
  fn save(&self, tag: &str, key: &StoredKey) -> Result<()> {
    let bytes = serde_json::to_vec(key).map_err(|e| Error::KeyStorage(e.to_string()))?;
    self.delete(tag)?;
    let access = SecAccessControl::create_with_protection(
      Some(ProtectionMode::AccessibleAfterFirstUnlockThisDeviceOnly),
      0,
    )
    .map_err(keychain_error)?;
    let mut options = self.options(tag);
    options.set_access_control(access);
    set_generic_password_options(&bytes, options).map_err(keychain_error)
  }

  fn delete(&self, tag: &str) -> Result<()> {
    match delete_generic_password_options(self.options(tag)) {
      Ok(()) => Ok(()),
      Err(error) if matches!(error.code(), ITEM_NOT_FOUND | MISSING_ENTITLEMENT) => Ok(()),
      Err(error) => Err(keychain_error(error)),
    }
  }
}

/// `DCAppAttestService` exists from macOS 11; `isSupported` is only true from macOS 27.
fn os_has_app_attest() -> bool {
  NSProcessInfo::processInfo().isOperatingSystemAtLeastVersion(NSOperatingSystemVersion {
    majorVersion: 11,
    minorVersion: 0,
    patchVersion: 0,
  })
}

fn app_attest_supported() -> bool {
  os_has_app_attest() && unsafe { DCAppAttestService::sharedService().isSupported() }
}

/// The shared service, or `UNSUPPORTED` where App Attest is unavailable to this process.
fn service() -> Result<objc2::rc::Retained<DCAppAttestService>> {
  if !app_attest_supported() {
    return Err(Error::Unsupported(
      "App Attest is not available to this process (needs macOS 27+, a signed .app in the user session and the App Attest opt-in entitlement)".into(),
    ));
  }
  Ok(unsafe { DCAppAttestService::sharedService() })
}

/// Starts `generateKey`. The Objective-C objects stay in this synchronous scope (they are not
/// `Send`); DeviceCheck copies the completion block, so it may be dropped here.
fn start_generate_key() -> Result<oneshot::Receiver<Result<String>>> {
  let service = service()?;
  let (reply, answer) = oneshot::channel();
  let reply = Mutex::new(Some(reply));
  let done = RcBlock::new(move |key_id: *mut NSString, error: *mut NSError| {
    let result = match (unsafe { key_id.as_ref() }, unsafe { error.as_ref() }) {
      (_, Some(error)) => Err(map_error(error)),
      (Some(key_id), None) => Ok(key_id.to_string()),
      (None, None) => Err(missing("key id")),
    };
    send(&reply, result);
  });
  unsafe { service.generateKeyWithCompletionHandler(&done) };
  Ok(answer)
}

/// The two DeviceCheck calls that take a key id and a client data hash and answer with data.
#[derive(Clone, Copy)]
enum Call {
  Attest,
  Assert,
}

/// Starts `attestKey` or `generateAssertion` over `SHA-256(client_data)`.
fn start_data_call(
  call: Call,
  key_id: &str,
  client_data: &[u8],
) -> Result<oneshot::Receiver<Result<String>>> {
  let service = service()?;
  let (key, hash) = key_and_hash(key_id, client_data)?;
  let (reply, answer) = oneshot::channel();
  match call {
    Call::Attest => {
      let done = data_completion(reply, "attestation");
      unsafe { service.attestKey_clientDataHash_completionHandler(&key, &hash, &done) };
    }
    Call::Assert => {
      let done = data_completion(reply, "assertion");
      unsafe { service.generateAssertion_clientDataHash_completionHandler(&key, &hash, &done) };
    }
  }
  Ok(answer)
}

fn key_and_hash(
  key_id: &str,
  client_data: &[u8],
) -> Result<(objc2::rc::Retained<NSString>, objc2::rc::Retained<NSData>)> {
  check_client_data(client_data)?;
  if key_id.is_empty() || key_id.len() > 256 {
    return Err(Error::InvalidInput(
      "keyId must be the id from generateKey".into(),
    ));
  }
  let hash = Sha256::digest(client_data);
  Ok((NSString::from_str(key_id), NSData::with_bytes(&hash)))
}

/// A completion handler for calls that answer with `NSData`, sent on as base64.
fn data_completion(
  reply: oneshot::Sender<Result<String>>,
  what: &'static str,
) -> RcBlock<dyn Fn(*mut NSData, *mut NSError)> {
  let reply = Mutex::new(Some(reply));
  RcBlock::new(move |data: *mut NSData, error: *mut NSError| {
    let result = match (unsafe { data.as_ref() }, unsafe { error.as_ref() }) {
      (_, Some(error)) => Err(map_error(error)),
      (Some(data), None) => Ok(STANDARD.encode(data.to_vec())),
      (None, None) => Err(missing(what)),
    };
    send(&reply, result);
  })
}

/// Sends once; DeviceCheck may call back on any thread.
fn send<T>(reply: &Mutex<Option<oneshot::Sender<T>>>, value: T) {
  if let Some(reply) = reply.lock().ok().and_then(|mut reply| reply.take()) {
    let _ = reply.send(value);
  }
}

/// `DCError` codes to the plugin's codes; anything else is `UNKNOWN`.
fn map_error(error: &NSError) -> Error {
  let message = error.localizedDescription().to_string();
  let is_device_check = *error.domain() == *unsafe { DCErrorDomain };
  let platform_code = i64::try_from(error.code()).ok();
  let code = if is_device_check {
    DCError(error.code())
  } else {
    DCError::UnknownSystemFailure
  };
  let service_error = |code| Error::Service {
    code,
    message,
    platform_code,
  };
  match code {
    DCError::FeatureUnsupported => Error::Unsupported(error.localizedDescription().to_string()),
    DCError::InvalidInput => service_error(INVALID_INPUT),
    DCError::InvalidKey => service_error(INVALID_KEY),
    DCError::ServerUnavailable => service_error(SERVICE_UNAVAILABLE),
    _ => service_error(UNKNOWN),
  }
}

fn missing(what: &str) -> Error {
  Error::Service {
    code: UNKNOWN,
    message: format!("App Attest returned no {what}"),
    platform_code: None,
  }
}

fn play_only() -> Error {
  Error::Unsupported("Play Integrity is only available on Android".into())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn bad_inputs_are_rejected_before_device_check() {
    assert!(key_and_hash("", b"x").is_err());
    assert!(key_and_hash("key", b"").is_err());
    assert!(key_and_hash("key", b"x").is_ok());
  }
}
