use serde::{Serialize, Serializer, ser::SerializeStruct};

/// Alias for a [`std::result::Result`] with the error type set to [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

/// The attestation service is not available here (platform, OS version, process type, missing
/// entitlement, no Google Play, ...).
pub const UNSUPPORTED: &str = "UNSUPPORTED";
/// An argument was rejected (bad key id, empty or oversized client data, bad nonce, ...).
pub const INVALID_INPUT: &str = "INVALID_INPUT";
/// App Attest rejected the key (reinstall, restore, migration, or a key used out of order).
/// Generate and attest a new one.
pub const INVALID_KEY: &str = "INVALID_KEY";
/// Apple's or Google's attestation server could not be reached. Retry with backoff.
pub const SERVICE_UNAVAILABLE: &str = "SERVICE_UNAVAILABLE";
/// No network connection. Retry with backoff.
pub const NETWORK: &str = "NETWORK";
/// Too many requests for this app or device. Retry with backoff.
pub const RATE_LIMITED: &str = "RATE_LIMITED";
/// A transient client or Google error. Retry with backoff.
pub const TRANSIENT: &str = "TRANSIENT";
/// The prepared Play Integrity token provider expired. Prepare again.
pub const PROVIDER_INVALID: &str = "PROVIDER_INVALID";
/// A Standard Play Integrity request was made before `prepare_integrity_token` and no cloud
/// project number is configured to prepare on demand.
pub const NOT_PREPARED: &str = "NOT_PREPARED";
/// The Play Store is missing, outdated or signed out; a remediation dialog may fix it.
pub const PLAY_STORE_UNAVAILABLE: &str = "PLAY_STORE_UNAVAILABLE";
/// Google Play services are missing or outdated; a remediation dialog may fix it.
pub const PLAY_SERVICES_UNAVAILABLE: &str = "PLAY_SERVICES_UNAVAILABLE";
/// The Play Integrity service could not be bound.
pub const BIND_FAILED: &str = "BIND_FAILED";
/// The Google Cloud project number is wrong or not linked.
pub const CLOUD_PROJECT_INVALID: &str = "CLOUD_PROJECT_INVALID";
/// Google Play does not recognise the calling app (not installed, or a UID mismatch).
pub const APP_NOT_RECOGNIZED: &str = "APP_NOT_RECOGNIZED";
/// The stored App Attest key id could not be read or written.
pub const KEY_STORAGE: &str = "KEY_STORAGE";
/// The call was dropped before the platform answered, e.g. while the app shuts down.
pub const INTERRUPTED: &str = "INTERRUPTED";
/// Anything else.
pub const UNKNOWN: &str = "UNKNOWN";

/// Codes worth retrying with backoff (5 s, 10 s, 20 s is Google's advice).
pub const RETRYABLE_CODES: &[&str] = &[SERVICE_UNAVAILABLE, NETWORK, RATE_LIMITED, TRANSIENT];

/// Errors returned by the plugin.
///
/// Across the IPC boundary an error is serialized as `{ "code": string | null, "message": string }`,
/// the same shape from Swift, Kotlin and Rust, plus `platformCode` (the raw `DCError` or Play
/// Integrity code) when the platform gave one. Kotlin may also add `errorId` (for
/// `show_remediation_dialog`); the guest-js bindings read both.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
  /// Attestation is not available on this platform, OS version or process.
  #[error("{0}")]
  Unsupported(String),
  /// An argument was rejected before reaching the platform.
  #[error("{0}")]
  InvalidInput(String),
  /// The platform's attestation service failed; `code` is one of the constants in this module.
  #[error("{message}")]
  Service {
    /// One of the code constants, e.g. [`INVALID_KEY`].
    code: &'static str,
    /// The platform's description.
    message: String,
    /// The raw platform code (e.g. the `DCError` code), when there is one.
    platform_code: Option<i64>,
  },
  /// The stored key id could not be read or written.
  #[error("Could not store the App Attest key: {0}")]
  KeyStorage(String),
  /// The call was dropped before the platform answered.
  #[error("The attestation call was interrupted")]
  Interrupted,
  /// The Swift or Kotlin implementation rejected the call or could not be reached.
  #[cfg(any(target_os = "ios", target_os = "android"))]
  #[error(transparent)]
  PluginInvoke(#[from] tauri::plugin::mobile::PluginInvokeError),
}

impl Error {
  /// The machine-readable error code, e.g. `UNSUPPORTED` or `INVALID_KEY`, when known.
  pub fn code(&self) -> Option<&str> {
    match self {
      Self::Unsupported(_) => Some(UNSUPPORTED),
      Self::InvalidInput(_) => Some(INVALID_INPUT),
      Self::Service { code, .. } => Some(code),
      Self::KeyStorage(_) => Some(KEY_STORAGE),
      Self::Interrupted => Some(INTERRUPTED),
      #[cfg(any(target_os = "ios", target_os = "android"))]
      Self::PluginInvoke(tauri::plugin::mobile::PluginInvokeError::InvokeRejected(response)) => {
        response.code.as_deref()
      }
      #[cfg(any(target_os = "ios", target_os = "android"))]
      Self::PluginInvoke(_) => None,
    }
  }

  /// Whether retrying the same call later may succeed (see [`RETRYABLE_CODES`]).
  pub fn is_retryable(&self) -> bool {
    self
      .code()
      .is_some_and(|code| RETRYABLE_CODES.contains(&code))
  }

  /// The error every call returns where attestation is unavailable.
  #[cfg(not(any(target_os = "ios", target_os = "android", target_os = "macos")))]
  pub(crate) fn unsupported() -> Self {
    Self::Unsupported(
      "Device attestation is not available on this platform (App Attest needs iOS 14+ or macOS 27+, Play Integrity needs Android with Google Play)".into(),
    )
  }
}

impl Serialize for Error {
  fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
    let mut state = serializer.serialize_struct("Error", 3)?;
    state.serialize_field("code", &self.code())?;
    state.serialize_field("message", &self.to_string())?;
    if let Self::Service {
      platform_code: Some(platform_code),
      ..
    } = self
    {
      state.serialize_field("platformCode", platform_code)?;
    }
    state.end()
  }
}
