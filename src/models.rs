use serde::{Deserialize, Serialize};

/// Most bytes of client data a call accepts (before base64). Hash larger payloads yourself and
/// pass the digest as client data.
pub const MAX_CLIENT_DATA_BYTES: usize = 64 * 1024;

/// The key tag used when none is given.
pub const DEFAULT_KEY_TAG: &str = "default";

/// Plugin settings, from `plugins > app-integrity` in `tauri.conf.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Config {
  /// Google Cloud project number used for Standard Play Integrity requests when
  /// `prepare_integrity_token` is not given one.
  #[serde(default)]
  pub cloud_project_number: Option<u64>,
  /// Android: prepare (warm up) the Standard token provider when the plugin loads. Needs
  /// `cloud_project_number`. Defaults to `false`.
  #[serde(default)]
  pub prepare_on_load: bool,
}

/// Which attestation services this device offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Support {
  /// `apple`, `android` or `none`.
  pub platform: Platform,
  /// `DCAppAttestService.isSupported`: false in the simulator, in most extensions, before
  /// macOS 27 and in unsigned or non-app macOS processes.
  pub app_attest: bool,
  /// Google Play (Store and services) is installed, so Play Integrity can be asked.
  pub play_integrity: bool,
}

/// The platform family the app runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
  /// iOS, iPadOS or macOS.
  Apple,
  /// Android.
  Android,
  /// Anything else (Windows, Linux).
  None,
}

/// Arguments of `attest_key` and `generate_assertion`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyedClientData {
  /// The key id from `generate_key`.
  pub key_id: String,
  /// Base64 of the client data; the plugin hashes it with SHA-256.
  pub client_data: String,
}

/// Arguments of `prepare_integrity_token`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareRequest {
  /// Overrides the configured cloud project number.
  #[serde(default)]
  pub cloud_project_number: Option<u64>,
}

/// Arguments of `request_integrity_token`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrityTokenRequest {
  /// Base64 of the client data; the request hash is `base64url-nopad(SHA-256(client data))`.
  pub client_data: String,
  /// Leave the app access risk verdict out of the token.
  #[serde(default)]
  pub opt_out_app_access_risk: bool,
}

/// Arguments of `request_classic_integrity_token`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClassicTokenRequest {
  /// Base64url (no wrap) nonce from the server, 16 to 500 bytes before encoding.
  pub nonce: String,
  /// Needed only for apps distributed outside Google Play.
  #[serde(default)]
  pub cloud_project_number: Option<u64>,
}

/// Play Integrity remediation dialogs (`IntegrityDialogTypeCode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RemediationKind {
  /// Ask the user to get the app from Google Play.
  GetLicensed,
  /// Ask the user to close unknown apps that may capture or control the screen.
  CloseUnknownAccessRisk,
  /// Ask the user to close all apps that may capture or control the screen.
  CloseAllAccessRisk,
  /// Fix Play Store / Play services problems so a token can be issued.
  GetIntegrity,
  /// Like `GetIntegrity`, and also ask for a recent security update.
  GetStrongIntegrity,
}

/// Arguments of `show_remediation_dialog`: the token the server judged, or the `errorId` of a
/// failed request.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemediationRequest {
  /// Which dialog to show.
  pub kind: RemediationKind,
  /// A token returned by `request_integrity_token` in this app session.
  #[serde(default)]
  pub token: Option<String>,
  /// The `errorId` of a remediable error from `request_integrity_token` or `attest`.
  #[serde(default)]
  pub error_id: Option<String>,
}

/// How a remediation dialog ended (`IntegrityDialogResponseCode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DialogResult {
  /// The user fixed the problem; prepare again and request a new token.
  Successful,
  /// The user closed the dialog.
  Cancelled,
  /// The dialog failed.
  Failed,
  /// No dialog can fix this.
  Unavailable,
}

/// Arguments of `attest`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AttestRequest {
  /// Base64 of the client data.
  pub client_data: String,
  /// Which stored App Attest key to use; one per user account per device. Defaults to `default`.
  #[serde(default)]
  pub key_tag: Option<String>,
}

/// Arguments of `reset_key`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResetKeyRequest {
  /// The key tag to forget. Defaults to `default`.
  #[serde(default)]
  pub key_tag: Option<String>,
}

/// A new App Attest key id (base64).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyIdResponse {
  /// The key id; store it, it cannot be recovered.
  pub key_id: String,
}

/// An App Attest attestation object (base64 CBOR).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AttestationResponse {
  /// Base64 attestation object.
  pub attestation: String,
}

/// An App Attest assertion (base64 CBOR).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AssertionResponse {
  /// Base64 assertion object.
  pub assertion: String,
}

/// A Play Integrity token.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenResponse {
  /// The encrypted token; send it to the server to decode.
  pub token: String,
}

/// How a remediation dialog ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DialogResponse {
  /// The outcome.
  pub result: DialogResult,
}

/// The result of `attest`: what the server needs for this request.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(
  tag = "kind",
  rename_all = "kebab-case",
  rename_all_fields = "camelCase"
)]
pub enum AttestResult {
  /// A new key: register `attestation` with the server, then send `assertion`.
  AppleAttestation {
    /// The key id.
    key_id: String,
    /// Base64 attestation object.
    attestation: String,
    /// Base64 assertion over the same client data.
    assertion: String,
    /// True when a previously attested key was rejected and replaced.
    rotated: bool,
  },
  /// An assertion with the stored, already attested key.
  AppleAssertion {
    /// The key id.
    key_id: String,
    /// Base64 assertion object.
    assertion: String,
  },
  /// A Standard Play Integrity token whose request hash is over the client data.
  PlayIntegrity {
    /// The encrypted token.
    token: String,
  },
}

/// Whether `tag` is a usable key tag: 1 to 64 of `A-Z a-z 0-9 . _ -`.
pub fn is_valid_key_tag(tag: &str) -> bool {
  (1..=64).contains(&tag.len())
    && tag
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn requests_use_camel_case_and_defaults() {
    let attest: AttestRequest = from_json(r#"{"clientData":"aGk="}"#);
    assert_eq!(attest.client_data, "aGk=");
    assert_eq!(attest.key_tag, None);

    let token: IntegrityTokenRequest = from_json(r#"{"clientData":"aGk="}"#);
    assert!(!token.opt_out_app_access_risk);

    let dialog: RemediationRequest = from_json(r#"{"kind":"GET_STRONG_INTEGRITY","errorId":"e1"}"#);
    assert_eq!(dialog.kind, RemediationKind::GetStrongIntegrity);
    assert_eq!(dialog.error_id.as_deref(), Some("e1"));

    let config: Config = from_json(r#"{"cloudProjectNumber":123456789012}"#);
    assert_eq!(config.cloud_project_number, Some(123_456_789_012));
    assert!(!config.prepare_on_load);
  }

  #[test]
  fn attest_result_is_tagged_by_kind() {
    let result = AttestResult::AppleAssertion {
      key_id: "k".into(),
      assertion: "a".into(),
    };
    let value = serde_json::to_value(result).unwrap();
    assert_eq!(
      value,
      serde_json::json!({ "kind": "apple-assertion", "keyId": "k", "assertion": "a" })
    );
    let support = Support {
      platform: Platform::None,
      app_attest: false,
      play_integrity: false,
    };
    assert_eq!(
      serde_json::to_value(support).unwrap(),
      serde_json::json!({ "platform": "none", "appAttest": false, "playIntegrity": false })
    );
  }

  #[test]
  fn key_tags_are_checked() {
    assert!(is_valid_key_tag("default"));
    assert!(is_valid_key_tag("user-42.v1_a"));
    assert!(!is_valid_key_tag(""));
    assert!(!is_valid_key_tag("has space"));
    assert!(!is_valid_key_tag(&"x".repeat(65)));
  }

  fn from_json<T: serde::de::DeserializeOwned>(json: &str) -> T {
    serde_json::from_str(json).expect("valid request")
  }
}
