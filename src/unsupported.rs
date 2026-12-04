//! Windows, Linux and every other platform but iOS, Android and macOS: no attestation service.
//! [`AppIntegrity::get_support`] reports nothing available and every other call returns
//! [`Error::Unsupported`](crate::Error::Unsupported).

use serde::de::DeserializeOwned;
use tauri::{AppHandle, Runtime, plugin::PluginApi};

use crate::{AttestResult, DialogResult, Error, Platform, RemediationRequest, Result, Support};

pub fn init<R: Runtime, C: DeserializeOwned>(
  app: &AppHandle<R>,
  _api: PluginApi<R, C>,
) -> Result<AppIntegrity<R>> {
  Ok(AppIntegrity(app.clone()))
}

/// Access to the attestation APIs. Get it with [`AppIntegrityExt::app_integrity`](crate::AppIntegrityExt::app_integrity).
///
/// On this platform [`get_support`](Self::get_support) reports nothing available and every other
/// method returns [`Error::Unsupported`].
pub struct AppIntegrity<R: Runtime>(#[allow(dead_code)] AppHandle<R>);

impl<R: Runtime> AppIntegrity<R> {
  /// Which attestation services this device offers: none here.
  pub async fn get_support(&self) -> Result<Support> {
    Ok(Support {
      platform: Platform::None,
      app_attest: false,
      play_integrity: false,
    })
  }

  /// Creates an App Attest key.
  pub async fn generate_key(&self) -> Result<String> {
    Err(Error::unsupported())
  }

  /// Asks Apple to attest a key.
  pub async fn attest_key(&self, _key_id: &str, _client_data: &[u8]) -> Result<String> {
    Err(Error::unsupported())
  }

  /// Signs client data with an attested key.
  pub async fn generate_assertion(&self, _key_id: &str, _client_data: &[u8]) -> Result<String> {
    Err(Error::unsupported())
  }

  /// Warms up the Standard Play Integrity token provider.
  pub async fn prepare_integrity_token(&self, _cloud_project_number: Option<u64>) -> Result<()> {
    Err(Error::unsupported())
  }

  /// Requests a Standard Play Integrity token.
  pub async fn request_integrity_token(
    &self,
    _client_data: &[u8],
    _opt_out_app_access_risk: bool,
  ) -> Result<String> {
    Err(Error::unsupported())
  }

  /// Requests a Classic Play Integrity token.
  pub async fn request_classic_integrity_token(
    &self,
    _nonce: &str,
    _cloud_project_number: Option<u64>,
  ) -> Result<String> {
    Err(Error::unsupported())
  }

  /// Shows a Play Integrity remediation dialog.
  pub async fn show_remediation_dialog(
    &self,
    _request: RemediationRequest,
  ) -> Result<DialogResult> {
    Err(Error::unsupported())
  }

  /// The high-level call: an attestation and/or assertion, or a Play Integrity token.
  pub async fn attest(&self, _client_data: &[u8], _key_tag: Option<&str>) -> Result<AttestResult> {
    Err(Error::unsupported())
  }

  /// Forgets the stored App Attest key for a tag.
  pub async fn reset_key(&self, _key_tag: Option<&str>) -> Result<()> {
    Err(Error::unsupported())
  }
}
