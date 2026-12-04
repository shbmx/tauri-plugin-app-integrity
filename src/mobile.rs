//! iOS and Android: every call is forwarded to the Swift plugin (ios/Sources/AppIntegrityPlugin.swift)
//! or the Kotlin plugin (android/src/main/java/AppIntegrityPlugin.kt).

use serde::{Serialize, de::DeserializeOwned, de::IgnoredAny};
use tauri::{
  AppHandle, Runtime,
  plugin::{PluginApi, PluginHandle},
};

use crate::{
  AssertionResponse, AttestRequest, AttestResult, AttestationResponse, ClassicTokenRequest,
  DialogResponse, DialogResult, IntegrityTokenRequest, KeyIdResponse, KeyedClientData,
  PrepareRequest, RemediationRequest, ResetKeyRequest, Result, Support, TokenResponse,
  encode_client_data,
};

#[cfg(target_os = "ios")]
tauri::ios_plugin_binding!(init_plugin_app_integrity);

pub fn init<R: Runtime, C: DeserializeOwned>(
  _app: &AppHandle<R>,
  api: PluginApi<R, C>,
) -> Result<AppIntegrity<R>> {
  #[cfg(target_os = "ios")]
  let handle = api.register_ios_plugin(init_plugin_app_integrity)?;
  #[cfg(target_os = "android")]
  let handle = api.register_android_plugin("com.shbmx.appintegrity", "AppIntegrityPlugin")?;
  Ok(AppIntegrity(handle))
}

/// Access to the attestation APIs. Get it with [`AppIntegrityExt::app_integrity`](crate::AppIntegrityExt::app_integrity).
///
/// App Attest calls work on iOS; Play Integrity calls work on Android. The other family fails
/// with `UNSUPPORTED`.
pub struct AppIntegrity<R: Runtime>(PluginHandle<R>);

impl<R: Runtime> AppIntegrity<R> {
  /// Which attestation services this device offers.
  pub async fn get_support(&self) -> Result<Support> {
    self.call("getSupport", ()).await
  }

  /// Creates an App Attest key in the Secure Enclave and returns its id (base64). Store it.
  pub async fn generate_key(&self) -> Result<String> {
    let response: KeyIdResponse = self.call("generateKey", ()).await?;
    Ok(response.key_id)
  }

  /// Asks Apple to attest `key_id`, binding `SHA-256(client_data)`. Returns the base64
  /// attestation object. Once per key.
  pub async fn attest_key(&self, key_id: &str, client_data: &[u8]) -> Result<String> {
    let request = keyed(key_id, client_data)?;
    let response: AttestationResponse = self.call("attestKey", request).await?;
    Ok(response.attestation)
  }

  /// Signs `SHA-256(client_data)` with an attested key. Returns the base64 assertion.
  pub async fn generate_assertion(&self, key_id: &str, client_data: &[u8]) -> Result<String> {
    let request = keyed(key_id, client_data)?;
    let response: AssertionResponse = self.call("generateAssertion", request).await?;
    Ok(response.assertion)
  }

  /// Warms up the Standard Play Integrity token provider. Uses the configured cloud project
  /// number when `cloud_project_number` is `None`.
  pub async fn prepare_integrity_token(&self, cloud_project_number: Option<u64>) -> Result<()> {
    let request = PrepareRequest {
      cloud_project_number,
    };
    let _: IgnoredAny = self.call("prepareIntegrityToken", request).await?;
    Ok(())
  }

  /// Requests a Standard Play Integrity token whose request hash is
  /// `base64url-nopad(SHA-256(client_data))`.
  pub async fn request_integrity_token(
    &self,
    client_data: &[u8],
    opt_out_app_access_risk: bool,
  ) -> Result<String> {
    let request = IntegrityTokenRequest {
      client_data: encode_client_data(client_data)?,
      opt_out_app_access_risk,
    };
    let response: TokenResponse = self.call("requestIntegrityToken", request).await?;
    Ok(response.token)
  }

  /// Requests a Classic Play Integrity token for a server nonce.
  pub async fn request_classic_integrity_token(
    &self,
    nonce: &str,
    cloud_project_number: Option<u64>,
  ) -> Result<String> {
    let request = ClassicTokenRequest {
      nonce: nonce.into(),
      cloud_project_number,
    };
    let response: TokenResponse = self.call("requestClassicIntegrityToken", request).await?;
    Ok(response.token)
  }

  /// Shows a Play Integrity remediation dialog and returns how it ended.
  pub async fn show_remediation_dialog(&self, request: RemediationRequest) -> Result<DialogResult> {
    let response: DialogResponse = self.call("showRemediationDialog", request).await?;
    Ok(response.result)
  }

  /// The high-level call. On iOS: an assertion with the stored key, attesting a new key first
  /// when there is none or the old one was rejected. On Android: a Standard Play Integrity token.
  pub async fn attest(&self, client_data: &[u8], key_tag: Option<&str>) -> Result<AttestResult> {
    let request = AttestRequest {
      client_data: encode_client_data(client_data)?,
      key_tag: key_tag.map(str::to_owned),
    };
    self.call("attest", request).await
  }

  /// Forgets the stored App Attest key for `key_tag` (default `default`).
  pub async fn reset_key(&self, key_tag: Option<&str>) -> Result<()> {
    let request = ResetKeyRequest {
      key_tag: key_tag.map(str::to_owned),
    };
    let _: IgnoredAny = self.call("resetKey", request).await?;
    Ok(())
  }

  async fn call<T: DeserializeOwned>(&self, command: &str, payload: impl Serialize) -> Result<T> {
    Ok(self.0.run_mobile_plugin_async(command, payload).await?)
  }
}

fn keyed(key_id: &str, client_data: &[u8]) -> Result<KeyedClientData> {
  Ok(KeyedClientData {
    key_id: key_id.into(),
    client_data: encode_client_data(client_data)?,
  })
}
