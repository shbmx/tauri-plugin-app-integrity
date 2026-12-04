//! Rust command handlers, registered on every platform but iOS and Android. They forward to
//! [`AppIntegrity`](crate::AppIntegrity): DeviceCheck on macOS, `UNSUPPORTED` elsewhere. On iOS and
//! Android no handler is registered and Tauri forwards `plugin:app-integrity|<command>` straight to
//! the Swift or Kotlin plugin.

use tauri::{AppHandle, Runtime, command};

use crate::{
  AppIntegrityExt, AssertionResponse, AttestResult, AttestationResponse, DialogResponse,
  KeyIdResponse, RemediationKind, RemediationRequest, Result, Support, TokenResponse,
  decode_client_data,
};

#[command]
pub(crate) async fn get_support<R: Runtime>(app: AppHandle<R>) -> Result<Support> {
  app.app_integrity().get_support().await
}

#[command]
pub(crate) async fn generate_key<R: Runtime>(app: AppHandle<R>) -> Result<KeyIdResponse> {
  let key_id = app.app_integrity().generate_key().await?;
  Ok(KeyIdResponse { key_id })
}

#[command(rename_all = "camelCase")]
pub(crate) async fn attest_key<R: Runtime>(
  app: AppHandle<R>,
  key_id: String,
  client_data: String,
) -> Result<AttestationResponse> {
  let client_data = decode_client_data(&client_data)?;
  let attestation = app
    .app_integrity()
    .attest_key(&key_id, &client_data)
    .await?;
  Ok(AttestationResponse { attestation })
}

#[command(rename_all = "camelCase")]
pub(crate) async fn generate_assertion<R: Runtime>(
  app: AppHandle<R>,
  key_id: String,
  client_data: String,
) -> Result<AssertionResponse> {
  let client_data = decode_client_data(&client_data)?;
  let assertion = app
    .app_integrity()
    .generate_assertion(&key_id, &client_data)
    .await?;
  Ok(AssertionResponse { assertion })
}

#[command(rename_all = "camelCase")]
pub(crate) async fn prepare_integrity_token<R: Runtime>(
  app: AppHandle<R>,
  cloud_project_number: Option<u64>,
) -> Result<()> {
  app
    .app_integrity()
    .prepare_integrity_token(cloud_project_number)
    .await
}

#[command(rename_all = "camelCase")]
pub(crate) async fn request_integrity_token<R: Runtime>(
  app: AppHandle<R>,
  client_data: String,
  opt_out_app_access_risk: Option<bool>,
) -> Result<TokenResponse> {
  let client_data = decode_client_data(&client_data)?;
  let opt_out = opt_out_app_access_risk.unwrap_or(false);
  let token = app
    .app_integrity()
    .request_integrity_token(&client_data, opt_out)
    .await?;
  Ok(TokenResponse { token })
}

#[command(rename_all = "camelCase")]
pub(crate) async fn request_classic_integrity_token<R: Runtime>(
  app: AppHandle<R>,
  nonce: String,
  cloud_project_number: Option<u64>,
) -> Result<TokenResponse> {
  let token = app
    .app_integrity()
    .request_classic_integrity_token(&nonce, cloud_project_number)
    .await?;
  Ok(TokenResponse { token })
}

#[command(rename_all = "camelCase")]
pub(crate) async fn show_remediation_dialog<R: Runtime>(
  app: AppHandle<R>,
  kind: RemediationKind,
  token: Option<String>,
  error_id: Option<String>,
) -> Result<DialogResponse> {
  let request = RemediationRequest {
    kind,
    token,
    error_id,
  };
  let result = app.app_integrity().show_remediation_dialog(request).await?;
  Ok(DialogResponse { result })
}

#[command(rename_all = "camelCase")]
pub(crate) async fn attest<R: Runtime>(
  app: AppHandle<R>,
  client_data: String,
  key_tag: Option<String>,
) -> Result<AttestResult> {
  let client_data = decode_client_data(&client_data)?;
  app
    .app_integrity()
    .attest(&client_data, key_tag.as_deref())
    .await
}

#[command(rename_all = "camelCase")]
pub(crate) async fn reset_key<R: Runtime>(
  app: AppHandle<R>,
  key_tag: Option<String>,
) -> Result<()> {
  app.app_integrity().reset_key(key_tag.as_deref()).await
}
