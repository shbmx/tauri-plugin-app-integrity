//! Errors cross the IPC boundary as `{ code, message }`. Off iOS, Android and macOS the Rust API
//! reports nothing supported and returns `Error::Unsupported`; on macOS the Play Integrity calls do.
//! These tests run on the host. (The command handlers only forward to this API, so they behave the
//! same.)
#![cfg(not(any(target_os = "ios", target_os = "android")))]

use serde_json::json;
use tauri::test::{MockRuntime, mock_builder, mock_context, noop_assets};
use tauri_plugin_app_integrity::{
  AppIntegrityExt, Error, INTERRUPTED, INVALID_INPUT, INVALID_KEY, KEY_STORAGE, Platform,
  RemediationKind, RemediationRequest, SERVICE_UNAVAILABLE, UNSUPPORTED,
};

fn app() -> tauri::App<MockRuntime> {
  mock_builder()
    .plugin(tauri_plugin_app_integrity::init())
    .build(mock_context(noop_assets()))
    .expect("failed to build app")
}

#[cfg(not(target_os = "macos"))]
#[test]
fn rust_api_reports_nothing_supported() {
  let app = app();
  let integrity = app.app_integrity();
  let support = tauri::async_runtime::block_on(integrity.get_support()).expect("support");
  assert_eq!(support.platform, Platform::None);
  assert!(!support.app_attest && !support.play_integrity);
  let results = tauri::async_runtime::block_on(async {
    [
      integrity.generate_key().await.err(),
      integrity.attest_key("k", b"data").await.err(),
      integrity.generate_assertion("k", b"data").await.err(),
      integrity.attest(b"data", None).await.err(),
      integrity.reset_key(None).await.err(),
    ]
  });
  for error in results {
    let error = error.expect("call should fail off iOS, Android and macOS");
    assert_eq!(error.code(), Some(UNSUPPORTED));
  }
}

#[test]
fn play_integrity_is_unsupported_off_android() {
  let app = app();
  let integrity = app.app_integrity();
  let dialog = RemediationRequest {
    kind: RemediationKind::GetIntegrity,
    token: None,
    error_id: Some("e".into()),
  };
  let results = tauri::async_runtime::block_on(async {
    [
      integrity.prepare_integrity_token(Some(1)).await.err(),
      integrity
        .request_integrity_token(b"data", false)
        .await
        .err(),
      integrity
        .request_classic_integrity_token("bm9uY2U", None)
        .await
        .err(),
      integrity.show_remediation_dialog(dialog).await.err(),
    ]
  });
  for error in results {
    assert_eq!(
      error.expect("Play Integrity is Android-only").code(),
      Some(UNSUPPORTED)
    );
  }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_reports_apple_and_checks_input() {
  let app = app();
  let integrity = app.app_integrity();
  let support = tauri::async_runtime::block_on(integrity.get_support()).expect("support");
  assert_eq!(support.platform, Platform::Apple);
  assert!(!support.play_integrity);
  // A test binary is not a signed app, so App Attest is off (or the input check fires first).
  let error = tauri::async_runtime::block_on(integrity.attest(b"", None)).expect_err("empty data");
  assert_eq!(error.code(), Some(INVALID_INPUT));
  let error =
    tauri::async_runtime::block_on(integrity.attest(b"x", Some("bad tag"))).expect_err("bad tag");
  assert_eq!(error.code(), Some(INVALID_INPUT));
}

#[test]
fn errors_serialize_with_code_and_message() {
  let cases = [
    (Error::Unsupported("no".into()), json!(UNSUPPORTED), "no"),
    (
      Error::InvalidInput("bad".into()),
      json!(INVALID_INPUT),
      "bad",
    ),
    (
      Error::Service {
        code: INVALID_KEY,
        message: "rejected".into(),
        platform_code: None,
      },
      json!(INVALID_KEY),
      "rejected",
    ),
    (
      Error::KeyStorage("locked".into()),
      json!(KEY_STORAGE),
      "Could not store the App Attest key: locked",
    ),
    (
      Error::Interrupted,
      json!(INTERRUPTED),
      "The attestation call was interrupted",
    ),
  ];
  for (error, code, message) in cases {
    let value = serde_json::to_value(error).unwrap();
    assert_eq!(value, json!({ "code": code, "message": message }));
  }
}

#[test]
fn service_errors_carry_the_platform_code() {
  let error = Error::Service {
    code: INVALID_KEY,
    message: "rejected".into(),
    platform_code: Some(3),
  };
  assert_eq!(
    serde_json::to_value(error).unwrap(),
    json!({ "code": INVALID_KEY, "message": "rejected", "platformCode": 3 })
  );
}

#[test]
fn only_transient_codes_are_retryable() {
  let unavailable = Error::Service {
    code: SERVICE_UNAVAILABLE,
    message: String::new(),
    platform_code: None,
  };
  assert!(unavailable.is_retryable());
  assert!(!Error::Unsupported(String::new()).is_retryable());
  assert!(!Error::Interrupted.is_retryable());
}
