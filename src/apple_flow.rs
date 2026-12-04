//! The high-level App Attest flow behind `attest` on macOS: which key to use, when to attest a new
//! one, and what to keep in the Keychain. It mirrors `attest`/`attestNew` in
//! `ios/Sources/AppIntegrityPlugin.swift` and is written against two small traits so it can be
//! tested without DeviceCheck or the Keychain.

use serde::{Deserialize, Serialize};

use crate::{AttestResult, Error, INVALID_KEY, Result, SERVICE_UNAVAILABLE};

/// The three DeviceCheck calls the flow needs.
pub(crate) trait AttestService {
  async fn generate_key(&self) -> Result<String>;
  async fn attest_key(&self, key_id: &str, client_data: &[u8]) -> Result<String>;
  async fn generate_assertion(&self, key_id: &str, client_data: &[u8]) -> Result<String>;
}

/// Where the key id per tag is kept. `load` treats an unreadable item as absent.
pub(crate) trait KeyVault {
  fn load(&self, tag: &str) -> Result<Option<StoredKey>>;
  fn save(&self, tag: &str, key: &StoredKey) -> Result<()>;
  fn delete(&self, tag: &str) -> Result<()>;
}

/// The key id stored per tag, and whether Apple attested it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StoredKey {
  pub key_id: String,
  pub attested: bool,
}

impl StoredKey {
  pub fn pending(key_id: &str) -> Self {
    Self {
      key_id: key_id.into(),
      attested: false,
    }
  }

  pub fn attested(key_id: &str) -> Self {
    Self {
      key_id: key_id.into(),
      attested: true,
    }
  }
}

fn is_invalid_key(error: &Error) -> bool {
  error.code() == Some(INVALID_KEY)
}

/// An assertion with the key stored under `tag`, attesting a new key first when there is none, its
/// attestation never finished, or App Attest rejected it (`rotated: true`).
pub(crate) async fn attest(
  service: &impl AttestService,
  vault: &impl KeyVault,
  tag: &str,
  client_data: &[u8],
) -> Result<AttestResult> {
  match vault.load(tag)? {
    None => attest_new(service, vault, tag, client_data, None, false).await,
    Some(StoredKey {
      key_id,
      attested: false,
    }) => match attest_new(service, vault, tag, client_data, Some(key_id), false).await {
      // A pending key left over from before a reinstall: attest_new deleted it; start afresh.
      Err(error) if is_invalid_key(&error) => {
        attest_new(service, vault, tag, client_data, None, true).await
      }
      other => other,
    },
    Some(StoredKey { key_id, .. }) => {
      match service.generate_assertion(&key_id, client_data).await {
        Ok(assertion) => Ok(AttestResult::AppleAssertion { key_id, assertion }),
        Err(error) if is_invalid_key(&error) => {
          vault.delete(tag)?;
          attest_new(service, vault, tag, client_data, None, true).await
        }
        Err(error) => Err(error),
      }
    }
  }
}

/// Attests `pending` (a key whose attestation failed with `SERVICE_UNAVAILABLE`) or a new key,
/// stores it and signs the client data with it. On any failure but `SERVICE_UNAVAILABLE` the key is
/// forgotten, so the next call starts with a new one rather than asserting with a key the server
/// never saw.
async fn attest_new(
  service: &impl AttestService,
  vault: &impl KeyVault,
  tag: &str,
  client_data: &[u8],
  pending: Option<String>,
  rotated: bool,
) -> Result<AttestResult> {
  let key_id = match pending {
    Some(key_id) => key_id,
    None => {
      let key_id = service.generate_key().await?;
      vault.save(tag, &StoredKey::pending(&key_id))?;
      key_id
    }
  };
  let attestation = match service.attest_key(&key_id, client_data).await {
    Ok(attestation) => attestation,
    // Apple: retry later with the same key so the fraud metric is not inflated.
    Err(error) if error.code() == Some(SERVICE_UNAVAILABLE) => return Err(error),
    Err(error) => {
      vault.delete(tag)?;
      return Err(error);
    }
  };
  vault.save(tag, &StoredKey::attested(&key_id))?;
  match service.generate_assertion(&key_id, client_data).await {
    Ok(assertion) => Ok(AttestResult::AppleAttestation {
      key_id,
      attestation,
      assertion,
      rotated,
    }),
    // The attestation never reaches the server, so the key must not be used for assertions.
    Err(error) => {
      vault.delete(tag)?;
      Err(error)
    }
  }
}

#[cfg(test)]
mod tests {
  use std::{cell::RefCell, collections::HashMap};

  use super::*;
  use crate::UNKNOWN;

  fn service_error(code: &'static str) -> Error {
    Error::Service {
      code,
      message: code.into(),
      platform_code: None,
    }
  }

  /// DeviceCheck stand-in: keys are numbered; scripted failures are popped per call.
  #[derive(Default)]
  struct FakeService {
    next: RefCell<u32>,
    attest_fails: RefCell<Vec<&'static str>>,
    assert_fails: RefCell<Vec<&'static str>>,
    calls: RefCell<Vec<String>>,
  }

  impl AttestService for FakeService {
    async fn generate_key(&self) -> Result<String> {
      *self.next.borrow_mut() += 1;
      let key = format!("key{}", self.next.borrow());
      self.calls.borrow_mut().push(format!("generate {key}"));
      Ok(key)
    }

    async fn attest_key(&self, key_id: &str, _: &[u8]) -> Result<String> {
      self.calls.borrow_mut().push(format!("attest {key_id}"));
      match self.attest_fails.borrow_mut().pop() {
        Some(code) => Err(service_error(code)),
        None => Ok(format!("att-{key_id}")),
      }
    }

    async fn generate_assertion(&self, key_id: &str, _: &[u8]) -> Result<String> {
      self.calls.borrow_mut().push(format!("assert {key_id}"));
      match self.assert_fails.borrow_mut().pop() {
        Some(code) => Err(service_error(code)),
        None => Ok(format!("as-{key_id}")),
      }
    }
  }

  #[derive(Default)]
  struct FakeVault(RefCell<HashMap<String, StoredKey>>);

  impl KeyVault for FakeVault {
    fn load(&self, tag: &str) -> Result<Option<StoredKey>> {
      Ok(self.0.borrow().get(tag).cloned())
    }
    fn save(&self, tag: &str, key: &StoredKey) -> Result<()> {
      self.0.borrow_mut().insert(tag.into(), key.clone());
      Ok(())
    }
    fn delete(&self, tag: &str) -> Result<()> {
      self.0.borrow_mut().remove(tag);
      Ok(())
    }
  }

  fn run(service: &FakeService, vault: &FakeVault) -> Result<AttestResult> {
    tauri::async_runtime::block_on(attest(service, vault, "default", b"data"))
  }

  fn stored(vault: &FakeVault) -> Option<StoredKey> {
    vault.0.borrow().get("default").cloned()
  }

  #[test]
  fn attests_once_then_asserts() {
    let (service, vault) = (FakeService::default(), FakeVault::default());
    let first = run(&service, &vault).unwrap();
    assert!(
      matches!(first, AttestResult::AppleAttestation { ref key_id, rotated: false, .. } if key_id == "key1")
    );
    assert_eq!(stored(&vault), Some(StoredKey::attested("key1")));
    let second = run(&service, &vault).unwrap();
    assert!(matches!(second, AttestResult::AppleAssertion { ref key_id, .. } if key_id == "key1"));
  }

  #[test]
  fn a_failed_first_assertion_forgets_the_key() {
    let (service, vault) = (FakeService::default(), FakeVault::default());
    service.assert_fails.borrow_mut().push(UNKNOWN);
    assert_eq!(run(&service, &vault).unwrap_err().code(), Some(UNKNOWN));
    assert_eq!(stored(&vault), None);
    // The next call attests a new key instead of asserting with one the server never saw.
    let next = run(&service, &vault).unwrap();
    assert!(matches!(next, AttestResult::AppleAttestation { ref key_id, .. } if key_id == "key2"));
  }

  #[test]
  fn an_unreachable_apple_keeps_the_pending_key_for_the_next_call() {
    let (service, vault) = (FakeService::default(), FakeVault::default());
    service.attest_fails.borrow_mut().push(SERVICE_UNAVAILABLE);
    assert_eq!(
      run(&service, &vault).unwrap_err().code(),
      Some(SERVICE_UNAVAILABLE)
    );
    assert_eq!(stored(&vault), Some(StoredKey::pending("key1")));
    let next = run(&service, &vault).unwrap();
    assert!(
      matches!(next, AttestResult::AppleAttestation { ref key_id, rotated: false, .. } if key_id == "key1")
    );
  }

  #[test]
  fn an_invalid_pending_key_is_replaced_in_the_same_call() {
    let (service, vault) = (FakeService::default(), FakeVault::default());
    vault.save("default", &StoredKey::pending("old")).unwrap();
    service.attest_fails.borrow_mut().push(INVALID_KEY);
    let result = run(&service, &vault).unwrap();
    assert!(
      matches!(result, AttestResult::AppleAttestation { ref key_id, rotated: true, .. } if key_id == "key1")
    );
    assert_eq!(stored(&vault), Some(StoredKey::attested("key1")));
  }

  #[test]
  fn an_invalid_attested_key_is_rotated() {
    let (service, vault) = (FakeService::default(), FakeVault::default());
    vault.save("default", &StoredKey::attested("old")).unwrap();
    service.assert_fails.borrow_mut().push(INVALID_KEY);
    let result = run(&service, &vault).unwrap();
    assert!(
      matches!(result, AttestResult::AppleAttestation { ref key_id, rotated: true, .. } if key_id == "key1")
    );
    assert_eq!(
      *service.calls.borrow(),
      ["assert old", "generate key1", "attest key1", "assert key1"]
    );
  }

  #[test]
  fn stored_keys_round_trip() {
    let json = serde_json::to_string(&StoredKey::pending("abc")).unwrap();
    assert_eq!(json, r#"{"keyId":"abc","attested":false}"#);
    let key: StoredKey = serde_json::from_str(r#"{"keyId":"abc","attested":true}"#).unwrap();
    assert!(key.attested);
  }
}
