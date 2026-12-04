// The commands are implemented in Swift on iOS (ios/Sources), in Kotlin on Android (android/src) and
// in Rust on macOS (src/macos.rs). This generates their permissions and, when targeting a mobile
// platform, builds and links the native project.
const COMMANDS: &[&str] = &[
  "get_support",
  "generate_key",
  "attest_key",
  "generate_assertion",
  "prepare_integrity_token",
  "request_integrity_token",
  "request_classic_integrity_token",
  "show_remediation_dialog",
  "attest",
  "reset_key",
];

fn main() {
  let result = tauri_plugin::Builder::new(COMMANDS)
    .ios_path("ios")
    .android_path("android")
    .try_build();

  // docs.rs mounts the sources read-only, so the build step can fail there; it is irrelevant to
  // the documentation. `cfg(docsrs)` does not reach build scripts, hence the env var.
  if std::env::var_os("DOCS_RS").is_none() {
    result.unwrap();
  }
}
