# tauri-plugin-app-integrity example

A minimal Vite + TypeScript app that shows what the device supports and has buttons to attest a
sample request, reset the App Attest key and show Google's remediation dialog. It prints the raw
proofs; a real app sends them to its server to verify.

## iOS

```sh
cd examples/tauri-app
pnpm install
pnpm tauri ios init
# Enable App Attest for your App ID, set your Apple team and bundle ID, and add the
# appattest-environment entitlement (see the main README).
pnpm tauri ios dev --device   # App Attest is not available in the simulator
```

## Android

```sh
cd examples/tauri-app
pnpm install
pnpm tauri android init
# Set identifier to your Play app's package name and plugins.app-integrity.cloudProjectNumber
# in src-tauri/tauri.conf.json (see the main README).
pnpm tauri android dev
```

Play Integrity needs a device or emulator with Google Play. Verdicts are only meaningful for an app
Google Play knows: upload a build to an internal testing track, or use Play Console's test responses.

## macOS

App Attest needs macOS 27 or later, a signed `.app` and a provisioning profile with the App Attest
Opt-In capability; `src-tauri/Entitlements.plist` holds the entitlements. `pnpm tauri dev` runs
fine but reports `appAttest: false`.

On Windows and Linux the app runs, but every call reports `UNSUPPORTED`.
