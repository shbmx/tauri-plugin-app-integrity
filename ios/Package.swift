// swift-tools-version:5.5

import PackageDescription

let package = Package(
  name: "tauri-plugin-app-integrity",
  platforms: [
    .macOS(.v11),
    // DCAppAttestService needs iOS 14.
    .iOS(.v14),
  ],
  products: [
    .library(
      name: "tauri-plugin-app-integrity",
      type: .static,
      targets: ["tauri-plugin-app-integrity"])
  ],
  dependencies: [
    // Copied in by the plugin's build script (tauri-plugin) from the Tauri crate.
    .package(name: "Tauri", path: "../.tauri/tauri-api")
  ],
  targets: [
    .target(
      name: "tauri-plugin-app-integrity",
      dependencies: [
        .byName(name: "Tauri")
      ],
      path: "Sources",
      linkerSettings: [
        .linkedFramework("CryptoKit"),
        .linkedFramework("DeviceCheck"),
        .linkedFramework("Security"),
      ])
  ]
)
