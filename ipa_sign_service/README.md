# RawrXD IPA Repair / Validation 002 — dependency-free C++20 source

This is **not** a bypass of Apple signing or provisioning. It is a package-repair and structural-inspection component for integrating an Apple-compatible signer into RawrXD.

## Implemented

- Make an IPA ZIP from an unpacked `Payload/<App>.app` directory, using deterministic sorted entries, ZIP stored method (no compression), UTF-8 name flag and CRC-32. Does not require zlib or other external libraries.
- Inspect a folder or a **stored-method** IPA; reject unsupported DEFLATE-compressed archives rather than misread them. Use an unpacked directory for arbitrary existing IPAs.
- Validate required `Info.plist` keys for XML plists (`CFBundleExecutable`, `CFBundleIdentifier`); identify executable, parse **thin little-endian Mach-O 64-bit** load-command table, locate `LC_CODE_SIGNATURE`, and check signature blob bounds.
- Identify presence of `embedded.mobileprovision` and `_CodeSignature/CodeResources` (does not validate their content).
- Check ZIP CRC, path traversal, and entry bounds. Reject symlinks, unsupported ZIP64 and unsupported binary plists.
- Report **INSTALLABLE_IPA=NOT_CERTIFIED** even when all structural signals are present: real Apple cryptographic verification and provisioning trust are separate and mandatory.

## Build

Windows MSVC: `cmake -S . -B build -G "Visual Studio 17 2022" -A x64 && cmake --build build --config Release`

Any C++20 compiler for source-level unit verification: `c++ -std=c++20 -O2 src/main.cpp -o rawr-ipa`

## Usage

`rawr-ipa inspect C:\\build\\UnsignedAppRoot` (contains `Payload\\Demo.app\\...`)

`rawr-ipa pack C:\\build\\UnsignedAppRoot C:\\build\\Demo.ipa`

`rawr-ipa inspect C:\\build\\Demo.ipa`

A clean ZIP archive is **not** a valid device-installable signed IPA. A real Apple signing pipeline still needs:

1. Properly linked Apple-target ARM64 Mach-O with Apple-compatible SDK and runtime dependencies.
2. Per-code-object CodeDirectory hash slots, nested code signing, an Apple-compatible embedded CMS signature, and secure use of the correct private key/certificate chain.
3. Correct bundle resources seal, application entitlements, and valid provisioning profile/device/team association for the intended distribution route.
4. Trust validation, deployment entitlement requirements, and device-install confirmation. Signing providers cannot guarantee universal iOS firmware compatibility.

Do not upload signing credentials to third-party services by default. Keep signing keys in a protected local key store. The prior `RAWRXD_NATIVE_SIGN_SERVICE_001` provides detached PKCS#7 artifact signing, **not** embedded Apple Mach-O code signing; never treat it as a substitute.

## Next integration

Add verified Apple CodeDirectory/CMS parser + signer against a legitimately provisioned test app and validate with Apple's tooling where available. Avoid modifying protected/system applications or falsifying certificates or device provisioning.
