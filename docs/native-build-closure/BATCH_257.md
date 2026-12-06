# Batch 257 — native build and CTest recovery

After source ownership is reconciled, run the same configured native build from a clean build directory and retain complete configure, compile, link and CTest logs.

Acceptance:
- Full build exit code is zero.
- CTest reports executed, passed, failed and not-run counts.
- Each failure is tied to its exact target/test and log.
- Vulkan-enabled and Vulkan-disabled configurations are reported separately.
- A partial target build is never labeled a full-build pass.
