# Genesis production memory runtime receipt

Date: 2026-12-13 (America/New_York)

This receipt records the CPU-safe production `rawr_run` integration test executed
in the isolated convergence worktree. It exercises the real runner and the
registered CTest lifecycle, not a standalone memory substitute.

## Build provenance

- Worktree: `E:\\reap-convergence`
- Branch: `codex/reap-convergence`
- Source baseline before this receipt: `aa6ac0b758f88baf3d7e91b3d5673bdf50a1b1af`
- Integrated conversation-memory commits: `f975f0326a`, `aa6ac0b758`
- Build directory: `E:\\reap-convergence-build\\cmake-memory`
- Configuration: Ninja, CPU-safe Release configuration, Vulkan/CUDA/HIP disabled
- Executable: `tools/rawrxd_parity_final/rawr_run.exe`
- Executable size: `679424` bytes
- Executable SHA-256: `F8D443D0E3A76E4E57369BE804CB8E1B29BF9A80AD9D2258D30534AC12116E70`

## Actual terminal results

```text
CONFIG_EXIT=0
BUILD_EXIT=0
CTEST_TEST=rawr_genesis_memory_lifecycle
CTEST_RESULT=1/1 PASS
CTEST_EXIT=0
```

The lifecycle covers the real executable's memory integrity self-test,
conversation-scoped persistence, cross-scope isolation, all-conversation
recall, generation updates, explicit forgetting, compaction, Beaconism-backed
payload admission/release, and corrupted-record rejection. The test uses a
collision-safe system temporary root to avoid Windows path-length failures and
does not delete prior failed-run directories.

## Disposition

This closes the production runner memory lifecycle milestone for the tested
CPU-safe configuration. Native RAMF v2 image compatibility, full Rawr GUI
integration, Vulkan residency certification, and multimodal vision remain open
and are not claimed by this receipt.
