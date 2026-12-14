# Genesis RAMF FG005 — Native SHA-256 acceptance receipt

Date: 2026-12-13

The isolated `codex/reap-convergence` worktree was configured and built with
MSVC/Ninja, with the supplied MASM implementation assembled by ML64. The
native SHA-256 test and the existing RAMF integrity regression both passed.

| Check | Result |
| --- | --- |
| Native MASM SHA-256 target build | PASS |
| `genesis_ramf_sha256_native` CTest | PASS, 1/1 |
| Existing `genesis_ramf_integrity` CTest | PASS, 1/1 |
| Native executable | `genesis_ramf_sha256_native_test.exe` |
| Native executable SHA-256 | `F117EBBB66DDA230D12B25377D2CDE34D161E54C6B03B5ABCA43FF2A9D6DED91` |
| Integrity executable SHA-256 | `D22A46A4E88BACA06767F48E987E8933F02EA5C368CF8BFA82C76E8CF792B2C9` |
| Native unwind metadata inspection | PASS |
| External crypto runtime | NONE |

The test executable uses the existing C++ SHA-256 implementation only as a
differential oracle; the candidate path under test is the native MASM
implementation. No production source model, primary worktree, or publication
hold was changed.

This receipt seals FG005 for the tested Windows build. Whole-image, section and
payload binding remain FG006 work.
