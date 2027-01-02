# Wave 6 — portability fixes and independent dialogue trace audit

The user-supplied Windows transcript Pasted text(20270102-055611).txt
(SHA256 dfe0d79032cdba5e807a97953fbea9a43801141149a7babc0d7b1e652f4faac3)
reports a successful isolated MSVC/MASM native Release build on wave 1–4
commit c5326320f986f6c68cc13998ba0ecdfe0738d3e2. The native build isolated
the actual Genesis CMake block because a pre-existing unrelated missing
ScreenshotPerception.cpp reference blocks full-root configuration. No full
root build or promoted candidate follows from this receipt.

The same transcript reports two independently isolated Wave 2 portability
defects. Implemented in existing production C sources:
- gv3_py_synth.c: unconditional byte-wise initialization of PsSpec, no
  Windows-only dependency on gv_zero from standalone synthesis.
- gv3_lang_synth.c: control condition reuses the parentheses already emitted
  for binary/unary expressions. Other expressions get the required pair;
  applies to C if and while. No redundant equality wrapper. Existing C++
  loop refusal is unchanged.

All original 15 pipeline oracle fixtures retained: 2,175 IR/C/Python,
1,409 C++, 2,164 JS and 960 native NL independent executions in each mode.
36 added checks on real emitted C/C++ control conditions. GCC normal and
UBSan passed. The exact amended sources have not been built here with
Windows MSVC/MASM or Clang; prior Windows results are reported separately.

## DLG01 / DLG11 diagnostic audit

The canonical E:/Genesis_Digest tools and source are absent at inspected
repo locations. The latest native full-suite DLG01 and DLG11 failed;
isolated DLG01 passed. Unknown child failure cannot be assigned a cause
from aggregates alone. No change to the original native scorer assertion
or independently verified closure is claimed.

The existing DLG01 diagnostic runner now records raw stdout/stderr as
base64 plus digests, checks executable/dictionary identity before and
after every invocation, records a run manifest and hashes the exact JSONL
transcript. The new independent rescorer reparses original child bytes,
validates exact turn order/count, process results, raw/cached output
agreement and identity, independently computes both original and strict
DLG01 scores, and compares per-case and aggregate values. It refuses
missing, mixed or malformed evidence instead of silently dropping cases.
Agreement is distinct from gate pass. This is DLG01 only; full DLG11 remains open.

Five runner tests and ten rescorer tests pass on hosted Linux. These are
harness tests with test-authored records, not native model results.

To run against a real candidate on Windows:

    python tests/genesis_dialogue_trace.py --exe <native-exe> --dictionary <dict-bin> --expected-sha256 <full-exe-sha> --output <fresh-run-dir>
    python tests/genesis_dialogue_rescore.py --exe <native-exe> --dictionary <dict-bin> --expected-sha256 <full-exe-sha> --trace <same-run-dir>

This preserves observed file identity before/after each process; it is not
proof of in-process identity if another program changes files mid-run.
Integrate equivalent capture in the canonical full DLG suite once its
source is available and independently rescore all raw records there.

PROMOTE=0 CERTIFIED=0 RELEASE=HELD
