# Parity closure wave 1: bounded Python scalar synthesis

Baseline on both repositories: ec4819ad1c22562208f5c9ffdd713b2d86ce268a.
Previous `gv3_py_synth.c` blob: d07521bfab217c97cbaf018777d9ec6db433e4b5.

## Actual implementation
The native Python synthesis path now recognizes full scalar expressions rather
than starting at the first named parameter. This preserves leading literals,
unary operators and parentheses, and rejects unsupported symbolic expressions
instead of reducing them to unrelated keywords. The shared production header
implements checked signed 64-bit arithmetic, Python floor division and modulo,
exact-case names, single comparisons, and bounded parsing. True division and
other grammar outside the supported subset abstain. The exact scalar emission
helper rejects incomplete output. Duplicate, invalid and truncated signature
identifiers are rejected. The native selftest retains the six previous prompts
and adds positive and negative full-expression cases.

## Independently executed (Linux GCC)
- 39 expressions, 657 vectors each, 25,623 total input evaluations.
- 22,735 successful checked evaluations and 2,888 expected domain refusals.
- 22,735 executions of the exact emitted Python functions matched independent
  Python AST/checked integer reference results and output types.
- 21 invalid expressions, 4 bad identifiers, and 42 too-small buffers rejected.
- Same checks passed with undefined-behavior sanitizer enabled.
- Test: `python tests/genesis_py_scalar_portable.py`; sanitizer:
  `python tests/genesis_py_scalar_portable.py --ubsan`.
  The test intentionally builds only the exact platform-free production
  header; no fake Windows runtime, substitute native engine or stub is used.

## Gate disposition
FG145 (native code synthesis): partial implementation and portable evidence.
FG146 (generated-code correctness): partial portable emitted-code evidence.
GEN01 nonlinear and GEN02 unseen algorithm synthesis: bounded sub-capability
improved; full holdout thresholds still open.
GEN12 repository-scale programming: open.
PAR08 no-stubs/regression review: open.
All 180 official gates and 44 proposed extensions retain their prior overall
closure status. The historical 180-gate ledger is not modified. No release
certification is issued.

## Unverified
The complete Windows/MSVC/MASM linkage, CLI dispatch, revised native selftest
and existing full native regression suite must still run on an actual Windows
candidate. No Windows runtime execution is claimed. Existing non-scalar
natural-language lowering is retained and its behavioral proof remains open.
This is not a benchmark of unrestricted intelligence, not an independent
model leaderboard result, and not a new production release.

PROMOTE=0 CERTIFIED=0 RELEASE=HELD
