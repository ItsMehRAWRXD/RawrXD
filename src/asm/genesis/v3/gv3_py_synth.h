/* Native bounded Python synthesis (Kernel32 only, zero CRT).
   Recognizes supported natural-language function specifications. Scalar
   expressions use a checked Python integer grammar; unsupported expressions
   abstain. The internal checks are not equivalent to executing emitted code.
   Independent portable scalar emission tests live in tests/genesis_py_scalar_portable.py.
   Other lowering paths remain bounded and require separate native validation. */
#ifndef GV3_PY_SYNTH_H
#define GV3_PY_SYNTH_H
#include "gv3.h"

/* Returns 1 and fills out with "def name(...):\n ..." only when the specification
   was recognized AND passed bounded internal candidate checks.
   Returns 0 on non-code prompt or unsupported/unverifiable spec. */
int gv3_py_synth_nl(const char *query, char *out, u32 cap, char *why, u32 wcap);

/* Self-test on fresh synthetic specification variants. */
int gv3_py_synth_selftest(char *report, u32 rcap);

#endif
