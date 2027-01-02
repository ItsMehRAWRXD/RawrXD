/* Native Python synthesis and independent verification (Kernel32 only, zero CRT).
   Parses general natural-language function specifications (any function name,
   parameters and supported body semantics), lowers to verified AixdIr where
   applicable, verifies behavior on independently constructed input vectors
   using an independent C reference oracle, and emits clean Python source.
   Fails closed on unsupported specifications. No external interpreter needed. */
#ifndef GV3_PY_SYNTH_H
#define GV3_PY_SYNTH_H
#include "gv3.h"

/* Returns 1 and fills out with "def name(...):\n ..." only when the specification
   was recognized AND passed internal independent behavioral verification.
   Returns 0 on non-code prompt or unsupported/unverifiable spec. */
int gv3_py_synth_nl(const char *query, char *out, u32 cap, char *why, u32 wcap);

/* Self-test on fresh synthetic specification variants. */
int gv3_py_synth_selftest(char *report, u32 rcap);

#endif
