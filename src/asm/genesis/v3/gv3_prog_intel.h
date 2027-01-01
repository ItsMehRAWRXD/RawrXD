/* Retained programming intelligence: reconstruct, emit, reuse. Kernel32 only. */
#ifndef GV3_PROG_INTEL_H
#define GV3_PROG_INTEL_H
#include "gv3.h"

int gv3_prog_intel_retain_rules(void);
int gv3_prog_intel_emit(const char *name, const char *lang, char *out, u32 cap);
int gv3_prog_intel_complete(const char *prefix, char *out, u32 cap);
int gv3_prog_intel_complete_src(const char *src, const char *prefix, char *out, u32 cap);
int gv3_prog_intel_known(const char *name);
u32 gv3_prog_intel_count(void);
int gv3_prog_intel_nth(u32 i, char *name, u32 cap);
u32 gv3_prog_intel_arity(const char *name);
int gv3_prog_intel_eval(const char *name, const i64 *args, u32 nargs, i64 *out);
int gv3_prog_intel_latent(const char *args, char *prog, u32 cap, char *formula, u32 fcap);
int gv3_prog_intel_compose(const char *args, char *prog, u32 cap, char *formula, u32 fcap);
int gv3_prog_intel_gap_ready(const char *name);
int gv3_prog_intel_ask(const char *query, char *answer, u32 cap);
#endif
