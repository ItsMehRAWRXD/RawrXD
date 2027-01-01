/* Genesis Native Universal Toolchain. Kernel32 only, no CRT.
   Additive orchestrator over Aixd IR, ten-language frontends, synth,
   lower, and eval. Internal interpretation is GNUT_INTERP. Independent
   rustc, tsc, cl, javac, dxc, or GPU execution is never inferred from
   GNUT_INTERP. Missing external tools stay NOT_RUN.

   Isolated PASS is not Mind completion. Parent CMake/Mind wiring is
   required before canonical genesis.exe can expose these APIs. */
#ifndef GV3_GNUT_H
#define GV3_GNUT_H
#include "gv3_aixd_ir.h"
#include "gv3_lang_synth.h"
#include "gv3_gnut_rust.h"
#include "gv3_gnut_ts.h"

enum {
    GV3_GNUT_OK = 0,
    GV3_GNUT_ARGS = 1,
    GV3_GNUT_PARSE = 2,
    GV3_GNUT_UNSUPPORTED = 3,
    GV3_GNUT_CAPACITY = 4,
    GV3_GNUT_TYPE = 5,
    GV3_GNUT_OWN = 6,
    GV3_GNUT_BORROW = 7,
    GV3_GNUT_LIFE = 8,
    GV3_GNUT_EVAL = 9,
    GV3_GNUT_MISSING = 10,
    GV3_GNUT_IO = 11
};

enum {
    GV3_GNUT_INTERP = 1,
    GV3_GNUT_EXTERNAL = 2
};

enum {
    GV3_GNUT_OUT_MAX = 32768,
    GV3_GNUT_PATH = 512
};

int gv3_gnut_id(const char *name, u32 *lang);
const char *gv3_gnut_name(u32 lang);

/* Static capability record for a supported language subset. */
int gv3_gnut_capability(u32 lang, char *out, u32 cap);

/* Scan source for unsupported semantics. Writes STATUS=OK or
   STATUS=UNSUPPORTED plus SEMANTIC=. Fail closed on bad args. */
int gv3_gnut_unsupported(u32 lang, const char *src, char *out, u32 cap);

/* Parse with the matching native frontend or GNUT checker. */
int gv3_gnut_parse(u32 lang, const char *src);

/* Language-specific check. Rust uses ownership/borrow/lifetime.
   TypeScript uses the GNUT type checker. Other languages parse and
   report capability. report always records INTERP=GNUT_INTERP. */
int gv3_gnut_check(u32 lang, const char *src, char *report, u32 cap);

int gv3_gnut_eval_i64(u32 lang, const char *src, const i64 *args, u32 nargs, i64 *out);

int gv3_gnut_synth(const char *spec, u32 lang, char *out, u32 cap);
int gv3_gnut_aixd_from_spec(const char *spec, AixdIr *ir);
int gv3_gnut_aixd_eval(const AixdIr *ir, u32 fn, const i64 *args, u32 nargs, i64 *out);

int gv3_gnut_ts_to_js(const char *src, char *js, u32 cap);

/* Discover an external tool. Returns GV3_GNUT_OK or GV3_GNUT_MISSING.
   Discovery is not execution evidence. */
int gv3_gnut_find_tool(const char *tool, char *path, u32 cap);

/* Write INTERP=GNUT_INTERP or EXTERNAL=<tool> plus STATUS=. */
int gv3_gnut_disposition(u32 kind, const char *tool, const char *status, char *out, u32 cap);

#endif
