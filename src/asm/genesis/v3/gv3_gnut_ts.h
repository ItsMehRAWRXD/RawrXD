/* Genesis native TypeScript type checker and JavaScript lowering.
   Kernel32 only, no CRT. Type checking and lowering are GNUT_INTERP.
   They are not tsc results. Unsupported TypeScript fails closed.

   Supported subset:
     function declarations
     types number, boolean, number[]
     let locals, assignment, if/else, while, return
     arithmetic, comparison, boolean logic
     array index and .length
     calls between functions in the module

   JavaScript lowering strips annotations, keeps boolean literals, and
   emits Math.trunc for integer division so bounded integer semantics
   survive the JS frontend.

   Isolated PASS is not Mind completion. Parent CMake/Mind wiring is
   required before canonical genesis.exe can expose these APIs. */
#ifndef GV3_GNUT_TS_H
#define GV3_GNUT_TS_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef unsigned long long gnut_u64;
typedef long long gnut_i64;
typedef unsigned int gnut_u32;
typedef unsigned char gnut_u8;

enum {
    GV3_GNUT_TS_OK = 0,
    GV3_GNUT_TS_ARGS = 1,
    GV3_GNUT_TS_PARSE = 2,
    GV3_GNUT_TS_UNSUPPORTED = 3,
    GV3_GNUT_TS_CAPACITY = 4,
    GV3_GNUT_TS_TYPE = 5,
    GV3_GNUT_TS_EVAL = 6
};

enum {
    GV3_GNUT_TS_SRC_MAX = 8192,
    GV3_GNUT_TS_OUT_MAX = 16384,
    GV3_GNUT_TS_NAME = 32
};

int gv3_gnut_ts_typecheck(const char *src, char *report, gnut_u32 cap);
int gv3_gnut_ts_lower_js(const char *src, char *out, gnut_u32 cap);
int gv3_gnut_ts_eval(const char *src, const gnut_i64 *args, gnut_u32 nargs, gnut_i64 *out);
int gv3_gnut_ts_eval_arr(const char *src, const gnut_i64 *vals, gnut_u32 n,
                         const gnut_i64 *extra, gnut_u32 nextra, gnut_i64 *out);
const char *gv3_gnut_ts_subset(void);

#endif
