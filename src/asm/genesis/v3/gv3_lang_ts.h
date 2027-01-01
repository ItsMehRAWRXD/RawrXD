/* Bounded TypeScript frontend and emitter. Kernel32 only, no CRT.
   Parses a bounded TypeScript subset of typed integer functions and
   emits equivalent TypeScript. Independently evaluates the parsed
   subset. Unsupported TypeScript fails closed.

   Supported: function declarations with required : number / : number[]
   annotations, integer literals, let locals, assignment, arithmetic
   (+ - * / %), comparisons, && || !, if/else, while, return, calls,
   number[] indexing, .length, and integer array sum loops.

   TypeScript number division is emitted as Math.trunc(a / b) so the
   bounded integer semantics survive tsc/node. This is not general
   TypeScript. Classes, interfaces, generics, any/unknown, strings,
   floats, async, modules, and unnamed constructs are rejected.

   Parent CMake/Mind wiring is required before canonical genesis.exe can
   expose these APIs. Isolated PASS is not Mind completion. */
#ifndef GV3_LANG_TS_H
#define GV3_LANG_TS_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef unsigned long long u64;
typedef long long i64;
typedef unsigned int u32;
typedef unsigned char u8;

enum {
    GV3_TS_OK = 0,
    GV3_TS_ARGS = 1,
    GV3_TS_PARSE = 2,
    GV3_TS_UNSUPPORTED = 3,
    GV3_TS_CAPACITY = 4,
    GV3_TS_UNKNOWN_LANG = 5,
    GV3_TS_EVAL = 6,
    GV3_TS_IO = 7,
    GV3_TS_TSC_MISSING = 8,
    GV3_TS_TYPE = 9
};

enum {
    GV3_TS_SRC_MAX = 8192,
    GV3_TS_OUT_MAX = 16384,
    GV3_TS_FN_MAX = 4,
    GV3_TS_PARAM_MAX = 4,
    GV3_TS_LOCAL_MAX = 8,
    GV3_TS_HOLD_MAX = 16,
    GV3_TS_NAME = 32,
    GV3_TS_PATH = 512,
    GV3_TS_ARR_MAX = 32
};

enum { GV3_TS_PK_SCALAR = 0, GV3_TS_PK_ARRAY = 1 };

/* Accept only language tokens "typescript" and "ts". */
int gv3_lang_ts_id(const char *name);

/* Discover tsc / tsc.cmd / tsc.js under PATH, npm, Program Files,
   and AppData. Writes an ANSI path. Returns GV3_TS_OK or
   GV3_TS_TSC_MISSING. */
int gv3_lang_ts_find_tsc(char *path, u32 cap);

/* Discover node.exe. Returns GV3_TS_OK or GV3_TS_IO. */
int gv3_lang_ts_find_node(char *path, u32 cap);

const char *gv3_lang_ts_tsc_path(void);
const char *gv3_lang_ts_node_path(void);

/* Parse the bounded subset. Returns GV3_TS_OK or a fail-closed status. */
int gv3_lang_ts_parse(const char *src);

/* Emit canonical TypeScript. On failure, out is emptied when possible. */
int gv3_lang_ts_emit(const char *src, char *out, u32 cap);

/* Emit a JS-compatible subset by stripping TypeScript annotations.
   Valid only when the bounded subset needs no type-only syntax.
   Integer division is still Math.trunc, which is valid JavaScript. */
int gv3_lang_ts_emit_js(const char *src, char *out, u32 cap);

/* Interpret one scalar-parameter function. Independent of emit/tsc. */
int gv3_lang_ts_eval(const char *src, const i64 *args, u32 nargs, i64 *out);

/* Interpret one function whose first parameter is number[].
   Remaining parameters, if any, are scalar integers. */
int gv3_lang_ts_eval_arr(const char *src, const i64 *vals, u32 n,
                         const i64 *extra, u32 nextra, i64 *out);

/* Parse src, emit TypeScript, parse the emission, and evaluate both.
   Requires one scalar function. Returns GV3_TS_OK only when equal. */
int gv3_lang_ts_roundtrip(const char *src, const i64 *args, u32 nargs, i64 *out);

u32 gv3_lang_ts_fn_count(void);
int gv3_lang_ts_fn_name(u32 idx, char *out, u32 cap);
int gv3_lang_ts_fn_arity(u32 idx, u32 *arity);
int gv3_lang_ts_fn_param_kind(u32 idx, u32 pidx, u32 *kind);

#endif
