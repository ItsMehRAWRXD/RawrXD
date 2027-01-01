/* Bounded Python frontend and emitter. Kernel32 only, no CRT.
   Parses a bounded integer Python subset and emits equivalent Python.
   Independently evaluates the parsed subset. Unsupported Python fails closed.

   Supported: def, integers, assignment, arithmetic (+ - * // %),
   comparisons, and/or/not, if/elif/else, return, for-in-range,
   integer list literals, for-in-list, and sum(list).

   This is not general Python. Classes, imports, floats, true division,
   comprehensions, lambdas, while, exceptions, and unnamed constructs
   are rejected.

   Parent CMake/Mind wiring is required before canonical genesis.exe can
   expose these APIs. Isolated PASS is not Mind completion. */
#ifndef GV3_LANG_PY_H
#define GV3_LANG_PY_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef unsigned long long u64;
typedef long long i64;
typedef unsigned int u32;
typedef unsigned char u8;

enum {
    GV3_PY_OK = 0,
    GV3_PY_ARGS = 1,
    GV3_PY_PARSE = 2,
    GV3_PY_UNSUPPORTED = 3,
    GV3_PY_CAPACITY = 4,
    GV3_PY_EVAL = 5,
    GV3_PY_IO = 6
};

enum {
    GV3_PY_SRC_MAX = 8192,
    GV3_PY_OUT_MAX = 16384,
    GV3_PY_FN_MAX = 4,
    GV3_PY_PARAM_MAX = 4,
    GV3_PY_LOCAL_MAX = 8,
    GV3_PY_HOLD_MAX = 16,
    GV3_PY_NAME = 32,
    GV3_PY_LIST_MAX = 16,
    GV3_PY_ITER_MAX = 4096
};

/* Parse Python source of 1..GV3_PY_FN_MAX bounded integer functions and
   emit equivalent Python. On failure, out is emptied when out and cap allow. */
int gv3_lang_py_emit(const char *src, char *out, u32 cap);

/* Evaluate the parsed subset. Requires exactly one function in src.
   Independent of the emit path. */
int gv3_lang_py_eval(const char *src, const i64 *args, u32 nargs, i64 *out);

/* Parse src, emit Python, parse the emission, and evaluate both on args.
   Requires one function. Returns GV3_PY_OK only when both evaluations match. */
int gv3_lang_py_roundtrip(const char *src, const i64 *args, u32 nargs, i64 *out);

#endif
