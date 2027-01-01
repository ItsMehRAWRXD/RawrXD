/* Bounded C frontend and C emitter for shared SemGraph IR.
   Kernel32 only, no CRT. Mind wiring is out of scope (MIND_WIRED=0).

   Scalar integer C is parsed by the existing gv3_ast C parser.
   Array and pointer-parameter programs are parsed in this module because
   the shared AST currently rejects pointers and indexing. Those programs
   still land in SemGraph, using C-private unit and operator tags that the
   C emitter and C array evaluator understand.

   Supported subset
   - 1..8 functions, 0..4 parameters, 0..8 locals
   - integer types: int, long, long long, i64, short, bool, unsigned,
     unsigned int, u32
   - statements: block, local declaration, assignment, return, if/else,
     while, for (declaration or assignment init; assignment update), call
   - expressions: integers (decimal/hex), names, calls, parentheses,
     unary + - !, * / %, + -, comparisons, && ||
   - arrays: integer pointer or [] parameters, optional const, index load
     a[i], index store a[i] = expr on non-const pointers
   - comments and #include / #pragma lines on both parse paths

   Fail closed: float, double, char strings, struct/union/enum/typedef,
   sizeof, switch, goto, break, continue, do, bitwise/shift, ++/--,
   unary * or &, ternary, multidimensional index, C++ constructs,
   unknown names, and any unnamed syntax.

   Array IR tags (gv3_program_eval fails closed on these graphs):
     unit 16  pointer to i64 elements
     unit 17  pointer to u32 elements
     den  2   const pointer parameter
     op   32  index load (SEM_EXPRESSION) or index store (SEM_RELATION)

   Parent CMake/Mind wiring is required before canonical genesis.exe can
   expose these APIs. Isolated PASS is not Mind completion. */
#ifndef GV3_LANG_C_H
#define GV3_LANG_C_H
#include "gv3_sem.h"

enum {
    GV3_C_SRC_MAX = 8192,
    GV3_C_OUT_MAX = 16384,
    GV3_C_ARR_MAX = 64,
    GV3_C_FN_MAX = 8,
    GV3_C_PARAM_MAX = 4,
    GV3_C_LOCAL_MAX = 8
};

enum {
    GV3_C_TY_PTR_I64 = 16,
    GV3_C_TY_PTR_U32 = 17,
    GV3_C_OP_INDEX = 32,
    GV3_C_DEN_CONST = 2
};

/* Parse bounded C source into shared SemGraph IR.
   On failure the graph is emptied. Unsupported syntax fails closed. */
int gv3_lang_c_parse(const char *src, SemGraph *g);

/* Emit C from a graph produced by gv3_lang_c_parse or a scalar C AST graph.
   On failure out is emptied when out and cap allow. */
int gv3_lang_c_emit(const SemGraph *g, char *out, u32 cap);

/* Parse then emit. */
int gv3_lang_c_reemit(const char *src, char *out, u32 cap);

/* Nonzero if the graph uses C array/pointer tags. */
int gv3_lang_c_has_array(const SemGraph *g);

/* Evaluate a scalar function graph. Array graphs fail closed. */
int gv3_lang_c_eval(const SemGraph *g, const i64 *args, u32 nargs, i64 *out);

/* Evaluate a one-function graph that has exactly one pointer parameter.
   arr[0..arr_n) is the held-out buffer. scalars bind remaining integer
   parameters in order. Index values outside [0, arr_n) fail closed. */
int gv3_lang_c_eval_arr(const SemGraph *g, const i64 *arr, u32 arr_n,
                        const i64 *scalars, u32 nscalar, i64 *out);

/* Write a compact subset description. Returns SEM_OK or SEM_CAPACITY. */
int gv3_lang_c_subset(char *out, u32 cap);

#endif
