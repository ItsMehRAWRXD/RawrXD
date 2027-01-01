/* Ten-language independent synthesis from a semantic spec. Kernel32 only, no CRT.
   Parses a language-independent function spec into shared AixdIr, then emits
   C, C++, C#, Java, JavaScript, TypeScript, Python, Rust, MASM, or HLSL from
   that IR. Emission walks IR nodes. Complete programs are not stored by task
   name. Unsupported constructs fail closed.

   Spec form (one or more functions):
     fn NAME(P: TYPE, ...) -> TYPE { STMTS }
     TYPE = i64 | u32 | f64 | bool | array
     STMT = let NAME: TYPE = EXPR;
          | NAME = EXPR;
          | NAME[EXPR] = EXPR;
          | if EXPR { STMTS } [else { STMTS }]
          | while EXPR { STMTS }
          | return EXPR;
     EXPR = integers, floats, names, calls, index, len(NAME), arithmetic,
            comparisons, && || !, parentheses

   Parent CMake/Mind wiring is required before canonical genesis.exe can
   expose these APIs. Isolated PASS is not Mind completion. */
#ifndef GV3_LANG_SYNTH_H
#define GV3_LANG_SYNTH_H
#include "gv3_aixd_ir.h"

enum {
    GV3_LS_NONE = 0,
    GV3_LS_C = 1,
    GV3_LS_CPP = 2,
    GV3_LS_CS = 3,
    GV3_LS_JAVA = 4,
    GV3_LS_JS = 5,
    GV3_LS_TS = 6,
    GV3_LS_PY = 7,
    GV3_LS_RUST = 8,
    GV3_LS_MASM = 9,
    GV3_LS_HLSL = 10
};

enum {
    GV3_LS_SPEC_MAX = 8192,
    GV3_LS_OUT_MAX = 32768,
    GV3_LS_NAME_MAX = 48
};

/* Resolve a language token. Returns SEM_OK and writes *lang, or SEM_UNKNOWN. */
int gv3_lang_synth_id(const char *name, u32 *lang);

/* Language token for an id, or empty string. */
const char *gv3_lang_synth_name(u32 lang);

/* Parse a semantic spec into shared AixdIr. Fail closed on unknown syntax. */
int gv3_lang_synth_parse(const char *spec, AixdIr *ir);

/* Emit one language from a validated AixdIr. On failure out is emptied. */
int gv3_lang_synth_emit(const AixdIr *ir, u32 lang, char *out, u32 cap);

/* Parse spec then emit. lang may be a token such as "python" or "hlsl". */
int gv3_lang_synth(const char *spec, const char *lang, char *out, u32 cap);

/* Parse spec then emit by language id. */
int gv3_lang_synth_lang(const char *spec, u32 lang, char *out, u32 cap);

/* Evaluate integer function fn of a parsed spec IR. */
int gv3_lang_synth_eval(const AixdIr *ir, u32 fn, const i64 *args, u32 nargs, i64 *out);

/* Evaluate a one-array-parameter integer function. */
int gv3_lang_synth_eval_arr(const AixdIr *ir, u32 fn, const i64 *vals, u32 n, i64 *out);

/* Evaluate an f64 function. argbits/outbits are IEEE-754 binary64. */
int gv3_lang_synth_eval_f64(const AixdIr *ir, u32 fn, const u64 *argbits, u32 nargs, u64 *outbits);

u32 gv3_lang_synth_nfn(const AixdIr *ir);
int gv3_lang_synth_fn_name(const AixdIr *ir, u32 index, char *name, u32 cap);
int gv3_lang_synth_fn_nparam(const AixdIr *ir, u32 index, u32 *nparam);

/* Write a compact subset note for lang. */
int gv3_lang_synth_subset(u32 lang, char *out, u32 cap);

#endif
