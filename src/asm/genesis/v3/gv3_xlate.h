/* Bounded cross-language translation through shared AIXD IR.
   Kernel32 only, no CRT.

   Ten languages: C, C++, MASM, Python, JavaScript, TypeScript, Java, C#,
   Rust, HLSL. A bounded integer program is parsed, lowered into shared IR,
   emitted for the target, independently re-parsed, and compared on held-out
   inputs. Unsupported constructs and semantic mismatch fail closed.
   There are no source-to-source templates keyed by task name.

   Existing C-source APIs remain: gv3_xlate / gv3_xlate_lang / gv3_xlate_eval
   / gv3_xlate_agree. C, C++, and MASM targets of C source keep the original
   emit path so existing C++ frontend callers stay compatible.

   Parent CMake/Mind wiring is required before canonical genesis.exe can
   expose the pair APIs. Isolated PASS is not Mind completion. */
#ifndef GV3_XLATE_H
#define GV3_XLATE_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef unsigned long long u64;
typedef long long i64;
typedef unsigned int u32;
typedef unsigned char u8;

enum {
    GV3_XL_OK = 0,
    GV3_XL_ARGS = 1,
    GV3_XL_PARSE = 2,
    GV3_XL_UNSUPPORTED = 3,
    GV3_XL_CAPACITY = 4,
    GV3_XL_UNKNOWN_LANG = 5,
    GV3_XL_VERIFY = 6,
    GV3_XL_IO = 7
};

enum {
    GV3_XL_C = 0,
    GV3_XL_CPP = 1,
    GV3_XL_MASM = 2,
    GV3_XL_PY = 3,
    GV3_XL_JS = 4,
    GV3_XL_TS = 5,
    GV3_XL_JAVA = 6,
    GV3_XL_CS = 7,
    GV3_XL_RUST = 8,
    GV3_XL_HLSL = 9,
    GV3_XL_LANG_N = 10
};

enum {
    GV3_XL_SRC_MAX = 8192,
    GV3_XL_OUT_MAX = 16384,
    GV3_XL_FN_MAX = 4,
    GV3_XL_PARAM_MAX = 4,
    GV3_XL_LOCAL_MAX = 8,
    GV3_XL_HOLD_MAX = 16,
    GV3_XL_NAME = 32
};

/* Resolve a language token. Returns GV3_XL_OK and writes *lang, or
   GV3_XL_UNKNOWN_LANG. */
int gv3_xlate_id(const char *name, u32 *lang);

/* Translate C source of 1..GV3_XL_FN_MAX bounded integer functions.
   On failure, out is emptied when out and cap allow. Targets include the
   ten languages. C/C++/MASM keep the original emit path. */
int gv3_xlate(const char *src, const char *lang, char *out, u32 cap);
int gv3_xlate_lang(const char *src, u32 lang, char *out, u32 cap);

/* Translate a bounded program from any of the ten languages to any other.
   Parses source, lowers to shared AIXD IR, emits the target, re-parses the
   emission, and requires matching evaluation on built-in probes.
   Semantic mismatch or unpreservable semantics fail closed with empty out. */
int gv3_xlate_pair(const char *src, const char *from, const char *to,
                   char *out, u32 cap);
int gv3_xlate_pair_lang(const char *src, u32 from, u32 to, char *out, u32 cap);

/* Evaluate original C source on args by interpreting the parsed subset.
   Requires exactly one function in src. Independent of the emit path. */
int gv3_xlate_eval(const char *src, const i64 *args, u32 nargs, i64 *out);

/* Evaluate a bounded program in any of the ten languages. */
int gv3_xlate_eval_lang(const char *src, u32 lang, const i64 *args, u32 nargs, i64 *out);

/* Compile original C and the translation, run both on held-out argument
   rows, and require identical printed results. Requires one function.
   holds is nhold * nargs values. workdir must be writable.
   C/C++/MASM targets keep the original compile path. */
int gv3_xlate_agree(const char *src, const char *lang,
                    const i64 *holds, u32 nhold, u32 nargs,
                    const char *workdir);

/* Independent pair check: parse both sides, require matching eval on holds.
   Does not compile. Mismatch returns GV3_XL_VERIFY. */
int gv3_xlate_check(const char *src, u32 from, const char *dst, u32 to,
                    const i64 *holds, u32 nhold, u32 nargs);

#endif
