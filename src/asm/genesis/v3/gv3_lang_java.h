/* Bounded Java frontend and emitter. Kernel32 only, no CRT.
   Parses a small Java subset: public/static integer methods, if/else,
   return, while, locals, arithmetic, comparisons, and int[] sum loops.
   Re-emits equivalent Java. Interprets the same subset independently.
   When javac/java are discovered, compiles original and emitted sources
   and requires identical printed results on held-out inputs.

   This is not unrestricted Java. Classes with instance state, floats,
   strings, exceptions, generics, and unnamed languages fail closed.

   Parent CMake/Mind wiring is required before canonical genesis.exe can
   expose these APIs. Isolated PASS is not Mind completion. */
#ifndef GV3_LANG_JAVA_H
#define GV3_LANG_JAVA_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef unsigned long long u64;
typedef long long i64;
typedef unsigned int u32;
typedef unsigned char u8;

enum {
    GV3_LJ_OK = 0,
    GV3_LJ_ARGS = 1,
    GV3_LJ_PARSE = 2,
    GV3_LJ_UNSUPPORTED = 3,
    GV3_LJ_CAPACITY = 4,
    GV3_LJ_UNKNOWN_LANG = 5,
    GV3_LJ_VERIFY = 6,
    GV3_LJ_IO = 7,
    GV3_LJ_JAVAC_MISSING = 8,
    GV3_LJ_COMPILE = 9
};

enum {
    GV3_LJ_SRC_MAX = 8192,
    GV3_LJ_OUT_MAX = 16384,
    GV3_LJ_FN_MAX = 4,
    GV3_LJ_PARAM_MAX = 4,
    GV3_LJ_LOCAL_MAX = 8,
    GV3_LJ_HOLD_MAX = 16,
    GV3_LJ_NAME = 32,
    GV3_LJ_PATH = 260,
    GV3_LJ_ARR_MAX = 32
};

/* Accept only the language token "java". */
int gv3_lang_java_id(const char *name);

/* Discover javac.exe and java.exe under JAVA_HOME, Program Files\Java,
   Eclipse Adoptium, and Microsoft JDK. Paths are emptied when missing. */
int gv3_lang_java_find(char *javac, u32 jcap, char *java, u32 acap);

const char *gv3_lang_java_javac_path(void);
const char *gv3_lang_java_java_path(void);
const char *gv3_lang_java_last_log(void);

/* Parse the bounded subset. Returns GV3_LJ_OK or a fail-closed status. */
int gv3_lang_java_parse(const char *src);

/* Re-emit equivalent Java. On failure, out is emptied when possible. */
int gv3_lang_java_emit(const char *src, char *out, u32 cap);

/* Interpret one scalar-parameter method. Independent of javac. */
int gv3_lang_java_eval(const char *src, const i64 *args, u32 nargs, i64 *out);

/* Interpret one method whose only parameter is int[]. */
int gv3_lang_java_eval_arr(const char *src, const i64 *vals, u32 n, i64 *out);

/* Compile original and emitted Java with discovered javac/java and require
   matching printed results. holds is nhold * nargs scalar values.
   Returns GV3_LJ_JAVAC_MISSING when javac is not found. */
int gv3_lang_java_verify(const char *src, const i64 *holds, u32 nhold, u32 nargs,
                         const char *workdir);

/* Array-row verify. holds is nhold * arr_len values. */
int gv3_lang_java_verify_arr(const char *src, const i64 *holds, u32 nhold, u32 arr_len,
                             const char *workdir);

#endif
