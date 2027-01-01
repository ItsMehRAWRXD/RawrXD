/* Bounded C# frontend and emitter. Kernel32 only, no CRT.
   Parses a bounded C# subset: static integer methods, if/return,
   locals, arithmetic, comparisons, while/for, int[] parameters,
   array indexing, .Length, foreach, and integer array sum.
   Emits canonical C# from the parsed module. Unsupported constructs
   fail closed. This is not unrestricted C# compilation or a CLR host.

   Parent CMake/Mind wiring is required before canonical genesis.exe
   can expose these APIs. Isolated PASS is not Mind completion. */
#ifndef GV3_LANG_CS_H
#define GV3_LANG_CS_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef unsigned long long u64;
typedef long long i64;
typedef unsigned int u32;
typedef unsigned char u8;

enum {
    GV3_CS_OK = 0,
    GV3_CS_ARGS = 1,
    GV3_CS_PARSE = 2,
    GV3_CS_UNSUPPORTED = 3,
    GV3_CS_CAPACITY = 4,
    GV3_CS_UNKNOWN_METHOD = 5,
    GV3_CS_EVAL = 6,
    GV3_CS_IO = 7,
    GV3_CS_CSC_MISSING = 8
};

enum {
    GV3_CS_SRC_MAX = 8192,
    GV3_CS_OUT_MAX = 16384,
    GV3_CS_FN_MAX = 8,
    GV3_CS_PARAM_MAX = 4,
    GV3_CS_LOCAL_MAX = 8,
    GV3_CS_ARR_MAX = 64,
    GV3_CS_NAME = 32,
    GV3_CS_PATH = 512
};

enum { GV3_CS_TY_INT = 0, GV3_CS_TY_LONG = 1 };
enum { GV3_CS_PK_SCALAR = 0, GV3_CS_PK_ARRAY = 1 };

typedef struct {
    u32 kind;
    i64 scalar;
    const i64 *arr;
    u32 narr;
} Gv3CsArg;

/* Parse src. Returns GV3_CS_OK or a fail-closed error. */
int gv3_lang_cs_parse(const char *src);

/* Emit canonical C# for src. On failure, out is emptied when possible. */
int gv3_lang_cs_emit(const char *src, char *out, u32 cap);

/* Evaluate one method. Independent of the emit path. */
int gv3_lang_cs_eval(const char *src, const char *method,
                     const Gv3CsArg *args, u32 nargs, i64 *out);

/* Discover csc.exe under Program Files, Program Files (x86),
   the .NET Framework compiler directories, or a Roslyn/SDK path.
   Writes an ANSI path. Returns GV3_CS_OK or GV3_CS_CSC_MISSING. */
int gv3_lang_cs_find_csc(char *path, u32 cap);

/* Discover dotnet.exe under Program Files, Program Files (x86),
   or a user/SDK install. Returns GV3_CS_OK or GV3_CS_CSC_MISSING. */
int gv3_lang_cs_find_dotnet(char *path, u32 cap);

/* Last parse/eval error after a failing call. */
int gv3_lang_cs_last_error(void);

/* Method metadata after a successful parse of src. */
int gv3_lang_cs_method_info(const char *src, const char *method,
                            u32 *nparam, u32 *rty, u32 *pkinds);

#endif
