/* Bounded HLSL frontend and emitter for Genesis. Kernel32 only, no CRT.
   Parses a Sunshine/graphics subset: float/int scalars, float2/3/4 vectors,
   arithmetic, swizzles, constructors, selected length-style intrinsics,
   local declarations and return statements. Emits HLSL from the parse tree.

   Unsupported HLSL fails closed with an empty output buffer. This is not a
   full shader pipeline, resource-binding compiler, or unrestricted HLSL.

   Parent CMake/Mind wiring is required before canonical genesis.exe can
   expose these APIs. Isolated PASS is not Mind completion. */
#ifndef GV3_LANG_HLSL_H
#define GV3_LANG_HLSL_H

typedef unsigned long long gv3hlsl_u64;
typedef long long gv3hlsl_i64;
typedef unsigned int gv3hlsl_u32;
typedef unsigned char gv3hlsl_u8;
typedef int gv3hlsl_i32;

enum {
    GV3_HLSL_OK = 0,
    GV3_HLSL_ARGS = 1,
    GV3_HLSL_PARSE = 2,
    GV3_HLSL_UNSUPPORTED = 3,
    GV3_HLSL_CAPACITY = 4,
    GV3_HLSL_TYPE = 5
};

enum {
    GV3_HLSL_SRC_MAX = 8192,
    GV3_HLSL_OUT_MAX = 16384,
    GV3_HLSL_FN_MAX = 8,
    GV3_HLSL_PARAM_MAX = 8,
    GV3_HLSL_LOCAL_MAX = 16,
    GV3_HLSL_NODE_MAX = 192,
    GV3_HLSL_NAME = 32,
    GV3_HLSL_LIT = 32
};

enum {
    GV3_HLSL_TY_VOID = 0,
    GV3_HLSL_TY_FLOAT = 1,
    GV3_HLSL_TY_FLOAT2 = 2,
    GV3_HLSL_TY_FLOAT3 = 3,
    GV3_HLSL_TY_FLOAT4 = 4,
    GV3_HLSL_TY_INT = 5
};

typedef struct {
    gv3hlsl_u32 kind, op, ty, ncomp;
    float num;
    gv3hlsl_i32 a, b, c;
    char name[GV3_HLSL_NAME];
    char lit[GV3_HLSL_LIT];
} Gv3HlslNode;

typedef struct {
    char fname[GV3_HLSL_NAME];
    gv3hlsl_u32 rty, nparam, nlocal, count;
    char pname[GV3_HLSL_PARAM_MAX][GV3_HLSL_NAME];
    gv3hlsl_u32 ptype[GV3_HLSL_PARAM_MAX];
    char lname[GV3_HLSL_LOCAL_MAX][GV3_HLSL_NAME];
    gv3hlsl_u32 ltype[GV3_HLSL_LOCAL_MAX];
    Gv3HlslNode node[GV3_HLSL_NODE_MAX];
    gv3hlsl_i32 body;
} Gv3HlslFn;

typedef struct {
    Gv3HlslFn fn[GV3_HLSL_FN_MAX];
    gv3hlsl_u32 nfn;
} Gv3HlslMod;

/* Parse HLSL source of 1..GV3_HLSL_FN_MAX bounded functions. */
int gv3_lang_hlsl_parse(const char *src, Gv3HlslMod *mod);

/* Emit HLSL for a previously parsed module. Failure empties out. */
int gv3_lang_hlsl_emit(const Gv3HlslMod *mod, char *out, gv3hlsl_u32 cap);

/* Parse, type-check and emit. Unsupported constructs fail closed. */
int gv3_lang_hlsl_compile(const char *src, char *out, gv3hlsl_u32 cap);

/* Interpret the first function on scalar float arguments. Vector
   parameters are flattened in xyzw order. Independent of emit. */
int gv3_lang_hlsl_eval(const char *src, const float *args, gv3hlsl_u32 nargs, float *out);

/* Inspect parsed structure. */
int gv3_lang_hlsl_fn_count(const Gv3HlslMod *mod, gv3hlsl_u32 *nfn);
int gv3_lang_hlsl_fn_info(const Gv3HlslMod *mod, gv3hlsl_u32 index,
                          char *name, gv3hlsl_u32 ncap,
                          gv3hlsl_u32 *rty, gv3hlsl_u32 *nparam);
int gv3_lang_hlsl_param_info(const Gv3HlslMod *mod, gv3hlsl_u32 findex, gv3hlsl_u32 pindex,
                             char *name, gv3hlsl_u32 ncap, gv3hlsl_u32 *ty);
const char *gv3_lang_hlsl_tyname(gv3hlsl_u32 ty);
gv3hlsl_u32 gv3_lang_hlsl_tyncomp(gv3hlsl_u32 ty);

#endif
