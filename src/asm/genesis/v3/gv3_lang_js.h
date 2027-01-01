/* Bounded JavaScript frontend and emitter. Kernel32 only, no CRT.
   Isolated from Mind, CLI, gv3_emit_lang, and other language modules.

   Supported subset:
   - function declarations with identifier parameters
   - JS Number values: integers and finite decimal numbers
   - locals via let / const / var
   - assignment and compound += -= *=
   - arithmetic + - * / %
   - comparisons == != === !== < > <= >=
   - logical && || !
   - if / else, while, for
   - return
   - array index and .length
   - prefix / postfix ++
   - calls to functions in the same module

   Fail closed on classes, imports, eval, async, arrows, objects,
   templates, try/catch, typeof, new, this, and any unnamed construct.

   This is not unrestricted JavaScript. Isolated PASS is not Mind
   completion. Parent CMake/Mind wiring is required before canonical
   genesis.exe can expose these APIs. */
#ifndef GV3_LANG_JS_H
#define GV3_LANG_JS_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef unsigned long long js_u64;
typedef long long js_i64;
typedef unsigned int js_u32;
typedef unsigned char js_u8;

enum {
    GV3_JS_OK = 1,
    GV3_JS_UNKNOWN = 0,
    GV3_JS_INVALID = -1,
    GV3_JS_CAPACITY = -2,
    GV3_JS_UNSUPPORTED = -3
};

enum { GV3_JS_LANG = 6 };

enum { GV3_JS_TY_NUM = 0, GV3_JS_TY_ARR = 1 };

enum {
    GV3_JS_NUM = 1,
    GV3_JS_VAR,
    GV3_JS_BIN,
    GV3_JS_UN,
    GV3_JS_CMP,
    GV3_JS_LOGIC,
    GV3_JS_CALL,
    GV3_JS_IDX,
    GV3_JS_LEN,
    GV3_JS_RET,
    GV3_JS_DECL,
    GV3_JS_ASSIGN,
    GV3_JS_IF,
    GV3_JS_WHILE,
    GV3_JS_SEQ,
    GV3_JS_INC
};

enum {
    GV3_JS_ADD = 1,
    GV3_JS_SUB,
    GV3_JS_MUL,
    GV3_JS_DIV,
    GV3_JS_MOD,
    GV3_JS_EQ,
    GV3_JS_NE,
    GV3_JS_LT,
    GV3_JS_GT,
    GV3_JS_LE,
    GV3_JS_GE,
    GV3_JS_AND,
    GV3_JS_OR,
    GV3_JS_NOT,
    GV3_JS_NEG
};

enum {
    GV3_JS_NODE_MAX = 160,
    GV3_JS_PARAM_MAX = 4,
    GV3_JS_FN_MAX = 8,
    GV3_JS_NAME = 32,
    GV3_JS_SRC_MAX = 8192,
    GV3_JS_ARR_MAX = 64,
    GV3_JS_DEPTH = 32
};

typedef struct {
    js_u32 kind, op, ty;
    js_i64 num;
    int a, b, c;
    char name[GV3_JS_NAME];
} Gv3JsNode;

typedef struct {
    char name[GV3_JS_NAME];
    js_u32 nparam;
    char pname[GV3_JS_PARAM_MAX][GV3_JS_NAME];
    js_u32 ptype[GV3_JS_PARAM_MAX];
    int body;
    Gv3JsNode node[GV3_JS_NODE_MAX];
    js_u32 count;
} Gv3JsFn;

typedef struct {
    Gv3JsFn fn[GV3_JS_FN_MAX];
    js_u32 nfn;
} Gv3JsMod;

/* Resolve a language token. Supported: js, javascript. */
int gv3_lang_js_id(const char *name, js_u32 *lang);

void gv3_js_mod_init(Gv3JsMod *m);
int gv3_js_fn_add(Gv3JsMod *m, const char *name);
int gv3_js_fn_param(Gv3JsMod *m, const char *name, js_u32 ty);
int gv3_js_node(Gv3JsMod *m, js_u32 kind, js_u32 op, js_i64 num, int a, int b, int c,
                const char *name, js_u32 ty);
int gv3_js_fn_body(Gv3JsMod *m, int body);

/* Parse JavaScript source in the supported subset into a module IR. */
int gv3_lang_js_parse(const char *src, Gv3JsMod *mod);

/* Emit JavaScript from a parsed or constructed module. On failure, out is
   emptied when out and cap allow. */
int gv3_lang_js_emit(const Gv3JsMod *mod, char *out, js_u32 cap);

/* Parse then emit. Unsupported or invalid source fails closed. */
int gv3_lang_js_parse_emit(const char *src, char *out, js_u32 cap);

/* Integer evaluation of one function. Array arguments are not accepted. */
int gv3_lang_js_eval(const Gv3JsMod *mod, const char *fn, const js_i64 *args, js_u32 nargs,
                     js_i64 *out);

/* Integer evaluation of a one-parameter array function, such as sum. */
int gv3_lang_js_eval_arr(const Gv3JsMod *mod, const char *fn, const js_i64 *a, js_u32 n,
                         js_i64 *out);

const char *gv3_lang_js_subset(void);

#endif
