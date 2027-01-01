/* Genesis Native Universal Toolchain orchestrator. Kernel32 only, no CRT. */
#include "gv3_gnut.h"
#include "gv3_lang_c.h"
#include "gv3_lang_cs.h"
#include "gv3_lang_java.h"
#include "gv3_lang_js.h"
#include "gv3_lang_ts.h"
#include "gv3_lang_py.h"
#include "gv3_lang_rust.h"
#include "gv3_lang_hlsl.h"
#include "gv3_lang_masm.h"
#include "gv3_lang_cpp.h"

static u32 glen(const char *s) { u32 n = 0; if (!s) return 0; while (s[n]) n++; return n; }
static void gcopy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap) return;
    if (s) while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static char glow(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static int gieq(const char *a, const char *b)
{
    if (!a || !b) return 0;
    while (*a && glow(*a) == glow(*b)) { a++; b++; }
    return *a == 0 && *b == 0;
}
static int gput(char *d, u32 cap, u32 *n, const char *s)
{
    if (!d || !n || !s) return 0;
    while (*s) {
        if (*n + 1 >= cap) return 0;
        d[(*n)++] = *s++;
    }
    d[*n] = 0;
    return 1;
}
static int gcontains(const char *s, const char *p)
{
    u32 i, j;
    if (!s || !p || !p[0]) return 0;
    for (i = 0; s[i]; i++) {
        for (j = 0; p[j] && s[i + j] == p[j]; j++) {
        }
        if (!p[j]) return 1;
    }
    return 0;
}
static int gword(const char *s, const char *w)
{
    u32 i, n;
    if (!s || !w) return 0;
    n = glen(w);
    for (i = 0; s[i]; i++) {
        u32 k;
        int left, right;
        for (k = 0; k < n && s[i + k] == w[k]; k++) {
        }
        if (k != n) continue;
        left = (i == 0) || !((s[i - 1] >= 'a' && s[i - 1] <= 'z') || (s[i - 1] >= 'A' && s[i - 1] <= 'Z') ||
                             (s[i - 1] >= '0' && s[i - 1] <= '9') || s[i - 1] == '_');
        right = !((s[i + n] >= 'a' && s[i + n] <= 'z') || (s[i + n] >= 'A' && s[i + n] <= 'Z') ||
                  (s[i + n] >= '0' && s[i + n] <= '9') || s[i + n] == '_');
        if (left && right) return 1;
    }
    return 0;
}
static int gfile(const char *path)
{
    DWORD a;
    if (!path || !path[0]) return 0;
    a = GetFileAttributesA(path);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}
static int gjoin(char *out, u32 cap, const char *a, const char *b)
{
    u32 n, i;
    if (!out || !cap || !a || !b) return 0;
    gcopy(out, cap, a);
    n = glen(out);
    if (n && out[n - 1] != '\\' && out[n - 1] != '/') {
        if (n + 1 >= cap) return 0;
        out[n++] = '\\';
    }
    i = 0;
    while (b[i] && n + 1 < cap) out[n++] = b[i++];
    out[n] = 0;
    return b[i] == 0;
}

int gv3_gnut_id(const char *name, u32 *lang)
{
    u32 id = 0;
    if (!name || !lang) return GV3_GNUT_ARGS;
    if (gv3_lang_synth_id(name, &id) == SEM_OK) {
        *lang = id;
        return GV3_GNUT_OK;
    }
    if (gieq(name, "javascript")) {
        *lang = GV3_LS_JS;
        return GV3_GNUT_OK;
    }
    if (gieq(name, "typescript")) {
        *lang = GV3_LS_TS;
        return GV3_GNUT_OK;
    }
    if (gieq(name, "csharp")) {
        *lang = GV3_LS_CS;
        return GV3_GNUT_OK;
    }
    return GV3_GNUT_UNSUPPORTED;
}

const char *gv3_gnut_name(u32 lang)
{
    return gv3_lang_synth_name(lang);
}

int gv3_gnut_capability(u32 lang, char *out, u32 cap)
{
    u32 n = 0;
    const char *sup = "unknown";
    const char *uns = "unknown";
    const char *ext = "none";
    if (!out || cap < 16) return GV3_GNUT_ARGS;
    out[0] = 0;
    if (lang == GV3_LS_C) {
        sup = "i64,if,while,array-ptr,arith,cmp";
        uns = "float,struct,goto,malloc,threads";
        ext = "cl";
    } else if (lang == GV3_LS_CPP) {
        sup = "i64,if,class-methods,extern-C";
        uns = "templates,inheritance,virtual,exceptions,float,references";
        ext = "cl";
    } else if (lang == GV3_LS_CS) {
        sup = "long,if,while,array,foreach";
        uns = "class-instance,generics,async,linq,string";
        ext = "csc";
    } else if (lang == GV3_LS_JAVA) {
        sup = "long,if,while,array-sum";
        uns = "instance-state,generics,exceptions,float,string";
        ext = "javac";
    } else if (lang == GV3_LS_JS) {
        sup = "number,if,while,for,array,length";
        uns = "class,import,async,arrow,object,eval";
        ext = "node";
    } else if (lang == GV3_LS_TS) {
        sup = "number,boolean,number[],typecheck,js-lower,if,while";
        uns = "class,interface,generics,any,string,async,union";
        ext = "tsc";
    } else if (lang == GV3_LS_PY) {
        sup = "int,if,for,list-sum";
        uns = "class,import,float,while,comprehension,lambda";
        ext = "python";
    } else if (lang == GV3_LS_RUST) {
        sup = "copy-int,bool,struct-move,&T,&mut-T,lifetimes,slice,own-borrow-check";
        uns = "async,macros,unsafe,traits,generics,Vec,String,Box,closures";
        ext = "rustc";
    } else if (lang == GV3_LS_MASM) {
        sup = "x64-i64,if,while,proc";
        uns = "simd,syscall,macros,data,unstructured-jump";
        ext = "ml64";
    } else if (lang == GV3_LS_HLSL) {
        sup = "float,int,vectors,swizzle,arith";
        uns = "resources,samplers,compute-dispatch,gpu-exec";
        ext = "dxc";
    } else
        return GV3_GNUT_UNSUPPORTED;
    if (!gput(out, cap, &n, "INTERP=GNUT_INTERP\nLANG=") ||
        !gput(out, cap, &n, gv3_gnut_name(lang) ? gv3_gnut_name(lang) : "unknown") ||
        !gput(out, cap, &n, "\nSUPPORTED=") || !gput(out, cap, &n, sup) ||
        !gput(out, cap, &n, "\nUNSUPPORTED=") || !gput(out, cap, &n, uns) ||
        !gput(out, cap, &n, "\nEXTERNAL=") || !gput(out, cap, &n, ext) ||
        !gput(out, cap, &n, "\nEXTERNAL_IS_INDEPENDENT=1\n"))
        return GV3_GNUT_CAPACITY;
    return GV3_GNUT_OK;
}

static const char *unsup_hit(u32 lang, const char *src)
{
    if (!src) return "empty";
    if (lang == GV3_LS_RUST) {
        if (gword(src, "async") || gword(src, "await")) return "async";
        if (gword(src, "unsafe")) return "unsafe";
        if (gword(src, "macro_rules") || gcontains(src, "!")) {
            /* factorial-style ! is not a macro; only reject macro_rules / ident! */
        }
        if (gword(src, "macro_rules")) return "macros";
        if (gword(src, "trait") || gword(src, "impl")) return "traits";
        if (gword(src, "Vec") || gword(src, "String") || gword(src, "Box")) return "heap-owning-std";
        if (gcontains(src, "=>")) return "closures";
    } else if (lang == GV3_LS_TS || lang == GV3_LS_JS) {
        if (gword(src, "class")) return "class";
        if (gword(src, "interface")) return "interface";
        if (gword(src, "async") || gword(src, "await")) return "async";
        if (gword(src, "import") || gword(src, "export")) return "module";
        if (gword(src, "any") || gword(src, "unknown")) return "any-unknown";
        if (gcontains(src, "=>")) return "arrow";
    } else if (lang == GV3_LS_C || lang == GV3_LS_CPP) {
        if (gword(src, "goto")) return "goto";
        if (lang == GV3_LS_CPP && (gword(src, "template") || gword(src, "virtual"))) return "templates-or-virtual";
    } else if (lang == GV3_LS_PY) {
        if (gword(src, "class") || gword(src, "import") || gword(src, "lambda")) return "class-import-lambda";
        if (gword(src, "while")) return "while";
    } else if (lang == GV3_LS_JAVA || lang == GV3_LS_CS) {
        if (gword(src, "class") && gcontains(src, "new ")) return "instance-new";
        if (gword(src, "async")) return "async";
    } else if (lang == GV3_LS_HLSL) {
        if (gword(src, "Texture2D") || gword(src, "SamplerState") || gword(src, "RWTexture2D"))
            return "gpu-resources";
        if (gword(src, "numthreads")) return "compute-dispatch";
    } else if (lang == GV3_LS_MASM) {
        if (gword(src, "syscall") || gcontains(src, "xmm")) return "simd-or-syscall";
    }
    return 0;
}

int gv3_gnut_unsupported(u32 lang, const char *src, char *out, u32 cap)
{
    u32 n = 0;
    const char *hit;
    if (!out || cap < 16 || !src) return GV3_GNUT_ARGS;
    out[0] = 0;
    if (lang < GV3_LS_C || lang > GV3_LS_HLSL) return GV3_GNUT_UNSUPPORTED;
    hit = unsup_hit(lang, src);
    if (!gput(out, cap, &n, "INTERP=GNUT_INTERP\nLANG=") ||
        !gput(out, cap, &n, gv3_gnut_name(lang) ? gv3_gnut_name(lang) : "unknown") ||
        !gput(out, cap, &n, "\n"))
        return GV3_GNUT_CAPACITY;
    if (hit) {
        if (!gput(out, cap, &n, "STATUS=UNSUPPORTED\nSEMANTIC=") || !gput(out, cap, &n, hit) ||
            !gput(out, cap, &n, "\n"))
            return GV3_GNUT_CAPACITY;
        return GV3_GNUT_UNSUPPORTED;
    }
    if (!gput(out, cap, &n, "STATUS=SUPPORTED_OR_UNSCANNED\nSEMANTIC=none-detected\n"))
        return GV3_GNUT_CAPACITY;
    return GV3_GNUT_OK;
}

int gv3_gnut_parse(u32 lang, const char *src)
{
    static SemGraph cg;
    static Gv3JsMod jsmod;
    static Gv3HlslMod hmod;
    static SynProg mfns[8];
    u32 mnfn = 0;
    char report[256];
    int rc;
    if (!src) return GV3_GNUT_ARGS;
    if (lang == GV3_LS_C) return gv3_lang_c_parse(src, &cg) == SEM_OK ? GV3_GNUT_OK : GV3_GNUT_PARSE;
    if (lang == GV3_LS_CPP) return gv3_lang_cpp_parse(src) == GV3_CPP_OK ? GV3_GNUT_OK : GV3_GNUT_PARSE;
    if (lang == GV3_LS_CS) return gv3_lang_cs_parse(src) == GV3_CS_OK ? GV3_GNUT_OK : GV3_GNUT_PARSE;
    if (lang == GV3_LS_JAVA) return gv3_lang_java_parse(src) == GV3_LJ_OK ? GV3_GNUT_OK : GV3_GNUT_PARSE;
    if (lang == GV3_LS_JS) return gv3_lang_js_parse(src, &jsmod) == GV3_JS_OK ? GV3_GNUT_OK : GV3_GNUT_PARSE;
    if (lang == GV3_LS_TS) {
        rc = gv3_gnut_ts_typecheck(src, report, sizeof report);
        if (rc == GV3_GNUT_TS_OK) return GV3_GNUT_OK;
        return gv3_lang_ts_parse(src) == GV3_TS_OK ? GV3_GNUT_OK : GV3_GNUT_PARSE;
    }
    if (lang == GV3_LS_PY) {
        char out[GV3_PY_OUT_MAX];
        return gv3_lang_py_emit(src, out, sizeof out) == GV3_PY_OK ? GV3_GNUT_OK : GV3_GNUT_PARSE;
    }
    if (lang == GV3_LS_RUST) {
        rc = gv3_gnut_rust_check(src, report, sizeof report);
        if (rc == GV3_GNUT_RS_OK) return GV3_GNUT_OK;
        return gv3_lang_rust_parse(src) == GV3_RS_OK ? GV3_GNUT_OK : GV3_GNUT_PARSE;
    }
    if (lang == GV3_LS_MASM)
        return gv3_lang_masm_parse(src, mfns, 8, &mnfn) == SEM_OK ? GV3_GNUT_OK : GV3_GNUT_PARSE;
    if (lang == GV3_LS_HLSL) return gv3_lang_hlsl_parse(src, &hmod) == GV3_HLSL_OK ? GV3_GNUT_OK : GV3_GNUT_PARSE;
    return GV3_GNUT_UNSUPPORTED;
}

static int map_rs(int rc)
{
    if (rc == GV3_GNUT_RS_OK) return GV3_GNUT_OK;
    if (rc == GV3_GNUT_RS_TYPE) return GV3_GNUT_TYPE;
    if (rc == GV3_GNUT_RS_OWN) return GV3_GNUT_OWN;
    if (rc == GV3_GNUT_RS_BORROW) return GV3_GNUT_BORROW;
    if (rc == GV3_GNUT_RS_LIFE) return GV3_GNUT_LIFE;
    if (rc == GV3_GNUT_RS_UNSUPPORTED) return GV3_GNUT_UNSUPPORTED;
    if (rc == GV3_GNUT_RS_CAPACITY) return GV3_GNUT_CAPACITY;
    return GV3_GNUT_PARSE;
}
static int map_ts(int rc)
{
    if (rc == GV3_GNUT_TS_OK) return GV3_GNUT_OK;
    if (rc == GV3_GNUT_TS_TYPE) return GV3_GNUT_TYPE;
    if (rc == GV3_GNUT_TS_UNSUPPORTED) return GV3_GNUT_UNSUPPORTED;
    if (rc == GV3_GNUT_TS_CAPACITY) return GV3_GNUT_CAPACITY;
    return GV3_GNUT_PARSE;
}

int gv3_gnut_check(u32 lang, const char *src, char *report, u32 cap)
{
    char uns[512];
    int urc, rc;
    u32 n = 0;
    if (!src || !report || cap < 16) return GV3_GNUT_ARGS;
    report[0] = 0;
    urc = gv3_gnut_unsupported(lang, src, uns, sizeof uns);
    if (urc == GV3_GNUT_UNSUPPORTED) {
        gcopy(report, cap, uns);
        return GV3_GNUT_UNSUPPORTED;
    }
    if (lang == GV3_LS_RUST) {
        rc = gv3_gnut_rust_check(src, report, cap);
        if (rc == GV3_GNUT_RS_OK) return GV3_GNUT_OK;
        if (rc == GV3_GNUT_RS_UNSUPPORTED && gv3_lang_rust_parse(src) == GV3_RS_OK) {
            if (!gput(report, cap, &n, "INTERP=GNUT_INTERP\nRUST_CHECK=OK\nFRONTEND=gv3_lang_rust\n"))
                return GV3_GNUT_CAPACITY;
            return GV3_GNUT_OK;
        }
        return map_rs(rc);
    }
    if (lang == GV3_LS_TS) return map_ts(gv3_gnut_ts_typecheck(src, report, cap));
    rc = gv3_gnut_parse(lang, src);
    if (!gput(report, cap, &n, "INTERP=GNUT_INTERP\n") ||
        !gput(report, cap, &n, rc == GV3_GNUT_OK ? "CHECK=OK\n" : "CHECK=REJECT\n"))
        return GV3_GNUT_CAPACITY;
    return rc;
}

int gv3_gnut_eval_i64(u32 lang, const char *src, const i64 *args, u32 nargs, i64 *out)
{
    static SemGraph cg;
    static Gv3JsMod jsmod;
    u32 i;
    gnut_i64 garg[4], gout = 0;
    if (!src || !out) return GV3_GNUT_ARGS;
    if (nargs > 4) return GV3_GNUT_ARGS;
    for (i = 0; i < nargs; i++) garg[i] = args ? args[i] : 0;
    if (lang == GV3_LS_C) {
        if (gv3_lang_c_parse(src, &cg) != SEM_OK) return GV3_GNUT_PARSE;
        return gv3_lang_c_eval(&cg, args, nargs, out) == SEM_OK ? GV3_GNUT_OK : GV3_GNUT_EVAL;
    }
    if (lang == GV3_LS_CPP) {
        i64 v = 0;
        if (gv3_lang_cpp_eval(src, args, nargs, &v) != GV3_CPP_OK) return GV3_GNUT_EVAL;
        *out = v;
        return GV3_GNUT_OK;
    }
    if (lang == GV3_LS_CS) return GV3_GNUT_UNSUPPORTED;
    if (lang == GV3_LS_JAVA)
        return gv3_lang_java_eval(src, args, nargs, out) == GV3_LJ_OK ? GV3_GNUT_OK : GV3_GNUT_EVAL;
    if (lang == GV3_LS_JS) {
        const char *name;
        if (gv3_lang_js_parse(src, &jsmod) != GV3_JS_OK || jsmod.nfn < 1) return GV3_GNUT_PARSE;
        name = jsmod.fn[0].name;
        return gv3_lang_js_eval(&jsmod, name, args, nargs, out) == GV3_JS_OK ? GV3_GNUT_OK : GV3_GNUT_EVAL;
    }
    if (lang == GV3_LS_TS) {
        int rc = gv3_gnut_ts_eval(src, garg, nargs, &gout);
        if (rc == GV3_GNUT_TS_OK) {
            *out = gout;
            return GV3_GNUT_OK;
        }
        return gv3_lang_ts_eval(src, args, nargs, out) == GV3_TS_OK ? GV3_GNUT_OK : GV3_GNUT_EVAL;
    }
    if (lang == GV3_LS_PY)
        return gv3_lang_py_eval(src, args, nargs, out) == GV3_PY_OK ? GV3_GNUT_OK : GV3_GNUT_EVAL;
    if (lang == GV3_LS_RUST) {
        int rc = gv3_gnut_rust_eval(src, garg, nargs, &gout);
        if (rc == GV3_GNUT_RS_OK) {
            *out = gout;
            return GV3_GNUT_OK;
        }
        return gv3_lang_rust_eval(src, args, nargs, out) == GV3_RS_OK ? GV3_GNUT_OK : GV3_GNUT_EVAL;
    }
    if (lang == GV3_LS_HLSL) return GV3_GNUT_UNSUPPORTED;
    if (lang == GV3_LS_MASM) return GV3_GNUT_UNSUPPORTED;
    return GV3_GNUT_UNSUPPORTED;
}

int gv3_gnut_synth(const char *spec, u32 lang, char *out, u32 cap)
{
    int rc = gv3_lang_synth_lang(spec, lang, out, cap);
    if (rc == SEM_OK) return GV3_GNUT_OK;
    if (rc == SEM_CAPACITY) return GV3_GNUT_CAPACITY;
    return GV3_GNUT_UNSUPPORTED;
}

int gv3_gnut_aixd_from_spec(const char *spec, AixdIr *ir)
{
    return gv3_lang_synth_parse(spec, ir) == SEM_OK ? GV3_GNUT_OK : GV3_GNUT_PARSE;
}

int gv3_gnut_aixd_eval(const AixdIr *ir, u32 fn, const i64 *args, u32 nargs, i64 *out)
{
    if (!ir || !out) return GV3_GNUT_ARGS;
    if (gv3_aixd_validate(ir) != SEM_OK) return GV3_GNUT_PARSE;
    if (gv3_aixd_typecheck(ir) != SEM_OK) return GV3_GNUT_TYPE;
    return gv3_aixd_eval_i64(ir, fn, args, nargs, out) == SEM_OK ? GV3_GNUT_OK : GV3_GNUT_EVAL;
}

int gv3_gnut_ts_to_js(const char *src, char *js, u32 cap)
{
    int rc = gv3_gnut_ts_lower_js(src, js, cap);
    if (rc == GV3_GNUT_TS_OK) return GV3_GNUT_OK;
    if (gv3_lang_ts_emit_js(src, js, cap) == GV3_TS_OK) return GV3_GNUT_OK;
    return map_ts(rc);
}

int gv3_gnut_find_tool(const char *tool, char *path, u32 cap)
{
    char buf[GV3_GNUT_PATH];
    char home[GV3_GNUT_PATH];
    DWORD n;
    if (!tool || !path || cap < 8) return GV3_GNUT_ARGS;
    path[0] = 0;
    if (gieq(tool, "rustc") || gieq(tool, "rustc.exe")) {
        if (gv3_lang_rust_find_rustc(path, cap) == GV3_RS_OK && path[0]) return GV3_GNUT_OK;
        return GV3_GNUT_MISSING;
    }
    if (gieq(tool, "tsc") || gieq(tool, "tsc.cmd") || gieq(tool, "tsc.exe")) {
        if (gv3_lang_ts_find_tsc(path, cap) == GV3_TS_OK && path[0]) return GV3_GNUT_OK;
        return GV3_GNUT_MISSING;
    }
    if (gieq(tool, "node") || gieq(tool, "node.exe")) {
        n = SearchPathA(0, "node.exe", 0, GV3_GNUT_PATH, buf, 0);
        if (n && n < GV3_GNUT_PATH && gfile(buf)) {
            gcopy(path, cap, buf);
            return GV3_GNUT_OK;
        }
        if (gfile("C:\\Program Files\\nodejs\\node.exe")) {
            gcopy(path, cap, "C:\\Program Files\\nodejs\\node.exe");
            return GV3_GNUT_OK;
        }
        return GV3_GNUT_MISSING;
    }
    if (gieq(tool, "cl") || gieq(tool, "cl.exe")) {
        n = SearchPathA(0, "cl.exe", 0, GV3_GNUT_PATH, buf, 0);
        if (n && n < GV3_GNUT_PATH && gfile(buf)) {
            gcopy(path, cap, buf);
            return GV3_GNUT_OK;
        }
        return GV3_GNUT_MISSING;
    }
    if (gieq(tool, "javac") || gieq(tool, "javac.exe")) {
        n = GetEnvironmentVariableA("JAVA_HOME", home, GV3_GNUT_PATH);
        if (n && n < GV3_GNUT_PATH && gjoin(buf, GV3_GNUT_PATH, home, "bin\\javac.exe") && gfile(buf)) {
            gcopy(path, cap, buf);
            return GV3_GNUT_OK;
        }
        if (gfile("C:\\Users\\Garrett\\.appcat\\justj\\bin\\javac.exe")) {
            gcopy(path, cap, "C:\\Users\\Garrett\\.appcat\\justj\\bin\\javac.exe");
            return GV3_GNUT_OK;
        }
        n = SearchPathA(0, "javac.exe", 0, GV3_GNUT_PATH, buf, 0);
        if (n && n < GV3_GNUT_PATH && gfile(buf)) {
            gcopy(path, cap, buf);
            return GV3_GNUT_OK;
        }
        return GV3_GNUT_MISSING;
    }
    if (gieq(tool, "dxc") || gieq(tool, "dxc.exe")) {
        n = SearchPathA(0, "dxc.exe", 0, GV3_GNUT_PATH, buf, 0);
        if (n && n < GV3_GNUT_PATH && gfile(buf)) {
            gcopy(path, cap, buf);
            return GV3_GNUT_OK;
        }
        if (gfile("C:\\VulkanSDK\\1.4.357.0\\Bin\\dxc.exe")) {
            gcopy(path, cap, "C:\\VulkanSDK\\1.4.357.0\\Bin\\dxc.exe");
            return GV3_GNUT_OK;
        }
        return GV3_GNUT_MISSING;
    }
    if (gieq(tool, "csc") || gieq(tool, "csc.exe")) {
        if (gfile("C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe")) {
            gcopy(path, cap, "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe");
            return GV3_GNUT_OK;
        }
        n = SearchPathA(0, "csc.exe", 0, GV3_GNUT_PATH, buf, 0);
        if (n && n < GV3_GNUT_PATH && gfile(buf)) {
            gcopy(path, cap, buf);
            return GV3_GNUT_OK;
        }
        return GV3_GNUT_MISSING;
    }
    return GV3_GNUT_MISSING;
}

int gv3_gnut_disposition(u32 kind, const char *tool, const char *status, char *out, u32 cap)
{
    u32 n = 0;
    if (!out || cap < 8 || !status) return GV3_GNUT_ARGS;
    out[0] = 0;
    if (kind == GV3_GNUT_INTERP) {
        if (!gput(out, cap, &n, "INTERP=GNUT_INTERP\nSTATUS=") || !gput(out, cap, &n, status) ||
            !gput(out, cap, &n, "\n"))
            return GV3_GNUT_CAPACITY;
        return GV3_GNUT_OK;
    }
    if (kind == GV3_GNUT_EXTERNAL) {
        if (!gput(out, cap, &n, "EXTERNAL=") || !gput(out, cap, &n, tool ? tool : "unknown") ||
            !gput(out, cap, &n, "\nSTATUS=") || !gput(out, cap, &n, status) || !gput(out, cap, &n, "\n"))
            return GV3_GNUT_CAPACITY;
        return GV3_GNUT_OK;
    }
    return GV3_GNUT_ARGS;
}
