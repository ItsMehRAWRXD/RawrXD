/* Bounded HLSL frontend and emitter. Kernel32 only, no CRT.
   Real parse, type-check, interpret and emit for a Sunshine/graphics
   subset. Unsupported constructs fail closed. Not a full shader pipeline. */
#include "gv3_lang_hlsl.h"

enum {
    HK_EOF = 0, HK_ID, HK_NUM, HK_LP, HK_RP, HK_LB, HK_RB, HK_COMMA, HK_SEMI,
    HK_DOT, HK_ASSIGN, HK_PLUS, HK_MINUS, HK_STAR, HK_SLASH, HK_BAD
};
enum {
    HN_NUM = 1, HN_VAR, HN_BIN, HN_UN, HN_CALL, HN_SWIZ, HN_CTOR,
    HN_RET, HN_DECL, HN_ASSIGN, HN_SEQ
};
enum { HO_ADD = 1, HO_SUB, HO_MUL, HO_DIV, HO_NEG };
enum { HTOK_MAX = 1024, HDEPTH = 32, HEVAL_DEPTH = 24 };

typedef struct {
    gv3hlsl_u32 kind;
    float num;
    char text[GV3_HLSL_NAME];
    char lit[GV3_HLSL_LIT];
} HTok;

typedef struct {
    float c[4];
    gv3hlsl_u32 ty;
} HVal;

static HTok s_tok[HTOK_MAX];
static gv3hlsl_u32 s_ntok, s_ti;
static int s_err;
static Gv3HlslMod s_work;

static void hz(void *d, gv3hlsl_u32 n)
{
    gv3hlsl_u8 *p = (gv3hlsl_u8 *)d;
    while (n--)
        *p++ = 0;
}
static gv3hlsl_u32 hlen(const char *s)
{
    gv3hlsl_u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}
static void hcopy(char *d, gv3hlsl_u32 cap, const char *s)
{
    gv3hlsl_u32 i = 0;
    if (!d || !cap)
        return;
    if (s) {
        while (s[i] && i + 1 < cap) {
            d[i] = s[i];
            i++;
        }
    }
    d[i] = 0;
}
static int heq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}
static char hlow(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}
static int hieq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && hlow(*a) == hlow(*b)) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}
static int hid0(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}
static int hid(char c)
{
    return hid0(c) || (c >= '0' && c <= '9');
}
static int hdigit(char c)
{
    return c >= '0' && c <= '9';
}
static int hspace(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v';
}
static void hfail(int code)
{
    if (!s_err)
        s_err = code;
}
static int hreserved(const char *s)
{
    static const char *const r[] = {
        "if", "else", "for", "while", "do", "switch", "case", "default", "break",
        "continue", "discard", "struct", "class", "cbuffer", "tbuffer", "uniform",
        "in", "out", "inout", "const", "static", "extern", "inline", "typedef",
        "namespace", "template", "typename", "true", "false", "bool", "half",
        "double", "uint", "dword", "matrix", "sampler", "texture", "string",
        "void", "float", "int", "float2", "float3", "float4", "int2", "int3",
        "int4", "float2x2", "float3x3", "float4x4", "Texture1D", "Texture2D",
        "Texture3D", "TextureCube", "SamplerState", "RWTexture2D",
        "StructuredBuffer", "RWStructuredBuffer", "ByteAddressBuffer",
        "register", "packoffset", "groupshared", "precise", "globallycoherent",
        "nointerpolation", "linear", "centroid", "sample", "return", 0
    };
    gv3hlsl_u32 i;
    if (!s)
        return 1;
    for (i = 0; r[i]; i++) {
        if (hieq(s, r[i]))
            return 1;
    }
    return 0;
}
static int hidok(const char *s)
{
    gv3hlsl_u32 i;
    if (!s || !s[0] || !hid0(s[0]))
        return 0;
    for (i = 1; s[i]; i++) {
        if (i + 1 >= GV3_HLSL_NAME)
            return 0;
        if (!hid(s[i]))
            return 0;
    }
    if (hreserved(s))
        return 0;
    return i < GV3_HLSL_NAME;
}

gv3hlsl_u32 gv3_lang_hlsl_tyncomp(gv3hlsl_u32 ty)
{
    if (ty == GV3_HLSL_TY_FLOAT || ty == GV3_HLSL_TY_INT)
        return 1;
    if (ty == GV3_HLSL_TY_FLOAT2)
        return 2;
    if (ty == GV3_HLSL_TY_FLOAT3)
        return 3;
    if (ty == GV3_HLSL_TY_FLOAT4)
        return 4;
    return 0;
}
const char *gv3_lang_hlsl_tyname(gv3hlsl_u32 ty)
{
    if (ty == GV3_HLSL_TY_FLOAT)
        return "float";
    if (ty == GV3_HLSL_TY_FLOAT2)
        return "float2";
    if (ty == GV3_HLSL_TY_FLOAT3)
        return "float3";
    if (ty == GV3_HLSL_TY_FLOAT4)
        return "float4";
    if (ty == GV3_HLSL_TY_INT)
        return "int";
    if (ty == GV3_HLSL_TY_VOID)
        return "void";
    return 0;
}
static int hty_ok(gv3hlsl_u32 ty)
{
    return ty == GV3_HLSL_TY_FLOAT || ty == GV3_HLSL_TY_FLOAT2 ||
           ty == GV3_HLSL_TY_FLOAT3 || ty == GV3_HLSL_TY_FLOAT4 ||
           ty == GV3_HLSL_TY_INT;
}
static int hty_num(gv3hlsl_u32 ty)
{
    return ty == GV3_HLSL_TY_FLOAT || ty == GV3_HLSL_TY_INT;
}
static int hty_vec(gv3hlsl_u32 ty)
{
    return ty == GV3_HLSL_TY_FLOAT2 || ty == GV3_HLSL_TY_FLOAT3 || ty == GV3_HLSL_TY_FLOAT4;
}
static gv3hlsl_u32 hty_from_name(const char *s)
{
    if (!s)
        return 0;
    if (heq(s, "float") || heq(s, "half"))
        return heq(s, "half") ? 0 : GV3_HLSL_TY_FLOAT;
    if (heq(s, "float2"))
        return GV3_HLSL_TY_FLOAT2;
    if (heq(s, "float3"))
        return GV3_HLSL_TY_FLOAT3;
    if (heq(s, "float4"))
        return GV3_HLSL_TY_FLOAT4;
    if (heq(s, "int"))
        return GV3_HLSL_TY_INT;
    if (heq(s, "void"))
        return GV3_HLSL_TY_VOID;
    return 0;
}
static int hty_unsupported_name(const char *s)
{
    if (!s)
        return 0;
    return hieq(s, "half") || hieq(s, "double") || hieq(s, "bool") || hieq(s, "uint") ||
           hieq(s, "dword") || hieq(s, "int2") || hieq(s, "int3") || hieq(s, "int4") ||
           hieq(s, "float2x2") || hieq(s, "float3x3") || hieq(s, "float4x4") ||
           hieq(s, "Texture2D") || hieq(s, "SamplerState") || hieq(s, "cbuffer") ||
           hieq(s, "struct") || hieq(s, "matrix");
}

static float hparse_num(const char *s, gv3hlsl_u32 *used)
{
    gv3hlsl_u32 i = 0;
    int neg = 0;
    float v = 0.0f;
    float frac = 0.1f;
    if (s[i] == '-') {
        neg = 1;
        i++;
    }
    while (hdigit(s[i])) {
        v = v * 10.0f + (float)(s[i] - '0');
        i++;
    }
    if (s[i] == '.') {
        i++;
        while (hdigit(s[i])) {
            v = v + frac * (float)(s[i] - '0');
            frac *= 0.1f;
            i++;
        }
    }
    if (s[i] == 'f' || s[i] == 'F')
        i++;
    if (used)
        *used = i;
    return neg ? -v : v;
}

static int hlex(const char *src)
{
    gv3hlsl_u32 i = 0, n;
    s_ntok = 0;
    s_ti = 0;
    if (!src)
        return 0;
    if (hlen(src) >= GV3_HLSL_SRC_MAX) {
        hfail(GV3_HLSL_CAPACITY);
        return 0;
    }
    while (src[i]) {
        HTok *t;
        if (s_ntok + 1 >= HTOK_MAX) {
            hfail(GV3_HLSL_CAPACITY);
            return 0;
        }
        while (hspace(src[i]))
            i++;
        if (!src[i])
            break;
        if (src[i] == '/' && src[i + 1] == '/') {
            i += 2;
            while (src[i] && src[i] != '\n')
                i++;
            continue;
        }
        if (src[i] == '/' && src[i + 1] == '*') {
            i += 2;
            while (src[i] && !(src[i] == '*' && src[i + 1] == '/'))
                i++;
            if (!src[i]) {
                hfail(GV3_HLSL_PARSE);
                return 0;
            }
            i += 2;
            continue;
        }
        t = &s_tok[s_ntok];
        hz(t, (gv3hlsl_u32)sizeof *t);
        if (src[i] == '#') {
            hfail(GV3_HLSL_UNSUPPORTED);
            return 0;
        }
        if (src[i] == '[' || src[i] == ']' || src[i] == ':' || src[i] == '?' ||
            src[i] == '<' || src[i] == '>' || src[i] == '%' || src[i] == '&' ||
            src[i] == '|' || src[i] == '!' || src[i] == '^' || src[i] == '~' ||
            src[i] == '@') {
            hfail(GV3_HLSL_UNSUPPORTED);
            return 0;
        }
        if (src[i] == '(') {
            t->kind = HK_LP;
            i++;
        } else if (src[i] == ')') {
            t->kind = HK_RP;
            i++;
        } else if (src[i] == '{') {
            t->kind = HK_LB;
            i++;
        } else if (src[i] == '}') {
            t->kind = HK_RB;
            i++;
        } else if (src[i] == ',') {
            t->kind = HK_COMMA;
            i++;
        } else if (src[i] == ';') {
            t->kind = HK_SEMI;
            i++;
        } else if (src[i] == '.' && !hdigit(src[i + 1])) {
            t->kind = HK_DOT;
            i++;
        } else if (src[i] == '=') {
            if (src[i + 1] == '=') {
                hfail(GV3_HLSL_UNSUPPORTED);
                return 0;
            }
            t->kind = HK_ASSIGN;
            i++;
        } else if (src[i] == '+') {
            t->kind = HK_PLUS;
            i++;
        } else if (src[i] == '-') {
            t->kind = HK_MINUS;
            i++;
        } else if (src[i] == '*') {
            t->kind = HK_STAR;
            i++;
        } else if (src[i] == '/') {
            t->kind = HK_SLASH;
            i++;
        } else if (hdigit(src[i]) || (src[i] == '.' && hdigit(src[i + 1]))) {
            n = 0;
            while ((hdigit(src[i]) || src[i] == '.') && n + 1 < GV3_HLSL_LIT) {
                t->lit[n++] = src[i++];
            }
            if (src[i] == 'f' || src[i] == 'F')
                t->lit[n++] = src[i++];
            t->lit[n] = 0;
            if (src[i] == 'e' || src[i] == 'E') {
                hfail(GV3_HLSL_UNSUPPORTED);
                return 0;
            }
            t->kind = HK_NUM;
            t->num = hparse_num(t->lit, 0);
        } else if (hid0(src[i])) {
            n = 0;
            while (hid(src[i]) && n + 1 < GV3_HLSL_NAME)
                t->text[n++] = src[i++];
            t->text[n] = 0;
            if (hid(src[i])) {
                hfail(GV3_HLSL_CAPACITY);
                return 0;
            }
            t->kind = HK_ID;
        } else {
            hfail(GV3_HLSL_PARSE);
            return 0;
        }
        s_ntok++;
    }
    hz(&s_tok[s_ntok], (gv3hlsl_u32)sizeof s_tok[0]);
    s_tok[s_ntok].kind = HK_EOF;
    return 1;
}

static HTok *hpeek(void)
{
    return &s_tok[s_ti];
}
static HTok *hget(void)
{
    HTok *t = &s_tok[s_ti];
    if (s_ti < s_ntok)
        s_ti++;
    return t;
}
static int haccept(gv3hlsl_u32 kind)
{
    if (hpeek()->kind == kind) {
        hget();
        return 1;
    }
    return 0;
}
static int hexpect(gv3hlsl_u32 kind)
{
    if (haccept(kind))
        return 1;
    hfail(GV3_HLSL_PARSE);
    return 0;
}

static int hnode(Gv3HlslFn *fn, gv3hlsl_u32 kind, gv3hlsl_u32 op, float num,
                 gv3hlsl_i32 a, gv3hlsl_i32 b, const char *name)
{
    Gv3HlslNode *n;
    if (!fn || fn->count >= GV3_HLSL_NODE_MAX) {
        hfail(GV3_HLSL_CAPACITY);
        return -1;
    }
    n = &fn->node[fn->count];
    hz(n, (gv3hlsl_u32)sizeof *n);
    n->kind = kind;
    n->op = op;
    n->num = num;
    n->a = a;
    n->b = b;
    n->c = -1;
    if (name)
        hcopy(n->name, GV3_HLSL_NAME, name);
    return (int)fn->count++;
}

static gv3hlsl_i32 hparse_expr(Gv3HlslFn *fn);
static gv3hlsl_i32 hparse_stmt(Gv3HlslFn *fn);

static gv3hlsl_i32 hparse_primary(Gv3HlslFn *fn)
{
    HTok *t = hpeek();
    gv3hlsl_i32 id;
    if (s_err)
        return -1;
    if (t->kind == HK_NUM) {
        hget();
        id = hnode(fn, HN_NUM, 0, t->num, -1, -1, 0);
        if (id >= 0)
            hcopy(fn->node[id].lit, GV3_HLSL_LIT, t->lit);
        return id;
    }
    if (t->kind == HK_ID) {
        char name[GV3_HLSL_NAME];
        gv3hlsl_u32 ctor;
        hcopy(name, GV3_HLSL_NAME, t->text);
        hget();
        ctor = hty_from_name(name);
        if (ctor && hpeek()->kind == HK_LP) {
            gv3hlsl_i32 first = -1, last = -1, arg;
            if (hty_unsupported_name(name) || ctor == GV3_HLSL_TY_VOID) {
                hfail(GV3_HLSL_UNSUPPORTED);
                return -1;
            }
            hget();
            if (hpeek()->kind != HK_RP) {
                for (;;) {
                    arg = hparse_expr(fn);
                    if (arg < 0)
                        return -1;
                    if (first < 0)
                        first = arg;
                    else
                        fn->node[last].c = arg;
                    last = arg;
                    if (!haccept(HK_COMMA))
                        break;
                }
            }
            if (!hexpect(HK_RP))
                return -1;
            id = hnode(fn, HN_CTOR, 0, 0.0f, first, -1, name);
            if (id >= 0)
                fn->node[id].ty = ctor;
            return id;
        }
        if (hpeek()->kind == HK_LP) {
            gv3hlsl_i32 first = -1, last = -1, arg;
            if (hty_unsupported_name(name)) {
                hfail(GV3_HLSL_UNSUPPORTED);
                return -1;
            }
            hget();
            if (hpeek()->kind != HK_RP) {
                for (;;) {
                    arg = hparse_expr(fn);
                    if (arg < 0)
                        return -1;
                    if (first < 0)
                        first = arg;
                    else
                        fn->node[last].c = arg;
                    last = arg;
                    if (!haccept(HK_COMMA))
                        break;
                }
            }
            if (!hexpect(HK_RP))
                return -1;
            return hnode(fn, HN_CALL, 0, 0.0f, first, -1, name);
        }
        if (hty_from_name(name) || hty_unsupported_name(name) || hreserved(name)) {
            hfail(GV3_HLSL_UNSUPPORTED);
            return -1;
        }
        return hnode(fn, HN_VAR, 0, 0.0f, -1, -1, name);
    }
    if (t->kind == HK_LP) {
        hget();
        id = hparse_expr(fn);
        if (!hexpect(HK_RP))
            return -1;
        return id;
    }
    hfail(GV3_HLSL_PARSE);
    return -1;
}

static int hswiz_index(char c, gv3hlsl_u32 *idx)
{
    char k = hlow(c);
    if (k == 'x' || k == 'r') {
        *idx = 0;
        return 1;
    }
    if (k == 'y' || k == 'g') {
        *idx = 1;
        return 1;
    }
    if (k == 'z' || k == 'b') {
        *idx = 2;
        return 1;
    }
    if (k == 'w' || k == 'a') {
        *idx = 3;
        return 1;
    }
    return 0;
}

static gv3hlsl_i32 hparse_postfix(Gv3HlslFn *fn)
{
    gv3hlsl_i32 id = hparse_primary(fn);
    while (!s_err && hpeek()->kind == HK_DOT) {
        HTok *t;
        gv3hlsl_u32 n = 0, idx;
        hget();
        t = hpeek();
        if (t->kind != HK_ID) {
            hfail(GV3_HLSL_PARSE);
            return -1;
        }
        while (t->text[n]) {
            if (!hswiz_index(t->text[n], &idx)) {
                hfail(GV3_HLSL_PARSE);
                return -1;
            }
            n++;
        }
        if (!n || n > 4) {
            hfail(GV3_HLSL_PARSE);
            return -1;
        }
        hget();
        id = hnode(fn, HN_SWIZ, 0, 0.0f, id, -1, t->text);
        if (id < 0)
            return -1;
        fn->node[id].ncomp = n;
    }
    return id;
}

static gv3hlsl_i32 hparse_unary(Gv3HlslFn *fn)
{
    if (hpeek()->kind == HK_MINUS) {
        gv3hlsl_i32 a;
        hget();
        a = hparse_unary(fn);
        if (a < 0)
            return -1;
        return hnode(fn, HN_UN, HO_NEG, 0.0f, a, -1, 0);
    }
    if (hpeek()->kind == HK_PLUS) {
        hget();
        return hparse_unary(fn);
    }
    return hparse_postfix(fn);
}

static gv3hlsl_i32 hparse_mul(Gv3HlslFn *fn)
{
    gv3hlsl_i32 a = hparse_unary(fn);
    while (!s_err && (hpeek()->kind == HK_STAR || hpeek()->kind == HK_SLASH)) {
        gv3hlsl_u32 op = hpeek()->kind == HK_STAR ? HO_MUL : HO_DIV;
        gv3hlsl_i32 b;
        hget();
        b = hparse_unary(fn);
        if (a < 0 || b < 0)
            return -1;
        a = hnode(fn, HN_BIN, op, 0.0f, a, b, 0);
    }
    return a;
}

static gv3hlsl_i32 hparse_add(Gv3HlslFn *fn)
{
    gv3hlsl_i32 a = hparse_mul(fn);
    while (!s_err && (hpeek()->kind == HK_PLUS || hpeek()->kind == HK_MINUS)) {
        gv3hlsl_u32 op = hpeek()->kind == HK_PLUS ? HO_ADD : HO_SUB;
        gv3hlsl_i32 b;
        hget();
        b = hparse_mul(fn);
        if (a < 0 || b < 0)
            return -1;
        a = hnode(fn, HN_BIN, op, 0.0f, a, b, 0);
    }
    return a;
}

static gv3hlsl_i32 hparse_expr(Gv3HlslFn *fn)
{
    return hparse_add(fn);
}

static int hfind_local(const Gv3HlslFn *fn, const char *name)
{
    gv3hlsl_u32 i;
    for (i = 0; i < fn->nparam; i++) {
        if (heq(fn->pname[i], name))
            return (int)i;
    }
    for (i = 0; i < fn->nlocal; i++) {
        if (heq(fn->lname[i], name))
            return (int)(fn->nparam + i);
    }
    return -1;
}

static gv3hlsl_i32 hparse_stmt(Gv3HlslFn *fn)
{
    HTok *t = hpeek();
    gv3hlsl_u32 ty;
    if (s_err)
        return -1;
    if (t->kind == HK_ID && heq(t->text, "return")) {
        gv3hlsl_i32 e;
        hget();
        e = hparse_expr(fn);
        if (!hexpect(HK_SEMI))
            return -1;
        return hnode(fn, HN_RET, 0, 0.0f, e, -1, 0);
    }
    if (t->kind == HK_ID && (hieq(t->text, "if") || hieq(t->text, "for") ||
                             hieq(t->text, "while") || hieq(t->text, "switch") ||
                             hieq(t->text, "do") || hieq(t->text, "discard"))) {
        hfail(GV3_HLSL_UNSUPPORTED);
        return -1;
    }
    if (t->kind == HK_ID && (ty = hty_from_name(t->text)) != 0) {
        char name[GV3_HLSL_NAME];
        gv3hlsl_i32 init = -1, id;
        if (!hty_ok(ty)) {
            hfail(GV3_HLSL_UNSUPPORTED);
            return -1;
        }
        hget();
        if (hpeek()->kind != HK_ID || !hidok(hpeek()->text)) {
            hfail(hreserved(hpeek()->text) ? GV3_HLSL_UNSUPPORTED : GV3_HLSL_PARSE);
            return -1;
        }
        hcopy(name, GV3_HLSL_NAME, hpeek()->text);
        hget();
        if (haccept(HK_ASSIGN))
            init = hparse_expr(fn);
        if (!hexpect(HK_SEMI))
            return -1;
        if (hfind_local(fn, name) >= 0) {
            hfail(GV3_HLSL_PARSE);
            return -1;
        }
        if (fn->nlocal >= GV3_HLSL_LOCAL_MAX) {
            hfail(GV3_HLSL_CAPACITY);
            return -1;
        }
        hcopy(fn->lname[fn->nlocal], GV3_HLSL_NAME, name);
        fn->ltype[fn->nlocal++] = ty;
        id = hnode(fn, HN_DECL, 0, 0.0f, init, -1, name);
        if (id >= 0)
            fn->node[id].ty = ty;
        return id;
    }
    if (t->kind == HK_ID && hty_unsupported_name(t->text)) {
        hfail(GV3_HLSL_UNSUPPORTED);
        return -1;
    }
    if (t->kind == HK_ID && s_tok[s_ti + 1].kind == HK_ASSIGN) {
        char name[GV3_HLSL_NAME];
        gv3hlsl_i32 e;
        hcopy(name, GV3_HLSL_NAME, t->text);
        hget();
        hget();
        e = hparse_expr(fn);
        if (!hexpect(HK_SEMI))
            return -1;
        return hnode(fn, HN_ASSIGN, 0, 0.0f, e, -1, name);
    }
    hfail(GV3_HLSL_PARSE);
    return -1;
}

static int hparse_fn(Gv3HlslFn *fn)
{
    gv3hlsl_u32 ty;
    gv3hlsl_i32 first = -1, last = -1, st;
    int saw_ret = 0;
    hz(fn, (gv3hlsl_u32)sizeof *fn);
    fn->body = -1;
    if (hpeek()->kind != HK_ID) {
        hfail(GV3_HLSL_PARSE);
        return 0;
    }
    if (hty_unsupported_name(hpeek()->text)) {
        hfail(GV3_HLSL_UNSUPPORTED);
        return 0;
    }
    ty = hty_from_name(hpeek()->text);
    if (!ty) {
        hfail(GV3_HLSL_PARSE);
        return 0;
    }
    if (!hty_ok(ty)) {
        hfail(GV3_HLSL_UNSUPPORTED);
        return 0;
    }
    fn->rty = ty;
    hget();
    if (hpeek()->kind != HK_ID || !hidok(hpeek()->text)) {
        hfail(GV3_HLSL_PARSE);
        return 0;
    }
    hcopy(fn->fname, GV3_HLSL_NAME, hpeek()->text);
    hget();
    if (!hexpect(HK_LP))
        return 0;
    if (hpeek()->kind != HK_RP) {
        for (;;) {
            gv3hlsl_u32 pty;
            if (hpeek()->kind != HK_ID) {
                hfail(GV3_HLSL_PARSE);
                return 0;
            }
            if (hty_unsupported_name(hpeek()->text) || hieq(hpeek()->text, "in") ||
                hieq(hpeek()->text, "out") || hieq(hpeek()->text, "inout")) {
                hfail(GV3_HLSL_UNSUPPORTED);
                return 0;
            }
            pty = hty_from_name(hpeek()->text);
            if (!hty_ok(pty)) {
                hfail(GV3_HLSL_PARSE);
                return 0;
            }
            hget();
            if (hpeek()->kind != HK_ID || !hidok(hpeek()->text)) {
                hfail(GV3_HLSL_PARSE);
                return 0;
            }
            if (fn->nparam >= GV3_HLSL_PARAM_MAX) {
                hfail(GV3_HLSL_CAPACITY);
                return 0;
            }
            hcopy(fn->pname[fn->nparam], GV3_HLSL_NAME, hpeek()->text);
            fn->ptype[fn->nparam++] = pty;
            hget();
            if (!haccept(HK_COMMA))
                break;
        }
    }
    if (!hexpect(HK_RP) || !hexpect(HK_LB))
        return 0;
    while (!s_err && hpeek()->kind != HK_RB && hpeek()->kind != HK_EOF) {
        st = hparse_stmt(fn);
        if (st < 0)
            return 0;
        if (fn->node[st].kind == HN_RET)
            saw_ret = 1;
        if (first < 0)
            first = st;
        else
            fn->node[last].c = st;
        last = st;
    }
    if (!hexpect(HK_RB))
        return 0;
    if (!saw_ret) {
        hfail(GV3_HLSL_PARSE);
        return 0;
    }
    fn->body = first;
    return 1;
}

static int hparse_mod(Gv3HlslMod *mod)
{
    hz(mod, (gv3hlsl_u32)sizeof *mod);
    if (hpeek()->kind == HK_EOF) {
        hfail(GV3_HLSL_PARSE);
        return 0;
    }
    while (!s_err && hpeek()->kind != HK_EOF) {
        if (hpeek()->kind == HK_ID && (hieq(hpeek()->text, "struct") ||
                                       hieq(hpeek()->text, "cbuffer") ||
                                       hieq(hpeek()->text, "tbuffer") ||
                                       hieq(hpeek()->text, "Texture2D") ||
                                       hieq(hpeek()->text, "SamplerState"))) {
            hfail(GV3_HLSL_UNSUPPORTED);
            return 0;
        }
        if (mod->nfn >= GV3_HLSL_FN_MAX) {
            hfail(GV3_HLSL_CAPACITY);
            return 0;
        }
        if (!hparse_fn(&mod->fn[mod->nfn]))
            return 0;
        mod->nfn++;
    }
    return !s_err && mod->nfn > 0;
}

static int hfind_fn(const Gv3HlslMod *mod, const char *name)
{
    gv3hlsl_u32 i;
    for (i = 0; i < mod->nfn; i++) {
        if (heq(mod->fn[i].fname, name))
            return (int)i;
    }
    return -1;
}

static gv3hlsl_u32 hsym_ty(const Gv3HlslFn *fn, const char *name)
{
    gv3hlsl_u32 i;
    for (i = 0; i < fn->nparam; i++) {
        if (heq(fn->pname[i], name))
            return fn->ptype[i];
    }
    for (i = 0; i < fn->nlocal; i++) {
        if (heq(fn->lname[i], name))
            return fn->ltype[i];
    }
    return 0;
}

static gv3hlsl_u32 hpromote(gv3hlsl_u32 a, gv3hlsl_u32 b)
{
    if (!a || !b)
        return 0;
    if (a == b)
        return a == GV3_HLSL_TY_INT ? GV3_HLSL_TY_INT : a;
    if (hty_num(a) && hty_num(b))
        return GV3_HLSL_TY_FLOAT;
    if (hty_vec(a) && hty_num(b))
        return a;
    if (hty_vec(b) && hty_num(a))
        return b;
    return 0;
}

static int hcompat(gv3hlsl_u32 dst, gv3hlsl_u32 src)
{
    if (dst == src)
        return 1;
    if (hty_num(dst) && hty_num(src))
        return 1;
    return 0;
}

static gv3hlsl_u32 hcheck_expr(const Gv3HlslMod *mod, Gv3HlslFn *fn, gv3hlsl_i32 id, gv3hlsl_u32 depth);
static int hcheck_stmt(const Gv3HlslMod *mod, Gv3HlslFn *fn, gv3hlsl_i32 id, gv3hlsl_u32 depth, int *saw_ret);

static gv3hlsl_u32 hcheck_call(const Gv3HlslMod *mod, Gv3HlslFn *fn, Gv3HlslNode *n, gv3hlsl_u32 depth)
{
    gv3hlsl_u32 argc = 0, aty[8], i;
    gv3hlsl_i32 arg = n->a;
    int fi;
    while (arg >= 0) {
        if (argc >= 8) {
            hfail(GV3_HLSL_CAPACITY);
            return 0;
        }
        aty[argc] = hcheck_expr(mod, fn, arg, depth + 1);
        if (!aty[argc])
            return 0;
        argc++;
        arg = fn->node[arg].c;
    }
    fi = hfind_fn(mod, n->name);
    if (fi >= 0) {
        const Gv3HlslFn *cf = &mod->fn[fi];
        if (cf->nparam != argc) {
            hfail(GV3_HLSL_TYPE);
            return 0;
        }
        for (i = 0; i < argc; i++) {
            if (!hcompat(cf->ptype[i], aty[i])) {
                hfail(GV3_HLSL_TYPE);
                return 0;
            }
        }
        return cf->rty;
    }
    if (heq(n->name, "length") || heq(n->name, "normalize")) {
        if (argc != 1 || !(hty_vec(aty[0]) || aty[0] == GV3_HLSL_TY_FLOAT)) {
            hfail(GV3_HLSL_TYPE);
            return 0;
        }
        return heq(n->name, "length") ? GV3_HLSL_TY_FLOAT : aty[0];
    }
    if (heq(n->name, "dot") || heq(n->name, "distance")) {
        if (argc != 2 || aty[0] != aty[1] || !(hty_vec(aty[0]) || aty[0] == GV3_HLSL_TY_FLOAT)) {
            hfail(GV3_HLSL_TYPE);
            return 0;
        }
        return GV3_HLSL_TY_FLOAT;
    }
    if (heq(n->name, "sqrt") || heq(n->name, "rsqrt") || heq(n->name, "abs") ||
        heq(n->name, "saturate") || heq(n->name, "floor") || heq(n->name, "ceil") ||
        heq(n->name, "frac") || heq(n->name, "sin") || heq(n->name, "cos")) {
        if (argc != 1 || !(hty_ok(aty[0]))) {
            hfail(GV3_HLSL_TYPE);
            return 0;
        }
        return aty[0] == GV3_HLSL_TY_INT ? GV3_HLSL_TY_FLOAT : aty[0];
    }
    if (heq(n->name, "min") || heq(n->name, "max") || heq(n->name, "pow")) {
        gv3hlsl_u32 p;
        if (argc != 2) {
            hfail(GV3_HLSL_TYPE);
            return 0;
        }
        p = hpromote(aty[0], aty[1]);
        if (!p) {
            hfail(GV3_HLSL_TYPE);
            return 0;
        }
        return p == GV3_HLSL_TY_INT ? GV3_HLSL_TY_FLOAT : p;
    }
    if (heq(n->name, "clamp")) {
        gv3hlsl_u32 p;
        if (argc != 3) {
            hfail(GV3_HLSL_TYPE);
            return 0;
        }
        p = hpromote(aty[0], aty[1]);
        p = hpromote(p, aty[2]);
        if (!p) {
            hfail(GV3_HLSL_TYPE);
            return 0;
        }
        return p;
    }
    if (heq(n->name, "lerp")) {
        if (argc != 3 || !hpromote(aty[0], aty[1]) || !hty_num(aty[2])) {
            hfail(GV3_HLSL_TYPE);
            return 0;
        }
        return hpromote(aty[0], aty[1]);
    }
    if (heq(n->name, "mul") || heq(n->name, "tex2D") || heq(n->name, "Sample") ||
        hieq(n->name, "ddx") || hieq(n->name, "ddy")) {
        hfail(GV3_HLSL_UNSUPPORTED);
        return 0;
    }
    hfail(GV3_HLSL_UNSUPPORTED);
    return 0;
}

static gv3hlsl_u32 hcheck_expr(const Gv3HlslMod *mod, Gv3HlslFn *fn, gv3hlsl_i32 id, gv3hlsl_u32 depth)
{
    Gv3HlslNode *n;
    gv3hlsl_u32 ta, tb, p, i, idx, base_n;
    if (s_err)
        return 0;
    if (!fn || id < 0 || (gv3hlsl_u32)id >= fn->count || depth > HDEPTH) {
        hfail(GV3_HLSL_PARSE);
        return 0;
    }
    n = &fn->node[id];
    if (n->kind == HN_NUM) {
        gv3hlsl_u32 k = 0;
        int frac = 0;
        while (n->lit[k]) {
            if (n->lit[k] == '.' || n->lit[k] == 'f' || n->lit[k] == 'F')
                frac = 1;
            k++;
        }
        n->ty = frac ? GV3_HLSL_TY_FLOAT : GV3_HLSL_TY_INT;
        n->ncomp = 1;
        return n->ty;
    }
    if (n->kind == HN_VAR) {
        n->ty = hsym_ty(fn, n->name);
        if (!n->ty) {
            hfail(GV3_HLSL_TYPE);
            return 0;
        }
        n->ncomp = gv3_lang_hlsl_tyncomp(n->ty);
        return n->ty;
    }
    if (n->kind == HN_UN) {
        ta = hcheck_expr(mod, fn, n->a, depth + 1);
        if (!ta)
            return 0;
        n->ty = ta == GV3_HLSL_TY_INT ? GV3_HLSL_TY_INT : ta;
        n->ncomp = gv3_lang_hlsl_tyncomp(n->ty);
        return n->ty;
    }
    if (n->kind == HN_BIN) {
        ta = hcheck_expr(mod, fn, n->a, depth + 1);
        tb = hcheck_expr(mod, fn, n->b, depth + 1);
        p = hpromote(ta, tb);
        if (!p) {
            hfail(GV3_HLSL_TYPE);
            return 0;
        }
        n->ty = p;
        n->ncomp = gv3_lang_hlsl_tyncomp(p);
        return n->ty;
    }
    if (n->kind == HN_SWIZ) {
        ta = hcheck_expr(mod, fn, n->a, depth + 1);
        base_n = gv3_lang_hlsl_tyncomp(ta);
        if (!base_n) {
            hfail(GV3_HLSL_TYPE);
            return 0;
        }
        if (ta == GV3_HLSL_TY_FLOAT || ta == GV3_HLSL_TY_INT) {
            /* scalar swizzle is invalid in this subset */
            hfail(GV3_HLSL_TYPE);
            return 0;
        }
        for (i = 0; n->name[i]; i++) {
            if (!hswiz_index(n->name[i], &idx) || idx >= base_n) {
                hfail(GV3_HLSL_TYPE);
                return 0;
            }
        }
        n->ncomp = n->name[0] ? hlen(n->name) : 0;
        if (n->ncomp == 1)
            n->ty = GV3_HLSL_TY_FLOAT;
        else if (n->ncomp == 2)
            n->ty = GV3_HLSL_TY_FLOAT2;
        else if (n->ncomp == 3)
            n->ty = GV3_HLSL_TY_FLOAT3;
        else if (n->ncomp == 4)
            n->ty = GV3_HLSL_TY_FLOAT4;
        else {
            hfail(GV3_HLSL_TYPE);
            return 0;
        }
        return n->ty;
    }
    if (n->kind == HN_CTOR) {
        gv3hlsl_u32 need = gv3_lang_hlsl_tyncomp(n->ty), got = 0;
        gv3hlsl_i32 arg = n->a;
        if (!hty_ok(n->ty) || n->ty == GV3_HLSL_TY_INT) {
            hfail(GV3_HLSL_UNSUPPORTED);
            return 0;
        }
        while (arg >= 0) {
            ta = hcheck_expr(mod, fn, arg, depth + 1);
            if (!ta)
                return 0;
            if (!hty_num(ta) && !(hty_vec(ta) && n->ty != GV3_HLSL_TY_FLOAT)) {
                hfail(GV3_HLSL_TYPE);
                return 0;
            }
            got += gv3_lang_hlsl_tyncomp(ta);
            arg = fn->node[arg].c;
        }
        if (n->ty == GV3_HLSL_TY_FLOAT) {
            if (got != 1) {
                hfail(GV3_HLSL_TYPE);
                return 0;
            }
        } else if (got != need && !(got == 1 && need > 1)) {
            hfail(GV3_HLSL_TYPE);
            return 0;
        }
        n->ncomp = need;
        return n->ty;
    }
    if (n->kind == HN_CALL) {
        n->ty = hcheck_call(mod, fn, n, depth);
        n->ncomp = gv3_lang_hlsl_tyncomp(n->ty);
        return n->ty;
    }
    hfail(GV3_HLSL_PARSE);
    return 0;
}

static int hcheck_stmt(const Gv3HlslMod *mod, Gv3HlslFn *fn, gv3hlsl_i32 id, gv3hlsl_u32 depth, int *saw_ret)
{
    Gv3HlslNode *n;
    gv3hlsl_u32 ty;
    if (s_err)
        return 0;
    if (!fn || id < 0 || (gv3hlsl_u32)id >= fn->count || depth > HDEPTH) {
        hfail(GV3_HLSL_PARSE);
        return 0;
    }
    n = &fn->node[id];
    if (n->kind == HN_SEQ) {
        gv3hlsl_i32 cur = n->a;
        while (cur >= 0) {
            if (!hcheck_stmt(mod, fn, cur, depth + 1, saw_ret))
                return 0;
            cur = fn->node[cur].c;
        }
        return 1;
    }
    if (n->kind == HN_RET) {
        ty = hcheck_expr(mod, fn, n->a, 0);
        if (!ty || (!hcompat(fn->rty, ty) && fn->rty != ty)) {
            hfail(GV3_HLSL_TYPE);
            return 0;
        }
        if (saw_ret)
            *saw_ret = 1;
        return 1;
    }
    if (n->kind == HN_DECL) {
        if (n->a >= 0) {
            ty = hcheck_expr(mod, fn, n->a, 0);
            if (!ty || (!hcompat(n->ty, ty) && n->ty != ty)) {
                hfail(GV3_HLSL_TYPE);
                return 0;
            }
        }
        return 1;
    }
    if (n->kind == HN_ASSIGN) {
        gv3hlsl_u32 src;
        ty = hsym_ty(fn, n->name);
        src = hcheck_expr(mod, fn, n->a, 0);
        if (!ty || !src || (!hcompat(ty, src) && ty != src)) {
            hfail(GV3_HLSL_TYPE);
            return 0;
        }
        return 1;
    }
    hfail(GV3_HLSL_PARSE);
    return 0;
}

static int hcheck_mod(Gv3HlslMod *mod)
{
    gv3hlsl_u32 i;
    int saw;
    for (i = 0; i < mod->nfn; i++) {
        Gv3HlslFn *fn = &mod->fn[i];
        gv3hlsl_i32 cur = fn->body;
        saw = 0;
        if (hfind_fn(mod, fn->fname) != (int)i) {
            hfail(GV3_HLSL_PARSE);
            return 0;
        }
        while (cur >= 0) {
            if (!hcheck_stmt(mod, fn, cur, 0, &saw))
                return 0;
            cur = fn->node[cur].c;
        }
        if (!saw) {
            hfail(GV3_HLSL_PARSE);
            return 0;
        }
    }
    return !s_err;
}

static int hput(char *out, gv3hlsl_u32 cap, gv3hlsl_u32 *n, const char *s)
{
    if (!out || !n || !s)
        return 0;
    while (*s) {
        if (*n + 1 >= cap)
            return 0;
        out[(*n)++] = *s++;
    }
    out[*n] = 0;
    return 1;
}

static int hemit_expr(const Gv3HlslFn *fn, gv3hlsl_i32 id, char *out, gv3hlsl_u32 cap, gv3hlsl_u32 *n, gv3hlsl_u32 depth);
static int hemit_stmt(const Gv3HlslFn *fn, gv3hlsl_i32 id, char *out, gv3hlsl_u32 cap, gv3hlsl_u32 *n, gv3hlsl_u32 depth);

static const char *hbinop(gv3hlsl_u32 op)
{
    if (op == HO_ADD)
        return " + ";
    if (op == HO_SUB)
        return " - ";
    if (op == HO_MUL)
        return " * ";
    if (op == HO_DIV)
        return " / ";
    return 0;
}

static int hemit_expr(const Gv3HlslFn *fn, gv3hlsl_i32 id, char *out, gv3hlsl_u32 cap, gv3hlsl_u32 *n, gv3hlsl_u32 depth)
{
    const Gv3HlslNode *nd;
    gv3hlsl_i32 arg;
    const char *op;
    if (!fn || id < 0 || (gv3hlsl_u32)id >= fn->count || depth > HDEPTH)
        return 0;
    nd = &fn->node[id];
    if (nd->kind == HN_NUM)
        return hput(out, cap, n, nd->lit[0] ? nd->lit : "0");
    if (nd->kind == HN_VAR)
        return hput(out, cap, n, nd->name);
    if (nd->kind == HN_UN) {
        if (!hput(out, cap, n, "(-") || !hemit_expr(fn, nd->a, out, cap, n, depth + 1))
            return 0;
        return hput(out, cap, n, ")");
    }
    if (nd->kind == HN_BIN) {
        op = hbinop(nd->op);
        if (!op)
            return 0;
        if (!hput(out, cap, n, "(") || !hemit_expr(fn, nd->a, out, cap, n, depth + 1) ||
            !hput(out, cap, n, op) || !hemit_expr(fn, nd->b, out, cap, n, depth + 1) ||
            !hput(out, cap, n, ")"))
            return 0;
        return 1;
    }
    if (nd->kind == HN_SWIZ) {
        if (!hemit_expr(fn, nd->a, out, cap, n, depth + 1) || !hput(out, cap, n, ".") ||
            !hput(out, cap, n, nd->name))
            return 0;
        return 1;
    }
    if (nd->kind == HN_CTOR || nd->kind == HN_CALL) {
        if (!hput(out, cap, n, nd->name) || !hput(out, cap, n, "("))
            return 0;
        arg = nd->a;
        while (arg >= 0) {
            if (!hemit_expr(fn, arg, out, cap, n, depth + 1))
                return 0;
            arg = fn->node[arg].c;
            if (arg >= 0 && !hput(out, cap, n, ", "))
                return 0;
        }
        return hput(out, cap, n, ")");
    }
    return 0;
}

static int hemit_stmt(const Gv3HlslFn *fn, gv3hlsl_i32 id, char *out, gv3hlsl_u32 cap, gv3hlsl_u32 *n, gv3hlsl_u32 depth)
{
    const Gv3HlslNode *nd;
    const char *tn;
    if (!fn || id < 0 || (gv3hlsl_u32)id >= fn->count || depth > HDEPTH)
        return 0;
    nd = &fn->node[id];
    if (nd->kind == HN_RET) {
        if (!hput(out, cap, n, "    return ") || !hemit_expr(fn, nd->a, out, cap, n, 0) ||
            !hput(out, cap, n, ";\n"))
            return 0;
        return 1;
    }
    if (nd->kind == HN_DECL) {
        tn = gv3_lang_hlsl_tyname(nd->ty);
        if (!tn || !hput(out, cap, n, "    ") || !hput(out, cap, n, tn) ||
            !hput(out, cap, n, " ") || !hput(out, cap, n, nd->name))
            return 0;
        if (nd->a >= 0) {
            if (!hput(out, cap, n, " = ") || !hemit_expr(fn, nd->a, out, cap, n, 0))
                return 0;
        }
        return hput(out, cap, n, ";\n");
    }
    if (nd->kind == HN_ASSIGN) {
        if (!hput(out, cap, n, "    ") || !hput(out, cap, n, nd->name) ||
            !hput(out, cap, n, " = ") || !hemit_expr(fn, nd->a, out, cap, n, 0) ||
            !hput(out, cap, n, ";\n"))
            return 0;
        return 1;
    }
    return 0;
}

static int hemit_fn(const Gv3HlslFn *fn, char *out, gv3hlsl_u32 cap, gv3hlsl_u32 *n)
{
    gv3hlsl_u32 i;
    gv3hlsl_i32 cur;
    const char *tn = gv3_lang_hlsl_tyname(fn->rty);
    if (!tn)
        return 0;
    if (!hput(out, cap, n, tn) || !hput(out, cap, n, " ") || !hput(out, cap, n, fn->fname) ||
        !hput(out, cap, n, "("))
        return 0;
    if (!fn->nparam) {
        if (!hput(out, cap, n, "void"))
            return 0;
    } else {
        for (i = 0; i < fn->nparam; i++) {
            tn = gv3_lang_hlsl_tyname(fn->ptype[i]);
            if (!tn)
                return 0;
            if (i && !hput(out, cap, n, ", "))
                return 0;
            if (!hput(out, cap, n, tn) || !hput(out, cap, n, " ") || !hput(out, cap, n, fn->pname[i]))
                return 0;
        }
    }
    if (!hput(out, cap, n, ")\n{\n"))
        return 0;
    cur = fn->body;
    while (cur >= 0) {
        if (!hemit_stmt(fn, cur, out, cap, n, 0))
            return 0;
        cur = fn->node[cur].c;
    }
    return hput(out, cap, n, "}\n");
}

static float habs(float x)
{
    return x < 0.0f ? -x : x;
}
static float hsqrt(float x)
{
    float g;
    int i;
    if (x <= 0.0f)
        return 0.0f;
    g = x > 1.0f ? x : 1.0f;
    for (i = 0; i < 20; i++)
        g = 0.5f * (g + x / g);
    return g;
}
static float hfloor(float x)
{
    gv3hlsl_i32 i;
    if (x >= 0.0f) {
        i = (gv3hlsl_i32)x;
        return (float)i;
    }
    i = (gv3hlsl_i32)x;
    if ((float)i == x)
        return x;
    return (float)(i - 1);
}
static float hmin(float a, float b)
{
    return a < b ? a : b;
}
static float hmax(float a, float b)
{
    return a > b ? a : b;
}
static float hsat(float x)
{
    if (x < 0.0f)
        return 0.0f;
    if (x > 1.0f)
        return 1.0f;
    return x;
}
/* Bounded sine via range reduction and odd polynomial. */
static float hsin(float x)
{
    const float pi = 3.14159265f;
    const float twopi = 6.2831853f;
    float x2, y;
    int n;
    n = (int)(x / twopi);
    x = x - (float)n * twopi;
    if (x > pi)
        x -= twopi;
    if (x < -pi)
        x += twopi;
    x2 = x * x;
    y = x * (1.0f - x2 / 6.0f + (x2 * x2) / 120.0f - (x2 * x2 * x2) / 5040.0f);
    return y;
}
static float hcos(float x)
{
    return hsin(x + 1.57079632f);
}

static void hval_zero(HVal *v)
{
    hz(v, (gv3hlsl_u32)sizeof *v);
}
static HVal hval_scalar(float x, gv3hlsl_u32 ty)
{
    HVal v;
    hval_zero(&v);
    v.ty = ty ? ty : GV3_HLSL_TY_FLOAT;
    v.c[0] = x;
    return v;
}

static int heval_expr(const Gv3HlslMod *mod, const Gv3HlslFn *fn, gv3hlsl_i32 id,
                      HVal *loc, gv3hlsl_u32 nloc, HVal *out, gv3hlsl_u32 depth);

static int hfind_val(const Gv3HlslFn *fn, HVal *loc, const char *name, HVal *out)
{
    gv3hlsl_u32 i;
    for (i = 0; i < fn->nparam; i++) {
        if (heq(fn->pname[i], name)) {
            *out = loc[i];
            return 1;
        }
    }
    for (i = 0; i < fn->nlocal; i++) {
        if (heq(fn->lname[i], name)) {
            *out = loc[fn->nparam + i];
            return 1;
        }
    }
    return 0;
}

static int hset_val(const Gv3HlslFn *fn, HVal *loc, const char *name, HVal v)
{
    gv3hlsl_u32 i;
    for (i = 0; i < fn->nparam; i++) {
        if (heq(fn->pname[i], name)) {
            loc[i] = v;
            return 1;
        }
    }
    for (i = 0; i < fn->nlocal; i++) {
        if (heq(fn->lname[i], name)) {
            loc[fn->nparam + i] = v;
            return 1;
        }
    }
    return 0;
}

static HVal hbin_apply(gv3hlsl_u32 op, HVal a, HVal b)
{
    HVal r;
    gv3hlsl_u32 n, i, na, nb;
    hval_zero(&r);
    na = gv3_lang_hlsl_tyncomp(a.ty);
    nb = gv3_lang_hlsl_tyncomp(b.ty);
    n = na > nb ? na : nb;
    r.ty = hpromote(a.ty, b.ty);
    if (!r.ty)
        r.ty = GV3_HLSL_TY_FLOAT;
    for (i = 0; i < n; i++) {
        float x = a.c[na == 1 ? 0 : i];
        float y = b.c[nb == 1 ? 0 : i];
        if (op == HO_ADD)
            r.c[i] = x + y;
        else if (op == HO_SUB)
            r.c[i] = x - y;
        else if (op == HO_MUL)
            r.c[i] = x * y;
        else if (op == HO_DIV)
            r.c[i] = y == 0.0f ? 0.0f : x / y;
    }
    return r;
}

static int heval_fn(const Gv3HlslMod *mod, const Gv3HlslFn *fn, const HVal *args, gv3hlsl_u32 nargs,
                    HVal *out, gv3hlsl_u32 depth);

static int heval_call(const Gv3HlslMod *mod, const Gv3HlslFn *fn, const Gv3HlslNode *n,
                      HVal *loc, gv3hlsl_u32 nloc, HVal *out, gv3hlsl_u32 depth)
{
    HVal av[8];
    gv3hlsl_u32 argc = 0, i, nc;
    gv3hlsl_i32 arg = n->a;
    int fi;
    float acc;
    while (arg >= 0) {
        if (argc >= 8)
            return 0;
        if (!heval_expr(mod, fn, arg, loc, nloc, &av[argc], depth + 1))
            return 0;
        argc++;
        arg = fn->node[arg].c;
    }
    fi = hfind_fn(mod, n->name);
    if (fi >= 0)
        return heval_fn(mod, &mod->fn[fi], av, argc, out, depth + 1);
    hval_zero(out);
    if (heq(n->name, "length") && argc == 1) {
        nc = gv3_lang_hlsl_tyncomp(av[0].ty);
        acc = 0.0f;
        for (i = 0; i < nc; i++)
            acc += av[0].c[i] * av[0].c[i];
        *out = hval_scalar(hsqrt(acc), GV3_HLSL_TY_FLOAT);
        return 1;
    }
    if (heq(n->name, "dot") && argc == 2) {
        nc = gv3_lang_hlsl_tyncomp(av[0].ty);
        acc = 0.0f;
        for (i = 0; i < nc; i++)
            acc += av[0].c[i] * av[1].c[i];
        *out = hval_scalar(acc, GV3_HLSL_TY_FLOAT);
        return 1;
    }
    if (heq(n->name, "distance") && argc == 2) {
        nc = gv3_lang_hlsl_tyncomp(av[0].ty);
        acc = 0.0f;
        for (i = 0; i < nc; i++) {
            float d = av[0].c[i] - av[1].c[i];
            acc += d * d;
        }
        *out = hval_scalar(hsqrt(acc), GV3_HLSL_TY_FLOAT);
        return 1;
    }
    if (heq(n->name, "normalize") && argc == 1) {
        nc = gv3_lang_hlsl_tyncomp(av[0].ty);
        acc = 0.0f;
        for (i = 0; i < nc; i++)
            acc += av[0].c[i] * av[0].c[i];
        acc = hsqrt(acc);
        *out = av[0];
        if (acc != 0.0f) {
            for (i = 0; i < nc; i++)
                out->c[i] = av[0].c[i] / acc;
        }
        return 1;
    }
    if ((heq(n->name, "sqrt") || heq(n->name, "rsqrt") || heq(n->name, "abs") ||
         heq(n->name, "saturate") || heq(n->name, "floor") || heq(n->name, "ceil") ||
         heq(n->name, "frac") || heq(n->name, "sin") || heq(n->name, "cos")) &&
        argc == 1) {
        nc = gv3_lang_hlsl_tyncomp(av[0].ty);
        *out = av[0];
        if (out->ty == GV3_HLSL_TY_INT)
            out->ty = GV3_HLSL_TY_FLOAT;
        for (i = 0; i < nc; i++) {
            float x = av[0].c[i];
            if (heq(n->name, "sqrt"))
                x = hsqrt(x);
            else if (heq(n->name, "rsqrt")) {
                x = hsqrt(x);
                x = x == 0.0f ? 0.0f : 1.0f / x;
            } else if (heq(n->name, "abs"))
                x = habs(x);
            else if (heq(n->name, "saturate"))
                x = hsat(x);
            else if (heq(n->name, "floor"))
                x = hfloor(x);
            else if (heq(n->name, "ceil")) {
                float f = hfloor(x);
                x = f == x ? x : f + 1.0f;
            } else if (heq(n->name, "frac"))
                x = x - hfloor(x);
            else if (heq(n->name, "sin"))
                x = hsin(x);
            else
                x = hcos(x);
            out->c[i] = x;
        }
        return 1;
    }
    if ((heq(n->name, "min") || heq(n->name, "max") || heq(n->name, "pow")) && argc == 2) {
        gv3hlsl_u32 na = gv3_lang_hlsl_tyncomp(av[0].ty), nb = gv3_lang_hlsl_tyncomp(av[1].ty);
        nc = na > nb ? na : nb;
        out->ty = hpromote(av[0].ty, av[1].ty);
        if (out->ty == GV3_HLSL_TY_INT)
            out->ty = GV3_HLSL_TY_FLOAT;
        for (i = 0; i < nc; i++) {
            float x = av[0].c[na == 1 ? 0 : i];
            float y = av[1].c[nb == 1 ? 0 : i];
            if (heq(n->name, "min"))
                out->c[i] = hmin(x, y);
            else if (heq(n->name, "max"))
                out->c[i] = hmax(x, y);
            else {
                /* integer power only in interpreter; non-integer fails eval */
                int k, p = (int)y;
                float r = 1.0f;
                if (y != (float)p || p < 0)
                    return 0;
                for (k = 0; k < p; k++)
                    r *= x;
                out->c[i] = r;
            }
        }
        return 1;
    }
    if (heq(n->name, "clamp") && argc == 3) {
        nc = gv3_lang_hlsl_tyncomp(av[0].ty);
        *out = av[0];
        for (i = 0; i < nc; i++)
            out->c[i] = hmin(hmax(av[0].c[i], av[1].c[gv3_lang_hlsl_tyncomp(av[1].ty) == 1 ? 0 : i]),
                             av[2].c[gv3_lang_hlsl_tyncomp(av[2].ty) == 1 ? 0 : i]);
        return 1;
    }
    if (heq(n->name, "lerp") && argc == 3) {
        gv3hlsl_u32 na = gv3_lang_hlsl_tyncomp(av[0].ty);
        nc = na;
        out->ty = av[0].ty;
        for (i = 0; i < nc; i++)
            out->c[i] = av[0].c[i] + (av[1].c[i] - av[0].c[i]) * av[2].c[0];
        return 1;
    }
    return 0;
}

static int heval_expr(const Gv3HlslMod *mod, const Gv3HlslFn *fn, gv3hlsl_i32 id,
                      HVal *loc, gv3hlsl_u32 nloc, HVal *out, gv3hlsl_u32 depth)
{
    const Gv3HlslNode *n;
    HVal a, b;
    gv3hlsl_u32 i, idx, got;
    gv3hlsl_i32 arg;
    if (!fn || !out || id < 0 || (gv3hlsl_u32)id >= fn->count || depth > HEVAL_DEPTH)
        return 0;
    n = &fn->node[id];
    if (n->kind == HN_NUM) {
        *out = hval_scalar(n->num, n->ty ? n->ty : GV3_HLSL_TY_FLOAT);
        return 1;
    }
    if (n->kind == HN_VAR)
        return hfind_val(fn, loc, n->name, out);
    if (n->kind == HN_UN) {
        if (!heval_expr(mod, fn, n->a, loc, nloc, &a, depth + 1))
            return 0;
        *out = a;
        for (i = 0; i < gv3_lang_hlsl_tyncomp(a.ty); i++)
            out->c[i] = -a.c[i];
        return 1;
    }
    if (n->kind == HN_BIN) {
        if (!heval_expr(mod, fn, n->a, loc, nloc, &a, depth + 1) ||
            !heval_expr(mod, fn, n->b, loc, nloc, &b, depth + 1))
            return 0;
        *out = hbin_apply(n->op, a, b);
        return 1;
    }
    if (n->kind == HN_SWIZ) {
        if (!heval_expr(mod, fn, n->a, loc, nloc, &a, depth + 1))
            return 0;
        hval_zero(out);
        out->ty = n->ty;
        for (i = 0; n->name[i]; i++) {
            if (!hswiz_index(n->name[i], &idx))
                return 0;
            out->c[i] = a.c[idx];
        }
        return 1;
    }
    if (n->kind == HN_CTOR) {
        hval_zero(out);
        out->ty = n->ty;
        got = 0;
        arg = n->a;
        while (arg >= 0) {
            gv3hlsl_u32 nc, k;
            if (!heval_expr(mod, fn, arg, loc, nloc, &a, depth + 1))
                return 0;
            nc = gv3_lang_hlsl_tyncomp(a.ty);
            if (got == 0 && nc == 1 && gv3_lang_hlsl_tyncomp(n->ty) > 1 && fn->node[arg].c < 0) {
                for (k = 0; k < gv3_lang_hlsl_tyncomp(n->ty); k++)
                    out->c[k] = a.c[0];
                return 1;
            }
            for (k = 0; k < nc && got < 4; k++)
                out->c[got++] = a.c[k];
            arg = fn->node[arg].c;
        }
        return got == gv3_lang_hlsl_tyncomp(n->ty) || (n->ty == GV3_HLSL_TY_FLOAT && got == 1);
    }
    if (n->kind == HN_CALL)
        return heval_call(mod, fn, n, loc, nloc, out, depth);
    (void)nloc;
    return 0;
}

static int heval_fn(const Gv3HlslMod *mod, const Gv3HlslFn *fn, const HVal *args, gv3hlsl_u32 nargs,
                    HVal *out, gv3hlsl_u32 depth)
{
    HVal loc[GV3_HLSL_PARAM_MAX + GV3_HLSL_LOCAL_MAX];
    HVal tmp;
    gv3hlsl_u32 i, nloc;
    gv3hlsl_i32 cur;
    int returned = 0;
    if (!mod || !fn || !out || nargs != fn->nparam || depth > HEVAL_DEPTH)
        return 0;
    hz(loc, (gv3hlsl_u32)sizeof loc);
    nloc = fn->nparam + fn->nlocal;
    for (i = 0; i < fn->nparam; i++) {
        loc[i] = args[i];
        loc[i].ty = fn->ptype[i];
    }
    for (i = 0; i < fn->nlocal; i++)
        loc[fn->nparam + i].ty = fn->ltype[i];
    cur = fn->body;
    while (cur >= 0) {
        const Gv3HlslNode *n = &fn->node[cur];
        if (n->kind == HN_DECL) {
            if (n->a >= 0) {
                if (!heval_expr(mod, fn, n->a, loc, nloc, &tmp, 0))
                    return 0;
                tmp.ty = n->ty;
                if (!hset_val(fn, loc, n->name, tmp))
                    return 0;
            }
        } else if (n->kind == HN_ASSIGN) {
            if (!heval_expr(mod, fn, n->a, loc, nloc, &tmp, 0))
                return 0;
            if (!hset_val(fn, loc, n->name, tmp))
                return 0;
        } else if (n->kind == HN_RET) {
            if (!heval_expr(mod, fn, n->a, loc, nloc, out, 0))
                return 0;
            out->ty = fn->rty;
            returned = 1;
            break;
        } else
            return 0;
        cur = n->c;
    }
    return returned;
}

static int hload(const char *src, Gv3HlslMod *mod)
{
    s_err = 0;
    if (!src || !mod) {
        s_err = GV3_HLSL_ARGS;
        return 0;
    }
    if (!hlex(src) || !hparse_mod(mod) || !hcheck_mod(mod)) {
        if (!s_err)
            s_err = GV3_HLSL_PARSE;
        hz(mod, (gv3hlsl_u32)sizeof *mod);
        return 0;
    }
    return 1;
}

int gv3_lang_hlsl_parse(const char *src, Gv3HlslMod *mod)
{
    if (!mod)
        return GV3_HLSL_ARGS;
    if (!hload(src, mod))
        return s_err ? s_err : GV3_HLSL_PARSE;
    return GV3_HLSL_OK;
}

int gv3_lang_hlsl_emit(const Gv3HlslMod *mod, char *out, gv3hlsl_u32 cap)
{
    gv3hlsl_u32 n = 0, i;
    if (!out || !cap)
        return GV3_HLSL_ARGS;
    out[0] = 0;
    if (!mod || !mod->nfn)
        return GV3_HLSL_ARGS;
    for (i = 0; i < mod->nfn; i++) {
        if (i && !hput(out, cap, &n, "\n")) {
            out[0] = 0;
            return GV3_HLSL_CAPACITY;
        }
        if (!hemit_fn(&mod->fn[i], out, cap, &n)) {
            out[0] = 0;
            return GV3_HLSL_CAPACITY;
        }
    }
    return GV3_HLSL_OK;
}

int gv3_lang_hlsl_compile(const char *src, char *out, gv3hlsl_u32 cap)
{
    int rc;
    if (!out || !cap)
        return GV3_HLSL_ARGS;
    out[0] = 0;
    rc = gv3_lang_hlsl_parse(src, &s_work);
    if (rc != GV3_HLSL_OK)
        return rc;
    rc = gv3_lang_hlsl_emit(&s_work, out, cap);
    if (rc != GV3_HLSL_OK) {
        out[0] = 0;
        return rc;
    }
    return GV3_HLSL_OK;
}

int gv3_lang_hlsl_eval(const char *src, const float *args, gv3hlsl_u32 nargs, float *out)
{
    Gv3HlslFn *fn;
    HVal av[GV3_HLSL_PARAM_MAX], rv;
    gv3hlsl_u32 i, k, used = 0, nc;
    if (!out)
        return GV3_HLSL_ARGS;
    *out = 0.0f;
    if (!hload(src, &s_work) || s_work.nfn < 1)
        return s_err ? s_err : GV3_HLSL_PARSE;
    fn = &s_work.fn[0];
    for (i = 0; i < fn->nparam; i++) {
        nc = gv3_lang_hlsl_tyncomp(fn->ptype[i]);
        hval_zero(&av[i]);
        av[i].ty = fn->ptype[i];
        for (k = 0; k < nc; k++) {
            if (!args || used >= nargs)
                return GV3_HLSL_ARGS;
            av[i].c[k] = args[used++];
        }
    }
    if (used != nargs)
        return GV3_HLSL_ARGS;
    if (!heval_fn(&s_work, fn, av, fn->nparam, &rv, 0))
        return GV3_HLSL_TYPE;
    *out = rv.c[0];
    return GV3_HLSL_OK;
}

int gv3_lang_hlsl_fn_count(const Gv3HlslMod *mod, gv3hlsl_u32 *nfn)
{
    if (!mod || !nfn)
        return GV3_HLSL_ARGS;
    *nfn = mod->nfn;
    return GV3_HLSL_OK;
}

int gv3_lang_hlsl_fn_info(const Gv3HlslMod *mod, gv3hlsl_u32 index,
                          char *name, gv3hlsl_u32 ncap,
                          gv3hlsl_u32 *rty, gv3hlsl_u32 *nparam)
{
    if (!mod || index >= mod->nfn)
        return GV3_HLSL_ARGS;
    if (name && ncap)
        hcopy(name, ncap, mod->fn[index].fname);
    if (rty)
        *rty = mod->fn[index].rty;
    if (nparam)
        *nparam = mod->fn[index].nparam;
    return GV3_HLSL_OK;
}

int gv3_lang_hlsl_param_info(const Gv3HlslMod *mod, gv3hlsl_u32 findex, gv3hlsl_u32 pindex,
                             char *name, gv3hlsl_u32 ncap, gv3hlsl_u32 *ty)
{
    if (!mod || findex >= mod->nfn || pindex >= mod->fn[findex].nparam)
        return GV3_HLSL_ARGS;
    if (name && ncap)
        hcopy(name, ncap, mod->fn[findex].pname[pindex]);
    if (ty)
        *ty = mod->fn[findex].ptype[pindex];
    return GV3_HLSL_OK;
}
