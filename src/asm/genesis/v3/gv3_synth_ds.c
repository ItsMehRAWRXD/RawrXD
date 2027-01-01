/* Specification-driven C synthesis for arrays, collections, and small data
   structures. Kernel32 only, no CRT. */
#include "gv3_synth_ds.h"

#define DS_TOK_MAX 256
#define DS_SPEC_MAX 4096

enum {
    OP_NONE = 0,
    OP_FILL, OP_GET, OP_SET, OP_LEN, OP_SUM, OP_MIN, OP_MAX,
    OP_FIRST, OP_LAST, OP_COUNT, OP_CONTAINS, OP_REVERSE, OP_CLEAR, OP_CAP,
    OP_PUSH, OP_POP, OP_PEEK, OP_SIZE, OP_EMPTY,
    OP_GETX, OP_GETY, OP_SETX, OP_SETY, OP_SUMX, OP_SUMY, OP_DOT, OP_ADD
};

typedef struct {
    char text[GV3_DS_WORD];
    i64 num;
    u32 is_num;
} DsTok;

typedef struct {
    u32 kind;
    char name[GV3_DS_WORD];
} DsOp;

typedef struct {
    u32 kind, ty, cap, nops, init_set;
    i64 init;
    char name[GV3_DS_WORD];
    char name2[GV3_DS_WORD];
    DsOp op[GV3_DS_OP_MAX];
} DsProg;

typedef struct {
    const char *spec;
    DsTok tok[DS_TOK_MAX];
    u32 ntok;
    u32 used[DS_TOK_MAX];
} DsParse;

static void ds_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 ds_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static char ds_low(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

static int ds_eq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b && *a == *b) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static int ds_ieq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b && ds_low(*a) == ds_low(*b)) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static void ds_copy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return;
    if (!s) {
        d[0] = 0;
        return;
    }
    while (s[i] && i + 1u < cap) {
        d[i] = s[i];
        i++;
    }
    d[i] = 0;
}

static int ds_id0(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static int ds_id(char c)
{
    return ds_id0(c) || (c >= '0' && c <= '9');
}

static int ds_space(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' ||
           c == ',' || c == ';' || c == ':' || c == '(' || c == ')' ||
           c == '{' || c == '}' || c == '[' || c == ']';
}

static int ds_has_raw(const char *s, const char *needle)
{
    u32 i, j, n, m;
    if (!s || !needle)
        return 0;
    n = ds_len(s);
    m = ds_len(needle);
    if (!m || m > n)
        return 0;
    for (i = 0; i + m <= n; i++) {
        for (j = 0; j < m; j++) {
            if (ds_low(s[i + j]) != ds_low(needle[j]))
                break;
        }
        if (j == m)
            return 1;
    }
    return 0;
}

static int ds_i64_text(i64 v, char *out, u32 cap)
{
    char tmp[24];
    u32 n = 0, i;
    u64 u;
    int neg = 0;
    if (!out || cap < 2)
        return 0;
    if (v < 0) {
        neg = 1;
        if (v == (i64)(-9223372036854775807LL - 1LL))
            u = 9223372036854775808ULL;
        else
            u = (u64)(-v);
    } else {
        u = (u64)v;
    }
    do {
        tmp[n++] = (char)('0' + (u % 10ULL));
        u /= 10ULL;
    } while (u);
    if (neg)
        tmp[n++] = '-';
    if (n + 1u > cap)
        return 0;
    for (i = 0; i < n; i++)
        out[i] = tmp[n - 1u - i];
    out[n] = 0;
    return 1;
}

static int ds_parse_i64(const char *s, i64 *out)
{
    u32 i = 0;
    int neg = 0;
    u64 v = 0, d;
    if (!s || !s[0] || !out)
        return 0;
    if (s[0] == '-') {
        neg = 1;
        i = 1;
        if (!s[1])
            return 0;
    }
    while (s[i]) {
        if (s[i] < '0' || s[i] > '9')
            return 0;
        d = (u64)(s[i] - '0');
        if (v > 922337203685477580ULL)
            return 0;
        v = v * 10ULL + d;
        if (!neg && v > 9223372036854775807ULL)
            return 0;
        if (neg && v > 9223372036854775808ULL)
            return 0;
        i++;
    }
    if (neg) {
        if (v == 9223372036854775808ULL)
            *out = (i64)(-9223372036854775807LL - 1LL);
        else
            *out = -(i64)v;
    } else {
        *out = (i64)v;
    }
    return 1;
}

static int ds_tok_add(DsParse *p, const char *t, i64 num, u32 is_num)
{
    if (p->ntok >= DS_TOK_MAX)
        return 0;
    ds_copy(p->tok[p->ntok].text, GV3_DS_WORD, t);
    p->tok[p->ntok].num = num;
    p->tok[p->ntok].is_num = is_num;
    p->ntok++;
    return 1;
}

static int ds_tokenize(DsParse *p, const char *spec)
{
    u32 i = 0, k;
    char buf[GV3_DS_WORD];
    i64 v;
    p->ntok = 0;
    p->spec = spec;
    ds_zero(p->used, sizeof p->used);
    if (ds_len(spec) >= DS_SPEC_MAX)
        return 0;
    while (spec[i]) {
        while (spec[i] && ds_space(spec[i]))
            i++;
        if (!spec[i])
            break;
        if (spec[i] == '-' && spec[i + 1] >= '0' && spec[i + 1] <= '9') {
            k = 0;
            buf[k++] = spec[i++];
            while (spec[i] >= '0' && spec[i] <= '9' && k + 1u < GV3_DS_WORD)
                buf[k++] = spec[i++];
            buf[k] = 0;
            if (!ds_parse_i64(buf, &v) || !ds_tok_add(p, buf, v, 1))
                return 0;
            continue;
        }
        if (spec[i] >= '0' && spec[i] <= '9') {
            k = 0;
            while (spec[i] >= '0' && spec[i] <= '9' && k + 1u < GV3_DS_WORD)
                buf[k++] = spec[i++];
            buf[k] = 0;
            if (!ds_parse_i64(buf, &v) || !ds_tok_add(p, buf, v, 1))
                return 0;
            continue;
        }
        if (ds_id0(spec[i])) {
            k = 0;
            while (spec[i] && ds_id(spec[i]) && k + 1u < GV3_DS_WORD)
                buf[k++] = spec[i++];
            buf[k] = 0;
            if (!ds_tok_add(p, buf, 0, 0))
                return 0;
            continue;
        }
        buf[0] = spec[i++];
        buf[1] = 0;
        if (!ds_tok_add(p, buf, 0, 0))
            return 0;
    }
    return p->ntok > 0;
}

static int ds_reserved(const char *w)
{
    return ds_ieq(w, "auto") || ds_ieq(w, "break") || ds_ieq(w, "case") ||
           ds_ieq(w, "char") || ds_ieq(w, "const") || ds_ieq(w, "continue") ||
           ds_ieq(w, "default") || ds_ieq(w, "do") || ds_ieq(w, "double") ||
           ds_ieq(w, "else") || ds_ieq(w, "enum") || ds_ieq(w, "extern") ||
           ds_ieq(w, "float") || ds_ieq(w, "for") || ds_ieq(w, "goto") ||
           ds_ieq(w, "if") || ds_ieq(w, "inline") || ds_ieq(w, "int") ||
           ds_ieq(w, "long") || ds_ieq(w, "register") || ds_ieq(w, "restrict") ||
           ds_ieq(w, "return") || ds_ieq(w, "short") || ds_ieq(w, "signed") ||
           ds_ieq(w, "sizeof") || ds_ieq(w, "static") || ds_ieq(w, "struct") ||
           ds_ieq(w, "switch") || ds_ieq(w, "typedef") || ds_ieq(w, "union") ||
           ds_ieq(w, "unsigned") || ds_ieq(w, "void") || ds_ieq(w, "volatile") ||
           ds_ieq(w, "while") || ds_ieq(w, "class") || ds_ieq(w, "i64") ||
           ds_ieq(w, "u32");
}

static int ds_ident_ok(const char *w)
{
    u32 i, n;
    if (!w || !w[0] || !ds_id0(w[0]))
        return 0;
    n = ds_len(w);
    if (n >= GV3_DS_WORD)
        return 0;
    for (i = 1; i < n; i++) {
        if (!ds_id(w[i]))
            return 0;
    }
    return !ds_reserved(w);
}

static int ds_type_word(const char *w, u32 *ty)
{
    if (ds_ieq(w, "int") || ds_ieq(w, "integer") || ds_ieq(w, "ints") ||
        ds_ieq(w, "integers")) {
        *ty = GV3_DS_TY_INT;
        return 1;
    }
    if (ds_ieq(w, "i64")) {
        *ty = GV3_DS_TY_I64;
        return 1;
    }
    if (ds_ieq(w, "u32") || ds_ieq(w, "unsigned")) {
        *ty = GV3_DS_TY_U32;
        return 1;
    }
    if (ds_ieq(w, "long")) {
        *ty = GV3_DS_TY_LONG;
        return 1;
    }
    return 0;
}

static int ds_banned(const char *w)
{
    return ds_ieq(w, "python") || ds_ieq(w, "python3") || ds_ieq(w, "javascript") ||
           ds_ieq(w, "js") || ds_ieq(w, "java") || ds_ieq(w, "rust") ||
           ds_ieq(w, "ruby") || ds_ieq(w, "php") || ds_ieq(w, "typescript") ||
           ds_ieq(w, "csharp") || ds_ieq(w, "golang") || ds_ieq(w, "kotlin") ||
           ds_ieq(w, "swift") || ds_ieq(w, "lua") || ds_ieq(w, "haskell") ||
           ds_ieq(w, "cpp") || ds_ieq(w, "cxx") ||
           ds_ieq(w, "float") || ds_ieq(w, "double") || ds_ieq(w, "string") ||
           ds_ieq(w, "strings") || ds_ieq(w, "pointer") || ds_ieq(w, "pointers") ||
           ds_ieq(w, "malloc") || ds_ieq(w, "realloc") || ds_ieq(w, "free") ||
           ds_ieq(w, "heap") || ds_ieq(w, "dynamic") || ds_ieq(w, "resize") ||
           ds_ieq(w, "template") || ds_ieq(w, "class") || ds_ieq(w, "inherit") ||
           ds_ieq(w, "virtual") || ds_ieq(w, "new") || ds_ieq(w, "delete") ||
           ds_ieq(w, "vector") || ds_ieq(w, "map") || ds_ieq(w, "hash") ||
           ds_ieq(w, "hashmap") || ds_ieq(w, "tree") || ds_ieq(w, "linked") ||
           ds_ieq(w, "queue") || ds_ieq(w, "deque") || ds_ieq(w, "sort") ||
           ds_ieq(w, "thread") || ds_ieq(w, "socket") || ds_ieq(w, "file") ||
           ds_ieq(w, "shader") || ds_ieq(w, "window") || ds_ieq(w, "gui") ||
           ds_ieq(w, "masm") || ds_ieq(w, "asm") || ds_ieq(w, "assembly");
}

static int ds_noise(const char *w)
{
    return ds_ieq(w, "a") || ds_ieq(w, "an") || ds_ieq(w, "the") ||
           ds_ieq(w, "with") || ds_ieq(w, "please") || ds_ieq(w, "write") ||
           ds_ieq(w, "implement") || ds_ieq(w, "create") || ds_ieq(w, "make") ||
           ds_ieq(w, "generate") || ds_ieq(w, "emit") || ds_ieq(w, "of") ||
           ds_ieq(w, "type") || ds_ieq(w, "and") || ds_ieq(w, "that") ||
           ds_ieq(w, "which") || ds_ieq(w, "named") || ds_ieq(w, "called") ||
           ds_ieq(w, "name") || ds_ieq(w, "lang") || ds_ieq(w, "language") ||
           ds_ieq(w, "original") || ds_ieq(w, "compilable") || ds_ieq(w, "source") ||
           ds_ieq(w, "code") || ds_ieq(w, "function") || ds_ieq(w, "functions") ||
           ds_ieq(w, "op") || ds_ieq(w, "ops") || ds_ieq(w, "operation") ||
           ds_ieq(w, "operations") || ds_ieq(w, "takes") || ds_ieq(w, "taking") ||
           ds_ieq(w, "returns") || ds_ieq(w, "returning") || ds_ieq(w, "return") ||
           ds_ieq(w, "do") || ds_ieq(w, "elem") || ds_ieq(w, "element") ||
           ds_ieq(w, "elements") || ds_ieq(w, "fixed") || ds_ieq(w, "simple") ||
           ds_ieq(w, "small") || ds_ieq(w, "data") || ds_ieq(w, "structure") ||
           ds_ieq(w, "structures") || ds_ieq(w, "module") || ds_ieq(w, "using") ||
           ds_ieq(w, "via") || ds_ieq(w, "over") || ds_ieq(w, "on") ||
           ds_ieq(w, "at") || ds_ieq(w, "values") || ds_ieq(w, "value") ||
           ds_ieq(w, "has") || ds_ieq(w, "have") || ds_ieq(w, "having") ||
           ds_ieq(w, "containing") || ds_ieq(w, "contains") ||
           ds_ieq(w, "including") || ds_ieq(w, "to") || ds_ieq(w, "for") ||
           ds_ieq(w, "in") || ds_ieq(w, "from") || ds_ieq(w, "by") ||
           ds_ieq(w, "as") || ds_ieq(w, "is") || ds_ieq(w, "be") ||
           ds_ieq(w, "will") || ds_ieq(w, "should") || ds_ieq(w, "must") ||
           ds_ieq(w, "into") || ds_ieq(w, "onto") || ds_ieq(w, "its") ||
           ds_ieq(w, "their") || ds_ieq(w, "two") || ds_ieq(w, "both") ||
           ds_ieq(w, "each") || ds_ieq(w, "given") || ds_ieq(w, "provide") ||
           ds_ieq(w, "support") || ds_ieq(w, "supports") || ds_ieq(w, "c") ||
           ds_ieq(w, "arrays") || ds_ieq(w, "collections") || ds_ieq(w, "stacks") ||
           ds_ieq(w, "pairs") || ds_ieq(w, "param") ||
           ds_ieq(w, "params") || ds_ieq(w, "parameter") || ds_ieq(w, "parameters") ||
           ds_ieq(w, "argument") || ds_ieq(w, "arguments") || ds_ieq(w, "i") ||
           ds_ieq(w, "v") || ds_ieq(w, "n") || ds_ieq(w, "x") || ds_ieq(w, "y") ||
           ds_ieq(w, "fn");
}

static int ds_kind_word(const char *w, u32 *kind)
{
    if (ds_ieq(w, "array") || ds_ieq(w, "collection")) {
        *kind = GV3_DS_KIND_ARRAY;
        return 1;
    }
    if (ds_ieq(w, "stack")) {
        *kind = GV3_DS_KIND_STACK;
        return 1;
    }
    if (ds_ieq(w, "pair")) {
        *kind = GV3_DS_KIND_PAIR;
        return 1;
    }
    return 0;
}

static int ds_op_word(u32 kind, const char *w, u32 *op)
{
    if (kind == GV3_DS_KIND_ARRAY) {
        if (ds_ieq(w, "fill")) { *op = OP_FILL; return 1; }
        if (ds_ieq(w, "get") || ds_ieq(w, "read") || ds_ieq(w, "load") ||
            ds_ieq(w, "at")) { *op = OP_GET; return 1; }
        if (ds_ieq(w, "set") || ds_ieq(w, "put") || ds_ieq(w, "write") ||
            ds_ieq(w, "store")) { *op = OP_SET; return 1; }
        if (ds_ieq(w, "length") || ds_ieq(w, "len") || ds_ieq(w, "size")) {
            *op = OP_LEN; return 1;
        }
        if (ds_ieq(w, "sum") || ds_ieq(w, "total")) { *op = OP_SUM; return 1; }
        if (ds_ieq(w, "min") || ds_ieq(w, "minimum")) { *op = OP_MIN; return 1; }
        if (ds_ieq(w, "max") || ds_ieq(w, "maximum")) { *op = OP_MAX; return 1; }
        if (ds_ieq(w, "first")) { *op = OP_FIRST; return 1; }
        if (ds_ieq(w, "last")) { *op = OP_LAST; return 1; }
        if (ds_ieq(w, "count")) { *op = OP_COUNT; return 1; }
        if (ds_ieq(w, "contains")) { *op = OP_CONTAINS; return 1; }
        if (ds_ieq(w, "reverse")) { *op = OP_REVERSE; return 1; }
        if (ds_ieq(w, "clear")) { *op = OP_CLEAR; return 1; }
        if (ds_ieq(w, "capacity") || ds_ieq(w, "cap")) { *op = OP_CAP; return 1; }
        return 0;
    }
    if (kind == GV3_DS_KIND_STACK) {
        if (ds_ieq(w, "push")) { *op = OP_PUSH; return 1; }
        if (ds_ieq(w, "pop")) { *op = OP_POP; return 1; }
        if (ds_ieq(w, "peek") || ds_ieq(w, "top")) { *op = OP_PEEK; return 1; }
        if (ds_ieq(w, "size") || ds_ieq(w, "length") || ds_ieq(w, "len")) {
            *op = OP_SIZE; return 1;
        }
        if (ds_ieq(w, "empty")) { *op = OP_EMPTY; return 1; }
        if (ds_ieq(w, "clear")) { *op = OP_CLEAR; return 1; }
        if (ds_ieq(w, "capacity") || ds_ieq(w, "cap")) { *op = OP_CAP; return 1; }
        return 0;
    }
    if (kind == GV3_DS_KIND_PAIR) {
        if (ds_ieq(w, "getx") || ds_ieq(w, "get")) { *op = OP_GETX; return 1; }
        if (ds_ieq(w, "gety")) { *op = OP_GETY; return 1; }
        if (ds_ieq(w, "setx") || ds_ieq(w, "set")) { *op = OP_SETX; return 1; }
        if (ds_ieq(w, "sety")) { *op = OP_SETY; return 1; }
        if (ds_ieq(w, "length") || ds_ieq(w, "len") || ds_ieq(w, "size")) {
            *op = OP_LEN; return 1;
        }
        if (ds_ieq(w, "sumx") || ds_ieq(w, "sum")) { *op = OP_SUMX; return 1; }
        if (ds_ieq(w, "sumy")) { *op = OP_SUMY; return 1; }
        if (ds_ieq(w, "dot")) { *op = OP_DOT; return 1; }
        if (ds_ieq(w, "add")) { *op = OP_ADD; return 1; }
        if (ds_ieq(w, "capacity") || ds_ieq(w, "cap")) { *op = OP_CAP; return 1; }
        return 0;
    }
    return 0;
}

static int ds_default_fn(const DsProg *g, u32 op, char *out, u32 cap)
{
    char buf[GV3_DS_WORD];
    u32 n, i;
    const char *suf = 0;
    if (op == OP_FILL) suf = "fill";
    else if (op == OP_GET) suf = "get";
    else if (op == OP_SET) suf = "set";
    else if (op == OP_LEN) suf = "length";
    else if (op == OP_SUM) suf = "sum";
    else if (op == OP_MIN) suf = "min";
    else if (op == OP_MAX) suf = "max";
    else if (op == OP_FIRST) suf = "first";
    else if (op == OP_LAST) suf = "last";
    else if (op == OP_COUNT) suf = "count";
    else if (op == OP_CONTAINS) suf = "contains";
    else if (op == OP_REVERSE) suf = "reverse";
    else if (op == OP_CLEAR) suf = "clear";
    else if (op == OP_CAP) suf = "capacity";
    else if (op == OP_PUSH) suf = "push";
    else if (op == OP_POP) suf = "pop";
    else if (op == OP_PEEK) suf = "peek";
    else if (op == OP_SIZE) suf = "size";
    else if (op == OP_EMPTY) suf = "empty";
    else if (op == OP_GETX) suf = "getx";
    else if (op == OP_GETY) suf = "gety";
    else if (op == OP_SETX) suf = "setx";
    else if (op == OP_SETY) suf = "sety";
    else if (op == OP_SUMX) suf = "sumx";
    else if (op == OP_SUMY) suf = "sumy";
    else if (op == OP_DOT) suf = "dot";
    else if (op == OP_ADD) suf = "add";
    else
        return 0;
    n = ds_len(g->name);
    if (n + 1u + ds_len(suf) + 1u > cap)
        return 0;
    for (i = 0; i < n; i++)
        buf[i] = g->name[i];
    buf[n++] = '_';
    i = 0;
    while (suf[i]) {
        buf[n++] = suf[i++];
    }
    buf[n] = 0;
    ds_copy(out, cap, buf);
    return ds_ident_ok(out);
}

static int ds_name_taken(const DsProg *g, const char *name)
{
    u32 i;
    if (ds_eq(g->name, name) || (g->name2[0] && ds_eq(g->name2, name)))
        return 1;
    for (i = 0; i < g->nops; i++) {
        if (ds_eq(g->op[i].name, name))
            return 1;
    }
    return 0;
}

static int ds_add_op(DsProg *g, u32 op, const char *fname)
{
    char tmp[GV3_DS_WORD];
    if (g->nops >= GV3_DS_OP_MAX)
        return SEM_CAPACITY;
    if (!fname || !fname[0]) {
        if (!ds_default_fn(g, op, tmp, GV3_DS_WORD))
            return SEM_INVALID;
        fname = tmp;
    }
    if (!ds_ident_ok(fname))
        return SEM_INVALID;
    if (ds_name_taken(g, fname))
        return SEM_CONFLICT;
    g->op[g->nops].kind = op;
    ds_copy(g->op[g->nops].name, GV3_DS_WORD, fname);
    g->nops++;
    return SEM_OK;
}

static int ds_mark_word(DsParse *p, const char *w)
{
    u32 i;
    int hit = 0;
    for (i = 0; i < p->ntok; i++) {
        if (!p->used[i] && !p->tok[i].is_num && ds_ieq(p->tok[i].text, w)) {
            p->used[i] = 1;
            hit = 1;
        }
    }
    return hit;
}

static int ds_next_unused(const DsParse *p, u32 from)
{
    u32 i;
    for (i = from; i < p->ntok; i++) {
        if (!p->used[i])
            return (int)i;
    }
    return -1;
}

static int ds_find_unused(const DsParse *p, const char *w)
{
    u32 i;
    for (i = 0; i < p->ntok; i++) {
        if (!p->used[i] && !p->tok[i].is_num && ds_ieq(p->tok[i].text, w))
            return (int)i;
    }
    return -1;
}

static int ds_parse_prog(DsParse *p, DsProg *g)
{
    u32 i, j, knd, ty, op;
    int idx, nidx, rc;
    i64 num;
    int saw_lang = 0;
    int saw_kind = 0;

    ds_zero(g, sizeof *g);
    g->ty = GV3_DS_TY_INT;

    if (ds_has_raw(p->spec, "c++") || ds_has_raw(p->spec, "cpp"))
        return SEM_UNKNOWN;

    for (i = 0; i < p->ntok; i++) {
        if (!p->tok[i].is_num && ds_banned(p->tok[i].text))
            return SEM_UNKNOWN;
    }

    for (i = 0; i < p->ntok; i++) {
        if (p->tok[i].is_num)
            continue;
        if (ds_ieq(p->tok[i].text, "lang") || ds_ieq(p->tok[i].text, "language")) {
            p->used[i] = 1;
            nidx = ds_next_unused(p, i + 1u);
            if (nidx < 0 || p->tok[nidx].is_num)
                return SEM_INVALID;
            if (!ds_ieq(p->tok[nidx].text, "c"))
                return SEM_UNKNOWN;
            p->used[nidx] = 1;
            saw_lang = 1;
        }
    }
    if (!saw_lang) {
        idx = ds_find_unused(p, "c");
        if (idx >= 0) {
            p->used[idx] = 1;
            saw_lang = 1;
        }
    }
    (void)saw_lang;

    for (i = 0; i < p->ntok; i++) {
        if (p->used[i] || p->tok[i].is_num)
            continue;
        if (ds_kind_word(p->tok[i].text, &knd)) {
            if (saw_kind && g->kind != knd)
                return SEM_CONFLICT;
            g->kind = knd;
            saw_kind = 1;
            p->used[i] = 1;
        }
    }
    if (!saw_kind)
        return SEM_INVALID;

    idx = ds_find_unused(p, "named");
    if (idx < 0)
        idx = ds_find_unused(p, "called");
    if (idx < 0)
        idx = ds_find_unused(p, "name");
    if (idx >= 0) {
        p->used[idx] = 1;
        nidx = ds_next_unused(p, (u32)idx + 1u);
        while (nidx >= 0 && (p->tok[nidx].is_num || ds_noise(p->tok[nidx].text) ||
                             ds_type_word(p->tok[nidx].text, &ty))) {
            if (!p->tok[nidx].is_num && ds_type_word(p->tok[nidx].text, &ty))
                break;
            if (!p->tok[nidx].is_num && (ds_ieq(p->tok[nidx].text, "named") ||
                                         ds_ieq(p->tok[nidx].text, "called")))
                p->used[nidx] = 1;
            nidx = ds_next_unused(p, (u32)nidx + 1u);
        }
        if (nidx < 0 || p->tok[nidx].is_num || !ds_ident_ok(p->tok[nidx].text))
            return SEM_INVALID;
        ds_copy(g->name, GV3_DS_WORD, p->tok[nidx].text);
        p->used[nidx] = 1;
        if (g->kind == GV3_DS_KIND_PAIR) {
            nidx = ds_next_unused(p, (u32)nidx + 1u);
            while (nidx >= 0 && !p->tok[nidx].is_num &&
                   (ds_noise(p->tok[nidx].text) || ds_ieq(p->tok[nidx].text, "and"))) {
                p->used[nidx] = 1;
                nidx = ds_next_unused(p, (u32)nidx + 1u);
            }
            if (nidx < 0 || p->tok[nidx].is_num || !ds_ident_ok(p->tok[nidx].text))
                return SEM_INVALID;
            ds_copy(g->name2, GV3_DS_WORD, p->tok[nidx].text);
            p->used[nidx] = 1;
        }
    } else {
        for (i = 0; i < p->ntok && !g->name[0]; i++) {
            if (p->used[i] || p->tok[i].is_num)
                continue;
            if (ds_noise(p->tok[i].text) || ds_type_word(p->tok[i].text, &ty) ||
                ds_kind_word(p->tok[i].text, &knd) ||
                ds_op_word(g->kind, p->tok[i].text, &op) ||
                ds_ieq(p->tok[i].text, "cap") || ds_ieq(p->tok[i].text, "capacity") ||
                ds_ieq(p->tok[i].text, "init") || ds_ieq(p->tok[i].text, "fn"))
                continue;
            if (!ds_ident_ok(p->tok[i].text))
                return SEM_INVALID;
            ds_copy(g->name, GV3_DS_WORD, p->tok[i].text);
            p->used[i] = 1;
        }
        if (!g->name[0])
            return SEM_INVALID;
        if (g->kind == GV3_DS_KIND_PAIR) {
            for (i = 0; i < p->ntok && !g->name2[0]; i++) {
                if (p->used[i] || p->tok[i].is_num)
                    continue;
                if (ds_noise(p->tok[i].text) || ds_type_word(p->tok[i].text, &ty) ||
                    ds_kind_word(p->tok[i].text, &knd) ||
                    ds_op_word(g->kind, p->tok[i].text, &op) ||
                    ds_ieq(p->tok[i].text, "cap") ||
                    ds_ieq(p->tok[i].text, "capacity") ||
                    ds_ieq(p->tok[i].text, "init") || ds_ieq(p->tok[i].text, "fn"))
                    continue;
                if (!ds_ident_ok(p->tok[i].text))
                    return SEM_INVALID;
                ds_copy(g->name2, GV3_DS_WORD, p->tok[i].text);
                p->used[i] = 1;
            }
            if (!g->name2[0] || ds_eq(g->name, g->name2))
                return SEM_INVALID;
        }
    }

    idx = ds_find_unused(p, "cap");
    if (idx < 0)
        idx = ds_find_unused(p, "capacity");
    if (idx >= 0) {
        p->used[idx] = 1;
        nidx = ds_next_unused(p, (u32)idx + 1u);
        if (nidx < 0 || !p->tok[nidx].is_num)
            return SEM_INVALID;
        num = p->tok[nidx].num;
        if (num < 1 || num > GV3_DS_CAP_MAX)
            return SEM_INVALID;
        g->cap = (u32)num;
        p->used[nidx] = 1;
    } else {
        idx = ds_find_unused(p, "of");
        if (idx >= 0) {
            nidx = ds_next_unused(p, (u32)idx + 1u);
            if (nidx >= 0 && p->tok[nidx].is_num) {
                num = p->tok[nidx].num;
                if (num < 1 || num > GV3_DS_CAP_MAX)
                    return SEM_INVALID;
                g->cap = (u32)num;
                p->used[idx] = 1;
                p->used[nidx] = 1;
            }
        }
    }
    if (!g->cap) {
        for (i = 0; i < p->ntok; i++) {
            if (p->used[i] || !p->tok[i].is_num)
                continue;
            num = p->tok[i].num;
            if (num < 1 || num > GV3_DS_CAP_MAX)
                return SEM_INVALID;
            g->cap = (u32)num;
            p->used[i] = 1;
            break;
        }
    }
    if (!g->cap)
        return SEM_INVALID;

    for (i = 0; i < p->ntok; i++) {
        if (p->used[i] || p->tok[i].is_num)
            continue;
        if (ds_type_word(p->tok[i].text, &ty)) {
            g->ty = ty;
            p->used[i] = 1;
        }
    }

    idx = ds_find_unused(p, "init");
    if (idx >= 0) {
        p->used[idx] = 1;
        nidx = ds_next_unused(p, (u32)idx + 1u);
        if (nidx < 0 || !p->tok[nidx].is_num)
            return SEM_INVALID;
        g->init = p->tok[nidx].num;
        g->init_set = 1;
        p->used[nidx] = 1;
    }

    for (i = 0; i < p->ntok; i++) {
        char fname[GV3_DS_WORD];
        if (p->used[i] || p->tok[i].is_num)
            continue;
        if (!ds_ieq(p->tok[i].text, "fn") && !ds_ieq(p->tok[i].text, "function"))
            continue;
        p->used[i] = 1;
        nidx = ds_next_unused(p, i + 1u);
        if (nidx < 0 || p->tok[nidx].is_num || !ds_ident_ok(p->tok[nidx].text))
            return SEM_INVALID;
        ds_copy(fname, GV3_DS_WORD, p->tok[nidx].text);
        p->used[nidx] = 1;
        op = OP_NONE;
        if (ds_op_word(g->kind, fname, &op)) {
            rc = ds_add_op(g, op, fname);
            if (rc != SEM_OK)
                return rc;
        } else {
            j = (u32)nidx + 1u;
            nidx = ds_next_unused(p, j);
            if (nidx < 0 || p->tok[nidx].is_num ||
                !ds_op_word(g->kind, p->tok[nidx].text, &op))
                return SEM_INVALID;
            p->used[nidx] = 1;
            rc = ds_add_op(g, op, fname);
            if (rc != SEM_OK)
                return rc;
        }
        nidx = ds_next_unused(p, (u32)nidx + 1u);
        while (nidx >= 0 && !p->tok[nidx].is_num &&
               (ds_noise(p->tok[nidx].text) || ds_type_word(p->tok[nidx].text, &ty) ||
                ds_ieq(p->tok[nidx].text, "takes") ||
                ds_ieq(p->tok[nidx].text, "returns"))) {
            p->used[nidx] = 1;
            nidx = ds_next_unused(p, (u32)nidx + 1u);
            if (nidx >= 0 && !p->tok[nidx].is_num && ds_ident_ok(p->tok[nidx].text) &&
                !ds_op_word(g->kind, p->tok[nidx].text, &op) &&
                !ds_ieq(p->tok[nidx].text, "fn") &&
                !ds_noise(p->tok[nidx].text) &&
                !ds_type_word(p->tok[nidx].text, &ty)) {
                p->used[nidx] = 1;
                nidx = ds_next_unused(p, (u32)nidx + 1u);
            }
        }
    }

    if (g->kind == GV3_DS_KIND_ARRAY) {
        int saw_index = 0;
        for (i = 0; i < p->ntok; i++) {
            if (p->used[i] || p->tok[i].is_num)
                continue;
            if (ds_ieq(p->tok[i].text, "index") || ds_ieq(p->tok[i].text, "indexed") ||
                ds_ieq(p->tok[i].text, "access")) {
                p->used[i] = 1;
                saw_index = 1;
            }
        }
        if (saw_index) {
            int has_get = 0, has_set = 0;
            for (i = 0; i < g->nops; i++) {
                if (g->op[i].kind == OP_GET)
                    has_get = 1;
                if (g->op[i].kind == OP_SET)
                    has_set = 1;
            }
            if (!has_get) {
                rc = ds_add_op(g, OP_GET, 0);
                if (rc != SEM_OK)
                    return rc;
            }
            if (!has_set) {
                rc = ds_add_op(g, OP_SET, 0);
                if (rc != SEM_OK)
                    return rc;
            }
        }
    }

    for (i = 0; i < p->ntok; i++) {
        int already = 0;
        if (p->used[i] || p->tok[i].is_num)
            continue;
        if (!ds_op_word(g->kind, p->tok[i].text, &op))
            continue;
        for (j = 0; j < g->nops; j++) {
            if (g->op[j].kind == op)
                already = 1;
        }
        p->used[i] = 1;
        if (already)
            continue;
        rc = ds_add_op(g, op, 0);
        if (rc != SEM_OK)
            return rc;
    }

    for (i = 0; i < p->ntok; i++) {
        if (p->used[i])
            continue;
        if (p->tok[i].is_num)
            return SEM_INVALID;
        if (ds_noise(p->tok[i].text) || ds_type_word(p->tok[i].text, &ty)) {
            p->used[i] = 1;
            continue;
        }
        if (p->tok[i].text[0] && !ds_id0(p->tok[i].text[0]) &&
            !p->tok[i].is_num)
            return SEM_INVALID;
        return SEM_UNKNOWN;
    }

    if (!g->nops)
        return SEM_INVALID;
    return SEM_OK;
}

static const char *ds_ty_c(u32 ty)
{
    if (ty == GV3_DS_TY_I64)
        return "long long";
    if (ty == GV3_DS_TY_U32)
        return "unsigned int";
    if (ty == GV3_DS_TY_LONG)
        return "long";
    return "int";
}

static int ds_put(char *out, u32 cap, u32 *n, const char *s)
{
    u32 i = 0;
    if (!out || !n || !s)
        return 0;
    while (s[i]) {
        if (*n + 1u >= cap)
            return 0;
        out[(*n)++] = s[i++];
    }
    out[*n] = 0;
    return 1;
}

static int ds_put_i64(char *out, u32 cap, u32 *n, i64 v)
{
    char t[24];
    if (!ds_i64_text(v, t, sizeof t))
        return 0;
    return ds_put(out, cap, n, t);
}

static int ds_put_u32(char *out, u32 cap, u32 *n, u32 v)
{
    return ds_put_i64(out, cap, n, (i64)v);
}

static int ds_emit_array_storage(const DsProg *g, char *out, u32 cap, u32 *n)
{
    u32 i;
    i64 fill = g->init_set ? g->init : 0;
    if (!ds_put(out, cap, n, "enum { ") ||
        !ds_put(out, cap, n, g->name) ||
        !ds_put(out, cap, n, "_CAP = ") ||
        !ds_put_u32(out, cap, n, g->cap) ||
        !ds_put(out, cap, n, " };\n\nstatic ") ||
        !ds_put(out, cap, n, ds_ty_c(g->ty)) ||
        !ds_put(out, cap, n, " ") ||
        !ds_put(out, cap, n, g->name) ||
        !ds_put(out, cap, n, "_data[") ||
        !ds_put_u32(out, cap, n, g->cap) ||
        !ds_put(out, cap, n, "] = {"))
        return 0;
    if (!g->init_set || fill == 0) {
        if (!ds_put(out, cap, n, "0"))
            return 0;
    } else {
        for (i = 0; i < g->cap; i++) {
            if (i && !ds_put(out, cap, n, ", "))
                return 0;
            if (!ds_put_i64(out, cap, n, fill))
                return 0;
        }
    }
    return ds_put(out, cap, n, "};\n\n");
}

static int ds_emit_pair_storage(const DsProg *g, char *out, u32 cap, u32 *n)
{
    if (!ds_put(out, cap, n, "enum { ") ||
        !ds_put(out, cap, n, g->name) ||
        !ds_put(out, cap, n, "_CAP = ") ||
        !ds_put_u32(out, cap, n, g->cap) ||
        !ds_put(out, cap, n, " };\n\nstatic ") ||
        !ds_put(out, cap, n, ds_ty_c(g->ty)) ||
        !ds_put(out, cap, n, " ") ||
        !ds_put(out, cap, n, g->name) ||
        !ds_put(out, cap, n, "_data[") ||
        !ds_put_u32(out, cap, n, g->cap) ||
        !ds_put(out, cap, n, "] = {0};\nstatic ") ||
        !ds_put(out, cap, n, ds_ty_c(g->ty)) ||
        !ds_put(out, cap, n, " ") ||
        !ds_put(out, cap, n, g->name2) ||
        !ds_put(out, cap, n, "_data[") ||
        !ds_put_u32(out, cap, n, g->cap) ||
        !ds_put(out, cap, n, "] = {0};\n\n"))
        return 0;
    return 1;
}

static int ds_emit_stack_storage(const DsProg *g, char *out, u32 cap, u32 *n)
{
    if (!ds_put(out, cap, n, "enum { ") ||
        !ds_put(out, cap, n, g->name) ||
        !ds_put(out, cap, n, "_CAP = ") ||
        !ds_put_u32(out, cap, n, g->cap) ||
        !ds_put(out, cap, n, " };\n\nstatic ") ||
        !ds_put(out, cap, n, ds_ty_c(g->ty)) ||
        !ds_put(out, cap, n, " ") ||
        !ds_put(out, cap, n, g->name) ||
        !ds_put(out, cap, n, "_data[") ||
        !ds_put_u32(out, cap, n, g->cap) ||
        !ds_put(out, cap, n, "] = {0};\nstatic int ") ||
        !ds_put(out, cap, n, g->name) ||
        !ds_put(out, cap, n, "_n = 0;\n\n"))
        return 0;
    return 1;
}

static int ds_emit_one(const DsProg *g, const DsOp *o, char *out, u32 cap, u32 *n)
{
    const char *ty = ds_ty_c(g->ty);
    const char *nm = g->name;
    u32 op = o->kind;

    if (op == OP_FILL) {
        return ds_put(out, cap, n, "int ") &&
               ds_put(out, cap, n, o->name) &&
               ds_put(out, cap, n, "(") &&
               ds_put(out, cap, n, ty) &&
               ds_put(out, cap, n, " v)\n{\n    int i;\n    for (i = 0; i < ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_CAP; i++)\n        ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_data[i] = v;\n    return ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_CAP;\n}\n\n");
    }
    if (op == OP_GET) {
        return ds_put(out, cap, n, ty) &&
               ds_put(out, cap, n, " ") &&
               ds_put(out, cap, n, o->name) &&
               ds_put(out, cap, n, "(int i)\n{\n    if (i < 0 || i >= ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_CAP)\n        return 0;\n    return ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_data[i];\n}\n\n");
    }
    if (op == OP_SET) {
        return ds_put(out, cap, n, "int ") &&
               ds_put(out, cap, n, o->name) &&
               ds_put(out, cap, n, "(int i, ") &&
               ds_put(out, cap, n, ty) &&
               ds_put(out, cap, n, " v)\n{\n    if (i < 0 || i >= ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_CAP)\n        return 0;\n    ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_data[i] = v;\n    return 1;\n}\n\n");
    }
    if (op == OP_LEN || op == OP_CAP) {
        return ds_put(out, cap, n, "int ") &&
               ds_put(out, cap, n, o->name) &&
               ds_put(out, cap, n, "(void)\n{\n    return ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_CAP;\n}\n\n");
    }
    if (op == OP_SUM) {
        return ds_put(out, cap, n, ty) &&
               ds_put(out, cap, n, " ") &&
               ds_put(out, cap, n, o->name) &&
               ds_put(out, cap, n, "(void)\n{\n    int i;\n    ") &&
               ds_put(out, cap, n, ty) &&
               ds_put(out, cap, n, " acc;\n    acc = 0;\n    for (i = 0; i < ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_CAP; i++)\n        acc = acc + ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_data[i];\n    return acc;\n}\n\n");
    }
    if (op == OP_MIN) {
        return ds_put(out, cap, n, ty) &&
               ds_put(out, cap, n, " ") &&
               ds_put(out, cap, n, o->name) &&
               ds_put(out, cap, n, "(void)\n{\n    int i;\n    ") &&
               ds_put(out, cap, n, ty) &&
               ds_put(out, cap, n, " m;\n    m = ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_data[0];\n    for (i = 1; i < ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_CAP; i++) {\n        if (") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_data[i] < m)\n            m = ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_data[i];\n    }\n    return m;\n}\n\n");
    }
    if (op == OP_MAX) {
        return ds_put(out, cap, n, ty) &&
               ds_put(out, cap, n, " ") &&
               ds_put(out, cap, n, o->name) &&
               ds_put(out, cap, n, "(void)\n{\n    int i;\n    ") &&
               ds_put(out, cap, n, ty) &&
               ds_put(out, cap, n, " m;\n    m = ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_data[0];\n    for (i = 1; i < ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_CAP; i++) {\n        if (") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_data[i] > m)\n            m = ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_data[i];\n    }\n    return m;\n}\n\n");
    }
    if (op == OP_FIRST) {
        return ds_put(out, cap, n, ty) &&
               ds_put(out, cap, n, " ") &&
               ds_put(out, cap, n, o->name) &&
               ds_put(out, cap, n, "(void)\n{\n    return ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_data[0];\n}\n\n");
    }
    if (op == OP_LAST) {
        return ds_put(out, cap, n, ty) &&
               ds_put(out, cap, n, " ") &&
               ds_put(out, cap, n, o->name) &&
               ds_put(out, cap, n, "(void)\n{\n    return ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_data[") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_CAP - 1];\n}\n\n");
    }
    if (op == OP_COUNT) {
        return ds_put(out, cap, n, "int ") &&
               ds_put(out, cap, n, o->name) &&
               ds_put(out, cap, n, "(") &&
               ds_put(out, cap, n, ty) &&
               ds_put(out, cap, n, " v)\n{\n    int i;\n    int c;\n    c = 0;\n    for (i = 0; i < ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_CAP; i++) {\n        if (") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_data[i] == v)\n            c = c + 1;\n    }\n    return c;\n}\n\n");
    }
    if (op == OP_CONTAINS) {
        return ds_put(out, cap, n, "int ") &&
               ds_put(out, cap, n, o->name) &&
               ds_put(out, cap, n, "(") &&
               ds_put(out, cap, n, ty) &&
               ds_put(out, cap, n, " v)\n{\n    int i;\n    for (i = 0; i < ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_CAP; i++) {\n        if (") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_data[i] == v)\n            return 1;\n    }\n    return 0;\n}\n\n");
    }
    if (op == OP_REVERSE) {
        return ds_put(out, cap, n, "int ") &&
               ds_put(out, cap, n, o->name) &&
               ds_put(out, cap, n, "(void)\n{\n    int i;\n    int j;\n    ") &&
               ds_put(out, cap, n, ty) &&
               ds_put(out, cap, n, " t;\n    i = 0;\n    j = ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_CAP - 1;\n    while (i < j) {\n        t = ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_data[i];\n        ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_data[i] = ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_data[j];\n        ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_data[j] = t;\n        i = i + 1;\n        j = j - 1;\n    }\n    return ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_CAP;\n}\n\n");
    }
    if (op == OP_CLEAR && g->kind == GV3_DS_KIND_ARRAY) {
        return ds_put(out, cap, n, "int ") &&
               ds_put(out, cap, n, o->name) &&
               ds_put(out, cap, n, "(void)\n{\n    int i;\n    for (i = 0; i < ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_CAP; i++)\n        ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_data[i] = 0;\n    return ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_CAP;\n}\n\n");
    }
    if (op == OP_PUSH) {
        return ds_put(out, cap, n, "int ") &&
               ds_put(out, cap, n, o->name) &&
               ds_put(out, cap, n, "(") &&
               ds_put(out, cap, n, ty) &&
               ds_put(out, cap, n, " v)\n{\n    if (") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_n >= ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_CAP)\n        return 0;\n    ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_data[") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_n] = v;\n    ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_n = ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_n + 1;\n    return 1;\n}\n\n");
    }
    if (op == OP_POP) {
        return ds_put(out, cap, n, ty) &&
               ds_put(out, cap, n, " ") &&
               ds_put(out, cap, n, o->name) &&
               ds_put(out, cap, n, "(void)\n{\n    ") &&
               ds_put(out, cap, n, ty) &&
               ds_put(out, cap, n, " v;\n    if (") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_n <= 0)\n        return 0;\n    ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_n = ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_n - 1;\n    v = ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_data[") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_n];\n    return v;\n}\n\n");
    }
    if (op == OP_PEEK) {
        return ds_put(out, cap, n, ty) &&
               ds_put(out, cap, n, " ") &&
               ds_put(out, cap, n, o->name) &&
               ds_put(out, cap, n, "(void)\n{\n    if (") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_n <= 0)\n        return 0;\n    return ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_data[") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_n - 1];\n}\n\n");
    }
    if (op == OP_SIZE) {
        return ds_put(out, cap, n, "int ") &&
               ds_put(out, cap, n, o->name) &&
               ds_put(out, cap, n, "(void)\n{\n    return ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_n;\n}\n\n");
    }
    if (op == OP_EMPTY) {
        return ds_put(out, cap, n, "int ") &&
               ds_put(out, cap, n, o->name) &&
               ds_put(out, cap, n, "(void)\n{\n    return ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_n == 0;\n}\n\n");
    }
    if (op == OP_CLEAR && g->kind == GV3_DS_KIND_STACK) {
        return ds_put(out, cap, n, "int ") &&
               ds_put(out, cap, n, o->name) &&
               ds_put(out, cap, n, "(void)\n{\n    ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_n = 0;\n    return 1;\n}\n\n");
    }
    if (op == OP_GETX || op == OP_GETY) {
        const char *an = (op == OP_GETX) ? g->name : g->name2;
        return ds_put(out, cap, n, ty) &&
               ds_put(out, cap, n, " ") &&
               ds_put(out, cap, n, o->name) &&
               ds_put(out, cap, n, "(int i)\n{\n    if (i < 0 || i >= ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_CAP)\n        return 0;\n    return ") &&
               ds_put(out, cap, n, an) &&
               ds_put(out, cap, n, "_data[i];\n}\n\n");
    }
    if (op == OP_SETX || op == OP_SETY) {
        const char *an = (op == OP_SETX) ? g->name : g->name2;
        return ds_put(out, cap, n, "int ") &&
               ds_put(out, cap, n, o->name) &&
               ds_put(out, cap, n, "(int i, ") &&
               ds_put(out, cap, n, ty) &&
               ds_put(out, cap, n, " v)\n{\n    if (i < 0 || i >= ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_CAP)\n        return 0;\n    ") &&
               ds_put(out, cap, n, an) &&
               ds_put(out, cap, n, "_data[i] = v;\n    return 1;\n}\n\n");
    }
    if (op == OP_SUMX || op == OP_SUMY) {
        const char *an = (op == OP_SUMX) ? g->name : g->name2;
        return ds_put(out, cap, n, ty) &&
               ds_put(out, cap, n, " ") &&
               ds_put(out, cap, n, o->name) &&
               ds_put(out, cap, n, "(void)\n{\n    int i;\n    ") &&
               ds_put(out, cap, n, ty) &&
               ds_put(out, cap, n, " acc;\n    acc = 0;\n    for (i = 0; i < ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_CAP; i++)\n        acc = acc + ") &&
               ds_put(out, cap, n, an) &&
               ds_put(out, cap, n, "_data[i];\n    return acc;\n}\n\n");
    }
    if (op == OP_DOT) {
        return ds_put(out, cap, n, ty) &&
               ds_put(out, cap, n, " ") &&
               ds_put(out, cap, n, o->name) &&
               ds_put(out, cap, n, "(void)\n{\n    int i;\n    ") &&
               ds_put(out, cap, n, ty) &&
               ds_put(out, cap, n, " acc;\n    acc = 0;\n    for (i = 0; i < ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_CAP; i++)\n        acc = acc + ") &&
               ds_put(out, cap, n, g->name) &&
               ds_put(out, cap, n, "_data[i] * ") &&
               ds_put(out, cap, n, g->name2) &&
               ds_put(out, cap, n, "_data[i];\n    return acc;\n}\n\n");
    }
    if (op == OP_ADD) {
        return ds_put(out, cap, n, "int ") &&
               ds_put(out, cap, n, o->name) &&
               ds_put(out, cap, n, "(void)\n{\n    int i;\n    for (i = 0; i < ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_CAP; i++)\n        ") &&
               ds_put(out, cap, n, g->name) &&
               ds_put(out, cap, n, "_data[i] = ") &&
               ds_put(out, cap, n, g->name) &&
               ds_put(out, cap, n, "_data[i] + ") &&
               ds_put(out, cap, n, g->name2) &&
               ds_put(out, cap, n, "_data[i];\n    return ") &&
               ds_put(out, cap, n, nm) &&
               ds_put(out, cap, n, "_CAP;\n}\n\n");
    }
    return 0;
}

static int ds_emit(const DsProg *g, char *out, u32 cap)
{
    u32 n = 0, i;
    out[0] = 0;
    if (!ds_put(out, cap, &n, "/* synthesized from specification */\n"))
        return 0;
    if (g->kind == GV3_DS_KIND_ARRAY) {
        if (!ds_emit_array_storage(g, out, cap, &n))
            return 0;
    } else if (g->kind == GV3_DS_KIND_STACK) {
        if (!ds_emit_stack_storage(g, out, cap, &n))
            return 0;
    } else if (g->kind == GV3_DS_KIND_PAIR) {
        if (!ds_emit_pair_storage(g, out, cap, &n))
            return 0;
    } else {
        return 0;
    }
    for (i = 0; i < g->nops; i++) {
        if (!ds_emit_one(g, &g->op[i], out, cap, &n))
            return 0;
    }
    return 1;
}

int gv3_synth_ds(const char *spec, char *out, u32 cap)
{
    DsParse p;
    DsProg g;
    int rc;
    if (!spec || !out || cap < 32)
        return SEM_INVALID;
    out[0] = 0;
    ds_zero(&p, sizeof p);
    if (!ds_tokenize(&p, spec))
        return SEM_INVALID;
    rc = ds_parse_prog(&p, &g);
    if (rc != SEM_OK)
        return rc;
    if (!ds_emit(&g, out, cap)) {
        out[0] = 0;
        return SEM_CAPACITY;
    }
    return SEM_OK;
}
