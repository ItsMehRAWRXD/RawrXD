/* Specification-driven C++ class and C struct synthesis. Kernel32 only, no CRT. */
#include "gv3_synth_oo.h"

#define OO_TOK_MAX 256
#define OO_SPEC_MAX 4096

enum {
    EX_NONE = 0, EX_NUM, EX_NAME, EX_ADD, EX_SUB, EX_MUL
};
enum {
    ST_NONE = 0, ST_SET, ST_ADD, ST_SUB, ST_MUL, ST_INC, ST_DEC, ST_RET, ST_IF
};
enum {
    CMP_EQ = 1, CMP_NE, CMP_LT, CMP_GT, CMP_LE, CMP_GE
};

typedef struct {
    char text[GV3_OO_WORD];
    i64 num;
    u32 is_num;
} OoTok;

typedef struct {
    u32 kind;
    i64 num;
    char name[GV3_OO_WORD];
    int a, b;
} OoExpr;

typedef struct {
    u32 kind, cmp, then_n, else_n;
    char field[GV3_OO_WORD];
    int e0, e1, then_s, else_s;
} OoStmt;

typedef struct {
    char name[GV3_OO_WORD];
    u32 ty, init_set;
    i64 init;
} OoField;

typedef struct {
    char name[GV3_OO_WORD];
    u32 rty, nparam, nstmt;
    char pname[GV3_OO_PARAM_MAX][GV3_OO_WORD];
    u32 ptype[GV3_OO_PARAM_MAX];
    OoStmt stmt[GV3_OO_STMT_MAX];
    OoExpr expr[GV3_OO_EXPR_MAX];
    u32 nexpr;
    u32 mutates;
} OoMethod;

typedef struct {
    u32 lang, kind, nfield, nmethod;
    char name[GV3_OO_WORD];
    OoField field[GV3_OO_FIELD_MAX];
    OoMethod method[GV3_OO_METHOD_MAX];
} OoProg;

typedef struct {
    const char *spec;
    OoTok tok[OO_TOK_MAX];
    u32 ntok;
    u32 i;
} OoParse;

static void oo_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 oo_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static char oo_low(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

static int oo_eq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b && *a == *b) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static int oo_ieq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b && oo_low(*a) == oo_low(*b)) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static void oo_copy(char *d, u32 cap, const char *s)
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

static int oo_id0(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static int oo_id(char c)
{
    return oo_id0(c) || (c >= '0' && c <= '9');
}

static int oo_space(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' ||
           c == ',' || c == ';' || c == ':' || c == '(' || c == ')' ||
           c == '{' || c == '}' || c == '[' || c == ']';
}

static int oo_has_raw(const char *s, const char *needle)
{
    u32 i, j, n, m;
    if (!s || !needle)
        return 0;
    n = oo_len(s);
    m = oo_len(needle);
    if (!m || m > n)
        return 0;
    for (i = 0; i + m <= n; i++) {
        for (j = 0; j < m; j++) {
            if (oo_low(s[i + j]) != oo_low(needle[j]))
                break;
        }
        if (j == m)
            return 1;
    }
    return 0;
}

static int oo_i64_text(i64 v, char *out, u32 cap)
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

static int oo_parse_i64(const char *s, i64 *out)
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

static int oo_tok_add(OoParse *p, const char *t, i64 num, u32 is_num)
{
    if (p->ntok >= OO_TOK_MAX)
        return 0;
    oo_copy(p->tok[p->ntok].text, GV3_OO_WORD, t);
    p->tok[p->ntok].num = num;
    p->tok[p->ntok].is_num = is_num;
    p->ntok++;
    return 1;
}

static int oo_tokenize(OoParse *p, const char *spec)
{
    u32 i = 0, k;
    char buf[GV3_OO_WORD];
    i64 v;
    p->ntok = 0;
    p->i = 0;
    p->spec = spec;
    if (oo_len(spec) >= OO_SPEC_MAX)
        return 0;
    while (spec[i]) {
        while (spec[i] && oo_space(spec[i]))
            i++;
        if (!spec[i])
            break;
        if (spec[i] == '-' && spec[i + 1] >= '0' && spec[i + 1] <= '9') {
            k = 0;
            buf[k++] = spec[i++];
            while (spec[i] >= '0' && spec[i] <= '9' && k + 1u < GV3_OO_WORD)
                buf[k++] = spec[i++];
            buf[k] = 0;
            if (!oo_parse_i64(buf, &v) || !oo_tok_add(p, buf, v, 1))
                return 0;
            continue;
        }
        if (spec[i] >= '0' && spec[i] <= '9') {
            k = 0;
            while (spec[i] >= '0' && spec[i] <= '9' && k + 1u < GV3_OO_WORD)
                buf[k++] = spec[i++];
            buf[k] = 0;
            if (!oo_parse_i64(buf, &v) || !oo_tok_add(p, buf, v, 1))
                return 0;
            continue;
        }
        if (oo_id0(spec[i])) {
            k = 0;
            while (spec[i] && oo_id(spec[i]) && k + 1u < GV3_OO_WORD)
                buf[k++] = spec[i++];
            buf[k] = 0;
            if (!oo_tok_add(p, buf, 0, 0))
                return 0;
            continue;
        }
        buf[0] = spec[i++];
        buf[1] = 0;
        if (!oo_tok_add(p, buf, 0, 0))
            return 0;
    }
    return p->ntok > 0;
}

static int oo_reserved(const char *w)
{
    return oo_ieq(w, "auto") || oo_ieq(w, "break") || oo_ieq(w, "case") ||
           oo_ieq(w, "char") || oo_ieq(w, "const") || oo_ieq(w, "continue") ||
           oo_ieq(w, "default") || oo_ieq(w, "do") || oo_ieq(w, "double") ||
           oo_ieq(w, "else") || oo_ieq(w, "enum") || oo_ieq(w, "extern") ||
           oo_ieq(w, "float") || oo_ieq(w, "for") || oo_ieq(w, "goto") ||
           oo_ieq(w, "if") || oo_ieq(w, "inline") || oo_ieq(w, "int") ||
           oo_ieq(w, "long") || oo_ieq(w, "register") || oo_ieq(w, "restrict") ||
           oo_ieq(w, "return") || oo_ieq(w, "short") || oo_ieq(w, "signed") ||
           oo_ieq(w, "sizeof") || oo_ieq(w, "static") || oo_ieq(w, "struct") ||
           oo_ieq(w, "switch") || oo_ieq(w, "typedef") || oo_ieq(w, "union") ||
           oo_ieq(w, "unsigned") || oo_ieq(w, "void") || oo_ieq(w, "volatile") ||
           oo_ieq(w, "while") || oo_ieq(w, "class") || oo_ieq(w, "public") ||
           oo_ieq(w, "private") || oo_ieq(w, "protected") || oo_ieq(w, "virtual") ||
           oo_ieq(w, "template") || oo_ieq(w, "typename") || oo_ieq(w, "namespace") ||
           oo_ieq(w, "using") || oo_ieq(w, "new") || oo_ieq(w, "delete") ||
           oo_ieq(w, "this") || oo_ieq(w, "operator") || oo_ieq(w, "bool") ||
           oo_ieq(w, "true") || oo_ieq(w, "false") || oo_ieq(w, "nullptr") ||
           oo_ieq(w, "try") || oo_ieq(w, "catch") || oo_ieq(w, "throw") ||
           oo_ieq(w, "friend") || oo_ieq(w, "mutable") || oo_ieq(w, "explicit") ||
           oo_ieq(w, "self") || oo_ieq(w, "i64") || oo_ieq(w, "u32");
}

static int oo_ident_ok(const char *w)
{
    u32 i, n;
    if (!w || !w[0] || !oo_id0(w[0]))
        return 0;
    n = oo_len(w);
    if (n >= GV3_OO_WORD)
        return 0;
    for (i = 1; i < n; i++) {
        if (!oo_id(w[i]))
            return 0;
    }
    return !oo_reserved(w);
}

static int oo_type_word(const char *w, u32 *ty)
{
    if (oo_ieq(w, "int") || oo_ieq(w, "integer") || oo_ieq(w, "ints") || oo_ieq(w, "integers")) {
        *ty = GV3_OO_TY_INT;
        return 1;
    }
    if (oo_ieq(w, "i64")) {
        *ty = GV3_OO_TY_I64;
        return 1;
    }
    if (oo_ieq(w, "u32") || oo_ieq(w, "unsigned")) {
        *ty = GV3_OO_TY_U32;
        return 1;
    }
    if (oo_ieq(w, "long")) {
        *ty = GV3_OO_TY_LONG;
        return 1;
    }
    return 0;
}

static int oo_banned(const char *w)
{
    return oo_ieq(w, "python") || oo_ieq(w, "python3") || oo_ieq(w, "javascript") ||
           oo_ieq(w, "js") || oo_ieq(w, "java") || oo_ieq(w, "rust") ||
           oo_ieq(w, "ruby") || oo_ieq(w, "php") || oo_ieq(w, "typescript") ||
           oo_ieq(w, "csharp") || oo_ieq(w, "golang") || oo_ieq(w, "kotlin") ||
           oo_ieq(w, "swift") || oo_ieq(w, "lua") || oo_ieq(w, "haskell") ||
           oo_ieq(w, "float") || oo_ieq(w, "double") || oo_ieq(w, "string") ||
           oo_ieq(w, "strings") || oo_ieq(w, "pointer") || oo_ieq(w, "pointers") ||
           oo_ieq(w, "array") || oo_ieq(w, "arrays") || oo_ieq(w, "malloc") ||
           oo_ieq(w, "template") || oo_ieq(w, "templates") || oo_ieq(w, "virtual") ||
           oo_ieq(w, "inherit") || oo_ieq(w, "inherits") || oo_ieq(w, "inheritance") ||
           oo_ieq(w, "extends") || oo_ieq(w, "override") || oo_ieq(w, "operator") ||
           oo_ieq(w, "friend") || oo_ieq(w, "namespace") || oo_ieq(w, "exception") ||
           oo_ieq(w, "exceptions") || oo_ieq(w, "throw") || oo_ieq(w, "try") ||
           oo_ieq(w, "catch") || oo_ieq(w, "new") || oo_ieq(w, "delete") ||
           oo_ieq(w, "union") || oo_ieq(w, "interface") || oo_ieq(w, "enum") ||
           oo_ieq(w, "vector") || oo_ieq(w, "map") || oo_ieq(w, "hash") ||
           oo_ieq(w, "thread") || oo_ieq(w, "socket") || oo_ieq(w, "file") ||
           oo_ieq(w, "shader") || oo_ieq(w, "window") || oo_ieq(w, "gui");
}

static int oo_noise(const char *w)
{
    return oo_ieq(w, "the") || oo_ieq(w, "with") ||
           oo_ieq(w, "please") || oo_ieq(w, "write") || oo_ieq(w, "implement") ||
           oo_ieq(w, "create") || oo_ieq(w, "make") || oo_ieq(w, "generate") ||
           oo_ieq(w, "emit") || oo_ieq(w, "of") || oo_ieq(w, "type") ||
           oo_ieq(w, "and") || oo_ieq(w, "that") || oo_ieq(w, "which") ||
           oo_ieq(w, "named") || oo_ieq(w, "called") || oo_ieq(w, "name") ||
           oo_ieq(w, "lang") || oo_ieq(w, "language") || oo_ieq(w, "original") ||
           oo_ieq(w, "compilable") || oo_ieq(w, "source") || oo_ieq(w, "code") ||
           oo_ieq(w, "public") ||
           oo_ieq(w, "has") || oo_ieq(w, "have") || oo_ieq(w, "having") ||
           oo_ieq(w, "containing") || oo_ieq(w, "contains") || oo_ieq(w, "including");
}

static const char *oo_cur(const OoParse *p)
{
    if (p->i >= p->ntok)
        return "";
    return p->tok[p->i].text;
}

static int oo_cur_num(const OoParse *p, i64 *out)
{
    if (p->i >= p->ntok || !p->tok[p->i].is_num)
        return 0;
    *out = p->tok[p->i].num;
    return 1;
}

static int oo_eat(OoParse *p, const char *w)
{
    if (p->i < p->ntok && oo_ieq(p->tok[p->i].text, w)) {
        p->i++;
        return 1;
    }
    return 0;
}

static void oo_skip_noise(OoParse *p)
{
    while (p->i < p->ntok && !p->tok[p->i].is_num && oo_noise(p->tok[p->i].text))
        p->i++;
}

static int oo_field_index(const OoProg *g, const char *name)
{
    u32 i;
    for (i = 0; i < g->nfield; i++) {
        if (oo_ieq(g->field[i].name, name))
            return (int)i;
    }
    return -1;
}

static int oo_param_index(const OoMethod *m, const char *name)
{
    u32 i;
    for (i = 0; i < m->nparam; i++) {
        if (oo_ieq(m->pname[i], name))
            return (int)i;
    }
    return -1;
}

static int oo_method_index(const OoProg *g, const char *name)
{
    u32 i;
    for (i = 0; i < g->nmethod; i++) {
        if (oo_ieq(g->method[i].name, name))
            return (int)i;
    }
    return -1;
}

static int oo_add_expr(OoMethod *m, u32 kind, i64 num, const char *name, int a, int b)
{
    OoExpr *e;
    if (m->nexpr >= GV3_OO_EXPR_MAX)
        return -1;
    e = &m->expr[m->nexpr];
    oo_zero(e, sizeof *e);
    e->kind = kind;
    e->num = num;
    e->a = a;
    e->b = b;
    if (name)
        oo_copy(e->name, GV3_OO_WORD, name);
    return (int)m->nexpr++;
}

static int oo_parse_atom(OoParse *p, const OoProg *g, OoMethod *m)
{
    i64 v;
    const char *w;
    oo_skip_noise(p);
    if (oo_cur_num(p, &v)) {
        p->i++;
        return oo_add_expr(m, EX_NUM, v, 0, -1, -1);
    }
    w = oo_cur(p);
    if (!w[0] || p->tok[p->i].is_num)
        return -1;
    if (oo_field_index(g, w) < 0 && oo_param_index(m, w) < 0)
        return -1;
    p->i++;
    return oo_add_expr(m, EX_NAME, 0, w, -1, -1);
}

static int oo_bin_kind(const char *w)
{
    if (oo_ieq(w, "add") || oo_ieq(w, "plus") || oo_ieq(w, "sum") || oo_eq(w, "+"))
        return EX_ADD;
    if (oo_ieq(w, "sub") || oo_ieq(w, "minus") || oo_eq(w, "-"))
        return EX_SUB;
    if (oo_ieq(w, "mul") || oo_ieq(w, "times") || oo_eq(w, "*"))
        return EX_MUL;
    return 0;
}

static int oo_parse_expr(OoParse *p, const OoProg *g, OoMethod *m)
{
    u32 kind;
    int a, b;
    oo_skip_noise(p);
    kind = oo_bin_kind(oo_cur(p));
    if (kind) {
        p->i++;
        a = oo_parse_atom(p, g, m);
        if (a < 0)
            return -1;
        b = oo_parse_atom(p, g, m);
        if (b < 0)
            return -1;
        return oo_add_expr(m, kind, 0, 0, a, b);
    }
    return oo_parse_atom(p, g, m);
}

static u32 oo_cmp_word(const char *w)
{
    if (oo_ieq(w, "eq") || oo_ieq(w, "equals") || oo_eq(w, "=="))
        return CMP_EQ;
    if (oo_ieq(w, "ne") || oo_eq(w, "!="))
        return CMP_NE;
    if (oo_ieq(w, "lt") || oo_eq(w, "<"))
        return CMP_LT;
    if (oo_ieq(w, "gt") || oo_eq(w, ">"))
        return CMP_GT;
    if (oo_ieq(w, "le") || oo_eq(w, "<="))
        return CMP_LE;
    if (oo_ieq(w, "ge") || oo_eq(w, ">="))
        return CMP_GE;
    return 0;
}

static int oo_at_boundary(const OoParse *p)
{
    const char *w;
    if (p->i >= p->ntok)
        return 1;
    w = oo_cur(p);
    return oo_ieq(w, "method") || oo_ieq(w, "methods") || oo_ieq(w, "field") ||
           oo_ieq(w, "fields") || oo_ieq(w, "member");
}

static int oo_add_stmt(OoMethod *m, u32 kind, const char *field, int e0, int e1, u32 cmp, int then_s, int else_s)
{
    OoStmt *s;
    if (m->nstmt >= GV3_OO_STMT_MAX)
        return -1;
    s = &m->stmt[m->nstmt];
    oo_zero(s, sizeof *s);
    s->kind = kind;
    s->cmp = cmp;
    s->e0 = e0;
    s->e1 = e1;
    s->then_s = then_s;
    s->else_s = else_s;
    if (field)
        oo_copy(s->field, GV3_OO_WORD, field);
    if (kind == ST_SET || kind == ST_ADD || kind == ST_SUB || kind == ST_MUL ||
        kind == ST_INC || kind == ST_DEC)
        m->mutates = 1;
    return (int)m->nstmt++;
}

static int oo_parse_simple_stmt(OoParse *p, const OoProg *g, OoMethod *m, int nested);

static int oo_parse_if(OoParse *p, const OoProg *g, OoMethod *m)
{
    int a, b, then_s, else_s = -1, s, if_id;
    u32 cmp, then_n = 0, else_n = 0;
    if (!oo_eat(p, "if") && !oo_eat(p, "when"))
        return -1;
    a = oo_parse_atom(p, g, m);
    if (a < 0)
        return -1;
    cmp = oo_cmp_word(oo_cur(p));
    if (!cmp)
        return -1;
    p->i++;
    b = oo_parse_atom(p, g, m);
    if (b < 0)
        return -1;
    oo_eat(p, "then");
    then_s = (int)m->nstmt;
    while (!oo_at_boundary(p) && !oo_ieq(oo_cur(p), "else")) {
        s = oo_parse_simple_stmt(p, g, m, 1);
        if (s < 0)
            return -1;
        then_n++;
        if (then_n > GV3_OO_STMT_MAX)
            return -1;
    }
    if (!then_n)
        return -1;
    if (oo_eat(p, "else")) {
        else_s = (int)m->nstmt;
        while (!oo_at_boundary(p)) {
            s = oo_parse_simple_stmt(p, g, m, 1);
            if (s < 0)
                return -1;
            else_n++;
            if (else_n > GV3_OO_STMT_MAX)
                return -1;
        }
        if (!else_n)
            return -1;
    }
    if_id = oo_add_stmt(m, ST_IF, 0, a, b, cmp, then_s, else_s);
    if (if_id < 0)
        return -1;
    m->stmt[if_id].then_n = then_n;
    m->stmt[if_id].else_n = else_n;
    return if_id;
}

static int oo_parse_simple_stmt(OoParse *p, const OoProg *g, OoMethod *m, int nested)
{
    const char *w;
    char field[GV3_OO_WORD];
    int e0;
    (void)nested;
    oo_skip_noise(p);
    if (oo_at_boundary(p))
        return -1;
    w = oo_cur(p);
    if (oo_ieq(w, "if") || oo_ieq(w, "when"))
        return oo_parse_if(p, g, m);
    if (oo_ieq(w, "return") || oo_ieq(w, "returns") || oo_ieq(w, "ret")) {
        p->i++;
        e0 = oo_parse_expr(p, g, m);
        if (e0 < 0)
            return -1;
        return oo_add_stmt(m, ST_RET, 0, e0, -1, 0, -1, -1);
    }
    if (oo_ieq(w, "set") || oo_ieq(w, "assign") || oo_ieq(w, "store")) {
        p->i++;
        oo_skip_noise(p);
        if (!oo_ident_ok(oo_cur(p)) || oo_field_index(g, oo_cur(p)) < 0)
            return -1;
        oo_copy(field, GV3_OO_WORD, oo_cur(p));
        p->i++;
        oo_eat(p, "to");
        e0 = oo_parse_expr(p, g, m);
        if (e0 < 0)
            return -1;
        return oo_add_stmt(m, ST_SET, field, e0, -1, 0, -1, -1);
    }
    if (oo_ieq(w, "add") || oo_ieq(w, "plus") || oo_ieq(w, "adds")) {
        p->i++;
        oo_skip_noise(p);
        if (oo_field_index(g, oo_cur(p)) >= 0) {
            oo_copy(field, GV3_OO_WORD, oo_cur(p));
            p->i++;
            e0 = oo_parse_expr(p, g, m);
            if (e0 < 0)
                return -1;
            return oo_add_stmt(m, ST_ADD, field, e0, -1, 0, -1, -1);
        }
        e0 = oo_parse_expr(p, g, m);
        if (e0 < 0)
            return -1;
        oo_eat(p, "to");
        if (oo_field_index(g, oo_cur(p)) < 0)
            return -1;
        oo_copy(field, GV3_OO_WORD, oo_cur(p));
        p->i++;
        return oo_add_stmt(m, ST_ADD, field, e0, -1, 0, -1, -1);
    }
    if (oo_ieq(w, "sub") || oo_ieq(w, "subtract") || oo_ieq(w, "minus")) {
        p->i++;
        oo_skip_noise(p);
        if (oo_field_index(g, oo_cur(p)) < 0)
            return -1;
        oo_copy(field, GV3_OO_WORD, oo_cur(p));
        p->i++;
        e0 = oo_parse_expr(p, g, m);
        if (e0 < 0)
            return -1;
        return oo_add_stmt(m, ST_SUB, field, e0, -1, 0, -1, -1);
    }
    if (oo_ieq(w, "mul") || oo_ieq(w, "multiply") || oo_ieq(w, "times")) {
        p->i++;
        oo_skip_noise(p);
        if (oo_field_index(g, oo_cur(p)) < 0)
            return -1;
        oo_copy(field, GV3_OO_WORD, oo_cur(p));
        p->i++;
        e0 = oo_parse_expr(p, g, m);
        if (e0 < 0)
            return -1;
        return oo_add_stmt(m, ST_MUL, field, e0, -1, 0, -1, -1);
    }
    if (oo_ieq(w, "inc") || oo_ieq(w, "increment") || oo_ieq(w, "increments")) {
        p->i++;
        oo_skip_noise(p);
        if (oo_field_index(g, oo_cur(p)) < 0)
            return -1;
        oo_copy(field, GV3_OO_WORD, oo_cur(p));
        p->i++;
        return oo_add_stmt(m, ST_INC, field, -1, -1, 0, -1, -1);
    }
    if (oo_ieq(w, "dec") || oo_ieq(w, "decrement") || oo_ieq(w, "decrements")) {
        p->i++;
        oo_skip_noise(p);
        if (oo_field_index(g, oo_cur(p)) < 0)
            return -1;
        oo_copy(field, GV3_OO_WORD, oo_cur(p));
        p->i++;
        return oo_add_stmt(m, ST_DEC, field, -1, -1, 0, -1, -1);
    }
    return -1;
}

static int oo_parse_body(OoParse *p, const OoProg *g, OoMethod *m)
{
    int n = 0, s;
    if (!oo_eat(p, "do") && !oo_eat(p, "body") && !oo_eat(p, "begin"))
        return 0;
    while (!oo_at_boundary(p)) {
        oo_skip_noise(p);
        if (oo_at_boundary(p))
            break;
        s = oo_parse_simple_stmt(p, g, m, 0);
        if (s < 0)
            return -1;
        n++;
        if (n > (int)GV3_OO_STMT_MAX)
            return -1;
    }
    return n > 0 ? 1 : -1;
}

static int oo_nl_body(OoParse *p, const OoProg *g, OoMethod *m)
{
    u32 save = p->i;
    char field[GV3_OO_WORD];
    int e0, saw = 0;
    field[0] = 0;
    while (!oo_at_boundary(p)) {
        if (oo_ieq(oo_cur(p), "adds") || oo_ieq(oo_cur(p), "add")) {
            p->i++;
            e0 = oo_parse_expr(p, g, m);
            if (e0 < 0) {
                p->i = save;
                return 0;
            }
            oo_eat(p, "to");
            if (oo_field_index(g, oo_cur(p)) < 0) {
                p->i = save;
                return 0;
            }
            oo_copy(field, GV3_OO_WORD, oo_cur(p));
            p->i++;
            if (oo_add_stmt(m, ST_ADD, field, e0, -1, 0, -1, -1) < 0)
                return -1;
            saw = 1;
            continue;
        }
        if (oo_ieq(oo_cur(p), "increments") || oo_ieq(oo_cur(p), "increment")) {
            p->i++;
            oo_skip_noise(p);
            if (oo_field_index(g, oo_cur(p)) < 0) {
                p->i = save;
                return 0;
            }
            oo_copy(field, GV3_OO_WORD, oo_cur(p));
            p->i++;
            if (oo_add_stmt(m, ST_INC, field, -1, -1, 0, -1, -1) < 0)
                return -1;
            saw = 1;
            continue;
        }
        if (oo_ieq(oo_cur(p), "sets") || oo_ieq(oo_cur(p), "set")) {
            p->i++;
            if (oo_field_index(g, oo_cur(p)) < 0) {
                p->i = save;
                return 0;
            }
            oo_copy(field, GV3_OO_WORD, oo_cur(p));
            p->i++;
            oo_eat(p, "to");
            e0 = oo_parse_expr(p, g, m);
            if (e0 < 0) {
                p->i = save;
                return 0;
            }
            if (oo_add_stmt(m, ST_SET, field, e0, -1, 0, -1, -1) < 0)
                return -1;
            saw = 1;
            continue;
        }
        if (oo_ieq(oo_cur(p), "returns") || oo_ieq(oo_cur(p), "return")) {
            p->i++;
            e0 = oo_parse_expr(p, g, m);
            if (e0 < 0) {
                p->i = save;
                m->nstmt = 0;
                m->nexpr = 0;
                m->mutates = 0;
                return 0;
            }
            if (oo_add_stmt(m, ST_RET, 0, e0, -1, 0, -1, -1) < 0)
                return -1;
            saw = 1;
            continue;
        }
        p->i++;
    }
    if (!saw) {
        p->i = save;
        return 0;
    }
    if (!field[0]) {
        u32 k;
        for (k = 0; k < m->nstmt; k++) {
            if (m->stmt[k].kind == ST_RET)
                return 1;
        }
        return 1;
    }
    {
        u32 k, has_ret = 0;
        for (k = 0; k < m->nstmt; k++) {
            if (m->stmt[k].kind == ST_RET)
                has_ret = 1;
        }
        if (!has_ret) {
            e0 = oo_add_expr(m, EX_NAME, 0, field, -1, -1);
            if (e0 < 0 || oo_add_stmt(m, ST_RET, 0, e0, -1, 0, -1, -1) < 0)
                return -1;
        }
    }
    return 1;
}

static int oo_parse_field(OoParse *p, OoProg *g)
{
    OoField *f;
    u32 ty = GV3_OO_TY_INT;
    i64 init = 0;
    int have_ty = 0;
    if (g->nfield >= GV3_OO_FIELD_MAX)
        return SEM_CAPACITY;
    f = &g->field[g->nfield];
    oo_zero(f, sizeof *f);
    p->i++;
    oo_skip_noise(p);
    if (p->i < p->ntok && oo_type_word(p->tok[p->i].text, &ty)) {
        have_ty = 1;
        p->i++;
        oo_skip_noise(p);
    }
    if (p->i >= p->ntok || p->tok[p->i].is_num || !oo_ident_ok(p->tok[p->i].text))
        return SEM_INVALID;
    if (oo_field_index(g, p->tok[p->i].text) >= 0)
        return SEM_CONFLICT;
    oo_copy(f->name, GV3_OO_WORD, p->tok[p->i].text);
    p->i++;
    oo_skip_noise(p);
    if (!have_ty && p->i < p->ntok && oo_type_word(p->tok[p->i].text, &ty)) {
        p->i++;
        oo_skip_noise(p);
    }
    f->ty = ty;
    if (oo_eat(p, "init") || oo_eat(p, "initialized") || oo_eat(p, "starting") ||
        oo_eat(p, "starts") || oo_eat(p, "start") || oo_eat(p, "default")) {
        oo_eat(p, "at");
        oo_eat(p, "to");
        oo_eat(p, "with");
        if (!oo_cur_num(p, &init))
            return SEM_INVALID;
        f->init = init;
        f->init_set = 1;
        p->i++;
    } else if (oo_cur_num(p, &init)) {
        f->init = init;
        f->init_set = 1;
        p->i++;
    }
    g->nfield++;
    return SEM_OK;
}

static int oo_parse_method(OoParse *p, OoProg *g)
{
    OoMethod *m;
    u32 ty = GV3_OO_TY_INT;
    int body;
    if (g->nmethod >= GV3_OO_METHOD_MAX)
        return SEM_CAPACITY;
    if (!g->nfield)
        return SEM_UNKNOWN;
    m = &g->method[g->nmethod];
    oo_zero(m, sizeof *m);
    m->rty = GV3_OO_TY_INT;
    p->i++;
    oo_skip_noise(p);
    if (p->i >= p->ntok || p->tok[p->i].is_num || !oo_ident_ok(p->tok[p->i].text))
        return SEM_INVALID;
    if (oo_method_index(g, p->tok[p->i].text) >= 0 || oo_field_index(g, p->tok[p->i].text) >= 0)
        return SEM_CONFLICT;
    oo_copy(m->name, GV3_OO_WORD, p->tok[p->i].text);
    p->i++;
    while (p->i < p->ntok) {
        oo_skip_noise(p);
        if (!(oo_eat(p, "takes") || oo_eat(p, "take") || oo_eat(p, "param") ||
              oo_eat(p, "params") || oo_eat(p, "arg") || oo_eat(p, "argument")))
            break;
        if (m->nparam >= GV3_OO_PARAM_MAX)
            return SEM_CAPACITY;
        oo_skip_noise(p);
        ty = GV3_OO_TY_INT;
        if (p->i < p->ntok && oo_type_word(p->tok[p->i].text, &ty))
            p->i++;
        oo_skip_noise(p);
        if (p->i >= p->ntok || p->tok[p->i].is_num || !oo_ident_ok(p->tok[p->i].text))
            return SEM_INVALID;
        if (oo_param_index(m, p->tok[p->i].text) >= 0 || oo_field_index(g, p->tok[p->i].text) >= 0)
            return SEM_CONFLICT;
        oo_copy(m->pname[m->nparam], GV3_OO_WORD, p->tok[p->i].text);
        p->i++;
        if (p->i < p->ntok && oo_type_word(p->tok[p->i].text, &ty))
            p->i++;
        m->ptype[m->nparam] = ty;
        m->nparam++;
    }
    oo_skip_noise(p);
    if (p->i < p->ntok && (oo_ieq(oo_cur(p), "returns") || oo_ieq(oo_cur(p), "return") ||
                           oo_ieq(oo_cur(p), "ret"))) {
        u32 save = p->i;
        p->i++;
        ty = GV3_OO_TY_INT;
        if (p->i < p->ntok && oo_type_word(p->tok[p->i].text, &ty)) {
            m->rty = ty;
            p->i++;
        } else if (!(p->i < p->ntok && (oo_ieq(oo_cur(p), "do") || oo_ieq(oo_cur(p), "body") ||
                                       oo_ieq(oo_cur(p), "begin") || oo_at_boundary(p)))) {
            p->i = save;
        }
    }
    oo_skip_noise(p);
    body = oo_parse_body(p, g, m);
    if (body < 0)
        return SEM_UNKNOWN;
    if (body == 0) {
        body = oo_nl_body(p, g, m);
        if (body <= 0)
            return SEM_UNKNOWN;
    }
    g->nmethod++;
    return SEM_OK;
}

static int oo_scan_header(OoParse *p, OoProg *g)
{
    u32 i, saw_class = 0, saw_struct = 0, saw_c = 0, saw_cpp = 0;
    if (oo_has_raw(p->spec, "c++") || oo_has_raw(p->spec, "cpp") || oo_has_raw(p->spec, "cplusplus"))
        saw_cpp = 1;
    for (i = 0; i < p->ntok; i++) {
        if (oo_banned(p->tok[i].text))
            return SEM_UNKNOWN;
        if (oo_ieq(p->tok[i].text, "class") || oo_ieq(p->tok[i].text, "classes"))
            saw_class = 1;
        if (oo_ieq(p->tok[i].text, "struct") || oo_ieq(p->tok[i].text, "structs"))
            saw_struct = 1;
        if (oo_ieq(p->tok[i].text, "cpp") || oo_ieq(p->tok[i].text, "cplusplus"))
            saw_cpp = 1;
        if (oo_ieq(p->tok[i].text, "c") && i + 1u < p->ntok &&
            (oo_ieq(p->tok[i + 1u].text, "struct") || oo_ieq(p->tok[i + 1u].text, "class") ||
             oo_ieq(p->tok[i + 1u].text, "language") || oo_ieq(p->tok[i + 1u].text, "lang")))
            saw_c = 1;
        if ((oo_ieq(p->tok[i].text, "lang") || oo_ieq(p->tok[i].text, "language")) &&
            i + 1u < p->ntok && oo_ieq(p->tok[i + 1u].text, "c"))
            saw_c = 1;
    }
    if (saw_class && saw_struct)
        return SEM_CONFLICT;
    if (!saw_class && !saw_struct)
        return SEM_UNKNOWN;
    if (saw_c && saw_class)
        return SEM_UNKNOWN;
    if (saw_c && saw_cpp)
        return SEM_CONFLICT;
    g->kind = saw_class ? GV3_OO_KIND_CLASS : GV3_OO_KIND_STRUCT;
    if (saw_cpp)
        g->lang = GV3_OO_LANG_CPP;
    else if (saw_c)
        g->lang = GV3_OO_LANG_C;
    else
        g->lang = saw_class ? GV3_OO_LANG_CPP : GV3_OO_LANG_C;
    if (g->lang == GV3_OO_LANG_C && g->kind == GV3_OO_KIND_CLASS)
        return SEM_UNKNOWN;

    p->i = 0;
    while (p->i < p->ntok) {
        if (oo_ieq(oo_cur(p), "named") || oo_ieq(oo_cur(p), "called") || oo_ieq(oo_cur(p), "name")) {
            p->i++;
            oo_skip_noise(p);
            if (p->i < p->ntok && oo_ident_ok(oo_cur(p))) {
                oo_copy(g->name, GV3_OO_WORD, oo_cur(p));
                break;
            }
        }
        if ((oo_ieq(oo_cur(p), "class") || oo_ieq(oo_cur(p), "struct")) && p->i + 1u < p->ntok) {
            u32 j = p->i + 1u;
            u32 ty_tmp = 0;
            while (j < p->ntok && oo_noise(p->tok[j].text))
                j++;
            if (j < p->ntok && oo_ident_ok(p->tok[j].text) &&
                !oo_type_word(p->tok[j].text, &ty_tmp) &&
                !oo_ieq(p->tok[j].text, "field") && !oo_ieq(p->tok[j].text, "method")) {
                oo_copy(g->name, GV3_OO_WORD, p->tok[j].text);
                break;
            }
        }
        p->i++;
    }
    if (!g->name[0])
        return SEM_INVALID;
    return SEM_OK;
}

static int oo_validate_expr(const OoProg *g, const OoMethod *m, int id, u32 depth)
{
    const OoExpr *e;
    if (id < 0 || (u32)id >= m->nexpr || depth > 4u)
        return 0;
    e = &m->expr[id];
    if (e->kind == EX_NUM)
        return 1;
    if (e->kind == EX_NAME)
        return oo_field_index(g, e->name) >= 0 || oo_param_index(m, e->name) >= 0;
    if (e->kind == EX_ADD || e->kind == EX_SUB || e->kind == EX_MUL)
        return oo_validate_expr(g, m, e->a, depth + 1u) && oo_validate_expr(g, m, e->b, depth + 1u);
    return 0;
}

static int oo_validate_stmt(const OoProg *g, const OoMethod *m, int id, u32 depth)
{
    const OoStmt *s;
    if (id < 0 || (u32)id >= m->nstmt || depth > 4u)
        return 0;
    s = &m->stmt[id];
    if (s->kind == ST_RET)
        return oo_validate_expr(g, m, s->e0, 0);
    if (s->kind == ST_INC || s->kind == ST_DEC)
        return oo_field_index(g, s->field) >= 0;
    if (s->kind == ST_SET || s->kind == ST_ADD || s->kind == ST_SUB || s->kind == ST_MUL)
        return oo_field_index(g, s->field) >= 0 && oo_validate_expr(g, m, s->e0, 0);
    if (s->kind == ST_IF) {
        u32 k;
        if (!oo_validate_expr(g, m, s->e0, 0) || !oo_validate_expr(g, m, s->e1, 0))
            return 0;
        if (!s->then_n)
            return 0;
        for (k = 0; k < s->then_n; k++) {
            if (!oo_validate_stmt(g, m, s->then_s + (int)k, depth + 1u))
                return 0;
        }
        if (s->else_s >= 0) {
            if (!s->else_n)
                return 0;
            for (k = 0; k < s->else_n; k++) {
                if (!oo_validate_stmt(g, m, s->else_s + (int)k, depth + 1u))
                    return 0;
            }
        }
        return 1;
    }
    return 0;
}

static int oo_stmt_in_if(const OoStmt *ifs, int s)
{
    if (ifs->then_s >= 0 && s >= ifs->then_s && (u32)(s - ifs->then_s) < ifs->then_n)
        return 1;
    if (ifs->else_s >= 0 && s >= ifs->else_s && (u32)(s - ifs->else_s) < ifs->else_n)
        return 1;
    return 0;
}

static int oo_stmt_nested(const OoMethod *m, int s)
{
    u32 t;
    for (t = 0; t < m->nstmt; t++) {
        if (m->stmt[t].kind == ST_IF && oo_stmt_in_if(&m->stmt[t], s))
            return 1;
    }
    return 0;
}

static int oo_method_has_ret(const OoMethod *m)
{
    u32 i;
    for (i = 0; i < m->nstmt; i++) {
        if (m->stmt[i].kind == ST_RET)
            return 1;
        if (m->stmt[i].kind == ST_IF) {
            u32 k;
            for (k = 0; k < m->stmt[i].then_n; k++) {
                int t = m->stmt[i].then_s + (int)k;
                if (t >= 0 && (u32)t < m->nstmt && m->stmt[t].kind == ST_RET)
                    return 1;
            }
            for (k = 0; k < m->stmt[i].else_n; k++) {
                int e = m->stmt[i].else_s + (int)k;
                if (e >= 0 && (u32)e < m->nstmt && m->stmt[e].kind == ST_RET)
                    return 1;
            }
        }
    }
    return 0;
}

static int oo_parse_prog(OoParse *p, OoProg *g)
{
    int rc;
    oo_zero(g, sizeof *g);
    rc = oo_scan_header(p, g);
    if (rc != SEM_OK)
        return rc;
    p->i = 0;
    while (p->i < p->ntok) {
        if (oo_ieq(oo_cur(p), "field") || oo_ieq(oo_cur(p), "fields") || oo_ieq(oo_cur(p), "member")) {
            if (oo_ieq(oo_cur(p), "fields")) {
                p->i++;
                continue;
            }
            rc = oo_parse_field(p, g);
            if (rc != SEM_OK)
                return rc;
            continue;
        }
        if (oo_ieq(oo_cur(p), "method") || oo_ieq(oo_cur(p), "methods")) {
            if (oo_ieq(oo_cur(p), "methods") &&
                (p->i + 1u >= p->ntok || !oo_ident_ok(p->tok[p->i + 1u].text))) {
                p->i++;
                continue;
            }
            rc = oo_parse_method(p, g);
            if (rc != SEM_OK)
                return rc;
            continue;
        }
        p->i++;
    }
    if (!g->nfield || !g->nmethod)
        return SEM_UNKNOWN;
    {
        u32 i, k;
        for (i = 0; i < g->nmethod; i++) {
            if (!g->method[i].nstmt || !oo_method_has_ret(&g->method[i]))
                return SEM_UNKNOWN;
            for (k = 0; k < g->method[i].nstmt; k++) {
                if (g->method[i].stmt[k].kind == ST_IF)
                    continue;
                if (!oo_validate_stmt(g, &g->method[i], (int)k, 0) &&
                    g->method[i].stmt[k].kind != ST_IF)
                    return SEM_UNKNOWN;
            }
            for (k = 0; k < g->method[i].nstmt; k++) {
                if (!oo_validate_stmt(g, &g->method[i], (int)k, 0))
                    return SEM_UNKNOWN;
            }
        }
    }
    return SEM_OK;
}

static int oo_put(char *out, u32 cap, u32 *n, const char *s)
{
    if (!s)
        return 1;
    while (*s) {
        if (*n + 1u >= cap)
            return 0;
        out[(*n)++] = *s++;
    }
    out[*n] = 0;
    return 1;
}

static const char *oo_ty_c(u32 ty, u32 lang)
{
    if (ty == GV3_OO_TY_I64)
        return lang == GV3_OO_LANG_CPP ? "long long" : "long long";
    if (ty == GV3_OO_TY_U32)
        return "unsigned int";
    if (ty == GV3_OO_TY_LONG)
        return "long";
    return "int";
}

static int oo_put_i64(char *out, u32 cap, u32 *n, i64 v)
{
    char b[24];
    if (!oo_i64_text(v, b, sizeof b))
        return 0;
    return oo_put(out, cap, n, b);
}

static int oo_emit_name(char *out, u32 cap, u32 *n, const OoProg *g, const char *name, int as_c)
{
    if (as_c && oo_field_index(g, name) >= 0) {
        if (!oo_put(out, cap, n, "self->"))
            return 0;
    }
    return oo_put(out, cap, n, name);
}

static int oo_emit_expr(char *out, u32 cap, u32 *n, const OoProg *g, const OoMethod *m, int id, int as_c)
{
    const OoExpr *e;
    if (id < 0 || (u32)id >= m->nexpr)
        return 0;
    e = &m->expr[id];
    if (e->kind == EX_NUM)
        return oo_put_i64(out, cap, n, e->num);
    if (e->kind == EX_NAME)
        return oo_emit_name(out, cap, n, g, e->name, as_c);
    if (!oo_put(out, cap, n, "(") ||
        !oo_emit_expr(out, cap, n, g, m, e->a, as_c))
        return 0;
    if (e->kind == EX_ADD) {
        if (!oo_put(out, cap, n, " + "))
            return 0;
    } else if (e->kind == EX_SUB) {
        if (!oo_put(out, cap, n, " - "))
            return 0;
    } else if (e->kind == EX_MUL) {
        if (!oo_put(out, cap, n, " * "))
            return 0;
    } else {
        return 0;
    }
    return oo_emit_expr(out, cap, n, g, m, e->b, as_c) && oo_put(out, cap, n, ")");
}

static const char *oo_cmp_sym(u32 cmp)
{
    if (cmp == CMP_EQ)
        return " == ";
    if (cmp == CMP_NE)
        return " != ";
    if (cmp == CMP_LT)
        return " < ";
    if (cmp == CMP_GT)
        return " > ";
    if (cmp == CMP_LE)
        return " <= ";
    if (cmp == CMP_GE)
        return " >= ";
    return 0;
}

static int oo_emit_stmt(char *out, u32 cap, u32 *n, const OoProg *g, const OoMethod *m, int id, int as_c, const char *ind);

static int oo_emit_stmt(char *out, u32 cap, u32 *n, const OoProg *g, const OoMethod *m, int id, int as_c, const char *ind)
{
    const OoStmt *s;
    const char *cmp;
    if (id < 0 || (u32)id >= m->nstmt)
        return 0;
    s = &m->stmt[id];
    if (!oo_put(out, cap, n, ind))
        return 0;
    if (s->kind == ST_RET) {
        if (!oo_put(out, cap, n, "return ") ||
            !oo_emit_expr(out, cap, n, g, m, s->e0, as_c) ||
            !oo_put(out, cap, n, ";\n"))
            return 0;
        return 1;
    }
    if (s->kind == ST_SET) {
        if (!oo_emit_name(out, cap, n, g, s->field, as_c) ||
            !oo_put(out, cap, n, " = ") ||
            !oo_emit_expr(out, cap, n, g, m, s->e0, as_c) ||
            !oo_put(out, cap, n, ";\n"))
            return 0;
        return 1;
    }
    if (s->kind == ST_ADD || s->kind == ST_SUB || s->kind == ST_MUL) {
        if (!oo_emit_name(out, cap, n, g, s->field, as_c) ||
            !oo_put(out, cap, n, " = ") ||
            !oo_emit_name(out, cap, n, g, s->field, as_c))
            return 0;
        if (s->kind == ST_ADD) {
            if (!oo_put(out, cap, n, " + "))
                return 0;
        } else if (s->kind == ST_SUB) {
            if (!oo_put(out, cap, n, " - "))
                return 0;
        } else if (!oo_put(out, cap, n, " * ")) {
            return 0;
        }
        if (!oo_put(out, cap, n, "(") ||
            !oo_emit_expr(out, cap, n, g, m, s->e0, as_c) ||
            !oo_put(out, cap, n, ");\n"))
            return 0;
        return 1;
    }
    if (s->kind == ST_INC) {
        if (!oo_emit_name(out, cap, n, g, s->field, as_c) ||
            !oo_put(out, cap, n, " = ") ||
            !oo_emit_name(out, cap, n, g, s->field, as_c) ||
            !oo_put(out, cap, n, " + 1;\n"))
            return 0;
        return 1;
    }
    if (s->kind == ST_DEC) {
        if (!oo_emit_name(out, cap, n, g, s->field, as_c) ||
            !oo_put(out, cap, n, " = ") ||
            !oo_emit_name(out, cap, n, g, s->field, as_c) ||
            !oo_put(out, cap, n, " - 1;\n"))
            return 0;
        return 1;
    }
    if (s->kind == ST_IF) {
        cmp = oo_cmp_sym(s->cmp);
        if (!cmp ||
            !oo_put(out, cap, n, "if (") ||
            !oo_emit_expr(out, cap, n, g, m, s->e0, as_c) ||
            !oo_put(out, cap, n, cmp) ||
            !oo_emit_expr(out, cap, n, g, m, s->e1, as_c) ||
            !oo_put(out, cap, n, ") {\n"))
            return 0;
        {
            u32 k;
            const char *inner = as_c ? "        " : "            ";
            for (k = 0; k < s->then_n; k++) {
                if (!oo_emit_stmt(out, cap, n, g, m, s->then_s + (int)k, as_c, inner))
                    return 0;
            }
            if (!oo_put(out, cap, n, ind) || !oo_put(out, cap, n, "}"))
                return 0;
            if (s->else_s >= 0) {
                if (!oo_put(out, cap, n, " else {\n"))
                    return 0;
                for (k = 0; k < s->else_n; k++) {
                    if (!oo_emit_stmt(out, cap, n, g, m, s->else_s + (int)k, as_c, inner))
                        return 0;
                }
                if (!oo_put(out, cap, n, ind) || !oo_put(out, cap, n, "}"))
                    return 0;
            }
        }
        return oo_put(out, cap, n, "\n");
    }
    return 0;
}

static int oo_emit_cpp(const OoProg *g, char *out, u32 cap)
{
    u32 n = 0, i, k, s;
    const char *kw = g->kind == GV3_OO_KIND_STRUCT ? "struct" : "class";
    if (!oo_put(out, cap, &n, "/* synthesized from specification */\n") ||
        !oo_put(out, cap, &n, kw) || !oo_put(out, cap, &n, " ") ||
        !oo_put(out, cap, &n, g->name) || !oo_put(out, cap, &n, " {\n"))
        return 0;
    if (g->kind == GV3_OO_KIND_CLASS) {
        if (!oo_put(out, cap, &n, "public:\n"))
            return 0;
    }
    for (i = 0; i < g->nfield; i++) {
        if (!oo_put(out, cap, &n, "    ") ||
            !oo_put(out, cap, &n, oo_ty_c(g->field[i].ty, g->lang)) ||
            !oo_put(out, cap, &n, " ") ||
            !oo_put(out, cap, &n, g->field[i].name) ||
            !oo_put(out, cap, &n, ";\n"))
            return 0;
    }
    if (!oo_put(out, cap, &n, "    ") || !oo_put(out, cap, &n, g->name) ||
        !oo_put(out, cap, &n, "()"))
        return 0;
    if (g->nfield) {
        if (!oo_put(out, cap, &n, " : "))
            return 0;
        for (i = 0; i < g->nfield; i++) {
            if (i && !oo_put(out, cap, &n, ", "))
                return 0;
            if (!oo_put(out, cap, &n, g->field[i].name) ||
                !oo_put(out, cap, &n, "(") ||
                !oo_put_i64(out, cap, &n, g->field[i].init) ||
                !oo_put(out, cap, &n, ")"))
                return 0;
        }
    }
    if (!oo_put(out, cap, &n, " {}\n"))
        return 0;
    for (i = 0; i < g->nmethod; i++) {
        const OoMethod *m = &g->method[i];
        if (!oo_put(out, cap, &n, "    ") ||
            !oo_put(out, cap, &n, oo_ty_c(m->rty, g->lang)) ||
            !oo_put(out, cap, &n, " ") ||
            !oo_put(out, cap, &n, m->name) ||
            !oo_put(out, cap, &n, "("))
            return 0;
        for (k = 0; k < m->nparam; k++) {
            if (k && !oo_put(out, cap, &n, ", "))
                return 0;
            if (!oo_put(out, cap, &n, oo_ty_c(m->ptype[k], g->lang)) ||
                !oo_put(out, cap, &n, " ") ||
                !oo_put(out, cap, &n, m->pname[k]))
                return 0;
        }
        if (!oo_put(out, cap, &n, ")"))
            return 0;
        if (!m->mutates && !oo_put(out, cap, &n, " const"))
            return 0;
        if (!oo_put(out, cap, &n, " {\n"))
            return 0;
        for (s = 0; s < m->nstmt; s++) {
            if (m->stmt[s].kind == ST_NONE)
                continue;
            if (oo_stmt_nested(m, (int)s))
                continue;
            if (!oo_emit_stmt(out, cap, &n, g, m, (int)s, 0, "        "))
                return 0;
        }
        if (!oo_method_has_ret(m)) {
            if (!oo_put(out, cap, &n, "        return 0;\n"))
                return 0;
        } else {
            u32 last = m->nstmt;
            while (last) {
                last--;
                if (oo_stmt_nested(m, (int)last))
                    continue;
                if (m->stmt[last].kind == ST_IF) {
                    int t, e;
                    int then_ret = 0, else_ret = 0;
                    if (m->stmt[last].then_n) {
                        t = m->stmt[last].then_s + (int)m->stmt[last].then_n - 1;
                        then_ret = t >= 0 && (u32)t < m->nstmt && m->stmt[t].kind == ST_RET;
                    }
                    if (m->stmt[last].else_n) {
                        e = m->stmt[last].else_s + (int)m->stmt[last].else_n - 1;
                        else_ret = e >= 0 && (u32)e < m->nstmt && m->stmt[e].kind == ST_RET;
                    }
                    if (!(then_ret && else_ret) && !oo_put(out, cap, &n, "        return 0;\n"))
                        return 0;
                    break;
                }
                if (m->stmt[last].kind == ST_RET)
                    break;
                if (!oo_put(out, cap, &n, "        return 0;\n"))
                    return 0;
                break;
            }
        }
        if (!oo_put(out, cap, &n, "    }\n"))
            return 0;
    }
    return oo_put(out, cap, &n, "};\n");
}

static int oo_emit_c(const OoProg *g, char *out, u32 cap)
{
    u32 n = 0, i, k, s;
    if (!oo_put(out, cap, &n, "/* synthesized from specification */\n") ||
        !oo_put(out, cap, &n, "typedef struct ") ||
        !oo_put(out, cap, &n, g->name) || !oo_put(out, cap, &n, " {\n"))
        return 0;
    for (i = 0; i < g->nfield; i++) {
        if (!oo_put(out, cap, &n, "    ") ||
            !oo_put(out, cap, &n, oo_ty_c(g->field[i].ty, g->lang)) ||
            !oo_put(out, cap, &n, " ") ||
            !oo_put(out, cap, &n, g->field[i].name) ||
            !oo_put(out, cap, &n, ";\n"))
            return 0;
    }
    if (!oo_put(out, cap, &n, "} ") || !oo_put(out, cap, &n, g->name) ||
        !oo_put(out, cap, &n, ";\n"))
        return 0;
    if (!oo_put(out, cap, &n, "static void ") ||
        !oo_put(out, cap, &n, g->name) ||
        !oo_put(out, cap, &n, "_init(") ||
        !oo_put(out, cap, &n, g->name) ||
        !oo_put(out, cap, &n, " *self) {\n"))
        return 0;
    for (i = 0; i < g->nfield; i++) {
        if (!oo_put(out, cap, &n, "    self->") ||
            !oo_put(out, cap, &n, g->field[i].name) ||
            !oo_put(out, cap, &n, " = ") ||
            !oo_put_i64(out, cap, &n, g->field[i].init) ||
            !oo_put(out, cap, &n, ";\n"))
            return 0;
    }
    if (!oo_put(out, cap, &n, "}\n"))
        return 0;
    for (i = 0; i < g->nmethod; i++) {
        const OoMethod *m = &g->method[i];
        int uses_self = 0;
        u32 e;
        for (e = 0; e < m->nexpr; e++) {
            if (m->expr[e].kind == EX_NAME && oo_field_index(g, m->expr[e].name) >= 0)
                uses_self = 1;
        }
        for (s = 0; s < m->nstmt; s++) {
            if (m->stmt[s].field[0])
                uses_self = 1;
        }
        if (!oo_put(out, cap, &n, "static ") ||
            !oo_put(out, cap, &n, oo_ty_c(m->rty, g->lang)) ||
            !oo_put(out, cap, &n, " ") ||
            !oo_put(out, cap, &n, g->name) ||
            !oo_put(out, cap, &n, "_") ||
            !oo_put(out, cap, &n, m->name) ||
            !oo_put(out, cap, &n, "(") ||
            !oo_put(out, cap, &n, g->name) ||
            !oo_put(out, cap, &n, " *self"))
            return 0;
        for (k = 0; k < m->nparam; k++) {
            if (!oo_put(out, cap, &n, ", ") ||
                !oo_put(out, cap, &n, oo_ty_c(m->ptype[k], g->lang)) ||
                !oo_put(out, cap, &n, " ") ||
                !oo_put(out, cap, &n, m->pname[k]))
                return 0;
        }
        if (!oo_put(out, cap, &n, ") {\n"))
            return 0;
        if (!uses_self && !oo_put(out, cap, &n, "    (void)self;\n"))
            return 0;
        for (s = 0; s < m->nstmt; s++) {
            if (oo_stmt_nested(m, (int)s))
                continue;
            if (!oo_emit_stmt(out, cap, &n, g, m, (int)s, 1, "    "))
                return 0;
        }
        if (!oo_put(out, cap, &n, "}\n"))
            return 0;
    }
    return 1;
}

int gv3_synth_oo(const char *spec, char *out, u32 cap)
{
    OoParse p;
    OoProg g;
    int rc;
    if (!spec || !out || cap < 32)
        return SEM_INVALID;
    out[0] = 0;
    oo_zero(&p, sizeof p);
    if (!oo_tokenize(&p, spec))
        return SEM_INVALID;
    rc = oo_parse_prog(&p, &g);
    if (rc != SEM_OK)
        return rc;
    if (g.lang == GV3_OO_LANG_CPP) {
        if (!oo_emit_cpp(&g, out, cap)) {
            out[0] = 0;
            return SEM_CAPACITY;
        }
    } else {
        if (!oo_emit_c(&g, out, cap)) {
            out[0] = 0;
            return SEM_CAPACITY;
        }
    }
    return SEM_OK;
}
