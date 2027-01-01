/* Specification-driven application generation. Kernel32 only, no CRT. */
#include "gv3_app_synth.h"

#define APP_TOK_MAX 360
#define APP_SPEC_MAX 4096
#define APP_STMT_MAX 16
#define APP_EXPR_MAX 48

enum {
    EX_NONE = 0, EX_NUM, EX_NAME, EX_ADD, EX_SUB, EX_MUL
};
enum {
    ST_NONE = 0, ST_SET, ST_ADD, ST_SUB, ST_MUL, ST_RET, ST_IF
};
enum {
    CMP_EQ = 1, CMP_NE, CMP_LT, CMP_GT, CMP_LE, CMP_GE
};

typedef struct {
    char text[GV3_APP_WORD];
    i64 num;
    u32 is_num;
} AppTok;

typedef struct {
    u32 kind;
    i64 num;
    char name[GV3_APP_WORD];
    int a, b;
} AppExpr;

typedef struct {
    u32 kind, cmp, then_n, else_n;
    char target[GV3_APP_WORD];
    int e0, e1, then_s, else_s;
} AppStmt;

typedef struct {
    char name[GV3_APP_WORD];
    u32 ty, init_set;
    i64 init;
} AppState;

typedef struct {
    char name[GV3_APP_WORD];
    u32 rty, nparam, nstmt, nexpr;
    char pname[GV3_APP_PARAM_MAX][GV3_APP_WORD];
    u32 ptype[GV3_APP_PARAM_MAX];
    AppStmt stmt[APP_STMT_MAX];
    AppExpr expr[APP_EXPR_MAX];
} AppCmd;

typedef struct {
    char cmd[GV3_APP_WORD];
    i64 arg[GV3_APP_PARAM_MAX];
    u32 nargs;
    i64 expect;
} AppEx;

typedef struct {
    u32 nstate, ncmd, nex, has_loop, has_header, has_impl, has_driver;
    char name[GV3_APP_WORD];
    char lname[GV3_APP_WORD];
    AppState state[GV3_APP_STATE_MAX];
    AppCmd cmd[GV3_APP_CMD_MAX];
    AppEx ex[GV3_APP_EX_MAX];
} AppProg;

typedef struct {
    const char *spec;
    AppTok tok[APP_TOK_MAX];
    u32 ntok;
    u32 i;
} AppParse;

static int app_stmt_nested(const AppCmd *f, int idx);

static void app_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 app_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static char app_low(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

static char app_up(char c)
{
    return (c >= 'a' && c <= 'z') ? (char)(c - 32) : c;
}

static int app_ieq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b && app_low(*a) == app_low(*b)) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static void app_copy(char *d, u32 cap, const char *s)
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

static void app_lower_copy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return;
    if (!s) {
        d[0] = 0;
        return;
    }
    while (s[i] && i + 1u < cap) {
        d[i] = app_low(s[i]);
        i++;
    }
    d[i] = 0;
}

static int app_id0(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static int app_id(char c)
{
    return app_id0(c) || (c >= '0' && c <= '9');
}

static int app_space(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' ||
           c == ',' || c == ';' || c == ':' || c == '(' || c == ')' ||
           c == '{' || c == '}' || c == '[' || c == ']' || c == '.';
}

static int app_i64_text(i64 v, char *out, u32 cap)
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

static int app_parse_i64(const char *s, i64 *out)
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

static int app_tok_add(AppParse *p, const char *t, i64 num, u32 is_num)
{
    if (p->ntok >= APP_TOK_MAX)
        return 0;
    app_copy(p->tok[p->ntok].text, GV3_APP_WORD, t);
    p->tok[p->ntok].num = num;
    p->tok[p->ntok].is_num = is_num;
    p->ntok++;
    return 1;
}

static int app_tokenize(AppParse *p, const char *spec)
{
    u32 i = 0, k;
    char buf[GV3_APP_WORD];
    i64 v;
    p->ntok = 0;
    p->i = 0;
    p->spec = spec;
    if (app_len(spec) >= APP_SPEC_MAX)
        return 0;
    while (spec[i]) {
        while (spec[i] && app_space(spec[i]))
            i++;
        if (!spec[i])
            break;
        if (spec[i] == '-' && spec[i + 1] == '>') {
            if (!app_tok_add(p, "->", 0, 0))
                return 0;
            i += 2;
            continue;
        }
        if (spec[i] == '=' && spec[i + 1] == '>') {
            if (!app_tok_add(p, "=>", 0, 0))
                return 0;
            i += 2;
            continue;
        }
        if (spec[i] == '-' && spec[i + 1] >= '0' && spec[i + 1] <= '9') {
            k = 0;
            buf[k++] = spec[i++];
            while (spec[i] >= '0' && spec[i] <= '9' && k + 1u < GV3_APP_WORD)
                buf[k++] = spec[i++];
            buf[k] = 0;
            if (!app_parse_i64(buf, &v) || !app_tok_add(p, buf, v, 1))
                return 0;
            continue;
        }
        if (spec[i] >= '0' && spec[i] <= '9') {
            k = 0;
            while (spec[i] >= '0' && spec[i] <= '9' && k + 1u < GV3_APP_WORD)
                buf[k++] = spec[i++];
            buf[k] = 0;
            if (!app_parse_i64(buf, &v) || !app_tok_add(p, buf, v, 1))
                return 0;
            continue;
        }
        if (app_id0(spec[i])) {
            k = 0;
            while (spec[i] && app_id(spec[i]) && k + 1u < GV3_APP_WORD)
                buf[k++] = spec[i++];
            buf[k] = 0;
            if (!app_tok_add(p, buf, 0, 0))
                return 0;
            continue;
        }
        buf[0] = spec[i++];
        buf[1] = 0;
        if (!app_tok_add(p, buf, 0, 0))
            return 0;
    }
    return p->ntok > 0;
}

static int app_reserved(const char *w)
{
    return app_ieq(w, "auto") || app_ieq(w, "break") || app_ieq(w, "case") ||
           app_ieq(w, "char") || app_ieq(w, "const") || app_ieq(w, "continue") ||
           app_ieq(w, "default") || app_ieq(w, "do") || app_ieq(w, "double") ||
           app_ieq(w, "else") || app_ieq(w, "enum") || app_ieq(w, "extern") ||
           app_ieq(w, "float") || app_ieq(w, "for") || app_ieq(w, "goto") ||
           app_ieq(w, "if") || app_ieq(w, "inline") || app_ieq(w, "int") ||
           app_ieq(w, "long") || app_ieq(w, "register") || app_ieq(w, "restrict") ||
           app_ieq(w, "return") || app_ieq(w, "short") || app_ieq(w, "signed") ||
           app_ieq(w, "sizeof") || app_ieq(w, "static") || app_ieq(w, "struct") ||
           app_ieq(w, "switch") || app_ieq(w, "typedef") || app_ieq(w, "union") ||
           app_ieq(w, "unsigned") || app_ieq(w, "void") || app_ieq(w, "volatile") ||
           app_ieq(w, "while") || app_ieq(w, "i64") || app_ieq(w, "u32") ||
           app_ieq(w, "app") || app_ieq(w, "application") || app_ieq(w, "command") ||
           app_ieq(w, "cmd") || app_ieq(w, "header") || app_ieq(w, "implementation") ||
           app_ieq(w, "driver") || app_ieq(w, "files") || app_ieq(w, "state") ||
           app_ieq(w, "example") || app_ieq(w, "examples") || app_ieq(w, "loop") ||
           app_ieq(w, "cli") || app_ieq(w, "init") || app_ieq(w, "dispatch") ||
           app_ieq(w, "run") || app_ieq(w, "contract");
}

static int app_ident_ok(const char *w)
{
    u32 i, n;
    if (!w || !w[0] || !app_id0(w[0]))
        return 0;
    n = app_len(w);
    if (!n || n >= GV3_APP_WORD)
        return 0;
    for (i = 1; i < n; i++) {
        if (!app_id(w[i]))
            return 0;
    }
    return !app_reserved(w);
}

static int app_type_word(const char *w, u32 *ty)
{
    if (app_ieq(w, "int") || app_ieq(w, "integer") || app_ieq(w, "ints") ||
        app_ieq(w, "integers")) {
        *ty = GV3_APP_TY_INT;
        return 1;
    }
    if (app_ieq(w, "i64")) {
        *ty = GV3_APP_TY_I64;
        return 1;
    }
    if (app_ieq(w, "u32") || app_ieq(w, "unsigned")) {
        *ty = GV3_APP_TY_U32;
        return 1;
    }
    if (app_ieq(w, "long")) {
        *ty = GV3_APP_TY_LONG;
        return 1;
    }
    return 0;
}

static int app_banned_lang(const char *w)
{
    return app_ieq(w, "python") || app_ieq(w, "python3") || app_ieq(w, "javascript") ||
           app_ieq(w, "js") || app_ieq(w, "java") || app_ieq(w, "rust") ||
           app_ieq(w, "ruby") || app_ieq(w, "php") || app_ieq(w, "typescript") ||
           app_ieq(w, "ts") || app_ieq(w, "csharp") || app_ieq(w, "golang") ||
           app_ieq(w, "go") || app_ieq(w, "kotlin") || app_ieq(w, "swift") ||
           app_ieq(w, "lua") || app_ieq(w, "haskell") || app_ieq(w, "masm") ||
           app_ieq(w, "asm") || app_ieq(w, "assembly") || app_ieq(w, "cpp") ||
           app_ieq(w, "cxx") || app_ieq(w, "cplusplus");
}

static int app_banned_feat(const char *w)
{
    return app_ieq(w, "float") || app_ieq(w, "double") || app_ieq(w, "string") ||
           app_ieq(w, "strings") || app_ieq(w, "pointer") || app_ieq(w, "pointers") ||
           app_ieq(w, "array") || app_ieq(w, "arrays") || app_ieq(w, "malloc") ||
           app_ieq(w, "class") || app_ieq(w, "struct") || app_ieq(w, "template") ||
           app_ieq(w, "thread") || app_ieq(w, "socket") || app_ieq(w, "fileio") ||
           app_ieq(w, "shader") || app_ieq(w, "window") || app_ieq(w, "gui") ||
           app_ieq(w, "repository") || app_ieq(w, "repo") || app_ieq(w, "network");
}

static int app_noise(const char *w)
{
    return app_ieq(w, "the") || app_ieq(w, "a") || app_ieq(w, "an") ||
           app_ieq(w, "with") || app_ieq(w, "please") || app_ieq(w, "write") ||
           app_ieq(w, "implement") || app_ieq(w, "create") || app_ieq(w, "make") ||
           app_ieq(w, "generate") || app_ieq(w, "emit") || app_ieq(w, "of") ||
           app_ieq(w, "and") || app_ieq(w, "that") || app_ieq(w, "which") ||
           app_ieq(w, "named") || app_ieq(w, "called") || app_ieq(w, "name") ||
           app_ieq(w, "lang") || app_ieq(w, "language") || app_ieq(w, "original") ||
           app_ieq(w, "compilable") || app_ieq(w, "source") || app_ieq(w, "code") ||
           app_ieq(w, "plus") || app_ieq(w, "containing") || app_ieq(w, "contains") ||
           app_ieq(w, "including") || app_ieq(w, "c") || app_ieq(w, "simple");
}

static const char *app_cur(const AppParse *p)
{
    if (p->i >= p->ntok)
        return "";
    return p->tok[p->i].text;
}

static int app_cur_num(const AppParse *p, i64 *out)
{
    if (p->i >= p->ntok || !p->tok[p->i].is_num)
        return 0;
    *out = p->tok[p->i].num;
    return 1;
}

static int app_eat(AppParse *p, const char *w)
{
    if (p->i < p->ntok && app_ieq(p->tok[p->i].text, w)) {
        p->i++;
        return 1;
    }
    return 0;
}

static int app_peek(const AppParse *p, const char *w)
{
    return p->i < p->ntok && app_ieq(p->tok[p->i].text, w);
}

static void app_skip_noise(AppParse *p)
{
    while (p->i < p->ntok && !p->tok[p->i].is_num && app_noise(p->tok[p->i].text))
        p->i++;
}

static int app_unsup_scan(const AppParse *p)
{
    u32 i;
    for (i = 0; i < p->ntok; i++) {
        if (p->tok[i].is_num)
            continue;
        if (app_banned_lang(p->tok[i].text) || app_banned_feat(p->tok[i].text))
            return 1;
    }
    return 0;
}

static int app_state_index(const AppProg *g, const char *name)
{
    u32 i;
    for (i = 0; i < g->nstate; i++) {
        if (app_ieq(g->state[i].name, name))
            return (int)i;
    }
    return -1;
}

static int app_cmd_index(const AppProg *g, const char *name)
{
    u32 i;
    for (i = 0; i < g->ncmd; i++) {
        if (app_ieq(g->cmd[i].name, name))
            return (int)i;
    }
    return -1;
}

static int app_param_index(const AppCmd *f, const char *name)
{
    u32 i;
    for (i = 0; i < f->nparam; i++) {
        if (app_ieq(f->pname[i], name))
            return (int)i;
    }
    return -1;
}

static int app_name_ok_use(const AppProg *g, const AppCmd *f, const char *name)
{
    return app_param_index(f, name) >= 0 || app_state_index(g, name) >= 0;
}

static int app_clause(const char *w)
{
    return app_ieq(w, "state") || app_ieq(w, "command") || app_ieq(w, "cmd") ||
           app_ieq(w, "example") || app_ieq(w, "examples") || app_ieq(w, "loop") ||
           app_ieq(w, "files") || app_ieq(w, "app") || app_ieq(w, "application") ||
           app_ieq(w, "header") || app_ieq(w, "implementation") ||
           app_ieq(w, "driver") || app_ieq(w, "cli");
}

static int app_stmt_start(const char *w)
{
    return app_ieq(w, "set") || app_ieq(w, "add") || app_ieq(w, "sub") ||
           app_ieq(w, "mul") || app_ieq(w, "return") || app_ieq(w, "if");
}

static int app_cmp_word(const char *w, u32 *cmp)
{
    if (app_ieq(w, "eq") || app_ieq(w, "==")) {
        *cmp = CMP_EQ;
        return 1;
    }
    if (app_ieq(w, "ne") || app_ieq(w, "!=")) {
        *cmp = CMP_NE;
        return 1;
    }
    if (app_ieq(w, "lt") || app_ieq(w, "<")) {
        *cmp = CMP_LT;
        return 1;
    }
    if (app_ieq(w, "gt") || app_ieq(w, ">")) {
        *cmp = CMP_GT;
        return 1;
    }
    if (app_ieq(w, "le") || app_ieq(w, "<=")) {
        *cmp = CMP_LE;
        return 1;
    }
    if (app_ieq(w, "ge") || app_ieq(w, ">=")) {
        *cmp = CMP_GE;
        return 1;
    }
    return 0;
}

static int app_expr_add(AppCmd *f, const AppExpr *e)
{
    if (f->nexpr >= APP_EXPR_MAX)
        return -1;
    f->expr[f->nexpr] = *e;
    return (int)f->nexpr++;
}

static int app_stmt_add(AppCmd *f, const AppStmt *s)
{
    if (f->nstmt >= APP_STMT_MAX)
        return -1;
    f->stmt[f->nstmt] = *s;
    return (int)f->nstmt++;
}

static int app_parse_expr(AppParse *p, const AppProg *g, AppCmd *f, int *out)
{
    AppExpr e;
    int a, b;
    app_zero(&e, sizeof e);
    if (p->i >= p->ntok)
        return SEM_INVALID;
    if (p->tok[p->i].is_num) {
        e.kind = EX_NUM;
        e.num = p->tok[p->i].num;
        p->i++;
        *out = app_expr_add(f, &e);
        return *out < 0 ? SEM_CAPACITY : SEM_OK;
    }
    if (app_ieq(app_cur(p), "add") || app_ieq(app_cur(p), "sub") ||
        app_ieq(app_cur(p), "mul")) {
        if (app_ieq(app_cur(p), "add"))
            e.kind = EX_ADD;
        else if (app_ieq(app_cur(p), "sub"))
            e.kind = EX_SUB;
        else
            e.kind = EX_MUL;
        p->i++;
        if (app_parse_expr(p, g, f, &a) != SEM_OK)
            return SEM_INVALID;
        if (app_parse_expr(p, g, f, &b) != SEM_OK)
            return SEM_INVALID;
        e.a = a;
        e.b = b;
        *out = app_expr_add(f, &e);
        return *out < 0 ? SEM_CAPACITY : SEM_OK;
    }
    if (!p->tok[p->i].is_num && app_ident_ok(app_cur(p))) {
        if (!app_name_ok_use(g, f, app_cur(p)))
            return SEM_INVALID;
        e.kind = EX_NAME;
        app_copy(e.name, GV3_APP_WORD, app_cur(p));
        p->i++;
        *out = app_expr_add(f, &e);
        return *out < 0 ? SEM_CAPACITY : SEM_OK;
    }
    return SEM_INVALID;
}

static int app_parse_stmt(AppParse *p, const AppProg *g, AppCmd *f, int *out);

static int app_parse_stmt(AppParse *p, const AppProg *g, AppCmd *f, int *out)
{
    AppStmt s;
    int e0, e1, then_s, else_s, rc;
    u32 then_n, else_n, cmp;
    app_zero(&s, sizeof s);
    if (p->i >= p->ntok)
        return SEM_INVALID;
    if (app_eat(p, "return")) {
        s.kind = ST_RET;
        rc = app_parse_expr(p, g, f, &e0);
        if (rc != SEM_OK)
            return rc;
        s.e0 = e0;
        *out = app_stmt_add(f, &s);
        return *out < 0 ? SEM_CAPACITY : SEM_OK;
    }
    if (app_peek(p, "set") || app_peek(p, "add") || app_peek(p, "sub") ||
        app_peek(p, "mul")) {
        if (app_eat(p, "set"))
            s.kind = ST_SET;
        else if (app_eat(p, "add"))
            s.kind = ST_ADD;
        else if (app_eat(p, "sub"))
            s.kind = ST_SUB;
        else {
            app_eat(p, "mul");
            s.kind = ST_MUL;
        }
        if (p->i >= p->ntok || p->tok[p->i].is_num || !app_ident_ok(app_cur(p)))
            return SEM_INVALID;
        if (app_state_index(g, app_cur(p)) < 0)
            return SEM_INVALID;
        app_copy(s.target, GV3_APP_WORD, app_cur(p));
        p->i++;
        rc = app_parse_expr(p, g, f, &e0);
        if (rc != SEM_OK)
            return rc;
        s.e0 = e0;
        *out = app_stmt_add(f, &s);
        return *out < 0 ? SEM_CAPACITY : SEM_OK;
    }
    if (app_eat(p, "if")) {
        s.kind = ST_IF;
        rc = app_parse_expr(p, g, f, &e0);
        if (rc != SEM_OK)
            return rc;
        if (!app_cmp_word(app_cur(p), &cmp))
            return SEM_INVALID;
        p->i++;
        rc = app_parse_expr(p, g, f, &e1);
        if (rc != SEM_OK)
            return rc;
        if (!app_eat(p, "then"))
            return SEM_INVALID;
        s.e0 = e0;
        s.e1 = e1;
        s.cmp = cmp;
        then_s = (int)f->nstmt;
        if (!app_stmt_start(app_cur(p)))
            return SEM_INVALID;
        rc = app_parse_stmt(p, g, f, &then_s);
        if (rc != SEM_OK)
            return rc;
        then_n = 1;
        s.then_s = then_s;
        s.then_n = then_n;
        if (app_eat(p, "else")) {
            else_s = (int)f->nstmt;
            if (!app_stmt_start(app_cur(p)))
                return SEM_INVALID;
            rc = app_parse_stmt(p, g, f, &else_s);
            if (rc != SEM_OK)
                return rc;
            else_n = 1;
            s.else_s = else_s;
            s.else_n = else_n;
        }
        *out = app_stmt_add(f, &s);
        return *out < 0 ? SEM_CAPACITY : SEM_OK;
    }
    return SEM_INVALID;
}

static int app_parse_cmd(AppParse *p, AppProg *g, int body)
{
    AppCmd *f;
    int idx, sid, rc;
    u32 ty;
    if (!app_eat(p, "command") && !app_eat(p, "cmd"))
        return SEM_INVALID;
    if (p->i >= p->ntok || p->tok[p->i].is_num || !app_ident_ok(app_cur(p)))
        return SEM_INVALID;
    idx = app_cmd_index(g, app_cur(p));
    if (!body) {
        if (idx >= 0)
            return SEM_CONFLICT;
        if (g->ncmd >= GV3_APP_CMD_MAX)
            return SEM_CAPACITY;
        f = &g->cmd[g->ncmd];
        app_zero(f, sizeof *f);
        app_copy(f->name, GV3_APP_WORD, app_cur(p));
        f->rty = GV3_APP_TY_I64;
        p->i++;
        if (app_eat(p, "takes") || app_eat(p, "take") || app_eat(p, "params")) {
            while (p->i < p->ntok && !app_peek(p, "returns") && !app_peek(p, "do") &&
                   !app_clause(app_cur(p))) {
                if (f->nparam >= GV3_APP_PARAM_MAX)
                    return SEM_CAPACITY;
                if (p->tok[p->i].is_num || !app_ident_ok(app_cur(p)))
                    return SEM_INVALID;
                if (app_param_index(f, app_cur(p)) >= 0)
                    return SEM_CONFLICT;
                app_copy(f->pname[f->nparam], GV3_APP_WORD, app_cur(p));
                p->i++;
                if (!app_type_word(app_cur(p), &ty))
                    return app_banned_lang(app_cur(p)) || app_banned_feat(app_cur(p))
                               ? SEM_UNKNOWN
                               : SEM_INVALID;
                f->ptype[f->nparam] = ty;
                f->nparam++;
                p->i++;
            }
        }
        if (app_eat(p, "returns") || app_eat(p, "return")) {
            if (!app_type_word(app_cur(p), &ty))
                return SEM_INVALID;
            f->rty = ty;
            p->i++;
        }
        if (!app_peek(p, "do"))
            return SEM_INVALID;
        g->ncmd++;
        return SEM_OK;
    }
    if (idx < 0)
        return SEM_INVALID;
    f = &g->cmd[idx];
    p->i++;
    while (p->i < p->ntok && !app_peek(p, "do"))
        p->i++;
    if (!app_eat(p, "do"))
        return SEM_INVALID;
    if (p->i >= p->ntok || app_clause(app_cur(p)))
        return SEM_INVALID;
    while (p->i < p->ntok && !app_clause(app_cur(p))) {
        if (!app_stmt_start(app_cur(p)))
            return SEM_INVALID;
        rc = app_parse_stmt(p, g, f, &sid);
        if (rc != SEM_OK)
            return rc;
    }
    if (!f->nstmt)
        return SEM_INVALID;
    return SEM_OK;
}

static int app_find_name(AppParse *p, char *out)
{
    u32 save = p->i;
    p->i = 0;
    app_skip_noise(p);
    while (p->i < p->ntok) {
        if (app_peek(p, "app") || app_peek(p, "application")) {
            p->i++;
            app_skip_noise(p);
            if (p->i < p->ntok && !p->tok[p->i].is_num && app_ident_ok(app_cur(p))) {
                app_copy(out, GV3_APP_WORD, app_cur(p));
                p->i = save;
                return 1;
            }
            p->i = save;
            return 0;
        }
        p->i++;
        app_skip_noise(p);
    }
    p->i = save;
    return 0;
}

static int app_parse_prog(AppParse *p, AppProg *g)
{
    u32 i, ty;
    i64 num;
    int rc;
    app_zero(g, sizeof *g);
    if (app_unsup_scan(p))
        return SEM_UNKNOWN;
    if (!app_find_name(p, g->name))
        return SEM_INVALID;
    if (app_len(g->name) > 20)
        return SEM_INVALID;
    app_lower_copy(g->lname, GV3_APP_WORD, g->name);

    p->i = 0;
    app_skip_noise(p);
    if (!app_eat(p, "app") && !app_eat(p, "application")) {
        /* name may follow leading noise/lang; require app keyword somewhere. */
        u32 found = 0;
        p->i = 0;
        while (p->i < p->ntok) {
            if (app_peek(p, "app") || app_peek(p, "application")) {
                found = 1;
                break;
            }
            if (!p->tok[p->i].is_num && !app_noise(p->tok[p->i].text) &&
                !app_ieq(p->tok[p->i].text, "files") &&
                !app_ieq(p->tok[p->i].text, "header") &&
                !app_ieq(p->tok[p->i].text, "implementation") &&
                !app_ieq(p->tok[p->i].text, "driver"))
                return SEM_INVALID;
            p->i++;
        }
        if (!found)
            return SEM_INVALID;
        p->i++;
        app_skip_noise(p);
        if (p->i >= p->ntok || p->tok[p->i].is_num || !app_ieq(app_cur(p), g->name))
            return SEM_INVALID;
        p->i++;
    } else {
        app_skip_noise(p);
        if (p->i >= p->ntok || !app_ieq(app_cur(p), g->name))
            return SEM_INVALID;
        p->i++;
    }

    while (p->i < p->ntok) {
        app_skip_noise(p);
        if (p->i >= p->ntok)
            break;
        if (app_eat(p, "files")) {
            while (p->i < p->ntok && (app_peek(p, "header") ||
                                      app_peek(p, "implementation") ||
                                      app_peek(p, "driver") ||
                                      app_noise(app_cur(p)))) {
                if (app_eat(p, "header"))
                    g->has_header = 1;
                else if (app_eat(p, "implementation"))
                    g->has_impl = 1;
                else if (app_eat(p, "driver"))
                    g->has_driver = 1;
                else
                    p->i++;
            }
            continue;
        }
        if (app_eat(p, "header")) {
            g->has_header = 1;
            continue;
        }
        if (app_eat(p, "implementation")) {
            g->has_impl = 1;
            continue;
        }
        if (app_eat(p, "driver")) {
            g->has_driver = 1;
            continue;
        }
        if (app_peek(p, "state")) {
            p->i++;
            if (g->nstate >= GV3_APP_STATE_MAX)
                return SEM_CAPACITY;
            if (p->i >= p->ntok || p->tok[p->i].is_num || !app_ident_ok(app_cur(p)))
                return SEM_INVALID;
            if (app_state_index(g, app_cur(p)) >= 0)
                return SEM_CONFLICT;
            app_copy(g->state[g->nstate].name, GV3_APP_WORD, app_cur(p));
            p->i++;
            if (!app_type_word(app_cur(p), &ty))
                return SEM_UNKNOWN;
            g->state[g->nstate].ty = ty;
            p->i++;
            g->state[g->nstate].init = 0;
            g->state[g->nstate].init_set = 1;
            if (app_eat(p, "init") || app_eat(p, "starts") || app_eat(p, "start")) {
                if (!app_cur_num(p, &num) && !app_parse_i64(app_cur(p), &num))
                    return SEM_INVALID;
                g->state[g->nstate].init = num;
                p->i++;
            }
            g->nstate++;
            continue;
        }
        if (app_peek(p, "command") || app_peek(p, "cmd")) {
            rc = app_parse_cmd(p, g, 0);
            if (rc != SEM_OK)
                return rc;
            if (!app_eat(p, "do"))
                return SEM_INVALID;
            while (p->i < p->ntok && !app_clause(app_cur(p)))
                p->i++;
            continue;
        }
        if (app_eat(p, "loop")) {
            if (!app_eat(p, "cli") && !app_eat(p, "command") && !app_eat(p, "commands"))
                return SEM_INVALID;
            g->has_loop = 1;
            continue;
        }
        if (app_eat(p, "cli")) {
            if (!app_eat(p, "loop") && !app_peek(p, "command") &&
                !app_peek(p, "commands") && !app_clause(app_cur(p)) &&
                p->i < p->ntok && !app_noise(app_cur(p)))
                return SEM_INVALID;
            app_eat(p, "loop");
            g->has_loop = 1;
            continue;
        }
        if (app_peek(p, "example") || app_peek(p, "examples")) {
            p->i++;
            if (app_peek(p, "examples") || app_peek(p, "example"))
                p->i++;
            while (p->i < p->ntok && !app_clause(app_cur(p))) {
                AppEx *ex;
                int ci;
                if (g->nex >= GV3_APP_EX_MAX)
                    return SEM_CAPACITY;
                if (p->tok[p->i].is_num)
                    return SEM_INVALID;
                ci = app_cmd_index(g, app_cur(p));
                if (ci < 0)
                    return SEM_INVALID;
                ex = &g->ex[g->nex];
                app_zero(ex, sizeof *ex);
                app_copy(ex->cmd, GV3_APP_WORD, g->cmd[ci].name);
                p->i++;
                ex->nargs = 0;
                while (ex->nargs < g->cmd[ci].nparam) {
                    if (!app_cur_num(p, &num) && !app_parse_i64(app_cur(p), &num))
                        return SEM_INVALID;
                    ex->arg[ex->nargs++] = num;
                    p->i++;
                }
                if (ex->nargs != g->cmd[ci].nparam)
                    return SEM_INVALID;
                if (!app_eat(p, "->") && !app_eat(p, "=>") && !app_eat(p, "returns") &&
                    !app_eat(p, "expect"))
                    return SEM_INVALID;
                if (!app_cur_num(p, &num) && !app_parse_i64(app_cur(p), &num))
                    return SEM_INVALID;
                ex->expect = num;
                p->i++;
                g->nex++;
            }
            continue;
        }
        return SEM_INVALID;
    }

    if (!g->has_header || !g->has_impl || !g->has_driver)
        return SEM_INVALID;
    if (g->nstate < 1 || g->ncmd < 2 || !g->has_loop || g->nex < 1)
        return SEM_INVALID;

    p->i = 0;
    while (p->i < p->ntok) {
        if (app_peek(p, "command") || app_peek(p, "cmd")) {
            rc = app_parse_cmd(p, g, 1);
            if (rc != SEM_OK)
                return rc;
            continue;
        }
        p->i++;
    }
    for (i = 0; i < g->ncmd; i++) {
        u32 k;
        if (!g->cmd[i].nstmt)
            return SEM_INVALID;
        if (app_state_index(g, g->cmd[i].name) >= 0)
            return SEM_CONFLICT;
        for (k = 0; k < g->cmd[i].nparam; k++) {
            if (app_state_index(g, g->cmd[i].pname[k]) >= 0)
                return SEM_CONFLICT;
        }
    }
    return SEM_OK;
}

static int app_put(char *out, u32 cap, u32 *n, const char *s)
{
    if (!out || !n || !s)
        return 0;
    while (*s) {
        if (*n + 1u >= cap)
            return 0;
        out[(*n)++] = *s++;
    }
    out[*n] = 0;
    return 1;
}

static int app_put_i64(char *out, u32 cap, u32 *n, i64 v)
{
    char t[24];
    if (!app_i64_text(v, t, sizeof t))
        return 0;
    return app_put(out, cap, n, t);
}

static const char *app_ty_c(u32 ty)
{
    if (ty == GV3_APP_TY_U32)
        return "unsigned int";
    if (ty == GV3_APP_TY_I64)
        return "long long";
    if (ty == GV3_APP_TY_LONG)
        return "long";
    return "int";
}

static int app_emit_sym(char *out, u32 cap, u32 *n, const AppProg *g, const char *fn)
{
    return app_put(out, cap, n, g->lname) &&
           app_put(out, cap, n, "_") &&
           app_put(out, cap, n, fn);
}

static int app_emit_cmd_proto(char *out, u32 cap, u32 *n, const AppProg *g,
                              const AppCmd *f, int semi)
{
    u32 k;
    if (!app_put(out, cap, n, app_ty_c(f->rty)) ||
        !app_put(out, cap, n, " ") ||
        !app_emit_sym(out, cap, n, g, f->name) ||
        !app_put(out, cap, n, "("))
        return 0;
    if (!f->nparam) {
        if (!app_put(out, cap, n, "void"))
            return 0;
    } else {
        for (k = 0; k < f->nparam; k++) {
            if (k && !app_put(out, cap, n, ", "))
                return 0;
            if (!app_put(out, cap, n, app_ty_c(f->ptype[k])) ||
                !app_put(out, cap, n, " ") ||
                !app_put(out, cap, n, f->pname[k]))
                return 0;
        }
    }
    if (!app_put(out, cap, n, ")"))
        return 0;
    if (semi && !app_put(out, cap, n, ";"))
        return 0;
    return 1;
}

static int app_emit_expr(char *out, u32 cap, u32 *n, const AppCmd *f, int id, u32 depth)
{
    const AppExpr *e;
    if (!f || id < 0 || (u32)id >= f->nexpr || depth > 24)
        return 0;
    e = &f->expr[id];
    if (e->kind == EX_NUM)
        return app_put_i64(out, cap, n, e->num);
    if (e->kind == EX_NAME)
        return app_put(out, cap, n, e->name);
    if (!app_put(out, cap, n, "(") ||
        !app_emit_expr(out, cap, n, f, e->a, depth + 1))
        return 0;
    if (e->kind == EX_ADD && !app_put(out, cap, n, " + "))
        return 0;
    if (e->kind == EX_SUB && !app_put(out, cap, n, " - "))
        return 0;
    if (e->kind == EX_MUL && !app_put(out, cap, n, " * "))
        return 0;
    if (e->kind != EX_ADD && e->kind != EX_SUB && e->kind != EX_MUL)
        return 0;
    return app_emit_expr(out, cap, n, f, e->b, depth + 1) &&
           app_put(out, cap, n, ")");
}

static const char *app_cmp_c(u32 cmp)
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

static int app_stmt_nested(const AppCmd *f, int idx)
{
    u32 i, k;
    for (i = 0; i < f->nstmt; i++) {
        if (f->stmt[i].kind != ST_IF)
            continue;
        for (k = 0; k < f->stmt[i].then_n; k++) {
            if (f->stmt[i].then_s + (int)k == idx)
                return 1;
        }
        for (k = 0; k < f->stmt[i].else_n; k++) {
            if (f->stmt[i].else_s + (int)k == idx)
                return 1;
        }
    }
    return 0;
}

static int app_block_returns(const AppCmd *f, int start, u32 n)
{
    u32 k;
    if (!n)
        return 0;
    for (k = 0; k < n; k++) {
        int idx = start + (int)k;
        if (idx < 0 || (u32)idx >= f->nstmt)
            return 0;
        if (f->stmt[idx].kind == ST_RET)
            return 1;
        if (f->stmt[idx].kind == ST_IF &&
            app_block_returns(f, f->stmt[idx].then_s, f->stmt[idx].then_n) &&
            app_block_returns(f, f->stmt[idx].else_s, f->stmt[idx].else_n))
            return 1;
    }
    return 0;
}

static int app_emit_stmt(char *out, u32 cap, u32 *n, const AppCmd *f, int idx, const char *ind)
{
    const AppStmt *s;
    const char *op;
    u32 k;
    if (idx < 0 || (u32)idx >= f->nstmt)
        return 0;
    s = &f->stmt[idx];
    if (!app_put(out, cap, n, ind))
        return 0;
    if (s->kind == ST_RET) {
        if (!app_put(out, cap, n, "return ") ||
            !app_emit_expr(out, cap, n, f, s->e0, 0) ||
            !app_put(out, cap, n, ";\n"))
            return 0;
        return 1;
    }
    if (s->kind == ST_SET || s->kind == ST_ADD || s->kind == ST_SUB || s->kind == ST_MUL) {
        if (!app_put(out, cap, n, s->target) || !app_put(out, cap, n, " = "))
            return 0;
        if (s->kind == ST_SET) {
            if (!app_emit_expr(out, cap, n, f, s->e0, 0))
                return 0;
        } else {
            if (!app_put(out, cap, n, s->target) ||
                !app_put(out, cap, n, s->kind == ST_ADD ? " + (" :
                         s->kind == ST_SUB ? " - (" : " * (") ||
                !app_emit_expr(out, cap, n, f, s->e0, 0) ||
                !app_put(out, cap, n, ")"))
                return 0;
        }
        return app_put(out, cap, n, ";\n");
    }
    if (s->kind == ST_IF) {
        op = app_cmp_c(s->cmp);
        if (!op || !app_put(out, cap, n, "if (") ||
            !app_emit_expr(out, cap, n, f, s->e0, 0) ||
            !app_put(out, cap, n, op) ||
            !app_emit_expr(out, cap, n, f, s->e1, 0) ||
            !app_put(out, cap, n, ") {\n"))
            return 0;
        for (k = 0; k < s->then_n; k++) {
            char nested[40];
            u32 t = 0;
            nested[0] = 0;
            if (!app_put(nested, sizeof nested, &t, ind) ||
                !app_put(nested, sizeof nested, &t, "    "))
                return 0;
            if (!app_emit_stmt(out, cap, n, f, s->then_s + (int)k, nested))
                return 0;
        }
        if (!app_put(out, cap, n, ind) || !app_put(out, cap, n, "}"))
            return 0;
        if (s->else_n) {
            if (!app_put(out, cap, n, " else {\n"))
                return 0;
            for (k = 0; k < s->else_n; k++) {
                char nested[40];
                u32 t = 0;
                nested[0] = 0;
                if (!app_put(nested, sizeof nested, &t, ind) ||
                    !app_put(nested, sizeof nested, &t, "    "))
                    return 0;
                if (!app_emit_stmt(out, cap, n, f, s->else_s + (int)k, nested))
                    return 0;
            }
            if (!app_put(out, cap, n, ind) || !app_put(out, cap, n, "}"))
                return 0;
        }
        return app_put(out, cap, n, "\n");
    }
    return 0;
}

static int app_name_used(const AppCmd *f, const char *name)
{
    u32 i;
    for (i = 0; i < f->nexpr; i++) {
        if (f->expr[i].kind == EX_NAME && app_ieq(f->expr[i].name, name))
            return 1;
    }
    return 0;
}

static int app_quit_name(const AppProg *g, char *out)
{
    u32 i;
    for (i = 0; i < g->ncmd; i++) {
        if (app_ieq(g->cmd[i].name, "quit") || app_ieq(g->cmd[i].name, "exit") ||
            app_ieq(g->cmd[i].name, "stop")) {
            app_copy(out, GV3_APP_WORD, g->cmd[i].name);
            return 1;
        }
    }
    out[0] = 0;
    return 0;
}

static int app_any_params(const AppProg *g)
{
    u32 i;
    for (i = 0; i < g->ncmd; i++) {
        if (g->cmd[i].nparam)
            return 1;
    }
    return 0;
}

static int app_emit_header(const AppProg *g, char *out, u32 cap, u32 *len)
{
    u32 n = 0, i, k;
    char guard[GV3_APP_WORD + 8];
    if (!out || cap < 32)
        return 0;
    out[0] = 0;
    for (k = 0; g->lname[k] && k + 5u < sizeof guard; k++)
        guard[k] = app_up(g->lname[k]);
    guard[k++] = '_';
    guard[k++] = 'A';
    guard[k++] = 'P';
    guard[k++] = 'P';
    guard[k++] = '_';
    guard[k++] = 'H';
    guard[k] = 0;
    if (!app_put(out, cap, &n, "/* generated app ") ||
        !app_put(out, cap, &n, g->name) ||
        !app_put(out, cap, &n, " */\n#ifndef ") ||
        !app_put(out, cap, &n, guard) ||
        !app_put(out, cap, &n, "\n#define ") ||
        !app_put(out, cap, &n, guard) ||
        !app_put(out, cap, &n, "\nvoid "))
        return 0;
    if (!app_emit_sym(out, cap, &n, g, "init") ||
        !app_put(out, cap, &n, "(void);\n"))
        return 0;
    for (i = 0; i < g->ncmd; i++) {
        if (!app_emit_cmd_proto(out, cap, &n, g, &g->cmd[i], 1) ||
            !app_put(out, cap, &n, "\n"))
            return 0;
    }
    if (!app_put(out, cap, &n, "long long ") ||
        !app_emit_sym(out, cap, &n, g, "dispatch") ||
        !app_put(out, cap, &n, "(const char *cmd, const long long *args, unsigned int nargs, int *ok);\nint ") ||
        !app_emit_sym(out, cap, &n, g, "cli") ||
        !app_put(out, cap, &n, "(const char *script, long long *last);\nint ") ||
        !app_emit_sym(out, cap, &n, g, "run") ||
        !app_put(out, cap, &n, "(void);\n#endif\n"))
        return 0;
    *len = n;
    return 1;
}

static int app_emit_helpers(const AppProg *g, char *out, u32 cap, u32 *n)
{
    u32 i, k;
    char qn[GV3_APP_WORD];
    if (!app_put(out, cap, n, "static int ") ||
        !app_emit_sym(out, cap, n, g, "streq") ||
        !app_put(out, cap, n, "(const char *a, const char *b) {\n"
                             "    if (!a || !b) return 0;\n"
                             "    while (*a && *b && *a == *b) { a++; b++; }\n"
                             "    return *a == 0 && *b == 0;\n}\n"))
        return 0;
    if (!app_put(out, cap, n, "static int ") ||
        !app_emit_sym(out, cap, n, g, "parse_i64") ||
        !app_put(out, cap, n, "(const char *s, long long *out) {\n"
                             "    unsigned int i = 0;\n"
                             "    int neg = 0;\n"
                             "    unsigned long long v = 0;\n"
                             "    if (!s || !s[0] || !out) return 0;\n"
                             "    if (s[0] == '-') { neg = 1; i = 1; if (!s[1]) return 0; }\n"
                             "    while (s[i]) {\n"
                             "        if (s[i] < '0' || s[i] > '9') return 0;\n"
                             "        v = v * 10ULL + (unsigned long long)(s[i] - '0');\n"
                             "        i++;\n"
                             "    }\n"
                             "    *out = neg ? -(long long)v : (long long)v;\n"
                             "    return 1;\n}\n"))
        return 0;
    if (!app_put(out, cap, n, "static unsigned int ") ||
        !app_emit_sym(out, cap, n, g, "arity") ||
        !app_put(out, cap, n, "(const char *cmd) {\n"))
        return 0;
    for (i = 0; i < g->ncmd; i++) {
        if (!app_put(out, cap, n, "    if (") ||
            !app_emit_sym(out, cap, n, g, "streq") ||
            !app_put(out, cap, n, "(cmd, \"") ||
            !app_put(out, cap, n, g->cmd[i].name) ||
            !app_put(out, cap, n, "\")) return ") ||
            !app_put_i64(out, cap, n, (i64)g->cmd[i].nparam) ||
            !app_put(out, cap, n, ";\n"))
            return 0;
    }
    if (!app_put(out, cap, n, "    return 99;\n}\n"))
        return 0;

    if (!app_put(out, cap, n, "long long ") ||
        !app_emit_sym(out, cap, n, g, "dispatch") ||
        !app_put(out, cap, n, "(const char *cmd, const long long *args, unsigned int nargs, int *ok) {\n"
                             "    if (ok) *ok = 0;\n"
                             "    if (!cmd) return 0;\n"))
        return 0;
    if (!app_any_params(g)) {
        if (!app_put(out, cap, n, "    (void)args;\n    (void)nargs;\n"))
            return 0;
    }
    for (i = 0; i < g->ncmd; i++) {
        if (!app_put(out, cap, n, "    if (") ||
            !app_emit_sym(out, cap, n, g, "streq") ||
            !app_put(out, cap, n, "(cmd, \"") ||
            !app_put(out, cap, n, g->cmd[i].name) ||
            !app_put(out, cap, n, "\")) {\n        if (nargs != ") ||
            !app_put_i64(out, cap, n, (i64)g->cmd[i].nparam) ||
            !app_put(out, cap, n, ") return 0;\n"))
            return 0;
        if (g->cmd[i].nparam) {
            if (!app_put(out, cap, n, "        if (!args) return 0;\n"))
                return 0;
        }
        if (!app_put(out, cap, n, "        if (ok) *ok = 1;\n        return ") ||
            !app_emit_sym(out, cap, n, g, g->cmd[i].name) ||
            !app_put(out, cap, n, "("))
            return 0;
        if (!g->cmd[i].nparam) {
            if (!app_put(out, cap, n, ");\n    }\n"))
                return 0;
        } else {
            for (k = 0; k < g->cmd[i].nparam; k++) {
                if (k && !app_put(out, cap, n, ", "))
                    return 0;
                if (!app_put(out, cap, n, "(") ||
                    !app_put(out, cap, n, app_ty_c(g->cmd[i].ptype[k])) ||
                    !app_put(out, cap, n, ")args[") ||
                    !app_put_i64(out, cap, n, (i64)k) ||
                    !app_put(out, cap, n, "]"))
                    return 0;
            }
            if (!app_put(out, cap, n, ");\n    }\n"))
                return 0;
        }
    }
    if (!app_put(out, cap, n, "    return 0;\n}\n"))
        return 0;

    if (!app_put(out, cap, n, "int ") ||
        !app_emit_sym(out, cap, n, g, "cli") ||
        !app_put(out, cap, n, "(const char *script, long long *last) {\n"
                             "    unsigned int i = 0, k, nargs, t;\n"
                             "    char word[32];\n"
                             "    char num[24];\n"
                             "    long long args[4];\n"
                             "    long long r = 0;\n"
                             "    int ok;\n"
                             "    if (!script) return 1;\n"
                             "    while (script[i]) {\n"
                             "        while (script[i] == ' ' || script[i] == '\\t' || script[i] == '\\n' || script[i] == '\\r') i++;\n"
                             "        if (!script[i]) break;\n"
                             "        k = 0;\n"
                             "        while (script[i] && script[i] != ' ' && script[i] != '\\t' && script[i] != '\\n' && script[i] != '\\r' && k + 1u < 32u)\n"
                             "            word[k++] = script[i++];\n"
                             "        word[k] = 0;\n"
                             "        nargs = ") ||
        !app_emit_sym(out, cap, n, g, "arity") ||
        !app_put(out, cap, n, "(word);\n"
                             "        if (nargs > 4u) return 1;\n"
                             "        for (k = 0; k < nargs; k++) {\n"
                             "            while (script[i] == ' ' || script[i] == '\\t' || script[i] == '\\n' || script[i] == '\\r') i++;\n"
                             "            t = 0;\n"
                             "            if (script[i] == '-') num[t++] = script[i++];\n"
                             "            if (script[i] < '0' || script[i] > '9') return 1;\n"
                             "            while (script[i] >= '0' && script[i] <= '9' && t + 1u < 24u)\n"
                             "                num[t++] = script[i++];\n"
                             "            num[t] = 0;\n"
                             "            if (!") ||
        !app_emit_sym(out, cap, n, g, "parse_i64") ||
        !app_put(out, cap, n, "(num, &args[k])) return 1;\n"
                             "        }\n"
                             "        r = ") ||
        !app_emit_sym(out, cap, n, g, "dispatch") ||
        !app_put(out, cap, n, "(word, args, nargs, &ok);\n"
                             "        if (!ok) return 1;\n"))
        return 0;
    if (app_quit_name(g, qn)) {
        if (!app_put(out, cap, n, "        if (") ||
            !app_emit_sym(out, cap, n, g, "streq") ||
            !app_put(out, cap, n, "(word, \"") ||
            !app_put(out, cap, n, qn) ||
            !app_put(out, cap, n, "\")) break;\n"))
            return 0;
    }
    if (!app_put(out, cap, n, "    }\n    if (last) *last = r;\n    return 0;\n}\n"))
        return 0;

    if (!app_put(out, cap, n, "int ") ||
        !app_emit_sym(out, cap, n, g, "run") ||
        !app_put(out, cap, n, "(void) {\n"
                             "    char line[128];\n"
                             "    DWORD nread, w;\n"
                             "    unsigned int i;\n"
                             "    long long last = 0;\n"
                             "    HANDLE hin = GetStdHandle(STD_INPUT_HANDLE);\n"
                             "    HANDLE hout = GetStdHandle(STD_OUTPUT_HANDLE);\n"
                             "    ") ||
        !app_emit_sym(out, cap, n, g, "init") ||
        !app_put(out, cap, n, "();\n"
                             "    for (;;) {\n"
                             "        nread = 0;\n"
                             "        if (!ReadFile(hin, line, 127, &nread, 0) || nread == 0) break;\n"
                             "        line[nread] = 0;\n"
                             "        i = 0;\n"
                             "        while (line[i]) {\n"
                             "            if (line[i] == '\\n' || line[i] == '\\r') { line[i] = 0; break; }\n"
                             "            i++;\n"
                             "        }\n"
                             "        if (") ||
        !app_emit_sym(out, cap, n, g, "cli") ||
        !app_put(out, cap, n, "(line, &last) != 0) return 1;\n"
                             "        {\n"
                             "            char msg[8];\n"
                             "            w = 0;\n"
                             "            msg[0] = 'o'; msg[1] = 'k'; msg[2] = '\\n'; msg[3] = 0;\n"
                             "            WriteFile(hout, msg, 3, &w, 0);\n"
                             "        }\n"))
        return 0;
    if (app_quit_name(g, qn)) {
        if (!app_put(out, cap, n, "        {\n"
                                 "            unsigned int j = 0;\n"
                                 "            while (line[j] == ' ') j++;\n"
                                 "            if (") ||
            !app_emit_sym(out, cap, n, g, "streq") ||
            !app_put(out, cap, n, "(line + j, \"") ||
            !app_put(out, cap, n, qn) ||
            !app_put(out, cap, n, "\")) return 0;\n"
                                 "        }\n"))
            return 0;
    }
    if (!app_put(out, cap, n, "    }\n    return 0;\n}\n"))
        return 0;
    return 1;
}

static int app_emit_impl(const AppProg *g, char *out, u32 cap, u32 *len)
{
    u32 n = 0, i, k, s;
    if (!out || cap < 32)
        return 0;
    out[0] = 0;
    if (!app_put(out, cap, &n, "/* generated app ") ||
        !app_put(out, cap, &n, g->name) ||
        !app_put(out, cap, &n, " */\n#define WIN32_LEAN_AND_MEAN\n#include <windows.h>\n#include \"") ||
        !app_put(out, cap, &n, g->lname) ||
        !app_put(out, cap, &n, ".h\"\n"))
        return 0;
    for (i = 0; i < g->nstate; i++) {
        if (!app_put(out, cap, &n, "static ") ||
            !app_put(out, cap, &n, app_ty_c(g->state[i].ty)) ||
            !app_put(out, cap, &n, " ") ||
            !app_put(out, cap, &n, g->state[i].name) ||
            !app_put(out, cap, &n, " = ") ||
            !app_put_i64(out, cap, &n, g->state[i].init) ||
            !app_put(out, cap, &n, ";\n"))
            return 0;
    }
    if (!app_put(out, cap, &n, "void ") ||
        !app_emit_sym(out, cap, &n, g, "init") ||
        !app_put(out, cap, &n, "(void) {\n"))
        return 0;
    for (i = 0; i < g->nstate; i++) {
        if (!app_put(out, cap, &n, "    ") ||
            !app_put(out, cap, &n, g->state[i].name) ||
            !app_put(out, cap, &n, " = ") ||
            !app_put_i64(out, cap, &n, g->state[i].init) ||
            !app_put(out, cap, &n, ";\n"))
            return 0;
    }
    if (!app_put(out, cap, &n, "}\n"))
        return 0;
    for (i = 0; i < g->ncmd; i++) {
        const AppCmd *f = &g->cmd[i];
        int saw_ret = 0;
        if (!app_emit_cmd_proto(out, cap, &n, g, f, 0) ||
            !app_put(out, cap, &n, " {\n"))
            return 0;
        for (k = 0; k < f->nparam; k++) {
            if (!app_name_used(f, f->pname[k])) {
                if (!app_put(out, cap, &n, "    (void)") ||
                    !app_put(out, cap, &n, f->pname[k]) ||
                    !app_put(out, cap, &n, ";\n"))
                    return 0;
            }
        }
        for (s = 0; s < f->nstmt; s++) {
            if (app_stmt_nested(f, (int)s))
                continue;
            if (!app_emit_stmt(out, cap, &n, f, (int)s, "    "))
                return 0;
            if (f->stmt[s].kind == ST_RET)
                saw_ret = 1;
            if (f->stmt[s].kind == ST_IF &&
                app_block_returns(f, f->stmt[s].then_s, f->stmt[s].then_n) &&
                f->stmt[s].else_n &&
                app_block_returns(f, f->stmt[s].else_s, f->stmt[s].else_n))
                saw_ret = 1;
        }
        if (!saw_ret) {
            if (!app_put(out, cap, &n, "    return ") ||
                !app_put(out, cap, &n, g->state[0].name) ||
                !app_put(out, cap, &n, ";\n"))
                return 0;
        }
        if (!app_put(out, cap, &n, "}\n"))
            return 0;
    }
    if (!app_emit_helpers(g, out, cap, &n))
        return 0;
    *len = n;
    return 1;
}

static int app_emit_script(const AppProg *g, char *out, u32 cap)
{
    u32 n = 0, i, k;
    out[0] = 0;
    for (i = 0; i < g->nex; i++) {
        if (i && !app_put(out, cap, &n, " "))
            return 0;
        if (!app_put(out, cap, &n, g->ex[i].cmd))
            return 0;
        for (k = 0; k < g->ex[i].nargs; k++) {
            if (!app_put(out, cap, &n, " ") ||
                !app_put_i64(out, cap, &n, g->ex[i].arg[k]))
                return 0;
        }
    }
    return 1;
}

static int app_emit_driver(const AppProg *g, char *out, u32 cap, u32 *len)
{
    u32 n = 0, i, k;
    int ci;
    char script[512];
    if (!out || cap < 32)
        return 0;
    out[0] = 0;
    if (!app_emit_script(g, script, sizeof script))
        return 0;
    if (!app_put(out, cap, &n, "/* generated app driver for ") ||
        !app_put(out, cap, &n, g->name) ||
        !app_put(out, cap, &n, " */\n#include \"") ||
        !app_put(out, cap, &n, g->lname) ||
        !app_put(out, cap, &n, ".h\"\n\nint ") ||
        !app_put(out, cap, &n, g->lname) ||
        !app_put(out, cap, &n, "_contract(void) {\n    ") ||
        !app_emit_sym(out, cap, &n, g, "init") ||
        !app_put(out, cap, &n, "();\n"))
        return 0;
    for (i = 0; i < g->nex; i++) {
        ci = app_cmd_index(g, g->ex[i].cmd);
        if (ci < 0)
            return 0;
        if (!app_put(out, cap, &n, "    if (") ||
            !app_emit_sym(out, cap, &n, g, g->cmd[ci].name) ||
            !app_put(out, cap, &n, "("))
            return 0;
        for (k = 0; k < g->ex[i].nargs; k++) {
            if (k && !app_put(out, cap, &n, ", "))
                return 0;
            if (!app_put_i64(out, cap, &n, g->ex[i].arg[k]))
                return 0;
        }
        if (!app_put(out, cap, &n, ") != ") ||
            !app_put_i64(out, cap, &n, g->ex[i].expect) ||
            !app_put(out, cap, &n, ") return ") ||
            !app_put_i64(out, cap, &n, (i64)(i + 1u)) ||
            !app_put(out, cap, &n, ";\n"))
            return 0;
    }
    if (!app_put(out, cap, &n, "    return 0;\n}\n\nint main(void) {\n    long long last = 0;\n    if (") ||
        !app_put(out, cap, &n, g->lname) ||
        !app_put(out, cap, &n, "_contract() != 0) return 10;\n    ") ||
        !app_emit_sym(out, cap, &n, g, "init") ||
        !app_put(out, cap, &n, "();\n    if (") ||
        !app_emit_sym(out, cap, &n, g, "cli") ||
        !app_put(out, cap, &n, "(\"") ||
        !app_put(out, cap, &n, script) ||
        !app_put(out, cap, &n, "\", &last) != 0) return 11;\n    if (last != ") ||
        !app_put_i64(out, cap, &n, g->ex[g->nex - 1u].expect) ||
        !app_put(out, cap, &n, ") return 12;\n    return 0;\n}\n"))
        return 0;
    *len = n;
    return 1;
}

static void app_clear_out(char *hsrc, char *csrc, char *dsrc, Gv3AppInfo *info)
{
    if (hsrc)
        hsrc[0] = 0;
    if (csrc)
        csrc[0] = 0;
    if (dsrc)
        dsrc[0] = 0;
    if (info)
        app_zero(info, sizeof *info);
}

static void app_fill_names(const AppProg *g, Gv3AppInfo *info)
{
    u32 n;
    if (!info)
        return;
    app_copy(info->app, GV3_APP_WORD, g->name);
    app_copy(info->hname, GV3_APP_WORD, g->lname);
    n = app_len(info->hname);
    if (n + 2u < GV3_APP_WORD) {
        info->hname[n] = '.';
        info->hname[n + 1u] = 'h';
        info->hname[n + 2u] = 0;
    }
    app_copy(info->cname, GV3_APP_WORD, g->lname);
    n = app_len(info->cname);
    if (n + 2u < GV3_APP_WORD) {
        info->cname[n] = '.';
        info->cname[n + 1u] = 'c';
        info->cname[n + 2u] = 0;
    }
    app_copy(info->dname, GV3_APP_WORD, g->lname);
    n = app_len(info->dname);
    if (n + 9u < GV3_APP_WORD) {
        info->dname[n++] = '_';
        info->dname[n++] = 'd';
        info->dname[n++] = 'r';
        info->dname[n++] = 'i';
        info->dname[n++] = 'v';
        info->dname[n++] = 'e';
        info->dname[n++] = 'r';
        info->dname[n++] = '.';
        info->dname[n++] = 'c';
        info->dname[n] = 0;
    }
    info->ncmd = g->ncmd;
    info->nstate = g->nstate;
    info->nex = g->nex;
    info->has_loop = g->has_loop;
}

int gv3_app_synth(const char *spec,
                  char *hsrc, u32 hcap,
                  char *csrc, u32 ccap,
                  char *dsrc, u32 dcap,
                  Gv3AppInfo *info)
{
    AppParse *p;
    AppProg *g;
    int rc;
    u32 hlen = 0, clen = 0, dlen = 0;
    HANDLE heap;
    if (!spec || !hsrc || !csrc || !dsrc || hcap < 32 || ccap < 32 || dcap < 32)
        return SEM_INVALID;
    app_clear_out(hsrc, csrc, dsrc, info);
    if (!spec[0])
        return SEM_INVALID;
    heap = GetProcessHeap();
    p = (AppParse *)HeapAlloc(heap, HEAP_ZERO_MEMORY, sizeof(AppParse));
    g = (AppProg *)HeapAlloc(heap, HEAP_ZERO_MEMORY, sizeof(AppProg));
    if (!p || !g) {
        if (p)
            HeapFree(heap, 0, p);
        if (g)
            HeapFree(heap, 0, g);
        app_clear_out(hsrc, csrc, dsrc, info);
        return SEM_CAPACITY;
    }
    if (!app_tokenize(p, spec)) {
        HeapFree(heap, 0, p);
        HeapFree(heap, 0, g);
        return SEM_INVALID;
    }
    rc = app_parse_prog(p, g);
    if (rc != SEM_OK) {
        HeapFree(heap, 0, p);
        HeapFree(heap, 0, g);
        app_clear_out(hsrc, csrc, dsrc, info);
        return rc;
    }
    if (!app_emit_header(g, hsrc, hcap, &hlen) ||
        !app_emit_impl(g, csrc, ccap, &clen) ||
        !app_emit_driver(g, dsrc, dcap, &dlen)) {
        HeapFree(heap, 0, p);
        HeapFree(heap, 0, g);
        app_clear_out(hsrc, csrc, dsrc, info);
        return SEM_CAPACITY;
    }
    if (info) {
        app_fill_names(g, info);
        info->hlen = hlen;
        info->clen = clen;
        info->dlen = dlen;
    }
    HeapFree(heap, 0, p);
    HeapFree(heap, 0, g);
    return SEM_OK;
}
