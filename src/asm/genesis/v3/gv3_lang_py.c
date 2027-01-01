/* Bounded Python frontend and emitter. Kernel32 only, no CRT. */
#include "gv3_lang_py.h"

enum {
    PK_EOF = 0, PK_NEWLINE, PK_INDENT, PK_DEDENT,
    PK_ID, PK_NUM,
    PK_DEF, PK_RETURN, PK_IF, PK_ELIF, PK_ELSE, PK_FOR, PK_IN,
    PK_AND, PK_OR, PK_NOT,
    PK_LP, PK_RP, PK_LB, PK_RB, PK_COMMA, PK_COLON, PK_ASSIGN,
    PK_PLUS, PK_MINUS, PK_STAR, PK_FLOORDIV, PK_PCT,
    PK_EQ, PK_NE, PK_LT, PK_LE, PK_GT, PK_GE,
    PK_BAD
};

enum {
    PN_NUM = 1, PN_VAR, PN_BIN, PN_UN, PN_CMP, PN_LOGIC,
    PN_CALL, PN_LIST, PN_RANGE,
    PN_RET, PN_ASSIGN, PN_IF, PN_FOR, PN_SEQ
};

enum {
    PO_ADD = 1, PO_SUB, PO_MUL, PO_DIV, PO_MOD,
    PO_EQ, PO_NE, PO_LT, PO_LE, PO_GT, PO_GE,
    PO_AND, PO_OR, PO_NOT, PO_NEG
};

enum {
    PTOK_MAX = 2048,
    PNODE_MAX = 160,
    PDEPTH = 32,
    PIND_MAX = 16,
    PLIST_MAX = GV3_PY_LIST_MAX,
    PITER_MAX = GV3_PY_ITER_MAX
};

typedef struct { u32 kind; i64 num; char text[GV3_PY_NAME]; } PTok;
typedef struct {
    u32 kind, op;
    i64 num;
    int a, b, c;
    char name[GV3_PY_NAME];
} PNode;
typedef struct {
    char fname[GV3_PY_NAME];
    u32 nparam, nlocal, count;
    char pname[GV3_PY_PARAM_MAX][GV3_PY_NAME];
    char lname[GV3_PY_LOCAL_MAX][GV3_PY_NAME];
    PNode node[PNODE_MAX];
    int body;
} PFn;
typedef struct { PFn fn[GV3_PY_FN_MAX]; u32 nfn; } PMod;
typedef struct {
    char *out;
    u32 cap, n, ind;
} PEmit;
typedef struct {
    int is_list;
    i64 v;
    u32 n;
    i64 item[PLIST_MAX];
} PVal;
typedef struct {
    const PMod *mod;
    PFn *fn;
    PVal bind[GV3_PY_PARAM_MAX + GV3_PY_LOCAL_MAX];
    u32 depth;
    int ret;
    i64 rval;
} PEval;

static PTok s_tok[PTOK_MAX];
static u32 s_ntok, s_ti;
static int s_err;
static PMod s_mod;
static const char *s_src;
static u32 s_sp, s_slen, s_line, s_paren;
static int s_bol;
static u32 s_ind[PIND_MAX];
static u32 s_nind;

static void pz(void *d, u32 n) { u8 *p = (u8 *)d; while (n--) *p++ = 0; }
static u32 plen(const char *s) { u32 n = 0; if (!s) return 0; while (s[n]) n++; return n; }
static void pcopy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap) return;
    if (s) while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static int peq(const char *a, const char *b)
{
    if (!a || !b) return 0;
    while (*a && *a == *b) { a++; b++; }
    return *a == 0 && *b == 0;
}
static int pid0(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; }
static int pid(char c) { return pid0(c) || (c >= '0' && c <= '9'); }
static int pdigit(char c) { return c >= '0' && c <= '9'; }
static int pidok(const char *s)
{
    u32 i;
    if (!s || !s[0] || !pid0(s[0])) return 0;
    for (i = 1; s[i]; i++) {
        if (i + 1 >= GV3_PY_NAME) return 0;
        if (!pid(s[i])) return 0;
    }
    return i < GV3_PY_NAME;
}
static void pfail(int c) { if (!s_err) s_err = c; }
static void pempty(char *out, u32 cap) { if (out && cap) out[0] = 0; }

static int punsup_kw(const char *s)
{
    static const char *const w[] = {
        "False", "None", "True", "as", "assert", "async", "await", "break",
        "class", "continue", "del", "except", "finally", "from", "global",
        "import", "is", "lambda", "nonlocal", "pass", "raise", "try",
        "while", "with", "yield", "match", "case", "type",
        0
    };
    u32 i;
    if (!s) return 0;
    for (i = 0; w[i]; i++) if (peq(s, w[i])) return 1;
    return 0;
}

static int padd_tok(u32 kind, i64 num, const char *text)
{
    PTok *t;
    if (s_ntok + 1 >= PTOK_MAX) { pfail(GV3_PY_CAPACITY); return 0; }
    t = &s_tok[s_ntok];
    pz(t, sizeof *t);
    t->kind = kind;
    t->num = num;
    if (text) pcopy(t->text, GV3_PY_NAME, text);
    s_ntok++;
    return 1;
}

static int pflush_dedent(u32 col)
{
    while (s_nind > 1 && col < s_ind[s_nind - 1]) {
        s_nind--;
        if (!padd_tok(PK_DEDENT, 0, 0)) return 0;
    }
    if (col != s_ind[s_nind - 1]) { pfail(GV3_PY_PARSE); return 0; }
    return 1;
}

static int plex_line_indent(u32 *col_out, int *blank)
{
    u32 col = 0;
    *blank = 0;
    while (s_sp < s_slen) {
        char c = s_src[s_sp];
        if (c == ' ') { col++; s_sp++; continue; }
        if (c == '\t') { pfail(GV3_PY_UNSUPPORTED); return 0; }
        if (c == '\r') { s_sp++; continue; }
        if (c == '\n') {
            s_sp++;
            s_line++;
            *blank = 1;
            return 1;
        }
        if (c == '#') {
            while (s_sp < s_slen && s_src[s_sp] != '\n') s_sp++;
            if (s_sp < s_slen && s_src[s_sp] == '\n') { s_sp++; s_line++; }
            *blank = 1;
            return 1;
        }
        break;
    }
    if (s_sp >= s_slen) { *blank = 1; *col_out = 0; return 1; }
    *col_out = col;
    return 1;
}

static int plex(const char *src)
{
    s_src = src;
    s_sp = 0;
    s_slen = plen(src);
    s_ntok = 0;
    s_ti = 0;
    s_err = 0;
    s_line = 1;
    s_paren = 0;
    s_bol = 1;
    s_nind = 1;
    s_ind[0] = 0;
    pz(s_tok, sizeof s_tok);
    if (!src) { pfail(GV3_PY_ARGS); return 0; }
    if (s_slen > GV3_PY_SRC_MAX) { pfail(GV3_PY_CAPACITY); return 0; }

    while (s_sp < s_slen || s_bol) {
        if (s_bol && s_paren == 0) {
            u32 col = 0;
            int blank = 0;
            if (s_sp >= s_slen) break;
            if (!plex_line_indent(&col, &blank)) return 0;
            if (blank) continue;
            if (col > s_ind[s_nind - 1]) {
                if (s_nind >= PIND_MAX) { pfail(GV3_PY_CAPACITY); return 0; }
                s_ind[s_nind++] = col;
                if (!padd_tok(PK_INDENT, 0, 0)) return 0;
            } else if (!pflush_dedent(col)) return 0;
            s_bol = 0;
        }
        if (s_sp >= s_slen) break;
        {
            char c = s_src[s_sp];
            if (c == ' ' || c == '\t' || c == '\f' || c == '\v' || c == '\r') {
                if (c == '\t') { pfail(GV3_PY_UNSUPPORTED); return 0; }
                s_sp++;
                continue;
            }
            if (c == '#') {
                while (s_sp < s_slen && s_src[s_sp] != '\n') s_sp++;
                continue;
            }
            if (c == '\n') {
                s_sp++;
                s_line++;
                if (s_paren == 0) {
                    if (!padd_tok(PK_NEWLINE, 0, 0)) return 0;
                    s_bol = 1;
                }
                continue;
            }
            if (c == '\\') { pfail(GV3_PY_UNSUPPORTED); return 0; }
            if (c == '"' || c == '\'') { pfail(GV3_PY_UNSUPPORTED); return 0; }
            if (c == '.' || c == '{' || c == '}' || c == '@' || c == '`' ||
                c == '&' || c == '|' || c == '^' || c == '~' || c == '?' ||
                c == ';') {
                pfail(GV3_PY_UNSUPPORTED);
                return 0;
            }
            if (pid0(c)) {
                char name[GV3_PY_NAME];
                u32 n = 0;
                pz(name, sizeof name);
                while (s_sp < s_slen && pid(s_src[s_sp]) && n + 1 < GV3_PY_NAME)
                    name[n++] = s_src[s_sp++];
                name[n] = 0;
                if (s_sp < s_slen && pid(s_src[s_sp])) { pfail(GV3_PY_CAPACITY); return 0; }
                if (punsup_kw(name)) { pfail(GV3_PY_UNSUPPORTED); return 0; }
                if (peq(name, "def")) { if (!padd_tok(PK_DEF, 0, 0)) return 0; }
                else if (peq(name, "return")) { if (!padd_tok(PK_RETURN, 0, 0)) return 0; }
                else if (peq(name, "if")) { if (!padd_tok(PK_IF, 0, 0)) return 0; }
                else if (peq(name, "elif")) { if (!padd_tok(PK_ELIF, 0, 0)) return 0; }
                else if (peq(name, "else")) { if (!padd_tok(PK_ELSE, 0, 0)) return 0; }
                else if (peq(name, "for")) { if (!padd_tok(PK_FOR, 0, 0)) return 0; }
                else if (peq(name, "in")) { if (!padd_tok(PK_IN, 0, 0)) return 0; }
                else if (peq(name, "and")) { if (!padd_tok(PK_AND, 0, 0)) return 0; }
                else if (peq(name, "or")) { if (!padd_tok(PK_OR, 0, 0)) return 0; }
                else if (peq(name, "not")) { if (!padd_tok(PK_NOT, 0, 0)) return 0; }
                else { if (!padd_tok(PK_ID, 0, name)) return 0; }
                continue;
            }
            if (pdigit(c)) {
                u64 v = 0;
                if (c == '0' && s_sp + 1 < s_slen &&
                    (s_src[s_sp + 1] == 'x' || s_src[s_sp + 1] == 'X' ||
                     s_src[s_sp + 1] == 'o' || s_src[s_sp + 1] == 'O' ||
                     s_src[s_sp + 1] == 'b' || s_src[s_sp + 1] == 'B')) {
                    pfail(GV3_PY_UNSUPPORTED);
                    return 0;
                }
                while (s_sp < s_slen && pdigit(s_src[s_sp])) {
                    if (v > 922337203685477580ULL) { pfail(GV3_PY_UNSUPPORTED); return 0; }
                    v = v * 10 + (u64)(s_src[s_sp] - '0');
                    s_sp++;
                }
                if (s_sp < s_slen && (s_src[s_sp] == '.' || s_src[s_sp] == 'e' || s_src[s_sp] == 'E' ||
                                      pid0(s_src[s_sp]))) {
                    pfail(GV3_PY_UNSUPPORTED);
                    return 0;
                }
                if (v > 9223372036854775807ULL) { pfail(GV3_PY_UNSUPPORTED); return 0; }
                if (!padd_tok(PK_NUM, (i64)v, 0)) return 0;
                continue;
            }
            if (c == '/' && s_sp + 1 < s_slen && s_src[s_sp + 1] == '/') {
                s_sp += 2;
                if (!padd_tok(PK_FLOORDIV, 0, 0)) return 0;
                continue;
            }
            if (c == '/') { pfail(GV3_PY_UNSUPPORTED); return 0; }
            if (c == '*' && s_sp + 1 < s_slen && s_src[s_sp + 1] == '*') {
                pfail(GV3_PY_UNSUPPORTED);
                return 0;
            }
            if (c == '=' && s_sp + 1 < s_slen && s_src[s_sp + 1] == '=') {
                s_sp += 2;
                if (!padd_tok(PK_EQ, 0, 0)) return 0;
                continue;
            }
            if (c == '!' && s_sp + 1 < s_slen && s_src[s_sp + 1] == '=') {
                s_sp += 2;
                if (!padd_tok(PK_NE, 0, 0)) return 0;
                continue;
            }
            if (c == '!') { pfail(GV3_PY_UNSUPPORTED); return 0; }
            if (c == '<' && s_sp + 1 < s_slen && s_src[s_sp + 1] == '=') {
                s_sp += 2;
                if (!padd_tok(PK_LE, 0, 0)) return 0;
                continue;
            }
            if (c == '>' && s_sp + 1 < s_slen && s_src[s_sp + 1] == '=') {
                s_sp += 2;
                if (!padd_tok(PK_GE, 0, 0)) return 0;
                continue;
            }
            if (c == '<' && s_sp + 1 < s_slen && s_src[s_sp + 1] == '<') {
                pfail(GV3_PY_UNSUPPORTED);
                return 0;
            }
            if (c == '>' && s_sp + 1 < s_slen && s_src[s_sp + 1] == '>') {
                pfail(GV3_PY_UNSUPPORTED);
                return 0;
            }
            if (c == '+' && s_sp + 1 < s_slen && (s_src[s_sp + 1] == '+' || s_src[s_sp + 1] == '=')) {
                pfail(GV3_PY_UNSUPPORTED);
                return 0;
            }
            if (c == '-' && s_sp + 1 < s_slen && (s_src[s_sp + 1] == '-' || s_src[s_sp + 1] == '=')) {
                pfail(GV3_PY_UNSUPPORTED);
                return 0;
            }
            if ((c == '*' || c == '%' || c == '/') && s_sp + 1 < s_slen && s_src[s_sp + 1] == '=') {
                pfail(GV3_PY_UNSUPPORTED);
                return 0;
            }
            switch (c) {
            case '(': s_paren++; if (!padd_tok(PK_LP, 0, 0)) return 0; s_sp++; continue;
            case ')': if (!s_paren) { pfail(GV3_PY_PARSE); return 0; } s_paren--; if (!padd_tok(PK_RP, 0, 0)) return 0; s_sp++; continue;
            case '[': s_paren++; if (!padd_tok(PK_LB, 0, 0)) return 0; s_sp++; continue;
            case ']': if (!s_paren) { pfail(GV3_PY_PARSE); return 0; } s_paren--; if (!padd_tok(PK_RB, 0, 0)) return 0; s_sp++; continue;
            case ',': if (!padd_tok(PK_COMMA, 0, 0)) return 0; s_sp++; continue;
            case ':': if (!padd_tok(PK_COLON, 0, 0)) return 0; s_sp++; continue;
            case '=': if (!padd_tok(PK_ASSIGN, 0, 0)) return 0; s_sp++; continue;
            case '+': if (!padd_tok(PK_PLUS, 0, 0)) return 0; s_sp++; continue;
            case '-': if (!padd_tok(PK_MINUS, 0, 0)) return 0; s_sp++; continue;
            case '*': if (!padd_tok(PK_STAR, 0, 0)) return 0; s_sp++; continue;
            case '%': if (!padd_tok(PK_PCT, 0, 0)) return 0; s_sp++; continue;
            case '<': if (!padd_tok(PK_LT, 0, 0)) return 0; s_sp++; continue;
            case '>': if (!padd_tok(PK_GT, 0, 0)) return 0; s_sp++; continue;
            default: pfail(GV3_PY_PARSE); return 0;
            }
        }
    }
    if (s_paren) { pfail(GV3_PY_PARSE); return 0; }
    if (s_ntok && s_tok[s_ntok - 1].kind != PK_NEWLINE && s_tok[s_ntok - 1].kind != PK_DEDENT) {
        if (!padd_tok(PK_NEWLINE, 0, 0)) return 0;
    }
    while (s_nind > 1) {
        s_nind--;
        if (!padd_tok(PK_DEDENT, 0, 0)) return 0;
    }
    if (!padd_tok(PK_EOF, 0, 0)) return 0;
    return 1;
}

static PTok *ppeek(void) { return &s_tok[s_ti < s_ntok ? s_ti : (s_ntok ? s_ntok - 1 : 0)]; }
static PTok *peat(u32 k)
{
    PTok *t = ppeek();
    if (t->kind != k) { pfail(GV3_PY_PARSE); return 0; }
    if (s_ti + 1 < s_ntok) s_ti++;
    return t;
}
static int paccept(u32 k)
{
    if (ppeek()->kind != k) return 0;
    if (s_ti + 1 < s_ntok) s_ti++;
    return 1;
}
static void pskip_nl(void)
{
    while (ppeek()->kind == PK_NEWLINE) paccept(PK_NEWLINE);
}

static int pnode(PFn *fn, u32 kind, u32 op, i64 num, int a, int b, const char *name)
{
    PNode *n;
    if (fn->count >= PNODE_MAX) { pfail(GV3_PY_CAPACITY); return -1; }
    n = &fn->node[fn->count];
    pz(n, sizeof *n);
    n->kind = kind; n->op = op; n->num = num; n->a = a; n->b = b; n->c = -1;
    if (name) pcopy(n->name, GV3_PY_NAME, name);
    return (int)fn->count++;
}
static int pseq(PFn *fn, int a, int b)
{
    int id;
    if (a < 0) return b;
    if (b < 0) return a;
    id = pnode(fn, PN_SEQ, 0, 0, a, -1, 0);
    if (id >= 0) fn->node[id].c = b;
    return id;
}

static int pfind_param(const PFn *fn, const char *name)
{
    u32 i;
    for (i = 0; i < fn->nparam; i++) if (peq(fn->pname[i], name)) return 1;
    return 0;
}
static int pfind_local(const PFn *fn, const char *name)
{
    u32 i;
    for (i = 0; i < fn->nlocal; i++) if (peq(fn->lname[i], name)) return 1;
    return 0;
}
static int pfind_bind(const PFn *fn, const char *name)
{
    return pfind_param(fn, name) || pfind_local(fn, name);
}
static int padd_local(PFn *fn, const char *name)
{
    if (!pidok(name) || fn->nlocal >= GV3_PY_LOCAL_MAX) { pfail(GV3_PY_CAPACITY); return 0; }
    if (pfind_local(fn, name)) return 1;
    if (pfind_param(fn, name)) return 1;
    pcopy(fn->lname[fn->nlocal], GV3_PY_NAME, name);
    fn->nlocal++;
    return 1;
}

static int pparse_expr(PFn *fn, u32 depth);
static int pparse_stmt2(PFn *fn, u32 depth);
static int pparse_suite(PFn *fn, u32 depth);

static int pparse_list(PFn *fn, u32 depth)
{
    int head = -1, tail = -1, el, id;
    u32 n = 0;
    if (!peat(PK_LB)) return -1;
    if (ppeek()->kind != PK_RB) {
        for (;;) {
            el = pparse_expr(fn, depth + 1);
            if (el < 0) return -1;
            if (n >= PLIST_MAX) { pfail(GV3_PY_CAPACITY); return -1; }
            id = pnode(fn, PN_LIST, 0, 0, el, -1, 0);
            if (id < 0) return -1;
            if (head < 0) head = id;
            else fn->node[tail].c = id;
            tail = id;
            n++;
            if (!paccept(PK_COMMA)) break;
            if (ppeek()->kind == PK_RB) break;
        }
    }
    if (!peat(PK_RB)) return -1;
    if (head < 0) {
        head = pnode(fn, PN_LIST, 0, 0, -1, -1, 0);
    }
    return head;
}

static int pparse_primary(PFn *fn, u32 depth)
{
    PTok *t;
    int id, a, b, c, arg;
    char name[GV3_PY_NAME];
    if (depth > PDEPTH) { pfail(GV3_PY_CAPACITY); return -1; }
    t = ppeek();
    if (t->kind == PK_NUM) {
        i64 v = t->num;
        peat(PK_NUM);
        return pnode(fn, PN_NUM, 0, v, -1, -1, 0);
    }
    if (t->kind == PK_LB) return pparse_list(fn, depth + 1);
    if (t->kind == PK_ID) {
        pcopy(name, GV3_PY_NAME, t->text);
        peat(PK_ID);
        if (ppeek()->kind == PK_LP) {
            peat(PK_LP);
            if (peq(name, "range")) {
                a = pparse_expr(fn, depth + 1);
                if (a < 0) return -1;
                b = -1;
                c = -1;
                if (paccept(PK_COMMA)) {
                    b = pparse_expr(fn, depth + 1);
                    if (b < 0) return -1;
                    if (paccept(PK_COMMA)) {
                        c = pparse_expr(fn, depth + 1);
                        if (c < 0) return -1;
                    }
                }
                if (!peat(PK_RP)) return -1;
                /* range(n) => range(0, n, 1); range(a,b) => step 1 */
                if (b < 0) {
                    b = a;
                    a = pnode(fn, PN_NUM, 0, 0, -1, -1, 0);
                    if (a < 0) return -1;
                }
                if (c < 0) {
                    c = pnode(fn, PN_NUM, 0, 1, -1, -1, 0);
                    if (c < 0) return -1;
                }
                id = pnode(fn, PN_RANGE, 0, 0, a, b, 0);
                if (id >= 0) fn->node[id].c = c;
                return id;
            }
            if (peq(name, "sum")) {
                a = pparse_expr(fn, depth + 1);
                if (a < 0) return -1;
                if (!peat(PK_RP)) return -1;
                return pnode(fn, PN_CALL, 0, 0, a, -1, "sum");
            }
            arg = -1;
            if (ppeek()->kind != PK_RP) {
                int last = -1;
                for (;;) {
                    int e = pparse_expr(fn, depth + 1);
                    int link;
                    if (e < 0) return -1;
                    link = pnode(fn, PN_SEQ, 0, 0, e, -1, 0);
                    if (link < 0) return -1;
                    if (arg < 0) arg = link;
                    else fn->node[last].c = link;
                    last = link;
                    if (!paccept(PK_COMMA)) break;
                }
            }
            if (!peat(PK_RP)) return -1;
            return pnode(fn, PN_CALL, 0, 0, arg, -1, name);
        }
        if (!pfind_bind(fn, name)) { pfail(GV3_PY_PARSE); return -1; }
        return pnode(fn, PN_VAR, 0, 0, -1, -1, name);
    }
    if (paccept(PK_LP)) {
        id = pparse_expr(fn, depth + 1);
        if (id < 0) return -1;
        if (!peat(PK_RP)) return -1;
        return id;
    }
    pfail(GV3_PY_PARSE);
    return -1;
}

static int pparse_unary(PFn *fn, u32 depth)
{
    int a;
    if (depth > PDEPTH) { pfail(GV3_PY_CAPACITY); return -1; }
    if (paccept(PK_MINUS)) {
        a = pparse_unary(fn, depth + 1);
        if (a < 0) return -1;
        return pnode(fn, PN_UN, PO_NEG, 0, a, -1, 0);
    }
    if (paccept(PK_NOT)) {
        a = pparse_unary(fn, depth + 1);
        if (a < 0) return -1;
        return pnode(fn, PN_UN, PO_NOT, 0, a, -1, 0);
    }
    if (paccept(PK_PLUS)) return pparse_unary(fn, depth + 1);
    return pparse_primary(fn, depth + 1);
}

static int pparse_mul(PFn *fn, u32 depth)
{
    int a = pparse_unary(fn, depth + 1), b;
    while (a >= 0 && (ppeek()->kind == PK_STAR || ppeek()->kind == PK_FLOORDIV || ppeek()->kind == PK_PCT)) {
        u32 op = ppeek()->kind == PK_STAR ? PO_MUL : (ppeek()->kind == PK_FLOORDIV ? PO_DIV : PO_MOD);
        peat(ppeek()->kind);
        b = pparse_unary(fn, depth + 1);
        if (b < 0) return -1;
        a = pnode(fn, PN_BIN, op, 0, a, b, 0);
    }
    return a;
}

static int pparse_add(PFn *fn, u32 depth)
{
    int a = pparse_mul(fn, depth + 1), b;
    while (a >= 0 && (ppeek()->kind == PK_PLUS || ppeek()->kind == PK_MINUS)) {
        u32 op = ppeek()->kind == PK_PLUS ? PO_ADD : PO_SUB;
        peat(ppeek()->kind);
        b = pparse_mul(fn, depth + 1);
        if (b < 0) return -1;
        a = pnode(fn, PN_BIN, op, 0, a, b, 0);
    }
    return a;
}

static int pparse_rel(PFn *fn, u32 depth)
{
    int a = pparse_add(fn, depth + 1), b;
    while (a >= 0 && (ppeek()->kind == PK_LT || ppeek()->kind == PK_LE ||
                      ppeek()->kind == PK_GT || ppeek()->kind == PK_GE)) {
        u32 k = ppeek()->kind;
        u32 op = k == PK_LT ? PO_LT : (k == PK_LE ? PO_LE : (k == PK_GT ? PO_GT : PO_GE));
        peat(k);
        b = pparse_add(fn, depth + 1);
        if (b < 0) return -1;
        a = pnode(fn, PN_CMP, op, 0, a, b, 0);
    }
    return a;
}

static int pparse_eq(PFn *fn, u32 depth)
{
    int a = pparse_rel(fn, depth + 1), b;
    while (a >= 0 && (ppeek()->kind == PK_EQ || ppeek()->kind == PK_NE)) {
        u32 op = ppeek()->kind == PK_EQ ? PO_EQ : PO_NE;
        peat(ppeek()->kind);
        b = pparse_rel(fn, depth + 1);
        if (b < 0) return -1;
        a = pnode(fn, PN_CMP, op, 0, a, b, 0);
    }
    return a;
}

static int pparse_and(PFn *fn, u32 depth)
{
    int a = pparse_eq(fn, depth + 1), b;
    while (a >= 0 && ppeek()->kind == PK_AND) {
        peat(PK_AND);
        b = pparse_eq(fn, depth + 1);
        if (b < 0) return -1;
        a = pnode(fn, PN_LOGIC, PO_AND, 0, a, b, 0);
    }
    return a;
}

static int pparse_or(PFn *fn, u32 depth)
{
    int a = pparse_and(fn, depth + 1), b;
    while (a >= 0 && ppeek()->kind == PK_OR) {
        peat(PK_OR);
        b = pparse_and(fn, depth + 1);
        if (b < 0) return -1;
        a = pnode(fn, PN_LOGIC, PO_OR, 0, a, b, 0);
    }
    return a;
}

static int pparse_expr(PFn *fn, u32 depth)
{
    if (depth > PDEPTH) { pfail(GV3_PY_CAPACITY); return -1; }
    return pparse_or(fn, depth + 1);
}

static int pparse_if_chain(PFn *fn, u32 depth)
{
    int cond, thenb, elseb, id;
    cond = pparse_expr(fn, depth + 1);
    if (cond < 0 || !peat(PK_COLON)) return -1;
    thenb = pparse_suite(fn, depth + 1);
    if (thenb < 0) return -1;
    elseb = -1;
    pskip_nl();
    if (ppeek()->kind == PK_ELIF) {
        peat(PK_ELIF);
        elseb = pparse_if_chain(fn, depth + 1);
        if (elseb < 0) return -1;
    } else if (paccept(PK_ELSE)) {
        if (!peat(PK_COLON)) return -1;
        elseb = pparse_suite(fn, depth + 1);
        if (elseb < 0) return -1;
    }
    id = pnode(fn, PN_IF, 0, elseb, cond, thenb, 0);
    return id;
}

static int pparse_for(PFn *fn, u32 depth)
{
    int it, body;
    char name[GV3_PY_NAME];
    if (!peat(PK_FOR)) return -1;
    if (ppeek()->kind != PK_ID) { pfail(GV3_PY_PARSE); return -1; }
    pcopy(name, GV3_PY_NAME, ppeek()->text);
    peat(PK_ID);
    if (!padd_local(fn, name)) return -1;
    if (!peat(PK_IN)) return -1;
    it = pparse_expr(fn, depth + 1);
    if (it < 0) return -1;
    if (!peat(PK_COLON)) return -1;
    body = pparse_suite(fn, depth + 1);
    if (body < 0) return -1;
    return pnode(fn, PN_FOR, 0, 0, it, body, name);
}

static int pparse_stmt2(PFn *fn, u32 depth)
{
    int init;
    char name[GV3_PY_NAME];
    if (depth > PDEPTH) { pfail(GV3_PY_CAPACITY); return -1; }
    if (paccept(PK_RETURN)) {
        if (ppeek()->kind == PK_NEWLINE || ppeek()->kind == PK_EOF || ppeek()->kind == PK_DEDENT) {
            pfail(GV3_PY_UNSUPPORTED);
            return -1;
        }
        init = pparse_expr(fn, depth + 1);
        if (init < 0) return -1;
        if (ppeek()->kind == PK_NEWLINE) peat(PK_NEWLINE);
        return pnode(fn, PN_RET, 0, 0, init, -1, 0);
    }
    if (ppeek()->kind == PK_ID && s_ti + 1 < s_ntok && s_tok[s_ti + 1].kind == PK_ASSIGN) {
        pcopy(name, GV3_PY_NAME, ppeek()->text);
        peat(PK_ID);
        peat(PK_ASSIGN);
        if (!padd_local(fn, name)) return -1;
        init = pparse_expr(fn, depth + 1);
        if (init < 0) return -1;
        if (ppeek()->kind == PK_NEWLINE) peat(PK_NEWLINE);
        return pnode(fn, PN_ASSIGN, 0, 0, init, -1, name);
    }
    if (paccept(PK_IF)) return pparse_if_chain(fn, depth + 1);
    if (ppeek()->kind == PK_FOR) return pparse_for(fn, depth + 1);
    if (ppeek()->kind == PK_DEF) { pfail(GV3_PY_UNSUPPORTED); return -1; }
    pfail(GV3_PY_UNSUPPORTED);
    return -1;
}

static int pparse_suite(PFn *fn, u32 depth)
{
    int seq = -1, st;
    if (depth > PDEPTH) { pfail(GV3_PY_CAPACITY); return -1; }
    if (ppeek()->kind == PK_NEWLINE) {
        peat(PK_NEWLINE);
        pskip_nl();
        if (!peat(PK_INDENT)) return -1;
        while (ppeek()->kind != PK_DEDENT && ppeek()->kind != PK_EOF) {
            if (ppeek()->kind == PK_NEWLINE) { peat(PK_NEWLINE); continue; }
            st = pparse_stmt2(fn, depth + 1);
            if (st < 0) return -1;
            seq = pseq(fn, seq, st);
            if (seq < 0) return -1;
        }
        if (!peat(PK_DEDENT)) return -1;
        if (seq < 0) { pfail(GV3_PY_PARSE); return -1; }
        return seq;
    }
    st = pparse_stmt2(fn, depth + 1);
    return st;
}

static int pparse_fn(PFn *fn)
{
    pz(fn, sizeof *fn);
    fn->body = -1;
    if (!peat(PK_DEF)) return 0;
    if (ppeek()->kind != PK_ID || !pidok(ppeek()->text)) { pfail(GV3_PY_PARSE); return 0; }
    pcopy(fn->fname, GV3_PY_NAME, ppeek()->text);
    peat(PK_ID);
    if (!peat(PK_LP)) return 0;
    if (ppeek()->kind != PK_RP) {
        for (;;) {
            if (ppeek()->kind != PK_ID || !pidok(ppeek()->text)) { pfail(GV3_PY_PARSE); return 0; }
            if (fn->nparam >= GV3_PY_PARAM_MAX) { pfail(GV3_PY_CAPACITY); return 0; }
            if (pfind_param(fn, ppeek()->text)) { pfail(GV3_PY_PARSE); return 0; }
            pcopy(fn->pname[fn->nparam], GV3_PY_NAME, ppeek()->text);
            fn->nparam++;
            peat(PK_ID);
            if (ppeek()->kind == PK_COLON || ppeek()->kind == PK_ASSIGN ||
                ppeek()->kind == PK_STAR) {
                pfail(GV3_PY_UNSUPPORTED);
                return 0;
            }
            if (!paccept(PK_COMMA)) break;
        }
    }
    if (!peat(PK_RP)) return 0;
    if (ppeek()->kind == PK_ASSIGN || ppeek()->kind == PK_MINUS) {
        /* annotations '->' would be MINUS then GT? we used '-' and '>' separately.
           '->' lexes as MINUS GT. Reject. */
        pfail(GV3_PY_UNSUPPORTED);
        return 0;
    }
    if (!peat(PK_COLON)) return 0;
    fn->body = pparse_suite(fn, 0);
    if (fn->body < 0) return 0;
    return 1;
}

static int pparse_mod(const char *src)
{
    pz(&s_mod, sizeof s_mod);
    if (!plex(src)) return 0;
    pskip_nl();
    if (ppeek()->kind == PK_EOF) { pfail(GV3_PY_PARSE); return 0; }
    while (ppeek()->kind != PK_EOF) {
        pskip_nl();
        if (ppeek()->kind == PK_EOF) break;
        if (ppeek()->kind != PK_DEF) { pfail(GV3_PY_UNSUPPORTED); return 0; }
        if (s_mod.nfn >= GV3_PY_FN_MAX) { pfail(GV3_PY_CAPACITY); return 0; }
        if (!pparse_fn(&s_mod.fn[s_mod.nfn])) return 0;
        s_mod.nfn++;
    }
    return s_mod.nfn > 0 && !s_err;
}

static int pe_put(PEmit *e, const char *s)
{
    if (!e || !e->out || !s) return 0;
    while (*s) {
        if (e->n + 1 >= e->cap) return 0;
        e->out[e->n++] = *s++;
    }
    e->out[e->n] = 0;
    return 1;
}
static int pe_i64(PEmit *e, i64 v)
{
    char t[24], u[24];
    u32 i = 24, k = 0;
    u64 x;
    int neg = 0;
    if (v < 0) {
        neg = 1;
        x = (v == (-9223372036854775807LL - 1)) ? 9223372036854775808ull : (u64)(-v);
    } else x = (u64)v;
    if (!x) t[--i] = '0';
    else while (x) { t[--i] = (char)('0' + (x % 10)); x /= 10; }
    if (neg) t[--i] = '-';
    while (i < 24) u[k++] = t[i++];
    u[k] = 0;
    return pe_put(e, u);
}
static int pe_ind(PEmit *e)
{
    u32 i;
    for (i = 0; i < e->ind; i++) if (!pe_put(e, "    ")) return 0;
    return 1;
}

static int pe_expr(PEmit *e, const PFn *fn, int id, u32 depth);
static int pe_stmt(PEmit *e, const PFn *fn, int id, u32 depth);

static int pe_ok(const PFn *fn, int id)
{
    return fn && id >= 0 && (u32)id < fn->count && fn->count <= PNODE_MAX;
}

static int pe_list(PEmit *e, const PFn *fn, int id, u32 depth)
{
    int first = 1;
    if (!pe_put(e, "[")) return 0;
    while (pe_ok(fn, id)) {
        if (fn->node[id].kind != PN_LIST) return 0;
        if (fn->node[id].a >= 0) {
            if (!first && !pe_put(e, ", ")) return 0;
            if (!pe_expr(e, fn, fn->node[id].a, depth + 1)) return 0;
            first = 0;
        }
        id = fn->node[id].c;
    }
    return pe_put(e, "]");
}

static int pe_expr(PEmit *e, const PFn *fn, int id, u32 depth)
{
    const PNode *n;
    int arg;
    if (!pe_ok(fn, id) || depth > PDEPTH) return 0;
    n = &fn->node[id];
    if (n->kind == PN_NUM) return pe_i64(e, n->num);
    if (n->kind == PN_VAR) return pe_put(e, n->name);
    if (n->kind == PN_UN) {
        if (n->op == PO_NEG) {
            if (!pe_put(e, "(-")) return 0;
            if (!pe_expr(e, fn, n->a, depth + 1)) return 0;
            return pe_put(e, ")");
        }
        if (n->op == PO_NOT) {
            if (!pe_put(e, "(not ")) return 0;
            if (!pe_expr(e, fn, n->a, depth + 1)) return 0;
            return pe_put(e, ")");
        }
        return 0;
    }
    if (n->kind == PN_BIN || n->kind == PN_CMP || n->kind == PN_LOGIC) {
        const char *op = 0;
        if (n->kind == PN_BIN) {
            if (n->op == PO_ADD) op = " + ";
            else if (n->op == PO_SUB) op = " - ";
            else if (n->op == PO_MUL) op = " * ";
            else if (n->op == PO_DIV) op = " // ";
            else if (n->op == PO_MOD) op = " % ";
        } else if (n->kind == PN_CMP) {
            if (n->op == PO_EQ) op = " == ";
            else if (n->op == PO_NE) op = " != ";
            else if (n->op == PO_LT) op = " < ";
            else if (n->op == PO_LE) op = " <= ";
            else if (n->op == PO_GT) op = " > ";
            else if (n->op == PO_GE) op = " >= ";
        } else {
            if (n->op == PO_AND) op = " and ";
            else if (n->op == PO_OR) op = " or ";
        }
        if (!op) return 0;
        if (!pe_put(e, "(")) return 0;
        if (!pe_expr(e, fn, n->a, depth + 1)) return 0;
        if (!pe_put(e, op)) return 0;
        if (!pe_expr(e, fn, n->b, depth + 1)) return 0;
        return pe_put(e, ")");
    }
    if (n->kind == PN_LIST) return pe_list(e, fn, id, depth);
    if (n->kind == PN_RANGE) {
        if (!pe_put(e, "range(")) return 0;
        if (!pe_expr(e, fn, n->a, depth + 1)) return 0;
        if (!pe_put(e, ", ")) return 0;
        if (!pe_expr(e, fn, n->b, depth + 1)) return 0;
        if (!pe_put(e, ", ")) return 0;
        if (!pe_expr(e, fn, n->c, depth + 1)) return 0;
        return pe_put(e, ")");
    }
    if (n->kind == PN_CALL) {
        if (!pe_put(e, n->name)) return 0;
        if (!pe_put(e, "(")) return 0;
        if (peq(n->name, "sum")) {
            if (!pe_expr(e, fn, n->a, depth + 1)) return 0;
        } else {
            arg = n->a;
            while (pe_ok(fn, arg)) {
                if (!pe_expr(e, fn, fn->node[arg].a, depth + 1)) return 0;
                arg = fn->node[arg].c;
                if (pe_ok(fn, arg) && !pe_put(e, ", ")) return 0;
            }
        }
        return pe_put(e, ")");
    }
    return 0;
}

static int pe_suite(PEmit *e, const PFn *fn, int id, u32 depth)
{
    if (!pe_put(e, "\n")) return 0;
    e->ind++;
    if (!pe_stmt(e, fn, id, depth + 1)) return 0;
    if (e->ind) e->ind--;
    return 1;
}

static int pe_stmt(PEmit *e, const PFn *fn, int id, u32 depth)
{
    const PNode *n;
    int cur;
    if (!pe_ok(fn, id) || depth > PDEPTH) return 0;
    n = &fn->node[id];
    if (n->kind == PN_SEQ) {
        cur = n->a;
        if (!pe_stmt(e, fn, cur, depth + 1)) return 0;
        if (n->c >= 0 && !pe_stmt(e, fn, n->c, depth + 1)) return 0;
        return 1;
    }
    if (!pe_ind(e)) return 0;
    if (n->kind == PN_RET) {
        if (!pe_put(e, "return ")) return 0;
        if (!pe_expr(e, fn, n->a, 0)) return 0;
        return pe_put(e, "\n");
    }
    if (n->kind == PN_ASSIGN) {
        if (!pe_put(e, n->name)) return 0;
        if (!pe_put(e, " = ")) return 0;
        if (!pe_expr(e, fn, n->a, 0)) return 0;
        return pe_put(e, "\n");
    }
    if (n->kind == PN_IF) {
        if (!pe_put(e, "if ")) return 0;
        if (!pe_expr(e, fn, n->a, 0)) return 0;
        if (!pe_put(e, ":")) return 0;
        if (!pe_suite(e, fn, n->b, depth + 1)) return 0;
        if (n->num >= 0) {
            if (!pe_ind(e)) return 0;
            if (!pe_put(e, "else:")) return 0;
            if (!pe_suite(e, fn, (int)n->num, depth + 1)) return 0;
        }
        return 1;
    }
    if (n->kind == PN_FOR) {
        if (!pe_put(e, "for ")) return 0;
        if (!pe_put(e, n->name)) return 0;
        if (!pe_put(e, " in ")) return 0;
        if (!pe_expr(e, fn, n->a, 0)) return 0;
        if (!pe_put(e, ":")) return 0;
        return pe_suite(e, fn, n->b, depth + 1);
    }
    return 0;
}

static int pe_fn(PEmit *e, const PFn *fn)
{
    u32 i;
    if (!pe_put(e, "def ")) return 0;
    if (!pe_put(e, fn->fname)) return 0;
    if (!pe_put(e, "(")) return 0;
    for (i = 0; i < fn->nparam; i++) {
        if (i && !pe_put(e, ", ")) return 0;
        if (!pe_put(e, fn->pname[i])) return 0;
    }
    if (!pe_put(e, "):")) return 0;
    e->ind = 0;
    if (!pe_suite(e, fn, fn->body, 0)) return 0;
    return 1;
}

static int pe_mod(const PMod *m, char *out, u32 cap)
{
    PEmit e;
    u32 i;
    pz(&e, sizeof e);
    e.out = out;
    e.cap = cap;
    if (!out || cap < 2) return GV3_PY_ARGS;
    out[0] = 0;
    for (i = 0; i < m->nfn; i++) {
        if (i && !pe_put(&e, "\n")) { pempty(out, cap); return GV3_PY_CAPACITY; }
        if (!pe_fn(&e, &m->fn[i])) { pempty(out, cap); return GV3_PY_CAPACITY; }
    }
    return GV3_PY_OK;
}

static int pchk_add(i64 a, i64 b, i64 *o)
{
    if (b > 0 && a > 9223372036854775807LL - b) return 0;
    if (b < 0 && a < (-9223372036854775807LL - 1) - b) return 0;
    *o = a + b;
    return 1;
}
static int pchk_sub(i64 a, i64 b, i64 *o)
{
    if (b < 0 && a > 9223372036854775807LL + b) return 0;
    if (b > 0 && a < (-9223372036854775807LL - 1) + b) return 0;
    *o = a - b;
    return 1;
}
static int pchk_mul(i64 a, i64 b, i64 *o)
{
    if (!a || !b) { *o = 0; return 1; }
    if (a == -1 && b == (-9223372036854775807LL - 1)) return 0;
    if (b == -1 && a == (-9223372036854775807LL - 1)) return 0;
    if (a > 0) {
        if (b > 0) { if (a > 9223372036854775807LL / b) return 0; }
        else { if (b < (-9223372036854775807LL - 1) / a) return 0; }
    } else {
        if (b > 0) { if (a < (-9223372036854775807LL - 1) / b) return 0; }
        else { if (a != 0 && b < 9223372036854775807LL / a) return 0; }
    }
    *o = a * b;
    return 1;
}
static int pfloor_div(i64 a, i64 b, i64 *o)
{
    i64 q, r;
    if (!b) return 0;
    if (a == (-9223372036854775807LL - 1) && b == -1) return 0;
    q = a / b;
    r = a % b;
    if (r && ((a < 0) != (b < 0))) q--;
    *o = q;
    return 1;
}
static int pfloor_mod(i64 a, i64 b, i64 *o)
{
    i64 r;
    if (!b) return 0;
    if (a == (-9223372036854775807LL - 1) && b == -1) return 0;
    r = a % b;
    if (r && ((r < 0) != (b < 0))) r += b;
    *o = r;
    return 1;
}

static int peval_expr(PEval *ev, int id, PVal *out, u32 depth);
static int peval_stmt(PEval *ev, int id, u32 depth);

static int pfind_eval_slot(PEval *ev, const char *name)
{
    u32 i;
    for (i = 0; i < ev->fn->nparam; i++) if (peq(ev->fn->pname[i], name)) return (int)i;
    for (i = 0; i < ev->fn->nlocal; i++) if (peq(ev->fn->lname[i], name)) return (int)(ev->fn->nparam + i);
    return -1;
}

static int pfind_fn(const PMod *m, const char *name)
{
    u32 i;
    for (i = 0; i < m->nfn; i++) if (peq(m->fn[i].fname, name)) return (int)i;
    return -1;
}

static int peval_int(PEval *ev, int id, i64 *out, u32 depth)
{
    PVal v;
    pz(&v, sizeof v);
    if (!peval_expr(ev, id, &v, depth) || v.is_list) return 0;
    *out = v.v;
    return 1;
}

static int peval_list_from(PEval *ev, int id, PVal *out, u32 depth)
{
    const PFn *fn = ev->fn;
    u32 n = 0;
    pz(out, sizeof *out);
    out->is_list = 1;
    if (id < 0) return 1;
    while (id >= 0 && (u32)id < fn->count) {
        i64 x;
        if (fn->node[id].kind != PN_LIST) return 0;
        if (fn->node[id].a >= 0) {
            if (n >= PLIST_MAX) return 0;
            if (!peval_int(ev, fn->node[id].a, &x, depth + 1)) return 0;
            out->item[n++] = x;
        }
        id = fn->node[id].c;
    }
    out->n = n;
    return 1;
}

static int peval_call(PEval *ev, const PNode *n, PVal *out, u32 depth)
{
    int fi;
    u32 nargs = 0, i;
    int arg;
    i64 av[GV3_PY_PARAM_MAX];
    PEval inner;
    PFn *callee;
    if (peq(n->name, "sum")) {
        PVal lst;
        i64 acc = 0, x;
        pz(&lst, sizeof lst);
        if (!peval_expr(ev, n->a, &lst, depth + 1) || !lst.is_list) return 0;
        for (i = 0; i < lst.n; i++) {
            x = lst.item[i];
            if (!pchk_add(acc, x, &acc)) return 0;
        }
        pz(out, sizeof *out);
        out->v = acc;
        return 1;
    }
    fi = pfind_fn(ev->mod, n->name);
    if (fi < 0) return 0;
    callee = (PFn *)&ev->mod->fn[fi];
    arg = n->a;
    while (arg >= 0 && (u32)arg < ev->fn->count) {
        if (nargs >= callee->nparam || nargs >= GV3_PY_PARAM_MAX) return 0;
        if (!peval_int(ev, ev->fn->node[arg].a, &av[nargs], depth + 1)) return 0;
        nargs++;
        arg = ev->fn->node[arg].c;
    }
    if (nargs != callee->nparam) return 0;
    pz(&inner, sizeof inner);
    inner.mod = ev->mod;
    inner.fn = callee;
    inner.depth = ev->depth + 1;
    if (inner.depth > 16) return 0;
    for (i = 0; i < nargs; i++) inner.bind[i].v = av[i];
    if (!peval_stmt(&inner, callee->body, 0)) return 0;
    if (!inner.ret) return 0;
    pz(out, sizeof *out);
    out->v = inner.rval;
    return 1;
}

static int peval_expr(PEval *ev, int id, PVal *out, u32 depth)
{
    const PFn *fn = ev->fn;
    const PNode *n;
    i64 ia, ib, r;
    int slot;
    if (!fn || id < 0 || (u32)id >= fn->count || depth > PDEPTH) return 0;
    n = &fn->node[id];
    pz(out, sizeof *out);
    if (n->kind == PN_NUM) { out->v = n->num; return 1; }
    if (n->kind == PN_VAR) {
        slot = pfind_eval_slot(ev, n->name);
        if (slot < 0) return 0;
        *out = ev->bind[slot];
        return 1;
    }
    if (n->kind == PN_LIST) return peval_list_from(ev, id, out, depth);
    if (n->kind == PN_RANGE) {
        /* range is only valid as a for-iterable; evaluating as expr is unsupported
           except we materialize it as a bounded list. */
        i64 start, stop, step, cur;
        u32 nitem = 0;
        if (!peval_int(ev, n->a, &start, depth + 1)) return 0;
        if (!peval_int(ev, n->b, &stop, depth + 1)) return 0;
        if (!peval_int(ev, n->c, &step, depth + 1) || !step) return 0;
        out->is_list = 1;
        cur = start;
        while ((step > 0 && cur < stop) || (step < 0 && cur > stop)) {
            if (nitem >= PLIST_MAX) return 0;
            out->item[nitem++] = cur;
            if (!pchk_add(cur, step, &cur)) return 0;
        }
        out->n = nitem;
        return 1;
    }
    if (n->kind == PN_UN) {
        if (!peval_int(ev, n->a, &ia, depth + 1)) return 0;
        if (n->op == PO_NEG) {
            if (ia == (-9223372036854775807LL - 1)) return 0;
            out->v = -ia;
            return 1;
        }
        if (n->op == PO_NOT) { out->v = ia ? 0 : 1; return 1; }
        return 0;
    }
    if (n->kind == PN_BIN) {
        if (!peval_int(ev, n->a, &ia, depth + 1) || !peval_int(ev, n->b, &ib, depth + 1)) return 0;
        if (n->op == PO_ADD && pchk_add(ia, ib, &r)) { out->v = r; return 1; }
        if (n->op == PO_SUB && pchk_sub(ia, ib, &r)) { out->v = r; return 1; }
        if (n->op == PO_MUL && pchk_mul(ia, ib, &r)) { out->v = r; return 1; }
        if (n->op == PO_DIV && pfloor_div(ia, ib, &r)) { out->v = r; return 1; }
        if (n->op == PO_MOD && pfloor_mod(ia, ib, &r)) { out->v = r; return 1; }
        return 0;
    }
    if (n->kind == PN_CMP) {
        if (!peval_int(ev, n->a, &ia, depth + 1) || !peval_int(ev, n->b, &ib, depth + 1)) return 0;
        if (n->op == PO_EQ) r = ia == ib;
        else if (n->op == PO_NE) r = ia != ib;
        else if (n->op == PO_LT) r = ia < ib;
        else if (n->op == PO_LE) r = ia <= ib;
        else if (n->op == PO_GT) r = ia > ib;
        else if (n->op == PO_GE) r = ia >= ib;
        else return 0;
        out->v = r;
        return 1;
    }
    if (n->kind == PN_LOGIC) {
        if (!peval_int(ev, n->a, &ia, depth + 1)) return 0;
        if (n->op == PO_AND) {
            if (!ia) { out->v = 0; return 1; }
            if (!peval_int(ev, n->b, &ib, depth + 1)) return 0;
            out->v = ib ? 1 : 0;
            return 1;
        }
        if (n->op == PO_OR) {
            if (ia) { out->v = 1; return 1; }
            if (!peval_int(ev, n->b, &ib, depth + 1)) return 0;
            out->v = ib ? 1 : 0;
            return 1;
        }
        return 0;
    }
    if (n->kind == PN_CALL) return peval_call(ev, n, out, depth);
    return 0;
}

static int peval_stmt(PEval *ev, int id, u32 depth)
{
    const PFn *fn = ev->fn;
    const PNode *n;
    PVal v;
    i64 cond;
    int slot;
    if (ev->ret) return 1;
    if (!fn || id < 0 || (u32)id >= fn->count || depth > PDEPTH) return 0;
    n = &fn->node[id];
    if (n->kind == PN_SEQ) {
        if (n->a >= 0 && !peval_stmt(ev, n->a, depth + 1)) return 0;
        if (ev->ret) return 1;
        if (n->c >= 0 && !peval_stmt(ev, n->c, depth + 1)) return 0;
        return 1;
    }
    if (n->kind == PN_RET) {
        if (!peval_int(ev, n->a, &ev->rval, depth + 1)) return 0;
        ev->ret = 1;
        return 1;
    }
    if (n->kind == PN_ASSIGN) {
        slot = pfind_eval_slot(ev, n->name);
        if (slot < 0) return 0;
        if (!peval_expr(ev, n->a, &v, depth + 1)) return 0;
        ev->bind[slot] = v;
        return 1;
    }
    if (n->kind == PN_IF) {
        if (!peval_int(ev, n->a, &cond, depth + 1)) return 0;
        if (cond) return peval_stmt(ev, n->b, depth + 1);
        if (n->num >= 0) return peval_stmt(ev, (int)n->num, depth + 1);
        return 1;
    }
    if (n->kind == PN_FOR) {
        PVal it;
        u32 i, steps = 0;
        slot = pfind_eval_slot(ev, n->name);
        if (slot < 0) return 0;
        if (n->a >= 0 && (u32)n->a < fn->count && fn->node[n->a].kind == PN_RANGE) {
            i64 start, stop, step, cur;
            if (!peval_int(ev, fn->node[n->a].a, &start, depth + 1)) return 0;
            if (!peval_int(ev, fn->node[n->a].b, &stop, depth + 1)) return 0;
            if (!peval_int(ev, fn->node[n->a].c, &step, depth + 1) || !step) return 0;
            cur = start;
            while ((step > 0 && cur < stop) || (step < 0 && cur > stop)) {
                if (++steps > PITER_MAX) return 0;
                pz(&ev->bind[slot], sizeof ev->bind[slot]);
                ev->bind[slot].v = cur;
                if (!peval_stmt(ev, n->b, depth + 1)) return 0;
                if (ev->ret) return 1;
                if (!pchk_add(cur, step, &cur)) return 0;
            }
            return 1;
        }
        pz(&it, sizeof it);
        if (!peval_expr(ev, n->a, &it, depth + 1) || !it.is_list) return 0;
        for (i = 0; i < it.n; i++) {
            if (++steps > PITER_MAX) return 0;
            pz(&ev->bind[slot], sizeof ev->bind[slot]);
            ev->bind[slot].v = it.item[i];
            if (!peval_stmt(ev, n->b, depth + 1)) return 0;
            if (ev->ret) return 1;
        }
        return 1;
    }
    return 0;
}

static int peval_fn(const PMod *m, u32 fi, const i64 *args, u32 nargs, i64 *out)
{
    static PEval ev;
    u32 i;
    const PFn *fn;
    if (!m || fi >= m->nfn || !out) return 0;
    fn = &m->fn[fi];
    if (nargs != fn->nparam) return 0;
    if (nargs && !args) return 0;
    pz(&ev, sizeof ev);
    ev.mod = m;
    ev.fn = (PFn *)fn;
    for (i = 0; i < nargs; i++) ev.bind[i].v = args[i];
    if (!peval_stmt(&ev, fn->body, 0) || !ev.ret) return 0;
    *out = ev.rval;
    return 1;
}

int gv3_lang_py_emit(const char *src, char *out, u32 cap)
{
    pempty(out, cap);
    if (!src || !out || !cap) return GV3_PY_ARGS;
    if (!pparse_mod(src)) return s_err ? s_err : GV3_PY_PARSE;
    return pe_mod(&s_mod, out, cap);
}

int gv3_lang_py_eval(const char *src, const i64 *args, u32 nargs, i64 *out)
{
    if (!src || !out) return GV3_PY_ARGS;
    if (nargs > GV3_PY_PARAM_MAX) return GV3_PY_ARGS;
    if (!pparse_mod(src)) return s_err ? s_err : GV3_PY_PARSE;
    if (s_mod.nfn != 1) return GV3_PY_UNSUPPORTED;
    if (!peval_fn(&s_mod, 0, args, nargs, out)) return GV3_PY_EVAL;
    return GV3_PY_OK;
}

int gv3_lang_py_roundtrip(const char *src, const i64 *args, u32 nargs, i64 *out)
{
    static char emit[GV3_PY_OUT_MAX];
    i64 a = 0, b = 0;
    int rc;
    if (!src || !out) return GV3_PY_ARGS;
    rc = gv3_lang_py_eval(src, args, nargs, &a);
    if (rc != GV3_PY_OK) return rc;
    rc = gv3_lang_py_emit(src, emit, sizeof emit);
    if (rc != GV3_PY_OK) return rc;
    rc = gv3_lang_py_eval(emit, args, nargs, &b);
    if (rc != GV3_PY_OK) return rc;
    if (a != b) return GV3_PY_EVAL;
    *out = a;
    return GV3_PY_OK;
}
