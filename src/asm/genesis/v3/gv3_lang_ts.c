/* Bounded TypeScript frontend and emitter. Kernel32 only, no CRT. */
#include "gv3_lang_ts.h"

enum {
    TK_EOF = 0, TK_ID, TK_NUM,
    TK_FUNCTION, TK_RETURN, TK_IF, TK_ELSE, TK_WHILE, TK_LET, TK_NUMBER, TK_LENGTH,
    TK_LP, TK_RP, TK_LB, TK_RB, TK_LS, TK_RS,
    TK_COMMA, TK_SEMI, TK_COLON, TK_DOT, TK_ASSIGN,
    TK_PLUS, TK_MINUS, TK_STAR, TK_SLASH, TK_PCT, TK_BANG,
    TK_EQ, TK_NE, TK_LT, TK_LE, TK_GT, TK_GE, TK_AND, TK_OR
};

enum {
    TN_NUM = 1, TN_VAR, TN_BIN, TN_UN, TN_CMP, TN_LOGIC,
    TN_RET, TN_DECL, TN_ASSIGN, TN_IF, TN_WHILE, TN_SEQ,
    TN_IDX, TN_LEN, TN_CALL, TN_ARG
};

enum {
    TO_ADD = 1, TO_SUB, TO_MUL, TO_DIV, TO_MOD,
    TO_EQ, TO_NE, TO_LT, TO_LE, TO_GT, TO_GE,
    TO_AND, TO_OR, TO_NOT, TO_NEG
};

enum {
    TS_TOK_MAX = 2048,
    TS_NODE_MAX = 160,
    TS_DEPTH = 32,
    TS_ITER_MAX = 100000
};

typedef struct {
    u32 kind;
    i64 num;
    char text[GV3_TS_NAME];
} TsTok;

typedef struct {
    u32 kind, op;
    i64 num;
    int a, b, c;
    char name[GV3_TS_NAME];
} TsNode;

typedef struct {
    char fname[GV3_TS_NAME];
    u32 nparam, nlocal, count;
    char pname[GV3_TS_PARAM_MAX][GV3_TS_NAME];
    u32 pkind[GV3_TS_PARAM_MAX];
    char lname[GV3_TS_LOCAL_MAX][GV3_TS_NAME];
    TsNode node[TS_NODE_MAX];
    int body;
} TsFn;

typedef struct {
    TsFn fn[GV3_TS_FN_MAX];
    u32 nfn;
} TsMod;

typedef struct {
    char *out;
    u32 cap, n, js;
} TsEmit;

typedef struct {
    i64 slot[GV3_TS_PARAM_MAX + GV3_TS_LOCAL_MAX];
    const i64 *arr;
    u32 narr;
    int arr_slot;
} TsFrame;

static TsTok s_tok[TS_TOK_MAX];
static u32 s_ntok, s_ti;
static int s_err;
static TsMod s_mod;
static TsFn *s_cur;
static char s_tsc[GV3_TS_PATH];
static char s_node[GV3_TS_PATH];
static TsTok s_eof;

static void tz(void *d, u32 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 tlen(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static void tcopy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return;
    if (s)
        while (s[i] && i + 1 < cap) {
            d[i] = s[i];
            i++;
        }
    d[i] = 0;
}

static int teq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static char tlow(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

static int tieq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && tlow(*a) == tlow(*b)) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static int tid0(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$';
}

static int tid(char c)
{
    return tid0(c) || (c >= '0' && c <= '9');
}

static int tdigit(char c)
{
    return c >= '0' && c <= '9';
}

static int tspace(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v';
}

static int tidok(const char *s)
{
    u32 i;
    if (!s || !s[0] || !tid0(s[0]))
        return 0;
    for (i = 1; s[i]; i++) {
        if (i + 1 >= GV3_TS_NAME)
            return 0;
        if (!tid(s[i]))
            return 0;
    }
    return i < GV3_TS_NAME;
}

static void tfail(int c)
{
    if (!s_err)
        s_err = c;
}

static void tempty(char *out, u32 cap)
{
    if (out && cap)
        out[0] = 0;
}

static int tunsup_word(const char *s)
{
    static const char *const w[] = {
        "class", "interface", "enum", "namespace", "module", "import", "export",
        "type", "implements", "extends", "public", "private", "protected",
        "readonly", "abstract", "declare", "async", "await", "yield", "from",
        "as", "satisfies", "keyof", "infer", "never", "unknown", "any",
        "string", "boolean", "bigint", "symbol", "object", "undefined",
        "null", "void", "const", "var", "true", "false", "new", "this",
        "super", "typeof", "instanceof", "in", "of", "try", "catch", "throw",
        "finally", "for", "switch", "case", "default", "break", "continue",
        "do", "with", "debugger", "package", "require", "constructor",
        "static", "get", "set", "delete", "void_unused",
        0
    };
    u32 i;
    if (!s)
        return 0;
    for (i = 0; w[i]; i++)
        if (teq(s, w[i]))
            return 1;
    return 0;
}

int gv3_lang_ts_id(const char *name)
{
    if (!name)
        return GV3_TS_ARGS;
    if (tieq(name, "typescript") || tieq(name, "ts"))
        return GV3_TS_OK;
    return GV3_TS_UNKNOWN_LANG;
}

static int tfile_ok(const char *path)
{
    DWORD a;
    if (!path || !path[0])
        return 0;
    a = GetFileAttributesA(path);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static int tjoin(char *d, u32 cap, const char *a, const char *b)
{
    u32 n, i;
    if (!d || !cap || !a)
        return 0;
    tcopy(d, cap, a);
    n = tlen(d);
    if (n && d[n - 1] != '\\' && d[n - 1] != '/') {
        if (n + 1 >= cap)
            return 0;
        d[n++] = '\\';
        d[n] = 0;
    }
    if (!b)
        return 1;
    i = 0;
    while (b[i] && n + 1 < cap) {
        d[n++] = b[i++];
    }
    d[n] = 0;
    return b[i] == 0;
}

static int tsearch_path(const char *name, char *out, u32 cap)
{
    char buf[GV3_TS_PATH];
    DWORD n;
    if (!name || !out || cap < 8)
        return 0;
    n = SearchPathA(0, name, 0, GV3_TS_PATH, buf, 0);
    if (!n || n >= GV3_TS_PATH)
        return 0;
    if (!tfile_ok(buf))
        return 0;
    tcopy(out, cap, buf);
    return 1;
}

static int ttry_path(const char *path, char *out, u32 cap)
{
    if (!tfile_ok(path))
        return 0;
    tcopy(out, cap, path);
    return 1;
}

static int twalk_tsc(const char *root, u32 depth, char *out, u32 cap)
{
    char pat[GV3_TS_PATH];
    char child[GV3_TS_PATH];
    char cand[GV3_TS_PATH];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    if (!root || depth > 4)
        return 0;
    if (!tjoin(cand, GV3_TS_PATH, root, "node_modules\\typescript\\bin\\tsc"))
        return 0;
    if (ttry_path(cand, out, cap))
        return 1;
    if (!tjoin(cand, GV3_TS_PATH, root, "typescript\\bin\\tsc"))
        return 0;
    if (ttry_path(cand, out, cap))
        return 1;
    if (depth == 4)
        return 0;
    if (!tjoin(pat, GV3_TS_PATH, root, "*"))
        return 0;
    h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
            continue;
        if (fd.cFileName[0] == '.' &&
            (fd.cFileName[1] == 0 || (fd.cFileName[1] == '.' && fd.cFileName[2] == 0)))
            continue;
        if (tieq(fd.cFileName, "Windows") || tieq(fd.cFileName, "Temp") ||
            tieq(fd.cFileName, "Microsoft") || tieq(fd.cFileName, "Packages") ||
            tieq(fd.cFileName, "npm-cache") || tieq(fd.cFileName, "pip") ||
            tieq(fd.cFileName, "Google") || tieq(fd.cFileName, "Mozilla"))
            continue;
        if (!tjoin(child, GV3_TS_PATH, root, fd.cFileName))
            continue;
        if (twalk_tsc(child, depth + 1, out, cap)) {
            FindClose(h);
            return 1;
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return 0;
}

int gv3_lang_ts_find_tsc(char *path, u32 cap)
{
    char env[GV3_TS_PATH];
    char cand[GV3_TS_PATH];
    DWORD n;
    tz(s_tsc, sizeof s_tsc);
    if (path && cap)
        path[0] = 0;
    if (tsearch_path("tsc.cmd", s_tsc, GV3_TS_PATH) ||
        tsearch_path("tsc.exe", s_tsc, GV3_TS_PATH) ||
        tsearch_path("tsc", s_tsc, GV3_TS_PATH))
        goto found;
    if (ttry_path("C:\\Program Files\\nodejs\\tsc.cmd", s_tsc, GV3_TS_PATH) ||
        ttry_path("C:\\Program Files\\nodejs\\node_modules\\typescript\\bin\\tsc", s_tsc, GV3_TS_PATH) ||
        ttry_path("C:\\Program Files (x86)\\nodejs\\tsc.cmd", s_tsc, GV3_TS_PATH))
        goto found;
    n = GetEnvironmentVariableA("APPDATA", env, GV3_TS_PATH);
    if (n && n < GV3_TS_PATH) {
        if (tjoin(cand, GV3_TS_PATH, env, "npm\\tsc.cmd") && ttry_path(cand, s_tsc, GV3_TS_PATH))
            goto found;
        if (tjoin(cand, GV3_TS_PATH, env, "npm\\node_modules\\typescript\\bin\\tsc") &&
            ttry_path(cand, s_tsc, GV3_TS_PATH))
            goto found;
    }
    n = GetEnvironmentVariableA("LOCALAPPDATA", env, GV3_TS_PATH);
    if (n && n < GV3_TS_PATH) {
        if (tjoin(cand, GV3_TS_PATH, env, "npm\\tsc.cmd") && ttry_path(cand, s_tsc, GV3_TS_PATH))
            goto found;
        if (twalk_tsc(env, 0, s_tsc, GV3_TS_PATH))
            goto found;
    }
    n = GetEnvironmentVariableA("ProgramFiles", env, GV3_TS_PATH);
    if (n && n < GV3_TS_PATH && twalk_tsc(env, 2, s_tsc, GV3_TS_PATH))
        goto found;
    return GV3_TS_TSC_MISSING;
found:
    if (path && cap)
        tcopy(path, cap, s_tsc);
    return GV3_TS_OK;
}

int gv3_lang_ts_find_node(char *path, u32 cap)
{
    tz(s_node, sizeof s_node);
    if (path && cap)
        path[0] = 0;
    if (tsearch_path("node.exe", s_node, GV3_TS_PATH) ||
        tsearch_path("node", s_node, GV3_TS_PATH) ||
        ttry_path("C:\\Program Files\\nodejs\\node.exe", s_node, GV3_TS_PATH)) {
        if (path && cap)
            tcopy(path, cap, s_node);
        return GV3_TS_OK;
    }
    return GV3_TS_IO;
}

const char *gv3_lang_ts_tsc_path(void)
{
    return s_tsc;
}

const char *gv3_lang_ts_node_path(void)
{
    return s_node;
}

static int tlex(const char *src)
{
    const char *s = src;
    s_ntok = 0;
    s_ti = 0;
    s_err = 0;
    tz(s_tok, sizeof s_tok);
    if (!src) {
        tfail(GV3_TS_ARGS);
        return 0;
    }
    if (tlen(src) >= GV3_TS_SRC_MAX) {
        tfail(GV3_TS_CAPACITY);
        return 0;
    }
    while (*s) {
        TsTok *t;
        if (s_ntok + 1 >= TS_TOK_MAX) {
            tfail(GV3_TS_CAPACITY);
            return 0;
        }
        if (tspace(*s)) {
            s++;
            continue;
        }
        if (s[0] == '/' && s[1] == '/') {
            s += 2;
            while (*s && *s != '\n')
                s++;
            continue;
        }
        if (s[0] == '/' && s[1] == '*') {
            s += 2;
            while (*s && !(s[0] == '*' && s[1] == '/'))
                s++;
            if (!*s) {
                tfail(GV3_TS_PARSE);
                return 0;
            }
            s += 2;
            continue;
        }
        t = &s_tok[s_ntok];
        tz(t, sizeof *t);
        if (*s == '"' || *s == '\'' || *s == '`' || *s == '?' || *s == '@' ||
            *s == '#' || *s == '\\' || *s == '~' || *s == '^' || *s == '|' ||
            *s == '&') {
            if (s[0] == '&' && s[1] == '&') {
                t->kind = TK_AND;
                s += 2;
                s_ntok++;
                continue;
            }
            if (s[0] == '|' && s[1] == '|') {
                t->kind = TK_OR;
                s += 2;
                s_ntok++;
                continue;
            }
            tfail(GV3_TS_UNSUPPORTED);
            return 0;
        }
        if (s[0] == '=' && s[1] == '>') {
            tfail(GV3_TS_UNSUPPORTED);
            return 0;
        }
        if (s[0] == '.' && s[1] == '.' && s[2] == '.') {
            tfail(GV3_TS_UNSUPPORTED);
            return 0;
        }
        if (tid0(*s)) {
            u32 n = 0;
            while (tid(*s) && n + 1 < GV3_TS_NAME)
                t->text[n++] = *s++;
            t->text[n] = 0;
            if (tid(*s)) {
                tfail(GV3_TS_CAPACITY);
                return 0;
            }
            if (tunsup_word(t->text)) {
                tfail(GV3_TS_UNSUPPORTED);
                return 0;
            }
            if (teq(t->text, "function"))
                t->kind = TK_FUNCTION;
            else if (teq(t->text, "return"))
                t->kind = TK_RETURN;
            else if (teq(t->text, "if"))
                t->kind = TK_IF;
            else if (teq(t->text, "else"))
                t->kind = TK_ELSE;
            else if (teq(t->text, "while"))
                t->kind = TK_WHILE;
            else if (teq(t->text, "let"))
                t->kind = TK_LET;
            else if (teq(t->text, "number"))
                t->kind = TK_NUMBER;
            else if (teq(t->text, "length"))
                t->kind = TK_LENGTH;
            else
                t->kind = TK_ID;
            s_ntok++;
            continue;
        }
        if (tdigit(*s)) {
            u64 v = 0;
            if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X' || s[1] == 'b' || s[1] == 'B' ||
                                s[1] == 'o' || s[1] == 'O' || s[1] == 'n')) {
                tfail(GV3_TS_UNSUPPORTED);
                return 0;
            }
            while (tdigit(*s)) {
                if (v > 922337203685477580ULL) {
                    tfail(GV3_TS_UNSUPPORTED);
                    return 0;
                }
                v = v * 10 + (u64)(*s - '0');
                s++;
            }
            if (*s == '.' || *s == 'e' || *s == 'E' || *s == 'n') {
                tfail(GV3_TS_UNSUPPORTED);
                return 0;
            }
            if (v > 9223372036854775807ULL) {
                tfail(GV3_TS_UNSUPPORTED);
                return 0;
            }
            t->kind = TK_NUM;
            t->num = (i64)v;
            s_ntok++;
            continue;
        }
        if (s[0] == '=' && s[1] == '=' && s[2] == '=') {
            t->kind = TK_EQ;
            s += 3;
            s_ntok++;
            continue;
        }
        if (s[0] == '!' && s[1] == '=' && s[2] == '=') {
            t->kind = TK_NE;
            s += 3;
            s_ntok++;
            continue;
        }
        if (s[0] == '=' && s[1] == '=') {
            t->kind = TK_EQ;
            s += 2;
            s_ntok++;
            continue;
        }
        if (s[0] == '!' && s[1] == '=') {
            t->kind = TK_NE;
            s += 2;
            s_ntok++;
            continue;
        }
        if (s[0] == '<' && s[1] == '=') {
            t->kind = TK_LE;
            s += 2;
            s_ntok++;
            continue;
        }
        if (s[0] == '>' && s[1] == '=') {
            t->kind = TK_GE;
            s += 2;
            s_ntok++;
            continue;
        }
        if (s[0] == '+' && s[1] == '+') {
            tfail(GV3_TS_UNSUPPORTED);
            return 0;
        }
        if (s[0] == '-' && s[1] == '-') {
            tfail(GV3_TS_UNSUPPORTED);
            return 0;
        }
        if (s[0] == '+' && s[1] == '=') {
            tfail(GV3_TS_UNSUPPORTED);
            return 0;
        }
        if (s[0] == '-' && s[1] == '=') {
            tfail(GV3_TS_UNSUPPORTED);
            return 0;
        }
        if (s[0] == '*' && s[1] == '*') {
            tfail(GV3_TS_UNSUPPORTED);
            return 0;
        }
        switch (*s) {
        case '(': t->kind = TK_LP; break;
        case ')': t->kind = TK_RP; break;
        case '{': t->kind = TK_LB; break;
        case '}': t->kind = TK_RB; break;
        case '[': t->kind = TK_LS; break;
        case ']': t->kind = TK_RS; break;
        case ',': t->kind = TK_COMMA; break;
        case ';': t->kind = TK_SEMI; break;
        case ':': t->kind = TK_COLON; break;
        case '.': t->kind = TK_DOT; break;
        case '=': t->kind = TK_ASSIGN; break;
        case '+': t->kind = TK_PLUS; break;
        case '-': t->kind = TK_MINUS; break;
        case '*': t->kind = TK_STAR; break;
        case '/': t->kind = TK_SLASH; break;
        case '%': t->kind = TK_PCT; break;
        case '!': t->kind = TK_BANG; break;
        case '<': t->kind = TK_LT; break;
        case '>': t->kind = TK_GT; break;
        default:
            tfail(GV3_TS_PARSE);
            return 0;
        }
        s++;
        s_ntok++;
    }
    return 1;
}

static TsTok *tcur(void)
{
    if (s_ti < s_ntok)
        return &s_tok[s_ti];
    tz(&s_eof, sizeof s_eof);
    s_eof.kind = TK_EOF;
    return &s_eof;
}

static void tadv(void)
{
    if (s_ti < s_ntok)
        s_ti++;
}

static int taccept(u32 k)
{
    if (tcur()->kind == k) {
        tadv();
        return 1;
    }
    return 0;
}

static int twant(u32 k)
{
    if (taccept(k))
        return 1;
    tfail(GV3_TS_PARSE);
    return 0;
}

static int tnew(TsFn *fn, u32 kind, u32 op, i64 num, int a, int b, int c, const char *name)
{
    TsNode *n;
    if (!fn || fn->count >= TS_NODE_MAX) {
        tfail(GV3_TS_CAPACITY);
        return -1;
    }
    n = &fn->node[fn->count];
    tz(n, sizeof *n);
    n->kind = kind;
    n->op = op;
    n->num = num;
    n->a = a;
    n->b = b;
    n->c = c;
    if (name)
        tcopy(n->name, GV3_TS_NAME, name);
    return (int)fn->count++;
}

static int tfind_fn(const char *name)
{
    u32 i;
    for (i = 0; i < s_mod.nfn; i++)
        if (teq(s_mod.fn[i].fname, name))
            return (int)i;
    return -1;
}

static int tfind_param(const TsFn *fn, const char *name)
{
    u32 i;
    for (i = 0; i < fn->nparam; i++)
        if (teq(fn->pname[i], name))
            return (int)i;
    return -1;
}

static int tfind_local(const TsFn *fn, const char *name)
{
    u32 i;
    for (i = 0; i < fn->nlocal; i++)
        if (teq(fn->lname[i], name))
            return (int)i;
    return -1;
}

static int tparse_type(u32 *kind)
{
    if (!twant(TK_NUMBER))
        return 0;
    if (taccept(TK_LS)) {
        if (!twant(TK_RS))
            return 0;
        *kind = GV3_TS_PK_ARRAY;
        return 1;
    }
    *kind = GV3_TS_PK_SCALAR;
    return 1;
}

static int tparse_expr(TsFn *fn, u32 depth);
static int tparse_stmt(TsFn *fn, u32 depth);

static int tparse_primary(TsFn *fn, u32 depth)
{
    TsTok *t = tcur();
    int id, idx, args, last, arg, pi;
    char name[GV3_TS_NAME];
    if (depth > TS_DEPTH) {
        tfail(GV3_TS_CAPACITY);
        return -1;
    }
    if (t->kind == TK_NUM) {
        i64 v = t->num;
        tadv();
        return tnew(fn, TN_NUM, 0, v, -1, -1, -1, 0);
    }
    if (t->kind == TK_LP) {
        tadv();
        id = tparse_expr(fn, depth + 1);
        if (id < 0)
            return -1;
        if (!twant(TK_RP))
            return -1;
        return id;
    }
    if (t->kind == TK_ID) {
        tcopy(name, GV3_TS_NAME, t->text);
        tadv();
        if (taccept(TK_LP)) {
                args = -1;
            last = -1;
            if (tcur()->kind != TK_RP) {
                for (;;) {
                    arg = tparse_expr(fn, depth + 1);
                    if (arg < 0)
                        return -1;
                    id = tnew(fn, TN_ARG, 0, 0, arg, -1, -1, 0);
                    if (id < 0)
                        return -1;
                    if (last < 0)
                        args = id;
                    else
                        fn->node[last].c = id;
                    last = id;
                    if (!taccept(TK_COMMA))
                        break;
                }
            }
            if (!twant(TK_RP))
                return -1;
            return tnew(fn, TN_CALL, 0, 0, args, -1, -1, name);
        }
        if (taccept(TK_LS)) {
            pi = tfind_param(fn, name);
            if (pi < 0 || fn->pkind[pi] != GV3_TS_PK_ARRAY) {
                tfail(GV3_TS_TYPE);
                return -1;
            }
            idx = tparse_expr(fn, depth + 1);
            if (idx < 0)
                return -1;
            if (!twant(TK_RS))
                return -1;
            return tnew(fn, TN_IDX, 0, pi, idx, -1, -1, name);
        }
        if (taccept(TK_DOT)) {
            pi = tfind_param(fn, name);
            if (pi < 0 || fn->pkind[pi] != GV3_TS_PK_ARRAY) {
                tfail(GV3_TS_TYPE);
                return -1;
            }
            if (!twant(TK_LENGTH))
                return -1;
            return tnew(fn, TN_LEN, 0, pi, -1, -1, -1, name);
        }
        pi = tfind_param(fn, name);
        if (pi >= 0 && fn->pkind[pi] == GV3_TS_PK_ARRAY) {
            tfail(GV3_TS_TYPE);
            return -1;
        }
        if (pi < 0 && tfind_local(fn, name) < 0) {
            tfail(GV3_TS_PARSE);
            return -1;
        }
        return tnew(fn, TN_VAR, 0, 0, -1, -1, -1, name);
    }
    tfail(GV3_TS_PARSE);
    return -1;
}

static int tparse_unary(TsFn *fn, u32 depth)
{
    int a;
    if (taccept(TK_MINUS)) {
        a = tparse_unary(fn, depth + 1);
        if (a < 0)
            return -1;
        return tnew(fn, TN_UN, TO_NEG, 0, a, -1, -1, 0);
    }
    if (taccept(TK_BANG)) {
        a = tparse_unary(fn, depth + 1);
        if (a < 0)
            return -1;
        return tnew(fn, TN_UN, TO_NOT, 0, a, -1, -1, 0);
    }
    if (taccept(TK_PLUS))
        return tparse_unary(fn, depth + 1);
    return tparse_primary(fn, depth);
}

static int tparse_mul(TsFn *fn, u32 depth)
{
    int a, b;
    u32 op;
    a = tparse_unary(fn, depth);
    if (a < 0)
        return -1;
    for (;;) {
        if (tcur()->kind == TK_STAR)
            op = TO_MUL;
        else if (tcur()->kind == TK_SLASH)
            op = TO_DIV;
        else if (tcur()->kind == TK_PCT)
            op = TO_MOD;
        else
            break;
        tadv();
        b = tparse_unary(fn, depth);
        if (b < 0)
            return -1;
        a = tnew(fn, TN_BIN, op, 0, a, b, -1, 0);
        if (a < 0)
            return -1;
    }
    return a;
}

static int tparse_add(TsFn *fn, u32 depth)
{
    int a, b;
    u32 op;
    a = tparse_mul(fn, depth);
    if (a < 0)
        return -1;
    for (;;) {
        if (tcur()->kind == TK_PLUS)
            op = TO_ADD;
        else if (tcur()->kind == TK_MINUS)
            op = TO_SUB;
        else
            break;
        tadv();
        b = tparse_mul(fn, depth);
        if (b < 0)
            return -1;
        a = tnew(fn, TN_BIN, op, 0, a, b, -1, 0);
        if (a < 0)
            return -1;
    }
    return a;
}

static int tparse_cmp(TsFn *fn, u32 depth)
{
    int a, b;
    u32 op;
    a = tparse_add(fn, depth);
    if (a < 0)
        return -1;
    for (;;) {
        if (tcur()->kind == TK_EQ)
            op = TO_EQ;
        else if (tcur()->kind == TK_NE)
            op = TO_NE;
        else if (tcur()->kind == TK_LT)
            op = TO_LT;
        else if (tcur()->kind == TK_LE)
            op = TO_LE;
        else if (tcur()->kind == TK_GT)
            op = TO_GT;
        else if (tcur()->kind == TK_GE)
            op = TO_GE;
        else
            break;
        tadv();
        b = tparse_add(fn, depth);
        if (b < 0)
            return -1;
        a = tnew(fn, TN_CMP, op, 0, a, b, -1, 0);
        if (a < 0)
            return -1;
    }
    return a;
}

static int tparse_and(TsFn *fn, u32 depth)
{
    int a, b;
    a = tparse_cmp(fn, depth);
    if (a < 0)
        return -1;
    while (taccept(TK_AND)) {
        b = tparse_cmp(fn, depth);
        if (b < 0)
            return -1;
        a = tnew(fn, TN_LOGIC, TO_AND, 0, a, b, -1, 0);
        if (a < 0)
            return -1;
    }
    return a;
}

static int tparse_expr(TsFn *fn, u32 depth)
{
    int a, b;
    a = tparse_and(fn, depth);
    if (a < 0)
        return -1;
    while (taccept(TK_OR)) {
        b = tparse_and(fn, depth);
        if (b < 0)
            return -1;
        a = tnew(fn, TN_LOGIC, TO_OR, 0, a, b, -1, 0);
        if (a < 0)
            return -1;
    }
    return a;
}

static int tseq(TsFn *fn, int a, int b)
{
    int id;
    if (a < 0)
        return b;
    if (b < 0)
        return a;
    id = tnew(fn, TN_SEQ, 0, 0, a, -1, b, 0);
    return id;
}

static int tparse_block(TsFn *fn, u32 depth)
{
    int seq, st;
    if (!twant(TK_LB))
        return -1;
    seq = -1;
    while (tcur()->kind != TK_RB && tcur()->kind != TK_EOF && !s_err) {
        st = tparse_stmt(fn, depth + 1);
        if (st < 0)
            return -1;
        seq = tseq(fn, seq, st);
        if (seq < 0)
            return -1;
    }
    if (!twant(TK_RB))
        return -1;
    if (seq < 0)
        seq = tnew(fn, TN_SEQ, 0, 0, -1, -1, -1, 0);
    return seq;
}

static int tparse_stmt(TsFn *fn, u32 depth)
{
    int a, b, e;
    char name[GV3_TS_NAME];
    u32 kind;
    if (depth > TS_DEPTH) {
        tfail(GV3_TS_CAPACITY);
        return -1;
    }
    if (tcur()->kind == TK_LB)
        return tparse_block(fn, depth);
    if (taccept(TK_RETURN)) {
        a = tparse_expr(fn, depth);
        if (a < 0)
            return -1;
        if (!twant(TK_SEMI))
            return -1;
        return tnew(fn, TN_RET, 0, 0, a, -1, -1, 0);
    }
    if (taccept(TK_LET)) {
        if (tcur()->kind != TK_ID) {
            tfail(GV3_TS_PARSE);
            return -1;
        }
        tcopy(name, GV3_TS_NAME, tcur()->text);
        tadv();
        if (tfind_param(fn, name) >= 0 || tfind_local(fn, name) >= 0) {
            tfail(GV3_TS_PARSE);
            return -1;
        }
        if (fn->nlocal >= GV3_TS_LOCAL_MAX) {
            tfail(GV3_TS_CAPACITY);
            return -1;
        }
        if (!twant(TK_COLON))
            return -1;
        if (!tparse_type(&kind))
            return -1;
        if (kind != GV3_TS_PK_SCALAR) {
            tfail(GV3_TS_UNSUPPORTED);
            return -1;
        }
        tcopy(fn->lname[fn->nlocal], GV3_TS_NAME, name);
        fn->nlocal++;
        a = -1;
        if (taccept(TK_ASSIGN)) {
            a = tparse_expr(fn, depth);
            if (a < 0)
                return -1;
        }
        if (!twant(TK_SEMI))
            return -1;
        return tnew(fn, TN_DECL, 0, 0, a, -1, -1, name);
    }
    if (taccept(TK_IF)) {
        if (!twant(TK_LP))
            return -1;
        a = tparse_expr(fn, depth);
        if (a < 0)
            return -1;
        if (!twant(TK_RP))
            return -1;
        b = tparse_stmt(fn, depth);
        if (b < 0)
            return -1;
        e = -1;
        if (taccept(TK_ELSE)) {
            e = tparse_stmt(fn, depth);
            if (e < 0)
                return -1;
        }
        return tnew(fn, TN_IF, 0, e, a, b, -1, 0);
    }
    if (taccept(TK_WHILE)) {
        if (!twant(TK_LP))
            return -1;
        a = tparse_expr(fn, depth);
        if (a < 0)
            return -1;
        if (!twant(TK_RP))
            return -1;
        b = tparse_stmt(fn, depth);
        if (b < 0)
            return -1;
        return tnew(fn, TN_WHILE, 0, 0, a, b, -1, 0);
    }
    if (tcur()->kind == TK_ID) {
        tcopy(name, GV3_TS_NAME, tcur()->text);
        tadv();
        if (!twant(TK_ASSIGN))
            return -1;
        a = tparse_expr(fn, depth);
        if (a < 0)
            return -1;
        if (!twant(TK_SEMI))
            return -1;
        if (tfind_param(fn, name) >= 0) {
            if (fn->pkind[tfind_param(fn, name)] == GV3_TS_PK_ARRAY) {
                tfail(GV3_TS_TYPE);
                return -1;
            }
        } else if (tfind_local(fn, name) < 0) {
            tfail(GV3_TS_PARSE);
            return -1;
        }
        return tnew(fn, TN_ASSIGN, 0, 0, a, -1, -1, name);
    }
    tfail(GV3_TS_PARSE);
    return -1;
}

static int tparse_fn(void)
{
    TsFn *fn;
    u32 kind, narr;
    char name[GV3_TS_NAME];
    if (s_mod.nfn >= GV3_TS_FN_MAX) {
        tfail(GV3_TS_CAPACITY);
        return 0;
    }
    if (!twant(TK_FUNCTION))
        return 0;
    if (tcur()->kind != TK_ID) {
        tfail(GV3_TS_PARSE);
        return 0;
    }
    tcopy(name, GV3_TS_NAME, tcur()->text);
    if (!tidok(name) || tfind_fn(name) >= 0) {
        tfail(GV3_TS_PARSE);
        return 0;
    }
    tadv();
    fn = &s_mod.fn[s_mod.nfn];
    tz(fn, sizeof *fn);
    tcopy(fn->fname, GV3_TS_NAME, name);
    s_cur = fn;
    if (!twant(TK_LP))
        return 0;
    narr = 0;
    if (tcur()->kind != TK_RP) {
        for (;;) {
            if (fn->nparam >= GV3_TS_PARAM_MAX) {
                tfail(GV3_TS_CAPACITY);
                return 0;
            }
            if (tcur()->kind != TK_ID) {
                tfail(tcur()->kind == TK_RP ? GV3_TS_PARSE : GV3_TS_TYPE);
                return 0;
            }
            tcopy(fn->pname[fn->nparam], GV3_TS_NAME, tcur()->text);
            {
                u32 i;
                for (i = 0; i < fn->nparam; i++)
                    if (teq(fn->pname[i], tcur()->text)) {
                        tfail(GV3_TS_PARSE);
                        return 0;
                    }
            }
            tadv();
            if (tcur()->kind != TK_COLON) {
                tfail(GV3_TS_TYPE);
                return 0;
            }
            tadv();
            if (!tparse_type(&kind))
                return 0;
            if (kind == GV3_TS_PK_ARRAY) {
                if (narr || fn->nparam != 0) {
                    tfail(GV3_TS_UNSUPPORTED);
                    return 0;
                }
                narr++;
            }
            fn->pkind[fn->nparam] = kind;
            fn->nparam++;
            if (!taccept(TK_COMMA))
                break;
        }
    }
    if (!twant(TK_RP))
        return 0;
    if (tcur()->kind != TK_COLON) {
        tfail(GV3_TS_TYPE);
        return 0;
    }
    tadv();
    if (!tparse_type(&kind) || kind != GV3_TS_PK_SCALAR)
        return 0;
    fn->body = tparse_block(fn, 0);
    if (fn->body < 0)
        return 0;
    s_mod.nfn++;
    return 1;
}

static int tcheck_calls(void)
{
    u32 f, i, argc;
    int fi, arg;
    for (f = 0; f < s_mod.nfn; f++) {
        for (i = 0; i < s_mod.fn[f].count; i++) {
            if (s_mod.fn[f].node[i].kind != TN_CALL)
                continue;
            fi = tfind_fn(s_mod.fn[f].node[i].name);
            if (fi < 0) {
                tfail(GV3_TS_PARSE);
                return 0;
            }
            argc = 0;
            arg = s_mod.fn[f].node[i].a;
            while (arg >= 0) {
                argc++;
                arg = s_mod.fn[f].node[arg].c;
            }
            if (argc != s_mod.fn[fi].nparam) {
                tfail(GV3_TS_PARSE);
                return 0;
            }
            if (s_mod.fn[fi].nparam && s_mod.fn[fi].pkind[0] == GV3_TS_PK_ARRAY) {
                tfail(GV3_TS_UNSUPPORTED);
                return 0;
            }
        }
    }
    return 1;
}

static int tparse_mod(const char *src)
{
    tz(&s_mod, sizeof s_mod);
    s_cur = 0;
    if (!tlex(src))
        return 0;
    if (tcur()->kind == TK_EOF) {
        tfail(GV3_TS_PARSE);
        return 0;
    }
    while (tcur()->kind != TK_EOF && !s_err) {
        if (!tparse_fn())
            return 0;
    }
    if (s_err)
        return 0;
    if (!s_mod.nfn) {
        tfail(GV3_TS_PARSE);
        return 0;
    }
    return tcheck_calls();
}

int gv3_lang_ts_parse(const char *src)
{
    if (!src)
        return GV3_TS_ARGS;
    if (!tparse_mod(src))
        return s_err ? s_err : GV3_TS_PARSE;
    return GV3_TS_OK;
}

static int eput(TsEmit *e, const char *s)
{
    if (!e || !e->out || !s)
        return 0;
    while (*s) {
        if (e->n + 1 >= e->cap)
            return 0;
        e->out[e->n++] = *s++;
    }
    e->out[e->n] = 0;
    return 1;
}

static int eindent(TsEmit *e, u32 n)
{
    u32 i;
    for (i = 0; i < n; i++)
        if (!eput(e, "    "))
            return 0;
    return 1;
}

static int ei64(TsEmit *e, i64 v)
{
    char t[24], u[24];
    u32 i = 24, k = 0;
    u64 x;
    int neg = 0;
    if (v < 0) {
        neg = 1;
        x = (v == (-9223372036854775807LL - 1)) ? 9223372036854775808ull : (u64)(-v);
    } else
        x = (u64)v;
    if (!x)
        t[--i] = '0';
    else
        while (x) {
            t[--i] = (char)('0' + (x % 10));
            x /= 10;
        }
    if (neg)
        t[--i] = '-';
    while (i < 24)
        u[k++] = t[i++];
    u[k] = 0;
    return eput(e, u);
}

static int eexpr(TsEmit *e, const TsFn *fn, int id, u32 depth);

static int eexpr(TsEmit *e, const TsFn *fn, int id, u32 depth)
{
    const TsNode *n;
    int arg;
    if (!fn || id < 0 || (u32)id >= fn->count || depth > TS_DEPTH)
        return 0;
    n = &fn->node[id];
    if (n->kind == TN_NUM)
        return ei64(e, n->num);
    if (n->kind == TN_VAR)
        return eput(e, n->name);
    if (n->kind == TN_IDX) {
        if (!eput(e, n->name) || !eput(e, "[") || !eexpr(e, fn, n->a, depth + 1) || !eput(e, "]"))
            return 0;
        return 1;
    }
    if (n->kind == TN_LEN)
        return eput(e, n->name) && eput(e, ".length");
    if (n->kind == TN_UN) {
        if (!eput(e, "(") || !eput(e, n->op == TO_NOT ? "!" : "-") ||
            !eexpr(e, fn, n->a, depth + 1) || !eput(e, ")"))
            return 0;
        return 1;
    }
    if (n->kind == TN_BIN && n->op == TO_DIV) {
        if (!eput(e, "Math.trunc((") || !eexpr(e, fn, n->a, depth + 1) ||
            !eput(e, ") / (") || !eexpr(e, fn, n->b, depth + 1) || !eput(e, "))"))
            return 0;
        return 1;
    }
    if (n->kind == TN_BIN || n->kind == TN_CMP || n->kind == TN_LOGIC) {
        const char *op = "+";
        if (n->op == TO_SUB) op = "-";
        else if (n->op == TO_MUL) op = "*";
        else if (n->op == TO_MOD) op = "%";
        else if (n->op == TO_EQ) op = "===";
        else if (n->op == TO_NE) op = "!==";
        else if (n->op == TO_LT) op = "<";
        else if (n->op == TO_LE) op = "<=";
        else if (n->op == TO_GT) op = ">";
        else if (n->op == TO_GE) op = ">=";
        else if (n->op == TO_AND) op = "&&";
        else if (n->op == TO_OR) op = "||";
        if (!eput(e, "(") || !eexpr(e, fn, n->a, depth + 1) || !eput(e, " ") ||
            !eput(e, op) || !eput(e, " ") || !eexpr(e, fn, n->b, depth + 1) || !eput(e, ")"))
            return 0;
        return 1;
    }
    if (n->kind == TN_CALL) {
        if (!eput(e, n->name) || !eput(e, "("))
            return 0;
        arg = n->a;
        while (arg >= 0) {
            if (!eexpr(e, fn, fn->node[arg].a, depth + 1))
                return 0;
            arg = fn->node[arg].c;
            if (arg >= 0 && !eput(e, ", "))
                return 0;
        }
        return eput(e, ")");
    }
    return 0;
}

static int estmt(TsEmit *e, const TsFn *fn, int id, u32 ind, u32 depth);

static int estmt(TsEmit *e, const TsFn *fn, int id, u32 ind, u32 depth)
{
    const TsNode *n;
    if (!fn || depth > TS_DEPTH)
        return 0;
    if (id < 0)
        return 1;
    if ((u32)id >= fn->count)
        return 0;
    n = &fn->node[id];
    if (n->kind == TN_SEQ) {
        if (n->a >= 0 && !estmt(e, fn, n->a, ind, depth + 1))
            return 0;
        if (n->c >= 0 && !estmt(e, fn, n->c, ind, depth + 1))
            return 0;
        return 1;
    }
    if (!eindent(e, ind))
        return 0;
    if (n->kind == TN_RET)
        return eput(e, "return ") && eexpr(e, fn, n->a, 0) && eput(e, ";\n");
    if (n->kind == TN_DECL) {
        if (!eput(e, "let ") || !eput(e, n->name))
            return 0;
        if (!e->js && !eput(e, ": number"))
            return 0;
        if (n->a >= 0) {
            if (!eput(e, " = ") || !eexpr(e, fn, n->a, 0))
                return 0;
        } else if (!eput(e, " = 0"))
            return 0;
        return eput(e, ";\n");
    }
    if (n->kind == TN_ASSIGN)
        return eput(e, n->name) && eput(e, " = ") && eexpr(e, fn, n->a, 0) && eput(e, ";\n");
    if (n->kind == TN_IF) {
        if (!eput(e, "if (") || !eexpr(e, fn, n->a, 0) || !eput(e, ") {\n"))
            return 0;
        if (!estmt(e, fn, n->b, ind + 1, depth + 1))
            return 0;
        if (!eindent(e, ind) || !eput(e, "}"))
            return 0;
        if (n->num >= 0) {
            if (!eput(e, " else {\n") || !estmt(e, fn, (int)n->num, ind + 1, depth + 1) ||
                !eindent(e, ind) || !eput(e, "}"))
                return 0;
        }
        return eput(e, "\n");
    }
    if (n->kind == TN_WHILE) {
        if (!eput(e, "while (") || !eexpr(e, fn, n->a, 0) || !eput(e, ") {\n"))
            return 0;
        if (!estmt(e, fn, n->b, ind + 1, depth + 1))
            return 0;
        return eindent(e, ind) && eput(e, "}\n");
    }
    return 0;
}

static int efn(TsEmit *e, const TsFn *fn)
{
    u32 i;
    if (!eput(e, "function ") || !eput(e, fn->fname) || !eput(e, "("))
        return 0;
    for (i = 0; i < fn->nparam; i++) {
        if (i && !eput(e, ", "))
            return 0;
        if (!eput(e, fn->pname[i]))
            return 0;
        if (!e->js) {
            if (!eput(e, fn->pkind[i] == GV3_TS_PK_ARRAY ? ": number[]" : ": number"))
                return 0;
        }
    }
    if (!eput(e, ")"))
        return 0;
    if (!e->js && !eput(e, ": number"))
        return 0;
    if (!eput(e, " {\n"))
        return 0;
    if (!estmt(e, fn, fn->body, 1, 0))
        return 0;
    return eput(e, "}\n");
}

static int temit_mod(char *out, u32 cap, u32 js)
{
    TsEmit e;
    u32 i;
    tz(&e, sizeof e);
    e.out = out;
    e.cap = cap;
    e.js = js;
    if (!out || cap < 2)
        return GV3_TS_ARGS;
    out[0] = 0;
    for (i = 0; i < s_mod.nfn; i++) {
        if (i && !eput(&e, "\n")) {
            tempty(out, cap);
            return GV3_TS_CAPACITY;
        }
        if (!efn(&e, &s_mod.fn[i])) {
            tempty(out, cap);
            return GV3_TS_CAPACITY;
        }
    }
    return GV3_TS_OK;
}

int gv3_lang_ts_emit(const char *src, char *out, u32 cap)
{
    int rc;
    tempty(out, cap);
    rc = gv3_lang_ts_parse(src);
    if (rc != GV3_TS_OK)
        return rc;
    return temit_mod(out, cap, 0);
}

int gv3_lang_ts_emit_js(const char *src, char *out, u32 cap)
{
    int rc;
    tempty(out, cap);
    rc = gv3_lang_ts_parse(src);
    if (rc != GV3_TS_OK)
        return rc;
    return temit_mod(out, cap, 1);
}

static int tadd(i64 a, i64 b, i64 *o)
{
    if (b > 0 && a > 9223372036854775807LL - b)
        return 0;
    if (b < 0 && a < (-9223372036854775807LL - 1) - b)
        return 0;
    *o = a + b;
    return 1;
}

static int tsub(i64 a, i64 b, i64 *o)
{
    if (b < 0 && a > 9223372036854775807LL + b)
        return 0;
    if (b > 0 && a < (-9223372036854775807LL - 1) + b)
        return 0;
    *o = a - b;
    return 1;
}

static int tmul(i64 a, i64 b, i64 *o)
{
    u64 ua, ub, lo, mask;
    int neg;
    if (!a || !b) {
        *o = 0;
        return 1;
    }
    neg = (a < 0) != (b < 0);
    ua = (a < 0) ? ((a == (-9223372036854775807LL - 1)) ? 9223372036854775808ull : (u64)(-a)) : (u64)a;
    ub = (b < 0) ? ((b == (-9223372036854775807LL - 1)) ? 9223372036854775808ull : (u64)(-b)) : (u64)b;
    lo = 0;
    while (ub) {
        if (ub & 1) {
            if (lo > 0xFFFFFFFFFFFFFFFFull - ua)
                return 0;
            lo += ua;
        }
        ub >>= 1;
        if (ub) {
            if (ua > 0x7FFFFFFFFFFFFFFFull)
                return 0;
            ua <<= 1;
        }
    }
    mask = neg ? 9223372036854775808ull : 9223372036854775807ull;
    if (lo > mask)
        return 0;
    if (neg)
        *o = (lo == 9223372036854775808ull) ? (-9223372036854775807LL - 1) : -(i64)lo;
    else
        *o = (i64)lo;
    return 1;
}

static int teval_expr(const TsFn *fn, int id, TsFrame *fr, i64 *out, u32 depth, u32 calld);
static int teval_stmt(const TsFn *fn, int id, TsFrame *fr, i64 *ret, int *did, u32 depth, u32 calld);
static int teval_fn(int fi, TsFrame *fr, i64 *out, u32 calld);

static int tslot_of(const TsFn *fn, const char *name)
{
    int p = tfind_param(fn, name);
    if (p >= 0)
        return p;
    p = tfind_local(fn, name);
    if (p >= 0)
        return (int)fn->nparam + p;
    return -1;
}

static int teval_expr(const TsFn *fn, int id, TsFrame *fr, i64 *out, u32 depth, u32 calld)
{
    i64 a = 0, b = 0;
    int si, fi, arg, narg;
    const TsNode *n;
    TsFrame child;
    if (!fn || !fr || !out || id < 0 || (u32)id >= fn->count || depth > TS_DEPTH)
        return GV3_TS_EVAL;
    n = &fn->node[id];
    if (n->kind == TN_NUM) {
        *out = n->num;
        return GV3_TS_OK;
    }
    if (n->kind == TN_VAR) {
        si = tslot_of(fn, n->name);
        if (si < 0 || (u32)si >= fn->nparam + fn->nlocal)
            return GV3_TS_EVAL;
        if (si == fr->arr_slot)
            return GV3_TS_EVAL;
        *out = fr->slot[si];
        return GV3_TS_OK;
    }
    if (n->kind == TN_LEN) {
        if (fr->arr_slot != (int)n->num || !fr->arr)
            return GV3_TS_EVAL;
        *out = (i64)fr->narr;
        return GV3_TS_OK;
    }
    if (n->kind == TN_IDX) {
        if (teval_expr(fn, n->a, fr, &a, depth + 1, calld) != GV3_TS_OK)
            return GV3_TS_EVAL;
        if (fr->arr_slot != (int)n->num || !fr->arr || a < 0 || (u32)a >= fr->narr)
            return GV3_TS_EVAL;
        *out = fr->arr[a];
        return GV3_TS_OK;
    }
    if (n->kind == TN_UN) {
        if (teval_expr(fn, n->a, fr, &a, depth + 1, calld) != GV3_TS_OK)
            return GV3_TS_EVAL;
        if (n->op == TO_NEG) {
            if (a == (-9223372036854775807LL - 1))
                return GV3_TS_EVAL;
            *out = -a;
            return GV3_TS_OK;
        }
        if (n->op == TO_NOT) {
            *out = a ? 0 : 1;
            return GV3_TS_OK;
        }
        return GV3_TS_EVAL;
    }
    if (n->kind == TN_LOGIC) {
        if (teval_expr(fn, n->a, fr, &a, depth + 1, calld) != GV3_TS_OK)
            return GV3_TS_EVAL;
        if (n->op == TO_AND) {
            if (!a) {
                *out = 0;
                return GV3_TS_OK;
            }
            if (teval_expr(fn, n->b, fr, &b, depth + 1, calld) != GV3_TS_OK)
                return GV3_TS_EVAL;
            *out = b ? 1 : 0;
            return GV3_TS_OK;
        }
        if (n->op == TO_OR) {
            if (a) {
                *out = 1;
                return GV3_TS_OK;
            }
            if (teval_expr(fn, n->b, fr, &b, depth + 1, calld) != GV3_TS_OK)
                return GV3_TS_EVAL;
            *out = b ? 1 : 0;
            return GV3_TS_OK;
        }
        return GV3_TS_EVAL;
    }
    if (n->kind == TN_BIN || n->kind == TN_CMP) {
        if (teval_expr(fn, n->a, fr, &a, depth + 1, calld) != GV3_TS_OK)
            return GV3_TS_EVAL;
        if (teval_expr(fn, n->b, fr, &b, depth + 1, calld) != GV3_TS_OK)
            return GV3_TS_EVAL;
        if (n->op == TO_ADD) {
            if (!tadd(a, b, out))
                return GV3_TS_EVAL;
            return GV3_TS_OK;
        }
        if (n->op == TO_SUB) {
            if (!tsub(a, b, out))
                return GV3_TS_EVAL;
            return GV3_TS_OK;
        }
        if (n->op == TO_MUL) {
            if (!tmul(a, b, out))
                return GV3_TS_EVAL;
            return GV3_TS_OK;
        }
        if (n->op == TO_DIV || n->op == TO_MOD) {
            if (!b)
                return GV3_TS_EVAL;
            if (a == (-9223372036854775807LL - 1) && b == -1)
                return GV3_TS_EVAL;
            if (n->op == TO_DIV)
                *out = a / b;
            else
                *out = a % b;
            return GV3_TS_OK;
        }
        if (n->op == TO_EQ) { *out = (a == b) ? 1 : 0; return GV3_TS_OK; }
        if (n->op == TO_NE) { *out = (a != b) ? 1 : 0; return GV3_TS_OK; }
        if (n->op == TO_LT) { *out = (a < b) ? 1 : 0; return GV3_TS_OK; }
        if (n->op == TO_LE) { *out = (a <= b) ? 1 : 0; return GV3_TS_OK; }
        if (n->op == TO_GT) { *out = (a > b) ? 1 : 0; return GV3_TS_OK; }
        if (n->op == TO_GE) { *out = (a >= b) ? 1 : 0; return GV3_TS_OK; }
        return GV3_TS_EVAL;
    }
    if (n->kind == TN_CALL) {
        fi = tfind_fn(n->name);
        if (fi < 0 || calld + 1 > TS_DEPTH)
            return GV3_TS_EVAL;
        tz(&child, sizeof child);
        child.arr_slot = -1;
        narg = 0;
        arg = n->a;
        while (arg >= 0) {
            if ((u32)narg >= s_mod.fn[fi].nparam)
                return GV3_TS_EVAL;
            if (teval_expr(fn, fn->node[arg].a, fr, &a, depth + 1, calld) != GV3_TS_OK)
                return GV3_TS_EVAL;
            child.slot[narg++] = a;
            arg = fn->node[arg].c;
        }
        if ((u32)narg != s_mod.fn[fi].nparam)
            return GV3_TS_EVAL;
        return teval_fn(fi, &child, out, calld + 1);
    }
    return GV3_TS_EVAL;
}

static int teval_stmt(const TsFn *fn, int id, TsFrame *fr, i64 *ret, int *did, u32 depth, u32 calld)
{
    int si, rc;
    i64 v = 0;
    if (*did)
        return GV3_TS_OK;
    if (!fn || id < 0 || (u32)id >= fn->count || depth > TS_DEPTH)
        return GV3_TS_EVAL;
    if (fn->node[id].kind == TN_SEQ) {
        if (fn->node[id].a >= 0) {
            rc = teval_stmt(fn, fn->node[id].a, fr, ret, did, depth + 1, calld);
            if (rc != GV3_TS_OK)
                return rc;
        }
        if (!*did && fn->node[id].c >= 0)
            return teval_stmt(fn, fn->node[id].c, fr, ret, did, depth + 1, calld);
        return GV3_TS_OK;
    }
    if (fn->node[id].kind == TN_RET) {
        rc = teval_expr(fn, fn->node[id].a, fr, &v, 0, calld);
        if (rc != GV3_TS_OK)
            return rc;
        *ret = v;
        *did = 1;
        return GV3_TS_OK;
    }
    if (fn->node[id].kind == TN_DECL || fn->node[id].kind == TN_ASSIGN) {
        si = tslot_of(fn, fn->node[id].name);
        if (si < 0)
            return GV3_TS_EVAL;
        if (fn->node[id].a >= 0) {
            rc = teval_expr(fn, fn->node[id].a, fr, &v, 0, calld);
            if (rc != GV3_TS_OK)
                return rc;
            fr->slot[si] = v;
        } else
            fr->slot[si] = 0;
        return GV3_TS_OK;
    }
    if (fn->node[id].kind == TN_IF) {
        rc = teval_expr(fn, fn->node[id].a, fr, &v, 0, calld);
        if (rc != GV3_TS_OK)
            return rc;
        if (v)
            return teval_stmt(fn, fn->node[id].b, fr, ret, did, depth + 1, calld);
        if (fn->node[id].num >= 0)
            return teval_stmt(fn, (int)fn->node[id].num, fr, ret, did, depth + 1, calld);
        return GV3_TS_OK;
    }
    if (fn->node[id].kind == TN_WHILE) {
        u32 guard = 0;
        for (;;) {
            if (++guard > TS_ITER_MAX)
                return GV3_TS_EVAL;
            rc = teval_expr(fn, fn->node[id].a, fr, &v, 0, calld);
            if (rc != GV3_TS_OK)
                return rc;
            if (!v)
                break;
            rc = teval_stmt(fn, fn->node[id].b, fr, ret, did, depth + 1, calld);
            if (rc != GV3_TS_OK)
                return rc;
            if (*did)
                break;
        }
        return GV3_TS_OK;
    }
    return GV3_TS_EVAL;
}

static int teval_fn(int fi, TsFrame *fr, i64 *out, u32 calld)
{
    i64 ret = 0;
    int did = 0;
    int rc;
    const TsFn *fn;
    if (fi < 0 || (u32)fi >= s_mod.nfn || !fr || !out)
        return GV3_TS_EVAL;
    fn = &s_mod.fn[fi];
    rc = teval_stmt(fn, fn->body, fr, &ret, &did, 0, calld);
    if (rc != GV3_TS_OK)
        return rc;
    if (!did)
        return GV3_TS_EVAL;
    *out = ret;
    return GV3_TS_OK;
}

int gv3_lang_ts_eval(const char *src, const i64 *args, u32 nargs, i64 *out)
{
    TsFrame fr;
    u32 i;
    int rc;
    if (!src || !out)
        return GV3_TS_ARGS;
    rc = gv3_lang_ts_parse(src);
    if (rc != GV3_TS_OK)
        return rc;
    if (s_mod.nfn != 1)
        return GV3_TS_ARGS;
    if (s_mod.fn[0].nparam && s_mod.fn[0].pkind[0] == GV3_TS_PK_ARRAY)
        return GV3_TS_ARGS;
    if (nargs != s_mod.fn[0].nparam)
        return GV3_TS_ARGS;
    if (nargs && !args)
        return GV3_TS_ARGS;
    tz(&fr, sizeof fr);
    fr.arr_slot = -1;
    for (i = 0; i < nargs; i++)
        fr.slot[i] = args[i];
    return teval_fn(0, &fr, out, 0);
}

int gv3_lang_ts_eval_arr(const char *src, const i64 *vals, u32 n,
                         const i64 *extra, u32 nextra, i64 *out)
{
    TsFrame fr;
    u32 i;
    int rc;
    if (!src || !out)
        return GV3_TS_ARGS;
    if (n && !vals)
        return GV3_TS_ARGS;
    if (n > GV3_TS_ARR_MAX)
        return GV3_TS_CAPACITY;
    if (nextra && !extra)
        return GV3_TS_ARGS;
    rc = gv3_lang_ts_parse(src);
    if (rc != GV3_TS_OK)
        return rc;
    if (s_mod.nfn != 1)
        return GV3_TS_ARGS;
    if (!s_mod.fn[0].nparam || s_mod.fn[0].pkind[0] != GV3_TS_PK_ARRAY)
        return GV3_TS_ARGS;
    if (s_mod.fn[0].nparam != 1 + nextra)
        return GV3_TS_ARGS;
    tz(&fr, sizeof fr);
    fr.arr = vals;
    fr.narr = n;
    fr.arr_slot = 0;
    for (i = 0; i < nextra; i++)
        fr.slot[1 + i] = extra[i];
    return teval_fn(0, &fr, out, 0);
}

int gv3_lang_ts_roundtrip(const char *src, const i64 *args, u32 nargs, i64 *out)
{
    char emit[GV3_TS_OUT_MAX];
    i64 a = 0, b = 0;
    int rc;
    if (!out)
        return GV3_TS_ARGS;
    rc = gv3_lang_ts_eval(src, args, nargs, &a);
    if (rc != GV3_TS_OK)
        return rc;
    rc = gv3_lang_ts_emit(src, emit, GV3_TS_OUT_MAX);
    if (rc != GV3_TS_OK)
        return rc;
    rc = gv3_lang_ts_eval(emit, args, nargs, &b);
    if (rc != GV3_TS_OK)
        return rc;
    if (a != b)
        return GV3_TS_EVAL;
    *out = a;
    return GV3_TS_OK;
}

u32 gv3_lang_ts_fn_count(void)
{
    return s_mod.nfn;
}

int gv3_lang_ts_fn_name(u32 idx, char *out, u32 cap)
{
    if (!out || !cap || idx >= s_mod.nfn)
        return GV3_TS_ARGS;
    tcopy(out, cap, s_mod.fn[idx].fname);
    return GV3_TS_OK;
}

int gv3_lang_ts_fn_arity(u32 idx, u32 *arity)
{
    if (!arity || idx >= s_mod.nfn)
        return GV3_TS_ARGS;
    *arity = s_mod.fn[idx].nparam;
    return GV3_TS_OK;
}

int gv3_lang_ts_fn_param_kind(u32 idx, u32 pidx, u32 *kind)
{
    if (!kind || idx >= s_mod.nfn || pidx >= s_mod.fn[idx].nparam)
        return GV3_TS_ARGS;
    *kind = s_mod.fn[idx].pkind[pidx];
    return GV3_TS_OK;
}
