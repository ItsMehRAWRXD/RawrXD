/* Bounded C repository semantic walker. Kernel32 only, no CRT.
   Records files, functions, types, includes, and cross-file
   declaration/definition, call, and type-use relationships.
   Unsupported languages, oversize trees, and unreadable files
   fail closed.
*/
#include "gv3_repo_sem.h"

#define RS_STMT 1024
#define RS_WIDE 520

static void rs_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 rs_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static void rs_copy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return;
    if (!s) {
        d[0] = 0;
        return;
    }
    while (s[i] && i + 1 < cap) {
        d[i] = s[i];
        i++;
    }
    d[i] = 0;
}

static int rs_eq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static char rs_low(int c)
{
    if (c >= 'A' && c <= 'Z')
        return (char)(c + 32);
    return (char)c;
}

static int rs_ieq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b && rs_low((u8)*a) == rs_low((u8)*b)) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static int rs_isid0(int c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
}

static int rs_isid(int c)
{
    return rs_isid0(c) || (c >= '0' && c <= '9');
}

static int rs_space(int c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

static void *rs_alloc(u64 n)
{
    return VirtualAlloc(0, n ? n : 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}

static void rs_free(void *p)
{
    if (p)
        VirtualFree(p, 0, MEM_RELEASE);
}

static int rs_to_wide(const char *s, wchar_t *w, u32 cap)
{
    int n;
    if (!s || !w || cap < 2)
        return 0;
    n = MultiByteToWideChar(CP_UTF8, 0, s, -1, w, (int)cap);
    return n > 0;
}

static int rs_to_utf8(const wchar_t *w, char *s, u32 cap)
{
    int n;
    if (!w || !s || cap < 2)
        return 0;
    n = WideCharToMultiByte(CP_UTF8, 0, w, -1, s, (int)cap, 0, 0);
    return n > 0;
}

static void rs_norm_slash(char *s)
{
    if (!s)
        return;
    while (*s) {
        if (*s == '/')
            *s = '\\';
        s++;
    }
}

static const char *rs_base(const char *path)
{
    const char *b = path;
    if (!path)
        return "";
    while (*path) {
        if (*path == '\\' || *path == '/')
            b = path + 1;
        path++;
    }
    return b;
}

static int rs_ext_kind(const char *name)
{
    u32 n = rs_len(name);
    if (n >= 2 && name[n - 2] == '.' && rs_low((u8)name[n - 1]) == 'c')
        return 1; /* .c supported */
    if (n >= 2 && name[n - 2] == '.' && rs_low((u8)name[n - 1]) == 'h')
        return 1; /* .h supported */
    if (n >= 4 && rs_ieq(name + n - 4, ".cpp"))
        return 2;
    if (n >= 4 && rs_ieq(name + n - 4, ".hpp"))
        return 2;
    if (n >= 4 && rs_ieq(name + n - 4, ".cxx"))
        return 2;
    if (n >= 3 && rs_ieq(name + n - 3, ".cc"))
        return 2;
    if (n >= 3 && rs_ieq(name + n - 3, ".py"))
        return 2;
    if (n >= 3 && rs_ieq(name + n - 3, ".rs"))
        return 2;
    if (n >= 3 && rs_ieq(name + n - 3, ".js"))
        return 2;
    if (n >= 3 && rs_ieq(name + n - 3, ".ts"))
        return 2;
    if (n >= 3 && rs_ieq(name + n - 3, ".go"))
        return 2;
    if (n >= 3 && rs_ieq(name + n - 3, ".cs"))
        return 2;
    if (n >= 3 && rs_ieq(name + n - 3, ".rb"))
        return 2;
    if (n >= 4 && rs_ieq(name + n - 4, ".java"))
        return 2;
    if (n >= 4 && rs_ieq(name + n - 4, ".php"))
        return 2;
    if (n >= 4 && rs_ieq(name + n - 4, ".asm"))
        return 2;
    if (n >= 2 && name[n - 2] == '.' && rs_low((u8)name[n - 1]) == 's')
        return 2;
    return 0;
}

static int rs_skip_dir(const wchar_t *name)
{
    if (!name || name[0] == L'.')
        return 1;
    if ((name[0] == L'b' || name[0] == L'B') && (name[1] == L'u' || name[1] == L'U') &&
        (name[2] == L'i' || name[2] == L'I') && (name[3] == L'l' || name[3] == L'L') &&
        (name[4] == L'd' || name[4] == L'D') && !name[5])
        return 1;
    if ((name[0] == L'n' || name[0] == L'N') && name[1] == L'o' && name[2] == L'd' &&
        name[3] == L'e' && name[4] == L'_' && name[5] == L'm')
        return 1;
    return 0;
}

static int rs_kw(const char *id)
{
    static const char *k[] = {
        "if", "while", "for", "switch", "return", "sizeof", "typedef",
        "struct", "enum", "union", "static", "extern", "const", "volatile",
        "inline", "register", "auto", "unsigned", "signed", "void", "int",
        "char", "short", "long", "float", "double", "goto", "break",
        "continue", "case", "default", "do", "else", "_Bool", "bool",
        "restrict", "_Alignas", "_Alignof", "_Atomic", "_Generic",
        "_Noreturn", "_Static_assert", "_Thread_local", 0
    };
    u32 i;
    for (i = 0; k[i]; i++) {
        if (rs_eq(id, k[i]))
            return 1;
    }
    return 0;
}

static int rs_fail(Gv3RsFacts *out, int rc)
{
    if (out)
        gv3_repo_sem_clear(out);
    return rc;
}

int gv3_repo_sem_clear(Gv3RsFacts *out)
{
    if (!out)
        return GV3_RS_INVALID;
    rs_zero(out, sizeof *out);
    return GV3_RS_OK;
}

const char *gv3_repo_sem_status(int rc)
{
    if (rc == GV3_RS_OK)
        return "GV3_RS_OK";
    if (rc == GV3_RS_UNKNOWN)
        return "GV3_RS_UNKNOWN";
    if (rc == GV3_RS_INVALID)
        return "GV3_RS_INVALID";
    if (rc == GV3_RS_CAPACITY)
        return "GV3_RS_CAPACITY";
    if (rc == GV3_RS_CONFLICT)
        return "GV3_RS_CONFLICT";
    if (rc == GV3_RS_UNSUPPORTED)
        return "GV3_RS_UNSUPPORTED";
    if (rc == GV3_RS_IO)
        return "GV3_RS_IO";
    return "GV3_RS_UNKNOWN";
}

static int rs_add_file(Gv3RsFacts *out, const char *path, u32 bytes)
{
    Gv3RsFile *f;
    if (out->nfile >= GV3_RS_MAX_FILES)
        return GV3_RS_CAPACITY;
    if (out->bytes + bytes > GV3_RS_TREE_BYTES)
        return GV3_RS_CAPACITY;
    f = &out->file[out->nfile];
    rs_copy(f->path, GV3_RS_PATH, path);
    f->lang = GV3_RS_LANG_C;
    f->bytes = bytes;
    out->nfile++;
    out->bytes += bytes;
    out->lang = GV3_RS_LANG_C;
    return GV3_RS_OK;
}

static int rs_add_fn(Gv3RsFacts *out, const char *file, const char *name, u32 line,
                     u32 is_decl, u32 is_def, u32 is_static)
{
    u32 i;
    Gv3RsFn *fn;
    if (!name || !name[0] || rs_kw(name))
        return GV3_RS_OK;
    for (i = 0; i < out->nfn; i++) {
        fn = &out->fn[i];
        if (rs_eq(fn->name, name) && rs_eq(fn->file, file)) {
            if (is_decl)
                fn->is_decl = 1;
            if (is_def)
                fn->is_def = 1;
            if (is_static)
                fn->is_static = 1;
            if (line && (!fn->line || is_def))
                fn->line = line;
            return GV3_RS_OK;
        }
    }
    if (out->nfn >= GV3_RS_MAX_FN)
        return GV3_RS_CAPACITY;
    fn = &out->fn[out->nfn++];
    rs_copy(fn->name, GV3_RS_NAME, name);
    rs_copy(fn->file, GV3_RS_PATH, file);
    fn->line = line;
    fn->is_decl = is_decl;
    fn->is_def = is_def;
    fn->is_static = is_static;
    if (out->nfile)
        out->file[out->nfile - 1].nfn++;
    return GV3_RS_OK;
}

static int rs_add_type(Gv3RsFacts *out, const char *file, const char *name, u32 line,
                       u32 kind, u32 is_decl, u32 is_def)
{
    u32 i;
    Gv3RsType *t;
    if (!name || !name[0] || rs_kw(name))
        return GV3_RS_OK;
    for (i = 0; i < out->ntype; i++) {
        t = &out->type[i];
        if (rs_eq(t->name, name) && rs_eq(t->file, file)) {
            if (is_decl)
                t->is_decl = 1;
            if (is_def)
                t->is_def = 1;
            if (kind)
                t->kind = kind;
            return GV3_RS_OK;
        }
    }
    if (out->ntype >= GV3_RS_MAX_TYPE)
        return GV3_RS_CAPACITY;
    t = &out->type[out->ntype++];
    rs_copy(t->name, GV3_RS_NAME, name);
    rs_copy(t->file, GV3_RS_PATH, file);
    t->line = line;
    t->kind = kind;
    t->is_decl = is_decl;
    t->is_def = is_def;
    if (out->nfile)
        out->file[out->nfile - 1].ntype++;
    return GV3_RS_OK;
}

static int rs_add_inc(Gv3RsFacts *out, const char *from, const char *target, u32 line, u32 sys)
{
    Gv3RsInc *inc;
    if (!target || !target[0])
        return GV3_RS_INVALID;
    if (out->ninc >= GV3_RS_MAX_INC)
        return GV3_RS_CAPACITY;
    inc = &out->inc[out->ninc++];
    rs_copy(inc->from, GV3_RS_PATH, from);
    rs_copy(inc->target, GV3_RS_PATH, target);
    inc->line = line;
    inc->sys = sys;
    if (out->nfile)
        out->file[out->nfile - 1].ninc++;
    return GV3_RS_OK;
}

static int rs_add_rel(Gv3RsFacts *out, const char *name, const char *decl_file,
                      const char *def_file, u32 kind)
{
    u32 i;
    Gv3RsRel *r;
    for (i = 0; i < out->nrel; i++) {
        r = &out->rel[i];
        if (r->kind == kind && rs_eq(r->name, name) && rs_eq(r->decl_file, decl_file) &&
            rs_eq(r->def_file, def_file))
            return GV3_RS_OK;
    }
    if (out->nrel >= GV3_RS_MAX_REL)
        return GV3_RS_CAPACITY;
    r = &out->rel[out->nrel++];
    rs_copy(r->name, GV3_RS_NAME, name);
    rs_copy(r->decl_file, GV3_RS_PATH, decl_file);
    rs_copy(r->def_file, GV3_RS_PATH, def_file);
    r->kind = kind;
    return GV3_RS_OK;
}

static int rs_add_call(Gv3RsFacts *out, const char *file, const char *name, u32 line)
{
    u32 i;
    Gv3RsCall *c;
    if (!name || !name[0] || rs_kw(name))
        return GV3_RS_OK;
    for (i = 0; i < out->ncall; i++) {
        c = &out->call[i];
        if (rs_eq(c->name, name) && rs_eq(c->file, file))
            return GV3_RS_OK;
    }
    if (out->ncall >= GV3_RS_MAX_CALL)
        return GV3_RS_CAPACITY;
    c = &out->call[out->ncall++];
    rs_copy(c->name, GV3_RS_NAME, name);
    rs_copy(c->file, GV3_RS_PATH, file);
    c->line = line;
    return GV3_RS_OK;
}

static int rs_add_use(Gv3RsFacts *out, const char *file, const char *name, u32 line)
{
    u32 i;
    Gv3RsUse *u;
    if (!name || !name[0] || rs_kw(name))
        return GV3_RS_OK;
    for (i = 0; i < out->nuse; i++) {
        u = &out->use[i];
        if (rs_eq(u->name, name) && rs_eq(u->file, file))
            return GV3_RS_OK;
    }
    if (out->nuse >= GV3_RS_MAX_USE)
        return GV3_RS_CAPACITY;
    u = &out->use[out->nuse++];
    rs_copy(u->name, GV3_RS_NAME, name);
    rs_copy(u->file, GV3_RS_PATH, file);
    u->line = line;
    return GV3_RS_OK;
}

static const char *rs_skip_str(const char *p, u32 *line)
{
    char q;
    if (!p || (*p != '"' && *p != '\''))
        return p;
    q = *p++;
    while (*p && *p != q) {
        if (*p == '\\' && p[1]) {
            if (p[1] == '\n' && line)
                (*line)++;
            p += 2;
            continue;
        }
        if (*p == '\n' && line)
            (*line)++;
        p++;
    }
    return *p ? p + 1 : p;
}

static const char *rs_skip_cmt(const char *p, u32 *line)
{
    if (!p)
        return p;
    if (p[0] == '/' && p[1] == '/') {
        p += 2;
        while (*p && *p != '\n')
            p++;
        return p;
    }
    if (p[0] == '/' && p[1] == '*') {
        p += 2;
        while (*p && !(p[0] == '*' && p[1] == '/')) {
            if (*p == '\n' && line)
                (*line)++;
            p++;
        }
        return *p ? p + 2 : p;
    }
    return p;
}

static const char *rs_skip_gap(const char *p, u32 *line)
{
    for (;;) {
        while (*p && rs_space((u8)*p)) {
            if (*p == '\n' && line)
                (*line)++;
            p++;
        }
        if (p[0] == '/' && (p[1] == '/' || p[1] == '*')) {
            p = rs_skip_cmt(p, line);
            continue;
        }
        break;
    }
    return p;
}

static int rs_read_id(const char **pp, char *id, u32 cap)
{
    const char *p = *pp;
    u32 n = 0;
    if (!rs_isid0((u8)*p))
        return 0;
    while (*p && rs_isid((u8)*p)) {
        if (n + 1 < cap)
            id[n++] = *p;
        p++;
    }
    id[n] = 0;
    *pp = p;
    return n > 0;
}

static const char *rs_skip_line(const char *p, u32 *line)
{
    while (*p) {
        if (*p == '\\' && (p[1] == '\n' || (p[1] == '\r' && p[2] == '\n'))) {
            p += (p[1] == '\r') ? 3 : 2;
            if (line)
                (*line)++;
            continue;
        }
        if (*p == '\n') {
            if (line)
                (*line)++;
            return p + 1;
        }
        p++;
    }
    return p;
}

static int rs_parse_include(Gv3RsFacts *out, const char *file, const char **pp, u32 *line)
{
    const char *p = *pp;
    char tgt[GV3_RS_PATH];
    u32 n = 0;
    u32 sys = 0;
    char end;
    p = rs_skip_gap(p, line);
    if (*p == '<') {
        sys = 1;
        end = '>';
        p++;
    } else if (*p == '"') {
        sys = 0;
        end = '"';
        p++;
    } else {
        *pp = rs_skip_line(p, line);
        return GV3_RS_OK;
    }
    while (*p && *p != end && *p != '\n' && n + 1 < GV3_RS_PATH)
        tgt[n++] = *p++;
    tgt[n] = 0;
    if (*p == end)
        p++;
    *pp = rs_skip_line(p, line);
    if (!n)
        return GV3_RS_OK;
    return rs_add_inc(out, file, tgt, *line, sys);
}

static int rs_handle_pp(Gv3RsFacts *out, const char *file, const char **pp, u32 *line)
{
    const char *p = *pp;
    char id[GV3_RS_NAME];
    if (*p != '#')
        return GV3_RS_OK;
    p++;
    p = rs_skip_gap(p, line);
    if (!rs_read_id(&p, id, GV3_RS_NAME)) {
        *pp = rs_skip_line(p, line);
        return GV3_RS_OK;
    }
    if (rs_eq(id, "include")) {
        int rc = rs_parse_include(out, file, &p, line);
        *pp = p;
        return rc;
    }
    *pp = rs_skip_line(p, line);
    return GV3_RS_OK;
}

static const char *rs_skip_braces(const char *p, u32 *line)
{
    int depth = 0;
    if (*p != '{')
        return p;
    while (*p) {
        if (*p == '"' || *p == '\'') {
            p = rs_skip_str(p, line);
            continue;
        }
        if (p[0] == '/' && (p[1] == '/' || p[1] == '*')) {
            p = rs_skip_cmt(p, line);
            continue;
        }
        if (*p == '{')
            depth++;
        else if (*p == '}') {
            depth--;
            p++;
            if (!depth)
                return p;
            continue;
        }
        if (*p == '\n' && line)
            (*line)++;
        p++;
    }
    return p;
}

static int rs_scan_refs_text(Gv3RsFacts *out, const char *file, const char *text, u32 line0, int calls)
{
    const char *p = text;
    u32 line = line0 ? line0 : 1;
    char id[GV3_RS_NAME];
    int rc;
    if (!p)
        return GV3_RS_OK;
    while (*p) {
        if (*p == '"' || *p == '\'') {
            p = rs_skip_str(p, &line);
            continue;
        }
        if (p[0] == '/' && (p[1] == '/' || p[1] == '*')) {
            p = rs_skip_cmt(p, &line);
            continue;
        }
        if (*p == '\n') {
            line++;
            p++;
            continue;
        }
        if (rs_isid0((u8)*p)) {
            const char *id_at;
            u32 id_line;
            id_at = p;
            id_line = line;
            if (!rs_read_id(&p, id, GV3_RS_NAME))
                break;
            if (rs_eq(id, "struct") || rs_eq(id, "union") || rs_eq(id, "enum")) {
                char tag[GV3_RS_NAME];
                p = rs_skip_gap(p, &line);
                if (rs_read_id(&p, tag, GV3_RS_NAME)) {
                    rc = rs_add_use(out, file, tag, line);
                    if (rc != GV3_RS_OK)
                        return rc;
                }
                continue;
            }
            if (calls && !rs_kw(id)) {
                const char *q = rs_skip_gap(p, 0);
                if (*q == '(') {
                    rc = rs_add_call(out, file, id, id_line);
                    if (rc != GV3_RS_OK)
                        return rc;
                }
            }
            (void)id_at;
            continue;
        }
        p++;
    }
    return GV3_RS_OK;
}

static const char *rs_scan_refs_braces(Gv3RsFacts *out, const char *file, const char *p, u32 *line,
                                       int calls, int *rc)
{
    const char *start;
    char *span;
    u32 n = 0;
    u32 cap;
    const char *end;
    if (rc)
        *rc = GV3_RS_OK;
    if (!p || *p != '{')
        return p;
    start = p;
    end = rs_skip_braces(p, line);
    cap = (u32)(end - start) + 1u;
    if (!cap)
        return end;
    span = (char *)rs_alloc(cap);
    if (!span) {
        if (rc)
            *rc = GV3_RS_CAPACITY;
        return end;
    }
    while (start < end && n + 1u < cap)
        span[n++] = *start++;
    span[n] = 0;
    if (rc)
        *rc = rs_scan_refs_text(out, file, span, 1, calls);
    rs_free(span);
    return end;
}

static int rs_stmt_has_static(const char *s)
{
    const char *p = s;
    char id[GV3_RS_NAME];
    while (*p) {
        p = rs_skip_gap(p, 0);
        if (rs_read_id(&p, id, GV3_RS_NAME)) {
            if (rs_eq(id, "static"))
                return 1;
            continue;
        }
        if (*p)
            p++;
    }
    return 0;
}

static int rs_fn_from_stmt(const char *stmt, char *name, u32 cap, u32 *is_def_hint)
{
    const char *p = stmt;
    char last[GV3_RS_NAME];
    char id[GV3_RS_NAME];
    int paren = 0;
    int saw_fn = 0;
    int skip_ptr = 0;
    last[0] = 0;
    name[0] = 0;
    *is_def_hint = 0;
    while (*p) {
        if (*p == '"' || *p == '\'') {
            p = rs_skip_str(p, 0);
            continue;
        }
        p = rs_skip_gap(p, 0);
        if (!*p)
            break;
        if (*p == '(') {
            const char *q = p + 1;
            q = rs_skip_gap(q, 0);
            if (paren == 0 && *q == '*') {
                skip_ptr = 1;
                paren++;
                p++;
                continue;
            }
            if (!skip_ptr && last[0] && !rs_kw(last) && paren == 0) {
                rs_copy(name, cap, last);
                saw_fn = 1;
            }
            paren++;
            p++;
            continue;
        }
        if (*p == ')') {
            if (paren)
                paren--;
            if (!paren)
                skip_ptr = 0;
            p++;
            continue;
        }
        if (rs_read_id(&p, id, GV3_RS_NAME)) {
            if (!skip_ptr)
                rs_copy(last, GV3_RS_NAME, id);
            continue;
        }
        if (*p == '{' && paren == 0) {
            if (saw_fn)
                *is_def_hint = 1;
            break;
        }
        if (*p == ';' && paren == 0)
            break;
        p++;
    }
    return saw_fn && name[0] && !rs_kw(name);
}

static int rs_parse_type_head(Gv3RsFacts *out, const char *file, const char **pp, u32 *line,
                              int is_typedef)
{
    const char *p = *pp;
    char id[GV3_RS_NAME];
    char tag[GV3_RS_NAME];
    char alias[GV3_RS_NAME];
    u32 kind = GV3_RS_TY_TYPEDEF;
    u32 is_def = 0;
    int rc;
    u32 name_line = *line;

    p = rs_skip_gap(p, line);
    id[0] = 0;
    if (!rs_read_id(&p, id, GV3_RS_NAME)) {
        *pp = p;
        return GV3_RS_UNKNOWN;
    }
    if (rs_eq(id, "typedef")) {
        is_typedef = 1;
        p = rs_skip_gap(p, line);
        id[0] = 0;
        if (!rs_read_id(&p, id, GV3_RS_NAME)) {
            *pp = p;
            return GV3_RS_UNKNOWN;
        }
    } else if (!is_typedef && !rs_eq(id, "struct") && !rs_eq(id, "enum") && !rs_eq(id, "union")) {
        *pp = p;
        return GV3_RS_UNKNOWN;
    }

    tag[0] = 0;
    alias[0] = 0;
    if (rs_eq(id, "struct") || rs_eq(id, "enum") || rs_eq(id, "union")) {
        if (rs_eq(id, "struct"))
            kind = GV3_RS_TY_STRUCT;
        else if (rs_eq(id, "enum"))
            kind = GV3_RS_TY_ENUM;
        else
            kind = GV3_RS_TY_UNION;
        p = rs_skip_gap(p, line);
        if (rs_isid0((u8)*p)) {
            name_line = *line;
            rs_read_id(&p, tag, GV3_RS_NAME);
        }
        p = rs_skip_gap(p, line);
        if (*p == '{') {
            int src;
            is_def = 1;
            p = rs_scan_refs_braces(out, file, p, line, 0, &src);
            if (src != GV3_RS_OK) {
                *pp = p;
                return src;
            }
            p = rs_skip_gap(p, line);
        }
    } else if (is_typedef) {
        /* typedef <existing-type> [*] Alias; */
        kind = GV3_RS_TY_TYPEDEF;
        is_def = 1;
        rs_copy(alias, GV3_RS_NAME, id);
        p = rs_skip_gap(p, line);
        while (*p && *p != ';' && *p != '{') {
            p = rs_skip_gap(p, line);
            if (rs_read_id(&p, id, GV3_RS_NAME)) {
                rs_copy(alias, GV3_RS_NAME, id);
                continue;
            }
            if (*p == '(') {
                int d = 1;
                p++;
                while (*p && d) {
                    if (*p == '(')
                        d++;
                    else if (*p == ')')
                        d--;
                    if (*p == '\n' && line)
                        (*line)++;
                    if (*p)
                        p++;
                }
                continue;
            }
            if (*p == '\n' && line)
                (*line)++;
            if (*p)
                p++;
        }
        if (*p == '{') {
            int src;
            p = rs_scan_refs_braces(out, file, p, line, 0, &src);
            if (src != GV3_RS_OK) {
                *pp = p;
                return src;
            }
            p = rs_skip_gap(p, line);
        }
    } else {
        *pp = p;
        return GV3_RS_UNKNOWN;
    }

    while (*p && *p != ';') {
        p = rs_skip_gap(p, line);
        if (rs_read_id(&p, id, GV3_RS_NAME)) {
            rs_copy(alias, GV3_RS_NAME, id);
            continue;
        }
        if (*p == '{') {
            int src;
            p = rs_scan_refs_braces(out, file, p, line, 0, &src);
            if (src != GV3_RS_OK) {
                *pp = p;
                return src;
            }
            continue;
        }
        if (*p == '\n' && line)
            (*line)++;
        if (*p)
            p++;
    }
    if (*p == ';')
        p++;
    *pp = p;

    if (tag[0]) {
        rc = rs_add_type(out, file, tag, name_line, kind, 1, is_def);
        if (rc != GV3_RS_OK)
            return rc;
    }
    if (is_typedef && alias[0] && !rs_kw(alias) && !rs_eq(alias, tag)) {
        rc = rs_add_type(out, file, alias, name_line, GV3_RS_TY_TYPEDEF, 1, 1);
        if (rc != GV3_RS_OK)
            return rc;
    } else if (is_typedef && alias[0] && !tag[0] && !rs_kw(alias)) {
        rc = rs_add_type(out, file, alias, name_line, GV3_RS_TY_TYPEDEF, 1, 1);
        if (rc != GV3_RS_OK)
            return rc;
    } else if (!tag[0] && !is_typedef) {
        return GV3_RS_OK;
    }
    return GV3_RS_OK;
}

static int rs_scan_c(Gv3RsFacts *out, const char *file, const char *text)
{
    const char *p = text;
    u32 line = 1;
    u32 at_bol = 1;
    char stmt[RS_STMT];
    u32 sn;
    int rc;
    char name[GV3_RS_NAME];
    u32 def_hint;
    u32 is_static;

    if (p[0] == (char)0xEF && p[1] == (char)0xBB && p[2] == (char)0xBF)
        p += 3;

    while (*p) {
        const char *before;
        while (*p && rs_space((u8)*p)) {
            if (*p == '\n') {
                line++;
                at_bol = 1;
            } else if (*p != '\r') {
                at_bol = 0;
            }
            p++;
        }
        if (!*p)
            break;
        if (p[0] == '/' && (p[1] == '/' || p[1] == '*')) {
            p = rs_skip_cmt(p, &line);
            at_bol = 0;
            continue;
        }
        if (*p == '#' && at_bol) {
            rc = rs_handle_pp(out, file, &p, &line);
            if (rc != GV3_RS_OK)
                return rc;
            at_bol = 1;
            continue;
        }
        if (*p == '"' || *p == '\'') {
            p = rs_skip_str(p, &line);
            at_bol = 0;
            continue;
        }

        /* File-scope type introducers. */
        before = p;
        {
            const char *q = p;
            char id[GV3_RS_NAME];
            int is_td = 0;
            q = rs_skip_gap(q, 0);
            if (rs_read_id(&q, id, GV3_RS_NAME)) {
                if (rs_eq(id, "typedef")) {
                    is_td = 1;
                    q = rs_skip_gap(q, 0);
                    rs_read_id(&q, id, GV3_RS_NAME);
                }
                if (is_td || rs_eq(id, "struct") || rs_eq(id, "enum") || rs_eq(id, "union")) {
                    /* Only treat as type if this is a type definition/decl, not a
                       function returning struct Foo. Peek: struct Name ; or { or typedef. */
                    const char *r = q;
                    char tag[GV3_RS_NAME];
                    r = rs_skip_gap(r, 0);
                    tag[0] = 0;
                    if (rs_isid0((u8)*r))
                        rs_read_id(&r, tag, GV3_RS_NAME);
                    r = rs_skip_gap(r, 0);
                    if (is_td || *r == '{' || *r == ';' || (tag[0] && (*r == ';' || *r == '{'))) {
                        rc = rs_parse_type_head(out, file, &p, &line, is_td);
                        if (rc != GV3_RS_OK && rc != GV3_RS_UNKNOWN)
                            return rc;
                        if (rc == GV3_RS_OK) {
                            at_bol = 0;
                            continue;
                        }
                    }
                }
            }
        }
        p = before;

        /* Collect one file-scope statement. */
        sn = 0;
        stmt[0] = 0;
        def_hint = 0;
        {
            int paren = 0;
            int saw_callish = 0;
            while (*p) {
                if (*p == '"' || *p == '\'') {
                    const char *s0 = p;
                    p = rs_skip_str(p, &line);
                    while (s0 < p && sn + 1 < RS_STMT)
                        stmt[sn++] = *s0++;
                    continue;
                }
                if (p[0] == '/' && (p[1] == '/' || p[1] == '*')) {
                    p = rs_skip_cmt(p, &line);
                    if (sn + 1 < RS_STMT)
                        stmt[sn++] = ' ';
                    continue;
                }
                if (*p == '#' && at_bol)
                    break;
                if (*p == '\n') {
                    line++;
                    at_bol = 1;
                    if (sn + 1 < RS_STMT)
                        stmt[sn++] = ' ';
                    p++;
                    continue;
                }
                at_bol = 0;
                if (*p == '(') {
                    paren++;
                    saw_callish = 1;
                } else if (*p == ')') {
                    if (paren)
                        paren--;
                } else if (*p == '{' && paren == 0) {
                    if (sn + 1 < RS_STMT)
                        stmt[sn++] = '{';
                    stmt[sn] = 0;
                    if (saw_callish && rs_fn_from_stmt(stmt, name, GV3_RS_NAME, &def_hint) &&
                        def_hint) {
                        is_static = (u32)rs_stmt_has_static(stmt);
                        rc = rs_add_fn(out, file, name, line, 1, 1, is_static);
                        if (rc != GV3_RS_OK)
                            return rc;
                        rc = rs_scan_refs_text(out, file, stmt, line, 0);
                        if (rc != GV3_RS_OK)
                            return rc;
                        p = rs_scan_refs_braces(out, file, p, &line, 1, &rc);
                        if (rc != GV3_RS_OK)
                            return rc;
                        sn = 0;
                        goto next_stmt;
                    }
                    /* Initializer or unexpected brace: skip balanced body. */
                    rc = rs_scan_refs_text(out, file, stmt, line, 0);
                    if (rc != GV3_RS_OK)
                        return rc;
                    p = rs_scan_refs_braces(out, file, p, &line, 0, &rc);
                    if (rc != GV3_RS_OK)
                        return rc;
                    continue;
                } else if (*p == ';' && paren == 0) {
                    if (sn + 1 < RS_STMT)
                        stmt[sn++] = ';';
                    stmt[sn] = 0;
                    p++;
                    rc = rs_scan_refs_text(out, file, stmt, line, 0);
                    if (rc != GV3_RS_OK)
                        return rc;
                    if (rs_fn_from_stmt(stmt, name, GV3_RS_NAME, &def_hint)) {
                        is_static = (u32)rs_stmt_has_static(stmt);
                        rc = rs_add_fn(out, file, name, line, 1, 0, is_static);
                        if (rc != GV3_RS_OK)
                            return rc;
                    }
                    goto next_stmt;
                }
                if (sn + 1 < RS_STMT)
                    stmt[sn++] = *p;
                p++;
            }
            stmt[sn] = 0;
        }
    next_stmt:
        at_bol = 0;
    }
    return GV3_RS_OK;
}

static int rs_has_nul(const char *b, u32 n)
{
    u32 i;
    for (i = 0; i < n; i++) {
        if (!b[i])
            return 1;
    }
    return 0;
}

static int rs_ingest_path(Gv3RsFacts *out, const char *utf8_path, const char *rel)
{
    wchar_t w[RS_WIDE];
    HANDLE h;
    LARGE_INTEGER sz;
    char *buf;
    DWORD got = 0;
    int rc;
    const char *use;
    int kind;

    use = rel && rel[0] ? rel : utf8_path;
    kind = rs_ext_kind(rs_base(utf8_path));
    if (kind == 2)
        return GV3_RS_UNSUPPORTED;
    if (kind != 1)
        return GV3_RS_UNSUPPORTED;
    if (!rs_to_wide(utf8_path, w, RS_WIDE))
        return GV3_RS_INVALID;
    h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return GV3_RS_IO;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0) {
        CloseHandle(h);
        return GV3_RS_IO;
    }
    if ((u64)sz.QuadPart > GV3_RS_FILE_BYTES) {
        CloseHandle(h);
        return GV3_RS_CAPACITY;
    }
    buf = (char *)rs_alloc((u64)sz.QuadPart + 1);
    if (!buf) {
        CloseHandle(h);
        return GV3_RS_CAPACITY;
    }
    if (sz.QuadPart && (!ReadFile(h, buf, (DWORD)sz.QuadPart, &got, 0) || got != (DWORD)sz.QuadPart)) {
        rs_free(buf);
        CloseHandle(h);
        return GV3_RS_IO;
    }
    CloseHandle(h);
    buf[got] = 0;
    if (rs_has_nul(buf, got)) {
        rs_free(buf);
        return GV3_RS_INVALID;
    }
    rc = rs_add_file(out, use, got);
    if (rc != GV3_RS_OK) {
        rs_free(buf);
        return rc;
    }
    rc = rs_scan_c(out, use, buf);
    rs_free(buf);
    return rc;
}

static int rs_join_utf8(char *d, u32 cap, const char *a, const char *b)
{
    u32 n = 0;
    if (!d || !cap)
        return 0;
    if (a) {
        while (a[n] && n + 1 < cap) {
            d[n] = a[n];
            n++;
        }
    }
    if (n && d[n - 1] != '\\' && d[n - 1] != '/' && n + 1 < cap)
        d[n++] = '\\';
    if (b) {
        while (*b && n + 1 < cap)
            d[n++] = *b++;
        if (*b) {
            d[n] = 0;
            return 0;
        }
    }
    d[n] = 0;
    return 1;
}

static int rs_join_wide(wchar_t *d, const wchar_t *a, const wchar_t *b)
{
    u32 n = 0;
    while (a[n] && n + 1 < RS_WIDE) {
        d[n] = a[n];
        n++;
    }
    if (n && d[n - 1] != L'\\' && d[n - 1] != L'/' && n + 1 < RS_WIDE)
        d[n++] = L'\\';
    while (*b && n + 1 < RS_WIDE)
        d[n++] = *b++;
    d[n] = 0;
    return n + 1 < RS_WIDE;
}

typedef struct {
    u32 walked;
} RsWalk;

static int rs_walk(Gv3RsFacts *out, const wchar_t *wroot, const char *rel, u32 depth, RsWalk *wk)
{
    wchar_t pat[RS_WIDE];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    int rc;

    if (depth > GV3_RS_DEPTH_MAX)
        return GV3_RS_CAPACITY;
    if (!rs_join_wide(pat, wroot, L"*"))
        return GV3_RS_CAPACITY;
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE)
        return GV3_RS_IO;
    do {
        char name8[GV3_RS_PATH];
        if (fd.cFileName[0] == L'.' &&
            (!fd.cFileName[1] || (fd.cFileName[1] == L'.' && !fd.cFileName[2])))
            continue;
        wk->walked++;
        if (wk->walked > GV3_RS_WALK_MAX) {
            FindClose(h);
            return GV3_RS_CAPACITY;
        }
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            wchar_t childw[RS_WIDE];
            char childrel[GV3_RS_PATH];
            if (rs_skip_dir(fd.cFileName))
                continue;
            if (!rs_join_wide(childw, wroot, fd.cFileName)) {
                FindClose(h);
                return GV3_RS_CAPACITY;
            }
            if (!rs_to_utf8(fd.cFileName, name8, GV3_RS_PATH)) {
                FindClose(h);
                return GV3_RS_INVALID;
            }
            if (rel && rel[0]) {
                if (!rs_join_utf8(childrel, GV3_RS_PATH, rel, name8)) {
                    FindClose(h);
                    return GV3_RS_CAPACITY;
                }
            } else {
                rs_copy(childrel, GV3_RS_PATH, name8);
            }
            rc = rs_walk(out, childw, childrel, depth + 1, wk);
            if (rc != GV3_RS_OK) {
                FindClose(h);
                return rc;
            }
            continue;
        }
        if (!rs_to_utf8(fd.cFileName, name8, GV3_RS_PATH)) {
            FindClose(h);
            return GV3_RS_INVALID;
        }
        {
            int kind = rs_ext_kind(name8);
            char full8[RS_WIDE];
            char relp[GV3_RS_PATH];
            char root8[RS_WIDE];
            if (!kind)
                continue;
            if (kind == 2) {
                FindClose(h);
                return GV3_RS_UNSUPPORTED;
            }
            if (!rs_to_utf8(wroot, root8, RS_WIDE)) {
                FindClose(h);
                return GV3_RS_INVALID;
            }
            if (!rs_join_utf8(full8, RS_WIDE, root8, name8)) {
                FindClose(h);
                return GV3_RS_CAPACITY;
            }
            if (rel && rel[0]) {
                if (!rs_join_utf8(relp, GV3_RS_PATH, rel, name8)) {
                    FindClose(h);
                    return GV3_RS_CAPACITY;
                }
            } else {
                rs_copy(relp, GV3_RS_PATH, name8);
            }
            rs_norm_slash(relp);
            rc = rs_ingest_path(out, full8, relp);
            if (rc != GV3_RS_OK) {
                FindClose(h);
                return rc;
            }
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return GV3_RS_OK;
}

static int rs_build_rels(Gv3RsFacts *out)
{
    u32 i, j;
    int rc;
    for (i = 0; i < out->nfn; i++) {
        const Gv3RsFn *d = &out->fn[i];
        if (!d->is_decl || d->is_def)
            continue;
        for (j = 0; j < out->nfn; j++) {
            const Gv3RsFn *e = &out->fn[j];
            if (!e->is_def)
                continue;
            if (!rs_eq(d->name, e->name))
                continue;
            if (rs_eq(d->file, e->file))
                continue;
            rc = rs_add_rel(out, d->name, d->file, e->file, GV3_RS_REL_FN);
            if (rc != GV3_RS_OK)
                return rc;
        }
    }
    for (i = 0; i < out->ntype; i++) {
        const Gv3RsType *d = &out->type[i];
        if (!d->is_decl || d->is_def)
            continue;
        for (j = 0; j < out->ntype; j++) {
            const Gv3RsType *e = &out->type[j];
            if (!e->is_def)
                continue;
            if (!rs_eq(d->name, e->name))
                continue;
            if (rs_eq(d->file, e->file))
                continue;
            rc = rs_add_rel(out, d->name, d->file, e->file, GV3_RS_REL_TYPE);
            if (rc != GV3_RS_OK)
                return rc;
        }
    }
    for (i = 0; i < out->ncall; i++) {
        const Gv3RsCall *c = &out->call[i];
        for (j = 0; j < out->nfn; j++) {
            const Gv3RsFn *e = &out->fn[j];
            if (!e->is_def || e->is_static)
                continue;
            if (!rs_eq(c->name, e->name))
                continue;
            if (rs_eq(c->file, e->file))
                continue;
            rc = rs_add_rel(out, c->name, c->file, e->file, GV3_RS_REL_CALL);
            if (rc != GV3_RS_OK)
                return rc;
        }
    }
    for (i = 0; i < out->nuse; i++) {
        const Gv3RsUse *u = &out->use[i];
        for (j = 0; j < out->ntype; j++) {
            const Gv3RsType *e = &out->type[j];
            if (!e->is_def)
                continue;
            if (!rs_eq(u->name, e->name))
                continue;
            if (rs_eq(u->file, e->file))
                continue;
            rc = rs_add_rel(out, u->name, u->file, e->file, GV3_RS_REL_USE);
            if (rc != GV3_RS_OK)
                return rc;
        }
    }
    return GV3_RS_OK;
}

static int rs_finish(Gv3RsFacts *out)
{
    int rc;
    if (!out->nfile)
        return GV3_RS_UNKNOWN;
    rc = rs_build_rels(out);
    if (rc != GV3_RS_OK)
        return rc;
    return GV3_RS_OK;
}

int gv3_repo_sem_scan_file(const char *path, Gv3RsFacts *out)
{
    int rc;
    if (!path || !path[0] || !out)
        return GV3_RS_INVALID;
    gv3_repo_sem_clear(out);
    rc = rs_ingest_path(out, path, rs_base(path));
    if (rc != GV3_RS_OK)
        return rs_fail(out, rc);
    rc = rs_finish(out);
    if (rc != GV3_RS_OK)
        return rs_fail(out, rc);
    return GV3_RS_OK;
}

int gv3_repo_sem_scan_list(const char *root, const char *const *paths, u32 n, Gv3RsFacts *out)
{
    u32 i;
    int rc;
    if (!paths || !n || !out)
        return GV3_RS_INVALID;
    if (n > GV3_RS_MAX_FILES)
        return rs_fail(out, GV3_RS_CAPACITY);
    gv3_repo_sem_clear(out);
    for (i = 0; i < n; i++) {
        char full[RS_WIDE];
        const char *rel;
        if (!paths[i] || !paths[i][0])
            return rs_fail(out, GV3_RS_INVALID);
        rel = paths[i];
        if (root && root[0]) {
            if (!rs_join_utf8(full, RS_WIDE, root, paths[i]))
                return rs_fail(out, GV3_RS_CAPACITY);
            rc = rs_ingest_path(out, full, rel);
        } else {
            rc = rs_ingest_path(out, paths[i], rs_base(paths[i]));
        }
        if (rc != GV3_RS_OK)
            return rs_fail(out, rc);
    }
    rc = rs_finish(out);
    if (rc != GV3_RS_OK)
        return rs_fail(out, rc);
    return GV3_RS_OK;
}

int gv3_repo_sem_scan_tree(const char *root, Gv3RsFacts *out)
{
    wchar_t w[RS_WIDE];
    DWORD attr;
    int rc;
    RsWalk wk;
    if (!root || !root[0] || !out)
        return GV3_RS_INVALID;
    gv3_repo_sem_clear(out);
    if (!rs_to_wide(root, w, RS_WIDE))
        return rs_fail(out, GV3_RS_INVALID);
    attr = GetFileAttributesW(w);
    if (attr == INVALID_FILE_ATTRIBUTES)
        return rs_fail(out, GV3_RS_IO);
    if (!(attr & FILE_ATTRIBUTE_DIRECTORY)) {
        rc = rs_ingest_path(out, root, rs_base(root));
        if (rc != GV3_RS_OK)
            return rs_fail(out, rc);
        rc = rs_finish(out);
        if (rc != GV3_RS_OK)
            return rs_fail(out, rc);
        return GV3_RS_OK;
    }
    wk.walked = 0;
    rc = rs_walk(out, w, "", 0, &wk);
    if (rc != GV3_RS_OK)
        return rs_fail(out, rc);
    rc = rs_finish(out);
    if (rc != GV3_RS_OK)
        return rs_fail(out, rc);
    return GV3_RS_OK;
}

int gv3_repo_sem_find_fn(const Gv3RsFacts *f, const char *name, u32 *idx)
{
    u32 i;
    if (!f || !name || !idx)
        return GV3_RS_INVALID;
    for (i = 0; i < f->nfn; i++) {
        if (rs_eq(f->fn[i].name, name)) {
            *idx = i;
            return GV3_RS_OK;
        }
    }
    return GV3_RS_UNKNOWN;
}

int gv3_repo_sem_find_rel(const Gv3RsFacts *f, const char *name, u32 kind, u32 *idx)
{
    u32 i;
    if (!f || !name || !idx)
        return GV3_RS_INVALID;
    for (i = 0; i < f->nrel; i++) {
        if (f->rel[i].kind == kind && rs_eq(f->rel[i].name, name)) {
            *idx = i;
            return GV3_RS_OK;
        }
    }
    return GV3_RS_UNKNOWN;
}

static int rs_put(char *out, u32 cap, u32 *n, const char *s)
{
    if (!s)
        return 1;
    while (*s) {
        if (*n + 1 >= cap)
            return 0;
        out[(*n)++] = *s++;
    }
    out[*n] = 0;
    return 1;
}

static int rs_putu(char *out, u32 cap, u32 *n, u32 v)
{
    char t[12];
    u32 i = 11;
    t[11] = 0;
    if (!v) {
        t[--i] = '0';
    } else {
        while (v) {
            t[--i] = (char)('0' + (v % 10));
            v /= 10;
        }
    }
    return rs_put(out, cap, n, t + i);
}

int gv3_repo_sem_format(const Gv3RsFacts *f, char *out, u32 cap)
{
    u32 n = 0;
    u32 i;
    if (!f || !out || cap < 8)
        return GV3_RS_INVALID;
    out[0] = 0;
    if (!rs_put(out, cap, &n, "FILES ") || !rs_putu(out, cap, &n, f->nfile) ||
        !rs_put(out, cap, &n, " FN ") || !rs_putu(out, cap, &n, f->nfn) ||
        !rs_put(out, cap, &n, " TYPE ") || !rs_putu(out, cap, &n, f->ntype) ||
        !rs_put(out, cap, &n, " INC ") || !rs_putu(out, cap, &n, f->ninc) ||
        !rs_put(out, cap, &n, " REL ") || !rs_putu(out, cap, &n, f->nrel) ||
        !rs_put(out, cap, &n, " CALL ") || !rs_putu(out, cap, &n, f->ncall) ||
        !rs_put(out, cap, &n, " USE ") || !rs_putu(out, cap, &n, f->nuse) ||
        !rs_put(out, cap, &n, "\n"))
        return GV3_RS_CAPACITY;
    for (i = 0; i < f->nfile; i++) {
        if (!rs_put(out, cap, &n, "FILE ") || !rs_put(out, cap, &n, f->file[i].path) ||
            !rs_put(out, cap, &n, "\n"))
            return GV3_RS_CAPACITY;
    }
    for (i = 0; i < f->nfn; i++) {
        if (!rs_put(out, cap, &n, "FN ") || !rs_put(out, cap, &n, f->fn[i].name) ||
            !rs_put(out, cap, &n, " ") || !rs_put(out, cap, &n, f->fn[i].file) ||
            !rs_put(out, cap, &n, f->fn[i].is_def ? " DEF\n" : " DECL\n"))
            return GV3_RS_CAPACITY;
    }
    for (i = 0; i < f->ntype; i++) {
        if (!rs_put(out, cap, &n, "TYPE ") || !rs_put(out, cap, &n, f->type[i].name) ||
            !rs_put(out, cap, &n, " ") || !rs_put(out, cap, &n, f->type[i].file) ||
            !rs_put(out, cap, &n, f->type[i].is_def ? " DEF\n" : " DECL\n"))
            return GV3_RS_CAPACITY;
    }
    for (i = 0; i < f->ninc; i++) {
        if (!rs_put(out, cap, &n, "INC ") || !rs_put(out, cap, &n, f->inc[i].from) ||
            !rs_put(out, cap, &n, " ") || !rs_put(out, cap, &n, f->inc[i].target) ||
            !rs_put(out, cap, &n, "\n"))
            return GV3_RS_CAPACITY;
    }
    for (i = 0; i < f->ncall; i++) {
        if (!rs_put(out, cap, &n, "CALL ") || !rs_put(out, cap, &n, f->call[i].name) ||
            !rs_put(out, cap, &n, " ") || !rs_put(out, cap, &n, f->call[i].file) ||
            !rs_put(out, cap, &n, "\n"))
            return GV3_RS_CAPACITY;
    }
    for (i = 0; i < f->nuse; i++) {
        if (!rs_put(out, cap, &n, "USE ") || !rs_put(out, cap, &n, f->use[i].name) ||
            !rs_put(out, cap, &n, " ") || !rs_put(out, cap, &n, f->use[i].file) ||
            !rs_put(out, cap, &n, "\n"))
            return GV3_RS_CAPACITY;
    }
    for (i = 0; i < f->nrel; i++) {
        const char *kind = "REL";
        if (f->rel[i].kind == GV3_RS_REL_CALL)
            kind = "RELCALL";
        else if (f->rel[i].kind == GV3_RS_REL_USE)
            kind = "RELUSE";
        else if (f->rel[i].kind == GV3_RS_REL_TYPE)
            kind = "RELTYPE";
        else if (f->rel[i].kind == GV3_RS_REL_FN)
            kind = "RELFN";
        if (!rs_put(out, cap, &n, kind) || !rs_put(out, cap, &n, " ") ||
            !rs_put(out, cap, &n, f->rel[i].name) ||
            !rs_put(out, cap, &n, " ") || !rs_put(out, cap, &n, f->rel[i].decl_file) ||
            !rs_put(out, cap, &n, " ") || !rs_put(out, cap, &n, f->rel[i].def_file) ||
            !rs_put(out, cap, &n, "\n"))
            return GV3_RS_CAPACITY;
    }
    return GV3_RS_OK;
}

static int rs_starts(const char *s, const char *head)
{
    if (!s || !head)
        return 0;
    while (*head) {
        if (*s != *head)
            return 0;
        s++;
        head++;
    }
    return 1;
}

static void rs_token(const char *s, char *out, u32 cap)
{
    u32 n = 0;
    if (!out || !cap)
        return;
    out[0] = 0;
    if (!s)
        return;
    while (*s && *s != ' ' && *s != '\t' && *s != '\r' && *s != '\n' && n + 1 < cap)
        out[n++] = *s++;
    out[n] = 0;
}

static int rs_prefix(const char *name, const char *pre)
{
    if (!name || !pre || !pre[0])
        return 0;
    while (*pre) {
        char a = *name, b = *pre;
        if (a >= 'A' && a <= 'Z')
            a = (char)(a + 32);
        if (b >= 'A' && b <= 'Z')
            b = (char)(b + 32);
        if (a != b)
            return 0;
        name++;
        pre++;
    }
    return 1;
}

int gv3_repo_sem_persist(const wchar_t *root, const char *formatted)
{
    wchar_t path[RS_WIDE];
    u32 n;
    if (!root || !root[0] || !formatted || !formatted[0])
        return GV3_RS_INVALID;
    if (!rs_join_wide(path, root, L"repo.sem"))
        return GV3_RS_IO;
    n = rs_len(formatted);
    if (!n || !gv_write(path, formatted, n))
        return GV3_RS_IO;
    return GV3_RS_OK;
}

int gv3_repo_sem_load(const wchar_t *root, char *out, u32 cap)
{
    wchar_t path[RS_WIDE];
    char *text;
    u32 n = 0, i;
    if (!root || !root[0] || !out || cap < 8)
        return GV3_RS_INVALID;
    out[0] = 0;
    if (!rs_join_wide(path, root, L"repo.sem"))
        return GV3_RS_IO;
    text = gv_read(path, cap - 1, &n);
    if (!text || !n)
        return GV3_RS_IO;
    if (n + 1 > cap)
        n = cap - 1;
    for (i = 0; i < n; i++)
        out[i] = text[i];
    out[n] = 0;
    gv_free(text);
    return out[0] ? GV3_RS_OK : GV3_RS_IO;
}

static int rs_qtok(const char *s, u32 *k, char *out, u32 cap)
{
    u32 n = 0;
    if (!s || !k || !out || !cap)
        return 0;
    out[0] = 0;
    while (s[*k] == ' ' || s[*k] == '\t')
        (*k)++;
    if (!s[*k] || s[*k] == '\n' || s[*k] == '\r')
        return 0;
    while (s[*k] && s[*k] != ' ' && s[*k] != '\t' && s[*k] != '\r' && s[*k] != '\n') {
        if (n + 1 < cap)
            out[n++] = s[*k];
        (*k)++;
    }
    out[n] = 0;
    return n > 0;
}

static int rs_qput(char *answer, u32 cap, const char *a, const char *b, const char *c,
                   const char *d, const char *e)
{
    u32 n = 0;
    if (!answer || cap < 8)
        return GV3_RS_INVALID;
    answer[0] = 0;
    if (a && a[0] && !rs_put(answer, cap, &n, a))
        return GV3_RS_CAPACITY;
    if (b && b[0]) {
        if (n && !rs_put(answer, cap, &n, " "))
            return GV3_RS_CAPACITY;
        if (!rs_put(answer, cap, &n, b))
            return GV3_RS_CAPACITY;
    }
    if (c && c[0]) {
        if (n && !rs_put(answer, cap, &n, " "))
            return GV3_RS_CAPACITY;
        if (!rs_put(answer, cap, &n, c))
            return GV3_RS_CAPACITY;
    }
    if (d && d[0]) {
        if (n && !rs_put(answer, cap, &n, " "))
            return GV3_RS_CAPACITY;
        if (!rs_put(answer, cap, &n, d))
            return GV3_RS_CAPACITY;
    }
    if (e && e[0]) {
        if (n && !rs_put(answer, cap, &n, " "))
            return GV3_RS_CAPACITY;
        if (!rs_put(answer, cap, &n, e))
            return GV3_RS_CAPACITY;
    }
    return n ? GV3_RS_OK : GV3_RS_UNKNOWN;
}

static int rs_qnote_file(char *slot, const char *file, u32 *count)
{
    if (!file || !file[0] || !slot || !count)
        return 0;
    if (!*count) {
        rs_copy(slot, GV3_RS_PATH, file);
        *count = 1;
        return 1;
    }
    if (rs_eq(slot, file))
        return 1;
    (*count)++;
    return 0;
}

int gv3_repo_sem_query(const char *facts, const char *name, char *answer, u32 cap)
{
    u32 i = 0;
    u32 ndef = 0, ndecl = 0, ntdef = 0, ntdecl = 0;
    u32 nrel = 0, rel_conflict = 0;
    char want[GV3_RS_NAME];
    char tok[GV3_RS_NAME], file[GV3_RS_PATH], kind[16];
    char file2[GV3_RS_PATH], relkind[16];
    char def_file[GV3_RS_PATH], decl_file[GV3_RS_PATH];
    char tdef_file[GV3_RS_PATH], tdecl_file[GV3_RS_PATH];
    char rel_decl[GV3_RS_PATH], rel_def[GV3_RS_PATH];
    int rc;

    if (!facts || !name || !name[0] || !answer || cap < 8)
        return GV3_RS_INVALID;
    answer[0] = 0;
    rs_token(name, want, sizeof want);
    if (!want[0])
        return GV3_RS_INVALID;

    def_file[0] = 0;
    decl_file[0] = 0;
    tdef_file[0] = 0;
    tdecl_file[0] = 0;
    rel_decl[0] = 0;
    rel_def[0] = 0;
    relkind[0] = 0;

    while (facts[i]) {
        u32 line = i;
        u32 k;
        while (facts[i] && facts[i] != '\n')
            i++;
        if (rs_starts(facts + line, "FN ")) {
            k = 3;
            if (rs_qtok(facts + line, &k, tok, sizeof tok) && rs_ieq(tok, want) &&
                rs_qtok(facts + line, &k, file, sizeof file) &&
                rs_qtok(facts + line, &k, kind, sizeof kind)) {
                if (rs_ieq(kind, "DEF"))
                    rs_qnote_file(def_file, file, &ndef);
                else
                    rs_qnote_file(decl_file, file, &ndecl);
            }
        } else if (rs_starts(facts + line, "TYPE ")) {
            k = 5;
            if (rs_qtok(facts + line, &k, tok, sizeof tok) && rs_ieq(tok, want) &&
                rs_qtok(facts + line, &k, file, sizeof file) &&
                rs_qtok(facts + line, &k, kind, sizeof kind)) {
                if (rs_ieq(kind, "DEF"))
                    rs_qnote_file(tdef_file, file, &ntdef);
                else
                    rs_qnote_file(tdecl_file, file, &ntdecl);
            }
        } else if (rs_starts(facts + line, "RELFN ") || rs_starts(facts + line, "RELCALL ")) {
            u32 head = rs_starts(facts + line, "RELCALL ") ? 8u : 6u;
            k = head;
            if (rs_qtok(facts + line, &k, tok, sizeof tok) && rs_ieq(tok, want) &&
                rs_qtok(facts + line, &k, file, sizeof file) &&
                rs_qtok(facts + line, &k, file2, sizeof file2)) {
                if (!nrel) {
                    rs_copy(relkind, sizeof relkind, head == 8u ? "RELCALL" : "RELFN");
                    rs_copy(rel_decl, GV3_RS_PATH, file);
                    rs_copy(rel_def, GV3_RS_PATH, file2);
                    nrel = 1;
                } else if (!rs_eq(rel_decl, file) || !rs_eq(rel_def, file2)) {
                    rel_conflict = 1;
                    nrel++;
                } else if (head == 6u) {
                    rs_copy(relkind, sizeof relkind, "RELFN");
                }
            }
        }
        if (facts[i] == '\n')
            i++;
    }

    if (ndef > 1)
        return GV3_RS_CONFLICT;
    if (ndef == 1 && (ntdef || ntdecl))
        return GV3_RS_CONFLICT;
    if (ndef == 1) {
        if (ndecl == 1 && !rs_eq(decl_file, def_file))
            rc = rs_qput(answer, cap, want, def_file, "DEF", decl_file, 0);
        else
            rc = rs_qput(answer, cap, want, def_file, "DEF", 0, 0);
        return rc;
    }
    if (ndecl > 1)
        return GV3_RS_CONFLICT;
    if (ndecl == 1 && (ntdef || ntdecl))
        return GV3_RS_CONFLICT;
    if (ndecl == 1) {
        rc = rs_qput(answer, cap, want, decl_file, "DECL", 0, 0);
        return rc;
    }

    if (ntdef > 1)
        return GV3_RS_CONFLICT;
    if (ntdef == 1) {
        if (ntdecl == 1 && !rs_eq(tdecl_file, tdef_file))
            rc = rs_qput(answer, cap, want, tdef_file, "TYPE", "DEF", tdecl_file);
        else
            rc = rs_qput(answer, cap, want, tdef_file, "TYPE", "DEF", 0);
        return rc;
    }
    if (ntdecl > 1)
        return GV3_RS_CONFLICT;
    if (ntdecl == 1) {
        rc = rs_qput(answer, cap, want, tdecl_file, "TYPE", "DECL", 0);
        return rc;
    }

    if (rel_conflict || nrel > 1)
        return GV3_RS_CONFLICT;
    if (nrel == 1) {
        rc = rs_qput(answer, cap, relkind, want, rel_decl, rel_def, 0);
        return rc;
    }
    return GV3_RS_UNKNOWN;
}

int gv3_repo_sem_complete(const char *facts, const char *prefix, char *out, u32 cap)
{
    u32 i = 0, hits = 0, n = 0;
    char tok[GV3_RS_NAME], hit[GV3_RS_NAME], pre[GV3_RS_NAME];
    if (!facts || !prefix || !out || cap < 8)
        return GV3_RS_INVALID;
    out[0] = 0;
    rs_token(prefix, pre, sizeof pre);
    if (!pre[0]) {
        u32 k = rs_len(prefix);
        while (k && (prefix[k - 1] == ' ' || prefix[k - 1] == '\t'))
            k--;
        while (k && ((prefix[k - 1] >= 'A' && prefix[k - 1] <= 'Z') ||
                     (prefix[k - 1] >= 'a' && prefix[k - 1] <= 'z') ||
                     (prefix[k - 1] >= '0' && prefix[k - 1] <= '9') || prefix[k - 1] == '_'))
            k--;
        rs_token(prefix + k, pre, sizeof pre);
    }
    if (!pre[0])
        return GV3_RS_UNKNOWN;
    hit[0] = 0;
    while (facts[i]) {
        u32 line = i;
        while (facts[i] && facts[i] != '\n')
            i++;
        if (rs_starts(facts + line, "FN ")) {
            rs_token(facts + line + 3, tok, sizeof tok);
            if (tok[0] && rs_prefix(tok, pre)) {
                if (!hits) {
                    rs_copy(hit, sizeof hit, tok);
                    hits = 1;
                } else if (!rs_ieq(hit, tok))
                    hits++;
            }
        }
        if (facts[i] == '\n')
            i++;
    }
    if (hits != 1 || !hit[0])
        return GV3_RS_UNKNOWN;
    if (!rs_put(out, cap, &n, hit))
        return GV3_RS_CAPACITY;
    return GV3_RS_OK;
}
