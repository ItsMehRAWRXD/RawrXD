/* BD04 source intelligence adapter. Reuses repository index, program IR,
   shared AIXD IR, and digest algorithm extraction. Source files are read-only. */
#include "gv3_bd_source.h"
#include "gv3_ast.h"

static u32 bd_len(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}
static char bd_low(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}
static int bd_ieq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (bd_low(*a) != bd_low(*b)) return 0;
        a++;
        b++;
    }
    return *a == *b;
}
static int bd_hasi(const char *s, const char *p) {
    u32 i, j;
    if (!s || !p || !p[0]) return 0;
    for (i = 0; s[i]; i++) {
        for (j = 0; p[j]; j++) {
            if (bd_low(s[i + j]) != bd_low(p[j])) break;
        }
        if (!p[j]) return 1;
    }
    return 0;
}
static int bd_put(char *out, u32 cap, u32 *n, const char *s) {
    if (!out || !n || !s) return 0;
    while (*s) {
        if (*n + 1 >= cap) return 0;
        out[(*n)++] = *s++;
    }
    out[*n] = 0;
    return 1;
}
static int bd_line_has(const char *list, const char *item) {
    u32 i = 0, j;
    if (!list || !item) return 0;
    while (list[i]) {
        j = 0;
        while (list[i + j] && list[i + j] != '\n' && item[j] && list[i + j] == item[j]) j++;
        if (!item[j] && (list[i + j] == 0 || list[i + j] == '\n')) return 1;
        while (list[i] && list[i] != '\n') i++;
        if (list[i] == '\n') i++;
    }
    return 0;
}
static int bd_add_item(char *out, u32 cap, u32 *n, u32 *count, const char *item) {
    if (!item || !item[0]) return 1;
    if (bd_line_has(out, item)) return 1;
    if (!bd_put(out, cap, n, item)) return 0;
    if (!bd_put(out, cap, n, "\n")) return 0;
    (*count)++;
    return 1;
}
static const char *bd_base(const char *path) {
    const char *b = path;
    if (!path) return "";
    while (*path) {
        if (*path == '\\' || *path == '/') b = path + 1;
        path++;
    }
    return b;
}

int gv3_bd_source_banned_path(const char *path) {
    const char *base;
    if (!path || !path[0]) return 1;
    base = bd_base(path);
    if (bd_hasi(path, "credential") || bd_hasi(path, "secret") || bd_hasi(path, "password")) return 1;
    if (bd_hasi(path, "api_key") || bd_hasi(path, "apikey") || bd_hasi(path, "id_rsa")) return 1;
    if (bd_hasi(path, ".env") || bd_hasi(base, "token")) return 1;
    if (bd_hasi(path, "humaneval") || bd_hasi(path, "gsm8k") || bd_hasi(path, "ifeval")) return 1;
    if (bd_hasi(path, "mmlu") || bd_hasi(path, "official_answer") || bd_hasi(path, "benchmark_answer")) return 1;
    if (bd_hasi(path, "\\excluded\\") || bd_hasi(path, "/excluded/")) return 1;
    return 0;
}

int gv3_bd_source_banned_text(const char *text) {
    if (!text) return 1;
    if (bd_hasi(text, "BEGIN PRIVATE KEY") || bd_hasi(text, "BEGIN RSA PRIVATE KEY")) return 1;
    if (bd_hasi(text, "api_key=") || bd_hasi(text, "password=") || bd_hasi(text, "aws_secret")) return 1;
    if (bd_hasi(text, "HumanEval") || bd_hasi(text, "GSM8K") || bd_hasi(text, "IFEval")) return 1;
    if (bd_hasi(text, "MMLU") || bd_hasi(text, "official benchmark answer")) return 1;
    if (bd_hasi(text, "official answer key")) return 1;
    return 0;
}

int gv3_bd_source_index(const char *root) {
    if (!root || !root[0]) return SEM_INVALID;
    if (gv3_bd_source_banned_path(root)) return SEM_INVALID;
    return gv3_repo_index(root);
}

int gv3_bd_source_find(const char *symbol, char *file, u32 cap, u32 *hits) {
    int rc;
    if (!symbol || !hits) return SEM_INVALID;
    rc = gv3_repo_find(symbol, file, cap, hits);
    if (rc == SEM_OK && file && cap && gv3_bd_source_banned_path(file)) {
        file[0] = 0;
        *hits = 0;
        return SEM_UNKNOWN;
    }
    return rc;
}

u32 gv3_bd_source_files(void) { return gv3_repo_files(); }
u32 gv3_bd_source_symbols(void) { return gv3_repo_symbols(); }

int gv3_bd_source_read(const char *path, char *out, u32 cap, u32 *n) {
    wchar_t *w;
    HANDLE h;
    LARGE_INTEGER sz;
    DWORD got = 0;
    if (n) *n = 0;
    if (!path || !out || cap < 2) return SEM_INVALID;
    out[0] = 0;
    if (gv3_bd_source_banned_path(path)) return SEM_INVALID;
    w = gv_wide(path);
    if (!w) return SEM_INVALID;
    h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    gv_free(w);
    if (h == INVALID_HANDLE_VALUE) return SEM_UNKNOWN;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || (u64)sz.QuadPart + 1 > cap) {
        CloseHandle(h);
        return SEM_CAPACITY;
    }
    if (!ReadFile(h, out, (DWORD)sz.QuadPart, &got, 0) || got != (DWORD)sz.QuadPart) {
        CloseHandle(h);
        out[0] = 0;
        return SEM_UNKNOWN;
    }
    CloseHandle(h);
    out[got] = 0;
    if (n) *n = got;
    if (gv3_bd_source_banned_text(out)) {
        out[0] = 0;
        if (n) *n = 0;
        return SEM_INVALID;
    }
    return SEM_OK;
}

int gv3_bd_source_parse(const char *src, SemGraph *g) {
    if (!src || !g) return SEM_INVALID;
    if (gv3_bd_source_banned_text(src)) return SEM_INVALID;
    return gv3_ast_parse(src, g);
}

int gv3_bd_source_extract_fn(const char *src, const char *name, char *out, u32 cap) {
    if (!src || !name || !out || cap < 2) return SEM_INVALID;
    if (gv3_bd_source_banned_text(src)) return SEM_INVALID;
    return gv3_ast_extract_named(src, name, out, cap);
}

int gv3_bd_source_lower(const SemGraph *g, AixdIr *ir) {
    int rc;
    if (!g || !ir) return SEM_INVALID;
    rc = gv3_program_resolve(g);
    if (rc != SEM_OK) return rc;
    rc = gv3_program_typecheck(g);
    if (rc != SEM_OK) return rc;
    return gv3_program_lower(g, ir);
}

int gv3_bd_source_eval(const AixdIr *ir, const i64 *args, u32 nargs, i64 *out) {
    if (!ir || !out) return SEM_INVALID;
    if (gv3_program_validate_shared(ir) != SEM_OK) return SEM_UNKNOWN;
    return gv3_aixd_eval_i64(ir, 0, args, nargs, out);
}

int gv3_bd_source_raise(const AixdIr *ir, char *out, u32 cap) {
    return gv3_aixd_raise(ir, out, cap);
}

int gv3_bd_source_algorithms(const SemGraph *g, char *out, u32 cap, u32 *n) {
    u32 i, count = 0, used = 0;
    int saw_loop = 0, saw_if = 0, saw_add = 0, saw_mul = 0, saw_cmp = 0, saw_call = 0, saw_ret = 0;
    if (n) *n = 0;
    if (!g || !out || cap < 32) return SEM_INVALID;
    out[0] = 0;
    for (i = 0; i < g->count; i++) {
        if (g->node[i].kind == SEM_QUANTIFIER) saw_loop = 1;
        if (g->node[i].kind == SEM_CONDITION) saw_if = 1;
        if (g->node[i].kind == SEM_EXPRESSION && g->node[i].op == SEM_OP_ADD) saw_add = 1;
        if (g->node[i].kind == SEM_EXPRESSION && g->node[i].op == SEM_OP_MUL) saw_mul = 1;
        if (g->node[i].kind == SEM_EXPRESSION &&
            (g->node[i].op == SEM_OP_LT || g->node[i].op == SEM_OP_GT ||
             g->node[i].op == SEM_OP_LE || g->node[i].op == SEM_OP_GE ||
             g->node[i].op == SEM_OP_EQ || g->node[i].op == SEM_OP_NE))
            saw_cmp = 1;
        if (g->node[i].kind == SEM_PROCEDURE) saw_call = 1;
        if (g->node[i].kind == SEM_RESULT) saw_ret = 1;
    }
    if (saw_if && saw_cmp && !bd_add_item(out, cap, &used, &count, "algorithm branch_select")) return SEM_CAPACITY;
    if (saw_loop && !bd_add_item(out, cap, &used, &count, "algorithm bounded_loop")) return SEM_CAPACITY;
    if (saw_loop && saw_add && !bd_add_item(out, cap, &used, &count, "algorithm loop_accumulate")) return SEM_CAPACITY;
    if (saw_mul && saw_add && !bd_add_item(out, cap, &used, &count, "algorithm scale_then_add")) return SEM_CAPACITY;
    if (saw_call && !bd_add_item(out, cap, &used, &count, "algorithm helper_call")) return SEM_CAPACITY;
    if (saw_ret && !bd_add_item(out, cap, &used, &count, "algorithm integer_return")) return SEM_CAPACITY;
    if (n) *n = count;
    return count ? SEM_OK : SEM_UNKNOWN;
}

int gv3_bd_source_model_algorithms(GdRec *r, char *out, u32 cap, u32 *n) {
    if (!r || !out || !n) return SEM_INVALID;
    return gv3_algorithm_extract(r, out, cap, n) ? SEM_OK : SEM_UNKNOWN;
}

int gv3_bd_source_deps(const char *src, const SemGraph *g, char *out, u32 cap, u32 *n) {
    u32 i = 0, count = 0, used = 0, k;
    char item[SEM_WORD + 16];
    if (n) *n = 0;
    if (!src || !out || cap < 16) return SEM_INVALID;
    out[0] = 0;
    if (gv3_bd_source_banned_text(src)) return SEM_INVALID;
    while (src[i]) {
        if ((i == 0 || src[i - 1] == '\n') && src[i] == '#') {
            u32 j = i + 1;
            while (src[j] == ' ' || src[j] == '\t') j++;
            if (src[j] == 'i' && src[j + 1] == 'n' && src[j + 2] == 'c' && src[j + 3] == 'l' &&
                src[j + 4] == 'u' && src[j + 5] == 'd' && src[j + 6] == 'e') {
                char name[SEM_WORD];
                u32 m = 0;
                j += 7;
                while (src[j] == ' ' || src[j] == '\t') j++;
                if (src[j] == '"' || src[j] == '<') {
                    char close = src[j] == '"' ? '"' : '>';
                    j++;
                    while (src[j] && src[j] != close && src[j] != '\n' && m + 1 < SEM_WORD) name[m++] = src[j++];
                    name[m] = 0;
                    k = 0;
                    item[k++] = 'i'; item[k++] = 'n'; item[k++] = 'c'; item[k++] = 'l';
                    item[k++] = 'u'; item[k++] = 'd'; item[k++] = 'e'; item[k++] = ':';
                    m = 0;
                    while (name[m] && k + 1 < sizeof item) item[k++] = name[m++];
                    item[k] = 0;
                    if (!bd_add_item(out, cap, &used, &count, item)) return SEM_CAPACITY;
                }
            }
        }
        i++;
    }
    if (g) {
        for (i = 0; i < g->count; i++) {
            if (g->node[i].kind != SEM_PROCEDURE || !g->node[i].name[0]) continue;
            k = 0;
            item[k++] = 'c'; item[k++] = 'a'; item[k++] = 'l'; item[k++] = 'l'; item[k++] = ':';
            {
                u32 m = 0;
                while (g->node[i].name[m] && k + 1 < sizeof item) item[k++] = g->node[i].name[m++];
            }
            item[k] = 0;
            if (!bd_add_item(out, cap, &used, &count, item)) return SEM_CAPACITY;
        }
    }
    if (n) *n = count;
    return count ? SEM_OK : SEM_UNKNOWN;
}

int gv3_bd_source_principles(const SemGraph *g, char *out, u32 cap, u32 *n) {
    u32 i, count = 0, used = 0;
    int typed = 1, saw_fn = 0;
    if (n) *n = 0;
    if (!g || !out || cap < 32) return SEM_INVALID;
    out[0] = 0;
    for (i = 0; i < g->count; i++) {
        if (g->node[i].kind == SEM_FUNCTION) saw_fn = 1;
        if (g->node[i].unit && g->node[i].unit != SEM_TY_I64 && g->node[i].unit != SEM_TY_U32) typed = 0;
    }
    if (!bd_add_item(out, cap, &used, &count, "principle source_read_only")) return SEM_CAPACITY;
    if (!bd_add_item(out, cap, &used, &count, "principle fail_closed_unsupported")) return SEM_CAPACITY;
    if (!bd_add_item(out, cap, &used, &count, "principle reuse_shared_aixd_ir")) return SEM_CAPACITY;
    if (!bd_add_item(out, cap, &used, &count, "principle exclude_credentials_and_benchmark_answers")) return SEM_CAPACITY;
    if (saw_fn && typed && !bd_add_item(out, cap, &used, &count, "principle integer_typed_eval")) return SEM_CAPACITY;
    if (!bd_add_item(out, cap, &used, &count, "principle independent_oracle_over_self_report")) return SEM_CAPACITY;
    if (n) *n = count;
    return count ? SEM_OK : SEM_UNKNOWN;
}

int gv3_bd_source_reconstruct(const char *path, const char *fn, AixdIr *ir, char *raise, u32 rcap) {
    static char src[BD_SRC_TEXT];
    static char piece[BD_SRC_TEXT];
    static SemGraph g;
    const char *use;
    int rc;
    u32 n = 0;
    if (!path || !ir) return SEM_INVALID;
    rc = gv3_bd_source_read(path, src, sizeof src, &n);
    if (rc != SEM_OK) return rc;
    use = src;
    if (fn && fn[0]) {
        rc = gv3_bd_source_extract_fn(src, fn, piece, sizeof piece);
        if (rc != SEM_OK) return rc;
        use = piece;
    }
    rc = gv3_bd_source_parse(use, &g);
    if (rc != SEM_OK) return rc;
    rc = gv3_bd_source_lower(&g, ir);
    if (rc != SEM_OK) return rc;
    if (raise && rcap) {
        rc = gv3_bd_source_raise(ir, raise, rcap);
        if (rc != SEM_OK) return rc;
    }
    (void)bd_len;
    (void)bd_ieq;
    return SEM_OK;
}
