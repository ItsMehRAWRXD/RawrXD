/* Repository-wide source inventory and symbol index. */
#include "gv3_sem.h"

#define REPO_SYM_MAX 8192
#define REPO_NAME 96

typedef struct { char name[REPO_NAME]; char file[REPO_NAME]; } RepoSym;

static RepoSym *g_sym;
static u32 g_nsym, g_nfile;

static void repo_join(wchar_t *d, const wchar_t *a, const wchar_t *b) {
    u32 n = 0;
    while (a[n] && n + 1 < MAX_PATH) { d[n] = a[n]; n++; }
    if (n && d[n - 1] != L'\\' && d[n - 1] != L'/' && n + 1 < MAX_PATH) d[n++] = L'\\';
    while (*b && n + 1 < MAX_PATH) d[n++] = *b++;
    d[n] = 0;
}
static int repo_src(const char *name) {
    u32 n = sem_len(name);
    if (n < 3) return 0;
    if (sem_ieq(name + n - 2, ".c") || sem_ieq(name + n - 2, ".h")) return 1;
    if (n > 3 && sem_ieq(name + n - 3, ".py")) return 1;
    if (n > 4 && (sem_ieq(name + n - 4, ".cpp") || sem_ieq(name + n - 4, ".hpp") || sem_ieq(name + n - 4, ".asm"))) return 1;
    return 0;
}
static int repo_skip_dir(const wchar_t *name) {
    if (name[0] == L'.') return 1;
    if ((name[0] == L'b' || name[0] == L'B') && (name[1] == L'u' || name[1] == L'U') &&
        (name[2] == L'i' || name[2] == L'I') && (name[3] == L'l' || name[3] == L'L') &&
        (name[4] == L'd' || name[4] == L'D') && !name[5]) return 1;
    if ((name[0] == L'n' || name[0] == L'N') && name[1] == L'o' && name[2] == L'd' && name[3] == L'e' &&
        name[4] == L'_' && name[5] == L'm') return 1;
    return 0;
}
static void repo_add_sym(const char *sym, const char *file) {
    u32 i;
    if (!g_sym || g_nsym >= REPO_SYM_MAX || !sym || sem_len(sym) < 2) return;
    for (i = 0; i < g_nsym; i++) if (sem_ieq(g_sym[i].name, sym) && sem_ieq(g_sym[i].file, file)) return;
    sem_lower(g_sym[g_nsym].name, REPO_NAME, sym);
    sem_copy(g_sym[g_nsym].file, REPO_NAME, file);
    g_nsym++;
}
static const char *repo_skip_lit(const char *p) {
    char qch;
    if (!p || !*p) return p;
    if (p[0] == '/' && p[1] == '/') {
        p += 2;
        while (*p && *p != '\n') p++;
        return p;
    }
    if (p[0] == '/' && p[1] == '*') {
        p += 2;
        while (*p && !(p[0] == '*' && p[1] == '/')) p++;
        return *p ? p + 2 : p;
    }
    if (*p == '"' || *p == '\'') {
        qch = *p++;
        while (*p && *p != qch) {
            if (*p == '\\' && p[1]) p += 2;
            else p++;
        }
        return *p ? p + 1 : p;
    }
    return p;
}
static int repo_typed(const char *id) {
    return sem_ieq(id, "i64") || sem_ieq(id, "u32") || sem_ieq(id, "int") ||
           sem_ieq(id, "long") || sem_ieq(id, "unsigned") || sem_ieq(id, "void");
}
static void repo_scan(const char *file, const char *text) {
    const char *p = text;
    while (*p) {
        char id[REPO_NAME]; u32 n = 0;
        const char *skipped;
        skipped = repo_skip_lit(p);
        if (skipped != p) { p = skipped; continue; }
        while (*p && !gv_isid0((u8)*p)) {
            skipped = repo_skip_lit(p);
            if (skipped != p) { p = skipped; break; }
            p++;
        }
        if (!*p) break;
        if (!gv_isid0((u8)*p)) continue;
        while (*p && gv_isid((u8)*p) && n + 1 < REPO_NAME) id[n++] = *p++;
        id[n] = 0;
        while (*p && gv_isid((u8)*p)) p++;
        if (n >= 2) {
            const char *q = p; while (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r') q++;
            if (*q == '(') {
                const char *r = q + 1; int depth = 1;
                while (*r && depth) { if (*r == '(') depth++; else if (*r == ')') depth--; r++; }
                while (*r == ' ' || *r == '\t' || *r == '\n' || *r == '\r') r++;
                if (*r == '{' || *r == ';') repo_add_sym(id, file);
            } else if (repo_typed(id)) {
                char dep[REPO_NAME]; u32 m = 0;
                while (*q && !gv_isid0((u8)*q)) q++;
                while (*q && gv_isid((u8)*q) && m + 1 < REPO_NAME) dep[m++] = *q++;
                dep[m] = 0;
                while (*q == ' ' || *q == '\t') q++;
                if (m >= 2 && *q == '(') repo_add_sym(dep, file);
            } else if (sem_ieq(id, "define") || sem_ieq(id, "def") || sem_ieq(id, "class") ||
                       sem_ieq(id, "fn") || sem_ieq(id, "function") || sem_ieq(id, "struct")) {
                char dep[REPO_NAME]; u32 m = 0;
                while (*q && !gv_isid0((u8)*q)) q++;
                while (*q && gv_isid((u8)*q) && m + 1 < REPO_NAME) dep[m++] = *q++;
                dep[m] = 0;
                if (m) repo_add_sym(dep, file);
            }
        }
    }
}
static int repo_walk(const wchar_t *root, const char *rel, u32 depth) {
    wchar_t pat[MAX_PATH]; WIN32_FIND_DATAW fd; HANDLE h;
    if (depth > 12) return 1;
    repo_join(pat, root, L"*");
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if (fd.cFileName[0] == L'.' && (!fd.cFileName[1] || (fd.cFileName[1] == L'.' && !fd.cFileName[2]))) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            wchar_t child[MAX_PATH]; char childrel[REPO_NAME], *dname; u32 n = 0, k = 0;
            if (repo_skip_dir(fd.cFileName)) continue;
            repo_join(child, root, fd.cFileName);
            dname = gv_utf8(fd.cFileName);
            if (rel && rel[0]) { while (rel[n] && n + 1 < REPO_NAME) { childrel[n] = rel[n]; n++; } if (n + 1 < REPO_NAME) childrel[n++] = '/'; }
            if (dname) while (dname[k] && n + 1 < REPO_NAME) childrel[n++] = dname[k++];
            childrel[n] = 0; gv_free(dname);
            repo_walk(child, childrel, depth + 1);
            continue;
        }
        {
            char *name = gv_utf8(fd.cFileName);
            if (name && repo_src(name) && g_nfile < 512) {
                wchar_t fp[MAX_PATH]; u32 n = 0, k = 0, m = 0; char *text, relname[REPO_NAME];
                repo_join(fp, root, fd.cFileName);
                text = gv_read(fp, 1 << 20, &n);
                g_nfile++;
                if (rel && rel[0]) { while (rel[k] && m + 1 < REPO_NAME) relname[m++] = rel[k++]; if (m + 1 < REPO_NAME) relname[m++] = '/'; }
                k = 0; while (name[k] && m + 1 < REPO_NAME) relname[m++] = name[k++];
                relname[m] = 0;
                if (text) { repo_scan(relname, text); gv_free(text); }
            }
            gv_free(name);
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return 1;
}

int gv3_repo_index(const char *root) {
    wchar_t *w;
    if (!root || !root[0]) return SEM_INVALID;
    if (!g_sym) g_sym = (RepoSym *)gv_alloc((u64)REPO_SYM_MAX * sizeof(RepoSym));
    if (!g_sym) return SEM_CAPACITY;
    g_nsym = 0; g_nfile = 0;
    w = gv_wide(root);
    if (!w) return SEM_INVALID;
    if (!repo_walk(w, "", 0)) { gv_free(w); return SEM_UNKNOWN; }
    gv_free(w);
    return g_nfile ? SEM_OK : SEM_UNKNOWN;
}
int gv3_repo_find(const char *symbol, char *file, u32 cap, u32 *hits) {
    u32 i, n = 0;
    if (!symbol || !hits) return SEM_INVALID;
    *hits = 0;
    if (file && cap) file[0] = 0;
    for (i = 0; i < g_nsym; i++) if (sem_ieq(g_sym[i].name, symbol)) {
        if (!n && file && cap) sem_copy(file, cap, g_sym[i].file);
        n++;
    }
    *hits = n;
    return n ? SEM_OK : SEM_UNKNOWN;
}
u32 gv3_repo_files(void) { return g_nfile; }
u32 gv3_repo_symbols(void) { return g_nsym; }
