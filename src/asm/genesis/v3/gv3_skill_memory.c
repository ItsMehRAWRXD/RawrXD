/* Persist independently verified declarative corrections. */
#include "gv3_correct.h"

#define SK_MAX 8
#define SK_RULE 96
#define SK_PROV 64

static wchar_t g_root[MAX_PATH], g_path[MAX_PATH];
static char g_rule[SK_MAX][SK_RULE], g_prov[SK_MAX][SK_PROV];
static u32 g_nsk;

static void path_of(void) {
    u32 i = 0;
    while (g_root[i] && i + 1 < MAX_PATH) { g_path[i] = g_root[i]; i++; }
    g_path[i] = 0;
    if (i + 16 < MAX_PATH) {
        g_path[i++] = L'\\'; g_path[i++] = L'c'; g_path[i++] = L'o'; g_path[i++] = L'r';
        g_path[i++] = L'r'; g_path[i++] = L'e'; g_path[i++] = L'c'; g_path[i++] = L't';
        g_path[i++] = L'.'; g_path[i++] = L'a'; g_path[i++] = L'c'; g_path[i++] = L'q'; g_path[i] = 0;
    }
}

static int same_text(const char *a, const char *b) {
    u32 i = 0;
    if (!a || !b) return 0;
    while (a[i] && b[i] && a[i] == b[i]) i++;
    return !a[i] && !b[i];
}

static int find_rule(const char *rule) {
    u32 i;
    if (!rule) return -1;
    for (i = 0; i < g_nsk; i++) if (same_text(g_rule[i], rule)) return (int)i;
    return -1;
}

static void copy_field(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}

static void load_store(void) {
    u32 n = 0; char *text;
    g_nsk = 0;
    path_of();
    if (!g_path[0]) return;
    text = gv_read(g_path, 2048, &n);
    if (!text) return;
    {
        char *c = text, *line;
        int slot = -1;
        while ((line = gv_line(&c)) != 0) {
            if (gv_starts(line, "rule ") && g_nsk < SK_MAX) {
                slot = (int)g_nsk++;
                copy_field(g_rule[slot], SK_RULE, line + 5);
                g_prov[slot][0] = 0;
            } else if (gv_starts(line, "prov ") && slot >= 0) {
                copy_field(g_prov[slot], SK_PROV, line + 5);
            }
        }
    }
    gv_free(text);
}

static int save_store(void) {
    char buf[2048];
    u32 n = 0, i, k;
    buf[0] = 0;
    for (i = 0; i < g_nsk; i++) {
        const char *p = "rule ";
        while (*p && n + 1 < sizeof buf) buf[n++] = *p++;
        k = 0; while (g_rule[i][k] && n + 1 < sizeof buf) buf[n++] = g_rule[i][k++];
        if (n + 1 < sizeof buf) buf[n++] = '\n';
        p = "prov ";
        while (*p && n + 1 < sizeof buf) buf[n++] = *p++;
        k = 0; while (g_prov[i][k] && n + 1 < sizeof buf) buf[n++] = g_prov[i][k++];
        if (n + 1 < sizeof buf) buf[n++] = '\n';
    }
    buf[n] = 0;
    path_of();
    return gv_write(g_path, buf, n);
}

int gv3_correct_bind(const wchar_t *root) {
    u32 i = 0;
    if (!root) return 0;
    while (root[i] && i + 1 < MAX_PATH) { g_root[i] = root[i]; i++; }
    g_root[i] = 0;
    load_store();
    return 1;
}

int gv3_skill_memory_retain(const char *rule, const char *prov, char *why, u32 cap) {
    int id;
    if (why && cap) why[0] = 0;
    if (!rule || !rule[0]) {
        if (why && cap) {
            const char *s = "no verified correction is available to retain";
            u32 i = 0; while (s[i] && i + 1 < cap) { why[i] = s[i]; i++; } why[i] = 0;
        }
        return 0;
    }
    if (g_root[0] && !g_nsk)
        load_store();
    id = find_rule(rule);
    if (id >= 0) {
        if (prov && prov[0]) copy_field(g_prov[id], SK_PROV, prov);
        if (!save_store()) {
            if (why && cap) {
                const char *s = "cannot persist the verified correction";
                u32 i = 0; while (s[i] && i + 1 < cap) { why[i] = s[i]; i++; } why[i] = 0;
            }
            return 0;
        }
        return 1;
    }
    if (g_nsk == SK_MAX) {
        if (why && cap) {
            const char *s = "verified skill capacity exhausted; existing verified skills were not overwritten";
            u32 i = 0; while (s[i] && i + 1 < cap) { why[i] = s[i]; i++; } why[i] = 0;
        }
        return 0;
    }
    copy_field(g_rule[g_nsk], SK_RULE, rule);
    copy_field(g_prov[g_nsk], SK_PROV, prov);
    g_nsk++;
    if (!save_store()) {
        g_nsk--;
        g_rule[g_nsk][0] = 0;
        g_prov[g_nsk][0] = 0;
        if (why && cap) {
            const char *s = "cannot persist the verified correction";
            u32 i = 0; while (s[i] && i + 1 < cap) { why[i] = s[i]; i++; } why[i] = 0;
        }
        return 0;
    }
    return 1;
}
int gv3_skill_memory_has(const char *rule) {
    if (g_root[0] && !g_nsk)
        load_store();
    return find_rule(rule) >= 0;
}
u32 gv3_skill_memory_list(char *out, u32 cap) {
    u32 n = 0, i, k;
    if (!out || cap < 8) return 0;
    out[0] = 0;
    if (g_root[0] && !g_nsk)
        load_store();
    if (!g_nsk) return 0;
    for (i = 0; i < g_nsk; i++) {
        k = 0;
        while (g_rule[i][k] && n + 1 < cap) out[n++] = g_rule[i][k++];
        if (n + 1 < cap) out[n++] = '\n';
    }
    out[n] = 0;
    return n;
}
u32 gv3_correct_retained(void) {
    if (g_root[0] && !g_nsk)
        load_store();
    return g_nsk;
}
