/* Record incompatible discoveries. Retained knowledge is never rewritten here. */
#include "gv3_conflict.h"

static GcflRec g_cf[GCFL_REC];
static u32 g_ncf;

static int seq(const char *a, const char *b) {
    u32 i = 0;
    if (!a || !b) return 0;
    while (a[i] && b[i] && a[i] == b[i]) i++;
    return a[i] == 0 && b[i] == 0;
}

static void scopy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    while (s && s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}

static int sput(char *out, u32 cap, u32 *n, const char *s) {
    if (!out || !n || !s) return 0;
    while (*s) {
        if (*n + 1 >= cap) return 0;
        out[(*n)++] = *s++;
    }
    out[*n] = 0;
    return 1;
}

static int sputu(char *out, u32 cap, u32 *n, u32 v) {
    char t[16];
    int i = 15;
    t[15] = 0;
    do { t[--i] = (char)('0' + (v % 10)); v /= 10; } while (v);
    return sput(out, cap, n, t + i);
}

static int parse_u32(const char *s, u32 *out) {
    u32 v = 0;
    if (!s || !*s || !out) return 0;
    while (*s >= '0' && *s <= '9') {
        if (v > 429496729u) return 0;
        v = v * 10u + (u32)(*s - '0');
        s++;
    }
    if (*s) return 0;
    *out = v;
    return 1;
}

static int tab_field(char *line, u32 *pos, char *dst, u32 cap) {
    u32 i = 0;
    if (!line || !pos || !dst || !cap) return 0;
    while (line[*pos] && line[*pos] != '\t' && line[*pos] != '\r' && line[*pos] != '\n') {
        if (i + 1 >= cap) return 0;
        dst[i++] = line[(*pos)++];
    }
    dst[i] = 0;
    if (line[*pos] == '\t') (*pos)++;
    return 1;
}

int gv3_conflict_reset(void) {
    u32 i;
    for (i = 0; i < GCFL_REC; i++) {
        g_cf[i].kind = 0;
        g_cf[i].method = 0;
        g_cf[i].key[0] = 0;
        g_cf[i].retained[0] = 0;
        g_cf[i].incoming[0] = 0;
        g_cf[i].session[0] = 0;
    }
    g_ncf = 0;
    return 1;
}

int gv3_conflict_same(u32 kind, const char *key, const char *a, const char *b) {
    (void)kind;
    (void)key;
    if (!a || !b) return 0;
    return !seq(a, b);
}

int gv3_conflict_record(u32 kind, const char *key, const char *retained,
    const char *incoming, const char *session, u32 method) {
    u32 i;
    if (!kind || !key || !key[0] || !retained || !incoming || !session || !session[0])
        return GCFL_INVALID;
    if (seq(retained, incoming)) return GCFL_INVALID;
    for (i = 0; i < g_ncf; i++) {
        if (g_cf[i].kind == kind && seq(g_cf[i].key, key) &&
            seq(g_cf[i].retained, retained) && seq(g_cf[i].incoming, incoming) &&
            seq(g_cf[i].session, session))
            return GCFL_OK;
    }
    if (g_ncf >= GCFL_REC) return GCFL_FULL;
    g_cf[g_ncf].kind = kind;
    g_cf[g_ncf].method = method;
    scopy(g_cf[g_ncf].key, GCFL_KEY, key);
    scopy(g_cf[g_ncf].retained, GCFL_VAL, retained);
    scopy(g_cf[g_ncf].incoming, GCFL_VAL, incoming);
    scopy(g_cf[g_ncf].session, GCFL_SESS, session);
    g_ncf++;
    return GCFL_OK;
}

u32 gv3_conflict_count(void) { return g_ncf; }

int gv3_conflict_get(u32 i, GcflRec *out) {
    if (!out || i >= g_ncf) return 0;
    *out = g_cf[i];
    return 1;
}

u32 gv3_conflict_emit(char *out, u32 cap) {
    u32 n = 0, i;
    if (!out || cap < 8) return 0;
    out[0] = 0;
    if (!sput(out, cap, &n, "GV3CONFLICT1\n")) return 0;
    for (i = 0; i < g_ncf; i++) {
        if (!sput(out, cap, &n, "C\t")) return 0;
        if (!sputu(out, cap, &n, g_cf[i].kind)) return 0;
        if (!sput(out, cap, &n, "\t")) return 0;
        if (!sput(out, cap, &n, g_cf[i].key)) return 0;
        if (!sput(out, cap, &n, "\t")) return 0;
        if (!sput(out, cap, &n, g_cf[i].retained)) return 0;
        if (!sput(out, cap, &n, "\t")) return 0;
        if (!sput(out, cap, &n, g_cf[i].incoming)) return 0;
        if (!sput(out, cap, &n, "\t")) return 0;
        if (!sput(out, cap, &n, g_cf[i].session)) return 0;
        if (!sput(out, cap, &n, "\t")) return 0;
        if (!sputu(out, cap, &n, g_cf[i].method)) return 0;
        if (!sput(out, cap, &n, "\n")) return 0;
    }
    if (!sput(out, cap, &n, "END\n")) return 0;
    return n;
}

int gv3_conflict_parse(const char *text, u32 n) {
    u32 i = 0, pos, kind, method;
    char line[512], f0[8], f1[16], f2[GCFL_KEY], f3[GCFL_VAL], f4[GCFL_VAL], f5[GCFL_SESS], f6[16];
    gv3_conflict_reset();
    if (!text) return 1;
    if (n < 12) return 0;
    while (i < 12 && text[i] && "GV3CONFLICT1"[i] == text[i]) i++;
    if (i != 12) return 0;
    if (text[i] == '\r') i++;
    if (text[i] == '\n') i++;
    else return 0;
    while (i < n && text[i]) {
        u32 L = 0;
        while (i < n && text[i] && text[i] != '\n' && L + 1 < sizeof line) line[L++] = text[i++];
        if (i < n && text[i] == '\n') i++;
        if (L && line[L - 1] == '\r') L--;
        line[L] = 0;
        if (!L) continue;
        if (seq(line, "END")) return 1;
        pos = 0;
        if (!tab_field(line, &pos, f0, sizeof f0)) return 0;
        if (!seq(f0, "C")) return 0;
        if (!tab_field(line, &pos, f1, sizeof f1)) return 0;
        if (!tab_field(line, &pos, f2, sizeof f2)) return 0;
        if (!tab_field(line, &pos, f3, sizeof f3)) return 0;
        if (!tab_field(line, &pos, f4, sizeof f4)) return 0;
        if (!tab_field(line, &pos, f5, sizeof f5)) return 0;
        if (!tab_field(line, &pos, f6, sizeof f6)) return 0;
        if (!parse_u32(f1, &kind) || !parse_u32(f6, &method)) return 0;
        if (gv3_conflict_record(kind, f2, f3, f4, f5, method) != GCFL_OK) return 0;
    }
    return 1;
}
