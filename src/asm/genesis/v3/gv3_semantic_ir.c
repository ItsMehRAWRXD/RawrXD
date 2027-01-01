/* Universal typed semantic intermediate representation. */
#include "gv3_sem.h"

u32 sem_len(const char *s) { u32 n = 0; if (!s) return 0; while (s[n]) n++; return n; }
int sem_eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == *b;
}
static char sem_low(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
int sem_ieq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (sem_low(*a) != sem_low(*b)) return 0; a++; b++; }
    return *a == *b;
}
int sem_starts(const char *s, const char *p) {
    if (!s || !p) return 0;
    while (*p) { if (sem_low(*s) != sem_low(*p)) return 0; s++; p++; }
    return 1;
}
void sem_copy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
void sem_lower(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = sem_low(s[i]); i++; }
    d[i] = 0;
}
int sem_parse_i64(const char *s, i64 *out) {
    u64 v = 0; int neg = 0, any = 0;
    if (!s || !out) return 0;
    if (*s == '-') { neg = 1; s++; }
    while (*s >= '0' && *s <= '9') { any = 1; v = v * 10 + (u64)(*s - '0'); s++; }
    if (!any || *s) return 0;
    if (!neg) { if (v > 9223372036854775807ull) return 0; *out = (i64)v; return 1; }
    if (v > 9223372036854775808ull) return 0;
    *out = v == 9223372036854775808ull ? (-9223372036854775807LL - 1) : -(i64)v;
    return 1;
}
int sem_parse_scaled(const char *s, i64 *out) {
    i64 whole = 0, frac = 0, div = 1; int neg = 0, any = 0;
    if (!s || !out) return 0;
    if (*s == '-') { neg = 1; s++; }
    while (*s >= '0' && *s <= '9') { any = 1; whole = whole * 10 + (*s - '0'); s++; }
    if (*s == '.') {
        s++;
        while (*s >= '0' && *s <= '9' && div < SEM_SCALE) { any = 1; frac = frac * 10 + (*s - '0'); div *= 10; s++; }
        while (*s >= '0' && *s <= '9') s++;
    }
    if (!any || *s) return 0;
    *out = whole * SEM_SCALE + (frac * SEM_SCALE) / div;
    if (neg) *out = -*out;
    return 1;
}
int sem_word_num(const char *s, i64 *out) {
    static const char *const w[] = {
        "zero","one","two","three","four","five","six","seven","eight","nine","ten",
        "eleven","twelve","thirteen","fourteen","fifteen","sixteen","seventeen","eighteen","nineteen","twenty",
        "thirty","forty","fifty","sixty","seventy","eighty","ninety","hundred",
        "dozen","dozens"
    };
    static const i64 v[] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,30,40,50,60,70,80,90,100,12,12};
    u32 i; char buf[SEM_WORD], left[SEM_WORD], right[SEM_WORD]; u32 n = 0, m = 0; i64 a, b;
    if (sem_parse_i64(s, out)) return 1;
    if (!s || !out) return 0;
    sem_lower(buf, sizeof buf, s);
    for (i = 0; i < 31; i++) if (sem_eq(buf, w[i])) { *out = v[i]; return 1; }
    while (buf[n] && buf[n] != '-' && n + 1 < SEM_WORD) { left[n] = buf[n]; n++; }
    left[n] = 0;
    if (buf[n] == '-' && n) {
        n++;
        while (buf[n] && m + 1 < SEM_WORD) right[m++] = buf[n++];
        right[m] = 0;
        if (sem_word_num(left, &a) && sem_word_num(right, &b)) { *out = a + b; return 1; }
        if (sem_word_num(left, &a) && (sem_ieq(right, "hour") || sem_ieq(right, "hours"))) { *out = a; return 1; }
    }
    return 0;
}
void sem_i64(i64 v, char *out, u32 cap) {
    char t[24]; u32 n = 0; u64 x; int i = 24;
    if (!out || cap < 2) return;
    if (v < 0) { out[n++] = '-'; x = v == (-9223372036854775807LL - 1) ? 9223372036854775808ull : (u64)(-v); }
    else x = (u64)v;
    if (!x) { if (n + 1 < cap) out[n++] = '0'; out[n] = 0; return; }
    while (x && i) { t[--i] = (char)('0' + (x % 10)); x /= 10; }
    while (i < 24 && n + 1 < cap) out[n++] = t[i++];
    out[n] = 0;
}
int sem_graph_init(SemGraph *g) {
    if (!g) return SEM_INVALID;
    gv_zero(g, sizeof *g);
    return SEM_OK;
}
int sem_graph_add(SemGraph *g, u32 kind, u32 op, i64 num, i64 den, int a, int b, const char *name) {
    SemNode *n;
    if (!g || g->count >= SEM_NODE_MAX) return -1;
    n = &g->node[g->count];
    gv_zero(n, sizeof *n);
    n->kind = kind; n->op = op; n->num = num; n->den = den ? den : 1; n->a = a; n->b = b; n->c = -1;
    if (name) sem_copy(n->name, SEM_WORD, name);
    return (int)g->count++;
}
static int sem_mul_ok(i64 a, i64 b, i64 *out) {
    if (!a || !b) { *out = 0; return 1; }
    if (a > 0) {
        if (b > 0 && a > 9223372036854775807LL / b) return 0;
        if (b < 0 && b < (-9223372036854775807LL - 1) / a) return 0;
    } else {
        if (b > 0 && a < (-9223372036854775807LL - 1) / b) return 0;
        if (b < 0 && a < 9223372036854775807LL / b) return 0;
    }
    *out = a * b; return 1;
}
int sem_graph_eval(const SemGraph *g, int id, i64 *num, i64 *den) {
    i64 an, ad, bn, bd, n, d;
    if (!g || !num || !den || id < 0 || (u32)id >= g->count) return SEM_INVALID;
    if (g->node[id].kind == SEM_VALUE || g->node[id].kind == SEM_VARIABLE) {
        *num = g->node[id].num; *den = g->node[id].den ? g->node[id].den : 1; return SEM_OK;
    }
    if (g->node[id].kind != SEM_EXPRESSION) return SEM_UNKNOWN;
    if (sem_graph_eval(g, g->node[id].a, &an, &ad) != SEM_OK) return SEM_UNKNOWN;
    if (g->node[id].op == SEM_OP_PERCENT) {
        if (!sem_mul_ok(an, g->node[id].num, &n)) return SEM_CAPACITY;
        *num = n; *den = ad * 100; return SEM_OK;
    }
    if (sem_graph_eval(g, g->node[id].b, &bn, &bd) != SEM_OK) return SEM_UNKNOWN;
    if (g->node[id].op == SEM_OP_ADD) {
        if (!sem_mul_ok(an, bd, &n) || !sem_mul_ok(bn, ad, &d)) return SEM_CAPACITY;
        *num = n + d; *den = ad * bd; return SEM_OK;
    }
    if (g->node[id].op == SEM_OP_SUB) {
        if (!sem_mul_ok(an, bd, &n) || !sem_mul_ok(bn, ad, &d)) return SEM_CAPACITY;
        *num = n - d; *den = ad * bd; return SEM_OK;
    }
    if (g->node[id].op == SEM_OP_MUL) {
        if (!sem_mul_ok(an, bn, &n) || !sem_mul_ok(ad, bd, &d)) return SEM_CAPACITY;
        *num = n; *den = d; return SEM_OK;
    }
    if (g->node[id].op == SEM_OP_DIV) {
        if (!bn) return SEM_INVALID;
        if (!sem_mul_ok(an, bd, &n) || !sem_mul_ok(ad, bn, &d)) return SEM_CAPACITY;
        *num = n; *den = d; return SEM_OK;
    }
    return SEM_UNKNOWN;
}
