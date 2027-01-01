/* Select retained facts, context keys and acquired procedures for a request.
   Scratch buffers are caller/heap local. Intel load uses the TLS-owned bind. */
#include "gv3_intel.h"
#include "gv3_context.h"
#include "gv3_acquire.h"

static char lowc(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static int tokch(char c) {
    c = lowc(c);
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
}
static u32 slen(const char *s) { u32 n = 0; if (!s) return 0; while (s[n]) n++; return n; }

static int append_all(char *out, u32 cap, u32 *n, const char *src) {
    if (!src) return 1;
    while (*src) {
        if (!out || !n || *n + 1 >= cap) return 0;
        out[(*n)++] = *src++;
    }
    if (out && cap && n) out[*n] = 0;
    return 1;
}

static int stopw(const char *s) {
    u32 i; char b[48];
    if (!s) return 1;
    for (i = 0; s[i] && i + 1 < sizeof b; i++) b[i] = lowc(s[i]);
    b[i] = 0;
    return (b[0] == 'a' && !b[1]) || (b[0] == 'a' && b[1] == 'n' && !b[2]) ||
           (b[0] == 't' && b[1] == 'h' && b[2] == 'e' && !b[3]) ||
           (b[0] == 'i' && b[1] == 's' && !b[2]) ||
           (b[0] == 'w' && b[1] == 'h') ||
           (b[0] == 'o' && b[1] == 'f' && !b[2]) ||
           (b[0] == 't' && b[1] == 'o' && !b[2]);
}

static int recover_context_facts(const char *query, char *out, u32 cap, u32 *n) {
    const char *p = query; u32 k, got = 0;
    char word[48], val[48]; u64 pos = 0;
    while (p && *p) {
        while (*p && !tokch(*p)) p++;
        if (!*p) break;
        k = 0;
        while (*p && tokch(*p) && k + 1 < sizeof word) word[k++] = lowc(*p++);
        while (*p && tokch(*p)) p++;
        word[k] = 0;
        if (!word[0] || stopw(word)) continue;
        if (!gv3_context_fact(word, val, sizeof val, &pos) || !val[0]) continue;
        if (*n && !append_all(out, cap, n, "\n")) return -1;
        if (!append_all(out, cap, n, "fact ")) return -1;
        if (!append_all(out, cap, n, word)) return -1;
        if (!append_all(out, cap, n, " ")) return -1;
        if (!append_all(out, cap, n, val)) return -1;
        got++;
    }
    return (int)got;
}

int gv3_retrieve(const char *query, char *out, u32 cap) {
    u32 n = 0; char *rec = 0, *ctx = 0;
    if (!out || cap < 16) return 0;
    out[0] = 0;
    rec = (char *)gv_alloc(cap);
    ctx = (char *)gv_alloc(cap);
    if (!rec || !ctx) { gv_free(rec); gv_free(ctx); return 0; }
    if (gv3_undigest(query, rec, cap) && rec[0]) {
        if (!append_all(out, cap, &n, rec)) { gv_free(rec); gv_free(ctx); out[0] = 0; return 0; }
    }
    {
        u32 i; int wantp = 0, wanta = 0;
        for (i = 0; query && query[i]; i++) {
            char a = query[i], b = query[i + 1], c = query[i + 2], d = query[i + 3], e = query[i + 4], f = query[i + 5], g = query[i + 6];
            if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
            if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
            if (d >= 'A' && d <= 'Z') d = (char)(d + 32);
            if (e >= 'A' && e <= 'Z') e = (char)(e + 32);
            if (f >= 'A' && f <= 'Z') f = (char)(f + 32);
            if (g >= 'A' && g <= 'Z') g = (char)(g + 32);
            if (a == 'p' && b == 'e' && c == 'r' && d == 'c' && e == 'e' && f == 'n' && g == 't') wantp = 1;
            if (a == 'a' && b == 't' && c == 't' && d == 'e' && e == 'n' && f == 't') wanta = 1;
        }
        if (wantp) {
            if (gv3_undigest("percent", rec, cap) && rec[0]) {
                if (n && !append_all(out, cap, &n, "\n")) { gv_free(rec); gv_free(ctx); out[0] = 0; return 0; }
                if (!append_all(out, cap, &n, rec)) { gv_free(rec); gv_free(ctx); out[0] = 0; return 0; }
            }
        }
        if (wanta) {
            if (gv3_undigest("attention", rec, cap) && rec[0]) {
                if (n && !append_all(out, cap, &n, "\n")) { gv_free(rec); gv_free(ctx); out[0] = 0; return 0; }
                if (!append_all(out, cap, &n, rec)) { gv_free(rec); gv_free(ctx); out[0] = 0; return 0; }
            }
        }
        if (gv3_acquire_count()) {
            if (gv3_acquire_list(rec, cap) && rec[0]) {
                if (n && !append_all(out, cap, &n, "\n")) { gv_free(rec); gv_free(ctx); out[0] = 0; return 0; }
                if (!append_all(out, cap, &n, rec)) { gv_free(rec); gv_free(ctx); out[0] = 0; return 0; }
            }
        }
    }
    if (gv3_context_recall(query, ctx, cap) && ctx[0]) {
        if (n && !append_all(out, cap, &n, "\n")) { gv_free(rec); gv_free(ctx); out[0] = 0; return 0; }
        if (!append_all(out, cap, &n, ctx)) { gv_free(rec); gv_free(ctx); out[0] = 0; return 0; }
    }
    {
        int cf = recover_context_facts(query, out, cap, &n);
        if (cf < 0) { gv_free(rec); gv_free(ctx); out[0] = 0; return 0; }
    }
    gv_free(rec); gv_free(ctx);
    out[n] = 0;
    return n != 0;
}

int gv3_retrieve_ask(const char *query, char *answer, u32 acap, char *why, u32 wcap) {
    char *rec, *line, *c, *name = 0, *body = 0;
    const char *p = query; u32 k, recn, nlen;
    u64 bytes = gv3_intel_bytes();
    if (answer && acap) answer[0] = 0;
    if (why && wcap) why[0] = 0;
    if (gv3_context_ask(query, answer, acap, why, wcap)) return 1;
    {
        const char *qp = query; u32 qk; char qtok[48], qval[64]; u64 qpos = 0;
        while (qp && *qp) {
            while (*qp && !tokch(*qp)) qp++;
            if (!*qp) break;
            qk = 0;
            while (*qp && tokch(*qp) && qk + 1 < sizeof qtok) qtok[qk++] = lowc(*qp++);
            while (*qp && tokch(*qp)) qp++;
            qtok[qk] = 0;
            if (!qtok[0] || stopw(qtok)) continue;
            if (gv3_context_fact(qtok, qval, sizeof qval, &qpos) && qval[0]) {
                u32 i = 0;
                while (qval[i]) {
                    if (!answer || i + 1 >= acap) { if (answer && acap) answer[0] = 0; return 0; }
                    answer[i] = qval[i]; i++;
                }
                if (answer && acap) answer[i] = 0;
                return 1;
            }
        }
    }
    if (bytes > INTEL_BUDGET) {
        if (why && wcap) {
            const char *s = "reconstruction capacity or token limit was exceeded";
            u32 i = 0; while (s[i] && i + 1 < wcap) { why[i] = s[i]; i++; } why[i] = 0;
        }
        return 0;
    }
    recn = (u32)INTEL_BUDGET + 2u;
    rec = (char *)gv_alloc(recn);
    if (!rec) {
        if (why && wcap) {
            const char *s = "reconstruction capacity or token limit was exceeded";
            u32 i = 0; while (s[i] && i + 1 < wcap) { why[i] = s[i]; i++; } why[i] = 0;
        }
        return 0;
    }
    if (!gv3_undigest(query, rec, recn)) {
        gv_free(rec);
        if (why && wcap) {
            const char *s = "no retained intelligence matched the request";
            u32 i = 0; while (s[i] && i + 1 < wcap) { why[i] = s[i]; i++; } why[i] = 0;
        }
        return 0;
    }
    while (p && *p && !tokch(*p)) p++;
    while (p && *p) {
        while (*p && !tokch(*p)) p++;
        if (!*p) break;
        nlen = 0;
        while (p[nlen] && tokch(p[nlen])) nlen++;
        gv_free(name);
        name = (char *)gv_alloc((u64)nlen + 1);
        if (!name) { gv_free(rec); return 0; }
        k = 0;
        while (*p && tokch(*p)) name[k++] = lowc(*p++);
        name[k] = 0;
        if ((name[0] == 'w' && name[1] == 'h') || (name[0] == 'i' && name[1] == 's' && !name[2]) ||
            (name[0] == 't' && name[1] == 'h' && name[2] == 'e' && !name[3])) name[0] = 0;
    }
    c = rec;
    while ((line = gv_line(&c)) != 0) {
        if (gv_starts(line, "fact ") || gv_starts(line, "concept ")) {
            char **t = 0; u32 bi = 0, bl, tc = 1;
            const char *src = gv_starts(line, "fact ") ? line + 5 : line + 8;
            bl = slen(src);
            gv_free(body);
            body = (char *)gv_alloc((u64)bl + 1);
            if (!body) { gv_free(name); gv_free(rec); return 0; }
            while (src[bi]) { body[bi] = src[bi]; bi++; if (src[bi - 1] == ' ' || src[bi - 1] == '\t') tc++; }
            body[bi] = 0;
            t = (char **)gv_alloc((u64)tc * sizeof(char *));
            if (!t) { gv_free(body); gv_free(name); gv_free(rec); return 0; }
            {
                int sp = gv_split(body, t, (int)tc, "");
                if (sp >= 2 && name && name[0] && gv_ieq(t[0], name)) {
                    u32 i = 0;
                    while (t[1][i]) {
                        if (!answer || i + 1 >= acap) { gv_free(t); gv_free(body); gv_free(name); gv_free(rec); if (answer && acap) answer[0] = 0; return 0; }
                        answer[i] = t[1][i]; i++;
                    }
                    if (answer && acap) answer[i] = 0;
                    gv_free(t); gv_free(body); gv_free(name); gv_free(rec); return 1;
                }
            }
            gv_free(t);
        }
    }
    if (name && name[0] && gv3_context_fact(name, answer, acap, 0) && answer && answer[0]) {
        gv_free(body); gv_free(name); gv_free(rec); return 1;
    }
    gv_free(body); gv_free(name); gv_free(rec);
    if (why && wcap) {
        const char *s = "retrieved records did not settle a numeric answer";
        u32 i = 0; while (s[i] && i + 1 < wcap) { why[i] = s[i]; i++; } why[i] = 0;
    }
    return 0;
}
