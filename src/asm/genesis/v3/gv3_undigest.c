/* Anagenesis: reconstruct only the retained intelligence required by a query.
   Token and output scratch are heap/caller local. Store load uses TLS bind. */
#include "gv3_intel.h"

static char lowc(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static int tokch(char c) {
    c = lowc(c);
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
}
static u32 slen(const char *s) { u32 n = 0; if (!s) return 0; while (s[n]) n++; return n; }
static int has_tok(const char *line, const char *tok) {
    u32 i, j;
    if (!line || !tok || !tok[0]) return 0;
    for (i = 0; line[i]; i++) {
        for (j = 0; tok[j] && lowc(line[i + j]) == lowc(tok[j]); j++) {}
        if (!tok[j] && (i == 0 || !tokch(line[i - 1])) && !tokch(line[i + j])) return 1;
    }
    return 0;
}

static int emit(char *out, u32 cap, u32 *n, const char *s) {
    while (s && *s) {
        if (!out || !n || *n + 1 >= cap) return 0;
        out[(*n)++] = *s++;
    }
    if (!out || !n || *n + 1 >= cap) return 0;
    out[(*n)++] = '\n';
    if (out && cap) out[*n] = 0;
    return 1;
}

static void free_toks(char **toks, u32 nt) {
    u32 i;
    if (!toks) return;
    for (i = 0; i < nt; i++) gv_free(toks[i]);
    gv_free(toks);
}

static int count_toks(const char *q, u32 *n) {
    const char *p = q;
    *n = 0;
    while (p && *p) {
        while (*p && !tokch(*p)) p++;
        if (!*p) break;
        while (*p && tokch(*p)) p++;
        if (*n == 0xFFFFFFFFu) return 0;
        (*n)++;
    }
    return 1;
}

static int fill_toks(const char *q, char **tok, u32 cap, u32 *n) {
    const char *p = q; u32 k, len;
    *n = 0;
    while (p && *p) {
        while (*p && !tokch(*p)) p++;
        if (!*p) break;
        if (*n >= cap) return 0;
        len = 0;
        while (p[len] && tokch(p[len])) len++;
        tok[*n] = (char *)gv_alloc((u64)len + 1);
        if (!tok[*n]) return 0;
        k = 0;
        while (*p && tokch(*p)) tok[*n][k++] = lowc(*p++);
        tok[*n][k] = 0;
        (*n)++;
        if (!k) { gv_free(tok[*n - 1]); tok[*n - 1] = 0; return 0; }
    }
    return 1;
}

static int split_bar(char *s, char ***out, u32 *n) {
    u32 c = 1, i = 0; char **t; char *p;
    if (!s || !out || !n) return 0;
    p = s;
    while (*p) { if (*p == '|') c++; p++; }
    t = (char **)gv_alloc((u64)c * sizeof(char *));
    if (!t) return 0;
    p = s;
    t[i++] = p;
    while (*p) {
        if (*p == '|') { *p++ = 0; t[i++] = p; }
        else p++;
    }
    *out = t; *n = i;
    return 1;
}

/* 1 decoded, 0 miss, -1 capacity. */
static int decode_gd1(const char *line, char **toks, u32 nt, char *out, u32 cap, u32 *n, u32 *emitted) {
    char *buf, **t = 0; u32 i, k, tn = 0, hit = nt == 0, ln;
    if (!gv_starts(line, "GD1|")) return 0;
    ln = slen(line);
    buf = (char *)gv_alloc((u64)ln + 1);
    if (!buf) return -1;
    for (k = 0; k < ln; k++) buf[k] = line[k];
    buf[ln] = 0;
    if (!split_bar(buf, &t, &tn) || tn < 8) { gv_free(t); gv_free(buf); return 0; }
    for (i = 0; i < nt; i++) {
        if (has_tok(t[1], toks[i]) || has_tok(t[2], toks[i]) || has_tok(t[3], toks[i]) ||
            has_tok("architecture", toks[i]) || has_tok("family", toks[i]) || has_tok("layers", toks[i]) ||
            has_tok("heads", toks[i]) || has_tok("embedding", toks[i]) || has_tok("context", toks[i]) ||
            has_tok("vocab", toks[i]) || has_tok("tensors", toks[i]) || has_tok("model", toks[i])) hit = 1;
    }
    if (!hit && nt) { gv_free(t); gv_free(buf); return 0; }
    {
        const char *keys[5]; const char *vals[5]; u32 s, recn;
        char *rec;
        keys[0] = "concept model "; vals[0] = t[1];
        keys[1] = "concept architecture "; vals[1] = t[2];
        keys[2] = "concept family "; vals[2] = t[3];
        keys[3] = "concept layers "; vals[3] = t[6];
        keys[4] = "concept heads "; vals[4] = t[7];
        for (s = 0; s < 5; s++) {
            recn = slen(keys[s]) + slen(vals[s]);
            rec = (char *)gv_alloc((u64)recn + 1);
            if (!rec) { gv_free(t); gv_free(buf); return -1; }
            k = 0;
            {
                const char *p = keys[s];
                while (*p) rec[k++] = *p++;
                p = vals[s];
                while (*p) rec[k++] = *p++;
                rec[k] = 0;
            }
            if (!emit(out, cap, n, rec)) { gv_free(rec); gv_free(t); gv_free(buf); return -1; }
            gv_free(rec);
            (*emitted)++;
        }
    }
    gv_free(t); gv_free(buf);
    return 1;
}

int gv3_undigest(const char *query, char *out, u32 cap) {
    u32 n = 0, got = 0, emitted = 0, nt = 0; char *text, *line, *c;
    char **toks = 0;
    if (!out || cap < 16) return 0;
    out[0] = 0;
    if (!count_toks(query, &nt)) return 0;
    if (nt) {
        toks = (char **)gv_alloc((u64)nt * sizeof(char *));
        if (!toks) return 0;
        {
            u32 z; for (z = 0; z < nt; z++) toks[z] = 0;
        }
        if (!fill_toks(query, toks, nt, &nt)) { free_toks(toks, nt); return 0; }
    }
    text = gv3_intel_load(&got);
    if (!text) { free_toks(toks, nt); return 0; }
    c = text;
    {
        char *rec_line[96];
        u32 rec_n = 0;
        int in_rec = 0;
        const char *rec_head = 0;
        while ((line = gv_line(&c)) != 0) {
            u32 i, r, hit = nt == 0;
            int rec_all = nt == 0;
            if (gv_starts(line, "GD1|") && !in_rec) {
                int gd = decode_gd1(line, toks, nt, out, cap, &n, &emitted);
                if (gd < 0) { gv_free(text); free_toks(toks, nt); out[0] = 0; return 0; }
                continue;
            }
            if (gv_starts(line, "REC ")) {
                in_rec = 1;
                rec_n = 0;
                rec_head = line;
                continue;
            }
            if (in_rec && !gv_eq(line, "ENDREC")) {
                if (rec_n < 96) rec_line[rec_n++] = line;
                continue;
            }
            if (in_rec && gv_eq(line, "ENDREC")) {
                rec_all = nt == 0;
                if (rec_head) {
                    for (i = 0; i < nt; i++) if (has_tok(rec_head, toks[i])) rec_all = 1;
                }
                for (r = 0; r < rec_n; r++) {
                    for (i = 0; i < nt; i++) if (has_tok(rec_line[r], toks[i])) rec_all = 1;
                }
                for (r = 0; r < rec_n; r++) {
                    const char *cur = rec_line[r];
                    hit = rec_all;
                    if (gv_starts(cur, "source ") || gv_eq(cur, "source")) {
                        if (!hit) continue;
                    } else if (!(gv_starts(cur, "fact ") || gv_starts(cur, "rule ") || gv_starts(cur, "procedure ") ||
                                 gv_starts(cur, "concept ") || gv_starts(cur, "exception ") || gv_starts(cur, "unresolved ") ||
                                 gv_starts(cur, "native_only ") || gv_starts(cur, "reconstructed ") ||
                                 gv_starts(cur, "digested_"))) {
                        continue;
                    } else if (!hit) {
                        for (i = 0; i < nt; i++) if (has_tok(cur, toks[i])) hit = 1;
                    }
                    if (!hit) continue;
                    if (!emit(out, cap, &n, cur)) { gv_free(text); free_toks(toks, nt); out[0] = 0; return 0; }
                    emitted++;
                }
                in_rec = 0;
                rec_n = 0;
                rec_head = 0;
                continue;
            }
            if (gv_starts(line, "source ") || gv_eq(line, "source") ||
                gv_starts(line, "fact ") || gv_starts(line, "rule ") || gv_starts(line, "procedure ") ||
                gv_starts(line, "concept ") || gv_starts(line, "exception ") || gv_starts(line, "unresolved ") ||
                gv_starts(line, "native_only ") || gv_starts(line, "reconstructed ") ||
                gv_starts(line, "digested_")) {
                for (i = 0; i < nt; i++) if (has_tok(line, toks[i])) hit = 1;
                if (!hit) continue;
                if (!emit(out, cap, &n, line)) { gv_free(text); free_toks(toks, nt); out[0] = 0; return 0; }
                emitted++;
            }
        }
    }
    gv_free(text);
    free_toks(toks, nt);
    out[n] = 0;
    return emitted != 0;
}
