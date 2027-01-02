/* Bounded native language engine for Genesis.
   This module interprets, compares, disambiguates, tracks dialogue, reads a
   stored document, extracts facts, summarizes, translates from learned pairs,
   generates original sentences and answers only from supplied context. It does
   not call another model. Unknown requests abstain. Kernel32 only. */
#include "gv3.h"
#include "gv3_sem.h"
#include "gv3_lang_senses.h"

int gv3_compose_eval(const char *expr, i64 *out);
#ifdef _WIN32
void *memcpy(void *d, const void *s, unsigned long long n);
void *memset(void *d, int c, unsigned long long n);
#define GL_STORE_PATH MAX_PATH
#else
#include <string.h>
#define GL_STORE_PATH 260 /* same bounded store-path storage as Windows */
#endif

#define WMAX 32
#define TOKMAX 96
#define SYNMAX 128
#define INTMAX 64
#define SENSEMAX 48
#define CUEMAX 8
#define PAIRMAX 192
#define FACTMAX 192
#define TURNMAX 32
#define DOCMAX 24000
#define SURF 96

typedef GlSyn Syn;
typedef struct { char name[WMAX], text[SURF]; } Intent;
typedef GlSense Sense;
typedef struct { char lang[WMAX], src[SURF], dst[SURF]; } Pair;
typedef struct { char s[WMAX], r[WMAX], o[WMAX]; } Fact;
typedef struct { char text[SURF]; Fact f; int have; } Turn;

static struct {
    Syn syn[SYNMAX]; u32 nsyn;
    Intent in[INTMAX]; u32 nin;
    Sense se[SENSEMAX]; u32 nse;
    Pair pr[PAIRMAX]; u32 npr;
    Fact fa[FACTMAX]; u32 nfa;
    Turn tu[TURNMAX]; u32 ntu;
    GlFocus sense_focus;
    char focus[WMAX], doc[DOCMAX];
    u32 docn;
} L;

static char req[1 << 16];
static wchar_t g_store[GL_STORE_PATH], g_tmp[GL_STORE_PATH];
static char tokA[TOKMAX][WMAX], tokB[TOKMAX][WMAX];
static Fact savedFacts[FACTMAX];
typedef struct { char *b; u32 n, cap; int over; } Buf;
static Buf out;

static void bn(Buf *o, const char *s, u32 n) {
    if (o->n + n + 1 > o->cap) { o->over = 1; return; }
    memcpy(o->b + o->n, s, n); o->n += n; o->b[o->n] = 0;
}
static void bs(Buf *o, const char *s) { bn(o, s, gv_len(s)); }
static void bu(Buf *o, u64 v) {
    char t[24]; int i = 24;
    do { t[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    bn(o, t + i, (u32)(24 - i));
}
static void ks(const char *k, const char *v) { bs(&out, k); bs(&out, " "); bs(&out, v); bs(&out, "\n"); }
static void kn(const char *k, u64 v) { bs(&out, k); bs(&out, " "); bu(&out, v); bs(&out, "\n"); }
static int refuse(int code, const char *why) { out.n = 0; out.b[0] = 0; ks("error", why); return code; }
static int abstain(const char *why) { ks("decision", "abstain"); ks("reason", why); ks("engine", "genesis-native"); ks("model", "none"); return 0; }
static int accept(void) { ks("decision", "accept"); ks("engine", "genesis-native"); ks("model", "none"); return 0; }

static int low(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }
static int alnum(int c) { c = low(c); return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); }
static int cpy(char *d, const char *s, u32 cap) {
    u32 n = gv_len(s);
    if (n >= cap) return 0;
    memcpy(d, s, n + 1);
    return 1;
}
static void lowercpy(char *d, const char *s, u32 cap) {
    u32 i;
    for (i = 0; s[i] && i + 1 < cap; i++) d[i] = (char)low((u8)s[i]);
    d[i] = 0;
}

static int tokenize(const char *s, char tok[][WMAX], int max) {
    int n = 0;
    while (*s) {
        u32 i = 0;
        while (*s && !alnum((u8)*s)) s++;
        if (!*s) break;
        if (n == max) return -1;
        while (*s && alnum((u8)*s) && i + 1 < WMAX) tok[n][i++] = (char)low((u8)*s++);
        tok[n][i] = 0;
        while (*s && alnum((u8)*s)) s++;
        n++;
    }
    return n;
}

static int isstop(const char *w) {
    static const char *const s[] = {
        "a", "an", "the", "this", "that", "these", "those", "please", "could", "would",
        "can", "you", "i", "we", "me", "my", "our", "to", "of", "in", "on", "for", "from",
        "with", "and", "or", "is", "are", "was", "were", "be", "been", "do", "does", "did",
        "it", "its", "he", "she", "they", "them", "his", "her", "their", "following",
        "here", "there", "just", "now", "then", "than", "as", "by", "at", "into", "about"
    };
    u32 i;
    for (i = 0; i < sizeof s / sizeof s[0]; i++) if (gv_eq(w, s[i])) return 1;
    return 0;
}
static int isdet(const char *w) { return gv_eq(w, "a") || gv_eq(w, "an") || gv_eq(w, "the") || gv_eq(w, "this") || gv_eq(w, "that"); }

static void canon(char *w) {
    u32 i, hop;
    char a[WMAX], b[WMAX];
    lowercpy(w, w, WMAX);
    for (hop = 0; hop < 8; hop++) {
        int hit = 0;
        for (i = 0; i < L.nsyn; i++) {
            lowercpy(a, L.syn[i].a, WMAX); lowercpy(b, L.syn[i].b, WMAX);
            if (gv_eq(w, a) || gv_eq(w, b)) {
                const char *keep = a, *drop = b;
                u32 j;
                for (j = 0; keep[j] && drop[j] && keep[j] == drop[j]; j++) {}
                if ((u8)drop[j] && (!(u8)keep[j] || (u8)drop[j] < (u8)keep[j])) { keep = b; }
                if (!gv_eq(w, keep)) { cpy(w, keep, WMAX); hit = 1; }
                break;
            }
        }
        if (!hit) break;
    }
}

static int has_tok(char tok[][WMAX], int n, const char *w) {
    int i; char c[WMAX], t[WMAX];
    lowercpy(c, w, WMAX); canon(c);
    for (i = 0; i < n; i++) { cpy(t, tok[i], WMAX); canon(t); if (gv_eq(t, c)) return 1; }
    return 0;
}

static u32 overlap(char a[][WMAX], int na, char b[][WMAX], int nb) {
    int i, j; u32 s = 0; char x[WMAX], y[WMAX];
    for (i = 0; i < na; i++) {
        if (isstop(a[i])) continue;
        cpy(x, a[i], WMAX); canon(x);
        for (j = 0; j < nb; j++) {
            if (isstop(b[j])) continue;
            cpy(y, b[j], WMAX); canon(y);
            if (gv_eq(x, y)) { s++; break; }
        }
    }
    return s;
}

static int add_fact(const char *s, const char *r, const char *o) {
    u32 i; char cs[WMAX], cr[WMAX], co[WMAX];
    lowercpy(cs, s, WMAX); lowercpy(cr, r, WMAX); lowercpy(co, o, WMAX);
    canon(cs); canon(cr); canon(co);
    for (i = 0; i < L.nfa; i++) if (gv_eq(L.fa[i].s, cs) && gv_eq(L.fa[i].r, cr) && gv_eq(L.fa[i].o, co)) return 1;
    if (L.nfa == FACTMAX) return 0;
    cpy(L.fa[L.nfa].s, cs, WMAX); cpy(L.fa[L.nfa].r, cr, WMAX); cpy(L.fa[L.nfa].o, co, WMAX);
    L.nfa++;
    return 1;
}

static int parse_svo(char tok[][WMAX], int n, Fact *f) {
    int i = 0, j;
    char sub[WMAX], verb[WMAX], obj[WMAX];
    memset(f, 0, sizeof *f);
    if (n >= 6 && gv_eq(tok[0], "the") && gv_eq(tok[1], "owner") && gv_eq(tok[2], "of")) {
        i = 3; if (i < n && isdet(tok[i])) i++;
        if (i + 3 >= n) return 0;
        cpy(obj, tok[i], WMAX);
        i++;
        if (i < n && (gv_eq(tok[i], "lives") || gv_eq(tok[i], "live"))) i++;
        if (i < n && gv_eq(tok[i], "in")) i++;
        if (i >= n) return 0;
        {
            char own[WMAX];
            own[0] = 'o'; own[1] = ':'; own[2] = 0;
            if (gv_len(obj) + 2 >= WMAX) return 0;
            memcpy(own + 2, obj, gv_len(obj) + 1);
            return cpy(f->s, own, WMAX) && cpy(f->r, "lives", WMAX) && cpy(f->o, tok[n - 1], WMAX);
        }
    }
    while (i < n && (isdet(tok[i]) || isstop(tok[i])) && !gv_eq(tok[i], "who") && !gv_eq(tok[i], "what") && !gv_eq(tok[i], "where")) i++;
    if (i >= n) return 0;
    cpy(sub, tok[i++], WMAX);
    while (i < n && isstop(tok[i]) && !gv_eq(tok[i], "is")) i++;
    if (i >= n) return 0;
    cpy(verb, tok[i++], WMAX);
    if (gv_eq(verb, "live")) cpy(verb, "lives", WMAX);
    if (gv_eq(verb, "write") || gv_eq(verb, "writes")) cpy(verb, "wrote", WMAX);
    if (gv_eq(verb, "own")) cpy(verb, "owns", WMAX);
    if (i < n && gv_eq(tok[i], "in")) i++;
    while (i < n && isdet(tok[i])) i++;
    if (i >= n) {
        if (gv_eq(verb, "is") || gv_eq(verb, "are")) return 0;
        cpy(obj, sub, WMAX);
    } else {
        j = n - 1;
        while (j > i && isstop(tok[j])) j--;
        cpy(obj, tok[j], WMAX);
    }
    return cpy(f->s, sub, WMAX) && cpy(f->r, verb, WMAX) && cpy(f->o, obj, WMAX);
}

static void ingest_text(const char *text, int persist) {
    const char *s = text;
    char sent[SURF];
    while (*s) {
        u32 n = 0; int k; Fact f;
        while (*s && (*s == ' ' || *s == '\n' || *s == '\r' || *s == '\t')) s++;
        if (!*s) break;
        while (*s && *s != '.' && *s != '!' && *s != '?' && n + 1 < SURF) sent[n++] = *s++;
        sent[n] = 0;
        if (*s) s++;
        k = tokenize(sent, tokA, TOKMAX);
        if (k > 0 && parse_svo(tokA, k, &f)) {
            add_fact(f.s, f.r, f.o);
            if (persist && L.ntu < TURNMAX) {
                cpy(L.tu[L.ntu].text, sent, SURF);
                L.tu[L.ntu].f = f; L.tu[L.ntu].have = 1; L.ntu++;
                cpy(L.focus, f.s, WMAX); canon(L.focus);
            }
        }
    }
}

static const char *find_rel(const char *s, const char *r) {
    u32 i; char cs[WMAX], cr[WMAX]; const char *hit = 0;
    lowercpy(cs, s, WMAX); lowercpy(cr, r, WMAX); canon(cs); canon(cr);
    for (i = 0; i < L.nfa; i++) if (gv_eq(L.fa[i].s, cs) && gv_eq(L.fa[i].r, cr)) {
        if (hit && !gv_eq(hit, L.fa[i].o)) return 0;
        hit = L.fa[i].o;
    }
    return hit;
}
static const char *find_inv(const char *r, const char *o) {
    u32 i; char cr[WMAX], co[WMAX]; const char *hit = 0;
    lowercpy(cr, r, WMAX); lowercpy(co, o, WMAX); canon(cr); canon(co);
    for (i = 0; i < L.nfa; i++) if (gv_eq(L.fa[i].r, cr) && gv_eq(L.fa[i].o, co)) {
        if (hit && !gv_eq(hit, L.fa[i].s)) return 0;
        hit = L.fa[i].s;
    }
    return hit;
}
static const char *find_inv_any(char tok[][WMAX], int n, const char *o) {
    u32 i, j; char co[WMAX]; const char *hit = 0; int relhit = 0;
    lowercpy(co, o, WMAX); canon(co);
    for (j = 0; j < (u32)n; j++) {
        for (i = 0; i < L.nfa; i++) if (gv_eq(tok[j], L.fa[i].r) || gv_ieq(tok[j], L.fa[i].r)) relhit = 1;
    }
    for (i = 0; i < L.nfa; i++) {
        if (!gv_eq(L.fa[i].o, co)) continue;
        if (relhit) {
            int mentioned = 0;
            for (j = 0; j < (u32)n; j++) if (gv_eq(tok[j], L.fa[i].r) || gv_ieq(tok[j], L.fa[i].r)) mentioned = 1;
            if (!mentioned) continue;
        }
        if (hit && !gv_eq(hit, L.fa[i].s)) return 0;
        hit = L.fa[i].s;
    }
    return hit;
}
static const char *find_rel_any(const char *s) {
    u32 i; char cs[WMAX]; const char *hit = 0;
    lowercpy(cs, s, WMAX); canon(cs);
    for (i = 0; i < L.nfa; i++) if (gv_eq(L.fa[i].s, cs) && !gv_eq(L.fa[i].r, "is") && !gv_eq(L.fa[i].r, "isa")) {
        if (hit && !gv_eq(hit, L.fa[i].o)) return 0;
        hit = L.fa[i].o;
    }
    return hit;
}

static int resolve(char *w) {
    if (gv_eq(w, "it") || gv_eq(w, "this") || gv_eq(w, "that")) {
        u32 i;
        for (i = L.ntu; i; i--) if (L.tu[i - 1].have) { cpy(w, L.tu[i - 1].f.o, WMAX); return 1; }
        return 0;
    }
    if (gv_eq(w, "he") || gv_eq(w, "she") || gv_eq(w, "they") || gv_eq(w, "them")) {
        if (!L.focus[0]) return 0;
        cpy(w, L.focus, WMAX); return 1;
    }
    return 1;
}

static int qskip(const char *w) {
    return isstop(w) || gv_eq(w, "who") || gv_eq(w, "what") || gv_eq(w, "where") || gv_eq(w, "write") ||
           gv_eq(w, "wrote") || gv_eq(w, "live") || gv_eq(w, "lives") || gv_eq(w, "own") || gv_eq(w, "owns");
}

static int answer_q(char tok[][WMAX], int n, char *ans, u32 cap) {
    char sub[WMAX], obj[WMAX], own[WMAX];
    const char *hit;
    int i;
    ans[0] = 0;
    if (n < 2) return 0;
    for (i = 0; i < n; i++) resolve(tok[i]);
    if (gv_eq(tok[0], "who")) {
        obj[0] = 0;
        for (i = n - 1; i > 0; i--) if (!qskip(tok[i])) { cpy(obj, tok[i], WMAX); break; }
        if (!obj[0]) return 0;
        canon(obj);
        if (has_tok(tok, n, "wrote") || has_tok(tok, n, "write")) hit = find_inv("wrote", obj);
        else if (has_tok(tok, n, "owns") || has_tok(tok, n, "own")) hit = find_inv("owns", obj);
        else if (has_tok(tok, n, "chased") || has_tok(tok, n, "chase")) hit = find_inv("chased", obj);
        else hit = find_inv_any(tok, n, obj);
        if (!hit) return 0;
        return cpy(ans, hit, cap);
    }
    if (gv_eq(tok[0], "what")) {
        for (i = 1; i < n; i++) if (!qskip(tok[i])) {
            cpy(sub, tok[i], WMAX); canon(sub);
            hit = find_rel(sub, "wrote");
            if (hit) return cpy(ans, hit, cap);
            hit = find_rel_any(sub);
            if (hit) return cpy(ans, hit, cap);
        }
        return 0;
    }
    if (gv_eq(tok[0], "where")) {
        for (i = 1; i < n; i++) if (!qskip(tok[i])) {
            cpy(sub, tok[i], WMAX); canon(sub);
            hit = find_rel(sub, "lives");
            if (hit) return cpy(ans, hit, cap);
            hit = find_rel(sub, "owns");
            if (hit) {
                own[0] = 'o'; own[1] = ':'; own[2] = 0;
                if (gv_len(hit) + 2 < WMAX) {
                    memcpy(own + 2, hit, gv_len(hit) + 1);
                    hit = find_rel(own, "lives");
                    if (hit) return cpy(ans, hit, cap);
                }
            }
        }
        return 0;
    }
    return 0;
}

static int save_store(void) {
    static char buf[1 << 16];
    Buf b; u32 i, j;
    b.b = buf; b.n = 0; b.cap = sizeof buf; b.over = 0; buf[0] = 0;
    bs(&b, "GV3LANG 1\n");
    for (i = 0; i < L.nsyn; i++) { bs(&b, "syn "); bs(&b, L.syn[i].a); bs(&b, " "); bs(&b, L.syn[i].b); bs(&b, "\n"); }
    for (i = 0; i < L.nin; i++) { bs(&b, "intent "); bs(&b, L.in[i].name); bs(&b, " "); bs(&b, L.in[i].text); bs(&b, "\n"); }
    for (i = 0; i < L.nse; i++) {
        bs(&b, "sense "); bs(&b, L.se[i].word); bs(&b, " "); bs(&b, L.se[i].sense);
        for (j = 0; j < L.se[i].ncue; j++) { bs(&b, " "); bs(&b, L.se[i].cue[j]); }
        bs(&b, "\n");
    }
    for (i = 0; i < L.npr; i++) { bs(&b, "pair "); bs(&b, L.pr[i].lang); bs(&b, " "); bs(&b, L.pr[i].src); bs(&b, " | "); bs(&b, L.pr[i].dst); bs(&b, "\n"); }
    for (i = 0; i < L.nfa; i++) { bs(&b, "fact "); bs(&b, L.fa[i].s); bs(&b, " "); bs(&b, L.fa[i].r); bs(&b, " "); bs(&b, L.fa[i].o); bs(&b, "\n"); }
    for (i = 0; i < L.ntu; i++) { bs(&b, "turn "); bs(&b, L.tu[i].text); bs(&b, "\n"); }
    if (L.focus[0]) { bs(&b, "focus "); bs(&b, L.focus); bs(&b, "\n"); }
    if (L.sense_focus.subject[0]) {
        bs(&b,"sensefocus "); bs(&b,L.sense_focus.subject);
        if (L.sense_focus.label[0]) { bs(&b," "); bs(&b,L.sense_focus.label); }
        bs(&b,"\n");
    }
    bs(&b, "doc "); bu(&b, L.docn); bs(&b, "\n");
    if (L.docn) bn(&b, L.doc, L.docn);
    if (b.over) return 0;
    if (!g_tmp[0]) {
        u32 n = 0; while (g_store[n] && n + 5 < GL_STORE_PATH) { g_tmp[n] = g_store[n]; n++; }
        g_tmp[n++] = L'.'; g_tmp[n++] = L't'; g_tmp[n++] = L'm'; g_tmp[n++] = L'p'; g_tmp[n] = 0;
    }
    return gv_replace(g_store, g_tmp, buf, b.n);
}

static void load_store(void) {
    char *text, *c, *line; u32 n = 0, docn, i;
    memset(&L, 0, sizeof L);
    text = gv_read(g_store, 1 << 16, &n);
    if (!text) return;
    if (n < (1 << 16)) text[n] = 0;
    c = text;
    while ((line = gv_line(&c)) != 0) {
        char *t[16]; int k;
        if (gv_starts(line, "doc ")) {
            if (!gv_u32(line + 4, &docn) || docn >= DOCMAX) break;
            if ((u32)(c - text) + docn > n) break;
            memcpy(L.doc, c, docn); L.doc[docn] = 0; L.docn = docn;
            break;
        }
        k = gv_split(line, t, 16, "");
        if (k < 1) continue;
        if (gv_eq(t[0], "syn") && k == 3 && L.nsyn < SYNMAX) { cpy(L.syn[L.nsyn].a, t[1], WMAX); cpy(L.syn[L.nsyn].b, t[2], WMAX); L.nsyn++; }
        else if (gv_eq(t[0], "intent") && k >= 3 && L.nin < INTMAX) {
            u32 o = 0; int p;
            cpy(L.in[L.nin].name, t[1], WMAX);
            for (p = 2; p < k; p++) {
                u32 m = gv_len(t[p]);
                if (o && o + 1 < SURF) L.in[L.nin].text[o++] = ' ';
                if (o + m >= SURF) break;
                memcpy(L.in[L.nin].text + o, t[p], m); o += m;
            }
            L.in[L.nin].text[o] = 0; L.nin++;
        } else if (gv_eq(t[0], "sense") && k >= 4 && L.nse < SENSEMAX) {
            cpy(L.se[L.nse].word, t[1], WMAX); cpy(L.se[L.nse].sense, t[2], WMAX);
            for (i = 3; i < (u32)k && L.se[L.nse].ncue < CUEMAX; i++) cpy(L.se[L.nse].cue[L.se[L.nse].ncue++], t[i], WMAX);
            L.nse++;
        } else if (gv_eq(t[0], "pair") && k >= 5 && L.npr < PAIRMAX) {
            int bar = -1, p; u32 o = 0;
            cpy(L.pr[L.npr].lang, t[1], WMAX);
            for (p = 2; p < k; p++) if (gv_eq(t[p], "|")) { bar = p; break; }
            if (bar < 3) continue;
            for (p = 2; p < bar; p++) {
                u32 m = gv_len(t[p]);
                if (o && o + 1 < SURF) L.pr[L.npr].src[o++] = ' ';
                if (o + m >= SURF) break;
                memcpy(L.pr[L.npr].src + o, t[p], m); o += m;
            }
            L.pr[L.npr].src[o] = 0; o = 0;
            for (p = bar + 1; p < k; p++) {
                u32 m = gv_len(t[p]);
                if (o && o + 1 < SURF) L.pr[L.npr].dst[o++] = ' ';
                if (o + m >= SURF) break;
                memcpy(L.pr[L.npr].dst + o, t[p], m); o += m;
            }
            L.pr[L.npr].dst[o] = 0; L.npr++;
        } else if (gv_eq(t[0], "fact") && k == 4 && L.nfa < FACTMAX) {
            cpy(L.fa[L.nfa].s, t[1], WMAX); cpy(L.fa[L.nfa].r, t[2], WMAX); cpy(L.fa[L.nfa].o, t[3], WMAX); L.nfa++;
        } else if (gv_eq(t[0], "turn") && k >= 2 && L.ntu < TURNMAX) {
            u32 o = 0; int p; int nt;
            for (p = 1; p < k; p++) {
                u32 m = gv_len(t[p]);
                if (o && o + 1 < SURF) L.tu[L.ntu].text[o++] = ' ';
                if (o + m >= SURF) break;
                memcpy(L.tu[L.ntu].text + o, t[p], m); o += m;
            }
            L.tu[L.ntu].text[o] = 0;
            nt = tokenize(L.tu[L.ntu].text, tokA, TOKMAX);
            L.tu[L.ntu].have = nt > 0 && parse_svo(tokA, nt, &L.tu[L.ntu].f);
            L.ntu++;
        } else if (gv_eq(t[0], "focus") && k == 2) cpy(L.focus, t[1], WMAX);
        else if (gv_eq(t[0],"sensefocus") && (k==2 || k==3))
            gl_focus_restore(&L.sense_focus,L.se,L.nse,t[1],k==3?t[2]:"");
    }
    gv_free(text);
}

static int interpret(const char *text) {
    int n, m, i, best = -1; u32 bests = 0, second = 0;
    n = tokenize(text, tokA, TOKMAX);
    if (n < 1) return abstain("the request has no words");
    if (gv_len(text) > 4000) return abstain("the request is longer than Genesis can interpret");
    for (i = 0; i < (int)L.nin; i++) {
        u32 s;
        m = tokenize(L.in[i].text, tokB, TOKMAX);
        if (m < 1) continue;
        s = overlap(tokA, n, tokB, m);
        if (has_tok(tokA, n, L.in[i].name)) s += 2;
        if (s > bests) { second = bests; bests = s; best = i; }
        else if (s > second) second = s;
    }
    if (best < 0 || bests < 2 || bests == second) return abstain("Genesis cannot interpret this request");
    ks("intent", L.in[best].name);
    kn("score", bests);
    return accept();
}

static int compare_cmd(const char *a, const char *b) {
    Fact fa, fb; int na, nb;
    na = tokenize(a, tokA, TOKMAX); nb = tokenize(b, tokB, TOKMAX);
    if (na < 2 || nb < 2 || !parse_svo(tokA, na, &fa) || !parse_svo(tokB, nb, &fb)) return abstain("Genesis cannot parse one of the sentences");
    canon(fa.s); canon(fa.r); canon(fa.o); canon(fb.s); canon(fb.r); canon(fb.o);
    ks("left_subject", fa.s); ks("left_verb", fa.r); ks("left_object", fa.o);
    ks("right_subject", fb.s); ks("right_verb", fb.r); ks("right_object", fb.o);
    if (gv_eq(fa.s, fb.s) && gv_eq(fa.r, fb.r) && gv_eq(fa.o, fb.o)) ks("equivalent", "1");
    else ks("equivalent", "0");
    return accept();
}

static int disambiguate(const char *text,int *dirty) {
    GlResult result;
    int status=gl_select(L.syn,L.nsyn,L.se,L.nse,text,&L.sense_focus,&result);
    if (result.changed) *dirty=1;
    if (status==GL_INVALID) return abstain("the sentence exceeds bounded lexical capacity");
    if (status==GL_UNKNOWN) return abstain("no learned sense matches this sentence");
    if (status!=GL_MATCH) return abstain("the word sense is still ambiguous");
    ks("word",L.se[result.index].word); ks("sense",L.se[result.index].sense);
    kn("cues",result.cues);
    return accept();
}

static int say_cmd(const char *text) {
    int n; Fact f;
    n = tokenize(text, tokA, TOKMAX);
    if (n < 1) return abstain("the utterance has no words");
    if (!parse_svo(tokA, n, &f)) return abstain("Genesis cannot parse this utterance");
    add_fact(f.s, f.r, f.o);
    if (L.ntu < TURNMAX) {
        cpy(L.tu[L.ntu].text, text, SURF);
        L.tu[L.ntu].f = f; L.tu[L.ntu].have = 1; L.ntu++;
    }
    cpy(L.focus, f.s, WMAX); canon(L.focus);
    ks("subject", L.focus); ks("verb", f.r); ks("object", f.o);
    return accept();
}

static int rewrite_ops(const char *in, char *out, u32 cap) {
    u32 i = 0, o = 0;
    while (in[i] && o + 1 < cap) {
        if ((i == 0 || !alnum((u8)in[i - 1])) ) {
            if ((in[i] == 'p' || in[i] == 'P') && (in[i + 1] == 'l' || in[i + 1] == 'L') &&
                (in[i + 2] == 'u' || in[i + 2] == 'U') && (in[i + 3] == 's' || in[i + 3] == 'S') &&
                !alnum((u8)in[i + 4])) { out[o++] = '+'; i += 4; continue; }
            if ((in[i] == 'm' || in[i] == 'M') && (in[i + 1] == 'i' || in[i + 1] == 'I') &&
                (in[i + 2] == 'n' || in[i + 2] == 'N') && (in[i + 3] == 'u' || in[i + 3] == 'U') &&
                (in[i + 4] == 's' || in[i + 4] == 'S') && !alnum((u8)in[i + 5])) { out[o++] = '-'; i += 5; continue; }
            if ((in[i] == 't' || in[i] == 'T') && (in[i + 1] == 'i' || in[i + 1] == 'I') &&
                (in[i + 2] == 'm' || in[i + 2] == 'M') && (in[i + 3] == 'e' || in[i + 3] == 'E') &&
                (in[i + 4] == 's' || in[i + 4] == 'S') && !alnum((u8)in[i + 5])) { out[o++] = '*'; i += 5; continue; }
        }
        out[o++] = in[i++];
    }
    if (in[i]) return 0;
    out[o] = 0;
    return 1;
}

static int ask_cmd(const char *text) {
    char ans[WMAX], expr[512]; int n; i64 v = 0;
    n = tokenize(text, tokA, TOKMAX);
    if (n < 1) return abstain("the question has no words");
    if (rewrite_ops(text, expr, SURF) && gv3_compose_eval(expr, &v) == SEM_OK) {
        u32 k = 0; u64 x; char t[24]; int p = 24;
        if (v < 0) { ans[k++] = '-'; x = (u64)(-v); } else x = (u64)v;
        if (!x) t[--p] = '0';
        while (x) { t[--p] = (char)('0' + x % 10); x /= 10; }
        while (p < 24 && k + 1 < WMAX) ans[k++] = t[p++];
        ans[k] = 0;
        ks("answer", ans); ks("solver", "recursive-integer");
        return accept();
    }
    if (!answer_q(tokA, n, ans, WMAX) || !ans[0]) return abstain("the answer is not in the current context");
    ks("answer", ans);
    return accept();
}

static int ground_cmd(char *body) {
    char *q = gv_line(&body); char ans[WMAX]; int n;
    u32 nsaved = L.nfa, i;
    if (!q || !body) return refuse(GV3_ARGS, "ground needs a question and a context");
    for (i = 0; i < L.nfa; i++) savedFacts[i] = L.fa[i];
    L.nfa = 0;
    ingest_text(body, 0);
    n = tokenize(q, tokA, TOKMAX);
    if (n < 1 || !answer_q(tokA, n, ans, WMAX) || !ans[0]) {
        L.nfa = nsaved; for (i = 0; i < nsaved; i++) L.fa[i] = savedFacts[i];
        return abstain("the answer is not in the supplied context");
    }
    ks("answer", ans); kn("context_facts", L.nfa);
    L.nfa = nsaved; for (i = 0; i < nsaved; i++) L.fa[i] = savedFacts[i];
    return accept();
}

static int learn_cmd(const char *text) {
    u32 n = gv_len(text);
    if (!n) return refuse(GV3_ARGS, "empty document");
    if (n >= DOCMAX) return refuse(GV3_CAPACITY, "document too large");
    memcpy(L.doc, text, n + 1); L.docn = n;
    ingest_text(text, 1);
    kn("bytes", n); kn("facts", L.nfa);
    return accept();
}

static int extract_cmd(void) {
    u32 i;
    if (!L.docn && !L.nfa) return abstain("no document has been learned");
    for (i = 0; i < L.nfa; i++) {
        bs(&out, "fact "); bs(&out, L.fa[i].s); bs(&out, " "); bs(&out, L.fa[i].r); bs(&out, " "); bs(&out, L.fa[i].o); bs(&out, "\n");
    }
    kn("facts", L.nfa);
    return accept();
}

static int summarize_cmd(void) {
    const char *s = L.doc; u32 used = 0, sentences = 0;
    if (!L.docn) return abstain("no document has been learned");
    bs(&out, "summary ");
    while (*s && used < 400) {
        char sent[SURF]; u32 n = 0, i; int keep = 0; int nt;
        while (*s && (*s == ' ' || *s == '\n' || *s == '\r')) s++;
        if (!*s) break;
        while (*s && *s != '.' && *s != '!' && *s != '?' && n + 1 < SURF) sent[n++] = *s++;
        sent[n] = 0; if (*s) s++;
        nt = tokenize(sent, tokA, TOKMAX);
        if (nt < 1) continue;
        sentences++;
        if (sentences == 1) keep = 1;
        for (i = 0; i < L.nfa && !keep; i++) if (has_tok(tokA, nt, L.fa[i].s) || has_tok(tokA, nt, L.fa[i].o)) keep = 1;
        if (!keep) continue;
        if (used) { bs(&out, " "); used++; }
        bs(&out, sent); used += n;
        if (used + 1 < 400) { bs(&out, "."); used++; }
    }
    bs(&out, "\n");
    return accept();
}

static int phrase_match(char tok[][WMAX], int n, int at, const char *src, int *len) {
    int m, i;
    m = tokenize(src, tokB, TOKMAX);
    if (m < 1 || at + m > n) return 0;
    for (i = 0; i < m; i++) {
        char a[WMAX], b[WMAX];
        cpy(a, tok[at + i], WMAX); cpy(b, tokB[i], WMAX); canon(a); canon(b);
        if (!gv_eq(a, b) && !gv_ieq(tok[at + i], tokB[i])) return 0;
    }
    *len = m; return 1;
}

static int translate_cmd(char *body) {
    char *lang, *text, o[1024]; int n, i = 0, first = 1; u32 on = 0;
    lang = body; while (*body && !gv_isspace(*body)) body++;
    if (*body) *body++ = 0;
    while (gv_isspace(*body)) body++;
    text = body;
    if (!lang[0] || !text[0]) return refuse(GV3_ARGS, "translate needs a language and text");
    n = tokenize(text, tokA, TOKMAX);
    if (n < 1) return abstain("nothing to translate");
    o[0] = 0;
    while (i < n) {
        int best = -1, blen = 0, p, len;
        for (p = 0; p < (int)L.npr; p++) {
            if (!gv_ieq(L.pr[p].lang, lang)) continue;
            if (phrase_match(tokA, n, i, L.pr[p].src, &len) && len > blen) { best = p; blen = len; }
        }
        if (best < 0) return abstain("a source phrase is not in the learned translation table");
        if (!first && on + 1 < sizeof o) o[on++] = ' ';
        {
            u32 m = gv_len(L.pr[best].dst);
            if (on + m >= sizeof o) return refuse(GV3_CAPACITY, "translation too large");
            memcpy(o + on, L.pr[best].dst, m); on += m; o[on] = 0;
        }
        first = 0; i += blen;
    }
    ks("language", lang); ks("translation", o);
    return accept();
}

static int generate_cmd(const char *text) {
    char name[WMAX]; int n, i, found = 0; u32 emitted = 0;
    n = tokenize(text, tokA, TOKMAX);
    if (n < 1) return abstain("generation needs a subject");
    for (i = n - 1; i >= 0; i--) if (!isstop(tokA[i])) { cpy(name, tokA[i], WMAX); canon(name); found = 1; break; }
    if (!found) return abstain("generation needs a subject");
    bs(&out, "text ");
    for (i = 0; i < (int)L.nfa; i++) {
        if (!gv_eq(L.fa[i].s, name)) continue;
        if (emitted) bs(&out, " ");
        bs(&out, name); bs(&out, " "); bs(&out, L.fa[i].r); bs(&out, " "); bs(&out, L.fa[i].o); bs(&out, ".");
        emitted++;
    }
    if (emitted < 2) { out.n = 0; out.b[0] = 0; return abstain("not enough learned facts to write an original passage"); }
    bs(&out, " Together these statements describe "); bs(&out, name); bs(&out, ".\n");
    kn("sentences", emitted + 1);
    return accept();
}

static int follow_cmd(const char *text) {
    char start[WMAX], inc[WMAX], exc[WMAX], topic[WMAX], sent[256];
    int n, i, maxw = 0; u32 sn = 0; const char *rel, *obj;
    start[0] = inc[0] = exc[0] = topic[0] = 0;
    n = tokenize(text, tokA, TOKMAX);
    if (n < 1) return abstain("the instruction has no words");
    for (i = 0; i < n; i++) {
        if ((gv_eq(tokA[i], "starts") || gv_eq(tokA[i], "start")) && i + 2 < n && gv_eq(tokA[i + 1], "with")) cpy(start, tokA[i + 2], WMAX);
        if ((gv_eq(tokA[i], "includes") || gv_eq(tokA[i], "include")) && i + 1 < n) cpy(inc, tokA[i + 1], WMAX);
        if ((gv_eq(tokA[i], "excludes") || gv_eq(tokA[i], "exclude") || gv_eq(tokA[i], "without")) && i + 1 < n) cpy(exc, tokA[i + 1], WMAX);
        if ((gv_eq(tokA[i], "about") || gv_eq(tokA[i], "topic")) && i + 1 < n) cpy(topic, tokA[i + 1], WMAX);
        if ((gv_eq(tokA[i], "most") || gv_eq(tokA[i], "max") || gv_eq(tokA[i], "maximum")) && i + 1 < n) {
            u64 v; if (gv_u64(tokA[i + 1], &v) && v && v < 40) maxw = (int)v;
        }
        if (gv_eq(tokA[i], "words") && i > 0) { u64 v; if (gv_u64(tokA[i - 1], &v) && v && v < 40) maxw = (int)v; }
    }
    if (!topic[0] && L.focus[0]) cpy(topic, L.focus, WMAX);
    if (!topic[0]) return abstain("the instruction does not name a topic");
    canon(topic);
    rel = 0; obj = 0;
    for (i = 0; i < (int)L.nfa; i++) if (gv_eq(L.fa[i].s, topic)) { rel = L.fa[i].r; obj = L.fa[i].o; break; }
    if (!rel) return abstain("no learned fact matches the topic");
    sent[0] = 0;
    if (start[0]) { memcpy(sent, start, gv_len(start)); sn = gv_len(start); sent[sn] = 0; }
    else { memcpy(sent, topic, gv_len(topic)); sn = gv_len(topic); sent[sn] = 0; }
    if (sn + 1 + gv_len(rel) + 1 + gv_len(obj) + 2 >= sizeof sent) return abstain("the generated sentence would be too long");
    sent[sn++] = ' '; memcpy(sent + sn, rel, gv_len(rel)); sn += gv_len(rel);
    sent[sn++] = ' '; memcpy(sent + sn, obj, gv_len(obj)); sn += gv_len(obj);
    if (inc[0] && !gv_ieq(inc, start) && !gv_ieq(inc, rel) && !gv_ieq(inc, obj) && !gv_ieq(inc, topic)) {
        if (sn + 1 + gv_len(inc) + 1 >= sizeof sent) return abstain("the generated sentence would be too long");
        sent[sn++] = ' '; memcpy(sent + sn, inc, gv_len(inc)); sn += gv_len(inc);
    }
    sent[sn++] = '.'; sent[sn] = 0;
    {
        int nt = tokenize(sent, tokB, TOKMAX);
        if (maxw && nt > maxw) return abstain("the constraints cannot be satisfied within the word limit");
        if (inc[0] && !has_tok(tokB, nt, inc) && !gv_ieq(start, inc)) return abstain("the required word could not be included");
        if (exc[0] && has_tok(tokB, nt, exc)) return abstain("the forbidden word could not be excluded");
        if (start[0] && (nt < 1 || !gv_ieq(tokB[0], start))) return abstain("the sentence could not start with the required word");
        kn("words", (u64)nt);
    }
    ks("sentence", sent);
    return accept();
}

static int teach_cmd(char *body) {
    char *kind, *rest, *t[16]; int k;
    kind = gv_line(&body);
    if (!kind) kind = body, body = 0;
    rest = kind;
    while (*rest && !gv_isspace(*rest)) rest++;
    if (*rest) *rest++ = 0;
    while (gv_isspace(*rest)) rest++;
    if (gv_eq(kind, "synonym")) {
        k = gv_split(rest, t, 16, "");
        if (k != 2 || L.nsyn == SYNMAX) return refuse(GV3_ARGS, "synonym needs two words");
        if (!cpy(L.syn[L.nsyn].a, t[0], WMAX) || !cpy(L.syn[L.nsyn].b, t[1], WMAX)) return refuse(GV3_ARGS, "synonym is too long");
        L.nsyn++; return accept();
    }
    if (gv_eq(kind, "intent")) {
        char *name = rest;
        while (*rest && !gv_isspace(*rest)) rest++;
        if (*rest) *rest++ = 0;
        while (gv_isspace(*rest)) rest++;
        if (!name[0] || !rest[0] || L.nin == INTMAX) return refuse(GV3_ARGS, "intent needs a name and an example");
        if (!cpy(L.in[L.nin].name, name, WMAX) || !cpy(L.in[L.nin].text, rest, SURF)) return refuse(GV3_ARGS, "intent example is too long");
        lowercpy(L.in[L.nin].name, L.in[L.nin].name, WMAX);
        L.nin++; return accept();
    }
    if (gv_eq(kind, "sense")) {
        u32 i;
        k = gv_split(rest, t, 16, "");
        if (k < 4 || (u32)k > CUEMAX+2u || L.nse == SENSEMAX) return refuse(GV3_ARGS, "sense needs a word, a label and bounded cues");
        for (i=0;i<(u32)k;++i) if (!t[i][0] || gv_len(t[i])>=WMAX)
            return refuse(GV3_ARGS,"sense field is too long");
        cpy(L.se[L.nse].word, t[0], WMAX); cpy(L.se[L.nse].sense, t[1], WMAX); L.se[L.nse].ncue = 0;
        for (i = 2; i < (u32)k && L.se[L.nse].ncue < CUEMAX; i++) cpy(L.se[L.nse].cue[L.se[L.nse].ncue++], t[i], WMAX);
        L.nse++; return accept();
    }
    if (gv_eq(kind, "pair")) {
        char *lang = rest, *src, *bar;
        while (*rest && !gv_isspace(*rest)) rest++;
        if (*rest) *rest++ = 0;
        while (gv_isspace(*rest)) rest++;
        src = rest; bar = rest;
        while (*bar && !(bar[0] == '|' && (bar == src || gv_isspace(bar[-1])))) bar++;
        if (!*bar || L.npr == PAIRMAX) return refuse(GV3_ARGS, "pair needs lang src | dst");
        if (bar > src && gv_isspace(bar[-1])) bar[-1] = 0;
        *bar++ = 0;
        while (gv_isspace(*bar)) bar++;
        while (*src && gv_isspace(src[gv_len(src) - 1])) src[gv_len(src) - 1] = 0;
        if (!lang[0] || !src[0] || !bar[0]) return refuse(GV3_ARGS, "pair needs lang src | dst");
        if (!cpy(L.pr[L.npr].lang, lang, WMAX) || !cpy(L.pr[L.npr].src, src, SURF) || !cpy(L.pr[L.npr].dst, bar, SURF))
            return refuse(GV3_ARGS, "pair is too long");
        L.npr++; return accept();
    }
    return refuse(GV3_ARGS, "unknown teach kind");
}

int gv3_lang(const wchar_t *store, const char *request, char *reply, u32 cap) {
    char *c = req, *head, *args, *t[8]; int k, rc = GV3_ARGS, dirty = 0;
    u32 i;
    if (!store || !request || !reply || cap < 256) return GV3_ARGS;
    out.b = reply; out.n = 0; out.cap = cap; out.over = 0; reply[0] = 0;
    for (i = 0; store[i] && i + 1 < GL_STORE_PATH; i++) g_store[i] = store[i];
    g_store[i] = 0; g_tmp[0] = 0;
    if (!cpy(req, request, sizeof req)) return refuse(GV3_CAPACITY, "request too large");
    load_store();
    head = req;
    while (*c && *c != '\n' && !gv_isspace(*c)) c++;
    if (*c == '\n') { *c++ = 0; args = c; }
    else if (*c) { *c++ = 0; while (gv_isspace(*c) && *c != '\n') c++; args = c; }
    else args = c;
    k = 1; t[0] = head;
    if (!head[0]) return refuse(GV3_ARGS, "malformed request");
    if (gv_eq(t[0], "reset")) { memset(&L, 0, sizeof L); dirty = 1; rc = accept(); }
    else if (gv_eq(t[0], "status")) { kn("synonyms", L.nsyn); kn("intents", L.nin); kn("senses", L.nse); kn("pairs", L.npr); kn("facts", L.nfa); kn("turns", L.ntu); kn("bytes", L.docn); rc = accept(); }
    else if (gv_eq(t[0], "teach")) { rc = teach_cmd(args); dirty = rc == 0 && gv_starts(reply, "decision accept"); }
    else if (gv_eq(t[0], "learn")) { rc = learn_cmd(args); dirty = rc == 0 && gv_starts(reply, "bytes"); }
    else if (gv_eq(t[0], "interpret")) rc = interpret(args);
    else if (gv_eq(t[0], "compare")) {
        char *a = gv_line(&args), *sep = gv_line(&args), *b = gv_line(&args);
        if (!a || !sep || !b || !gv_eq(sep, "||")) rc = refuse(GV3_ARGS, "compare needs two sentences separated by ||");
        else rc = compare_cmd(a, b);
    }
    else if (gv_eq(t[0], "disambiguate")) rc = disambiguate(args,&dirty);
    else if (gv_eq(t[0], "say")) { rc = say_cmd(args); dirty = rc == 0 && gv_starts(reply, "subject"); }
    else if (gv_eq(t[0], "ask")) rc = ask_cmd(args);
    else if (gv_eq(t[0], "ground")) rc = ground_cmd(args);
    else if (gv_eq(t[0], "extract")) rc = extract_cmd();
    else if (gv_eq(t[0], "summarize")) rc = summarize_cmd();
    else if (gv_eq(t[0], "translate")) rc = translate_cmd(args);
    else if (gv_eq(t[0], "generate")) rc = generate_cmd(args);
    else if (gv_eq(t[0], "follow")) rc = follow_cmd(args);
    else rc = refuse(GV3_ARGS, "unknown language request");
    if (dirty && !save_store()) return refuse(GV3_IO, "cannot persist language state");
    if (out.over) return refuse(GV3_CAPACITY, "reply too large");
    (void)k;
    return rc;
}
