/* Script host that exposes the recovered V3 engines through genesis.exe --engine.
   Each line is one command. Words are interned to the integer symbols the
   engines use. Any rejected command stops the script with a nonzero status. */
#include "gv3.h"

int gl_init(void *, u32); int gl_teach(void *, void *, u32); int gl_parse(void *, void *, void *, u32);
int gh_init(void *, u32); int gh_put(void *, void *, u32); int gh_remove(void *, void *);
int gh_recheck(void *, void *, u32, void *, void *);
int gq_init(void *, u32, u32, u32); int gq_arith_fill(void *, void *, void *, void *);
int gq_choose(void *, void *); int gq_observe(void *, u32, u64); int gq_consensus(void *, u32, u64 *);
int gm_init(void *, u32, u32); float gm_train(void *, float *, float *, float);
int gu_routes_reset(void *, u32); int gu_feedback(void *, u32, u32, u32); int gu_choose(void *, u32, u32, u32);
int gn_init(u32, u32); int gn_train(const char *, u32, float, float *); int gn_eval(const char *, u32, float *);
int gn_state_export(void *, u32); int gn_state_import(void *, u32);
int gp_measure(void *, u32, u64 *); int gp_pack(void *, u64, void *, u32); int gp_validate(void *, u64);
int gp_section(void *, u64, u32, void *);
int gd_init(void *, u64); int gd_intern(void *, const char *); int gd_add_fact(void *, void *);
int gd_add_rule(void *, void *); int gd_reason(void *, void *, void *);
int G1Init(void *, u64, u32, u64); int G1PutFact(void *, u64, void *); int G1PutRule(void *, u64, void *);
int G1Infer(void *, u64, void *, u32); int G1Query(void *, u64, void *, void *);
int G2Init(void *, u64); int G2Context(void *, void *); int G2Bind(void *, const char *, u32, u32);
int G2Parse(void *, void *, const char *, void *);
int G3Init(void *, u64); int G3PutMemory(void *, void *); int G3Belief(void *, void *, void *);
int G4Init(void *, u32, u32, u64); int G4Register(void *, void *); int G4Goal(void *, void *);
int G4Select(void *); int G4Plan(void *, u32);
int GenesisReasoningStoreInit(void *, void *, void *, void *, void *, u32, u32, u32, u32);
int GenesisReasoningStoreAppend(void *, void *, u32);
int GenesisReasoningStoreGet(void *, void *, u32, u32);
int GenesisReasoningStoreReset(void *);
int GenesisReasoningStoreSerialize(void *, void *, u32, u32 *);
int GenesisReasoningStoreDeserialize(void *, void *, u32);
int GenesisEpistemicSaveFile(void *, const wchar_t *, void *, u32);
int GenesisEpistemicReopenValidate(const wchar_t *, void *, u32);
int GenesisEpistemicRestore(void *, void *, u32);

#define GL_N 6160
#define GH_N 1552
#define GQ_N 4696
#define GM_N 67592
#define GN_N 212376
#define GD_N 12352
#define TAB 256
#define EPI_N (0x140 + 4 * TAB * 64)
#define SYMS 512

typedef struct { void *p[4]; u32 cap[4], count[4]; u64 r[8]; } Store;
typedef struct { u32 n, em, ev, dm, dv, qm, qv, parent[8]; float p[8][256]; } Causal;
typedef struct { u32 n, em, ev, dm, dv, qm, qv, parent[8]; float p[8]; u8 t[8][256]; } Cf;
typedef struct { u32 kind, scope, s, r, o, src, score, flags; u64 stamp, due, value, res; } Mem;

static struct Eng {
    char sym[SYMS][32]; u32 nsym;
    u8 gl[GL_N], gh[GH_N + 8], gq[GQ_N], gq2[GQ_N], gm[GM_N + 128], gn[GN_N], gd[GD_N], gdw[20544], ghw[98304];
    u8 g1[6208], g1w[65600], g2[20544], g2c[32], g3[14400], g4[9600];
    u32 gu[128];
    u32 facts[256][3], nfacts;
    GvProg hyp[16]; char hname[16][32]; u64 probe[32][2]; u32 nhyp, nprobe;
    float mx[64][32], my[64][32]; u32 nmap, nout;
    int neural, g1dirty;
    u64 clock;
    char aname[64][32]; u32 nact;
    Causal ca; Cf cf;
    Store st; u8 tab[4][TAB][64]; u8 epi[EPI_N];
} *E;
static GvReg *R;
static char *T[80]; static int K;
static const char *why;

static int bad(const char *m) { why = m; return GV3_ARGS; }
static int no(const char *m) { why = m; return GV3_FAIL; }
static int is(const char *c) { return gv_eq(T[0], c); }

static u32 sym(const char *w) {
    u32 i, n = gv_len(w);
    if (!n || n > 31) return 0;
    for (i = 0; i < E->nsym; i++) if (gv_eq(E->sym[i], w)) return i + 1;
    if (E->nsym == SYMS) return 0;
    memcpy(E->sym[E->nsym], w, n + 1);
    return ++E->nsym;
}
static const char *word(u32 i) { return i && i <= E->nsym ? E->sym[i - 1] : "?"; }
static int syms(int from, int n, u32 *o) { int i; for (i = 0; i < n; i++) if (!(o[i] = sym(T[from + i]))) return 0; return 1; }

static void sp(const char *s) { gv_puts(" "); gv_puts(s); }
static void nl(void) { gv_puts("\r\n"); }
static void num(const char *k, u64 v) { gv_puts(" "); gv_puts(k); gv_puts("="); gv_putu(v); }
static void tag(const char *s) { gv_puts(s); }
static void real(double v) {
    u64 m; char d[6]; int i;
    if (v < 0) { gv_puts("-"); v = -v; }
    m = (u64)(v * 1000000.0 + 0.5);
    gv_putu(m / 1000000); gv_puts(".");
    m %= 1000000;
    for (i = 5; i >= 0; i--) { d[i] = (char)('0' + m % 10); m /= 10; }
    gv_putn(d, 6);
}
static void kreal(const char *k, double v) { gv_puts(k); gv_puts("="); real(v); nl(); }

static int prob(const char *s, float *o) {
    double v = 0, f = 0.1; int n = 0;
    for (; *s >= '0' && *s <= '9'; s++, n++) { v = v * 10 + (*s - '0'); if (v > 1) return 0; }
    if (*s == '.') for (s++; *s >= '0' && *s <= '9'; s++, n++, f /= 10) v += (*s - '0') * f;
    if (*s || !n || v > 1) return 0;
    *o = (float)v; return 1;
}
static int vec(char *s, float *o, int max) {
    char *t[33]; int n = gv_split(s, t, 33, ","), i;
    if (n < 1 || n > max) return 0;
    for (i = 0; i < n; i++) if (!prob(t[i], &o[i])) return 0;
    return n;
}
static int solve(u32 op, const void *in, u32 ni, void *out, u32 no) {
    GvSolve q; q.op = op; q.inbytes = ni; q.outbytes = no; q.reserved = 0; q.in = in; q.out = out;
    return genesis_solve(&q) == 1;
}
static char *slurp(const char *p, u32 max, u32 *n) { wchar_t *w = gv_wide(p); char *b = w ? gv_read(w, max, n) : 0; gv_free(w); return b; }
static int spill(const char *p, const void *b, u32 n) {
    wchar_t *w = gv_wide(p); int ok = w && gv_write(w, b, n); gv_free(w);
    if (!ok) { why = "cannot write file"; return GV3_IO; }
    return 0;
}
static int corrupt(const char *m) { why = m; return GV3_CORRUPT; }
static const char *const verdict[4] = { "unknown", "supported", "refuted", "contradicted" };

/* ---- semantics, truth, inquiry ---- */
static const char *const intent[4] = { "", "query", "assert", "retract" };

static int core(void) {
    u32 r[21], o[10]; int i, rc; u64 v;
    memset(r, 0, sizeof r); memset(o, 0, sizeof o);
    if (is("teach") && K >= 6) {
        /* teach intent pred subj obj : words */
        if (!gv_eq(T[5], ":") || K < 7 || K - 6 > 16) return bad("usage: teach intent pred subj obj : words");
        for (i = 1; i < 4 && !gv_eq(T[1], intent[i]); i++) {}
        if (i == 4) return bad("intent must be query, assert or retract");
        r[0] = K - 6; r[1] = i;
        if (!syms(2, 3, r + 2) || !syms(6, K - 6, r + 5)) return bad("invalid symbol");
        rc = gl_teach(E->gl, r, 84);
        if (rc < 1) return bad("teaching example rejected");
        gv_ks("TAUGHT", rc == 1 ? "learned" : "repeated"); return 0;
    }
    if (is("parse") && K >= 2 && K <= 17) {
        r[0] = K - 1;
        if (!syms(1, K - 1, r + 5)) return bad("invalid symbol");
        rc = gl_parse(E->gl, r, o, 84);
        if (rc == -1) return bad("parse request rejected");
        if (rc != 1) { gv_ks("PARSED", rc ? "ambiguous" : "unknown"); return 0; }
        tag("PARSED="); gv_puts(intent[o[0] & 3]); sp(word(o[1])); sp(word(o[2])); sp(word(o[3])); nl(); return 0;
    }
    if (is("fact") && K == 4) {
        if (E->nfacts == 256) return bad("too many facts");
        if (!syms(1, 3, o)) return bad("invalid symbol");
        E->facts[E->nfacts][0] = o[1]; E->facts[E->nfacts][1] = o[0]; E->facts[E->nfacts++][2] = o[2]; return 0;
    }
    if (is("forget") && K == 4) {
        if (!syms(1, 3, o)) return bad("invalid symbol");
        for (i = 0; i < (int)E->nfacts; i++) if (E->facts[i][0] == o[1] && E->facts[i][1] == o[0] && E->facts[i][2] == o[2]) {
            E->nfacts--; memcpy(E->facts[i], E->facts[E->nfacts], 12); return 0;
        }
        return no("no such fact");
    }
    if ((is("hypothesis") && K == 7) || (is("drop") && K == 4)) {
        /* hypothesis out left right negation|- min threshold */
        if (!syms(1, 3, r)) return bad("invalid symbol");
        if (is("drop")) return gh_remove(E->gh, r) == 1 ? 0 : no("no such hypothesis");
        if (!gv_eq(T[4], "-") && !(r[3] = sym(T[4]))) return bad("invalid symbol");
        if (!gv_u32(T[5], &r[4]) || !gv_u32(T[6], &r[5])) return bad("invalid threshold");
        return gh_put(E->gh, r, SYMS) > 0 ? 0 : bad("hypothesis rejected");
    }
    if (is("recheck") && K == 1) {
        u32 n = *(u32 *)(E->gh + 8);
        if (n > 64) return corrupt("corrupt hypothesis catalog");
        for (i = 0; i < (int)n; i++) {
            u32 *h = (u32 *)(E->gh + 16 + i * 24);
            rc = gh_recheck(h, E->facts, E->nfacts, o, E->ghw);
            if (rc < 0) return bad("evidence rejected");
            tag("HYPOTHESIS "); gv_puts(word(h[0])); sp(word(h[1])); sp(word(h[2])); sp(rc ? "active" : "suspended");
            num("predicted", o[0]); num("support", o[1]); num("refute", o[2]); num("conflict", o[3]);
            num("unknown", o[4]); num("score", o[5]); nl();
        }
        gv_kv("HYPOTHESES", n); return 0;
    }
    if (is("candidate") && K >= 2) {
        for (i = 1; i < K; i++) {
            GvSkill *s = SkillLookup(R, T[i]);
            if (!s) return no("unknown skill");
            if (E->nhyp == 16) return bad("too many candidates");
            E->hyp[E->nhyp] = s->prog; memcpy(E->hname[E->nhyp++], s->name, 32);
        }
        return 0;
    }
    if (is("probe") && K >= 2) {
        for (i = 1; i < K; i++) {
            char *f[2];
            if (E->nprobe == 32 || gv_split(T[i], f, 2, ",") != 2 || !gv_u64(f[0], &E->probe[E->nprobe][0]) || !gv_u64(f[1], &E->probe[E->nprobe][1]))
                return bad("usage: probe x,y ...");
            E->nprobe++;
        }
        if (!E->nhyp || !gq_init(E->gq, E->nhyp, E->nprobe, GQ_N) || !gq_arith_fill(E->gq, E->hyp, E->probe, E->gq2)) return bad("inquiry rejected");
        return 0;
    }
    if (is("ask") && K == 1) {
        if (!E->nprobe) return bad("no probes");
        rc = gq_choose(E->gq, o);
        if (rc == -2) return bad("inquiry state invalid");
        if (rc < 0) { gv_ks("ASK", "none"); return 0; }
        tag("ASK="); gv_putu(E->probe[rc][0]); gv_puts(","); gv_putu(E->probe[rc][1]); num("outcomes", o[3]); nl(); return 0;
    }
    if ((is("observe") && K == 3) || (is("predict") && K == 2)) {
        char *f[2]; u64 x, y;
        if (gv_split(T[1], f, 2, ",") != 2 || !gv_u64(f[0], &x) || !gv_u64(f[1], &y)) return bad("malformed probe");
        for (i = 0; i < (int)E->nprobe && (E->probe[i][0] != x || E->probe[i][1] != y); i++) {}
        if (i == (int)E->nprobe) return bad("unknown probe");
        if (is("predict")) {
            if (gq_consensus(E->gq, i, &v) == 1) gv_kv("PREDICT", v); else gv_ks("PREDICT", "undecided");
            return 0;
        }
        if (!gv_u64(T[2], &v)) return bad("malformed observation");
        if (gq_observe(E->gq, i, v) != 1) return no("observation contradicts every candidate");
        tag("SURVIVORS=");
        for (i = rc = 0; i < (int)E->nhyp; i++) if (*(u32 *)(E->gq + 16) >> i & 1) { if (rc++) gv_puts(","); gv_puts(E->hname[i]); }
        nl(); return 0;
    }
    return -1;
}

/* ---- mapping, routing, neural, checkpoint ---- */
static int learn(void) {
    u32 a, b, c, d = 0xFF, i, j, n; float o[32]; int rc;
    if (is("example") && K == 3) {
        if (E->nmap == 64) return bad("too many examples");
        memset(E->mx[E->nmap], 0, 128);
        if (!vec(T[1], E->mx[E->nmap], 32) || !(rc = vec(T[2], E->my[E->nmap], 32))) return bad("values must be between 0 and 1");
        if (E->nout && E->nout != (u32)rc) return bad("output width changed");
        E->nout = rc; E->nmap++; return 0;
    }
    if (is("map") && K == 2) {
        float *x = (float *)(E->gm + GM_N); u8 px[32];
        if (!E->nmap) return bad("no examples");
        memset(x, 0, 128);
        if (!vec(T[1], x, 32)) return bad("values must be between 0 and 1");
        gm_init(E->gm, E->nout, GM_N);
        for (i = 0; i < 500; i++) for (j = 0; j < E->nmap; j++) if (gm_train(E->gm, E->mx[j], E->my[j], 0.5f) < 0) return bad("mapping rejected");
        if (!solve(9, E->gm, GM_N + 128, o, E->nout * 4) || !solve(10, E->gm, GM_N + 128, px, E->nout)) return no("mapping failed");
        tag("MAP="); for (i = 0; i < E->nout; i++) { if (i) gv_puts(","); real(o[i]); } nl();
        tag("RENDER="); for (i = 0; i < E->nout; i++) { if (i) gv_puts(","); gv_putu(px[i]); } nl();
        return 0;
    }
    if (is("feedback") && K == 5) {
        /* feedback family route correct total */
        if (!gv_u32(T[1], &a) || !gv_u32(T[2], &b) || !gv_u32(T[3], &c) || !gv_u32(T[4], &d) || c > d || d > 100000) return bad("usage: feedback family route correct total");
        if (a > 7 || b > 7) return bad("family and route must be 0..7");
        for (i = 0; i < d; i++) if (!gu_feedback(E->gu, a, b, i < c)) return bad("feedback rejected");
        return 0;
    }
    if (is("route") && K >= 3 && K <= 4) {
        if (!gv_u32(T[1], &a) || !gv_u32(T[2], &b) || a > 7 || (K == 4 && !gv_u32(T[3], &d))) return bad("usage: route family minimum [mask]");
        rc = gu_choose(E->gu, a, d, b);
        if (rc < 0) gv_ks("ROUTE", "none"); else gv_kv("ROUTE", rc);
        return 0;
    }
    if (is("learn") && (K == 2 || K == 3)) {
        float m[4]; c = 200; n = gv_len(T[1]);
        if (n < 2 || n > 65 || (K == 3 && (!gv_u32(T[2], &c) || !c || c > 5000))) return bad("usage: learn text [epochs]");
        if (!E->neural) { gn_init(12345, GN_N); E->neural = 1; }
        for (i = 0; i < c; i++) if (gn_train(T[1], n, 0.01f, m) != 1) return no("training failed");
        if (gn_eval(T[1], n, m) != 1) return no("evaluation failed");
        kreal("LOSS", m[0]); kreal("ACCURACY", m[1]); return 0;
    }
    if (is("next") && K == 2) {
        static u32 out[289];
        if (!E->neural) return bad("no trained model");
        if (!solve(5, T[1], gv_len(T[1]), out, 1156)) return bad("prefix rejected");
        tag("NEXT="); gv_putn((char *)out, 1); nl(); return 0;
    }
    if ((is("save") || is("load")) && K == 2) {
        /* One checkpoint holds the model, semantics, hypotheses and routing. */
        struct { u32 id, flags; void *p; u64 n; } s[5]; struct { void *p; u64 n; } view; u64 total; char *f;
        void *mem[5]; u32 len[5];
        mem[0] = E->gn; len[0] = GN_N; mem[1] = E->gl; len[1] = GL_N; mem[2] = E->gh; len[2] = GH_N;
        mem[3] = E->gu; len[3] = 512; mem[4] = E->sym; len[4] = sizeof E->sym;
        if (is("save")) {
            for (i = j = 0; i < 5; i++) {
                if (!i && !E->neural) continue;
                if (!i && !gn_state_export(E->gn, GN_N)) return no("model export failed");
                s[j].id = i; s[j].flags = 0; s[j].p = mem[i]; s[j++].n = len[i];
            }
            if (!gp_measure(s, j, &total)) return no("checkpoint failed");
            f = (char *)gv_alloc(total);
            if (!f) return no("out of memory");
            rc = gp_pack(f, total, s, j) ? spill(T[1], f, (u32)total) : no("checkpoint failed");
            gv_free(f);
            if (!rc) gv_kv("CHECKPOINT_BYTES", total);
            return rc;
        }
        f = slurp(T[1], 1 << 20, &n);
        if (!f) { why = "cannot read checkpoint"; return GV3_IO; }
        rc = gp_validate(f, n) ? 0 : corrupt("corrupt checkpoint");
        for (i = 0; i < 5 && !rc; i++) {
            s[i].p = 0;
            if (!gp_section(f, n, i, &view)) { if (i) rc = corrupt("checkpoint section missing"); continue; }
            if (view.n != len[i]) rc = corrupt("checkpoint section has the wrong size");
            s[i].p = view.p;
        }
        if (!rc && s[0].p) { if (gn_state_import(s[0].p, GN_N)) E->neural = 1; else rc = corrupt("corrupt model"); }
        if (!rc) {
            for (i = 1; i < 5; i++) memcpy(mem[i], s[i].p, len[i]);
            for (E->nsym = 0; E->nsym < SYMS && E->sym[E->nsym][0]; E->nsym++) E->sym[E->nsym][31] = 0;
            gv_kv("CHECKPOINT_BYTES", n);
        }
        gv_free(f); return rc;
    }
    return -1;
}

/* ---- causal ---- */
static int assign(char *s, u32 n, u32 *mask, u32 *val) {
    char *t[8], *f[2]; int k, i; u32 a, b;
    *mask = *val = 0;
    if (gv_eq(s, "-")) return 1;
    k = gv_split(s, t, 8, ",");
    if (k < 1) return 0;
    for (i = 0; i < k; i++) {
        if (gv_split(t[i], f, 2, "=") != 2 || !gv_u32(f[0], &a) || !gv_u32(f[1], &b) || a >= n || b > 1) return 0;
        *mask |= 1u << a; if (b) *val |= 1u << a;
    }
    return 1;
}
static int parents(char *s, u32 n, u32 *m) {
    char *t[8]; int k, i; u32 a; *m = 0;
    if (gv_eq(s, "-")) return 1;
    k = gv_split(s, t, 8, ",");
    if (k < 1) return 0;
    for (i = 0; i < k; i++) { if (!gv_u32(t[i], &a) || a >= n) return 0; *m |= 1u << a; }
    return 1;
}
/* Expands a table indexed by the compressed parent bits to the full index space. */
static u32 row(u32 mask, u32 full) { u32 r = 0, b = 0, i; for (i = 0; i < 8; i++) if (mask >> i & 1) { if (full >> i & 1) r |= 1u << b; b++; } return r; }
static u32 rows(u32 mask) { u32 r = 1; while (mask) { r <<= mask & 1; mask >>= 1; } return r; }

static int causal(void) {
    u32 m, i, *h; char *t[256]; int k; float p;
    if (is("var") && K == 3) {
        /* var parents|- p0,p1,... */
        Causal *c = &E->ca;
        if (c->n == 8 || !parents(T[1], c->n, &m)) return bad("invalid parents");
        k = gv_split(T[2], t, 256, ",");
        if (k != (int)rows(m)) return bad("one probability per parent assignment is required");
        for (i = 0; i < 256; i++) if (!prob(t[row(m, i)], &c->p[c->n][i])) return bad("invalid probability");
        c->parent[c->n++] = m; return 0;
    }
    if (is("cause") && K == 4) {
        /* cause noise parents|- bits */
        Cf *c = &E->cf;
        if (c->n == 8 || !prob(T[1], &p) || !parents(T[2], c->n, &m)) return bad("usage: cause noise parents|- bits");
        if (gv_len(T[3]) != 2 * rows(m)) return bad("truth table needs 2 bits per parent assignment");
        for (i = 0; i < 256; i++) {
            char b = T[3][row(m | 1u << c->n, i)];
            if (b != '0' && b != '1') return bad("invalid truth table");
            c->t[c->n][i] = (u8)(b - '0');
        }
        c->p[c->n] = p; c->parent[c->n++] = m; return 0;
    }
    if ((is("infer") || is("whatif")) && K == 4) {
        /* infer|whatif query evidence|- intervention|- */
        int w = is("whatif"); double d;
        h = w ? &E->cf.n : &E->ca.n;
        if (!h[0]) return bad("no model");
        if (!assign(T[1], h[0], h + 5, h + 6) || !h[5] || !assign(T[2], h[0], h + 1, h + 2) || !assign(T[3], h[0], h + 3, h + 4))
            return bad("assignments look like 0=1,2=0");
        if (w) { if (!solve(8, &E->cf, sizeof(Cf), &d, 8)) return no("invalid model or impossible evidence"); }
        else { if (!solve(7, &E->ca, sizeof(Causal), &p, 4)) return no("invalid model or impossible evidence"); d = p; }
        kreal(w ? "WHATIF" : "P", d); return 0;
    }
    return -1;
}

/* ---- depth and frontier ---- */
static int know(void) {
    u32 r[10], o[8], sc = 800; int rc, i; char *s;
    memset(r, 0, sizeof r); memset(o, 0, sizeof o);
    if (is("know") && K == 4) {
        for (i = 0; i < 3; i++) if (!(r[i] = gd_intern(E->gd, T[i + 1]))) return bad("invalid word");
        r[3] = 900; r[4] = gd_intern(E->gd, "script");
        return gd_add_fact(E->gd, r) > 0 ? 0 : bad("fact rejected");
    }
    if (is("derive") && K == 4) {
        for (i = 0; i < 3; i++) if (!(r[i] = gd_intern(E->gd, T[i + 1]))) return bad("invalid word");
        r[3] = 900;
        return gd_add_rule(E->gd, r) > 0 ? 0 : bad("rule rejected");
    }
    if (is("holds") && K == 4) {
        for (i = 0; i < 3; i++) if (!(r[i] = gd_intern(E->gd, T[i + 1]))) return bad("invalid word");
        r[4] = 1;
        rc = gd_reason(E->gd, r, E->gdw);
        if (rc < 0) return bad("query rejected");
        gv_ks("HOLDS", rc ? "yes" : "unknown"); return 0;
    }
    if (is("claim") && K >= 4 && K <= 6) {
        /* claim s [!]r o [score [source]]; one claim per source */
        s = T[2]; r[3] = 1;
        if (*s == '!') { s++; r[3] = 2; }
        if (K >= 5 && !gv_u32(T[4], &sc)) return bad("invalid score");
        r[0] = sym(T[1]); r[1] = sym(s); r[2] = sym(T[3]); r[4] = sc; r[5] = K == 6 ? sym(T[5]) : 1;
        if (!r[5]) return bad("invalid source");
        if (!r[0] || !r[1] || !r[2] || G1PutFact(E->g1, 1, r) != 1) return bad("claim rejected");
        E->g1dirty = 1; return 0;
    }
    if (is("rule") && (K == 4 || K == 5)) {
        r[3] = 100; r[5] = 1;
        if (!syms(1, 3, r) || (K == 5 && !gv_u32(T[4], &r[3])) || G1PutRule(E->g1, 1, r) != 1) return bad("rule rejected");
        E->g1dirty = 1; return 0;
    }
    if (is("query") && K == 4) {
        if (!syms(1, 3, r)) return bad("invalid symbol");
        if (E->g1dirty) {
            rc = G1Infer(E->g1, 1, E->g1w, 2000000);
            if (rc < 0) return bad("inference rejected");
            if (rc) { why = "inference limit reached"; return GV3_CAPACITY; }
            E->g1dirty = 0;
        }
        rc = G1Query(E->g1, 1, E->g1w, r);
        if (rc < 0) return bad("query rejected");
        tag("QUERY="); gv_puts(verdict[rc & 3]); num("for", r[5]); num("against", r[6]); nl(); return 0;
    }
    if ((is("entity") || is("relation")) && K >= 2) {
        /* entity word [alias...] */
        u32 id = sym(T[1]);
        for (i = 1; i < K; i++) if (!id || G2Bind(E->g2, T[i], id, is("entity") ? 1 : 2) <= 0) return bad("word rejected");
        return 0;
    }
    if (is("read") && K >= 2) {
        char line[512]; u32 n = 0, l;
        for (i = 1; i < K; i++) {
            l = gv_len(T[i]);
            if (n + l + 2 > sizeof line) return bad("sentence too long");
            if (n) line[n++] = ' ';
            memcpy(line + n, T[i], l); n += l;
        }
        line[n] = 0;
        rc = G2Parse(E->g2, E->g2c, line, o);
        if (rc == 1) {
            tag("READ="); gv_puts(o[0] == 2 ? "question" : "assertion"); sp(word(o[1]));
            if (o[4] == 2) sp("not");
            sp(word(o[2])); sp(word(o[3])); nl();
        } else gv_ks("READ", rc == 0 ? "unknown-word" : rc == -2 ? "ambiguous" : rc == -3 ? "no-referent" : "invalid");
        return 0;
    }
    if (is("believe") && K == 6) {
        /* believe s [!]r o source score */
        Mem m; memset(&m, 0, sizeof m);
        s = T[2]; if (*s == '!') { s++; m.flags = 1; }
        m.kind = 3; m.scope = 1; m.s = sym(T[1]); m.r = sym(s); m.o = sym(T[3]); m.src = sym(T[4]); m.stamp = ++E->clock;
        if (!m.s || !m.r || !m.o || !m.src || !gv_u32(T[5], &m.score) || G3PutMemory(E->g3, &m) <= 0) return bad("belief rejected");
        return 0;
    }
    if (is("belief") && K == 4) {
        struct { u32 scope, s, r, o; u64 t; } q;
        q.scope = 1; q.t = E->clock + 1;
        if (!syms(1, 3, &q.s)) return bad("invalid symbol");
        rc = G3Belief(E->g3, &q, o);
        if (rc < 0) return bad("belief query rejected");
        tag("BELIEF="); gv_puts(verdict[rc & 3]); num("for", o[1]); num("against", o[2]); nl(); return 0;
    }
    if (is("world") && K == 3) {
        if (!gv_u32(T[1], &r[0]) || !gv_u32(T[2], &r[1]) || G4Init(E->g4, r[0], r[1], 1) != 1) return bad("usage: world state budget");
        E->nact = 0; return 0;
    }
    if (is("action") && K == 7) {
        /* action name need forbid set clear cost */
        if (E->nact == 64 || gv_len(T[1]) > 31) return bad("invalid action");
        r[0] = E->nact + 1; r[7] = 1;
        for (i = 0; i < 4; i++) if (!gv_u32(T[i + 2], &r[i + 1])) return bad("invalid action mask");
        if (!gv_u32(T[6], &r[6]) || G4Register(E->g4, r) <= 0) return bad("action rejected");
        memcpy(E->aname[E->nact++], T[1], gv_len(T[1]) + 1); return 0;
    }
    if (is("goal") && K == 5) {
        for (i = 0; i < 4; i++) if (!gv_u32(T[i + 1], &r[i])) return bad("usage: goal id need forbid priority");
        return G4Goal(E->g4, r) > 0 ? 0 : bad("goal rejected");
    }
    if (is("plan") && K == 1) {
        u32 *a = (u32 *)E->g4;
        rc = G4Select(E->g4);
        if (rc <= 0) return no("no pending goal");
        gv_kv("GOAL", rc);
        rc = G4Plan(E->g4, 1000000);
        if (rc < 0) return no("no plan within budget");
        tag("PLAN=");
        for (i = 0; i < rc; i++) { if (i) gv_puts(","); { u32 x = a[8576 / 4 + i]; gv_puts(x && x <= E->nact ? E->aname[x - 1] : "?"); } }
        nl(); gv_kv("PLAN_COST", a[88 / 4]); return 0;
    }
    return -1;
}

/* ---- epistemic side tables ---- */
static const char *const table[4] = { "hypotheses", "checks", "evidence", "strategies" };

static int record(void) {
    u32 r[16], i, j, n; u64 *q = (u64 *)r; wchar_t *w; int rc; char *f;
    memset(r, 0, sizeof r);
    if (is("propose") && K == 6) {
        /* propose id s r o confidence */
        if (!gv_u32(T[1], &r[0]) || !gv_u32(T[2], &r[1]) || !gv_u32(T[3], &r[2]) || !gv_u32(T[4], &r[3]) || !gv_u32(T[5], &r[6]) || r[6] > 65536) return bad("usage: propose id s r o confidence");
        r[4] = 1; i = 0;
    } else if (is("check") && K == 5) {
        /* check id hypothesis expected observed */
        if (!gv_u32(T[1], &r[0]) || !gv_u32(T[2], &r[1]) || !gv_u64(T[3], &q[2]) || !gv_u64(T[4], &q[3])) return bad("usage: check id hypothesis expected observed");
        r[2] = 1; r[3] = q[2] == q[3] ? 1 : 2; i = 1;
    } else if (is("evidence") && K == 3) {
        /* evidence provenance file */
        if (!gv_u32(T[1], &r[8])) return bad("usage: evidence provenance file");
        f = slurp(T[2], 64u << 20, &n);
        if (!f) { why = "cannot read evidence"; return GV3_IO; }
        gv_sha(f, n, (u8 *)r); gv_free(f); q[6] = n; r[14] = 1; i = 2;
    } else if (is("strategy") && K == 4) {
        if (!gv_u32(T[1], &r[0]) || !gv_u32(T[2], &r[2]) || !gv_u32(T[3], &r[3])) return bad("usage: strategy id successes failures");
        r[1] = 1; i = 3;
    } else if (is("records") && K == 1) {
        for (i = 0; i < 4; i++) for (j = 0; j < E->st.count[i]; j++) {
            GenesisReasoningStoreGet(&E->st, r, i, j);
            tag("RECORD "); gv_puts(table[i]);
            if (i == 0) { num("id", r[0]); num("s", r[1]); num("r", r[2]); num("o", r[3]); num("confidence", r[6]); }
            if (i == 1) { num("id", r[0]); num("hypothesis", r[1]); num("expected", q[2]); num("observed", q[3]); sp(r[3] == 1 ? "result=pass" : "result=fail"); }
            if (i == 2) { num("provenance", r[8]); num("bytes", q[6]); tag(" sha256="); gv_puthex((u8 *)r, 32); }
            if (i == 3) { num("id", r[0]); num("successes", r[2]); num("failures", r[3]); }
            nl();
        }
        gv_kv("RECORDS", E->st.count[0] + E->st.count[1] + E->st.count[2] + E->st.count[3]);
        return 0;
    } else if ((is("seal") || is("unseal")) && K == 2) {
        w = gv_wide(T[1]);
        if (!w) return bad("invalid path");
        if (is("seal")) {
            rc = GenesisEpistemicSaveFile(&E->st, w, E->epi, EPI_N);
            if (rc) { why = "cannot write container"; rc = GV3_IO; }
        } else if (GetFileAttributesW(w) == INVALID_FILE_ATTRIBUTES) { why = "cannot read container"; rc = GV3_IO; }
        else rc = GenesisEpistemicReopenValidate(w, E->epi, EPI_N) || GenesisEpistemicRestore(&E->st, E->epi, EPI_N) ? corrupt("corrupt epistemic container") : 0;
        gv_free(w);
        if (!rc) { tag("CONTAINER_SHA256="); gv_puthex(E->epi + 0x50, 32); nl(); }
        return rc;
    } else if (is("store") && K == 2) {
        if (GenesisReasoningStoreSerialize(&E->st, E->epi, EPI_N, &n)) return no("serialization failed");
        rc = spill(T[1], E->epi, n);
        if (!rc) gv_kv("STORE_BYTES", n);
        return rc;
    } else if (is("restore") && K == 2) {
        f = slurp(T[1], EPI_N, &n);
        if (!f) { why = "cannot read store"; return GV3_IO; }
        rc = GenesisReasoningStoreDeserialize(&E->st, f, n) ? corrupt("corrupt store") : 0;
        gv_free(f); return rc;
    } else if (is("clear") && K == 1) { GenesisReasoningStoreReset(&E->st); return 0; }
    else return -1;
    if (GenesisReasoningStoreAppend(&E->st, r, i)) { why = "table full"; return GV3_CAPACITY; }
    return 0;
}

static int oneof(const char *c, const char *const *l) { for (; *l; l++) if (gv_eq(c, *l)) return 1; return 0; }
/* Commands that leave engine state unchanged. */
static const char *const reads[] = { "parse", "recheck", "ask", "predict", "map", "route", "next", "infer", "whatif",
    "holds", "query", "belief", "plan", "records", "save", "seal", "store", 0 };
/* Commands whose effect depends on outside files cannot be replayed. */
static const char *const outside[] = { "load", "unseal", "restore", "evidence", 0 };

static int exec(void) {
    int rc;
    why = "unknown command or wrong arguments";
    if (K <= 0) return GV3_ARGS;
    rc = core();
    if (rc < 0) rc = learn();
    if (rc < 0) rc = causal();
    if (rc < 0) rc = know();
    if (rc < 0) rc = record();
    return rc < 0 ? GV3_ARGS : rc;
}

static int open_(GvReg *reg) {
    E = (struct Eng *)gv_alloc(sizeof(struct Eng));
    if (!E) return gv_error(GV3_OOM, "out of memory");
    R = reg;
    gl_init(E->gl, GL_N); gh_init(E->gh, GH_N); gu_routes_reset(E->gu, 512); gd_init(E->gd, GD_N);
    G1Init(E->g1, 1, 1, 1); E->g1dirty = 1;
    G2Init(E->g2, 1); G2Context(E->g2, E->g2c); G3Init(E->g3, 1); G4Init(E->g4, 0, 1000, 1);
    GenesisReasoningStoreInit(&E->st, E->tab[0], E->tab[1], E->tab[2], E->tab[3], TAB, TAB, TAB, TAB);
    return 0;
}
static int close_(int rc) { gv_free(E); E = 0; return rc; }

int gv3_engine(const wchar_t *script, GvReg *reg) {
    char *text = gv_read(script, 1 << 20, 0), *c = text, *line; int rc = 0; u32 ln = 0;
    if (!text) return gv_error(GV3_IO, "cannot read engine script");
    if ((rc = open_(reg)) != 0) { gv_free(text); return rc; }
    while (!rc && (line = gv_line(&c)) != 0) {
        ln++;
        if (!*line || *line == '#') continue;
        K = gv_split(line, T, 80, "");
        rc = exec();
        if (rc) { gv_kv("ENGINE_LINE", ln); gv_error(rc, why); }
    }
    gv_free(text);
    return close_(rc);
}

/* A session is a journal of the commands that changed engine state. Each run
   replays it silently, runs the new script and, only if every command succeeds,
   appends that script's changes. "reset" discards the journal. */
#define JOURNAL (1u << 20)
int gv3_session(const wchar_t *journal, const wchar_t *script, GvReg *reg) {
    static wchar_t tmp[1100];
    char *text, *old = 0, *work = 0, *keep = 0, *c, *line; int rc = 0; u32 ln = 0, n = 0, used = 0, len, count = 0, i;
    for (i = 0; journal[i]; i++) { if (i >= 1024) return gv_error(GV3_ARGS, "invalid session path"); tmp[i] = journal[i]; }
    memcpy(tmp + i, L".tmp", 10);
    text = gv_read(script, JOURNAL, &len);
    if (!text) return gv_error(GV3_IO, "cannot read engine script");
    /* A script that opens with reset does not need the old journal. */
    for (c = text; gv_isspace(*c); c++) {}
    if (gv_starts(c, "reset") && (!c[5] || c[5] == '\r' || c[5] == '\n')) {}
    else if (GetFileAttributesW(journal) != INVALID_FILE_ATTRIBUTES && !(old = gv_read(journal, JOURNAL, &n))) {
        gv_free(text); return gv_error(GV3_IO, "cannot read session");
    }
    work = (char *)gv_alloc((u64)len + 1); keep = (char *)gv_alloc(JOURNAL + 1);
    if (!work || !keep) rc = gv_error(GV3_OOM, "out of memory");
    else rc = open_(reg);
    if (!rc) {
        if (old) {
            memcpy(keep, old, n); used = n;
            c = old; gv_mute(1);
            while (!rc && (line = gv_line(&c)) != 0) {
                if (!*line) continue;
                K = gv_split(line, T, 80, "");
                rc = exec(); count++;
            }
            gv_mute(0);
            if (rc) { gv_kv("SESSION_LINE", count); gv_error(rc, why); rc = gv_error(GV3_CORRUPT, "session cannot be replayed"); }
            if (used && keep[used - 1] != '\n') { if (used < JOURNAL) keep[used++] = '\n'; }
        }
        c = text;
        while (!rc && (line = gv_line(&c)) != 0) {
            u32 m = gv_len(line);
            ln++;
            if (!*line || *line == '#') continue;
            memcpy(work, line, m + 1);
            K = gv_split(work, T, 80, "");
            if (K == 1 && is("reset")) { close_(0); if ((rc = open_(reg)) != 0) break; used = count = 0; continue; }
            if (K > 0 && oneof(T[0], outside)) rc = bad("command reads outside files and cannot run in a session");
            else rc = exec();
            if (!rc && !oneof(T[0], reads)) {
                if (m + 1 > JOURNAL - used) { why = "session is full"; rc = GV3_CAPACITY; }
                else { memcpy(keep + used, line, m); used += m; keep[used++] = '\n'; count++; }
            }
            if (rc) { gv_kv("ENGINE_LINE", ln); gv_error(rc, why); }
        }
        if (!rc && !gv_replace(journal, tmp, keep, used)) rc = gv_error(GV3_IO, "cannot write session");
        if (!rc) gv_kv("SESSION_COMMANDS", count);
        close_(0);
    }
    gv_free(text); gv_free(old); gv_free(work); gv_free(keep);
    return rc;
}
