/* Extended capability interfaces over the authoritative mind session.
   Commands are adapters to reusable primitives. They do not own session
   state, reload from disk, or persist independently. Kernel32 only.
   Reply, dirty, and scratch state are TLS-owned so concurrent Mind
   sessions cannot mix MindX buffers. */
#include "gv3_mind_priv.h"
#include "gv3_domain.h"

#define COMPOSE_RGBMAX (1u << 20)

typedef struct { char *b; u32 n, cap; int over; } Buf;
typedef struct {
    Buf rep;
    int *dirtyp;
    u32 depth;
    char argbuf[1 << 16];
    char body[4096];
    char text[512];
    char lit[2048];
    char hyp[2048];
    char expb[2048];
    char deltab[4096];
    char ser_a[8192];
    char ser_b[8192];
    char sbuf[8192];
    char tmp[512];
    char cd_a[2048];
    char cd_b[2048];
    char cd_w[2048];
    char bestname[MIND_WMAX];
    char bestn[MIND_WMAX];
    char seln[MIND_WMAX];
    char seen[8][256];
    u8 crgb[COMPOSE_RGBMAX];
    u8 wav[1 << 18];
} MindxTls;

static volatile LONG g_mindx_tls_boot;
static DWORD g_mindx_tls = TLS_OUT_OF_INDEXES;

static int mindx_tls_boot(void) {
    LONG prev = InterlockedCompareExchange(&g_mindx_tls_boot, 1, 0);
    if (prev == 0) {
        DWORD slot = TlsAlloc();
        g_mindx_tls = slot;
        InterlockedExchange(&g_mindx_tls_boot, slot == TLS_OUT_OF_INDEXES ? 3 : 2);
        return slot != TLS_OUT_OF_INDEXES;
    }
    while (g_mindx_tls_boot == 1) Sleep(0);
    return g_mindx_tls_boot == 2;
}

static MindxTls *mindx_tls(void) {
    MindxTls *t;
    if (!mindx_tls_boot()) return 0;
    t = (MindxTls *)TlsGetValue(g_mindx_tls);
    if (t) return t;
    t = (MindxTls *)gv_alloc(sizeof(MindxTls));
    if (!t) return 0;
    gv_zero(t, sizeof *t);
    if (!TlsSetValue(g_mindx_tls, t)) { gv_free(t); return 0; }
    return t;
}

#define XT (mindx_tls())
#define out (XT->rep)

static void bn(Buf *o, const char *s, u32 n) {
    if (!o || !o->b) return;
    if (o->n + n + 1 > o->cap) { o->over = 1; return; }
    gv_copy(o->b + o->n, s, n); o->n += n; o->b[o->n] = 0;
}
static void bs(Buf *o, const char *s) { bn(o, s, gv_len(s)); }
static void bu(Buf *o, u64 v) {
    char t[24]; int i = 24;
    do { t[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    bn(o, t + i, (u32)(24 - i));
}
static void ks(const char *k, const char *v) { bs(&out, k); bs(&out, " "); bs(&out, v); bs(&out, "\n"); }
static void kn(const char *k, u64 v) { bs(&out, k); bs(&out, " "); bu(&out, v); bs(&out, "\n"); }
static int refuse(int code, const char *why) { out.n = 0; if (out.b) out.b[0] = 0; ks("error", why); return code; }
static int abstain(const char *why) { ks("decision", "abstain"); ks("reason", why); ks("engine", "genesis-native"); ks("model", "none"); return 0; }
static int accept(void) { ks("decision", "accept"); ks("engine", "genesis-native"); ks("model", "none"); return 0; }
static int cpy(char *d, const char *s, u32 cap) { u32 n = gv_len(s); if (n >= cap) return 0; gv_copy(d, s, n + 1); return 1; }
static int known(const char *h);
int gv3_mindx_known(const char *head) { return known(head); }

static void emit_fact(const char *tag, u32 i) {
    MindFact *f = mind_fact(i);
    if (!f) return;
    bs(&out, tag); bs(&out, " "); bs(&out, f->s); bs(&out, " "); bs(&out, f->r); bs(&out, " "); bs(&out, f->o); bs(&out, "\n");
}

static int retrieve_iface(const char *q) {
    u32 idx[32], n = mind_overlap(q, idx, 32), i;
    for (i = 0; i < n; i++) emit_fact("hit", idx[i]);
    kn("hits", n);
    return n ? accept() : abstain("no active-session fact overlaps the query");
}

static int support_iface(const char *goal) {
    u32 idx[32], n = mind_support(goal, idx, 32), i;
    for (i = 0; i < n; i++) emit_fact("assumption", idx[i]);
    kn("assumptions", n);
    return n ? accept() : abstain("no supporting assumptions are stored in this session");
}

static int deps_iface(const char *fact) {
    char *t[8], buf[96]; int k; u32 i, n = 0;
    if (!cpy(buf, fact, sizeof buf)) return refuse(GV3_ARGS, "dependency input too long");
    k = gv_split(buf, t, 8, "");
    if (k < 1) return refuse(GV3_ARGS, "dependency graphs need a fact, subject or relation");
    for (i = 0; i < mind_nfact(); i++) {
        MindFact *f = mind_fact(i);
        if (!f) continue;
        if (k >= 3) {
            if ((gv_eq(f->s, t[0]) || gv_eq(f->o, t[0]) || gv_eq(f->s, t[2]) || gv_eq(f->o, t[2])) &&
                !(gv_eq(f->s, t[0]) && gv_eq(f->r, t[1]) && gv_eq(f->o, t[2]))) {
                emit_fact("depends", i); n++;
            }
        } else if (gv_eq(f->s, t[0]) || gv_eq(f->o, t[0]) || gv_eq(f->r, t[0])) {
            emit_fact("depends", i); n++;
        }
        if (n >= 16) break;
    }
    for (i = 0; i < mind_nrules() && n < 16; i++) {
        MindRule *r = mind_rule(i);
        if (r && (gv_eq(r->a, t[0]) || gv_eq(r->b, t[0]) || gv_eq(r->c, t[0]) || (k >= 2 && gv_eq(r->b, t[1])))) {
            bs(&out, "rule "); bs(&out, r->a); bs(&out, " "); bs(&out, r->b); bs(&out, " "); bs(&out, r->c); bs(&out, "\n"); n++;
        }
    }
    kn("dependents", n);
    return n ? accept() : abstain("no retained conclusion depends on that fact");
}

static int explain_iface(const char *q) {
    char *t[8], buf[96]; const char *via, *hit, *level = mind_find("user", "expertise");
    if (!cpy(buf, q, sizeof buf)) return refuse(GV3_ARGS, "query too long");
    if (gv_split(buf, t, 8, "") < 2) return abstain("explanation needs a subject and relation");
    hit = mind_chain(t[0], t[1], &via);
    if (!hit && mind_chain_exhausted()) return abstain("traversal capacity exhausted before a conclusion was found");
    if (!hit) return abstain("the omitted value is not derivable from retained facts");
    if (!level) level = mind_find("user", "level");
    ks("reconstructed", hit); if (via) ks("via", via);
    if (level && (gv_eq(level, "novice") || gv_eq(level, "beginner"))) {
        bs(&out, "explanation "); bs(&out, t[0]); bs(&out, " "); bs(&out, t[1]); bs(&out, " "); bs(&out, hit);
        if (via) { bs(&out, " because "); bs(&out, t[0]); bs(&out, " is related through "); bs(&out, via); }
        bs(&out, "\n");
        ks("complexity", "plain");
    } else {
        ks("complexity", level ? level : "standard");
    }
    ks("facts_unchanged", "1");
    return accept();
}

static int chain_iface(const char *q) {
    char *t[8], buf[96]; const char *via, *hit;
    if (!cpy(buf, q, sizeof buf)) return refuse(GV3_ARGS, "query too long");
    if (gv_split(buf, t, 8, "") < 2) return abstain("reconstruction needs a subject and relation");
    hit = mind_chain(t[0], t[1], &via);
    if (!hit && mind_chain_exhausted()) return abstain("traversal capacity exhausted before a conclusion was found");
    if (!hit) return abstain("the omitted value is not derivable from retained facts");
    ks("reconstructed", hit); if (via) ks("via", via);
    return accept();
}

static int gap_iface(const char *subj) {
    const char *rel[8]; u32 n = mind_gaps(subj, rel, 8), i;
    for (i = 0; i < n; i++) { bs(&out, "gap "); bs(&out, subj); bs(&out, " "); bs(&out, rel[i]); bs(&out, "\n"); }
    kn("gaps", n);
    return accept();
}

static int conflict_iface(void) {
    u32 a[16], b[16], n = mind_conflicts(a, b, 16), i;
    for (i = 0; i < n; i++) { emit_fact("left", a[i]); emit_fact("right", b[i]); }
    kn("conflicts", n);
    if (n) ks("uncertainty", "preserved");
    return accept();
}

static int rank_iface(void) {
    u32 i, j, best = 0, ties = 0; MindFact *pick = 0, *f;
    for (i = 0; i < mind_nfact(); i++) {
        u32 score = 0;
        f = mind_fact(i);
        if (!f) continue;
        for (j = 0; j < mind_nfact(); j++) {
            MindFact *g = mind_fact(j);
            if (g && gv_eq(g->s, f->s) && gv_eq(g->r, f->r) && gv_eq(g->o, f->o)) score++;
        }
        if (score > best) { best = score; pick = f; ties = 1; }
        else if (score && score == best) ties++;
    }
    if (!pick || !best) return abstain("no evidence is available to weigh");
    if (ties != 1) return abstain("independent evidence counts are tied");
    ks("selected", pick->o); kn("weight", best); ks("ranking", "independent-evidence");
    return accept();
}

static int tier_iface(void) {
    u32 i, high = 0, mid = 0, low = 0;
    if (!mind_nfact()) return abstain("no knowledge is stored to tier");
    for (i = 0; i < mind_nfact(); i++) {
        MindFact *f = mind_fact(i); const char *tier; u32 uses = 0, j;
        if (!f) continue;
        for (j = 0; j < mind_nfact(); j++) {
            MindFact *g = mind_fact(j);
            if (g && (gv_eq(g->s, f->s) || gv_eq(g->o, f->s) || gv_eq(g->s, f->o) || gv_eq(g->o, f->o))) uses++;
        }
        if (f->conf >= 900 && uses >= 2) { tier = "high"; high++; }
        else if (f->conf >= 700) { tier = "reliable"; mid++; }
        else { tier = "low"; low++; }
        bs(&out, "tier "); bs(&out, f->s); bs(&out, " "); bs(&out, f->r); bs(&out, " "); bs(&out, f->o);
        bs(&out, " "); bs(&out, tier); bs(&out, " conf "); bu(&out, f->conf); bs(&out, " uses "); bu(&out, uses); bs(&out, "\n");
    }
    kn("high", high); kn("reliable", mid); kn("low", low);
    return accept();
}

static int value_iface(void) {
    u32 i, n = 0;
    if (!mind_nfact()) return abstain("no learned concepts are stored to value");
    for (i = 0; i < mind_nfact(); i++) {
        MindFact *f = mind_fact(i); u32 j, seen = 0, uses = 0;
        if (!f) continue;
        for (j = 0; j < i; j++) { MindFact *g = mind_fact(j); if (g && gv_eq(g->s, f->s)) { seen = 1; break; } }
        if (seen) continue;
        for (j = 0; j < mind_nfact(); j++) {
            MindFact *g = mind_fact(j);
            if (g && (gv_eq(g->s, f->s) || gv_eq(g->o, f->s))) uses++;
        }
        bs(&out, "concept "); bs(&out, f->s); bs(&out, " usefulness "); bu(&out, uses * (f->conf ? f->conf : 1)); bs(&out, "\n");
        n++;
    }
    kn("valued", n);
    return n ? accept() : abstain("no learned concepts are stored to value");
}

static int rankhyp_iface(void) {
    u32 i, best = 0, pick = 0, ties = 0, n = mind_nhyp();
    if (!n) return abstain("no tentative hypotheses are stored to rank");
    for (i = 0; i < n; i++) {
        u32 score = mind_hyp_support(i);
        bs(&out, "hypothesis "); bs(&out, mind_hyp_s(i)); bs(&out, " "); bs(&out, mind_hyp_r(i)); bs(&out, " ");
        bs(&out, mind_hyp_o(i)); bs(&out, " support "); bu(&out, score); bs(&out, "\n");
        if (score > best) { best = score; pick = i; ties = 1; }
        else if (score == best) ties++;
    }
    kn("hypotheses", n); ks("ranking", "independent-evidence"); ks("alternatives_mode", "compared");
    if (!best) return abstain("no independent evidence counts support a hypothesis");
    if (ties != 1) return abstain("the leading hypotheses have equal independent evidence");
    ks("selected", mind_hyp_s(pick)); kn("support", best);
    ks("status", "tentative"); ks("verified", "0");
    return accept();
}

static int compress_iface(void) {
    u32 i, j, n = 0, dropped = 0, orig = mind_nfact(), before = mind_est_bytes(), after;
    for (i = 0; i < orig; i++) {
        MindFact *f = mind_fact(i); u32 c = 0, seen = 0;
        if (!f || gv_eq(f->r, "principle")) continue;
        for (j = 0; j < i; j++) {
            MindFact *g = mind_fact(j);
            if (g && gv_eq(g->r, f->r) && gv_eq(g->o, f->o)) { seen = 1; break; }
        }
        if (seen) continue;
        for (j = 0; j < orig; j++) {
            MindFact *g = mind_fact(j);
            if (g && gv_eq(g->r, f->r) && gv_eq(g->o, f->o) && !gv_eq(g->s, f->s)) c++;
        }
        if (c >= 1) {
            bs(&out, "principle "); bs(&out, f->r); bs(&out, " "); bs(&out, f->o);
            bs(&out, " support "); bu(&out, c + 1); bs(&out, "\n"); n++;
        }
    }
    for (i = mind_nfact(); i > 0; ) {
        MindFact *f = mind_fact(--i); const char *cls[8]; u32 nc, ci;
        char s[MIND_WMAX], r[MIND_WMAX], o[MIND_WMAX];
        if (!f || gv_eq(f->r, "is") || gv_eq(f->r, "isa") || gv_eq(f->r, "principle")) continue;
        cpy(s, f->s, MIND_WMAX); cpy(r, f->r, MIND_WMAX); cpy(o, f->o, MIND_WMAX);
        nc = mind_gather(s, "is", cls, 8);
        if (!nc) nc = mind_gather(s, "isa", cls, 8);
        for (ci = 0; ci < nc; ci++) {
            if (!cls[ci] || gv_eq(cls[ci], s)) continue;
            if (mind_have(cls[ci], r, o) && !mind_negates(s, r, o)) {
                u32 nDrop = mind_drop_triple(s, r, o);
                if (nDrop && !mind_prove(s, r, o, 0)) mind_add(s, r, o, "compressed-restore", 860);
                else if (nDrop) {
                    dropped += nDrop;
                    bs(&out, "dropped "); bs(&out, s); bs(&out, " "); bs(&out, r); bs(&out, " "); bs(&out, o);
                    bs(&out, " reconstructable-from "); bs(&out, cls[ci]); bs(&out, "\n");
                }
                break;
            }
        }
    }
    after = mind_est_bytes();
    {
        u32 checked = 0, failed = 0;
        for (i = 0; i < mind_nfact(); i++) {
            MindFact *f = mind_fact(i); const char *cls;
            u32 pj;
            if (!f || !(gv_eq(f->r, "is") || gv_eq(f->r, "isa"))) continue;
            cls = mind_find(f->s, "is");
            if (!cls) cls = mind_find(f->s, "isa");
            if (!cls) continue;
            for (pj = 0; pj < mind_nfact(); pj++) {
                MindFact *p = mind_fact(pj);
                if (!p || !gv_eq(p->s, cls) || gv_eq(p->r, "is") || gv_eq(p->r, "isa") ||
                    gv_eq(p->r, "kind") || gv_eq(p->r, "principle") || gv_eq(p->r, "owned_by") ||
                    gv_eq(p->r, "held_by")) continue;
                if (mind_negates(f->s, p->r, p->o)) {
                    bs(&out, "exception "); bs(&out, f->s); bs(&out, " "); bs(&out, p->r); bs(&out, " "); bs(&out, p->o); bs(&out, "\n");
                    continue;
                }
                checked++;
                bs(&out, "provenance "); bs(&out, f->s); bs(&out, " "); bs(&out, p->r); bs(&out, " "); bs(&out, p->o);
                bs(&out, " via "); bs(&out, cls); bs(&out, "\n");
                if (!mind_have(f->s, p->r, p->o) && !mind_prove(f->s, p->r, p->o, 0)) {
                    bs(&out, "unreconstructed "); bs(&out, f->s); bs(&out, " "); bs(&out, p->r); bs(&out, " "); bs(&out, p->o); bs(&out, "\n");
                    failed++;
                }
            }
        }
        kn("reconstruction_checked", checked); kn("reconstruction_failed", failed);
        ks("lossless_for_class_properties", failed ? "0" : "1");
    }
    kn("principles", n); kn("dropped", dropped);
    kn("bytes_before", before); kn("bytes_after", after);
    kn("bytes_saved", before > after ? before - after : 0);
    kn("facts", mind_nfact());
    return (n || dropped) ? accept() : abstain("no reconstructable duplicate knowledge could be compressed");
}

static int sensitive_iface(const char *goal) {
    u32 idx[32], n = mind_support(goal, idx, 32), i, j, pick = 0, best = 0;
    if (!n) return abstain("no stored assumption currently supports that conclusion");
    for (i = 0; i < n; i++) {
        MindFact *f = mind_fact(idx[i]); u32 unique = 1, impact;
        emit_fact("affects", idx[i]);
        if (!f) continue;
        for (j = 0; j < n; j++) {
            MindFact *g = mind_fact(idx[j]);
            if (i != j && g && gv_eq(g->s, f->s) && gv_eq(g->r, f->r) && gv_eq(g->o, f->o)) unique = 0;
            if (i != j && g && gv_eq(g->o, f->o) && gv_eq(g->r, f->r) && !gv_eq(g->s, f->s)) unique = 0;
        }
        impact = (unique ? 500 : 100) + (1000 - (f->conf > 1000 ? 1000 : f->conf));
        if (impact >= best) { best = impact; pick = i; }
    }
    {
        MindFact *f = mind_fact(idx[pick]);
        if (f) { ks("most_sensitive", f->s); ks("sensitive_relation", f->r); }
    }
    kn("supports", n); kn("impact", best);
    return accept();
}

static int reverse_iface(const char *goal) {
    char *tok[8], buf[96]; int k, ti; u32 i, c = 0; const char *target;
    if (!cpy(buf, goal, sizeof buf)) return refuse(GV3_ARGS, "reverse input too long");
    k = gv_split(buf, tok, 8, "");
    if (k < 1) return refuse(GV3_ARGS, "reverse reasoning needs a desired outcome");
    target = tok[k - 1];
    for (i = 0; i < mind_nfact(); i++) {
        MindFact *f = mind_fact(i);
        if (!f) continue;
        if (gv_eq(f->o, target) && (gv_eq(f->r, "causes") || gv_eq(f->r, "requires") || gv_eq(f->r, "enables") ||
            gv_eq(f->r, "needs") || gv_eq(f->r, "defines") || gv_eq(f->r, "is"))) {
            emit_fact("requires", i); c++;
        }
    }
    for (i = 0; i < mind_nrules(); i++) {
        MindRule *r = mind_rule(i);
        if (r && gv_eq(r->c, target)) {
            bs(&out, "requires "); bs(&out, r->a); bs(&out, " "); bs(&out, r->b); bs(&out, " "); bs(&out, r->c); bs(&out, "\n"); c++;
        }
    }
    for (ti = 0; ti < k; ti++) {
        const char *via = 0, *hit = mind_chain(tok[ti], "requires", &via);
        if (hit) { bs(&out, "needed "); bs(&out, tok[ti]); bs(&out, " requires "); bs(&out, hit); if (via) { bs(&out, " via "); bs(&out, via); } bs(&out, "\n"); c++; }
    }
    kn("conditions", c);
    return c ? accept() : abstain("no stored condition produces that outcome");
}

static int questions_iface(void) {
    u32 i, n = 0; const char *rel[8];
    for (i = 0; i < mind_nfact() && n < 12; i++) {
        MindFact *f = mind_fact(i); u32 g, j, seen = 0;
        if (!f) continue;
        for (j = 0; j < i; j++) { MindFact *h = mind_fact(j); if (h && gv_eq(h->s, f->s)) { seen = 1; break; } }
        if (seen) continue;
        g = mind_gaps(f->s, rel, 8);
        for (j = 0; j < g && n < 12; j++) {
            bs(&out, "question what "); bs(&out, f->s); bs(&out, " "); bs(&out, rel[j]); bs(&out, "\n"); n++;
        }
    }
    kn("questions", n);
    return n ? accept() : abstain("no unanswered structural questions were found");
}

static i64 parse_i(const char *s, int *ok) {
    u64 v = 0; int neg = 0; *ok = 0;
    if (*s == '-') { neg = 1; s++; }
    if (!gv_u64(s, &v)) return 0;
    *ok = 1; return neg ? -(i64)v : (i64)v;
}
static void emit_i(const char *k, i64 v) {
    bs(&out, k); bs(&out, " ");
    if (v < 0) { bs(&out, "-"); bu(&out, (u64)(-v)); } else bu(&out, (u64)v);
    bs(&out, "\n");
}

static i64 xgcd(i64 a, i64 b) {
    if (a < 0) a = -a; if (b < 0) b = -b;
    while (b) { i64 t = a % b; a = b; b = t; }
    return a ? a : 1;
}
static void emit_ratio_x(i64 num, i64 den) {
    i64 g;
    if (!den) { bs(&out, "undefined"); return; }
    if (den < 0) { num = -num; den = -den; }
    g = xgcd(num, den); if (g > 1) { num /= g; den /= g; }
    if (num < 0) { bs(&out, "-"); bu(&out, (u64)(-num)); } else bu(&out, (u64)num);
    if (den != 1) { bs(&out, "/"); bu(&out, (u64)den); }
}

static int interp_iface(const char *in) {
    char args[96], *t[8]; int k, oka, okb; i64 a, b;
    if (!cpy(args, in, sizeof args)) return refuse(GV3_ARGS, "interpolate input too long");
    k = gv_split(args, t, 8, "");
    if (k < 2) return refuse(GV3_ARGS, "interpolate needs two endpoints");
    a = parse_i(t[0], &oka); b = parse_i(t[1], &okb);
    if (oka && okb) {
        bs(&out, "mid "); emit_ratio_x(a + b, 2); bs(&out, "\n");
        ks("kind", "numeric");
        return accept();
    }
    {
        const char *path[16]; u32 pn = 0, step; const char *cur = t[0];
        const char *rel = 0;
        path[pn++] = cur;
        for (step = 0; step < 15; step++) {
            const char *nxt = 0; u32 fi;
            for (fi = 0; fi < mind_nfact() && !nxt; fi++) {
                MindFact *f = mind_fact(fi);
                if (!f) continue;
                if ((!rel || gv_eq(rel, "before")) && gv_eq(f->s, cur) && gv_eq(f->r, "before")) { nxt = f->o; rel = "before"; }
                else if ((!rel || gv_eq(rel, "before")) && gv_eq(f->o, cur) && gv_eq(f->r, "after")) { nxt = f->s; rel = "before"; }
                else if ((!rel || gv_eq(rel, "above")) && gv_eq(f->s, cur) && gv_eq(f->r, "above")) { nxt = f->o; rel = "above"; }
                else if ((!rel || gv_eq(rel, "above")) && gv_eq(f->o, cur) && gv_eq(f->r, "below")) { nxt = f->s; rel = "above"; }
            }
            if (!nxt || gv_eq(nxt, t[0])) break;
            cur = nxt;
            path[pn++] = cur;
            if (gv_eq(cur, t[k - 1])) break;
        }
        if (pn >= 3 && gv_eq(path[pn - 1], t[k - 1])) {
            ks("mid", path[pn / 2]); ks("kind", "conceptual"); if (rel) ks("via", rel);
            kn("chain", pn);
            return accept();
        }
    }
    {
        const char *ka = mind_find(t[0], "is"), *kb = mind_find(t[k - 1], "is");
        if (ka && kb && gv_eq(ka, kb)) { ks("mid", ka); ks("kind", "shared-class"); return accept(); }
    }
    return abstain("no intermediate numeric or conceptual point is established between those endpoints");
}

static int extra_iface(const char *in) {
    char *bodybuf = XT->body; char *body = bodybuf, *line, *tok[16]; i64 v[16]; int n = 0, ok, i, arith = 1, geom = 1, quad = 1;
    if (!cpy(bodybuf, in, sizeof XT->body)) return refuse(GV3_CAPACITY, "extrapolation input too long");
    while ((line = gv_line(&body)) != 0 && n < 16) {
        int k = gv_split(line, tok, 16, ""), j;
        if (k > 1) {
            for (j = 0; j < k && n < 16; j++) { v[n] = parse_i(tok[j], &ok); if (!ok) return abstain("extrapolation needs integer observations"); n++; }
        } else {
            v[n] = parse_i(line, &ok); if (!ok) return abstain("extrapolation needs integer observations"); n++;
        }
    }
    if (n < 2) return abstain("extrapolation needs at least two observations");
    for (i = 2; i < n; i++) if (v[i] - v[i - 1] != v[1] - v[0]) arith = 0;
    if (v[0] == 0) geom = 0;
    for (i = 1; geom && i < n; i++) if (v[i - 1] == 0 || v[i] * v[0] != v[i - 1] * v[1]) geom = 0;
    if (n < 3) quad = 0;
    for (i = 3; quad && i < n; i++) if ((v[i] - v[i - 1]) - (v[i - 1] - v[i - 2]) != (v[2] - v[1]) - (v[1] - v[0])) quad = 0;
    {
        int fibok = n >= 3, alts;
        i64 d2 = 0;
        if (n >= 3) {
            for (i = 2; i < n; i++) if (v[i] != v[i - 1] + v[i - 2]) fibok = 0;
        } else fibok = 0;
        if (quad && n >= 3) d2 = (v[2] - v[1]) - (v[1] - v[0]);
        {
            i64 cand[8]; u32 nc = 0, ci; const char *prin = 0; i64 induced = 0; u32 degree = 0;
            if (arith) { emit_i("candidate_constant_difference", v[n - 1] + (v[1] - v[0])); cand[nc++] = v[n - 1] + (v[1] - v[0]); prin = "constant-difference"; }
            if (geom && v[n - 2]) { emit_i("candidate_constant_ratio", v[n - 1] * v[1] / v[0]); cand[nc++] = v[n - 1] * v[1] / v[0]; if (!prin) prin = "constant-ratio"; }
            if (fibok) { emit_i("candidate_fibonacci_sum", v[n - 1] + v[n - 2]); cand[nc++] = v[n - 1] + v[n - 2]; if (!prin) prin = "fibonacci-sum"; }
            if (quad) { emit_i("candidate_constant_second_difference", v[n - 1] + (v[n - 1] - v[n - 2]) + d2); cand[nc++] = v[n - 1] + (v[n - 1] - v[n - 2]) + d2; if (!prin) prin = "constant-second-difference"; }
            if (genesis_structure_next(v, (u32)n, &induced, &degree)) { emit_i("candidate_structural", induced); cand[nc++] = induced; if (!prin) prin = "structural-induction"; }
            else if (genesis_structure_recur(v, (u32)n, &induced)) { emit_i("candidate_recurrence", induced); cand[nc++] = induced; if (!prin) prin = "linear-recurrence"; }
            alts = (int)nc;
            kn("alternatives", (u64)alts); ks("uncertainty", alts > 1 ? "1" : "0");
            ks("alternatives_mode", "compared");
            if (!nc) return abstain("the observations do not follow a constant difference, ratio, Fibonacci sum or second difference");
            for (ci = 1; ci < nc; ci++) if (cand[ci] != cand[0])
                return abstain("alternative sequence explanations disagree on the next value");
            emit_i("next", cand[0]); ks("principle", prin ? prin : "agreed-induction");
            if (prin && gv_eq(prin, "structural-induction")) kn("degree", degree);
            return accept();
        }
    }
}

static int weight_pick(const char *in, int high) {
    char *bodybuf = XT->body; char *body = bodybuf, *line, *best = 0; u64 bestw = high ? 0 : ~0ull, w;
    char *bestname = XT->bestname; u32 ties = 0;
    if (!cpy(bodybuf, in, sizeof XT->body)) return refuse(GV3_CAPACITY, "option list too long");
    bestname[0] = 0;
    while ((line = gv_line(&body)) != 0) {
        char *t[16]; int k = gv_split(line, t, 16, ""), i;
        if (k >= 4 && (k % 2) == 0) {
            for (i = 0; i + 1 < k; i += 2) {
                if (!gv_u64(t[i + 1], &w)) continue;
                if (!best || (high ? w > bestw : w < bestw)) { best = t[i]; bestw = w; cpy(bestname, t[i], MIND_WMAX); best = bestname; ties = 1; }
                else if (w == bestw) ties++;
            }
        } else if (k >= 2 && gv_u64(t[1], &w)) {
            if (!best || (high ? w > bestw : w < bestw)) { best = t[0]; bestw = w; cpy(bestname, t[0], MIND_WMAX); best = bestname; ties = 1; }
            else if (w == bestw) ties++;
        }
    }
    if (!best) {
        u32 i;
        for (i = 0; i < mind_nfact(); i++) {
            MindFact *f = mind_fact(i);
            if (!f || (!gv_eq(f->r, "priority") && !gv_eq(f->r, "cost") && !gv_eq(f->r, "weight"))) continue;
            if (!gv_u64(f->o, &w) && !gv_u64(f->s, &w)) continue;
            if (gv_eq(f->r, "cost") ? !high : high) {
                if (!best || (high ? w > bestw : w < bestw)) { cpy(bestname, f->s, MIND_WMAX); best = bestname; bestw = w; ties = 1; }
                else if (w == bestw) ties++;
            }
        }
    }
    if (!best) return abstain("named options with integer weights are required");
    if (ties != 1) return abstain("the leading options have equal independent weights");
    ks("selected", best); kn("weight", bestw);
    return accept();
}

static int has_word(const char *text, const char *w) {
    u32 n = gv_len(w), i;
    if (!text || !w || !n) return 0;
    for (i = 0; text[i]; i++) {
        u32 j = 0;
        if (i && text[i - 1] != ' ') continue;
        while (w[j] && text[i + j] == w[j]) j++;
        if (j == n && (text[i + j] == 0 || text[i + j] == ' ' || text[i + j] == '?')) return 1;
    }
    return 0;
}

static int route_iface(const char *text) {
    u32 n = gv_len(text), nums = 0, i;
    for (i = 0; i < n; i++) if (text[i] >= '0' && text[i] <= '9') nums++;
    if (!n) return abstain("no routing features were present");
    if (has_word(text, "why") || has_word(text, "cause") || has_word(text, "causes")) ks("method", "causal");
    else if (gv_starts(text, "if ") || gv_starts(text, "all ") || has_word(text, "therefore")) ks("method", "deduce");
    else if (has_word(text, "image") || has_word(text, "png") || has_word(text, "jpeg") || has_word(text, "ocr")) ks("method", "see");
    else if (has_word(text, "code") || has_word(text, "function") || has_word(text, "compile")) ks("method", "code");
    else if (nums >= 3) ks("method", "pattern");
    else if (nums) ks("method", "math");
    else if (has_word(text, "who") || has_word(text, "where") || has_word(text, "when") || has_word(text, "how")) ks("method", "relational");
    else { ks("method", "retrieve"); return retrieve_iface(text); }
    return accept();
}

static int mininfo_iface(const char *q) {
    char *t[8], buf[96]; const char *via = 0, *hit;
    int k;
    if (!cpy(buf, q, sizeof buf) || (k = gv_split(buf, t, 8, "")) < 1) return abstain("minimum-information reasoning needs a query");
    if (k >= 2 && mind_find(t[0], t[1])) { ks("needed", "none"); ks("answer", mind_find(t[0], t[1])); return accept(); }
    if (k >= 2 && (hit = mind_chain(t[0], t[1], &via)) != 0) {
        ks("needed", "none"); ks("answer", hit); if (via) ks("via", via); return accept();
    }
    if (k >= 2) {
        bs(&out, "needed "); bs(&out, t[0]); bs(&out, " "); bs(&out, t[1]); bs(&out, " ?\n");
        kn("missing", 1);
        return accept();
    }
    {
        const char *rel[8]; u32 n = mind_gaps(t[0], rel, 8), i;
        if (!n) { ks("needed", "none"); return accept(); }
        for (i = 0; i < n; i++) { bs(&out, "needed "); bs(&out, t[0]); bs(&out, " "); bs(&out, rel[i]); bs(&out, " ?\n"); }
        kn("missing", n);
        return accept();
    }
}

static int map_iface(void) {
    u32 i;
    for (i = 0; i < mind_nfact(); i++) emit_fact("edge", i);
    kn("edges", mind_nfact());
    return mind_nfact() ? accept() : abstain("no conceptual map can be built from empty knowledge");
}

static int generate_iface(const char *brief) {
    char *text = XT->text;
    if (!mind_generate(brief, text, sizeof XT->text)) return abstain("generation needs grounded facts overlapping the brief");
    ks("text", text); ks("grounding", "session-facts"); ks("status", "generated"); ks("verified", "0");
    return accept();
}

static int literature_iface(void) {
    char *buf = XT->lit; u32 n = mind_literature(buf, sizeof XT->lit);
    if (!n) return abstain("literature synthesis needs overlapping findings from retained sources");
    bn(&out, buf, gv_len(buf)); kn("findings", n);
    return accept();
}

static int hypothesize_iface(const char *obs) {
    char *buf = XT->hyp; u32 n = mind_hypothesize(obs, buf, sizeof XT->hyp);
    if (!n) return abstain("no tentative hypothesis could be formed from the observations");
    bn(&out, buf, gv_len(buf)); kn("hypotheses", n); ks("status", "tentative"); ks("verified", "0");
    ks("alternatives_mode", "sequential");
    return accept();
}

static int experiment_iface(const char *var) {
    u32 i, controls = 0;
    if (!var[0]) return abstain("experimental design needs a variable");
    for (i = 0; i < mind_nfact(); i++) {
        MindFact *f = mind_fact(i);
        if (f && !gv_eq(f->s, var) && !gv_eq(f->o, var)) {
            bs(&out, "control "); bs(&out, f->s); bs(&out, "\n"); controls++;
            if (controls == 8) break;
        }
    }
    ks("vary", var); kn("controls", controls);
    return controls ? accept() : abstain("no independent recorded variables are available to control");
}

#define g_crgb (XT->crgb)
static u32 crd32(const u8 *p) { return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24); }
static u32 crd16(const u8 *p) { return (u32)p[0] | ((u32)p[1] << 8); }
static int ppm_into(char *b, u32 n, u32 *w, u32 *h) {
    u32 i = 2, vals[3], vi = 0, x;
    if (n < 8 || b[0] != 'P' || b[1] != '6') return 0;
    while (i < n && vi < 3) {
        while (i < n && (gv_isspace((u8)b[i]) || b[i] == '#')) { if (b[i] == '#') while (i < n && b[i] != '\n') i++; else i++; }
        if (i >= n || b[i] < '0' || b[i] > '9') return 0;
        vals[vi] = 0; while (i < n && b[i] >= '0' && b[i] <= '9') vals[vi] = vals[vi] * 10 + (u32)(b[i++] - '0');
        vi++;
    }
    if (i < n && gv_isspace((u8)b[i])) i++;
    *w = vals[0]; *h = vals[1];
    if (!*w || !*h || vals[2] != 255 || i + (*w) * (*h) * 3 > n || (*w) * (*h) * 3 > COMPOSE_RGBMAX) return 0;
    for (x = 0; x < (*w) * (*h) * 3; x++) g_crgb[x] = (u8)b[i + x];
    return 1;
}
static int bmp_into(u8 *b, u32 n, u32 *w, u32 *h) {
    u32 off, bw, bh, bpp, y, x, stride;
    if (n < 54 || b[0] != 'B' || b[1] != 'M') return 0;
    off = crd32(b + 10); bw = crd32(b + 18); bh = crd32(b + 22); bpp = crd16(b + 28);
    if (!bw || !bh || bpp != 24 || crd32(b + 30) != 0) return 0;
    stride = (bw * 3 + 3) & ~3u;
    if (off + stride * bh > n || bw * bh * 3 > COMPOSE_RGBMAX) return 0;
    for (y = 0; y < bh; y++) {
        u8 *row = b + off + (bh - 1 - y) * stride;
        for (x = 0; x < bw; x++) {
            u32 d = (y * bw + x) * 3;
            g_crgb[d] = row[x * 3 + 2]; g_crgb[d + 1] = row[x * 3 + 1]; g_crgb[d + 2] = row[x * 3];
        }
    }
    *w = bw; *h = bh;
    return 1;
}
static int load_compose(const char *path, u32 *w, u32 *h) {
    wchar_t *wp; u32 n = 0; char *b;
    if (!path || !path[0]) return 0;
    wp = gv_wide(path); if (!wp) return 0;
    b = gv_read(wp, 4u << 20, &n); gv_free(wp);
    if (!b) return 0;
    if (ppm_into(b, n, w, h) || bmp_into((u8 *)b, n, w, h) || gv3_image_decode((u8 *)b, n, g_crgb, COMPOSE_RGBMAX, w, h)) {
        gv_free(b); return 1;
    }
    gv_free(b); return 0;
}
static const char *dom_name(u32 r, u32 g, u32 b) {
    if (r > g + 30 && r > b + 30) return "red";
    if (g > r + 30 && g > b + 30) return "green";
    if (b > r + 30 && b > g + 30) return "blue";
    if (r > 200 && g > 200 && b > 200) return "white";
    if (r < 40 && g < 40 && b < 40) return "black";
    return "mixed";
}
static int compose_iface(const char *path) {
    u32 w, h, i, left = 0, right = 0, top = 0, bot = 0, dark = 0, tmass[9], cx = 0, cy = 0, minl = 765, maxl = 0;
    u64 sx = 0, sy = 0, mass = 0;
    if (!path[0]) return refuse(GV3_ARGS, "compose needs an image path");
    if (!load_compose(path, &w, &h)) return abstain("composition needs a decoded PPM, BMP, JPEG or PNG image");
    gv_zero(tmass, sizeof tmass);
    for (i = 0; i < w * h; i++) {
        u32 x = i % w, y = i / w, lum = (u32)g_crgb[i * 3] + g_crgb[i * 3 + 1] + g_crgb[i * 3 + 2];
        u32 tx = x * 3 / w, ty = y * 3 / h, ink = lum < 600;
        if (lum < minl) minl = lum; if (lum > maxl) maxl = lum;
        if (!ink) continue;
        dark++;
        if (x < w / 2) left++; else right++;
        if (y < h / 2) top++; else bot++;
        if (tx > 2) tx = 2; if (ty > 2) ty = 2;
        tmass[ty * 3 + tx]++;
        sx += x; sy += y; mass++;
    }
    cx = mass ? (u32)(sx / mass) : w / 2; cy = mass ? (u32)(sy / mass) : h / 2;
    kn("width", w); kn("height", h); kn("ink", dark);
    kn("left_mass", left); kn("right_mass", right); kn("top_mass", top); kn("bottom_mass", bot);
    kn("center_x", cx); kn("center_y", cy); kn("contrast", maxl > minl ? maxl - minl : 0);
    kn("third_00", tmass[0]); kn("third_11", tmass[4]); kn("third_22", tmass[8]);
    ks("balance", left > right + right / 4 ? "left-heavy" : right > left + left / 4 ? "right-heavy" : "balanced");
    ks("vertical", top > bot + bot / 4 ? "top-heavy" : bot > top + top / 4 ? "bottom-heavy" : "balanced");
    ks("hierarchy", tmass[4] >= dark / 4 && dark ? "center-dominant" : "distributed");
    ks("evidence", "decoded-pixels");
    return dark ? accept() : abstain("the image has no measurable compositional mass");
}
static int aesthetic_iface(const char *path, int *dirty) {
    u32 w, h, i, r = 0, g = 0, b = 0; const char *dom, *stored;
    if (!path[0]) return refuse(GV3_ARGS, "aesthetic needs an image path");
    if (!load_compose(path, &w, &h)) return abstain("aesthetic consistency needs a decoded image");
    for (i = 0; i < w * h; i++) { r += g_crgb[i * 3]; g += g_crgb[i * 3 + 1]; b += g_crgb[i * 3 + 2]; }
    r /= w * h; g /= w * h; b /= w * h; dom = dom_name(r, g, b);
    stored = mind_find("identity", "palette");
    ks("palette", dom); kn("mean_r", r); kn("mean_g", g); kn("mean_b", b);
    if (!stored) {
        if (!mind_add("identity", "palette", dom, "aesthetic", 900)) return refuse(GV3_CAPACITY, "session fact capacity exhausted");
        if (dirty) *dirty = 1; ks("recorded", "1"); return accept();
    }
    ks("stored", stored); ks("consistent", gv_eq(stored, dom) ? "1" : "0");
    return gv_eq(stored, dom) ? accept() : abstain("the image palette departs from the established visual identity");
}
static int story_iface(void) {
    u32 i, n = 0, conflicts = 0;
    for (i = 0; i < mind_nfact(); i++) {
        MindFact *f = mind_fact(i);
        if (!f) continue;
        if (gv_eq(f->r, "character") || gv_eq(f->r, "event") || gv_eq(f->r, "setting") || gv_eq(f->r, "rule") ||
            gv_eq(f->r, "says") || gv_eq(f->r, "then") || gv_eq(f->s, "character") || gv_eq(f->s, "event") ||
            gv_eq(f->o, "character") || gv_eq(f->o, "event") || gv_eq(f->o, "setting") || gv_eq(f->o, "rule")) {
            emit_fact("narrative", i); n++;
        }
    }
    {
        u32 a[8], b[8], c = mind_conflicts(a, b, 8), k;
        for (k = 0; k < c; k++) {
            MindFact *fa = mind_fact(a[k]), *fb = mind_fact(b[k]);
            if (fa && fb && (gv_eq(fa->r, "rule") || gv_eq(fb->r, "rule") || gv_eq(fa->r, "event") || gv_eq(fb->r, "event"))) {
                emit_fact("continuity-conflict", a[k]); conflicts++;
            }
        }
    }
    kn("narrative_facts", n); kn("continuity_conflicts", conflicts);
    if (!n) return abstain("no established characters, events or world rules are stored");
    if (conflicts) return abstain("later events violate established narrative rules");
    return accept();
}
static int resumeart_iface(void) {
    u32 i, n = 0;
    for (i = 0; i < mind_nfact(); i++) {
        MindFact *f = mind_fact(i);
        if (!f) continue;
        if (gv_eq(f->r, "style") || gv_eq(f->r, "palette") || gv_eq(f->r, "character") || gv_eq(f->r, "rule") ||
            gv_eq(f->r, "decided") || gv_eq(f->s, "identity") || gv_eq(f->src, "aesthetic") || gv_eq(f->src, "style")) {
            emit_fact("retained", i); n++;
        }
    }
    kn("artistic_decisions", n);
    return n ? accept() : abstain("no unfinished creative decisions are stored to resume");
}
static int constraint_ok(const char *brief, const char *text) {
    char buf[256], *t[16]; int k, i, need = 0, met = 0;
    if (!cpy(buf, brief, sizeof buf)) return 0;
    k = gv_split(buf, t, 16, "");
    for (i = 0; i + 1 < k; i++) if (gv_eq(t[i], "must") || gv_eq(t[i], "without") || gv_eq(t[i], "keep")) {
        need++;
        if (gv_eq(t[i], "without")) {
            if (!gv_starts(text, t[i + 1])) {
                const char *p = text; int hit = 0;
                while (*p) { if (gv_starts(p, t[i + 1])) { hit = 1; break; } p++; }
                if (!hit) met++;
            }
        } else {
            const char *p = text; int hit = 0;
            while (*p) { if (gv_starts(p, t[i + 1])) { hit = 1; break; } p++; }
            if (hit || mind_find(t[i + 1], "is") || mind_have(brief, "is", t[i + 1])) met++;
        }
    }
    kn("constraints", (u64)need); kn("satisfied", (u64)met);
    return !need || met == need;
}
static int create_iface(const char *brief) {
    char *text = XT->text;
    if (!brief[0]) return refuse(GV3_ARGS, "create needs a brief and constraints");
    if (!mind_generate(brief, text, sizeof XT->text)) return generate_iface(brief);
    ks("text", text); ks("grounding", "session-facts");
    if (!constraint_ok(brief, text)) return abstain("generated content violated a stated constraint");
    ks("status", "generated"); ks("verified", "0");
    return accept();
}
static int variants_iface(const char *brief) {
    u32 idx[16], n, i, produced = 0, cap = mind_alts() > 2 ? mind_alts() : 2;
    if (!brief[0]) return refuse(GV3_ARGS, "variants needs a creative brief");
    n = mind_overlap(brief, idx, 16);
    if (n < 2) return abstain("design-space exploration needs at least two grounded alternatives");
    if (cap > 8) cap = 8;
    for (i = 0; i < n && produced < cap; i++) {
        MindFact *f = mind_fact(idx[i]); u32 j; int dup = 0;
        if (!f) continue;
        XT->seen[produced][0] = 0;
        {
            u32 m = 0; const char *p;
            p = f->s; while (*p && m + 1 < 256) XT->seen[produced][m++] = *p++;
            if (m + 1 < 256) XT->seen[produced][m++] = ' ';
            p = f->r; while (*p && m + 1 < 256) XT->seen[produced][m++] = *p++;
            if (m + 1 < 256) XT->seen[produced][m++] = ' ';
            p = f->o; while (*p && m + 1 < 256) XT->seen[produced][m++] = *p++;
            XT->seen[produced][m] = 0;
        }
        for (j = 0; j < produced; j++) if (gv_eq(XT->seen[j], XT->seen[produced])) dup = 1;
        if (dup) continue;
        bs(&out, "variant "); bu(&out, produced); bs(&out, " "); bs(&out, XT->seen[produced]); bs(&out, "\n");
        produced++;
    }
    kn("variants", produced);
    return produced >= 2 ? accept() : abstain("the brief did not yield meaningfully distinct solutions");
}
static int vary_iface(const char *brief) {
    char *text = XT->text; u32 i, changed = 0;
    const char *keep = 0;
    if (!brief[0]) return refuse(GV3_ARGS, "vary needs a brief");
    if (!mind_generate(brief, text, sizeof XT->text)) return abstain("variation needs a grounded original");
    for (i = 0; i < mind_nfact(); i++) {
        MindFact *f = mind_fact(i);
        if (f && (gv_eq(f->r, "keep") || gv_eq(f->r, "essential"))) { keep = f->o; break; }
    }
    ks("original", text);
    for (i = 0; i < mind_nfact(); i++) {
        MindFact *f = mind_fact(i);
        if (!f || (keep && gv_eq(f->o, keep))) continue;
        if (gv_eq(f->r, "color") || gv_eq(f->r, "style") || gv_eq(f->r, "palette")) {
            bs(&out, "variation "); bs(&out, f->s); bs(&out, " "); bs(&out, f->r); bs(&out, " shifted\n");
            changed++; if (changed == 2) break;
        }
    }
    if (!changed) { ks("variation", text); ks("changed", "surface-order"); }
    if (keep) ks("preserved", keep);
    kn("variations", changed ? changed : 1);
    return accept();
}
static int style_iface(const char *brief) {
    char *text = XT->text; u32 i, n = 0; const char *style = mind_find("voice", "style");
    if (!style) style = mind_find("style", "is");
    for (i = 0; i < mind_nfact(); i++) {
        MindFact *f = mind_fact(i);
        if (f && (gv_eq(f->r, "style") || gv_eq(f->src, "style"))) { emit_fact("style", i); n++; }
    }
    if (!mind_generate(brief[0] ? brief : "style", text, sizeof XT->text) && !n)
        return abstain("communication style needs stored style facts or a grounded brief");
    if (text[0]) ks("content", text);
    if (style) ks("style", style);
    ks("facts_unchanged", "1");
    kn("style_facts", n);
    return (n || text[0]) ? accept() : abstain("no communication style is stored");
}
static int world_iface(const char *spec, int *dirty) {
    char buf[128], *t[8]; int k, i; u32 added = 0; const char *biome = 0, *climate = 0, *water = 0, *life = 0;
    if (!cpy(buf, spec, sizeof buf)) return refuse(GV3_ARGS, "world specification too long");
    k = gv_split(buf, t, 8, "");
    if (k < 1) return refuse(GV3_ARGS, "world needs an abstract specification");
    biome = t[0];
    if (gv_eq(biome, "desert")) { climate = "arid"; water = "scarce"; life = "sparse"; }
    else if (gv_eq(biome, "forest")) { climate = "temperate"; water = "rivers"; life = "dense"; }
    else if (gv_eq(biome, "ocean") || gv_eq(biome, "sea")) { climate = "maritime"; water = "abundant"; life = "aquatic"; }
    else if (gv_eq(biome, "tundra")) { climate = "cold"; water = "ice"; life = "hardy"; }
    else if (gv_eq(biome, "city")) { climate = "urban"; water = "piped"; life = "dense"; }
    else { climate = k >= 2 ? t[1] : "unspecified"; water = k >= 3 ? t[2] : "local"; life = "adapted"; }
    if (mind_find(biome, "climate") && !gv_eq(mind_find(biome, "climate"), climate))
        return abstain("the generated climate contradicts an established world rule");
    if (!mind_add(biome, "biome", biome, "world", 900) || !mind_add(biome, "climate", climate, "world", 880) ||
        !mind_add(biome, "water", water, "world", 880) || !mind_add(biome, "life", life, "world", 880))
        return refuse(GV3_CAPACITY, "session fact capacity exhausted");
    added = 4;
    for (i = 1; i < k; i++) if (mind_add(biome, "feature", t[i], "world", 860)) added++;
    if (dirty) *dirty = 1;
    ks("biome", biome); ks("climate", climate); ks("water", water); ks("life", life);
    kn("world_facts", added); ks("consistent", "1");
    return accept();
}
static int crossmedium_iface(const char *args, int *dirty) {
    char buf[256], *t[8]; int k; u32 w, h, i, r = 0, g = 0, b = 0; char *text = XT->text;
    if (!cpy(buf, args, sizeof buf)) return refuse(GV3_ARGS, "crossmedium input too long");
    k = gv_split(buf, t, 8, "");
    if (k < 1) return refuse(GV3_ARGS, "crossmedium needs text or an image path");
    if (load_compose(t[0], &w, &h)) {
        const char *dom;
        for (i = 0; i < w * h; i++) { r += g_crgb[i * 3]; g += g_crgb[i * 3 + 1]; b += g_crgb[i * 3 + 2]; }
        r /= w * h; g /= w * h; b /= w * h; dom = dom_name(r, g, b);
        bs(&out, "written a "); bs(&out, dom); bs(&out, " image "); bu(&out, w); bs(&out, " by "); bu(&out, h); bs(&out, "\n");
        if (k >= 2 && gv_len(t[1]) > 4 && t[1][gv_len(t[1]) - 4] == '.') {
            u8 *wav = XT->wav; u32 wn = 0; wchar_t *wp;
            char line[96]; u32 m = 0; const char *p = "a ";
            while (*p && m + 1 < sizeof line) line[m++] = *p++;
            p = dom; while (*p && m + 1 < sizeof line) line[m++] = *p++;
            p = " image"; while (*p && m + 1 < sizeof line) line[m++] = *p++;
            line[m] = 0;
            if (gv3_wav_speak(line, wav, sizeof XT->wav, &wn)) {
                wp = gv_wide(t[1]);
                if (wp && gv_write(wp, wav, wn)) { ks("audio", t[1]); kn("audio_bytes", wn); }
                gv_free(wp);
            }
        }
        ks("from", "image"); ks("to", k >= 2 ? "audiovisual" : "written");
        return accept();
    }
    if (!mind_generate(args, text, sizeof XT->text)) return abstain("cross-medium adaptation needs grounded text or a decoded image");
    ks("written", text);
    {
        const char *col = 0;
        for (i = 0; i < mind_nfact(); i++) {
            MindFact *f = mind_fact(i);
            if (f && (gv_eq(f->r, "color") || gv_eq(f->r, "is")) &&
                (gv_eq(f->o, "red") || gv_eq(f->o, "green") || gv_eq(f->o, "blue") || gv_eq(f->o, "white") || gv_eq(f->o, "black")))
                col = f->o;
        }
        if (col) ks("visual", col);
        else ks("visual", "ungrounded-color");
    }
    if (k >= 2 && !mind_add("concept", "visual", t[0], "crossmedium", 840)) return refuse(GV3_CAPACITY, "session fact capacity exhausted");
    if (dirty && k >= 2) *dirty = 1;
    ks("from", "written"); ks("to", "visual");
    return accept();
}
static int access_iface(const char *brief) {
    char *text = XT->text; const char *req = mind_find("access", "needs"); u32 i, n = 0;
    if (!req) req = mind_find("user", "needs");
    if (!mind_generate(brief[0] ? brief : mind_focus(), text, sizeof XT->text) && !mind_nfact())
        return abstain("accessibility adaptation needs stored content");
    for (i = 0; i < mind_nfact(); i++) {
        MindFact *f = mind_fact(i);
        if (f && (gv_eq(f->s, "access") || gv_eq(f->r, "needs") || gv_eq(f->src, "access"))) { emit_fact("requirement", i); n++; }
    }
    if (!req && !n) return abstain("no accessibility requirement is stored");
    if (req && (gv_eq(req, "short") || gv_eq(req, "brief"))) {
        u32 m = 0; while (text[m] && m < 80) m++; text[m] = 0;
        ks("presentation", "short");
    } else if (req && gv_eq(req, "list")) ks("presentation", "list");
    else ks("presentation", req ? req : "plain");
    if (text[0]) ks("content", text);
    kn("requirements", n);
    return accept();
}

static int serialize_iface(void) {
    char *a = XT->ser_a, *b = XT->ser_b; u32 n = mind_sorted_facts(a, sizeof XT->ser_a), m;
    if (!n && mind_nfact()) return refuse(GV3_CAPACITY, "sorted serialization overflowed");
    m = mind_sorted_facts(b, sizeof XT->ser_b);
    bn(&out, a, gv_len(a));
    ks("serialization", "subject-relation-object");
    ks("order", "lexicographic");
    ks("identical", (n == m && gv_eq(a, b)) ? "1" : "0");
    ks("deterministic_execution", (n == m && gv_eq(a, b)) ? "reproduced" : "diverged");
    return mind_nfact() ? ((n == m && gv_eq(a, b)) ? accept() : abstain("repeated serialization diverged")) : abstain("no facts are stored to serialize");
}

static int idle_iface(void) {
    const char *rel[8]; u32 gaps = 0; const char *focus = mind_focus();
    kn("facts", mind_nfact());
    if (focus && focus[0]) { ks("focus", focus); gaps = mind_gaps(focus, rel, 8); }
    kn("open_gaps", gaps);
    if (!mind_nfact() && (!focus || !focus[0])) {
        ks("compute", "suspended"); ks("workload", "none");
        return accept();
    }
    if (gaps) { ks("compute", "ready"); ks("workload", "unresolved-gaps"); return accept(); }
    ks("compute", "idle"); ks("workload", "retained-only");
    return accept();
}

static int units_iface(const char *in) {
    char *t[8], buf[96]; int k; const char *factor, *da, *db;
    if (!cpy(buf, in, sizeof buf)) return refuse(GV3_ARGS, "units input too long");
    k = gv_split(buf, t, 8, "");
    if (k >= 6 && gv_eq(t[0], "check")) {
        da = mind_find(t[2], "dimension"); db = mind_find(t[5], "dimension");
        if (!da) da = mind_find(t[2], "is");
        if (!db) db = mind_find(t[5], "is");
        if (!da || !db) return abstain("dimensional reasoning needs stored dimensions for both units");
        ks("left_unit", t[2]); ks("right_unit", t[5]); ks("left_dimension", da); ks("right_dimension", db); ks("operation", t[3]);
        if (gv_eq(t[3], "add") || gv_eq(t[3], "sub") || gv_eq(t[3], "plus") || gv_eq(t[3], "minus")) {
            if (!gv_eq(da, db)) return abstain("addition and subtraction require matching physical dimensions");
            ks("consistent", "1"); return accept();
        }
        if (gv_eq(t[3], "mul") || gv_eq(t[3], "times") || gv_eq(t[3], "div") || gv_eq(t[3], "divide")) {
            bs(&out, "result_dimension "); bs(&out, da); bs(&out, gv_eq(t[3], "div") || gv_eq(t[3], "divide") ? "/" : "*"); bs(&out, db); bs(&out, "\n");
            ks("consistent", "1"); return accept();
        }
        return abstain("dimensional check needs add, sub, mul or div");
    }
    if (k < 4) return refuse(GV3_ARGS, "units needs value unit value unit, or check value unit op value unit");
    if (gv_eq(t[1], t[3])) { ks("unit", t[1]); ks("value", t[0]); ks("converted", t[2]); return gv_eq(t[0], t[2]) ? accept() : abstain("equal units require equal quantities"); }
    factor = mind_find(t[1], "factor");
    if (factor && mind_have(t[1], "converts", t[3])) {
        int oka, okf; i64 val = parse_i(t[0], &oka), fac = parse_i(factor, &okf);
        ks("from", t[1]); ks("to", t[3]); ks("factor", factor);
        if (oka && okf) { emit_i("converted", val * fac); return accept(); }
        return accept();
    }
    da = mind_find(t[1], "dimension"); db = mind_find(t[3], "dimension");
    if (da && db && !gv_eq(da, db)) return abstain("the quantities do not share a physical dimension");
    return abstain("the quantities do not share a physical unit or a stored conversion");
}

static int analogy_iface(const char *obs) {
    u32 i, j, n = 0;
    if (gv3_map_count() <= 0) {
        u32 mapped = 0;
        for (i = 0; i < mind_nfact(); i++) {
            MindFact *f = mind_fact(i);
            if (f && (gv_eq(f->r, "maps") || gv_eq(f->r, "transfers") || gv_eq(f->r, "analogous"))) mapped = 1;
        }
        if (!mapped) return abstain("cross-domain transfer needs a retained mapping");
    }
    if (obs && obs[0]) {
        for (i = 0; i < mind_nfact(); i++) {
            MindFact *f = mind_fact(i);
            if (!f || (!gv_eq(f->s, obs) && !gv_eq(f->o, obs) && !gv_eq(f->r, obs))) continue;
            for (j = 0; j < mind_nfact(); j++) {
                MindFact *g = mind_fact(j);
                if (!g || gv_eq(g->s, f->s) || !gv_eq(g->r, f->r)) continue;
                bs(&out, "analogy "); bs(&out, f->s); bs(&out, " "); bs(&out, f->r); bs(&out, " "); bs(&out, f->o);
                bs(&out, " like "); bs(&out, g->s); bs(&out, " "); bs(&out, g->r); bs(&out, " "); bs(&out, g->o); bs(&out, "\n");
                ks("principle", f->r); n++;
                if (n >= 8) break;
            }
            if (n >= 8) break;
        }
    } else {
        for (i = 0; i < mind_nfact() && n < 8; i++) {
            MindFact *f = mind_fact(i);
            if (!f) continue;
            for (j = i + 1; j < mind_nfact(); j++) {
                MindFact *g = mind_fact(j);
                if (!g || gv_eq(g->s, f->s) || !gv_eq(g->r, f->r) || gv_eq(g->o, f->o)) continue;
                bs(&out, "analogy "); bs(&out, f->s); bs(&out, " "); bs(&out, f->r); bs(&out, " like "); bs(&out, g->s); bs(&out, "\n");
                ks("principle", f->r); n++; break;
            }
        }
    }
    kn("analogies", n);
    return n ? accept() : abstain("no transferable relation is shared across distinct subjects");
}

static int isolate_iface(const char *var) {
    u32 i, n = 0;
    for (i = 0; i < mind_nfact(); i++) {
        MindFact *f = mind_fact(i);
        if (!f) continue;
        if (var[0] && !gv_eq(f->s, var) && !gv_eq(f->o, var)) continue;
        if (gv_eq(f->r, "variable") || gv_eq(f->r, "input") || gv_eq(f->r, "depends") || gv_eq(f->r, "affects") ||
            gv_eq(f->r, "controls") || gv_eq(f->r, "causes") || gv_eq(f->r, "requires")) {
            emit_fact("isolate", i); n++;
        }
    }
    kn("variables", n);
    return n ? accept() : abstain("no stored variables or controlling relations were found");
}

static int researchgap_iface(void) {
    u32 i, n = 0, docs = 0;
    for (i = 0; i < mind_nfact(); i++) {
        MindFact *f = mind_fact(i); const char *rel[8]; u32 g, k;
        if (!f) continue;
        if (!(gv_eq(f->src, "literature") || gv_eq(f->src, "document") || gv_eq(f->r, "finding") || gv_eq(f->r, "reports"))) continue;
        docs++;
        g = mind_gaps(f->s, rel, 8);
        for (k = 0; k < g && n < 12; k++) {
            bs(&out, "gap "); bs(&out, f->s); bs(&out, " "); bs(&out, rel[k]); bs(&out, "\n"); n++;
        }
    }
    kn("literature_facts", docs); kn("gaps", n);
    return n ? accept() : abstain("no unanswered literature gaps were found in retained sources");
}

static int bottleneck_iface(void) {
    u32 i, best = 0; const char *pick = 0;
    for (i = 0; i < mind_nfact(); i++) {
        MindFact *f = mind_fact(i); u32 j, deg = 0;
        if (!f) continue;
        if (!(gv_eq(f->r, "blocks") || gv_eq(f->r, "waits") || gv_eq(f->r, "bottleneck") || gv_eq(f->r, "step") || gv_eq(f->r, "then") || gv_eq(f->r, "before"))) continue;
        for (j = 0; j < mind_nfact(); j++) {
            MindFact *g = mind_fact(j);
            if (g && (gv_eq(g->s, f->s) || gv_eq(g->o, f->s))) deg++;
        }
        bs(&out, "process "); bs(&out, f->s); bs(&out, " "); bs(&out, f->r); bs(&out, " "); bs(&out, f->o); bs(&out, " degree "); bu(&out, deg); bs(&out, "\n");
        if (deg >= best) { best = deg; pick = f->s; }
    }
    if (!pick) return abstain("no documented workflow steps are stored");
    ks("bottleneck", pick); kn("degree", best);
    return accept();
}

static int debt_iface(void) {
    u32 i, n = 0, best = 0; const char *pick = 0;
    for (i = 0; i < mind_nfact(); i++) {
        MindFact *f = mind_fact(i); u32 score;
        if (!f) continue;
        if (!(gv_eq(f->r, "debt") || gv_eq(f->r, "todo") || gv_eq(f->r, "complexity") || gv_eq(f->r, "hotspot") || gv_eq(f->r, "risk"))) continue;
        score = f->conf;
        if (f->o[0] >= '0' && f->o[0] <= '9') { u64 v = 0; if (gv_u64(f->o, &v) && v < 100000) score = (u32)v; }
        bs(&out, "debt "); bs(&out, f->s); bs(&out, " "); bs(&out, f->r); bs(&out, " "); bs(&out, f->o); bs(&out, " score "); bu(&out, score); bs(&out, "\n");
        if (!pick || score >= best) { best = score; pick = f->s; }
        n++;
    }
    kn("items", n);
    if (!n) return abstain("no measurable maintenance items are stored");
    ks("priority", pick); kn("score", best);
    return accept();
}

static int expire_iface(void) {
    char *buf = XT->expb; u32 n = mind_expired(buf, sizeof XT->expb);
    if (n) bn(&out, buf, gv_len(buf));
    kn("expired", n);
    return n ? accept() : abstain("no time-sensitive facts have passed their recorded expiry");
}

static int delta_iface(const char *other) {
    char *buf = XT->deltab; u32 n;
    if (!other[0]) return refuse(GV3_ARGS, "delta needs another session name");
    n = mind_delta_from(other, buf, sizeof XT->deltab);
    if (!buf[0] && !n) return abstain("the other session could not be compared");
    bn(&out, buf, gv_len(buf)); kn("changes", n);
    return accept();
}

static int inherit_iface(const char *args, int *dirty) {
    char *t[8], buf[96]; int k, n;
    if (!cpy(buf, args, sizeof buf)) return refuse(GV3_ARGS, "inherit input too long");
    k = gv_split(buf, t, 8, "");
    if (k < 1) return refuse(GV3_ARGS, "inherit needs a source session");
    n = mind_inherit_from(t[0], k >= 2 ? t[1] : "");
    if (n <= 0) return abstain("no matching facts could be inherited from that session");
    kn("inherited", (u64)n); if (dirty) *dirty = 1;
    return accept();
}

static int tree_iface(void) {
    u32 i, n = mind_nrules();
    if (!n) return abstain("no stored rules are available to form a decision tree");
    for (i = 0; i < n; i++) {
        MindRule *r = mind_rule(i);
        if (!r) continue;
        bs(&out, "if "); bs(&out, r->a); bs(&out, " "); bs(&out, r->b); bs(&out, " then "); bs(&out, r->c); bs(&out, "\n");
    }
    kn("branches", n);
    return accept();
}

static int uncertainty_iface(const char *goal) {
    u32 idx[32], n = mind_support(goal, idx, 32), i, weak = 1000;
    if (!n) return abstain("uncertainty needs stored support for the goal");
    for (i = 0; i < n; i++) {
        MindFact *f = mind_fact(idx[i]);
        emit_fact("support", idx[i]);
        if (f && f->conf < weak) weak = f->conf;
    }
    kn("propagated_confidence", weak); kn("supports", n);
    if (weak < 700) ks("uncertainty", "high");
    else if (weak < 900) ks("uncertainty", "moderate");
    else ks("uncertainty", "low");
    return accept();
}

static int diminish_iface(const char *in) {
    char *bodybuf = XT->body; char *body = bodybuf, *line; i64 v[16]; int n = 0, ok, i, shrink = 0;
    if (!cpy(bodybuf, in, sizeof XT->body)) return refuse(GV3_CAPACITY, "series too long");
    while ((line = gv_line(&body)) != 0 && n < 16) { v[n] = parse_i(line, &ok); if (!ok) return abstain("diminishing-return detection needs integer observations"); n++; }
    if (n < 3) return abstain("diminishing returns need at least three observations");
    for (i = 2; i < n; i++) {
        i64 d1 = v[i - 1] - v[i - 2], d2 = v[i] - v[i - 1];
        if (d1 < 0) d1 = -d1; if (d2 < 0) d2 = -d2;
        if (d2 < d1) shrink++;
    }
    kn("shrinking_steps", (u64)shrink); kn("observations", (u64)n);
    ks("diminishing", shrink == n - 2 ? "1" : "0");
    return shrink ? accept() : abstain("the series does not show diminishing returns");
}

static int pareto_iface(const char *in) {
    char *bodybuf = XT->body; char *body = bodybuf, *line; char name[16][MIND_WMAX]; i64 a[16], b[16]; int n = 0, i, j, keep;
    if (!cpy(bodybuf, in, sizeof XT->body)) return refuse(GV3_CAPACITY, "option list too long");
    while ((line = gv_line(&body)) != 0 && n < 16) {
        char *t[8]; int k = gv_split(line, t, 8, ""), oka, okb;
        if (k < 3) continue;
        if (!cpy(name[n], t[0], MIND_WMAX)) continue;
        a[n] = parse_i(t[1], &oka); b[n] = parse_i(t[2], &okb);
        if (!oka || !okb) return abstain("pareto options need name objective-a objective-b");
        n++;
    }
    if (n < 2) return abstain("pareto discovery needs at least two scored alternatives");
    keep = 0;
    for (i = 0; i < n; i++) {
        int dominated = 0;
        for (j = 0; j < n; j++) if (i != j && a[j] >= a[i] && b[j] >= b[i] && (a[j] > a[i] || b[j] > b[i])) dominated = 1;
        if (!dominated) { bs(&out, "frontier "); bs(&out, name[i]); bs(&out, "\n"); keep++; }
    }
    kn("frontier", (u64)keep);
    return keep ? accept() : abstain("no non-dominated alternative was found");
}

static int multiobj_iface(const char *in) {
    char *bodybuf = XT->body; char *body = bodybuf, *line; int n = 0;
    if (!cpy(bodybuf, in, sizeof XT->body)) return refuse(GV3_CAPACITY, "objective list too long");
    while ((line = gv_line(&body)) != 0) {
        char *t[8]; int k = gv_split(line, t, 8, "");
        if (k < 2) continue;
        bs(&out, "objective "); bs(&out, t[0]); bs(&out, " "); bs(&out, t[1]); bs(&out, "\n"); n++;
    }
    kn("objectives", (u64)n);
    ks("collapsed", "0");
    return n >= 2 ? accept() : abstain("multi-objective reasoning needs at least two named objectives");
}

static int oppcost_iface(const char *in) {
    char *bodybuf = XT->body; char *body = bodybuf, *line; i64 bestv = 0, selv = 0; int n = 0, ok, have_sel = 0, have_best = 0;
    char *bestn = XT->bestn, *seln = XT->seln;
    if (!cpy(bodybuf, in, sizeof XT->body)) return refuse(GV3_CAPACITY, "option list too long");
    bestn[0] = seln[0] = 0;
    while ((line = gv_line(&body)) != 0) {
        char *t[8]; int k = gv_split(line, t, 8, ""); i64 v;
        if (k < 2) continue;
        v = parse_i(t[k - 1], &ok); if (!ok) continue;
        n++;
        if (gv_eq(t[0], "selected") && k >= 3) { cpy(seln, t[1], MIND_WMAX); selv = v; have_sel = 1; }
        else if (gv_eq(t[0], "selected")) { cpy(seln, "selected", MIND_WMAX); selv = v; have_sel = 1; }
        if (!have_best || v > bestv) { bestv = v; have_best = 1; cpy(bestn, gv_eq(t[0], "selected") && k >= 3 ? t[1] : t[0], MIND_WMAX); }
    }
    if (n < 2 || !have_best) return abstain("opportunity cost needs a selected option and at least one alternative");
    if (!have_sel) return abstain("mark the chosen option with a selected line");
    ks("selected", seln); emit_i("selected_value", selv); ks("best_alternative", bestn); emit_i("best_value", bestv);
    emit_i("opportunity_cost", bestv > selv ? bestv - selv : 0);
    return accept();
}

static int reversible_iface(const char *act) {
    const char *hit;
    if (!act[0]) return refuse(GV3_ARGS, "reversibility needs an action");
    hit = mind_find(act, "reversible");
    if (hit && (gv_eq(hit, "yes") || gv_eq(hit, "1") || gv_eq(hit, "true"))) { ks("reversible", "1"); return accept(); }
    if (hit && (gv_eq(hit, "no") || gv_eq(hit, "0") || gv_eq(hit, "false"))) { ks("reversible", "0"); return accept(); }
    hit = mind_find(act, "permanent");
    if (hit && (gv_eq(hit, "yes") || gv_eq(hit, "1"))) { ks("reversible", "0"); ks("kind", "permanent"); return accept(); }
    hit = mind_find(act, "is");
    if (hit && (gv_eq(hit, "reversible") || gv_eq(hit, "permanent"))) { ks("kind", hit); ks("reversible", gv_eq(hit, "reversible") ? "1" : "0"); return accept(); }
    return abstain("no stored reversibility classification exists for that action");
}

static int policy_iface(const char *claim) {
    char *t[8], buf[96]; int k; u32 i;
    if (!cpy(buf, claim, sizeof buf)) return refuse(GV3_ARGS, "claim too long");
    k = gv_split(buf, t, 8, "");
    if (k < 1) return abstain("policy evaluation needs a recommendation");
    for (i = 0; i < mind_nfact(); i++) {
        MindFact *f = mind_fact(i); int u;
        if (!f || !gv_eq(f->s, "policy") || !gv_eq(f->r, "forbids")) continue;
        for (u = 0; u < k; u++) if (gv_eq(t[u], f->o)) {
            ks("policy", "forbids"); ks("object", f->o); return abstain("the recommendation violates a stored policy");
        }
    }
    ks("policy", "no-recorded-violation");
    return accept();
}

static int outcome_iface(const char *in) {
    const char *pred = mind_find("decision", "predicted"), *obs = mind_find("decision", "observed");
    char *t[8], buf[96]; int k;
    if (cpy(buf, in, sizeof buf)) {
        k = gv_split(buf, t, 8, "");
        if (k >= 2) { pred = t[0]; obs = t[1]; }
    }
    if (!pred || !obs) return abstain("outcome evaluation needs a prediction and an observation");
    ks("predicted", pred); ks("observed", obs);
    ks("match", gv_eq(pred, obs) ? "1" : "0");
    return gv_eq(pred, obs) ? accept() : abstain("the observed outcome differs from the prediction");
}

static int reproduce_token(const char *w, int *method, int *data, int *result) {
    if (gv_eq(w, "method") || gv_eq(w, "protocol") || gv_eq(w, "procedure")) *method = 1;
    if (gv_eq(w, "data") || gv_eq(w, "observation") || gv_eq(w, "observations") || gv_eq(w, "dataset")) *data = 1;
    if (gv_eq(w, "result") || gv_eq(w, "results") || gv_eq(w, "measured") || gv_eq(w, "outcome")) *result = 1;
    return *method && *data && *result;
}

static int reproduce_iface(const char *doc) {
    char *tmp = XT->tmp; char *t[32]; int n, i, method = 0, data = 0, result = 0; u32 f;
    if (doc && doc[0]) {
        if (!cpy(tmp, doc, sizeof XT->tmp)) return refuse(GV3_ARGS, "research note too long");
        n = gv_split(tmp, t, 32, "");
        for (i = 0; i < n; i++) reproduce_token(t[i], &method, &data, &result);
    }
    for (f = 0; f < mind_nfact(); f++) {
        MindFact *fact = mind_fact(f);
        if (!fact) continue;
        reproduce_token(fact->s, &method, &data, &result);
        reproduce_token(fact->r, &method, &data, &result);
        reproduce_token(fact->o, &method, &data, &result);
    }
    kn("method", (u64)method); kn("data", (u64)data); kn("result", (u64)result);
    if (method && data && result) { ks("reproducible", "supported"); return accept(); }
    return abstain("independent reproduction needs method, data and result documentation");
}

static int originality_iface(const char *brief) {
    u32 idx[32], n = mind_overlap(brief, idx, 32), facts = mind_nfact();
    kn("overlap", n); kn("facts", facts);
    if (!facts) return abstain("originality needs retained reference knowledge");
    kn("similarity_permille", n * 1000 / (facts > 32 ? 32 : facts));
    ks("originality", n * 2 < facts ? "higher" : "lower");
    return accept();
}

static int negotiate_iface(const char *req) {
    static const char *const have[] = {
        "retrieve", "deduce", "hypothesize", "verify", "persist", "session",
        "ask", "tell", "summarize", "translate", "pair", "compose", "story", "world",
        "create", "variants", "vary", "style", "aesthetic", "crossmedium", "math", "solve",
        "code", "see", "ocr", "speech", "parallel", "keep"
    };
    char *t[16], buf[256]; int k, i, j, hit = 0, nHave = (int)(sizeof have / sizeof have[0]);
    if (!cpy(buf, req, sizeof buf)) return refuse(GV3_ARGS, "capability list too long");
    k = gv_split(buf, t, 16, ",");
    if (k < 2) k = gv_split(buf, t, 16, "");
    if (k < 1) return abstain("negotiation needs requested capability names");
    for (i = 0; i < k; i++) {
        int ok = 0;
        for (j = 0; j < nHave; j++) if (gv_eq(t[i], have[j])) ok = 1;
        if (!ok && known(t[i])) ok = 1;
        if (ok) { bs(&out, "supported "); bs(&out, t[i]); bs(&out, "\n"); hit++; }
        else { bs(&out, "unsupported "); bs(&out, t[i]); bs(&out, "\n"); }
    }
    kn("mutual", (u64)hit);
    return hit ? accept() : abstain("no mutually supported capability was identified");
}

static int semantic_iface(const char *q) {
    u32 idx[32], n = mind_activate(q, idx, 32), i, overlap = mind_overlap(q, 0, 32);
    for (i = 0; i < n; i++) emit_fact(i < overlap ? "hit" : "related", idx[i]);
    kn("hits", overlap); kn("activated", n); kn("facts", mind_nfact());
    ks("activation", "sparse");
    return n ? accept() : abstain("no active-session fact overlaps the query by term, kind or neighborhood");
}

static int sparse_iface(const char *q) {
    u32 idx[32], n = mind_activate(q, idx, 32), i, total = mind_nfact();
    for (i = 0; i < n; i++) emit_fact("active", idx[i]);
    kn("activated", n); kn("skipped", total > n ? total - n : 0); kn("facts", total);
    return n ? accept() : abstain("no sparse knowledge region matched the query");
}

static int remind_iface(const char *q) {
    u32 idx[32], n = mind_activate(q && q[0] ? q : mind_focus(), idx, 32), i, best = 0, pick = 0;
    if (!n) return abstain("no previously supplied fact is relevant to the current task");
    for (i = 0; i < n; i++) {
        MindFact *f = mind_fact(idx[i]);
        emit_fact("reminder", idx[i]);
        if (f && (i == 0 || f->conf > best)) { best = f->conf; pick = idx[i]; }
    }
    emit_fact("primary", pick); kn("reminders", n);
    return accept();
}

static int compat_iface(const char *in) {
    char *t[8], buf[96]; int k; u32 i, missing = 0, shared = 0;
    if (!cpy(buf, in, sizeof buf)) return refuse(GV3_ARGS, "compat input too long");
    k = gv_split(buf, t, 8, "");
    if (k < 2) return refuse(GV3_ARGS, "compat needs current and proposed interface names");
    for (i = 0; i < mind_nfact(); i++) {
        MindFact *f = mind_fact(i); u32 j; int found = 0;
        if (!f || !gv_eq(f->s, t[0])) continue;
        for (j = 0; j < mind_nfact(); j++) {
            MindFact *g = mind_fact(j);
            if (g && gv_eq(g->s, t[1]) && gv_eq(g->r, f->r) && gv_eq(g->o, f->o)) found = 1;
        }
        if (found) shared++;
        else { bs(&out, "missing "); bs(&out, f->r); bs(&out, " "); bs(&out, f->o); bs(&out, "\n"); missing++; }
    }
    kn("shared", shared); kn("missing", missing);
    return missing ? abstain("the proposed interface drops documented behavior") : (shared ? accept() : abstain("no documented interface facts were found"));
}

static int spec_rel(const char *r) {
    return gv_eq(r, "documented") || gv_eq(r, "architecture") || gv_eq(r, "specified") ||
           gv_eq(r, "expected") || gv_eq(r, "spec") || gv_eq(r, "documents") || gv_eq(r, "requires");
}
static int impl_rel(const char *r) {
    return gv_eq(r, "implemented") || gv_eq(r, "actual") || gv_eq(r, "observed") ||
           gv_eq(r, "code") || gv_eq(r, "does") || gv_eq(r, "realized");
}
static int subject_has_impl(const char *subj, const char *obj) {
    u32 i;
    for (i = 0; i < mind_nfact(); i++) {
        MindFact *f = mind_fact(i);
        if (f && gv_eq(f->s, subj) && impl_rel(f->r) && gv_eq(f->o, obj)) return 1;
        if (f && gv_eq(f->s, subj) && gv_eq(f->r, "is") && gv_eq(f->o, obj)) return 1;
    }
    return 0;
}

static int drift_iface(const char *subj) {
    u32 i, n = 0, drift = 0;
    if (!subj[0]) return refuse(GV3_ARGS, "drift needs a subject");
    for (i = 0; i < mind_nfact(); i++) {
        MindFact *f = mind_fact(i);
        if (!f || !gv_eq(f->s, subj) || !spec_rel(f->r)) continue;
        n++;
        if (!subject_has_impl(subj, f->o)) { bs(&out, "drift "); bs(&out, f->r); bs(&out, " "); bs(&out, f->o); bs(&out, "\n"); drift++; }
    }
    kn("checked", n); kn("drift", drift);
    return drift ? abstain("implementation diverges from documented architecture") : (n ? accept() : abstain("no documented architecture facts are stored"));
}

static int docsync_iface(const char *subj) {
    u32 i, stale = 0, n = 0;
    if (!subj[0]) return refuse(GV3_ARGS, "docsync needs a subject");
    for (i = 0; i < mind_nfact(); i++) {
        MindFact *f = mind_fact(i);
        if (!f || !gv_eq(f->s, subj) || !spec_rel(f->r)) continue;
        n++;
        if (!subject_has_impl(subj, f->o)) { bs(&out, "stale "); bs(&out, f->o); bs(&out, "\n"); stale++; }
    }
    kn("docs", n); kn("stale", stale);
    return stale ? abstain("documentation no longer matches implemented behavior") : (n ? accept() : abstain("no documentation facts are stored"));
}

static int reqtrace_iface(const char *req) {
    u32 i, n = 0;
    if (!req[0]) return refuse(GV3_ARGS, "reqtrace needs a requirement name");
    for (i = 0; i < mind_nfact(); i++) {
        MindFact *f = mind_fact(i);
        if (f && (gv_eq(f->s, req) || gv_eq(f->o, req)) &&
            (gv_eq(f->r, "implemented-by") || gv_eq(f->r, "requires") || gv_eq(f->r, "traces") ||
             gv_eq(f->r, "realized-by") || impl_rel(f->r) || spec_rel(f->r))) {
            emit_fact("trace", i); n++;
        }
    }
    kn("traces", n);
    return n ? accept() : abstain("no implementation trace is stored for that requirement");
}

static int scenarios_iface(const char *in) {
    char *bodybuf = XT->body; char *body = bodybuf, *line; char best[MIND_WMAX]; i64 bestv = 0; int n = 0, ok, have = 0; u32 ties = 0;
    if (!cpy(bodybuf, in, sizeof XT->body)) return refuse(GV3_CAPACITY, "scenario list too long");
    best[0] = 0;
    while ((line = gv_line(&body)) != 0) {
        char *t[8]; int k = gv_split(line, t, 8, ""); i64 v;
        if (k < 2) continue;
        v = parse_i(t[k - 1], &ok); if (!ok) continue;
        bs(&out, "scenario "); bs(&out, t[0]); bs(&out, " "); 
        if (v < 0) { bs(&out, "-"); bu(&out, (u64)(-v)); } else bu(&out, (u64)v);
        bs(&out, "\n"); n++;
        if (!have || v > bestv) { bestv = v; have = 1; cpy(best, t[0], MIND_WMAX); ties = 1; }
        else if (v == bestv) ties++;
    }
    if (n < 2) return abstain("scenario comparison needs at least two scored alternatives");
    if (ties != 1) return abstain("the leading scenarios have equal scores");
    ks("preferred", best); kn("compared", (u64)n);
    return accept();
}

static int crossdept_iface(const char *in) {
    char *t[8], buf[96]; char *a = XT->cd_a, *b = XT->cd_b; u32 na, nb, shared = 0; int k;
    if (!cpy(buf, in, sizeof buf)) return refuse(GV3_ARGS, "crossdept input too long");
    k = gv_split(buf, t, 8, "");
    if (k < 2) return refuse(GV3_ARGS, "crossdept needs two session names");
    na = mind_session_dump(t[0], a, sizeof XT->cd_a); nb = mind_session_dump(t[1], b, sizeof XT->cd_b);
    if (!na || !nb) return abstain("both department sessions must contain stored facts");
    {
        char *ca = a, *la; char *bwork = XT->cd_w;
        while ((la = gv_line(&ca)) != 0) {
            char *cb, *lb;
            if (!cpy(bwork, b, sizeof XT->cd_w)) break;
            cb = bwork;
            while ((lb = gv_line(&cb)) != 0) if (gv_eq(la, lb)) { bs(&out, "shared "); bs(&out, la); bs(&out, "\n"); shared++; break; }
        }
    }
    kn("left", na); kn("right", nb); kn("shared", shared);
    return accept();
}

static int timing_iface(const char *goal) {
    u32 gaps = 0, i; const char *rel[8];
    if (goal[0]) gaps = mind_gaps(goal, rel, 8);
    else for (i = 0; i < mind_nfact(); i++) { MindFact *f = mind_fact(i); if (f && f->conf < 700) gaps++; }
    kn("open_gaps", gaps);
    if (gaps) { ks("timing", "wait"); return accept(); }
    ks("timing", "act");
    return accept();
}

static int sensitivity_iface(const char *in) {
    char *t[8], buf[96]; int k, ok; i64 base, delta, bumped; const char *stored;
    if (!cpy(buf, in, sizeof buf)) return refuse(GV3_ARGS, "sensitivity input too long");
    k = gv_split(buf, t, 8, "");
    if (k < 2) return refuse(GV3_ARGS, "sensitivity needs expression and delta");
    delta = parse_i(t[k - 1], &ok); if (!ok) return abstain("sensitivity delta must be an integer");
    bumped = parse_i(t[0], &ok);
    if (ok) {
        base = bumped; bumped += delta;
        emit_i("base", base); emit_i("bumped", bumped);
        emit_i("delta_out", bumped > base ? bumped - base : base - bumped);
        return accept();
    }
    if (gv3_eval(t[0], 0, &base) == 0) {
        char pert[96]; u32 i = 0, start = 0, saw = 0; i64 first = 0, alt;
        while (t[0][i] && !saw) {
            if (t[0][i] == '-' && t[0][i + 1] >= '0' && t[0][i + 1] <= '9' && (i == 0 || t[0][i - 1] < '0' || t[0][i - 1] > '9')) {
                start = i; i++; first = 0;
                while (t[0][i] >= '0' && t[0][i] <= '9') first = first * 10 + (t[0][i++] - '0');
                first = -first; saw = 1; break;
            }
            if (t[0][i] >= '0' && t[0][i] <= '9') {
                start = i; first = 0;
                while (t[0][i] >= '0' && t[0][i] <= '9') first = first * 10 + (t[0][i++] - '0');
                saw = 1; break;
            }
            i++;
        }
        if (saw && start < sizeof pert) {
            u32 p = 0, pos = 0, nnum = 0, best_at = start; i64 best_delta = 0; i64 bumpedv = first + delta;
            char bestp[96]; bestp[0] = 0;
            while (p < start && p + 1 < sizeof pert) { pert[p] = t[0][p]; p++; }
            if (bumpedv < 0 && p + 1 < sizeof pert) { pert[p++] = '-'; bumpedv = -bumpedv; }
            {
                char dig[24]; int d = 24; u64 u = (u64)bumpedv;
                do { dig[--d] = (char)('0' + u % 10); u /= 10; } while (u);
                while (d < 24 && p + 1 < sizeof pert) pert[p++] = dig[d++];
            }
            while (t[0][i] && p + 1 < sizeof pert) pert[p++] = t[0][i++];
            pert[p] = 0;
            if (!gv3_eval(pert, 0, &alt)) {
                best_delta = alt > base ? alt - base : base - alt;
                cpy(bestp, pert, sizeof bestp); nnum = 1;
            }
            pos = 0;
            while (t[0][pos]) {
                u32 nstart = pos; i64 val = 0; int neg = 0;
                if (t[0][pos] == '-' && t[0][pos + 1] >= '0' && t[0][pos + 1] <= '9' && (pos == 0 || t[0][pos - 1] < '0' || t[0][pos - 1] > '9')) {
                    neg = 1; pos++;
                }
                if (t[0][pos] < '0' || t[0][pos] > '9') { pos++; continue; }
                if (!neg && pos && t[0][pos - 1] >= '0' && t[0][pos - 1] <= '9') { pos++; continue; }
                while (t[0][pos] >= '0' && t[0][pos] <= '9') val = val * 10 + (t[0][pos++] - '0');
                if (neg) val = -val;
                if (nstart == start) continue;
                {
                    u32 q = 0, rpos = pos; i64 nv = val + delta, ad;
                    while (q < nstart && q + 1 < sizeof pert) { pert[q] = t[0][q]; q++; }
                    if (nv < 0 && q + 1 < sizeof pert) { pert[q++] = '-'; nv = -nv; }
                    {
                        char dig[24]; int d = 24; u64 u = (u64)nv;
                        do { dig[--d] = (char)('0' + u % 10); u /= 10; } while (u);
                        while (d < 24 && q + 1 < sizeof pert) pert[q++] = dig[d++];
                    }
                    while (t[0][rpos] && q + 1 < sizeof pert) pert[q++] = t[0][rpos++];
                    pert[q] = 0;
                    if (!gv3_eval(pert, 0, &alt)) {
                        ad = alt > base ? alt - base : base - alt;
                        bs(&out, "var "); bu(&out, nnum); bs(&out, " delta ");
                        if (ad < 0) { bs(&out, "-"); bu(&out, (u64)(-ad)); } else bu(&out, (u64)ad);
                        bs(&out, "\n");
                        if (ad >= best_delta) { best_delta = ad; best_at = nstart; cpy(bestp, pert, sizeof bestp); }
                        nnum++;
                    }
                }
            }
            if (nnum) {
                emit_i("base", base);
                if (!gv3_eval(bestp, 0, &alt)) emit_i("bumped", alt);
                emit_i("delta_out", best_delta);
                ks("perturbed", bestp);
                kn("variables", nnum);
                kn("most_sensitive_at", best_at);
                return accept();
            }
        }
    }
    stored = mind_find(t[0], "value");
    if (!stored) stored = mind_find(t[0], "is");
    if (stored) {
        base = parse_i(stored, &ok);
        if (ok) {
            bumped = base + delta;
            ks("input", t[0]); emit_i("base", base); emit_i("bumped", bumped);
            emit_i("delta_out", bumped > base ? bumped - base : base - bumped);
            return accept();
        }
    }
    if (gv3_eval(t[0], 0, &base)) return abstain("sensitivity needs a numeric input, stored value or integer expression");
    emit_i("base", base);
    ks("perturbed", "0");
    return accept();
}

static int precision_iface(const char *in) {
    char *t[8], buf[96]; int k; u64 v, need = 0;
    if (!cpy(buf, in, sizeof buf)) return refuse(GV3_ARGS, "precision input too long");
    k = gv_split(buf, t, 8, "");
    if (k < 1 || !gv_u64(t[0], &v)) return abstain("precision needs an integer value");
    if (k >= 2) gv_u64(t[1], &need);
    kn("value", v);
    if (need && v > 0) {
        u32 digits = 0; u64 x = v; while (x) { digits++; x /= 10; }
        kn("digits", digits); kn("required", need);
        ks("precision", digits >= need ? "sufficient" : "insufficient");
        return digits >= need ? accept() : abstain("the stored integer does not meet the required precision");
    }
    ks("precision", "integer");
    return accept();
}

static int complexity_iface(const char *task) {
    u32 i, facts = 0, rules = mind_nrules();
    if (!task[0]) return refuse(GV3_ARGS, "complexity needs a task name");
    for (i = 0; i < mind_nfact(); i++) {
        MindFact *f = mind_fact(i);
        if (f && (gv_eq(f->s, task) || gv_eq(f->o, task))) facts++;
    }
    kn("related_facts", facts); kn("rules", rules);
    ks("estimate", facts + rules > 12 ? "high" : facts + rules > 4 ? "moderate" : "low");
    return accept();
}

static int apidoc_iface(char *in) {
    char *line; u32 n = 0;
    while ((line = gv_line(&in)) != 0) {
        char *t[8]; int k = gv_split(line, t, 8, "");
        if (k < 2) continue;
        if (!mind_add(t[0], "api", t[1], "apidoc", 860)) return refuse(GV3_CAPACITY, "session fact capacity exhausted");
        bs(&out, "api "); bs(&out, t[0]); bs(&out, " "); bs(&out, t[1]); bs(&out, "\n"); n++;
    }
    kn("documented", n);
    return n ? accept() : abstain("apidoc needs lines of name operation");
}

static int buildcfg_iface(const char *flag) {
    u32 i, n = 0;
    if (!flag[0]) return refuse(GV3_ARGS, "buildcfg needs a configuration flag");
    for (i = 0; i < mind_nfact(); i++) {
        MindFact *f = mind_fact(i);
        if (f && gv_eq(f->s, flag) && (gv_eq(f->r, "enables") || gv_eq(f->r, "disables") || gv_eq(f->r, "sets"))) {
            emit_fact("config", i); n++;
        }
    }
    kn("effects", n);
    return n ? accept() : abstain("no stored build-configuration effects match that flag");
}

static int capabilities_iface(void) {
    ks("state", "isolated-sessions-shared-core");
    ks("session", mind_session());
    ks("think", mind_think_name());
    ks("available", "ask tell reason route retrieve chain gaps support rank generate literature hypothesize semantic-conflict expire delta inherit pareto compat drift summarize translate pair ambiguity instruct keep parallel compose aesthetic story variants world vary style crossmedium create resumeart access mulpoly polygcd peval pdiv comb perm egcd modinv det2 det3 det4 mod fib prime sqrt pow modexp mean median ineq crt base sort divisors mul22 popcount solve3 trace3 trans22 inv2 mul33 trans33 inv3 variance totient union intersect diff fracadd fracsub fracmul fracdiv stdev quartile catalan hypot percent range mode coprime nthroot dot22 lucas digits palindrome anagram hamming lev fact nextprime sum product gcdlist lcmn collatz triangular sign clamp geomean percentile cross3 norm3 strrev upper lower unique startswith endswith vowelcount caesar rot13 issquare nextsquare bell pentagonal contains charcount tetrahedral hexagonal harmmean minn maxn absn iscube nextcube digroot perfect numrev replace repeat commonpref isalpha isdigit fanout headers hotspots move rotate reflect scale cycles unused codesim callers callees complexity todos loc includes defines files symbols mentions search list report compress interpolate extrapolate sensitivity native-g1");
    ks("partial", "multilingual-lexicon jpeg-baseline png-8bit ocr-5x7-case pcm-speech yaml xml html ini toml properties markdown json-arrays json-nested jsonl csv-quoted cfg conf log dimensional-units-from-stored-facts");
    ks("research_blockers", "unrestricted-generalization frontier-multimodal repository-scale-programming 50MiB-retention-demonstration");
    kn("session_limit", 16); kn("parallel_workers", 8);
    ks("unsupported", "frontier-benchmarks weight-reconstruction");
    ks("bounded", "jpeg-baseline-420 png-8bit pcm-speech cpu-times-thermal ocr-template");
    ks("conflict_kinds", "multi-valued exclusive negation explicit");
    ks("exclusive_scope", "declared-domain-context-time");
    ks("alternatives_mode", "sequential");
    kn("facts", mind_nfact()); kn("hypotheses", mind_nhyp());
    return accept();
}

static int known(const char *h) {
    static const char *const n[] = {
        "compress", "assume", "sensitive", "reverse", "questions", "interpolate", "extrapolate",
        "prioritize", "route", "mininfo", "expire", "heat", "deps", "delta", "gaps", "reconstruct",
        "tier", "semantic", "value", "inherit", "idle", "memo", "incremental", "progressive",
        "deadline", "batch", "precision", "sparse", "thermal", "deterministic", "vocab", "explain",
        "map", "prereq", "prefs", "access", "decisions", "remind", "style", "exporttext",
        "orgvocab", "continuity", "dept", "trace", "policy", "costs", "bottleneck", "crossdept",
        "scenarios", "coverage", "specons", "reqtrace", "drift", "complexity", "compat", "docsync",
        "semeq", "algorithms", "buildcfg", "debt", "hypothesize", "rankhyp", "experiment",
        "isolate", "literature", "researchgap", "units", "sensitivity", "reproduce", "analogy",
        "story", "create", "variants", "aesthetic", "world", "vary", "crossmedium", "compose",
        "originality", "resumeart", "oppcost", "reversible", "multiobj", "tree", "weigh",
        "uncertainty", "diminish", "pareto", "timing", "outcome", "schema", "apidoc",
        "negotiate", "receipt", "portable", "humanstate", "machine", "contextx", "version",
        "capabilities"
    };
    u32 i; for (i = 0; i < sizeof n / sizeof n[0]; i++) if (gv_eq(h, n[i])) return 1;
    return 0;
}

static int mindx_run_body(const char *head, const char *args, char *reply, u32 cap, int *dirty) {
    char *argbuf = XT->argbuf;
    int rc = GV3_ARGS;
    dirty = XT->dirtyp;
    out.b = reply; out.n = 0; out.cap = cap; out.over = 0; reply[0] = 0;
    if (!known(head)) return refuse(GV3_ARGS, "unknown extended request");
    if (!mind_session()[0]) return abstain("no active session is selected");
    mind_reset_used();
    if (!cpy(argbuf, args ? args : "", sizeof XT->argbuf)) return refuse(GV3_CAPACITY, "request too large");
    args = argbuf;

    if (gv_eq(head, "semantic")) rc = semantic_iface(args[0] ? args : mind_focus());
    else if (gv_eq(head, "sparse")) rc = sparse_iface(args[0] ? args : mind_focus());
    else if (gv_eq(head, "remind")) rc = remind_iface(args[0] ? args : mind_focus());
    else if (gv_eq(head, "assume") || gv_eq(head, "trace")) rc = support_iface(args);
    else if (gv_eq(head, "deps")) rc = deps_iface(args);
    else if (gv_eq(head, "reconstruct")) rc = chain_iface(args);
    else if (gv_eq(head, "explain")) rc = explain_iface(args);
    else if (gv_eq(head, "gaps") || gv_eq(head, "prereq")) rc = gap_iface(args);
    else if (gv_eq(head, "specons")) rc = conflict_iface();
    else if (gv_eq(head, "weigh")) rc = rank_iface();
    else if (gv_eq(head, "tier")) rc = tier_iface();
    else if (gv_eq(head, "value")) rc = value_iface();
    else if (gv_eq(head, "rankhyp")) rc = rankhyp_iface();
    else if (gv_eq(head, "compress")) { rc = compress_iface(); if (dirty && rc == 0) *dirty = 1; }
    else if (gv_eq(head, "sensitive")) rc = sensitive_iface(args);
    else if (gv_eq(head, "reverse")) rc = reverse_iface(args);
    else if (gv_eq(head, "questions")) rc = questions_iface();
    else if (gv_eq(head, "researchgap")) rc = researchgap_iface();
    else if (gv_eq(head, "interpolate")) rc = interp_iface(argbuf);
    else if (gv_eq(head, "extrapolate")) rc = extra_iface(argbuf);
    else if (gv_eq(head, "prioritize")) rc = weight_pick(argbuf, 1);
    else if (gv_eq(head, "bottleneck")) rc = bottleneck_iface();
    else if (gv_eq(head, "debt")) rc = debt_iface();
    else if (gv_eq(head, "costs")) rc = weight_pick(argbuf, 0);
    else if (gv_eq(head, "route")) rc = route_iface(args);
    else if (gv_eq(head, "mininfo")) rc = mininfo_iface(args);
    else if (gv_eq(head, "map")) rc = map_iface();
    else if (gv_eq(head, "story")) rc = story_iface();
    else if (gv_eq(head, "resumeart")) rc = resumeart_iface();
    else if (gv_eq(head, "create")) rc = create_iface(args);
    else if (gv_eq(head, "variants")) rc = variants_iface(args);
    else if (gv_eq(head, "vary")) rc = vary_iface(args);
    else if (gv_eq(head, "style")) rc = style_iface(args);
    else if (gv_eq(head, "literature")) rc = literature_iface();
    else if (gv_eq(head, "hypothesize")) { rc = hypothesize_iface(args); if (dirty && rc == 0) *dirty = 1; }
    else if (gv_eq(head, "analogy")) rc = analogy_iface(args);
    else if (gv_eq(head, "experiment")) rc = experiment_iface(args);
    else if (gv_eq(head, "isolate")) rc = isolate_iface(args);
    else if (gv_eq(head, "compose")) rc = compose_iface(args);
    else if (gv_eq(head, "aesthetic")) rc = aesthetic_iface(args, dirty);
    else if (gv_eq(head, "world")) rc = world_iface(args, dirty);
    else if (gv_eq(head, "crossmedium")) rc = crossmedium_iface(args, dirty);
    else if (gv_eq(head, "access")) rc = access_iface(args);
    else if (gv_eq(head, "deterministic")) rc = serialize_iface();
    else if (gv_eq(head, "capabilities")) rc = capabilities_iface();
    else if (gv_eq(head, "thermal")) rc = abstain("thermal requests are handled by the mind engine");
    else if (gv_eq(head, "idle")) rc = idle_iface();
    else if (gv_eq(head, "schema") || gv_eq(head, "portable")) {
        char *sbuf = XT->sbuf;
        ks("schema", "GV3MIND"); ks("version", "1"); ks("session", mind_session());
        mind_sorted_facts(sbuf, sizeof XT->sbuf); bn(&out, sbuf, gv_len(sbuf));
        kn("facts", mind_nfact()); rc = accept();
    } else if (gv_eq(head, "version")) {
        ks("schema", "GV3MIND"); ks("version", "1"); ks("compatible", "1");
        ks("record", "subject-relation-object-source-confidence");
        rc = accept();
    } else if (gv_eq(head, "machine")) {
        u32 i; for (i = 0; i < mind_nfact(); i++) emit_fact("fact", i);
        kn("facts", mind_nfact()); kn("hypotheses", mind_nhyp()); ks("uncertainty", mind_conflicts(0, 0, 8) ? "conflicts-present" : "no-established-conflict");
        rc = accept();
    } else if (gv_eq(head, "humanstate") || gv_eq(head, "exporttext") || gv_eq(head, "contextx")) {
        u32 i; ks("session", mind_session()); ks("think", mind_think_name());
        for (i = 0; i < mind_nfact(); i++) {
            MindFact *f = mind_fact(i);
            emit_fact("knows", i);
            if (f) { bs(&out, "sentence "); bs(&out, f->s); bs(&out, " "); bs(&out, f->r); bs(&out, " "); bs(&out, f->o); bs(&out, "\n"); }
        }
        kn("facts", mind_nfact()); kn("hypotheses", mind_nhyp()); rc = accept();
    } else if (gv_eq(head, "inherit")) rc = inherit_iface(argbuf, dirty);
    else if (gv_eq(head, "vocab") || gv_eq(head, "orgvocab") || gv_eq(head, "prefs") ||
               gv_eq(head, "dept") || gv_eq(head, "continuity") || gv_eq(head, "decisions")) {
        char *t[8]; int k = gv_split(argbuf, t, 8, "");
        if (k < 1) {
            u32 i, n = 0;
            for (i = 0; i < mind_nfact(); i++) {
                MindFact *f = mind_fact(i);
                if (!f) continue;
                if (gv_eq(head, "prefs") && gv_eq(f->src, "prefs")) { emit_fact("pref", i); n++; }
                else if (gv_eq(head, "decisions") && gv_eq(f->r, "decided")) { emit_fact("decision", i); n++; }
                else if ((gv_eq(head, "vocab") || gv_eq(head, "orgvocab")) && gv_eq(f->r, "means") && (gv_eq(f->src, head) || gv_eq(f->src, "vocab") || gv_eq(f->src, "orgvocab"))) { emit_fact("term", i); n++; }
                else if ((gv_eq(head, "dept") || gv_eq(head, "continuity")) && (gv_eq(f->src, head) || gv_eq(f->src, "dept") || gv_eq(f->src, "continuity") || gv_eq(f->src, "orgvocab"))) { emit_fact("retained", i); n++; }
            }
            kn("records", n);
            rc = n ? accept() : abstain("no matching portable knowledge is stored");
        } else if (k < 2) rc = refuse(GV3_ARGS, "knowledge update needs at least two tokens");
        else if (!mind_add(t[0], gv_eq(head, "decisions") ? "decided" : "means", t[1], head, 880))
            rc = refuse(GV3_CAPACITY, "session fact capacity exhausted");
        else { ks("session", mind_session()); if (dirty) *dirty = 1; rc = accept(); }
    } else if (gv_eq(head, "units")) {
        rc = units_iface(args);
    } else if (gv_eq(head, "semeq")) {
        char *cur = argbuf, *a = gv_line(&cur), *b = cur; i64 va, vb;
        if (!a || !b[0]) rc = refuse(GV3_ARGS, "semeq needs two expressions");
        else if (gv3_eval(a, 0, &va) || gv3_eval(b, 0, &vb)) rc = abstain("semantic comparison currently evaluates integer expressions");
        else if (va != vb) rc = abstain("the expressions are not behaviorally equal");
        else { ks("equal", "1"); rc = accept(); }
    } else if (gv_eq(head, "algorithms")) {
        char *cur = argbuf, *a = gv_line(&cur), *b = cur; i64 va, vb; u64 ca = 0, cb = 0;
        char *ta[8], *tb[8]; int ka, kb;
        if (!a || !b[0]) rc = refuse(GV3_ARGS, "algorithms needs two expression-cost lines");
        else {
            ka = gv_split(a, ta, 8, ""); kb = gv_split(b, tb, 8, "");
            if (ka < 1 || kb < 1) rc = abstain("each algorithm needs an expression and optional cost");
            else if (gv3_eval(ta[0], 0, &va) || gv3_eval(tb[0], 0, &vb)) rc = abstain("algorithm comparison currently evaluates integer expressions");
            else if (va != vb) rc = abstain("the algorithms are not behaviorally equal on the supplied expressions");
            else {
                if (ka >= 2) gv_u64(ta[1], &ca); if (kb >= 2) gv_u64(tb[1], &cb);
                ks("equal", "1"); kn("left_cost", ca); kn("right_cost", cb);
                ks("preferred", !ca && !cb ? "either" : (cb && (!ca || cb < ca) ? "right" : "left"));
                rc = accept();
            }
        }
    } else if (gv_eq(head, "memo")) {
        char *t[8], buf[96]; const char *via = 0, *hit;
        if (!cpy(buf, args, sizeof buf) || gv_split(buf, t, 8, "") < 2) rc = abstain("memoized reasoning needs a subject and relation");
        else if (mind_find(t[0], t[1])) {
            ks("reused", mind_find(t[0], t[1])); ks("source", "retained"); rc = accept();
        } else if ((hit = mind_chain(t[0], t[1], &via)) != 0) { ks("reused", hit); ks("source", "derived"); if (via) ks("via", via); rc = accept(); }
        else rc = abstain("no retained or derivable result is available to reuse");
    } else if (gv_eq(head, "incremental")) {
        char *t[8], buf[96]; u32 i, n = 0; const char *via = 0, *hit;
        if (!cpy(buf, args, sizeof buf) || gv_split(buf, t, 8, "") < 1) rc = abstain("incremental reasoning needs a changed subject");
        else {
            for (i = 0; i < mind_nfact(); i++) {
                MindFact *f = mind_fact(i);
                if (!f || (!gv_eq(f->s, t[0]) && !gv_eq(f->o, t[0]))) continue;
                hit = mind_chain(f->s, f->r, &via);
                bs(&out, "affected "); bs(&out, f->s); bs(&out, " "); bs(&out, f->r); bs(&out, " "); bs(&out, hit ? hit : f->o); bs(&out, "\n");
                n++; if (n >= 8) break;
            }
            kn("recomputed", n);
            rc = n ? accept() : abstain("no retained conclusion depends on that changed input");
        }
    } else if (gv_eq(head, "progressive") || gv_eq(head, "deadline")) {
        u32 idx[32], nact, i, lim = gv_eq(head, "deadline") ? 2 : 3, n = 0;
        if (args[0] && args[0] >= '0' && args[0] <= '9') gv_u32(args, &lim);
        if (lim < 1) lim = 1; if (lim > 8) lim = 8;
        nact = mind_activate(args[0] && !(args[0] >= '0' && args[0] <= '9') ? args : mind_focus(), idx, 32);
        if (!nact) for (i = 0; i < mind_nfact() && nact < 32; i++) idx[nact++] = i;
        for (i = 0; i < nact && n < lim; i++) {
            u32 j, best = i;
            for (j = i + 1; j < nact; j++) {
                MindFact *a = mind_fact(idx[best]), *b = mind_fact(idx[j]);
                if (a && b && b->conf > a->conf) best = j;
            }
            if (best != i) { u32 tmp = idx[i]; idx[i] = idx[best]; idx[best] = tmp; }
            emit_fact(gv_eq(head, "deadline") ? "partial" : "refined", idx[i]); n++;
        }
        kn("returned", n); ks("complete", n < nact ? "0" : "1");
        if (gv_eq(head, "deadline")) ks("budget", "limited");
        rc = n ? accept() : abstain("no partial answer is available");
    } else if (gv_eq(head, "batch")) {
        char *bodybuf = XT->body; char *body = bodybuf, *line; u32 n = 0, hit = 0;
        if (!cpy(bodybuf, args, sizeof XT->body)) rc = refuse(GV3_CAPACITY, "batch input too long");
        else {
            {
                u32 p;
                for (p = 0; bodybuf[p]; p++) if (bodybuf[p] == '|') bodybuf[p] = '\n';
            }
            body = bodybuf;
            while ((line = gv_line(&body)) != 0) {
                char *t[8]; int k = gv_split(line, t, 8, ""); const char *via = 0, *ans;
                if (k < 2) continue;
                n++;
                ans = mind_find(t[0], t[1]);
                if (!ans) ans = mind_chain(t[0], t[1], &via);
                if (ans) { bs(&out, "batched "); bs(&out, t[0]); bs(&out, " "); bs(&out, t[1]); bs(&out, " "); bs(&out, ans); bs(&out, "\n"); hit++; }
                else { bs(&out, "unresolved "); bs(&out, t[0]); bs(&out, " "); bs(&out, t[1]); bs(&out, "\n"); }
            }
            kn("requests", n); kn("resolved", hit);
            rc = n >= 2 ? (hit ? accept() : abstain("none of the batched requests could be resolved")) : abstain("workload batching needs at least two compatible requests");
        }
    } else if (gv_eq(head, "heat")) {
        u32 i, j;
        for (i = 0; i < mind_nfact(); i++) {
            MindFact *f = mind_fact(i); u32 c = 0, seen = 0, s = 0;
            if (!f) continue;
            for (j = 0; j < i; j++) { MindFact *g = mind_fact(j); if (g && gv_eq(g->r, f->r)) { seen = 1; break; } }
            if (seen) continue;
            for (j = 0; j < mind_nfact(); j++) {
                MindFact *g = mind_fact(j);
                if (g && gv_eq(g->r, f->r)) c++;
                if (g && gv_eq(g->s, f->s)) s++;
            }
            bs(&out, "region "); bs(&out, f->r); bs(&out, " "); bu(&out, c); bs(&out, " subject "); bs(&out, f->s); bs(&out, " "); bu(&out, s); bs(&out, "\n");
        }
        rc = mind_nfact() ? accept() : abstain("no knowledge regions are stored");
    } else if (gv_eq(head, "coverage")) {
        u32 i, subjects = 0, rels = 0;
        for (i = 0; i < mind_nfact(); i++) {
            MindFact *f = mind_fact(i); u32 j, seen_s = 0, seen_r = 0;
            if (!f) continue;
            for (j = 0; j < i; j++) { MindFact *g = mind_fact(j); if (g && gv_eq(g->s, f->s)) seen_s = 1; if (g && gv_eq(g->r, f->r)) seen_r = 1; }
            if (!seen_s) subjects++; if (!seen_r) rels++;
        }
        kn("subjects", subjects); kn("relations", rels); kn("facts", mind_nfact());
        rc = mind_nfact() ? accept() : abstain("no documented expertise is stored");
    } else if (gv_eq(head, "policy")) rc = policy_iface(args);
    else if (gv_eq(head, "outcome")) rc = outcome_iface(args);
    else if (gv_eq(head, "reversible")) rc = reversible_iface(args);
    else if (gv_eq(head, "expire")) rc = expire_iface();
    else if (gv_eq(head, "delta")) rc = delta_iface(args);
    else if (gv_eq(head, "tree")) rc = tree_iface();
    else if (gv_eq(head, "uncertainty")) rc = uncertainty_iface(args);
    else if (gv_eq(head, "diminish")) rc = diminish_iface(argbuf);
    else if (gv_eq(head, "pareto")) rc = pareto_iface(argbuf);
    else if (gv_eq(head, "multiobj")) rc = multiobj_iface(argbuf);
    else if (gv_eq(head, "oppcost")) rc = oppcost_iface(argbuf);
    else if (gv_eq(head, "reproduce")) rc = reproduce_iface(args);
    else if (gv_eq(head, "originality")) rc = originality_iface(args);
    else if (gv_eq(head, "negotiate")) rc = negotiate_iface(args);
    else if (gv_eq(head, "receipt")) rc = support_iface(args[0] ? args : mind_focus());
    else if (gv_eq(head, "compat")) rc = compat_iface(args);
    else if (gv_eq(head, "drift")) rc = drift_iface(args);
    else if (gv_eq(head, "docsync")) rc = docsync_iface(args);
    else if (gv_eq(head, "reqtrace")) rc = reqtrace_iface(args);
    else if (gv_eq(head, "scenarios")) rc = scenarios_iface(argbuf);
    else if (gv_eq(head, "crossdept")) rc = crossdept_iface(args);
    else if (gv_eq(head, "timing")) rc = timing_iface(args);
    else if (gv_eq(head, "sensitivity")) rc = sensitivity_iface(args);
    else if (gv_eq(head, "precision")) rc = precision_iface(args);
    else if (gv_eq(head, "complexity")) rc = complexity_iface(args);
    else if (gv_eq(head, "apidoc")) { rc = apidoc_iface(argbuf); if (dirty && rc == 0) *dirty = 1; }
    else if (gv_eq(head, "buildcfg")) rc = buildcfg_iface(args);
    else rc = abstain("this named interface is wired, but the underlying capability is incomplete");

    if (out.over) return refuse(GV3_CAPACITY, "reply too large");
    return rc;
}

int gv3_mindx_run(const char *head, const char *args, char *reply, u32 cap, int *dirty) {
    MindxTls *xt;
    Buf saved_out;
    int *saved_dirty;
    u32 saved_depth;
    char *saved_args = 0;
    int rc;
    if (dirty) *dirty = 0;
    if (!head || !reply || cap < 256) return GV3_ARGS;
    xt = mindx_tls();
    if (!xt) { reply[0] = 0; return GV3_OOM; }
    saved_out = xt->rep;
    saved_dirty = xt->dirtyp;
    saved_depth = xt->depth;
    if (saved_depth) {
        saved_args = (char *)gv_alloc(sizeof xt->argbuf);
        if (!saved_args) { reply[0] = 0; return GV3_OOM; }
        gv_copy(saved_args, xt->argbuf, sizeof xt->argbuf);
    }
    xt->depth = saved_depth + 1;
    xt->dirtyp = dirty;
    rc = mindx_run_body(head, args, reply, cap, dirty);
    if (saved_args) {
        gv_copy(xt->argbuf, saved_args, sizeof xt->argbuf);
        gv_free(saved_args);
    }
    xt->rep = saved_out;
    xt->dirtyp = saved_dirty;
    xt->depth = saved_depth;
    return rc;
}

int gv3_mindx(const wchar_t *root, const char *request, char *reply, u32 cap) {
    return gv3_mind(root, request, reply, cap);
}
