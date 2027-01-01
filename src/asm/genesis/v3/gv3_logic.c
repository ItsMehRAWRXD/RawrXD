/* Generalized logical deduction: is-a / all / some / no / if-then.
   Query-local premises are ingested, unseen conclusions are proved by
   transitive closure, and unknown conclusions fail closed.
   A separate checker inspects each proof step against retained premises.
   Reverse reconstruction recovers sufficient premises from learned facts.
   Kernel32 only. */
#include "gv3_logic.h"

#define L_MAX 128
#define L_WORD 48
#define L_TEXT 384
#define L_TOK 48
#define L_ANS 192
#define L_SENT 8
#define L_STEP 96
#define L_NODE 64
#define L_NONE 0xffffffffu
#define L_PATH 8

enum { F_ALL = 1, F_NO = 2, F_SOME = 3, F_IMP = 4 };
enum { Q_NONE = 0, Q_ISA = 1, Q_ALL = 2, Q_SOME = 3, Q_NO = 4, Q_IMP = 5 };
enum { R_GIVEN = 1, R_IDENT = 2, R_CHAIN = 3, R_DISJ = 4, R_SOMEW = 5, R_POLAR = 6 };

typedef struct { u32 kind; char a[L_WORD]; char b[L_WORD]; } LogicFact;
typedef struct {
    u32 rule, kind, fact_i, d1, d2, d3;
    char a[L_WORD];
    char b[L_WORD];
} ProofStep;
typedef struct { ProofStep s[L_STEP]; u32 n; } Proof;

static int parse_q(char tok[][L_WORD], int n, int *kind, char *a, char *b);
static int reverse_noise(const char *w);
static int fail_closed(char *out, u32 cap, const char *why);

static LogicFact g_f[L_MAX];
static u32 g_n;
static wchar_t g_mind_logic[MAX_PATH];

static u32 slen(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

static char lowc(char c) {
    if (c >= 'A' && c <= 'Z') return (char)(c + 32);
    return c;
}

static int ieq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (lowc(*a) != lowc(*b)) return 0;
        a++; b++;
    }
    return *a == 0 && *b == 0;
}

static void scpy(char *d, u32 cap, const char *s) {
    u32 n = 0;
    if (!d || cap == 0) return;
    if (!s) { d[0] = 0; return; }
    while (s[n] && n + 1 < cap) { d[n] = s[n]; n++; }
    d[n] = 0;
}

static void slower(char *d, u32 cap, const char *s) {
    u32 n = 0;
    if (!d || cap == 0) return;
    if (!s) { d[0] = 0; return; }
    while (s[n] && n + 1 < cap) { d[n] = lowc(s[n]); n++; }
    d[n] = 0;
}

static int is_alnum(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

static int is_stop(const char *w) {
    return ieq(w, "a") || ieq(w, "an") || ieq(w, "the") || ieq(w, "answer") ||
           ieq(w, "yes") || ieq(w, "or") || ieq(w, "no") || ieq(w, "please");
}

static int tokenize(const char *s, char tok[][L_WORD], int max) {
    int n = 0;
    if (!s) return 0;
    while (*s && n < max) {
        u32 k = 0;
        while (*s && !is_alnum(*s)) s++;
        if (!*s) break;
        while (*s && is_alnum(*s) && k + 1 < L_WORD) tok[n][k++] = lowc(*s++);
        tok[n][k] = 0;
        while (*s && is_alnum(*s)) s++;
        if (tok[n][0]) n++;
    }
    return n;
}

static int skip_art(char tok[][L_WORD], int i, int n) {
    while (i < n && (ieq(tok[i], "a") || ieq(tok[i], "an") || ieq(tok[i], "the"))) i++;
    return i;
}

static int last_term(char tok[][L_WORD], int n) {
    int i = n - 1;
    while (i >= 0 && is_stop(tok[i])) i--;
    return i;
}

static int add_fact_to(LogicFact *tab, u32 *n, u32 kind, const char *a, const char *b) {
    u32 i;
    char na[L_WORD], nb[L_WORD];
    slower(na, L_WORD, a);
    slower(nb, L_WORD, b);
    if (!na[0] || !nb[0] || ieq(na, nb)) return 0;
    for (i = 0; i < *n; i++) {
        if (tab[i].kind == kind && ieq(tab[i].a, na) && ieq(tab[i].b, nb)) return 1;
        if (kind == F_NO && tab[i].kind == F_NO && ieq(tab[i].a, nb) && ieq(tab[i].b, na)) return 1;
    }
    if (*n >= L_MAX) return 0;
    tab[*n].kind = kind;
    scpy(tab[*n].a, L_WORD, na);
    scpy(tab[*n].b, L_WORD, nb);
    (*n)++;
    return 1;
}

static int add_fact(u32 kind, const char *a, const char *b) {
    return add_fact_to(g_f, &g_n, kind, a, b);
}

static int reach_kind(const LogicFact *tab, u32 n, u32 kind, const char *src, const char *dst) {
    char q[L_MAX][L_WORD];
    u32 qn = 0, head = 0, i, r;
    char ns[L_WORD], nd[L_WORD];
    slower(ns, L_WORD, src);
    slower(nd, L_WORD, dst);
    if (!ns[0] || !nd[0]) return 0;
    if (ieq(ns, nd)) return 1;
    scpy(q[0], L_WORD, ns);
    qn = 1;
    while (head < qn) {
        for (r = 0; r < n; r++) {
            if (tab[r].kind != kind) continue;
            if (!ieq(tab[r].a, q[head])) continue;
            if (ieq(tab[r].b, nd)) return 1;
            for (i = 0; i < qn; i++) if (ieq(q[i], tab[r].b)) break;
            if (i < qn) continue;
            if (qn >= L_MAX) return 0;
            scpy(q[qn], L_WORD, tab[r].b);
            qn++;
        }
        head++;
    }
    return 0;
}

static int all_reach(const LogicFact *tab, u32 n, const char *src, const char *dst) {
    return reach_kind(tab, n, F_ALL, src, dst);
}

static int imp_reach(const LogicFact *tab, u32 n, const char *src, const char *dst) {
    return reach_kind(tab, n, F_IMP, src, dst);
}

static int covers(const LogicFact *tab, u32 n, const char *member, const char *cls) {
    return ieq(member, cls) || all_reach(tab, n, member, cls);
}

static int no_disjoint(const LogicFact *tab, u32 n, const char *a, const char *b) {
    u32 r;
    char na[L_WORD], nb[L_WORD];
    slower(na, L_WORD, a);
    slower(nb, L_WORD, b);
    for (r = 0; r < n; r++) {
        if (tab[r].kind != F_NO) continue;
        if (covers(tab, n, na, tab[r].a) && covers(tab, n, nb, tab[r].b)) return 1;
        if (covers(tab, n, na, tab[r].b) && covers(tab, n, nb, tab[r].a)) return 1;
    }
    return 0;
}

static int some_holds(const LogicFact *tab, u32 n, const char *a, const char *b) {
    u32 r;
    char na[L_WORD], nb[L_WORD];
    slower(na, L_WORD, a);
    slower(nb, L_WORD, b);
    if (all_reach(tab, n, na, nb)) return 1;
    for (r = 0; r < n; r++) {
        if (tab[r].kind == F_SOME) {
            if (covers(tab, n, tab[r].a, na) && covers(tab, n, tab[r].b, nb)) return 1;
            if (covers(tab, n, tab[r].b, na) && covers(tab, n, tab[r].a, nb)) return 1;
            if (covers(tab, n, tab[r].a, na) && all_reach(tab, n, tab[r].b, nb)) return 1;
            if (covers(tab, n, tab[r].b, na) && all_reach(tab, n, tab[r].a, nb)) return 1;
        } else if (tab[r].kind == F_ALL) {
            /* An instance or subclass that sits in both sides is a some-witness. */
            if (covers(tab, n, tab[r].a, na) && covers(tab, n, tab[r].a, nb)) return 1;
        }
    }
    return 0;
}

static void proof_clear(Proof *p) {
    if (p) p->n = 0;
}

static int proof_add(Proof *p, u32 rule, u32 kind, const char *a, const char *b,
                     u32 fact_i, u32 d1, u32 d2, u32 d3) {
    u32 i;
    if (!p || p->n >= L_STEP) return -1;
    i = p->n;
    p->s[i].rule = rule;
    p->s[i].kind = kind;
    p->s[i].fact_i = fact_i;
    p->s[i].d1 = d1;
    p->s[i].d2 = d2;
    p->s[i].d3 = d3;
    slower(p->s[i].a, L_WORD, a);
    slower(p->s[i].b, L_WORD, b);
    p->n++;
    return (int)i;
}

static int fact_index(const LogicFact *tab, u32 n, u32 kind, const char *a, const char *b) {
    u32 i;
    char na[L_WORD], nb[L_WORD];
    slower(na, L_WORD, a);
    slower(nb, L_WORD, b);
    for (i = 0; i < n; i++) {
        if (tab[i].kind != kind) continue;
        if (ieq(tab[i].a, na) && ieq(tab[i].b, nb)) return (int)i;
        if (kind == F_NO && ieq(tab[i].a, nb) && ieq(tab[i].b, na)) return (int)i;
        if (kind == F_SOME && ieq(tab[i].a, nb) && ieq(tab[i].b, na)) return (int)i;
    }
    return -1;
}

static int find_kind_path(const LogicFact *tab, u32 n, u32 kind, const char *src, const char *dst,
                          u32 *edge, u32 *ne) {
    char node[L_NODE][L_WORD];
    u32 parent[L_NODE], pedge[L_NODE];
    u32 nn = 0, head = 0, i, r;
    char ns[L_WORD], nd[L_WORD];
    u32 rev[L_PATH], rn = 0, cur;
    slower(ns, L_WORD, src);
    slower(nd, L_WORD, dst);
    if (ne) *ne = 0;
    if (!ns[0] || !nd[0] || !edge || !ne) return 0;
    if (ieq(ns, nd)) return 1;
    scpy(node[0], L_WORD, ns);
    parent[0] = L_NONE;
    pedge[0] = L_NONE;
    nn = 1;
    while (head < nn) {
        for (r = 0; r < n; r++) {
            if (tab[r].kind != kind) continue;
            if (!ieq(tab[r].a, node[head])) continue;
            for (i = 0; i < nn; i++) if (ieq(node[i], tab[r].b)) break;
            if (i < nn) continue;
            if (nn >= L_NODE) return 0;
            scpy(node[nn], L_WORD, tab[r].b);
            parent[nn] = head;
            pedge[nn] = r;
            if (ieq(tab[r].b, nd)) {
                cur = nn;
                while (cur != 0 && rn < L_PATH) {
                    rev[rn++] = pedge[cur];
                    cur = parent[cur];
                }
                if (cur != 0 || rn == 0) return 0;
                for (i = 0; i < rn; i++) edge[i] = rev[rn - 1 - i];
                *ne = rn;
                return 1;
            }
            nn++;
        }
        head++;
    }
    return 0;
}

static int emit_chain_proof(Proof *p, const LogicFact *tab, u32 nfact, u32 kind,
                            const char *src, const char *dst) {
    u32 edge[L_PATH], ne = 0, i;
    int given, left, right;
    char ns[L_WORD], nd[L_WORD];
    slower(ns, L_WORD, src);
    slower(nd, L_WORD, dst);
    if (!p || !tab) return 0;
    if (ieq(ns, nd)) return proof_add(p, R_IDENT, kind, ns, nd, L_NONE, L_NONE, L_NONE, L_NONE) >= 0;
    if (!find_kind_path(tab, nfact, kind, ns, nd, edge, &ne) || ne == 0) return 0;
    given = fact_index(tab, nfact, kind, tab[edge[0]].a, tab[edge[0]].b);
    if (given < 0) return 0;
    left = proof_add(p, R_GIVEN, kind, tab[edge[0]].a, tab[edge[0]].b, (u32)given, L_NONE, L_NONE, L_NONE);
    if (left < 0) return 0;
    for (i = 1; i < ne; i++) {
        given = fact_index(tab, nfact, kind, tab[edge[i]].a, tab[edge[i]].b);
        if (given < 0) return 0;
        right = proof_add(p, R_GIVEN, kind, tab[edge[i]].a, tab[edge[i]].b, (u32)given, L_NONE, L_NONE, L_NONE);
        if (right < 0) return 0;
        left = proof_add(p, R_CHAIN, kind, p->s[left].a, tab[edge[i]].b, L_NONE, (u32)left, (u32)right, L_NONE);
        if (left < 0) return 0;
    }
    return ieq(p->s[left].a, ns) && ieq(p->s[left].b, nd);
}

static int emit_cover_proof(Proof *p, const LogicFact *tab, u32 nfact, const char *member, const char *cls) {
    return emit_chain_proof(p, tab, nfact, F_ALL, member, cls);
}

static int last_concl(const Proof *p, u32 kind, const char *a, const char *b) {
    u32 i;
    if (!p) return -1;
    for (i = p->n; i > 0; i--) {
        if (p->s[i - 1].kind == kind && ieq(p->s[i - 1].a, a) && ieq(p->s[i - 1].b, b))
            return (int)(i - 1);
        if ((kind == F_NO || kind == F_SOME) && p->s[i - 1].kind == kind &&
            ieq(p->s[i - 1].a, b) && ieq(p->s[i - 1].b, a))
            return (int)(i - 1);
    }
    return -1;
}

static int emit_disj_proof(Proof *p, const LogicFact *tab, u32 nfact, const char *a, const char *b) {
    u32 r;
    int c1, c2, g, d;
    char na[L_WORD], nb[L_WORD];
    slower(na, L_WORD, a);
    slower(nb, L_WORD, b);
    for (r = 0; r < nfact; r++) {
        u32 save;
        if (tab[r].kind != F_NO) continue;
        save = p->n;
        if (emit_cover_proof(p, tab, nfact, na, tab[r].a) &&
            emit_cover_proof(p, tab, nfact, nb, tab[r].b)) {
            c1 = last_concl(p, F_ALL, na, tab[r].a);
            c2 = last_concl(p, F_ALL, nb, tab[r].b);
            g = proof_add(p, R_GIVEN, F_NO, tab[r].a, tab[r].b, r, L_NONE, L_NONE, L_NONE);
            if (c1 >= 0 && c2 >= 0 && g >= 0) {
                d = proof_add(p, R_DISJ, F_NO, na, nb, L_NONE, (u32)c1, (u32)c2, (u32)g);
                if (d >= 0) return 1;
            }
        }
        p->n = save;
        if (emit_cover_proof(p, tab, nfact, na, tab[r].b) &&
            emit_cover_proof(p, tab, nfact, nb, tab[r].a)) {
            c1 = last_concl(p, F_ALL, na, tab[r].b);
            c2 = last_concl(p, F_ALL, nb, tab[r].a);
            g = proof_add(p, R_GIVEN, F_NO, tab[r].a, tab[r].b, r, L_NONE, L_NONE, L_NONE);
            if (c1 >= 0 && c2 >= 0 && g >= 0) {
                d = proof_add(p, R_DISJ, F_NO, na, nb, L_NONE, (u32)c1, (u32)c2, (u32)g);
                if (d >= 0) return 1;
            }
        }
        p->n = save;
    }
    return 0;
}

static int emit_some_proof(Proof *p, const LogicFact *tab, u32 nfact, const char *a, const char *b) {
    u32 r, save;
    int c1, c2, g, d;
    char na[L_WORD], nb[L_WORD];
    slower(na, L_WORD, a);
    slower(nb, L_WORD, b);
    if (all_reach(tab, nfact, na, nb) && emit_chain_proof(p, tab, nfact, F_ALL, na, nb)) {
        c1 = last_concl(p, F_ALL, na, nb);
        if (c1 >= 0 && proof_add(p, R_SOMEW, F_SOME, na, nb, L_NONE, (u32)c1, L_NONE, L_NONE) >= 0)
            return 1;
        proof_clear(p);
    }
    for (r = 0; r < nfact; r++) {
        if (tab[r].kind == F_SOME) {
            save = p->n;
            if (emit_cover_proof(p, tab, nfact, tab[r].a, na) &&
                emit_cover_proof(p, tab, nfact, tab[r].b, nb)) {
                c1 = last_concl(p, F_ALL, tab[r].a, na);
                c2 = last_concl(p, F_ALL, tab[r].b, nb);
                g = proof_add(p, R_GIVEN, F_SOME, tab[r].a, tab[r].b, r, L_NONE, L_NONE, L_NONE);
                if (c1 >= 0 && c2 >= 0 && g >= 0 &&
                    proof_add(p, R_SOMEW, F_SOME, na, nb, L_NONE, (u32)g, (u32)c1, (u32)c2) >= 0)
                    return 1;
            }
            p->n = save;
            if (emit_cover_proof(p, tab, nfact, tab[r].b, na) &&
                emit_cover_proof(p, tab, nfact, tab[r].a, nb)) {
                c1 = last_concl(p, F_ALL, tab[r].b, na);
                c2 = last_concl(p, F_ALL, tab[r].a, nb);
                g = proof_add(p, R_GIVEN, F_SOME, tab[r].a, tab[r].b, r, L_NONE, L_NONE, L_NONE);
                if (c1 >= 0 && c2 >= 0 && g >= 0 &&
                    proof_add(p, R_SOMEW, F_SOME, na, nb, L_NONE, (u32)g, (u32)c1, (u32)c2) >= 0)
                    return 1;
            }
            p->n = save;
            if (emit_cover_proof(p, tab, nfact, tab[r].a, na) &&
                emit_chain_proof(p, tab, nfact, F_ALL, tab[r].b, nb)) {
                c1 = last_concl(p, F_ALL, tab[r].a, na);
                c2 = last_concl(p, F_ALL, tab[r].b, nb);
                g = proof_add(p, R_GIVEN, F_SOME, tab[r].a, tab[r].b, r, L_NONE, L_NONE, L_NONE);
                if (c1 >= 0 && c2 >= 0 && g >= 0 &&
                    proof_add(p, R_SOMEW, F_SOME, na, nb, L_NONE, (u32)g, (u32)c1, (u32)c2) >= 0)
                    return 1;
            }
            p->n = save;
            if (emit_cover_proof(p, tab, nfact, tab[r].b, na) &&
                emit_chain_proof(p, tab, nfact, F_ALL, tab[r].a, nb)) {
                c1 = last_concl(p, F_ALL, tab[r].b, na);
                c2 = last_concl(p, F_ALL, tab[r].a, nb);
                g = proof_add(p, R_GIVEN, F_SOME, tab[r].a, tab[r].b, r, L_NONE, L_NONE, L_NONE);
                if (c1 >= 0 && c2 >= 0 && g >= 0 &&
                    proof_add(p, R_SOMEW, F_SOME, na, nb, L_NONE, (u32)g, (u32)c1, (u32)c2) >= 0)
                    return 1;
            }
            p->n = save;
        } else if (tab[r].kind == F_ALL) {
            save = p->n;
            if (emit_cover_proof(p, tab, nfact, tab[r].a, na) &&
                emit_cover_proof(p, tab, nfact, tab[r].a, nb)) {
                c1 = last_concl(p, F_ALL, tab[r].a, na);
                c2 = last_concl(p, F_ALL, tab[r].a, nb);
                g = proof_add(p, R_GIVEN, F_ALL, tab[r].a, tab[r].b, r, L_NONE, L_NONE, L_NONE);
                if (c1 >= 0 && c2 >= 0 && g >= 0 &&
                    proof_add(p, R_SOMEW, F_SOME, na, nb, L_NONE, (u32)g, (u32)c1, (u32)c2) >= 0)
                    return 1;
            }
            p->n = save;
        }
    }
    (void)d;
    return 0;
}

static int claim_kind_of(int qkind) {
    if (qkind == Q_ISA || qkind == Q_ALL) return F_ALL;
    if (qkind == Q_NO) return F_NO;
    if (qkind == Q_SOME) return F_SOME;
    if (qkind == Q_IMP) return F_IMP;
    return 0;
}

static int produce_proof(Proof *p, const LogicFact *tab, u32 nfact, int qkind,
                         const char *a, const char *b, int yes) {
    u32 ck = claim_kind_of(qkind);
    proof_clear(p);
    if (!ck) return 0;
    if (yes) {
        if (qkind == Q_ISA || qkind == Q_ALL) return emit_chain_proof(p, tab, nfact, F_ALL, a, b);
        if (qkind == Q_IMP) return emit_chain_proof(p, tab, nfact, F_IMP, a, b);
        if (qkind == Q_NO) return emit_disj_proof(p, tab, nfact, a, b);
        if (qkind == Q_SOME) return emit_some_proof(p, tab, nfact, a, b);
        return 0;
    }
    if (qkind == Q_ISA || qkind == Q_ALL || qkind == Q_SOME) return emit_disj_proof(p, tab, nfact, a, b);
    if (qkind == Q_NO) {
        if (all_reach(tab, nfact, a, b) && emit_chain_proof(p, tab, nfact, F_ALL, a, b)) {
            int c = last_concl(p, F_ALL, a, b);
            return c >= 0 && proof_add(p, R_POLAR, F_NO, a, b, L_NONE, (u32)c, L_NONE, L_NONE) >= 0;
        }
        proof_clear(p);
        if (some_holds(tab, nfact, a, b) && emit_some_proof(p, tab, nfact, a, b)) {
            int c = last_concl(p, F_SOME, a, b);
            return c >= 0 && proof_add(p, R_POLAR, F_NO, a, b, L_NONE, (u32)c, L_NONE, L_NONE) >= 0;
        }
    }
    return 0;
}

static int seen_concl(const Proof *p, u32 upto, u32 kind, const char *a, const char *b) {
    u32 i;
    for (i = 0; i < upto; i++) {
        if (p->s[i].kind == kind && ieq(p->s[i].a, a) && ieq(p->s[i].b, b)) return 1;
        if ((kind == F_NO || kind == F_SOME) && p->s[i].kind == kind &&
            ieq(p->s[i].a, b) && ieq(p->s[i].b, a)) return 1;
    }
    return 0;
}

static int seen_derived(const Proof *p, u32 upto, u32 kind, const char *a, const char *b) {
    u32 i;
    for (i = 0; i < upto; i++) {
        if (p->s[i].rule == R_GIVEN) continue;
        if (p->s[i].kind == kind && ieq(p->s[i].a, a) && ieq(p->s[i].b, b)) return 1;
        if ((kind == F_NO || kind == F_SOME) && p->s[i].kind == kind &&
            ieq(p->s[i].a, b) && ieq(p->s[i].b, a)) return 1;
    }
    return 0;
}

/* Independent checker: does not call the reach/search helpers.
   Each step must follow from retained premises or earlier verified steps. */
static int check_proof(const LogicFact *tab, u32 nfact, const Proof *p,
                       int qkind, const char *a, const char *b, int yes, const char **why) {
    u32 i, ck;
    char na[L_WORD], nb[L_WORD];
    if (why) *why = "FAIL_CLOSED proof chain failed verification.";
    if (!tab || !p || p->n == 0) {
        if (why) *why = "FAIL_CLOSED proof chain is incomplete.";
        return 0;
    }
    slower(na, L_WORD, a);
    slower(nb, L_WORD, b);
    ck = claim_kind_of(qkind);
    if (!ck) return 0;
    for (i = 0; i < p->n; i++) {
        const ProofStep *st = &p->s[i];
        if (st->d1 != L_NONE && st->d1 >= i) {
            if (why) *why = "FAIL_CLOSED proof chain is circular.";
            return 0;
        }
        if (st->d2 != L_NONE && st->d2 >= i) {
            if (why) *why = "FAIL_CLOSED proof chain is circular.";
            return 0;
        }
        if (st->d3 != L_NONE && st->d3 >= i) {
            if (why) *why = "FAIL_CLOSED proof chain is circular.";
            return 0;
        }
        if (st->rule == R_GIVEN) {
            int fi;
            if (st->fact_i >= nfact) {
                if (why) *why = "FAIL_CLOSED proof uses an unstated premise.";
                return 0;
            }
            fi = fact_index(tab, nfact, st->kind, st->a, st->b);
            if (fi < 0 || (u32)fi != st->fact_i) {
                /* Allow NO/SOME symmetry: index must still name the same retained fact. */
                if (st->fact_i >= nfact || tab[st->fact_i].kind != st->kind) {
                    if (why) *why = "FAIL_CLOSED proof uses an unstated premise.";
                    return 0;
                }
                if (!((ieq(tab[st->fact_i].a, st->a) && ieq(tab[st->fact_i].b, st->b)) ||
                      ((st->kind == F_NO || st->kind == F_SOME) &&
                       ieq(tab[st->fact_i].a, st->b) && ieq(tab[st->fact_i].b, st->a)))) {
                    if (why) *why = "FAIL_CLOSED proof uses an unstated premise.";
                    return 0;
                }
            }
        } else if (st->rule == R_IDENT) {
            if (!ieq(st->a, st->b) || (st->kind != F_ALL && st->kind != F_IMP)) {
                if (why) *why = "FAIL_CLOSED proof chain failed verification.";
                return 0;
            }
        } else if (st->rule == R_CHAIN) {
            const ProofStep *x, *y;
            if (st->d1 == L_NONE || st->d2 == L_NONE) {
                if (why) *why = "FAIL_CLOSED proof chain is incomplete.";
                return 0;
            }
            x = &p->s[st->d1];
            y = &p->s[st->d2];
            if (x->kind != st->kind || y->kind != st->kind) return 0;
            if (st->kind != F_ALL && st->kind != F_IMP) return 0;
            if (!ieq(x->a, st->a) || !ieq(y->b, st->b) || !ieq(x->b, y->a)) return 0;
            if (ieq(st->a, st->b) || (ieq(st->a, x->a) && ieq(st->b, x->b))) {
                if (why) *why = "FAIL_CLOSED proof chain is circular.";
                return 0;
            }
        } else if (st->rule == R_DISJ) {
            const ProofStep *c1, *c2, *g;
            if (st->d1 == L_NONE || st->d2 == L_NONE || st->d3 == L_NONE) {
                if (why) *why = "FAIL_CLOSED proof chain is incomplete.";
                return 0;
            }
            c1 = &p->s[st->d1];
            c2 = &p->s[st->d2];
            g = &p->s[st->d3];
            if (st->kind != F_NO || g->kind != F_NO || g->rule != R_GIVEN) return 0;
            if (c1->kind != F_ALL || c2->kind != F_ALL) return 0;
            if (!ieq(c1->a, st->a) || !ieq(c2->a, st->b)) return 0;
            if (!((ieq(c1->b, g->a) && ieq(c2->b, g->b)) ||
                  (ieq(c1->b, g->b) && ieq(c2->b, g->a))))
                return 0;
        } else if (st->rule == R_SOMEW) {
            const ProofStep *d1, *d2, *d3;
            if (st->kind != F_SOME) return 0;
            if (st->d1 == L_NONE) {
                if (why) *why = "FAIL_CLOSED proof chain is incomplete.";
                return 0;
            }
            d1 = &p->s[st->d1];
            if (st->d2 == L_NONE && st->d3 == L_NONE) {
                if (d1->kind != F_ALL || !ieq(d1->a, st->a) || !ieq(d1->b, st->b)) return 0;
            } else {
                if (st->d2 == L_NONE || st->d3 == L_NONE) {
                    if (why) *why = "FAIL_CLOSED proof chain is incomplete.";
                    return 0;
                }
                d2 = &p->s[st->d2];
                d3 = &p->s[st->d3];
                if (d2->kind != F_ALL || d3->kind != F_ALL) return 0;
                if (d1->kind == F_SOME && d1->rule == R_GIVEN) {
                    int ok = 0;
                    if (ieq(d2->a, d1->a) && ieq(d2->b, st->a) && ieq(d3->a, d1->b) && ieq(d3->b, st->b)) ok = 1;
                    if (ieq(d2->a, d1->b) && ieq(d2->b, st->a) && ieq(d3->a, d1->a) && ieq(d3->b, st->b)) ok = 1;
                    if (!ok) return 0;
                } else if (d1->kind == F_ALL && d1->rule == R_GIVEN) {
                    if (!ieq(d2->a, d1->a) || !ieq(d3->a, d1->a)) return 0;
                    if (!((ieq(d2->b, st->a) && ieq(d3->b, st->b)) ||
                          (ieq(d2->b, st->b) && ieq(d3->b, st->a))))
                        return 0;
                } else {
                    return 0;
                }
            }
        } else if (st->rule == R_POLAR) {
            const ProofStep *d1;
            if (st->d1 == L_NONE || st->kind != F_NO) return 0;
            d1 = &p->s[st->d1];
            if (!ieq(st->a, na) || !ieq(st->b, nb)) return 0;
            if (!((d1->kind == F_ALL || d1->kind == F_SOME) &&
                  ieq(d1->a, na) && ieq(d1->b, nb)))
                return 0;
        } else {
            if (why) *why = "FAIL_CLOSED proof chain failed verification.";
            return 0;
        }
        if (st->rule != R_GIVEN && st->rule != R_IDENT &&
            seen_derived(p, i, st->kind, st->a, st->b)) {
            if (why) *why = "FAIL_CLOSED proof chain is circular.";
            return 0;
        }
    }
    if (yes) {
        if (!seen_concl(p, p->n, ck, na, nb) &&
            !((ck == F_ALL || ck == F_IMP) && ieq(na, nb) && seen_concl(p, p->n, ck, na, nb))) {
            if (why) *why = "FAIL_CLOSED proof chain is incomplete.";
            return 0;
        }
        if (qkind == Q_ISA || qkind == Q_ALL) {
            if (!seen_concl(p, p->n, F_ALL, na, nb)) {
                if (why) *why = "FAIL_CLOSED proof chain is incomplete.";
                return 0;
            }
        }
    } else {
        if (qkind == Q_NO) {
            if (!seen_concl(p, p->n, F_NO, na, nb)) {
                if (why) *why = "FAIL_CLOSED proof chain is incomplete.";
                return 0;
            }
        } else if (!seen_concl(p, p->n, F_NO, na, nb)) {
            if (why) *why = "FAIL_CLOSED proof chain is incomplete.";
            return 0;
        }
    }
    return 1;
}

static int verify_claim(const LogicFact *tab, u32 nfact, int qkind, const char *a, const char *b,
                        int yes, const char **why) {
    Proof p;
    if (!produce_proof(&p, tab, nfact, qkind, a, b, yes)) {
        if (why) *why = "FAIL_CLOSED proof chain is incomplete.";
        return 0;
    }
    return check_proof(tab, nfact, &p, qkind, a, b, yes, why);
}

static int has_word(char tok[][L_WORD], int n, const char *w) {
    int i;
    for (i = 0; i < n; i++) if (ieq(tok[i], w)) return 1;
    return 0;
}

static int looks_reverse(char tok[][L_WORD], int n) {
    if (has_word(tok, n, "why") || has_word(tok, n, "premises") || has_word(tok, n, "premise") ||
        has_word(tok, n, "missing") || has_word(tok, n, "sufficient") ||
        has_word(tok, n, "reconstruct") || has_word(tok, n, "reconstruction") ||
        has_word(tok, n, "needed"))
        return 1;
    if (has_word(tok, n, "which") && (has_word(tok, n, "facts") || has_word(tok, n, "fact")))
        return 1;
    if (has_word(tok, n, "given") && (has_word(tok, n, "what") || has_word(tok, n, "which")))
        return 1;
    return 0;
}

static int parse_stmt_claim(char tok[][L_WORD], int n, int *kind, char *a, char *b) {
    int i, j;
    *kind = Q_NONE;
    a[0] = 0; b[0] = 0;
    if (n < 3) return 0;
    if ((ieq(tok[0], "all") || ieq(tok[0], "every") || ieq(tok[0], "each")) && n >= 4) {
        i = skip_art(tok, 1, n);
        for (j = i + 1; j < n; j++) {
            int obj = -1;
            if (ieq(tok[j], "are") || ieq(tok[j], "is")) obj = skip_art(tok, j + 1, n);
            else if (ieq(tok[j], "to") && j + 1 < n && ieq(tok[j + 1], "be"))
                obj = skip_art(tok, j + 2, n);
            if (obj >= 0 && obj < n && i < n && obj > i && !reverse_noise(tok[obj])) {
                *kind = Q_ALL; scpy(a, L_WORD, tok[i]); scpy(b, L_WORD, tok[obj]); return 1;
            }
        }
    }
    if (ieq(tok[0], "some") && n >= 4) {
        i = skip_art(tok, 1, n);
        j = -1;
        {
            int t;
            for (t = i + 1; t < n; t++) if (ieq(tok[t], "are") || ieq(tok[t], "is")) { j = skip_art(tok, t + 1, n); break; }
        }
        if (j < 0) j = last_term(tok, n);
        if (i < n && j > i && j < n) { *kind = Q_SOME; scpy(a, L_WORD, tok[i]); scpy(b, L_WORD, tok[j]); return 1; }
    }
    if ((ieq(tok[0], "no") || ieq(tok[0], "none")) && n >= 4) {
        i = skip_art(tok, 1, n);
        j = -1;
        {
            int t;
            for (t = i + 1; t < n; t++) if (ieq(tok[t], "are") || ieq(tok[t], "is")) { j = skip_art(tok, t + 1, n); break; }
        }
        if (j < 0) j = last_term(tok, n);
        if (i < n && j > i && j < n) { *kind = Q_NO; scpy(a, L_WORD, tok[i]); scpy(b, L_WORD, tok[j]); return 1; }
    }
    for (i = 0; i < n; i++) {
        if (ieq(tok[i], "is") || ieq(tok[i], "are")) {
            int subj, obj;
            if (i == 0) continue;
            subj = i - 1;
            obj = skip_art(tok, i + 1, n);
            if (obj < n && obj > subj && !is_stop(tok[subj]) && !reverse_noise(tok[subj]) &&
                !reverse_noise(tok[obj])) {
                *kind = ieq(tok[i], "are") ? Q_ALL : Q_ISA;
                scpy(a, L_WORD, tok[subj]); scpy(b, L_WORD, tok[obj]); return 1;
            }
        }
        if (ieq(tok[i], "imply") || ieq(tok[i], "implies")) {
            if (i > 0 && i + 1 < n) {
                j = skip_art(tok, i + 1, n);
                if (j < n) { *kind = Q_IMP; scpy(a, L_WORD, tok[i - 1]); scpy(b, L_WORD, tok[j]); return 1; }
            }
        }
    }
    return 0;
}

static int reverse_noise(const char *w) {
    return ieq(w, "why") || ieq(w, "what") || ieq(w, "which") || ieq(w, "premise") ||
           ieq(w, "premises") || ieq(w, "missing") || ieq(w, "needed") ||
           ieq(w, "sufficient") || ieq(w, "given") || ieq(w, "that") ||
           ieq(w, "establish") || ieq(w, "prove") || ieq(w, "support") ||
           ieq(w, "reconstruct") || ieq(w, "for") || is_stop(w);
}

static int parse_reverse_claim(char tok[][L_WORD], int n, int *kind, char *a, char *b) {
    int i, start = 0;
    char sub[L_TOK][L_WORD];
    int sn;
    *kind = Q_NONE;
    a[0] = 0; b[0] = 0;
    while (start < n && reverse_noise(tok[start])) start++;
    sn = 0;
    for (i = start; i < n && sn < L_TOK; i++) scpy(sub[sn++], L_WORD, tok[i]);
    if (sn >= 3 && parse_q(sub, sn, kind, a, b) && !reverse_noise(a) && !reverse_noise(b)) return 1;
    if (sn >= 3 && parse_stmt_claim(sub, sn, kind, a, b) && !reverse_noise(a) && !reverse_noise(b)) return 1;
    for (i = 0; i < n; i++) {
        if (ieq(tok[i], "are") && i + 1 < n &&
            (ieq(tok[i + 1], "all") || ieq(tok[i + 1], "every") ||
             ieq(tok[i + 1], "some") || ieq(tok[i + 1], "no") || ieq(tok[i + 1], "none"))) {
            sn = 0;
            while (i + sn < n && sn < L_TOK) { scpy(sub[sn], L_WORD, tok[i + sn]); sn++; }
            if (parse_q(sub, sn, kind, a, b) && !reverse_noise(a) && !reverse_noise(b)) return 1;
        }
        if ((ieq(tok[i], "is") || ieq(tok[i], "does") || ieq(tok[i], "do") || ieq(tok[i], "if")) &&
            i + 2 < n && !reverse_noise(tok[i + 1])) {
            sn = 0;
            while (i + sn < n && sn < L_TOK) { scpy(sub[sn], L_WORD, tok[i + sn]); sn++; }
            if (parse_q(sub, sn, kind, a, b) && !reverse_noise(a) && !reverse_noise(b)) return 1;
        }
        if (ieq(tok[i], "all") || ieq(tok[i], "every") || ieq(tok[i], "each") ||
            ieq(tok[i], "some") || ieq(tok[i], "no") || ieq(tok[i], "none")) {
            sn = 0;
            while (i + sn < n && sn < L_TOK) { scpy(sub[sn], L_WORD, tok[i + sn]); sn++; }
            if (parse_stmt_claim(sub, sn, kind, a, b)) return 1;
        }
    }
    return 0;
}

static void emit_fact_txt(char *out, u32 cap, u32 *k, const LogicFact *f) {
    const char *tag = f->kind == F_ALL ? "all " :
                      f->kind == F_NO ? "no " :
                      f->kind == F_SOME ? "some " : "imp ";
    u32 i = 0;
    if (!out || !k) return;
    if (*k && *k + 2 < cap) { out[(*k)++] = ';'; out[(*k)++] = ' '; }
    while (tag[i] && *k + 1 < cap) out[(*k)++] = tag[i++];
    i = 0;
    while (f->a[i] && *k + 1 < cap) out[(*k)++] = f->a[i++];
    if (*k + 1 < cap) out[(*k)++] = ' ';
    i = 0;
    while (f->b[i] && *k + 1 < cap) out[(*k)++] = f->b[i++];
    out[*k] = 0;
}

static int used_from_proof(const Proof *p, u32 *idx, u32 *nidx) {
    u32 i, j, n = 0;
    if (!p || !idx || !nidx) return 0;
    for (i = 0; i < p->n; i++) {
        if (p->s[i].rule != R_GIVEN) continue;
        for (j = 0; j < n; j++) if (idx[j] == p->s[i].fact_i) break;
        if (j < n) continue;
        if (n >= L_MAX) return 0;
        idx[n++] = p->s[i].fact_i;
    }
    *nidx = n;
    return n > 0 || p->n > 0;
}

static int path_uses_same(const u32 *a, u32 na, const u32 *b, u32 nb) {
    u32 i, j, hit;
    if (na != nb) return 0;
    for (i = 0; i < na; i++) {
        hit = 0;
        for (j = 0; j < nb; j++) if (a[i] == b[j]) { hit = 1; break; }
        if (!hit) return 0;
    }
    return 1;
}

static int collect_kind_paths(const LogicFact *tab, u32 n, u32 kind, const char *src, const char *dst,
                              u32 sets[][L_PATH], u32 *nset_len, u32 *nsets, u32 cap) {
    char ns[L_WORD], nd[L_WORD];
    u32 stack_n[L_PATH], stack_e[L_PATH], sp = 0;
    u32 seen_node;
    char cur[L_WORD];
    slower(ns, L_WORD, src);
    slower(nd, L_WORD, dst);
    *nsets = 0;
    if (ieq(ns, nd)) {
        nset_len[0] = 0;
        *nsets = 1;
        return 1;
    }
    scpy(cur, L_WORD, ns);
    /* Iterative DFS with explicit path; bounded. Recursion avoided. */
    {
        u32 edge_i[L_PATH];
        u32 depth = 0;
        edge_i[0] = 0;
        scpy(cur, L_WORD, ns);
        while (1) {
            u32 r, progressed = 0;
            for (r = edge_i[depth]; r < n; r++) {
                u32 k, cyc = 0;
                if (tab[r].kind != kind) continue;
                if (!ieq(tab[r].a, cur)) continue;
                for (k = 0; k < depth; k++) {
                    if (ieq(tab[stack_e[k]].b, tab[r].b) || ieq(tab[stack_e[k]].a, tab[r].b)) cyc = 1;
                }
                if (ieq(tab[r].b, ns) || cyc) continue;
                stack_e[depth] = r;
                if (ieq(tab[r].b, nd)) {
                    u32 s, dup = 0;
                    if (*nsets < cap) {
                        for (s = 0; s < *nsets; s++) {
                            if (path_uses_same(sets[s], nset_len[s], stack_e, depth + 1)) { dup = 1; break; }
                        }
                        if (!dup) {
                            for (s = 0; s <= depth; s++) sets[*nsets][s] = stack_e[s];
                            nset_len[*nsets] = depth + 1;
                            (*nsets)++;
                        }
                    } else {
                        (*nsets)++;
                    }
                    continue;
                }
                if (depth + 1 >= L_PATH) continue;
                edge_i[depth] = r + 1;
                depth++;
                edge_i[depth] = 0;
                scpy(cur, L_WORD, tab[r].b);
                progressed = 1;
                break;
            }
            if (progressed) continue;
            if (depth == 0) break;
            depth--;
            if (depth == 0) scpy(cur, L_WORD, ns);
            else scpy(cur, L_WORD, tab[stack_e[depth - 1]].b);
        }
        (void)stack_n;
        (void)sp;
        (void)seen_node;
    }
    return *nsets > 0;
}

static int reverse_answer(const LogicFact *tab, u32 nfact, const LogicFact *stated, u32 nstated,
                          int kind, const char *a, const char *b, int want_missing,
                          char *out, u32 cap) {
    Proof p;
    const char *why = 0;
    u32 idx[L_MAX], nidx = 0, i, k = 0, extra = 0;
    LogicFact mini[L_MAX];
    u32 nmini = 0;
    u32 sets[4][L_PATH], nlen[4], nsets = 0;
    u32 ck;
    if (!out || cap < 8) return -1;
    out[0] = 0;
    ck = (u32)((kind == Q_IMP) ? F_IMP : F_ALL);
    if (kind == Q_ISA || kind == Q_ALL || kind == Q_IMP) {
        collect_kind_paths(tab, nfact, ck, a, b, sets, nlen, &nsets, 4);
        if (nsets == 0) return fail_closed(out, cap, "FAIL_CLOSED insufficient premises.");
        if (nsets > 1) return fail_closed(out, cap, "AMBIGUOUS sufficient premise sets.");
        if (!produce_proof(&p, tab, nfact, kind, a, b, 1) ||
            !check_proof(tab, nfact, &p, kind, a, b, 1, &why))
            return fail_closed(out, cap, why ? why : "FAIL_CLOSED proof chain failed verification.");
        if (!used_from_proof(&p, idx, &nidx))
            return fail_closed(out, cap, "FAIL_CLOSED proof chain is incomplete.");
        for (i = 0; i < nidx; i++) {
            u32 s, already = 0;
            if (idx[i] >= nfact) return fail_closed(out, cap, "FAIL_CLOSED proof uses an unstated premise.");
            mini[nmini] = tab[idx[i]];
            nmini++;
            if (want_missing) {
                for (s = 0; s < nstated; s++) {
                    if (stated[s].kind == tab[idx[i]].kind &&
                        ieq(stated[s].a, tab[idx[i]].a) && ieq(stated[s].b, tab[idx[i]].b))
                        already = 1;
                }
                if (already) continue;
            }
            emit_fact_txt(out, cap, &k, &tab[idx[i]]);
            extra++;
        }
        if (nmini) {
            Proof mp;
            if (!produce_proof(&mp, mini, nmini, kind, a, b, 1) ||
                !check_proof(mini, nmini, &mp, kind, a, b, 1, &why))
                return fail_closed(out, cap, "FAIL_CLOSED reconstructed premises do not establish the conclusion.");
        }
        if (want_missing && extra == 0) { scpy(out, cap, "none missing"); return 1; }
        if (!out[0]) {
            if (ieq(a, b)) { scpy(out, cap, "identity"); return 1; }
            return fail_closed(out, cap, "FAIL_CLOSED insufficient premises.");
        }
        return 1;
    }
    if (!produce_proof(&p, tab, nfact, kind, a, b, 1) ||
        !check_proof(tab, nfact, &p, kind, a, b, 1, &why))
        return fail_closed(out, cap, "FAIL_CLOSED insufficient premises.");
    if (!used_from_proof(&p, idx, &nidx) || nidx == 0)
        return fail_closed(out, cap, "FAIL_CLOSED insufficient premises.");
    /* Detect a second distinct witness by scanning unused facts of the same family. */
    {
        u32 alt = 0, r;
        for (r = 0; r < nfact; r++) {
            u32 u, used = 0;
            Proof q;
            LogicFact one[L_MAX];
            u32 no = 0;
            for (u = 0; u < nidx; u++) if (idx[u] == r) used = 1;
            if (used) continue;
            if (kind == Q_NO && tab[r].kind != F_NO && tab[r].kind != F_ALL) continue;
            if (kind == Q_SOME && tab[r].kind != F_SOME && tab[r].kind != F_ALL) continue;
            for (u = 0; u < nidx; u++) one[no++] = tab[idx[u]];
            one[no++] = tab[r];
            if (produce_proof(&q, tab, nfact, kind, a, b, 1)) {
                u32 idx2[L_MAX], n2 = 0;
                used_from_proof(&q, idx2, &n2);
                if (n2 && !path_uses_same(idx, nidx, idx2, n2)) alt++;
            }
            (void)one;
        }
        if (alt) {
            /* The producer returns one witness; a second independent proof set is ambiguity. */
            u32 r2, found_alt = 0;
            for (r2 = 0; r2 < nfact && !found_alt; r2++) {
                LogicFact trial[L_MAX];
                u32 nt = 0, u, skip = 0;
                Proof tpr;
                for (u = 0; u < nidx; u++) if (idx[u] == r2) skip = 1;
                if (skip) continue;
                for (u = 0; u < nfact; u++) if (u != idx[0] || nidx == 0) trial[nt++] = tab[u];
                if (nidx) {
                    /* Drop the first used premise and see if the remainder still proves it. */
                    nt = 0;
                    for (u = 0; u < nfact; u++) {
                        if (u == idx[0]) continue;
                        trial[nt++] = tab[u];
                    }
                    if (produce_proof(&tpr, trial, nt, kind, a, b, 1) &&
                        check_proof(trial, nt, &tpr, kind, a, b, 1, &why))
                        found_alt = 1;
                }
            }
            if (found_alt) return fail_closed(out, cap, "AMBIGUOUS sufficient premise sets.");
        }
    }
    for (i = 0; i < nidx; i++) {
        u32 s, already = 0;
        if (idx[i] >= nfact) return fail_closed(out, cap, "FAIL_CLOSED proof uses an unstated premise.");
        if (want_missing) {
            for (s = 0; s < nstated; s++) {
                if (stated[s].kind == tab[idx[i]].kind &&
                    ieq(stated[s].a, tab[idx[i]].a) && ieq(stated[s].b, tab[idx[i]].b))
                    already = 1;
            }
            if (already) continue;
        }
        emit_fact_txt(out, cap, &k, &tab[idx[i]]);
        extra++;
    }
    if (want_missing && extra == 0) { scpy(out, cap, "none missing"); return 1; }
    if (!out[0]) return fail_closed(out, cap, "FAIL_CLOSED insufficient premises.");
    return 1;
}

static int looks_question(char tok[][L_WORD], int n) {
    if (n < 1) return 0;
    return ieq(tok[0], "is") || ieq(tok[0], "are") || ieq(tok[0], "does") ||
           ieq(tok[0], "do") || ieq(tok[0], "can") || ieq(tok[0], "if");
}

static int learn_tokens(LogicFact *tab, u32 *nfact, char tok[][L_WORD], int n) {
    int i, j, then = -1;
    if (n < 3) return 0;
    if (looks_question(tok, n) && (ieq(tok[0], "is") || ieq(tok[0], "are") ||
        ieq(tok[0], "does") || ieq(tok[0], "do")))
        return 0;

    if ((ieq(tok[0], "if") || ieq(tok[0], "when")) ) {
        for (i = 1; i < n; i++) if (ieq(tok[i], "then")) { then = i; break; }
        if (then > 1 && then + 1 < n) {
            int cons = skip_art(tok, then + 1, n);
            int cond = skip_art(tok, 1, then);
            if (cond < then && cons < n) return add_fact_to(tab, nfact, F_IMP, tok[cond], tok[cons]);
        }
        return 0;
    }

    for (i = 1; i + 1 < n; i++) {
        if (ieq(tok[i], "implies") || ieq(tok[i], "imply"))
            return add_fact_to(tab, nfact, F_IMP, tok[i - 1], tok[i + 1]);
    }

    if ((ieq(tok[0], "all") || ieq(tok[0], "every") || ieq(tok[0], "each")) && n >= 4) {
        int subj = skip_art(tok, 1, n);
        int rel = -1;
        for (i = subj + 1; i < n; i++) if (ieq(tok[i], "are") || ieq(tok[i], "is")) { rel = i; break; }
        if (rel > 0) {
            j = skip_art(tok, rel + 1, n);
            if (subj < n && j < n) return add_fact_to(tab, nfact, F_ALL, tok[subj], tok[j]);
        }
    }

    if ((ieq(tok[0], "no") || ieq(tok[0], "none")) && n >= 4) {
        int subj = skip_art(tok, 1, n);
        if (ieq(tok[1], "of") ) subj = skip_art(tok, 2, n);
        int rel = -1;
        for (i = subj + 1; i < n; i++) if (ieq(tok[i], "are") || ieq(tok[i], "is")) { rel = i; break; }
        if (rel > 0) {
            j = skip_art(tok, rel + 1, n);
            if (subj < n && j < n) return add_fact_to(tab, nfact, F_NO, tok[subj], tok[j]);
        }
    }

    if (ieq(tok[0], "some") && n >= 4) {
        int subj = skip_art(tok, 1, n);
        int rel = -1;
        for (i = subj + 1; i < n; i++) if (ieq(tok[i], "are") || ieq(tok[i], "is")) { rel = i; break; }
        if (rel > 0) {
            j = skip_art(tok, rel + 1, n);
            if (subj < n && j < n) return add_fact_to(tab, nfact, F_SOME, tok[subj], tok[j]);
        }
    }

    for (i = 0; i < n; i++) {
        if (ieq(tok[i], "is") || ieq(tok[i], "are")) {
            int subj, obj;
            if (i == 0) return 0;
            subj = i - 1;
            obj = skip_art(tok, i + 1, n);
            if (obj < n && !is_stop(tok[subj]))
                return add_fact_to(tab, nfact, F_ALL, tok[subj], tok[obj]);
        }
    }
    return 0;
}

static int learn_into(LogicFact *tab, u32 *nfact, const char *sent) {
    char tok[L_TOK][L_WORD];
    int n = tokenize(sent, tok, L_TOK);
    return learn_tokens(tab, nfact, tok, n);
}

void gv3_logic_reset(void) {
    g_n = 0;
}

int gv3_logic_learn_sentence(const char *sent) {
    return learn_into(g_f, &g_n, sent);
}

u32 gv3_logic_learn_text(const char *text) {
    const char *p = text;
    u32 wrote = 0;
    if (!text) return 0;
    while (*p) {
        char sent[L_TEXT];
        u32 n = 0;
        while (*p && (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t')) p++;
        if (!*p) break;
        while (*p && *p != '.' && *p != '\n' && *p != '?' && *p != '!' && n + 1 < sizeof sent)
            sent[n++] = *p++;
        sent[n] = 0;
        if (*p) p++;
        if (gv3_logic_learn_sentence(sent)) wrote++;
    }
    return wrote;
}

static void strip_yn(char *s) {
    u32 n = slen(s);
    char low[L_TEXT];
    u32 i, cut;
    if (!s || n == 0) return;
    if (n >= L_TEXT) n = L_TEXT - 1;
    for (i = 0; i < n; i++) low[i] = lowc(s[i]);
    low[n] = 0;
    cut = n;
    /* Drop a trailing "answer yes or no" instruction, with or without punctuation. */
    for (i = 0; i + 16 < n + 1; i++) {
        if (low[i] == 'a' && low[i + 1] == 'n' && low[i + 2] == 's' && low[i + 3] == 'w' &&
            low[i + 4] == 'e' && low[i + 5] == 'r') {
            u32 j = i + 6;
            while (j < n && (low[j] == ' ' || low[j] == '?' || low[j] == '.')) j++;
            if (j + 2 < n && low[j] == 'y' && low[j + 1] == 'e' && low[j + 2] == 's') {
                cut = i;
                while (cut && (s[cut - 1] == ' ' || s[cut - 1] == '?' || s[cut - 1] == '.')) cut--;
                s[cut] = 0;
                return;
            }
        }
    }
}

static int split_sents(const char *text, char sent[][L_TEXT], int max) {
    const char *p = text;
    int n = 0;
    if (!text) return 0;
    while (*p && n < max) {
        u32 k = 0;
        while (*p && (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t')) p++;
        if (!*p) break;
        while (*p && *p != '.' && *p != '?' && *p != '!' && *p != '\n' && k + 1 < L_TEXT)
            sent[n][k++] = *p++;
        sent[n][k] = 0;
        if (*p) p++;
        if (sent[n][0]) n++;
    }
    return n;
}

static int find_comma(const char *s) {
    u32 i = 0;
    if (!s) return -1;
    while (s[i]) {
        if (s[i] == ',') return (int)i;
        i++;
    }
    return -1;
}

static int starts_if(const char *s) {
    while (*s == ' ' || *s == '\t') s++;
    return (lowc(s[0]) == 'i' && lowc(s[1]) == 'f' && (s[2] == ' ' || s[2] == '\t'));
}

static int split_and_learn(LogicFact *tab, u32 *nfact, const char *clause) {
    char buf[L_TEXT];
    u32 n = 0, i = 0, wrote = 0;
    if (!clause) return 0;
    while (clause[n] && n + 1 < L_TEXT) { buf[n] = clause[n]; n++; }
    buf[n] = 0;
    while (buf[i]) {
        char piece[L_TEXT];
        u32 k = 0, j = i;
        while (buf[j]) {
            if ((lowc(buf[j]) == 'a') && (lowc(buf[j + 1]) == 'n') && (lowc(buf[j + 2]) == 'd') &&
                (j == 0 || buf[j - 1] == ' ') && (buf[j + 3] == ' ' || buf[j + 3] == 0))
                break;
            j++;
        }
        while (buf[i] == ' ') i++;
        while (i < j && k + 1 < L_TEXT) piece[k++] = buf[i++];
        while (k && piece[k - 1] == ' ') k--;
        piece[k] = 0;
        if (piece[0] && learn_into(tab, nfact, piece)) wrote++;
        if (!buf[j]) break;
        i = j + 3;
    }
    return (int)wrote;
}

static int parse_q(char tok[][L_WORD], int n, int *kind, char *a, char *b) {
    int i, obj;
    *kind = Q_NONE;
    a[0] = 0; b[0] = 0;
    if (n < 3) return 0;
    if (ieq(tok[0], "are") && n >= 4) {
        if (ieq(tok[1], "all") || ieq(tok[1], "every")) {
            i = skip_art(tok, 2, n);
            obj = last_term(tok, n);
            if (i < n && obj > i) { *kind = Q_ALL; scpy(a, L_WORD, tok[i]); scpy(b, L_WORD, tok[obj]); return 1; }
        }
        if (ieq(tok[1], "some")) {
            i = skip_art(tok, 2, n);
            obj = last_term(tok, n);
            if (i < n && obj > i) { *kind = Q_SOME; scpy(a, L_WORD, tok[i]); scpy(b, L_WORD, tok[obj]); return 1; }
        }
        if (ieq(tok[1], "no") || ieq(tok[1], "none")) {
            i = skip_art(tok, 2, n);
            obj = last_term(tok, n);
            if (i < n && obj > i) { *kind = Q_NO; scpy(a, L_WORD, tok[i]); scpy(b, L_WORD, tok[obj]); return 1; }
        }
    }
    if (ieq(tok[0], "is") && n >= 3) {
        i = skip_art(tok, 1, n);
        obj = -1;
        {
            int t;
            for (t = i + 1; t < n; t++) if (ieq(tok[t], "a") || ieq(tok[t], "an")) { obj = skip_art(tok, t, n); break; }
        }
        if (obj < 0) obj = last_term(tok, n);
        if (i < n && obj >= 0 && obj < n && obj != i) {
            *kind = Q_ISA; scpy(a, L_WORD, tok[i]); scpy(b, L_WORD, tok[obj]); return 1;
        }
    }
    if ((ieq(tok[0], "does") || ieq(tok[0], "do")) && n >= 4) {
        for (i = 1; i < n; i++) {
            if (ieq(tok[i], "imply") || ieq(tok[i], "implies")) {
                obj = last_term(tok, n);
                if (obj > i) { *kind = Q_IMP; scpy(a, L_WORD, tok[1]); scpy(b, L_WORD, tok[obj]); return 1; }
            }
        }
    }
    if ((ieq(tok[0], "if") || ieq(tok[0], "when"))) {
        int then = -1;
        for (i = 1; i < n; i++) if (ieq(tok[i], "then")) { then = i; break; }
        if (then > 1 && then + 1 < n) {
            int cond = skip_art(tok, 1, then);
            obj = skip_art(tok, then + 1, n);
            if (cond < then && obj < n) { *kind = Q_IMP; scpy(a, L_WORD, tok[cond]); scpy(b, L_WORD, tok[obj]); return 1; }
        }
    }
    return 0;
}

static int emit_yn(char *out, u32 cap, int yes) {
    if (!out || cap < 4) return -1;
    if (yes) { scpy(out, cap, "yes"); return 1; }
    scpy(out, cap, "no");
    return 1;
}

static int fail_closed(char *out, u32 cap, const char *why) {
    scpy(out, cap, why);
    return -1;
}

static int answer_q(const LogicFact *tab, u32 nfact, int kind, const char *a, const char *b,
                    char *out, u32 cap) {
    int yes = 0, no = 0;
    if (kind == Q_ISA || kind == Q_ALL) {
        yes = all_reach(tab, nfact, a, b);
        no = no_disjoint(tab, nfact, a, b);
    } else if (kind == Q_NO) {
        yes = no_disjoint(tab, nfact, a, b);
        no = all_reach(tab, nfact, a, b) || some_holds(tab, nfact, a, b);
    } else if (kind == Q_SOME) {
        yes = some_holds(tab, nfact, a, b);
        no = no_disjoint(tab, nfact, a, b);
    } else if (kind == Q_IMP) {
        yes = imp_reach(tab, nfact, a, b);
        no = 0;
    } else {
        return 0;
    }
    if (yes && no) return fail_closed(out, cap, "FAIL_CLOSED conflicting premises.");
    if (yes) {
        const char *why = 0;
        if (!verify_claim(tab, nfact, kind, a, b, 1, &why))
            return fail_closed(out, cap, why ? why : "FAIL_CLOSED proof chain failed verification.");
        return emit_yn(out, cap, 1);
    }
    if (no) {
        const char *why = 0;
        if (!verify_claim(tab, nfact, kind, a, b, 0, &why))
            return fail_closed(out, cap, why ? why : "FAIL_CLOSED proof chain failed verification.");
        return emit_yn(out, cap, 0);
    }
    return fail_closed(out, cap, "FAIL_CLOSED conclusion is not established.");
}

int gv3_logic_query(const char *q, char *out, u32 cap) {
    char work[L_TEXT * 2];
    char sent[L_SENT][L_TEXT];
    char tok[L_TOK][L_WORD];
    LogicFact scratch[L_MAX];
    u32 ns = 0, n0, i;
    int nsent, kind = Q_NONE, ntok;
    char a[L_WORD], b[L_WORD];
    int comma;
    if (!out || cap < 8) return -1;
    out[0] = 0;
    if (!q) return 0;
    scpy(work, sizeof work, q);
    strip_yn(work);
    n0 = g_n;
    for (i = 0; i < g_n && i < L_MAX; i++) {
        scratch[i].kind = g_f[i].kind;
        scpy(scratch[i].a, L_WORD, g_f[i].a);
        scpy(scratch[i].b, L_WORD, g_f[i].b);
    }
    ns = g_n;

    comma = find_comma(work);
    if (starts_if(work) && comma > 0) {
        char left[L_TEXT], right[L_TEXT];
        u32 k = 0, p;
        const char *s = work;
        while (*s == ' ' || *s == '\t') s++;
        s += 2;
        while (*s == ' ' || *s == '\t') s++;
        while (*s && s < work + comma && k + 1 < L_TEXT) left[k++] = *s++;
        left[k] = 0;
        p = (u32)comma + 1;
        k = 0;
        while (work[p] == ' ' || work[p] == '\t') p++;
        while (work[p] && k + 1 < L_TEXT) right[k++] = work[p++];
        right[k] = 0;
        split_and_learn(scratch, &ns, left);
        ntok = tokenize(right, tok, L_TOK);
        if (looks_reverse(tok, ntok)) {
            LogicFact stated[L_SENT];
            u32 nstated = 0, before = g_n;
            int want_missing = has_word(tok, ntok, "missing");
            /* Query-local premises on the left of the comma are the stated set. */
            if (ns > before) {
                u32 t;
                for (t = before; t < ns && nstated < L_SENT; t++) stated[nstated++] = scratch[t];
            }
            if (!parse_reverse_claim(tok, ntok, &kind, a, b))
                return fail_closed(out, cap, "FAIL_CLOSED reverse conclusion is not established.");
            (void)n0;
            return reverse_answer(scratch, ns, stated, nstated, kind, a, b, want_missing, out, cap);
        }
        if (!parse_q(tok, ntok, &kind, a, b)) {
            g_n = n0;
            return 0;
        }
        return answer_q(scratch, ns, kind, a, b, out, cap);
    }

    nsent = split_sents(work, sent, L_SENT);
    if (nsent <= 0) return 0;
    {
        LogicFact stated[L_SENT];
        u32 nstated = 0;
        for (i = 0; i + 1 < (u32)nsent; i++) {
            LogicFact one[2];
            u32 no = 0;
            learn_into(one, &no, sent[i]);
            learn_into(scratch, &ns, sent[i]);
            if (no && nstated < L_SENT) {
                stated[nstated] = one[0];
                nstated++;
            }
        }
        ntok = tokenize(sent[nsent - 1], tok, L_TOK);
        if (looks_reverse(tok, ntok)) {
            int want_missing = has_word(tok, ntok, "missing");
            if (!parse_reverse_claim(tok, ntok, &kind, a, b))
                return fail_closed(out, cap, "FAIL_CLOSED reverse conclusion is not established.");
            (void)n0;
            return reverse_answer(scratch, ns, stated, nstated, kind, a, b, want_missing, out, cap);
        }
        if (!parse_q(tok, ntok, &kind, a, b)) {
            /* Single if-then study question without comma still answers IMP. */
            if (nsent == 1 && looks_question(tok, ntok) && parse_q(tok, ntok, &kind, a, b))
                return answer_q(scratch, ns, kind, a, b, out, cap);
            return 0;
        }
        (void)n0;
        return answer_q(scratch, ns, kind, a, b, out, cap);
    }
}

static int write_all(const wchar_t *path, const char *data, u32 len) {
    HANDLE h;
    DWORD w = 0;
    if (!path || !path[0] || !data) return 0;
    h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!WriteFile(h, data, len, &w, 0) || w != len) { CloseHandle(h); return 0; }
    CloseHandle(h);
    return 1;
}

static char *read_all(const wchar_t *path, u32 *len) {
    HANDLE h;
    LARGE_INTEGER sz;
    char *b;
    DWORD got = 0;
    if (!path || !path[0]) return 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > (1 << 20)) { CloseHandle(h); return 0; }
    b = (char *)VirtualAlloc(0, (SIZE_T)sz.QuadPart + 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!b) { CloseHandle(h); return 0; }
    if (!ReadFile(h, b, (DWORD)sz.QuadPart, &got, 0) || got != (DWORD)sz.QuadPart) {
        VirtualFree(b, 0, MEM_RELEASE);
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    b[got] = 0;
    if (len) *len = got;
    return b;
}

int gv3_logic_save(const wchar_t *path) {
    char buf[8192];
    u32 n = 0, i, k;
    const char *hdr = "GV3LOGIC 1\n";
    while (hdr[n]) { buf[n] = hdr[n]; n++; }
    for (i = 0; i < g_n; i++) {
        const char *tag = g_f[i].kind == F_ALL ? "all " :
                          g_f[i].kind == F_NO ? "no " :
                          g_f[i].kind == F_SOME ? "some " : "imp ";
        k = 0;
        while (tag[k] && n + 1 < sizeof buf) buf[n++] = tag[k++];
        k = 0;
        while (g_f[i].a[k] && n + 1 < sizeof buf) buf[n++] = g_f[i].a[k++];
        if (n + 1 < sizeof buf) buf[n++] = ' ';
        k = 0;
        while (g_f[i].b[k] && n + 1 < sizeof buf) buf[n++] = g_f[i].b[k++];
        if (n + 1 < sizeof buf) buf[n++] = '\n';
    }
    buf[n] = 0;
    return write_all(path, buf, n);
}

int gv3_logic_load(const wchar_t *path) {
    u32 len = 0, i;
    char *b = read_all(path, &len);
    char *cur;
    if (!b) return 0;
    gv3_logic_reset();
    cur = b;
    if (cur[0] == 'G') {
        while (*cur && *cur != '\n') cur++;
        if (*cur == '\n') cur++;
    }
    while (*cur) {
        char line[160];
        char tok[8][L_WORD];
        int nt;
        u32 k = 0;
        while (*cur && *cur != '\n' && k + 1 < sizeof line) line[k++] = *cur++;
        line[k] = 0;
        if (*cur == '\n') cur++;
        nt = tokenize(line, tok, 8);
        if (nt >= 3 && ieq(tok[0], "all")) add_fact(F_ALL, tok[1], tok[2]);
        else if (nt >= 3 && ieq(tok[0], "no")) add_fact(F_NO, tok[1], tok[2]);
        else if (nt >= 3 && ieq(tok[0], "some")) add_fact(F_SOME, tok[1], tok[2]);
        else if (nt >= 3 && ieq(tok[0], "imp")) add_fact(F_IMP, tok[1], tok[2]);
    }
    VirtualFree(b, 0, MEM_RELEASE);
    (void)i;
    (void)len;
    return 1;
}

static void mind_logic_path(const wchar_t *root, wchar_t *out) {
    u32 n = 0;
    const wchar_t *leaf = L"logic.fact";
    out[0] = 0;
    if (!root) return;
    while (root[n] && n + 1 < MAX_PATH) { out[n] = root[n]; n++; }
    if (n && out[n - 1] != L'\\' && out[n - 1] != L'/' && n + 1 < MAX_PATH) out[n++] = L'\\';
    while (*leaf && n + 1 < MAX_PATH) out[n++] = *leaf++;
    out[n] = 0;
}

static void logic_path_from_ramf(const wchar_t *ramf, wchar_t *out) {
    u32 n = 0;
    out[0] = 0;
    if (!ramf) return;
    while (ramf[n] && n + 7 < MAX_PATH) { out[n] = ramf[n]; n++; }
    if (n + 6 < MAX_PATH) {
        out[n++] = L'.'; out[n++] = L'l'; out[n++] = L'o';
        out[n++] = L'g'; out[n++] = L'i'; out[n++] = L'c';
    }
    out[n] = 0;
}

int gv3_logic_bind_mind(const wchar_t *root) {
    mind_logic_path(root, g_mind_logic);
    return gv3_logic_load_mind();
}

int gv3_logic_save_mind(void) {
    if (!g_mind_logic[0]) return 1;
    return gv3_logic_save(g_mind_logic);
}

int gv3_logic_load_mind(void) {
    DWORD a;
    if (!g_mind_logic[0]) return 1;
    a = GetFileAttributesW(g_mind_logic);
    if (a == INVALID_FILE_ATTRIBUTES) return 1;
    return gv3_logic_load(g_mind_logic);
}

static int learn_file(const wchar_t *path) {
    u32 n = 0;
    char *b = read_all(path, &n);
    if (!b) return 0;
    gv3_logic_learn_text(b);
    VirtualFree(b, 0, MEM_RELEASE);
    return 1;
}

int Gv3_LogicLearnW(const wchar_t *path) {
    if (!path) return 1;
    return learn_file(path) ? 0 : 1;
}

static int ends_txt(const wchar_t *name) {
    u32 n = 0;
    wchar_t a, b, c, d;
    if (!name) return 0;
    while (name[n]) n++;
    if (n < 4) return 0;
    a = name[n - 4]; b = name[n - 3]; c = name[n - 2]; d = name[n - 1];
    if (a == L'.' && (b == L't' || b == L'T') && (c == L'x' || c == L'X') && (d == L't' || d == L'T')) return 1;
    return 0;
}

static int learn_dir(const wchar_t *dir, u32 depth) {
    WIN32_FIND_DATAW fd;
    HANDLE h;
    wchar_t pat[MAX_PATH], child[MAX_PATH];
    u32 n = 0, i;
    if (!dir || depth > 8) return 1;
    while (dir[n] && n + 3 < MAX_PATH) { pat[n] = dir[n]; n++; }
    if (n && pat[n - 1] != L'\\' && pat[n - 1] != L'/') pat[n++] = L'\\';
    pat[n++] = L'*';
    pat[n] = 0;
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if (fd.cFileName[0] == L'.' && (!fd.cFileName[1] || (fd.cFileName[1] == L'.' && !fd.cFileName[2])))
            continue;
        n = 0;
        while (dir[n] && n + 1 < MAX_PATH) { child[n] = dir[n]; n++; }
        if (n && child[n - 1] != L'\\' && child[n - 1] != L'/' && n + 1 < MAX_PATH) child[n++] = L'\\';
        i = 0;
        while (fd.cFileName[i] && n + 1 < MAX_PATH) child[n++] = fd.cFileName[i++];
        child[n] = 0;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) learn_dir(child, depth + 1);
        else if (ends_txt(fd.cFileName)) learn_file(child);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return 1;
}

int Gv3_LogicLearnSourceW(const wchar_t *path) {
    DWORD a;
    if (!path) return 1;
    a = GetFileAttributesW(path);
    if (a == INVALID_FILE_ATTRIBUTES) return 1;
    if (a & FILE_ATTRIBUTE_DIRECTORY) return learn_dir(path, 0) ? 0 : 1;
    return learn_file(path) ? 0 : 1;
}

int Gv3_LogicSaveW(const wchar_t *ramf) {
    wchar_t path[MAX_PATH];
    if (!ramf) return 1;
    logic_path_from_ramf(ramf, path);
    if (g_mind_logic[0]) gv3_logic_save_mind();
    return gv3_logic_save(path) ? 0 : 1;
}

int Gv3_LogicLoadW(const wchar_t *ramf) {
    wchar_t path[MAX_PATH];
    DWORD a;
    if (!ramf) return 0;
    logic_path_from_ramf(ramf, path);
    a = GetFileAttributesW(path);
    if (a == INVALID_FILE_ATTRIBUTES) return 0;
    return gv3_logic_load(path) ? 0 : 1;
}

int Gv3_LogicAskW(const wchar_t *query) {
    char q[1024], ans[L_ANS];
    int n, r;
    DWORD w;
    HANDLE outh;
    if (!query) return 0;
    n = WideCharToMultiByte(CP_UTF8, 0, query, -1, q, (int)sizeof q, 0, 0);
    if (n <= 0) return 0;
    r = gv3_logic_query(q, ans, sizeof ans);
    if (r == 0) return 0;
    outh = GetStdHandle(STD_OUTPUT_HANDLE);
    {
        u32 k = slen(ans);
        WriteFile(outh, ans, k, &w, 0);
        WriteFile(outh, "\r\n", 2, &w, 0);
    }
    return r > 0 ? 1 : 2;
}
