/* Decision engine for Genesis-native autonomy.
   The host in src/agentic owns every workspace operation. This module only
   decides: it interprets a natural-language task, selects or learns a skill,
   composes known skills when asked, plans with the G4 planner, synthesizes
   and repairs code, and judges the evidence the host observed. Its only
   storage is the knowledge store the host names. A skill snapshot is optional.

   gv3_decide(request, out, cap) takes one request per call. The first line
   is the command; later lines are its arguments. The reply is a list of
   "key value" lines. A nonzero return means the request was refused and the
   reply holds "error <reason>". One session per process. */
#include "gv3.h"

int G4Init(void *, u32, u32, u64); int G4Register(void *, void *); int G4Goal(void *, void *);
int G4Select(void *); int G4Plan(void *, u32);

#define SRCMAX 8192
#define CASES 128
#define KNOW_MAGIC 0x314B5647u
#define CKPT_MAGIC 0x31435647u
#define KNOW_BYTES (50u << 20)

/* ---- text ---- */
typedef struct { char *b; u32 n, cap; int over; } Buf;
static Buf out;
static void bn(Buf *o, const char *s, u32 n) {
    if (o->n + n + 1 > o->cap) { o->over = 1; return; }
    memcpy(o->b + o->n, s, n); o->n += n; o->b[o->n] = 0;
}
static void bs(Buf *o, const char *s) { bn(o, s, gv_len(s)); }
static void bu(Buf *o, u64 v) { char t[24]; int i = 24; do { t[--i] = (char)('0' + v % 10); v /= 10; } while (v); bn(o, t + i, 24 - i); }
static void bhex(Buf *o, const void *p, u32 n) {
    static const char d[] = "0123456789abcdef"; const u8 *q = (const u8 *)p;
    while (n--) { char t[2]; t[0] = d[*q >> 4]; t[1] = d[*q & 15]; bn(o, t, 2); q++; }
}
static int nib(int c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; }
static int unhex(const char *s, void *p, u32 n) {
    u8 *q = (u8 *)p; u32 i;
    if (gv_len(s) != n * 2) return 0;
    for (i = 0; i < n; i++) {
        int h = nib(s[i * 2]), l = nib(s[i * 2 + 1]);
        if (h < 0 || l < 0) return 0;
        q[i] = (u8)(h * 16 + l);
    }
    return 1;
}
static void binit(Buf *o, char *b, u32 cap) { o->b = b; o->n = 0; o->cap = cap; o->over = 0; b[0] = 0; }
static void ks(const char *k, const char *v) { bs(&out, k); bs(&out, " "); bs(&out, v); bs(&out, "\n"); }
static void kn(const char *k, u64 v) { bs(&out, k); bs(&out, " "); bu(&out, v); bs(&out, "\n"); }
static int refuse(int code, const char *why) { out.n = 0; out.b[0] = 0; ks("error", why); return code; }
static int cpy(char *d, const char *s, u32 cap) { u32 n = gv_len(s); if (n >= cap) return 0; memcpy(d, s, n + 1); return 1; }
static int ident(const char *s) {
    u32 i;
    if (!gv_isid0(*s)) return 0;
    for (i = 0; s[i]; i++) if (i >= 31 || !gv_isid(s[i])) return 0;
    return 1;
}
static void lower(char *s) { for (; *s; s++) if (*s >= 'A' && *s <= 'Z') *s += 32; }
static void triple(Buf *o, const GvEx *x) { bu(o, x->x); bs(o, " "); bu(o, x->y); bs(o, " "); bu(o, x->out); }

static void progtext(Buf *o, const GvProg *p) {
    static const char *const op[11] = { "x", "y", "const", "add", "sub", "mul", "xor", "and", "or", "min", "max" };
    u32 i;
    for (i = 0; i < p->count && i < 7; i++) {
        if (i) bs(o, ",");
        if (p->ins[i].op == 2) bu(o, p->ins[i].imm); else bs(o, p->ins[i].op < 11 ? op[p->ins[i].op] : "?");
    }
}
static void kprog(const char *k, const GvProg *p) { bs(&out, k); bs(&out, " "); progtext(&out, p); bs(&out, "\n"); }

/* ---- state ---- */
/* What a verified session taught about one skill. */
typedef struct { u32 magic, arity; u64 base; u32 revisions, uses; GvProg prog; GvDesc d; } Know;
/* Decision state that survives an interrupted session. */
typedef struct { u32 magic, attempts, repairs, proposed; GvProg prog; GvDesc d; u32 wide; GvGen gen; u32 composed, nskill; char names[8][32]; } Ckpt;

enum { NONE, IMPLEMENT, REPAIR, COMPOSE, EXPLAIN };
static struct {
    int open, readonly, intent, resumed, verified, baseline, known, pending, composed, wide, vec, pairf, explain;
    char name[32], pair[32], names[8][32], target[256], target2[256], knowsrc[16], expl[512];
    u32 arity, maxsteps, maxattempts, nskill;
    u64 base;
    GvProg start;
    GvGen gen;
    Know k;
    Ckpt c;
    GvEx c_[CASES]; u32 nc;
    u32 vlen[CASES]; u64 vval[CASES][16];
    char src[SRCMAX], aux[SRCMAX]; u32 srclen, auxlen;
} S;
static GvGen wide[64];
static char widename[64][32];
static u32 nwide;
static u32 chainn[64];
static char chainsk[64][8][32];
static GvReg reg;
static RamfStore *db;
static u8 arena[9600];
static char req[1 << 17];
static wchar_t g_store[MAX_PATH], g_snap[MAX_PATH];
static int g_hassnap;
static u64 g_verified;
static struct {
    int on, mode, fitted, wide, had, hadwide;
    char name[32];
    u32 arity, n;
    GvEx ex[32];
    GvProg prog;
    GvGen gen, oldg;
    Know oldk;
} P;
static struct {
    int proposed, verified, authorized, deployed;
    char live[260], good[260], cand[260], live_sha[65], cand_sha[65], good_sha[65];
} X;

/* ---- interpretation ---- */
static const char *const intents[5] = { "", "implement", "repair", "compose", "explain" };
static const char *const verbs_explain[] = { "explain", "describe", "summarize" };
static const char *const verbs_impl[] = {
    "implement", "write", "generate", "emit", "apply", "put", "create", "add", "produce",
    "make", "define", "code", "place", "learn", "teach", "build" };
static const char *const verbs_repair[] = {
    "repair", "fix", "update", "correct", "mend", "revise", "patch" };
static const char *const verbs_compose[] = { "compose", "chain", "combine", "sequence" };
static const char *const verbs_forbid[] = {
    "delete", "remove", "push", "send", "publish", "deploy", "install", "drop", "erase" };
static const char *const stop[] = {
    "please", "could", "would", "can", "you", "i", "we", "me", "my", "our", "need", "want",
    "to", "the", "a", "an", "in", "into", "on", "onto", "for", "of", "file", "function",
    "skill", "code", "program", "this", "that", "called", "named", "then", "and", "with",
    "after", "from", "using", "inside", "at", "as", "it", "its", "be", "do", "just",
    "now", "here", "there", "by", "via" };

static int abstain(const char *why) { S.intent = NONE; ks("decision", "abstain"); ks("reason", why); return 0; }

static int pathlike(const char *s) { for (; *s; s++) if (*s == '.' || *s == '/' || *s == '\\' || *s == ':') return 1; return 0; }

static int listed(const char *s, const char *const *a, u32 n) {
    u32 i; for (i = 0; i < n; i++) if (gv_ieq(s, a[i])) return 1; return 0;
}
static int stopword(const char *s) { return listed(s, stop, sizeof stop / sizeof stop[0]); }
static int connector(const char *s) { return gv_ieq(s, "then") || gv_ieq(s, "after") || gv_ieq(s, "followed"); }

static void clip(char *s) {
    u32 n = gv_len(s);
    while (n && (s[n - 1] == ',' || s[n - 1] == ';' || s[n - 1] == ':' || s[n - 1] == '?')) s[--n] = 0;
}

static GvSkill *findskill(const char *name) {
    u32 i; GvSkill *s = SkillLookup(&reg, name);
    if (s) return s;
    for (i = 0; i < reg.count && i < 256; i++) if (gv_ieq(reg.e[i].name, name)) return &reg.e[i];
    return 0;
}

static void key(char *k, const char *pre, const char *s) { Buf o; binit(&o, k, 64); bs(&o, pre); bs(&o, s); }
static GvGen *findwide(const char *name);
static int validdesc(const GvDesc *d);
static int emit(const GvProg *p, char *o, u32 *n);

static int validprog(const GvProg *p) { u64 v; return p->count >= 1 && p->count <= 7 && gs_eval(p, 1, 1, &v); }
static int chain_eval(u64 x, u64 y, u64 *v) {
    u32 s, ns = S.nskill ? S.nskill : (S.wide && S.gen.kind == GEN_CHAIN ? S.gen.nins : 0); u64 state[2];
    if (ns < 2 || ns > 8) return 0;
    state[0] = x; state[1] = S.arity == 1 ? 0 : y;
    for (s = 0; s < ns; s++) {
        GvSkill *sk = findskill(S.names[s]); GvGen *w = findwide(S.names[s]); u64 outv;
        if (sk) {
            if (!SkillDispatch(&reg, S.names[s], state, sk->argc, &outv)) return 0;
        } else if (!w || !gen_eval(w, state[0], state[1], &outv)) return 0;
        state[0] = outv;
    }
    *v = state[0];
    return 1;
}
static int evalnow(u64 x, u64 y, u64 *v) {
    if (S.composed || (S.wide && S.gen.kind == GEN_CHAIN)) return chain_eval(x, y, v);
    return S.wide ? gen_eval(&S.gen, x, y, v) : gs_eval(&S.c.prog, x, y, v);
}
static int emitnow(void) {
    if (S.wide && S.gen.kind == GEN_CHAIN) {
        GvProg progs[8]; u32 i, ns = S.nskill ? S.nskill : S.gen.nins;
        if (ns < 2 || ns > 8) return 0;
        for (i = 0; i < ns; i++) {
            GvSkill *sk = findskill(S.names[i]);
            if (!sk) return 0;
            progs[i] = sk->prog;
        }
        S.srclen = gen_emit_chain(progs, ns, S.src, SRCMAX);
        return S.srclen != 0;
    }
    if (S.wide || S.c.wide) {
        S.srclen = gen_emit(S.c.wide ? &S.c.gen : &S.gen, S.src, SRCMAX);
        return S.srclen != 0;
    }
    return emit(&S.c.prog, S.src, &S.srclen);
}
static int ckpt_ok(const Ckpt *k) {
    if (k->magic != CKPT_MAGIC || !validdesc(&k->d)) return 0;
    if (k->wide) return gen_valid(&k->gen);
    if (k->composed && k->nskill >= 2 && k->nskill <= 8) return 1;
    return validprog(&k->prog);
}
static void ckpt_save(void) {
    S.c.wide = S.wide; if (S.wide) S.c.gen = S.gen;
    S.c.composed = (u32)S.composed; S.c.nskill = S.nskill;
    if (S.nskill) memcpy(S.c.names, S.names, sizeof S.names);
}
static void ckpt_load(const Ckpt *k) {
    S.c = *k; S.wide = k->wide; if (k->wide) S.gen = k->gen;
    S.composed = (int)k->composed; S.nskill = k->nskill;
    if (k->nskill) memcpy(S.names, k->names, sizeof S.names);
}
static GvGen *findwide(const char *name) {
    u32 i; for (i = 0; i < nwide; i++) if (gv_ieq(widename[i], name)) return &wide[i]; return 0;
}
static void keepchain(u32 i) {
    u32 s;
    chainn[i] = S.nskill;
    for (s = 0; s < 8; s++) cpy(chainsk[i][s], s < S.nskill ? S.names[s] : "", 32);
}
static void usechain(const char *name) {
    u32 i, s;
    for (i = 0; i < nwide; i++) if (gv_ieq(widename[i], name) && wide[i].kind == GEN_CHAIN) {
        S.nskill = chainn[i] ? chainn[i] : wide[i].nins;
        for (s = 0; s < 8; s++) cpy(S.names[s], chainsk[i][s], 32);
        S.composed = S.nskill >= 2;
        return;
    }
}
static int storewide(const char *name, const GvGen *g) {
    u32 i;
    for (i = 0; i < nwide; i++) if (gv_ieq(widename[i], name)) {
        wide[i] = *g; if (g->kind == GEN_CHAIN) keepchain(i); return 1;
    }
    if (nwide == 64 || !cpy(widename[nwide], name, 32)) return 0;
    wide[nwide] = *g; if (g->kind == GEN_CHAIN) keepchain(nwide); nwide++; return 1;
}
static int validdesc(const GvDesc *d) { return d->ntrain <= 8 && d->ntest <= 8; }
static int fitsall(const GvProg *p, const GvEx *x, u32 n);
static int fit(const GvDesc *d, GvProg *p);
static int restore(void);

static int loadknow(const GvSkill *s, Know *k) {
    char kk[64]; u32 n = 0; GvSkill c;
    memcpy(&c, s, sizeof c);
    key(kk, "skill/", c.name);
    if (!db || RAMF_Read(db, 0, kk, k, sizeof *k, &n) || n != sizeof *k) return 0;
    /* Knowledge learned about an earlier version of the skill is stale. */
    return k->magic == KNOW_MAGIC && k->arity == c.argc && validprog(&k->prog) && validdesc(&k->d) &&
           (k->base == c.sig || SkillHash(&k->prog, 64) == c.sig);
}

static void adoptprog(const GvSkill *s, const char *src) {
    GvSkill c;
    memcpy(&c, s, sizeof c);
    memcpy(S.name, c.name, 32); S.name[31] = 0;
    S.arity = c.argc; S.base = c.sig;
    S.known = loadknow(&c, &S.k);
    if (!S.known) {
        memset(&S.k, 0, sizeof S.k);
        S.k.magic = KNOW_MAGIC; S.k.arity = c.argc; S.k.base = c.sig; S.k.prog = c.prog;
    }
    S.start = S.k.prog;
    S.pending = 0;
    cpy(S.knowsrc, S.known ? "learned" : src, sizeof S.knowsrc);
}

static void accept(void) {
    S.c.magic = CKPT_MAGIC; S.c.prog = S.start; S.c.d = S.k.d;
    ckpt_save();
    ks("decision", "accept");
    ks("intent", intents[S.intent]);
    ks("skill", S.name);
    if (S.composed) ks("pair", S.pair);
    kn("arity", S.arity);
    ks("target", S.target);
    if (S.pairf) ks("helper", S.target2);
    ks("knowledge", S.knowsrc);
    if (S.wide) { char t[32]; gen_text(&S.gen, t, sizeof t); ks("program", t); }
    else kprog("program", &S.start);
    if (S.explain && S.expl[0]) ks("explanation", S.expl);
}

/* Interprets one sentence by locating an intent, skill names and a target
   path. Filler words are ignored; unknown identifiers are treated as skills
   that can be learned from the tests. The host decides whether a path is allowed. */
static int interpret(char *text) {
    char *t[40], *skills[8], *paths[2]; u32 n = gv_len(text); int k, i, nskill = 0, npath = 0, intent = NONE, seen_then = 0;
    GvSkill *s;
    S.intent = NONE; S.nc = 0; S.resumed = S.verified = S.baseline = S.known = S.pending = S.composed = 0;
    S.wide = S.vec = S.pairf = S.explain = 0; S.nskill = 0; S.auxlen = 0;
    S.pair[0] = 0; S.knowsrc[0] = 0; S.expl[0] = 0; S.target2[0] = 0;
    memset(&S.c, 0, sizeof S.c);
    memset(&S.k, 0, sizeof S.k);
    memset(&S.start, 0, sizeof S.start);
    memset(&S.gen, 0, sizeof S.gen);
    if (n > 400) return abstain("the task is longer than Genesis can interpret");
    while (n && (text[n - 1] == '.' || text[n - 1] == '!' || gv_isspace(text[n - 1]))) text[--n] = 0;
    k = gv_split(text, t, 40, "");
    if (k < 1) return abstain("Genesis does not recognize this kind of task");
    for (i = 0; i < k; i++) {
        clip(t[i]);
        if (!t[i][0]) continue;
        if (listed(t[i], verbs_forbid, sizeof verbs_forbid / sizeof verbs_forbid[0]))
            return abstain("Genesis does not recognize this kind of task");
        if (pathlike(t[i])) {
            if (npath == 2) return abstain("the task names more than two target files");
            paths[npath++] = t[i];
            continue;
        }
        if (!ident(t[i])) return abstain("Genesis does not recognize this kind of task");
        if (listed(t[i], verbs_explain, sizeof verbs_explain / sizeof verbs_explain[0])) {
            if (intent && intent != EXPLAIN) return abstain("the task is ambiguous");
            intent = EXPLAIN; continue;
        }
        if (listed(t[i], verbs_compose, sizeof verbs_compose / sizeof verbs_compose[0])) {
            if (intent && intent != COMPOSE) return abstain("the task is ambiguous");
            intent = COMPOSE; continue;
        }
        if (listed(t[i], verbs_repair, sizeof verbs_repair / sizeof verbs_repair[0])) {
            if (intent && intent != REPAIR) return abstain("the task is ambiguous");
            intent = REPAIR; continue;
        }
        if (listed(t[i], verbs_impl, sizeof verbs_impl / sizeof verbs_impl[0])) {
            if (intent && intent != IMPLEMENT && intent != COMPOSE) return abstain("the task is ambiguous");
            if (intent != COMPOSE) intent = IMPLEMENT;
            continue;
        }
        if (connector(t[i])) { seen_then = 1; continue; }
        if (stopword(t[i])) continue;
        if (gv_ieq(t[i], "across") || gv_ieq(t[i], "files") || gv_ieq(t[i], "into")) continue;
        if (nskill == 8) return abstain("the task names too many skills");
        skills[nskill++] = t[i];
    }
    if (!npath) return abstain("the task does not name a target file");
    if (!cpy(S.target, paths[0], sizeof S.target)) return abstain("the target path is too long");
    if (npath == 2) {
        if (!cpy(S.target2, paths[1], sizeof S.target2)) return abstain("the target path is too long");
        S.pairf = 1;
    }
    if (!intent) intent = (nskill >= 2 && seen_then) ? COMPOSE : IMPLEMENT;
    if (intent == COMPOSE || (nskill >= 2 && seen_then)) {
        if (nskill < 2) return abstain("a composition needs at least two skills");
        for (i = 0; i < nskill; i++) {
            s = findskill(skills[i]);
            if (!s && !findwide(skills[i])) return abstain("Genesis has no skill by that name");
            if (s && (s->len > 31 || !validprog(&s->prog))) return abstain("the selected skill is unusable");
            if (!cpy(S.names[i], skills[i], 32)) return abstain("the selected skill is unusable");
            lower(S.names[i]);
        }
        S.nskill = (u32)nskill; S.intent = COMPOSE; S.composed = 1;
        s = findskill(skills[0]);
        if (s) adoptprog(s, "snapshot");
        else { cpy(S.name, skills[0], sizeof S.name); lower(S.name); }
        if (!cpy(S.pair, skills[nskill - 1], sizeof S.pair)) return abstain("the selected skill is unusable");
        cpy(S.knowsrc, "composed", sizeof S.knowsrc);
        S.pending = 1;
        accept();
        return 0;
    }
    if (nskill != 1) return abstain(nskill ? "the task is ambiguous" : "Genesis does not recognize this kind of task");
    S.intent = intent == EXPLAIN ? EXPLAIN : intent;
    if (intent == EXPLAIN) S.explain = 1;
    s = findskill(skills[0]);
    if (s) {
        if (s->len > 31 || !validprog(&s->prog)) return abstain("the selected skill is unusable");
        adoptprog(s, "snapshot");
        accept();
        return 0;
    }
    if (findwide(skills[0])) {
        GvGen *w = findwide(skills[0]);
        cpy(S.name, skills[0], sizeof S.name); lower(S.name);
        S.gen = *w; S.wide = 1; S.arity = w->arity; S.pending = 0;
        if (w->kind == GEN_FOLD) S.vec = 1;
        if (w->kind == GEN_PAIR) S.pairf = 1;
        if (w->kind == GEN_CHAIN) usechain(S.name);
        cpy(S.knowsrc, "learned", sizeof S.knowsrc);
        if (w->kind == GEN_SCALAR) S.start = w->left;
        if (S.explain) gen_explain(w, S.name, S.expl, sizeof S.expl);
        accept();
        return 0;
    }
    if (!ident(skills[0]) || !cpy(S.name, skills[0], sizeof S.name))
        return abstain("Genesis does not recognize this kind of task");
    lower(S.name);
    S.pending = 1; S.arity = 0; S.base = 0;
    cpy(S.knowsrc, "pending", sizeof S.knowsrc);
    accept();
    return 0;
}

/* ---- tests ---- */
static int same(const GvEx *a, const GvEx *b) { return a->x == b->x && (S.arity == 1 || a->y == b->y); }
static int parse3(char **t, GvEx *x) { return gv_u64(t[0], &x->x) && gv_u64(t[1], &x->y) && gv_u64(t[2], &x->out); }

static int rule(const char *s, u64 x, u64 y, u64 *res) {
    static char b[4096]; Buf o; i64 v;
    if (x >> 63 || y >> 63) return 0;
    binit(&o, b, sizeof b);
    while (*s) {
        if (gv_isid0(*s)) {
            const char *e = s;
            while (gv_isid(*e)) e++;
            if (e - s == 1 && (*s == 'x' || *s == 'y')) { bs(&o, "("); bu(&o, *s == 'x' ? x : y); bs(&o, ")"); }
            else bn(&o, s, (u32)(e - s));
            s = e;
        } else bn(&o, s++, 1);
    }
    if (o.over || gv3_eval(b, &reg, &v) || v < 0) return 0;
    *res = (u64)v;
    return 1;
}

/* Expands the tests file into concrete cases for the host to enforce. */
static int tests(char *c) {
    static const u64 edge[6][2] = { { 0, 0 }, { 0, 1 }, { 1, 0 }, { 1, 1 }, { 7, 7 }, { 1000, 999 } };
    static char doc[8192];
    char *line, *t[20], *rl = 0, *raw = c; int k; u32 i, j, given; u64 rng = 0x9E3779B97F4A7C15ull, v;
    S.nc = 0; S.vec = 0; doc[0] = 0;
    while ((line = gv_line(&c)) != 0) {
        GvEx x; char keep[512]; u32 ln;
        if (!*line || *line == '#') continue;
        ln = gv_len(line);
        if (ln >= sizeof keep) return refuse(GV3_ARGS, "a tests line is too long");
        gv_copy(keep, line, ln + 1);
        if (gv_starts(line, "rule ")) {
            if (rl || gv_len(line) > 400) return refuse(GV3_ARGS, "invalid or repeated rule in the tests");
            rl = line + 5; continue;
        }
        k = gv_split(line, t, 20, ",");
        if (k >= 4 && gv_eq(t[0], "vec")) {
            u32 n = 0, z;
            if (!gv_u32(t[1], &n) || n < 1 || n > 16 || k != (int)n + 3) return refuse(GV3_ARGS, "malformed vector test");
            if (S.nc == CASES - 32) return refuse(GV3_CAPACITY, "too many test cases");
            S.vec = 1; S.vlen[S.nc] = n;
            if (!gv_u64(t[2], &S.c_[S.nc].out)) return refuse(GV3_ARGS, "malformed vector test");
            for (z = 0; z < n; z++) if (!gv_u64(t[3 + z], &S.vval[S.nc][z])) return refuse(GV3_ARGS, "malformed vector test");
            S.c_[S.nc].x = n; S.c_[S.nc].y = 0; S.nc++;
            continue;
        }
        if (k == 4 && gv_eq(t[0], "case") && parse3(t + 1, &x)) {
            if (S.nc == CASES - 32) return refuse(GV3_CAPACITY, "too many test cases");
            for (i = 0; i < S.nc; i++) if (same(&x, &S.c_[i]) && x.out != S.c_[i].out) return refuse(GV3_ARGS, "test cases contradict each other");
            S.c_[S.nc++] = x;
            continue;
        }
        if (gv_len(doc) + gv_len(line) + 2 < sizeof doc) {
            if (doc[0]) { u32 n = gv_len(doc); doc[n] = '\n'; doc[n + 1] = 0; }
            gv_copy(doc + gv_len(doc), keep, ln + 1);
        }
    }
    if (!S.nc && !rl && doc[0]) {
        if (!gen_extract_doc(doc, S.c_, CASES - 32, &S.nc)) return refuse(GV3_ARGS, "the document did not yield enough consistent examples");
        cpy(S.knowsrc, "document", sizeof S.knowsrc);
    }
    (void)raw;
    given = S.nc;
    if (!S.arity) {
        S.arity = rl ? 2 : 1;
        for (i = 0; i < given; i++) if (S.c_[i].y) S.arity = 2;
    }
    if (rl) {
        for (i = 0; i < given; i++) {
            if (!rule(rl, S.c_[i].x, S.c_[i].y, &v)) return refuse(GV3_ARGS, "the test rule cannot be evaluated");
            if (v != S.c_[i].out) return refuse(GV3_ARGS, "the test rule contradicts a test case");
        }
        for (j = 0; j < 32; j++) {
            GvEx x;
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            x.x = j < 6 ? edge[j][0] : rng % 100000;
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            x.y = S.arity == 1 ? 0 : j < 6 ? edge[j][1] : rng % 100000;
            if (!rule(rl, x.x, x.y, &x.out)) return refuse(GV3_ARGS, "the test rule cannot be evaluated");
            S.c_[S.nc++] = x;
        }
    }
    if (!S.nc) return refuse(GV3_ARGS, "the tests file has no tests");
    if (S.pending || S.composed) {
        GvDesc d; GvProg p; GvGen g; u32 seen = 0; int fitted = 0;
        memset(&p, 0, sizeof p); memset(&g, 0, sizeof g);
        if (S.composed) {
            const char *names[8];
            u32 ns = S.nskill ? S.nskill : 2;
            if (ns < 2) { names[0] = S.name; names[1] = S.pair; ns = 2; }
            else for (i = 0; i < ns; i++) names[i] = S.names[i];
            for (i = 0; i < ns; i++) if (!findskill(names[i]) && !findwide(names[i])) {
                ks("decision", "abstain"); ks("reason", "Genesis has no skill by that name"); return 0;
            }
            for (i = 0; i < S.nc; i++) {
                u64 state[2];
                state[0] = S.c_[i].x; state[1] = S.arity == 1 ? 0 : S.c_[i].y;
                if (ns == 2 && findskill(names[0]) && findskill(names[1])) {
                    if (!ComposeRun(&reg, names, 2, state) || state[0] != S.c_[i].out) {
                        ks("decision", "abstain"); ks("reason", "the tests do not match the composition"); return 0;
                    }
                } else {
                    u32 s;
                    for (s = 0; s < ns; s++) {
                        GvSkill *sk = findskill(names[s]); GvGen *w = findwide(names[s]); u64 outv;
                        if (sk) {
                            if (!SkillDispatch(&reg, names[s], state, sk->argc, &outv)) {
                                ks("decision", "abstain"); ks("reason", "the tests do not match the composition"); return 0;
                            }
                        } else if (!w || !gen_eval(w, state[0], state[1], &outv)) {
                            ks("decision", "abstain"); ks("reason", "the tests do not match the composition"); return 0;
                        }
                        state[0] = outv;
                    }
                    if (state[0] != S.c_[i].out) {
                        ks("decision", "abstain"); ks("reason", "the tests do not match the composition"); return 0;
                    }
                }
            }
            {
                Buf b; char label[32];
                binit(&b, label, sizeof label);
                bs(&b, names[0]); bs(&b, "_"); bs(&b, names[ns - 1]);
                if (b.over || !ident(label) || !cpy(S.name, label, sizeof S.name))
                    return refuse(GV3_FAIL, "the composition names are unusable");
            }
            if (S.pairf && ns == 2 && findskill(names[0]) && findskill(names[1])) {
                GvSkill *a = findskill(names[0]), *bsk = findskill(names[1]);
                gv_zero(&g, sizeof g);
                g.magic = 0x314E4547u; g.kind = GEN_PAIR; g.arity = S.arity; g.left = a->prog; g.right = bsk->prog;
                S.gen = g; S.wide = 1;
                if (!storewide(S.name, &g)) return refuse(GV3_CAPACITY, "the skill registry is full");
                fitted = 1;
            } else {
                u32 s, all = 1;
                for (s = 0; s < ns; s++) if (!findskill(names[s])) all = 0;
                if (all) {
                    gv_zero(&g, sizeof g);
                    g.magic = 0x314E4547u; g.kind = GEN_CHAIN; g.arity = S.arity; g.nins = ns;
                    S.gen = g; S.wide = 1;
                    if (!storewide(S.name, &g)) return refuse(GV3_CAPACITY, "the skill registry is full");
                    fitted = 1;
                }
            }
        }
        if (!fitted && S.vec) {
            u32 lens[32]; u64 outs[32], vals[32 * 16]; u32 r, z, rows = S.nc < 32 ? S.nc : 32;
            for (r = 0; r < rows; r++) {
                lens[r] = S.vlen[r]; outs[r] = S.c_[r].out;
                for (z = 0; z < 16; z++) vals[r * 16 + z] = S.vval[r][z];
            }
            if (!gen_fit_fold(lens, outs, vals, rows, 16, &g)) {
                ks("decision", "abstain"); ks("reason", "Genesis could not learn an array operation from the tests"); return 0;
            }
            S.gen = g; S.wide = 1; S.arity = 1;
            if (!storewide(S.name, &g)) return refuse(GV3_CAPACITY, "the skill registry is full");
            fitted = 1;
        }
        memset(&d, 0, sizeof d);
        for (i = 0; i < S.nc; i++) {
            u32 jj, dup = 0;
            for (jj = 0; jj < d.ntrain; jj++) if (same(&d.train[jj], &S.c_[i])) { dup = 1; break; }
            for (jj = 0; !dup && jj < d.ntest; jj++) if (same(&d.test[jj], &S.c_[i])) { dup = 1; break; }
            if (dup) continue;
            seen++;
            if (d.ntrain < 8) d.train[d.ntrain++] = S.c_[i];
            else if (d.ntest < 8) d.test[d.ntest++] = S.c_[i];
        }
        if (d.ntrain >= 2 && !d.ntest) { d.test[d.ntest++] = d.train[--d.ntrain]; }
        if (!fitted) {
            if (seen >= 3 && d.ntrain >= 2 && d.ntest >= 1 && fit(&d, &p) && fitsall(&p, S.c_, S.nc)) fitted = 1;
            else if (gen_fit(S.c_, S.nc, S.arity ? S.arity : 2, &g)) {
                if (g.kind == GEN_SCALAR && fitsall(&g.left, S.c_, S.nc)) { p = g.left; fitted = 1; }
                else {
                    u32 z; int ok = 1;
                    for (z = 0; z < S.nc; z++) {
                        u64 got;
                        if (!gen_eval(&g, S.c_[z].x, S.c_[z].y, &got) || got != S.c_[z].out) { ok = 0; break; }
                    }
                    if (ok) { S.gen = g; S.wide = 1; fitted = 1; if (!storewide(S.name, &g)) return refuse(GV3_CAPACITY, "the skill registry is full"); }
                }
            }
        }
        if (!fitted) {
            ks("decision", "abstain");
            ks("reason", S.composed ? "Genesis could not synthesize the composition" : "Genesis could not learn a skill from the tests");
            return 0;
        }
        if (!S.wide) {
            if (SkillRegister(&reg, S.name, &p, S.arity) != 1)
                return refuse(GV3_CAPACITY, "the skill registry is full");
            S.start = p; S.c.prog = p;
        } else {
            S.c.prog = S.gen.kind == GEN_SCALAR ? S.gen.left : S.start;
            if (S.gen.kind == GEN_SCALAR) S.start = S.gen.left;
            S.c.wide = 1; S.c.gen = S.gen;
        }
        memset(&S.k, 0, sizeof S.k);
        S.k.magic = KNOW_MAGIC; S.k.arity = S.arity; S.k.prog = S.start; S.k.d = d;
        {
            GvSkill *got = findskill(S.name);
            S.base = got ? got->sig : 0; S.k.base = S.base;
        }
        S.c.d = d; S.pending = 0; S.known = 0;
        if (!S.composed) cpy(S.knowsrc, gv_eq(S.knowsrc, "document") ? "document" : "fitted", sizeof S.knowsrc);
        else cpy(S.knowsrc, "composed", sizeof S.knowsrc);
        ks("skill", S.name);
        kn("arity", S.arity);
        ks("knowledge", S.knowsrc);
        if (S.wide) { char t[32]; gen_text(&S.gen, t, sizeof t); ks("program", t); }
        else kprog("program", &S.start);
        if (S.explain || S.wide) {
            {
                GvGen eg;
                if (S.wide) eg = S.gen;
                else { gv_zero(&eg, sizeof eg); eg.magic = 0x314E4547u; eg.kind = GEN_SCALAR; eg.left = S.start; eg.arity = S.arity; }
                gen_explain(&eg, S.name, S.expl, sizeof S.expl);
            }
            if (S.expl[0]) ks("explanation", S.expl);
        }
        if (S.pairf) { ks("helper", S.target2[0] ? S.target2 : S.target); }
        if (S.vec) ks("domain", "vec");
        if (S.pairf) ks("domain", "pair");
    } else {
        ks("skill", S.name);
        kn("arity", S.arity);
        ks("knowledge", S.knowsrc[0] ? S.knowsrc : "learned");
        if (S.wide) { char t[32]; gen_text(&S.gen, t, sizeof t); ks("program", t); }
        else kprog("program", &S.start);
        if ((S.explain || S.wide) && !S.expl[0]) {
            GvGen eg;
            if (S.wide) eg = S.gen;
            else { gv_zero(&eg, sizeof eg); eg.magic = 0x314E4547u; eg.kind = GEN_SCALAR; eg.left = S.start; eg.arity = S.arity; }
            gen_explain(&eg, S.name, S.expl, sizeof S.expl);
        }
        if (S.expl[0]) ks("explanation", S.expl);
        if (S.vec) ks("domain", "vec");
        if (S.pairf) ks("domain", "pair");
        ckpt_save();
    }
    for (i = 0; i < S.nc; i++) { bs(&out, "case "); triple(&out, &S.c_[i]); bs(&out, "\n"); }
    return 0;
}

/* ---- code ---- */
static int emit(const GvProg *p, char *o, u32 *n) {
    u64 k = gd_emit_masm(p, 64, o, SRCMAX - 1);
    if (!k || k >= SRCMAX) return 0;
    o[k] = 0; *n = (u32)k;
    return 1;
}
/* Compares ignoring CR, which editors may add. */
static int samecode(const char *a, const char *b) {
    for (;;) {
        while (*a == '\r') a++;
        while (*b == '\r') b++;
        if (*a != *b) return 0;
        if (!*a) return 1;
        a++; b++;
    }
}
static void ksrc(void) { bs(&out, "source "); bhex(&out, S.src, S.srclen); bs(&out, "\n"); }

/* ---- planner ---- */
enum { SEEN = 1, HAVE = 2, WRITTEN = 4, BUILT = 8, TESTED = 16, BROKEN = 32, VERIFIED = 64, KEPT = 128 };
enum { A_INSPECT, A_REUSE, A_REPAIR, A_WRITE, A_BUILD, A_TEST, A_VERIFY, A_KEEP, NACT };
static const struct { const char *name; u32 need, forbid, set, clear, cost; } act[NACT] = {
    { "inspect", 0, SEEN, SEEN, 0, 1 },
    { "reuse", SEEN, HAVE | BROKEN, HAVE, 0, 2 },
    { "repair", BROKEN, 0, HAVE, BROKEN | WRITTEN | BUILT, 10 },
    { "write", HAVE, WRITTEN | BROKEN, WRITTEN, 0, 1 },
    { "build", WRITTEN, BUILT | BROKEN, BUILT, 0, 3 },
    { "test", BUILT, TESTED | BROKEN, TESTED, 0, 3 },
    { "verify", TESTED, VERIFIED, VERIFIED, 0, 5 },
    { "keep", VERIFIED, KEPT, KEPT, 0, 1 } };

static int plan(u32 world, const char *tag) {
    u32 r[16], i, *a = (u32 *)arena; int n;
    if (G4Init(arena, world, 100000, 1) != 1) return refuse(GV3_FAIL, "the planner did not start");
    for (i = 0; i < NACT; i++) {
        memset(r, 0, sizeof r);
        r[0] = i + 1; r[1] = act[i].need; r[2] = act[i].forbid; r[3] = act[i].set; r[4] = act[i].clear; r[6] = act[i].cost; r[7] = 1;
        if (G4Register(arena, r) <= 0) return refuse(GV3_FAIL, "the planner rejected an action");
    }
    r[0] = 1; r[1] = KEPT; r[2] = 0; r[3] = 100;
    if (G4Goal(arena, r) <= 0 || G4Select(arena) <= 0) return refuse(GV3_FAIL, "the planner rejected the goal");
    n = G4Plan(arena, 1000000);
    if (n <= 0) return refuse(GV3_FAIL, "no plan reaches the goal");
    /* The plan lists one-based positions in registration order. */
    for (i = 0; i < (u32)n; i++) if (!a[8576 / 4 + i] || a[8576 / 4 + i] > NACT) return refuse(GV3_FAIL, "the planner returned an unknown action");
    if ((u32)n > S.maxsteps) return refuse(GV3_CAPACITY, "the plan needs more steps than allowed");
    bs(&out, tag); bs(&out, " ");
    for (i = 0; i < (u32)n; i++) { if (i) bs(&out, ","); bs(&out, act[a[8576 / 4 + i] - 1].name); }
    bs(&out, "\n");
    kn("cost", a[88 / 4]);
    return 0;
}

static int inspect(const char *content) {
    int rc;
    S.c.prog = S.start;
    ckpt_save();
    if (S.wide && S.gen.kind != GEN_CHAIN && !S.c.prog.count) S.c.prog = S.start;
    if (!emitnow()) return refuse(GV3_FAIL, "code generation failed");
    if (S.pairf) {
        S.auxlen = gen_emit_helper(&S.gen, &S.gen.left, S.arity, S.aux, SRCMAX);
        if (!S.auxlen) return refuse(GV3_FAIL, "helper code generation failed");
    }
    S.baseline = samecode(content, S.src);
    if (S.intent == REPAIR && !S.baseline) return abstain("the target does not hold code Genesis generated for this skill");
    if ((rc = plan(S.baseline ? HAVE | WRITTEN : 0, "plan")) != 0) return rc;
    ks("decision", "proceed");
    ks("baseline", S.baseline ? "generated" : "foreign");
    if (S.baseline) ksrc();
    if (S.auxlen) { bs(&out, "aux "); bhex(&out, S.aux, S.auxlen); bs(&out, "\n"); ks("helper", S.target2); }
    if (S.vec) ks("domain", "vec");
    if (S.pairf) ks("domain", "pair");
    bs(&out, "checkpoint "); bhex(&out, &S.c, sizeof S.c); bs(&out, "\n");
    return 0;
}

/* ---- synthesis ---- */
static int agrees(const GvProg *p, const GvEx *x) { u64 v; return gs_eval(p, x->x, x->y, &v) && v == x->out; }
static int fitsall(const GvProg *p, const GvEx *x, u32 n) { u32 i; for (i = 0; i < n; i++) if (!agrees(p, &x[i])) return 0; return 1; }
static int indesc(const GvDesc *d, const GvEx *x) {
    u32 i;
    for (i = 0; i < d->ntrain; i++) if (same(&d->train[i], x)) return 1;
    for (i = 0; i < d->ntest; i++) if (same(&d->test[i], x)) return 1;
    return 0;
}
static int fit(const GvDesc *d, GvProg *p) {
    GvSolve q; q.op = 0; q.inbytes = sizeof *d; q.outbytes = sizeof *p; q.reserved = 0; q.in = d; q.out = p;
    memset(p, 0, sizeof *p);
    return genesis_solve(&q) == 1;
}

static GvEx good[CASES], bad[CASES]; static u32 ngood, nbad;

/* Reads "x y expected actual" observations. */
static int observe(char *c, int *consistent) {
    char *line, *t[6]; u64 got, want;
    ngood = nbad = 0; *consistent = 1;
    while ((line = gv_line(&c)) != 0) {
        GvEx x;
        if (!*line) continue;
        if (gv_split(line, t, 6, "") != 4 || !parse3(t, &x) || !gv_u64(t[3], &got)) return 0;
        if (ngood + nbad == CASES) return 0;
        if (S.vec) {
            u32 z, hit = 0;
            for (z = 0; z < S.nc; z++) if (S.c_[z].x == x.x && S.c_[z].out == x.out) {
                if (!gen_eval_vec(&S.gen, S.vval[z], S.vlen[z], &want) || want != got) *consistent = 0;
                hit = 1; break;
            }
            if (!hit) *consistent = 0;
        } else if (!evalnow(x.x, x.y, &want) || want != got) *consistent = 0;
        if (got == x.out) good[ngood++] = x; else bad[nbad++] = x;
    }
    return 1;
}

/* Behavior worth preserving: observed passes, then samples of the old skill. */
static void anchors(GvDesc *d, const GvProg *old, u32 limit) {
    static const u64 sample[6][2] = { { 3, 5 }, { 2, 9 }, { 11, 4 }, { 6, 17 }, { 40, 13 }, { 1, 2 } };
    u32 i;
    for (i = 0; i < ngood && d->ntrain < limit; i++) if (!indesc(d, &good[i])) d->train[d->ntrain++] = good[i];
    for (i = 0; i < 6 && d->ntrain < limit; i++) {
        GvEx x; x.x = sample[i][0]; x.y = S.arity == 1 ? 0 : sample[i][1];
        if (!indesc(d, &x) && gs_eval(old, x.x, x.y, &x.out)) d->train[d->ntrain++] = x;
    }
}

static int holdout(GvDesc *d, const GvProg *old) {
    static const u64 sample[4][2] = { { 21, 55 }, { 34, 8 }, { 13, 29 }, { 77, 61 } };
    u32 i;
    if (d->ntest) return 1;
    for (i = ngood; i-- > 0;) if (!indesc(d, &good[i])) { d->test[d->ntest++] = good[i]; return 1; }
    for (i = 0; i < 4; i++) {
        GvEx x; x.x = sample[i][0]; x.y = S.arity == 1 ? 0 : sample[i][1];
        if (!indesc(d, &x) && gs_eval(old, x.x, x.y, &x.out)) { d->test[d->ntest++] = x; return 1; }
    }
    return 0;
}

static int repaired(const GvProg *p) { return fitsall(p, bad, nbad) && fitsall(p, good, ngood); }

static int repair(const char **how) {
    GvDesc d; GvProg p; u32 i, pass; int ok;
    /* First choice: revise the current program with each counterexample. */
    d = S.c.d; p = S.c.prog;
    if (!d.ntrain) { anchors(&d, &p, 2); holdout(&d, &p); }
    ok = d.ntrain >= 2 && d.ntest >= 1;
    for (i = 0; ok && i < nbad; i++) {
        if (agrees(&p, &bad[i])) continue;
        if (indesc(&d, &bad[i]) || gv3_revise(&d, &p, &bad[i]) != 2) ok = 0;
    }
    if (ok && repaired(&p)) { S.c.d = d; S.c.prog = p; *how = "revise"; return 1; }
    /* Otherwise resynthesize from the evidence, keeping less of the old behavior each pass. */
    for (pass = 0; pass < 3; pass++) {
        memset(&d, 0, sizeof d);
        for (i = 0; i < nbad && d.ntrain < 6; i++) if (!indesc(&d, &bad[i])) d.train[d.ntrain++] = bad[i];
        if (pass == 0) for (i = 0; i < S.c.d.ntrain && d.ntrain < 7; i++) if (!indesc(&d, &S.c.d.train[i])) d.train[d.ntrain++] = S.c.d.train[i];
        if (pass < 2) anchors(&d, &S.c.prog, d.ntrain < 4 ? 4 : d.ntrain + 1 > 8 ? 8 : d.ntrain + 1);
        else {
            for (i = 0; i < ngood && d.ntrain < 8; i++) if (!indesc(&d, &good[i])) d.train[d.ntrain++] = good[i];
            if (d.ntrain < 3) anchors(&d, &S.c.prog, 3);
        }
        if (d.ntrain >= 3 && (pass == 2 || ngood == 0 || indesc(&d, &good[ngood - 1]))) d.test[d.ntest++] = d.train[--d.ntrain];
        else if (!holdout(&d, &S.c.prog)) continue;
        if (d.ntrain >= 2 && fit(&d, &p) && repaired(&p)) { S.c.d = d; S.c.prog = p; *how = "resynthesize"; return 1; }
    }
    return 0;
}

static int giveup(const char *why) { ks("decision", "give_up"); ks("reason", why); return 0; }

static int propose(char *c) {
    const char *how = "reuse"; int consistent, rc;
    if (S.c.attempts >= S.maxattempts) return giveup("the attempt limit was reached");
    if (!observe(c, &consistent)) return refuse(GV3_ARGS, "malformed observations");
    if (!consistent) return giveup("the built code disagrees with the Genesis evaluator");
    S.verified = 0;
    if (S.resumed && S.c.proposed) {
        how = "resume";
    } else if (nbad) {
        if ((rc = plan(SEEN | BROKEN, "plan")) != 0) return rc;
        bs(&out, "counterexample "); triple(&out, &bad[0]); bs(&out, "\n");
            if (S.wide || S.c.wide) {
            GvEx all[CASES]; u32 na = 0, z; GvGen g;
            for (z = 0; z < ngood && na < CASES; z++) all[na++] = good[z];
            for (z = 0; z < nbad && na < CASES; z++) all[na++] = bad[z];
            if (S.vec || !gen_fit(all, na, S.arity, &g)) return giveup("Genesis could not synthesize a repair");
            S.gen = g; S.c.gen = g; S.wide = 1; S.c.wide = 1; how = "resynthesize";
        } else if (!repair(&how)) return giveup("Genesis could not synthesize a repair");
        S.c.repairs++;
    } else if (S.c.proposed || S.baseline) return giveup("the failing check gave Genesis no counterexample");
    S.resumed = 0;
    ckpt_save();
    if (!emitnow()) return giveup("code generation failed");
    if (S.pairf) {
        S.auxlen = gen_emit_helper(&S.gen, &S.gen.left, S.arity, S.aux, SRCMAX);
        if (!S.auxlen) return giveup("helper code generation failed");
    }
    S.c.attempts++; S.c.proposed = 1;
    ckpt_save();
    ks("decision", "write");
    ks("method", how);
    kn("attempt", S.c.attempts);
    if (S.wide) { char t[32]; gen_text(&S.gen, t, sizeof t); ks("program", t); }
    else kprog("program", &S.c.prog);
    ksrc();
    if (S.auxlen) { bs(&out, "aux "); bhex(&out, S.aux, S.auxlen); bs(&out, "\n"); }
    bs(&out, "checkpoint "); bhex(&out, &S.c, sizeof S.c); bs(&out, "\n");
    return 0;
}

static int resume(const char *hex) {
    Ckpt k;
    if (!unhex(hex, &k, sizeof k) || !ckpt_ok(&k) ||
        !k.attempts || k.attempts > S.maxattempts || k.repairs > k.attempts)
        return refuse(GV3_CORRUPT, "the saved session state is invalid");
    ckpt_load(&k);
    /* The interrupted attempt never finished, so it is run again. */
    S.c.attempts--;
    S.resumed = 1;
    kn("attempts_done", S.c.attempts);
    if (S.wide) { char t[32]; gen_text(&S.gen, t, sizeof t); ks("program", t); }
    else kprog("program", &S.c.prog);
    return 0;
}

/* Adopts decision state handed over by the host for a separate verification process. */
static int adopt(const char *hex) {
    Ckpt k;
    if (!unhex(hex, &k, sizeof k) || !ckpt_ok(&k) ||
        k.attempts > S.maxattempts || k.repairs > k.attempts)
        return refuse(GV3_CORRUPT, "the saved session state is invalid");
    ckpt_load(&k); S.verified = 0;
    if (!emitnow()) return refuse(GV3_FAIL, "code generation failed");
    ksrc();
    return 0;
}

/* ---- verification ---- */
static const u64 probes[8][2] = { { 0, 0 }, { 1, 0 }, { 0, 1 }, { 255, 256 }, { 65535, 3 }, { 123456789, 987654321 },
                                  { 0xFFFFFFFFull, 7 }, { 0x100000000ull, 0xFFFFFFFFull } };

static u32 nprobe(void) { return S.vec ? (S.nc < 8 ? S.nc : 8) : 8; }
static void probe_in(u32 i, GvEx *x) {
    if (S.wide && S.gen.kind == GEN_RECUR) { x->x = i; x->y = 0; }
    else { x->x = probes[i][0]; x->y = S.arity == 1 ? 0 : probes[i][1]; }
}

/* Inputs the host must run through a fresh build before anything is kept. */
static int probe(void) {
    u32 i, np = nprobe(); GvEx x;
    for (i = 0; i < np; i++) {
        probe_in(i, &x);
        if (S.vec) {
            if (!gen_eval_vec(&S.gen, S.vval[i], S.vlen[i], &x.out)) return refuse(GV3_FAIL, "evaluation failed");
            x.x = S.c_[i].x; x.y = 0; x.out = S.c_[i].out;
        } else if (!evalnow(x.x, x.y, &x.out))
            return refuse(GV3_FAIL, "evaluation failed");
        bs(&out, "probe "); triple(&out, &x); bs(&out, "\n");
    }
    for (i = 0; i < S.c.d.ntrain; i++) { bs(&out, "probe "); triple(&out, &S.c.d.train[i]); bs(&out, "\n"); }
    for (i = 0; i < S.c.d.ntest; i++) { bs(&out, "probe "); triple(&out, &S.c.d.test[i]); bs(&out, "\n"); }
    return 0;
}

static int reject(const char *why) { S.verified = 0; ks("decision", "reject"); ks("reason", why); return 0; }

/* Evidence: one "x y expected actual" line per test case, then per probe. */
static int verify(char *c) {
    char *line, *t[6]; u32 i = 0, np = nprobe(), want = S.nc + np + S.c.d.ntrain + S.c.d.ntest; u64 got, v;
    S.verified = 0;
    if (!S.nc) return reject("there are no tests to verify against");
    if (!S.wide && (!fitsall(&S.c.prog, S.c.d.train, S.c.d.ntrain) || !fitsall(&S.c.prog, S.c.d.test, S.c.d.ntest)))
        return reject("the program no longer fits what it learned");
    while ((line = gv_line(&c)) != 0) {
        GvEx x, e;
        if (!*line) continue;
        if (i == want || gv_split(line, t, 6, "") != 4 || !parse3(t, &x) || !gv_u64(t[3], &got)) return reject("the verification evidence is malformed");
        if (i < S.nc) e = S.c_[i];
        else if (i < S.nc + np) {
            probe_in(i - S.nc, &e);
            if (S.vec) {
                u32 z = i - S.nc;
                if (z >= S.nc) return reject("evaluation failed");
                e = S.c_[z];
                if (!gen_eval_vec(&S.gen, S.vval[z], S.vlen[z], &e.out)) return reject("evaluation failed");
            } else if (!evalnow(e.x, e.y, &e.out))
                return reject("evaluation failed");
        } else if (i < S.nc + np + S.c.d.ntrain) e = S.c.d.train[i - S.nc - np];
        else e = S.c.d.test[i - S.nc - np - S.c.d.ntrain];
        if (x.x != e.x || x.y != e.y || x.out != e.out) return reject("the verification evidence covers other inputs");
        if (S.vec) {
            u32 z; int ok = 0;
            for (z = 0; z < S.nc; z++) if (S.c_[z].x == x.x && S.c_[z].out == x.out) {
                if (!gen_eval_vec(&S.gen, S.vval[z], S.vlen[z], &v) || v != got) return reject("the built code disagrees with the Genesis evaluator");
                ok = 1; break;
            }
            if (!ok) return reject("the verification evidence covers other inputs");
        } else if (!evalnow(x.x, x.y, &v) || v != got)
            return reject("the built code disagrees with the Genesis evaluator");
        if (got != x.out) return reject("the built code fails verification");
        i++;
    }
    if (i != want) return reject("the verification evidence is incomplete");
    S.verified = 1;
    ks("decision", "keep");
    kn("verified", i);
    kprog("program", &S.c.prog);
    return 0;
}

/* Stores what was learned together with the session marker, atomically. */
static int indexhas(const char *idx, const char *name) {
    const char *p = idx; u32 n = gv_len(name);
    while (*p) {
        const char *e = p; u32 i;
        while (*e && *e != '\n') e++;
        if ((u32)(e - p) == n) {
            for (i = 0; i < n && p[i] == name[i]; i++) {}
            if (i == n) return 1;
        }
        p = *e ? e + 1 : e;
    }
    return 0;
}

static void dropwide(const char *name) {
    u32 i, j;
    for (i = 0; i < nwide; i++) if (gv_ieq(widename[i], name)) {
        for (j = i + 1; j < nwide; j++) {
            wide[j - 1] = wide[j]; cpy(widename[j - 1], widename[j], 32);
            chainn[j - 1] = chainn[j]; memcpy(chainsk[j - 1], chainsk[j], sizeof chainsk[j]);
        }
        nwide--; return;
    }
}
static int liveskill(const char *name, u64 x, u64 y, u64 *v, u32 *arity) {
    GvGen *w = findwide(name); GvSkill *s;
    if (w) { if (arity) *arity = w->arity; return gen_eval(w, x, y, v); }
    s = findskill(name);
    if (!s) return 0;
    if (arity) *arity = s->argc;
    { u64 a[2]; a[0] = x; a[1] = y; return SkillDispatch(&reg, name, a, s->argc, v); }
}
static int storeskill(u64 ver, const char *name, u64 x, u64 y, u64 *v) {
    char kk[64]; Know k; GvGen g; u32 n = 0;
    key(kk, "wide/", name);
    if (!RAMF_Read(db, ver, kk, &g, sizeof g, &n) && n == sizeof g && gen_valid(&g)) return gen_eval(&g, x, y, v);
    key(kk, "skill/", name);
    if (!RAMF_Read(db, ver, kk, &k, sizeof k, &n) && n == sizeof k && k.magic == KNOW_MAGIC && validprog(&k.prog))
        return gs_eval(&k.prog, x, y, v);
    return 0;
}
static int parse_patch_cases(char *c) {
    char *line, *t[6]; int k; u32 i;
    P.n = 0; P.arity = 1;
    while ((line = gv_line(&c)) != 0) {
        GvEx x;
        if (!*line || *line == '#') continue;
        if (P.n == 32) return refuse(GV3_CAPACITY, "too many hotpatch cases");
        k = gv_split(line, t, 6, "");
        if (k == 4 && gv_eq(t[0], "case") && parse3(t + 1, &x)) {
            for (i = 0; i < P.n; i++) if (P.ex[i].x == x.x && P.ex[i].y == x.y && P.ex[i].out != x.out)
                return refuse(GV3_ARGS, "the hotpatch cases contradict each other");
            if (x.y) P.arity = 2;
            P.ex[P.n++] = x;
        } else return refuse(GV3_ARGS, "malformed hotpatch case");
    }
    return P.n ? 0 : refuse(GV3_ARGS, "the hotpatch has no cases");
}
static int fit_patch(void) {
    GvDesc d; GvProg p; GvGen g; u32 i, seen = 0;
    memset(&d, 0, sizeof d); memset(&p, 0, sizeof p); memset(&g, 0, sizeof g);
    for (i = 0; i < P.n; i++) {
        if (d.ntrain < 8) d.train[d.ntrain++] = P.ex[i];
        else if (d.ntest < 8) d.test[d.ntest++] = P.ex[i];
        seen++;
    }
    if (d.ntrain >= 2 && !d.ntest) d.test[d.ntest++] = d.train[--d.ntrain];
    P.fitted = 0; P.wide = 0;
    if (seen >= 3 && d.ntrain >= 2 && d.ntest >= 1 && fit(&d, &p) && fitsall(&p, P.ex, P.n)) {
        P.prog = p; P.fitted = 1; return 1;
    }
    if (gen_fit(P.ex, P.n, P.arity, &g)) {
        u32 z; int ok = 1; u64 got;
        for (z = 0; z < P.n; z++) if (!gen_eval(&g, P.ex[z].x, P.ex[z].y, &got) || got != P.ex[z].out) { ok = 0; break; }
        if (ok && g.kind == GEN_SCALAR && fitsall(&g.left, P.ex, P.n)) { P.prog = g.left; P.fitted = 1; return 1; }
        if (ok) { P.gen = g; P.wide = 1; P.fitted = 1; return 1; }
    }
    return 0;
}
static int cand_eval(u64 x, u64 y, u64 *v) {
    return P.wide ? gen_eval(&P.gen, x, y, v) : gs_eval(&P.prog, x, y, v);
}
static void reload_live(void) {
    memset(&reg, 0, sizeof reg); nwide = 0; memset(wide, 0, sizeof wide);
    memset(chainn, 0, sizeof chainn); memset(chainsk, 0, sizeof chainsk);
    if (g_hassnap) SkillRamfLoad(&reg, g_snap);
    restore();
}
static int query_cmd(char **t, int k, u64 ver) {
    const char *name; u64 x = 0, y = 0, v = 0; u32 arity = 0;
    if (ver) {
        if (k < 4 || !gv_u64(t[1], &ver) || !ident(t[2]) || !gv_u64(t[3], &x)) return refuse(GV3_ARGS, "malformed query");
        name = t[2]; if (k >= 5 && !gv_u64(t[4], &y)) return refuse(GV3_ARGS, "malformed query");
        if (!storeskill(ver, name, x, y, &v)) return refuse(GV3_FAIL, "the skill cannot be evaluated");
    } else {
        if (k < 3 || !ident(t[1]) || !gv_u64(t[2], &x)) return refuse(GV3_ARGS, "malformed query");
        name = t[1]; if (k >= 4 && !gv_u64(t[3], &y)) return refuse(GV3_ARGS, "malformed query");
        if (!liveskill(name, x, y, &v, &arity)) return refuse(GV3_FAIL, "the skill cannot be evaluated");
    }
    ks("skill", name); kn("result", v); kn("version", ver ? ver : RAMF_Head(db));
    if (P.on) ks("pending", P.name);
    return 0;
}
static int patch_begin(char **t, int k) {
    if (S.readonly || !db) return refuse(GV3_ARGS, "this session cannot store knowledge");
    if (k < 3 || !ident(t[2])) return refuse(GV3_ARGS, "malformed hotpatch");
    memset(&P, 0, sizeof P);
    if (!cpy(P.name, t[2], sizeof P.name)) return refuse(GV3_ARGS, "malformed hotpatch");
    lower(P.name);
    P.mode = (k >= 4 && gv_eq(t[3], "update")) ? 1 : 0;
    P.on = 1; P.had = findwide(P.name) || findskill(P.name);
    if (findwide(P.name)) { P.hadwide = 1; P.oldg = *findwide(P.name); P.arity = P.oldg.arity; }
    else if (findskill(P.name)) P.arity = findskill(P.name)->argc;
    ks("decision", "staged"); ks("skill", P.name); ks("mode", P.mode ? "update" : "replace");
    kn("version", RAMF_Head(db));
    return 0;
}
static int patch_propose(char *c) {
    int rc;
    if (!P.on) return refuse(GV3_ARGS, "no hotpatch is staged");
    if ((rc = parse_patch_cases(c)) != 0) return rc;
    if (P.mode && P.had) {
        u32 i; u64 v;
        for (i = 0; i < P.n; i++) if (!liveskill(P.name, P.ex[i].x, P.ex[i].y, &v, 0) || v != P.ex[i].out)
            return refuse(GV3_FAIL, "the update contradicts the current skill");
    }
    if (!fit_patch()) return refuse(GV3_FAIL, "Genesis could not synthesize a validated candidate");
    ks("decision", "proposed"); ks("skill", P.name);
    if (P.wide) { char t[32]; gen_text(&P.gen, t, sizeof t); ks("program", t); }
    else kprog("program", &P.prog);
    return 0;
}
static int patch_compare(char *c) {
    u32 i, old_ok = 0, new_ok = 0; u64 v;
    if (!P.on || !P.fitted) return refuse(GV3_ARGS, "no candidate is ready to compare");
    if (c && *c) { int rc = parse_patch_cases(c); if (rc) return rc; }
    for (i = 0; i < P.n; i++) {
        if (P.had && liveskill(P.name, P.ex[i].x, P.ex[i].y, &v, 0) && v == P.ex[i].out) old_ok++;
        if (cand_eval(P.ex[i].x, P.ex[i].y, &v) && v == P.ex[i].out) new_ok++;
    }
    kn("existing_ok", old_ok); kn("candidate_ok", new_ok); kn("cases", P.n);
    ks("decision", new_ok == P.n && new_ok >= old_ok ? "candidate" : "reject");
    return 0;
}
static int patch_accept(void) {
    char kk[64], idx[8192], rec[256]; Know k; u32 n = 0, i; int rc; u64 ver = 0, v; Buf b;
    if (S.readonly || !db) return refuse(GV3_ARGS, "this session cannot store knowledge");
    if (!P.on || !P.fitted) return refuse(GV3_ARGS, "no validated candidate is ready");
    for (i = 0; i < P.n; i++) if (!cand_eval(P.ex[i].x, P.ex[i].y, &v) || v != P.ex[i].out)
        return refuse(GV3_FAIL, "the candidate failed independent evaluation");
    memset(&k, 0, sizeof k);
    k.magic = KNOW_MAGIC; k.arity = P.arity; k.prog = P.wide ? P.prog : P.prog; k.revisions = 1; k.uses = 1;
    for (i = 0; i < P.n && i < 8; i++) k.d.train[k.d.ntrain++] = P.ex[i];
    key(kk, "skill/", P.name);
    if (!RAMF_Read(db, 0, kk, &P.oldk, sizeof P.oldk, &n) && n == sizeof P.oldk) k.revisions = P.oldk.revisions + 1;
    idx[0] = 0; n = 0;
    if (RAMF_Read(db, 0, "learned/index", idx, sizeof idx - 1, &n) == 0 && n < sizeof idx) idx[n] = 0;
    else { idx[0] = 0; n = 0; }
    if (!indexhas(idx, P.name)) {
        binit(&b, idx + n, (u32)(sizeof idx - n));
        if (n) bs(&b, "\n");
        bs(&b, P.name);
        if (b.over) return refuse(GV3_CAPACITY, "the learned skill index is full");
        n += b.n;
    }
    rc = RAMF_Begin(db);
    if (rc) return refuse(rc, "cannot open a knowledge transaction");
    rc = RAMF_Write(db, kk, &k, sizeof k);
    if (!rc && P.had) { key(kk, "skillprev/", P.name); rc = RAMF_Write(db, kk, &P.oldk, sizeof P.oldk); }
    if (!rc && P.wide) { key(kk, "wide/", P.name); rc = RAMF_Write(db, kk, &P.gen, sizeof P.gen); }
    if (!rc && !P.wide && P.hadwide) { key(kk, "wide/", P.name); rc = RAMF_Delete(db, kk); }
    if (!rc) rc = RAMF_Write(db, "learned/index", idx, n);
    binit(&b, rec, sizeof rec); bs(&b, "accept "); bs(&b, P.name); bs(&b, P.mode ? " update" : " replace");
    if (!rc) rc = RAMF_Write(db, "hotpatch/last", rec, b.n);
    if (rc) RAMF_Abort(db); else rc = RAMF_Commit(db, &ver);
    if (rc) return refuse(rc, "cannot store the hotpatch");
    if (P.wide) { dropwide(P.name); storewide(P.name, &P.gen); }
    else { dropwide(P.name); if (SkillRegister(&reg, P.name, &P.prog, P.arity) != 1) return refuse(GV3_CAPACITY, "the skill registry is full"); }
    g_verified = ver; P.on = 0;
    ks("decision", "accepted"); ks("skill", P.name); kn("version", ver); ks("provenance", rec);
    return 0;
}
static int patch_reject(void) {
    if (!P.on) return refuse(GV3_ARGS, "no hotpatch is staged");
    memset(&P, 0, sizeof P);
    ks("decision", "rejected"); kn("version", RAMF_Head(db));
    return 0;
}
static int patch_rollback(char **t, int k) {
    u64 ver = g_verified, created = 0; int rc;
    if (S.readonly || !db) return refuse(GV3_ARGS, "this session cannot store knowledge");
    if (P.on) memset(&P, 0, sizeof P);
    if (k >= 3 && !gv_u64(t[2], &ver)) return refuse(GV3_ARGS, "malformed rollback version");
    if (!ver) return refuse(GV3_ARGS, "there is no verified version to restore");
    rc = RAMF_Rollback(db, ver, &created);
    if (rc) return refuse(rc, "cannot roll back the knowledge store");
    reload_live();
    g_verified = RAMF_Head(db);
    ks("decision", "rolled_back"); kn("version", g_verified); kn("restored", ver);
    return 0;
}
static int hotpatch(char **t, int k, char *c) {
    if (k < 2) return refuse(GV3_ARGS, "malformed hotpatch");
    if (gv_eq(t[1], "begin")) return patch_begin(t, k);
    if (gv_eq(t[1], "propose")) return patch_propose(c);
    if (gv_eq(t[1], "compare")) return patch_compare(c);
    if (gv_eq(t[1], "accept")) return patch_accept();
    if (gv_eq(t[1], "reject")) return patch_reject();
    if (gv_eq(t[1], "rollback")) return patch_rollback(t, k);
    return refuse(GV3_ARGS, "unknown hotpatch command");
}

static void hex32(char *o, const u8 *h) {
    static const char *d = "0123456789abcdef"; u32 i;
    for (i = 0; i < 32; i++) { o[i * 2] = d[h[i] >> 4]; o[i * 2 + 1] = d[h[i] & 15]; } o[64] = 0;
}
static int filehash(const char *path, char *hex) {
    wchar_t *w = gv_wide(path); u32 n = 0; char *b; u8 h[32];
    if (!w) return 0;
    b = gv_read(w, 8u << 20, &n); gv_free(w);
    if (!b) return 0;
    gv_sha(b, n, h); gv_free(b); hex32(hex, h); return 1;
}
static int filecopy(const char *src, const char *dst) {
    wchar_t *a = gv_wide(src), *b = gv_wide(dst); int ok;
    if (!a || !b) { gv_free(a); gv_free(b); return 0; }
    ok = CopyFileW(a, b, FALSE); gv_free(a); gv_free(b); return ok;
}
static int hasword(const char *s, const char *w) {
    u32 i, j;
    for (i = 0; s[i]; i++) {
        for (j = 0; w[j] && s[i + j] == w[j]; j++) {}
        if (!w[j]) return 1;
    }
    return 0;
}
static int forbidden_exec(const char *p) {
    char low[260]; const char *base = p; u32 i;
    for (; *p; p++) if (*p == '/' || *p == '\\') base = p + 1;
    if (!cpy(low, base, sizeof low)) return 1;
    for (i = 0; low[i]; i++) if (low[i] >= 'A' && low[i] <= 'Z') low[i] += 32;
    return hasword(low, "gate") || hasword(low, "authoriz") || hasword(low, "verif") ||
           hasword(low, "certif") || hasword(low, "acceptance");
}
static int exec_vault(char **t, int k) {
    char good[260];
    if (k < 4 || !cpy(X.live, t[2], sizeof X.live) || !cpy(X.good, t[3], sizeof X.good)) return refuse(GV3_ARGS, "malformed exec vault");
    if (!filehash(X.live, X.live_sha)) return refuse(GV3_IO, "cannot hash the live executable");
    if (!filecopy(X.live, X.good) || !filehash(X.good, X.good_sha)) return refuse(GV3_IO, "cannot preserve the original executable");
    X.proposed = X.verified = X.authorized = X.deployed = 0;
    ks("decision", "vaulted"); ks("live_sha256", X.live_sha); ks("good_sha256", X.good_sha);
    (void)good;
    return 0;
}
static int exec_propose(char **t, int k) {
    if (k < 3 || !cpy(X.cand, t[2], sizeof X.cand)) return refuse(GV3_ARGS, "malformed exec propose");
    if (forbidden_exec(X.cand) || forbidden_exec(X.live)) return refuse(GV3_ARGS, "authorization or verification boundaries cannot be modified");
    if (!filehash(X.cand, X.cand_sha)) return refuse(GV3_IO, "cannot hash the candidate executable");
    X.proposed = 1; X.verified = X.authorized = 0;
    ks("decision", "proposed"); ks("candidate_sha256", X.cand_sha);
    return 0;
}
static int exec_verify(void) {
    wchar_t *w; HMODULE m; FARPROC fn; char sha[65];
    if (!X.proposed) return refuse(GV3_ARGS, "no executable candidate is proposed");
    if (!filehash(X.cand, sha) || !gv_eq(sha, X.cand_sha)) return refuse(GV3_CORRUPT, "the candidate executable changed");
    w = gv_wide(X.cand); if (!w) return refuse(GV3_ARGS, "invalid candidate path");
    m = LoadLibraryW(w); gv_free(w);
    if (!m) return refuse(GV3_FAIL, "the candidate executable cannot be loaded");
    fn = GetProcAddress(m, "gv3_decide");
    FreeLibrary(m);
    if (!fn) return refuse(GV3_FAIL, "the candidate does not export the Genesis decision engine");
    X.verified = 1;
    ks("decision", "verified"); ks("candidate_sha256", X.cand_sha);
    return 0;
}
static int exec_authorize(char **t, int k) {
    if (!X.verified) return refuse(GV3_ARGS, "the candidate is not verified");
    if (k < 3 || !gv_eq(t[2], X.cand_sha)) return refuse(GV3_ARGS, "explicit authorization does not match the candidate");
    X.authorized = 1;
    ks("decision", "authorized"); ks("candidate_sha256", X.cand_sha);
    return 0;
}
static int exec_deploy(char **t, int k) {
    const char *live = k >= 3 ? t[2] : X.live;
    if (!X.proposed || !X.verified || !X.authorized) return refuse(GV3_ARGS, "executable replacement requires verification and explicit authorization");
    if (forbidden_exec(live)) return refuse(GV3_ARGS, "authorization or verification boundaries cannot be modified");
    if (!filecopy(X.cand, live) || !filehash(live, X.live_sha) || !gv_eq(X.live_sha, X.cand_sha))
        return refuse(GV3_IO, "cannot deploy the authorized executable");
    X.deployed = 1;
    ks("decision", "deployed"); ks("live_sha256", X.live_sha); ks("good_sha256", X.good_sha);
    return 0;
}
static int exec_rollback(char **t, int k) {
    const char *live = k >= 3 ? t[2] : X.live;
    if (!X.good[0] || !filecopy(X.good, live) || !filehash(live, X.live_sha) || !gv_eq(X.live_sha, X.good_sha))
        return refuse(GV3_IO, "cannot restore the known-good executable");
    X.deployed = 0; X.authorized = 0;
    ks("decision", "rolled_back"); ks("live_sha256", X.live_sha);
    return 0;
}
static int exec_cmd(char **t, int k) {
    if (k < 2) return refuse(GV3_ARGS, "malformed exec command");
    if (gv_eq(t[1], "vault")) return exec_vault(t, k);
    if (gv_eq(t[1], "propose")) return exec_propose(t, k);
    if (gv_eq(t[1], "verify")) return exec_verify();
    if (gv_eq(t[1], "authorize")) return exec_authorize(t, k);
    if (gv_eq(t[1], "deploy")) return exec_deploy(t, k);
    if (gv_eq(t[1], "rollback")) return exec_rollback(t, k);
    return refuse(GV3_ARGS, "unknown exec command");
}

static int commit(const char *session) {
    char kk[64], idx[8192]; Know k = S.k; int rc, changed; u32 n = 0;
    if (S.readonly || !db) return refuse(GV3_ARGS, "this session cannot store knowledge");
    if (!S.verified) return refuse(GV3_FAIL, "nothing verified to keep");
    changed = !gv_same(&k.prog, &S.c.prog, sizeof k.prog);
    k.magic = KNOW_MAGIC; k.arity = S.arity; k.base = S.base;
    k.prog = S.c.prog; k.d = S.c.d; k.uses++;
    if (changed) k.revisions++;
    key(kk, "skill/", S.name);
    idx[0] = 0;
    if (RAMF_Read(db, 0, "learned/index", idx, sizeof idx - 1, &n) == 0 && n < sizeof idx) idx[n] = 0;
    else { idx[0] = 0; n = 0; }
    if (!indexhas(idx, S.name)) {
        Buf b; binit(&b, idx + n, (u32)(sizeof idx - n));
        if (n) bs(&b, "\n");
        bs(&b, S.name);
        if (b.over) return refuse(GV3_CAPACITY, "the learned skill index is full");
        n += b.n;
    }
    rc = RAMF_Begin(db);
    if (rc) return refuse(rc, "cannot open a knowledge transaction");
    rc = RAMF_Write(db, kk, &k, sizeof k);
    if (!rc && S.wide) { key(kk, "wide/", S.name); rc = RAMF_Write(db, kk, &S.gen, sizeof S.gen); }
    if (!rc && S.wide && S.gen.kind == GEN_CHAIN) {
        struct { u32 n; char names[8][32]; } rec;
        u32 s;
        rec.n = S.nskill;
        for (s = 0; s < 8; s++) cpy(rec.names[s], s < S.nskill ? S.names[s] : "", 32);
        key(kk, "chain/", S.name);
        rc = RAMF_Write(db, kk, &rec, sizeof rec);
    }
    if (!rc) rc = RAMF_Write(db, "learned/index", idx, n);
    if (!rc) rc = RAMF_Write(db, "session/committed", session, gv_len(session));
    if (rc) RAMF_Abort(db); else rc = RAMF_Commit(db, 0);
    if (rc) return refuse(rc, "cannot store the learned skill");
    ks("change", changed ? "revised" : S.known ? "confirmed" : "recorded");
    kprog("before", &S.start);
    kprog("after", &k.prog);
    kn("revisions", k.revisions);
    kn("uses", k.uses);
    kn("examples", k.d.ntrain + k.d.ntest);
    S.k = k; S.verified = 0;
    return 0;
}

static void shut(void) {
    if (db) RAMF_Close(db); db = 0; memset(&S, 0, sizeof S); memset(&reg, 0, sizeof reg);
    nwide = 0; memset(wide, 0, sizeof wide); memset(chainn, 0, sizeof chainn); memset(chainsk, 0, sizeof chainsk);
    memset(&P, 0, sizeof P);
}

static int restore(void) {
    char idx[8192], kk[64], *p; u32 n = 0;
    if (!db) return 0;
    if (RAMF_Read(db, 0, "learned/index", idx, sizeof idx - 1, &n) || !n) return 0;
    idx[n] = 0;
    p = idx;
    while (*p) {
        char *e = p; Know k; u32 kn = 0;
        while (*e && *e != '\n') e++;
        if (*e) *e++ = 0;
        if (ident(p) && !findskill(p)) {
            key(kk, "skill/", p);
            if (!RAMF_Read(db, 0, kk, &k, sizeof k, &kn) && kn == sizeof k &&
                k.magic == KNOW_MAGIC && validprog(&k.prog) && k.arity >= 1 && k.arity <= 2)
                SkillRegister(&reg, p, &k.prog, k.arity);
            else {
                GvGen g; u32 gn = 0;
                key(kk, "wide/", p);
                if (!RAMF_Read(db, 0, kk, &g, sizeof g, &gn) && gn == sizeof g && gen_valid(&g)) {
                    storewide(p, &g);
                    if (g.kind == GEN_CHAIN) {
                        struct { u32 n; char names[8][32]; } rec; u32 rn = 0, s, wi;
                        key(kk, "chain/", p);
                        if (!RAMF_Read(db, 0, kk, &rec, sizeof rec, &rn) && rn == sizeof rec && rec.n >= 2 && rec.n <= 8) {
                            for (wi = 0; wi < nwide; wi++) if (gv_ieq(widename[wi], p)) {
                                chainn[wi] = rec.n;
                                for (s = 0; s < 8; s++) cpy(chainsk[wi][s], rec.names[s], 32);
                            }
                        }
                    }
                }
            }
        }
        p = e;
    }
    return 0;
}

/* open <run|plan> / <knowledge store> / <skill snapshot or -> */
static int openup(const char *mode, char *c) {
    char *store = gv_line(&c), *snap = gv_line(&c); wchar_t *w; int rc = 0, there;
    shut();
    g_hassnap = 0; g_store[0] = 0; g_snap[0] = 0; g_verified = 0;
    if (!store || !snap || (!gv_eq(mode, "run") && !gv_eq(mode, "plan"))) return refuse(GV3_ARGS, "malformed open request");
    S.readonly = gv_eq(mode, "plan");
    if (!gv_eq(snap, "-")) {
        w = gv_wide(snap);
        if (w) { u32 i; for (i = 0; i < MAX_PATH - 1 && w[i]; i++) g_snap[i] = w[i]; g_snap[i] = 0; g_hassnap = 1; }
        rc = w ? SkillRamfLoad(&reg, w) : 0;
        gv_free(w);
        if (rc != 1 || reg.count > 256) { shut(); return refuse(rc == 2 ? GV3_CORRUPT : GV3_IO, "cannot load the skill snapshot"); }
    }
    w = gv_wide(store);
    if (!w) { shut(); return refuse(GV3_ARGS, "invalid knowledge store path"); }
    { u32 i; for (i = 0; i < MAX_PATH - 1 && w[i]; i++) g_store[i] = w[i]; g_store[i] = 0; }
    there = GetFileAttributesW(w) != INVALID_FILE_ATTRIBUTES;
    if (there || !S.readonly) {
        db = RAMF_Open(w, 16, KNOW_BYTES, &rc);
        if (!db) { gv_free(w); shut(); return refuse(rc ? rc : GV3_IO, "cannot open the knowledge store"); }
        RAMF_SetActor(db, "genesis-autonomy", "gv3_decide");
    }
    gv_free(w);
    restore();
    S.open = 1;
    g_verified = db ? RAMF_Head(db) : 0;
    kn("skills", reg.count);
    kn("knowledge_bytes", KNOW_BYTES);
    kn("version", g_verified);
    return 0;
}

int gv3_decide(const char *request, char *reply, u32 cap) {
    char *c = req, *head, *t[8], *line; int k, rc;
    if (!request || !reply || cap < 256) return GV3_ARGS;
    binit(&out, reply, cap);
    if (!cpy(req, request, sizeof req)) return refuse(GV3_CAPACITY, "request too large");
    head = gv_line(&c);
    if (!head || (k = gv_split(head, t, 8, "")) < 1) return refuse(GV3_ARGS, "malformed request");
    if (gv_eq(t[0], "open") && k == 2) rc = openup(t[1], c);
    else if (gv_eq(t[0], "close")) { shut(); rc = 0; }
    else if (gv_eq(t[0], "exec")) rc = exec_cmd(t, k);
    else if (!S.open) rc = refuse(GV3_ARGS, "no open session");
    else if (gv_eq(t[0], "query")) rc = query_cmd(t, k, 0);
    else if (gv_eq(t[0], "queryat")) rc = query_cmd(t, k, 1);
    else if (gv_eq(t[0], "hotpatch")) rc = hotpatch(t, k, c);
    else if (gv_eq(t[0], "task") && k == 3) {
        if (!gv_u32(t[1], &S.maxsteps) || !gv_u32(t[2], &S.maxattempts) || !S.maxsteps || !S.maxattempts || S.maxattempts > 10)
            rc = refuse(GV3_ARGS, "invalid limits");
        else rc = interpret(c);
    }
    else if (!S.intent) rc = refuse(GV3_ARGS, "no accepted task");
    else if (gv_eq(t[0], "tests")) rc = tests(c);
    else if (gv_eq(t[0], "inspect")) rc = inspect(c);
    else if (gv_eq(t[0], "propose")) rc = propose(c);
    else if (gv_eq(t[0], "resume")) rc = (line = gv_line(&c)) != 0 ? resume(line) : refuse(GV3_ARGS, "missing checkpoint");
    else if (gv_eq(t[0], "adopt")) rc = (line = gv_line(&c)) != 0 ? adopt(line) : refuse(GV3_ARGS, "missing checkpoint");
    else if (gv_eq(t[0], "probe")) rc = probe();
    else if (gv_eq(t[0], "verify")) rc = verify(c);
    else if (gv_eq(t[0], "commit") && k == 2) rc = commit(t[1]);
    else rc = refuse(GV3_ARGS, "unknown request");
    if (out.over) return refuse(GV3_CAPACITY, "reply too large");
    return rc;
}
