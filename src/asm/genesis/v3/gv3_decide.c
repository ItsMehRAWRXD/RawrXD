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
typedef struct { u32 magic, attempts, repairs, proposed; GvProg prog; GvDesc d; } Ckpt;

enum { NONE, IMPLEMENT, REPAIR, COMPOSE };
static struct {
    int open, readonly, intent, resumed, verified, baseline, known, pending, composed;
    char name[32], pair[32], target[256], knowsrc[16];
    u32 arity, maxsteps, maxattempts;
    u64 base;
    GvProg start;
    Know k;
    Ckpt c;
    GvEx c_[CASES]; u32 nc;
    char src[SRCMAX]; u32 srclen;
} S;
static GvReg reg;
static RamfStore *db;
static u8 arena[9600];
static char req[1 << 17];

/* ---- interpretation ---- */
static const char *const intents[4] = { "", "implement", "repair", "compose" };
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

static int validprog(const GvProg *p) { u64 v; return p->count >= 1 && p->count <= 7 && gs_eval(p, 1, 1, &v); }
static int validdesc(const GvDesc *d) { return d->ntrain <= 8 && d->ntest <= 8; }
static int fitsall(const GvProg *p, const GvEx *x, u32 n);
static int fit(const GvDesc *d, GvProg *p);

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
    ks("decision", "accept");
    ks("intent", intents[S.intent]);
    ks("skill", S.name);
    if (S.composed) ks("pair", S.pair);
    kn("arity", S.arity);
    ks("target", S.target);
    ks("knowledge", S.knowsrc);
    kprog("program", &S.start);
}

/* Interprets one sentence by locating an intent, skill names and a target
   path. Filler words are ignored; unknown identifiers are treated as skills
   that can be learned from the tests. The host decides whether a path is allowed. */
static int interpret(char *text) {
    char *t[40], *skills[4], *path = 0; u32 n = gv_len(text); int k, i, nskill = 0, intent = NONE, seen_then = 0;
    GvSkill *s, *u;
    S.intent = NONE; S.nc = 0; S.resumed = S.verified = S.baseline = S.known = S.pending = S.composed = 0;
    S.pair[0] = 0; S.knowsrc[0] = 0;
    memset(&S.c, 0, sizeof S.c);
    memset(&S.k, 0, sizeof S.k);
    memset(&S.start, 0, sizeof S.start);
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
            if (path) return abstain("the task names more than one target file");
            path = t[i];
            continue;
        }
        if (!ident(t[i])) return abstain("Genesis does not recognize this kind of task");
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
        if (nskill == 4) return abstain("the task names too many skills");
        skills[nskill++] = t[i];
    }
    if (!path) return abstain("the task does not name a target file");
    if (!cpy(S.target, path, sizeof S.target)) return abstain("the target path is too long");
    if (!intent) intent = (nskill == 2 && seen_then) ? COMPOSE : IMPLEMENT;
    if (intent == COMPOSE || (nskill == 2 && seen_then)) {
        if (nskill != 2) return abstain("a composition needs exactly two skills");
        s = findskill(skills[0]); u = findskill(skills[1]);
        if (!s || !u) return abstain("Genesis has no skill by that name");
        if (s->len > 31 || u->len > 31 || !validprog(&s->prog) || !validprog(&u->prog))
            return abstain("the selected skill is unusable");
        S.intent = COMPOSE; S.composed = 1;
        if (!cpy(S.pair, u->name, sizeof S.pair)) return abstain("the selected skill is unusable");
        adoptprog(s, "snapshot");
        cpy(S.knowsrc, "composed", sizeof S.knowsrc);
        S.pending = 1;
        accept();
        return 0;
    }
    if (nskill != 1) return abstain(nskill ? "the task is ambiguous" : "Genesis does not recognize this kind of task");
    S.intent = intent;
    s = findskill(skills[0]);
    if (s) {
        if (s->len > 31 || !validprog(&s->prog)) return abstain("the selected skill is unusable");
        adoptprog(s, "snapshot");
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
    char *line, *t[6], *rl = 0; int k; u32 i, j, given; u64 rng = 0x9E3779B97F4A7C15ull, v;
    S.nc = 0;
    while ((line = gv_line(&c)) != 0) {
        GvEx x;
        if (!*line || *line == '#') continue;
        if (gv_starts(line, "rule ")) {
            if (rl || gv_len(line) > 400) return refuse(GV3_ARGS, "invalid or repeated rule in the tests");
            rl = line + 5; continue;
        }
        k = gv_split(line, t, 6, ",");
        if (k != 4 || !gv_eq(t[0], "case") || !parse3(t + 1, &x)) return refuse(GV3_ARGS, "malformed test line");
        if (S.nc == CASES - 32) return refuse(GV3_CAPACITY, "too many test cases");
        for (i = 0; i < S.nc; i++) if (same(&x, &S.c_[i]) && x.out != S.c_[i].out) return refuse(GV3_ARGS, "test cases contradict each other");
        S.c_[S.nc++] = x;
    }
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
        GvDesc d; GvProg p; u32 seen = 0;
        if (S.composed) {
            const char *names[2];
            names[0] = S.name; names[1] = S.pair;
            if (!findskill(S.name) || !findskill(S.pair)) {
                ks("decision", "abstain"); ks("reason", "Genesis has no skill by that name"); return 0;
            }
            for (i = 0; i < S.nc; i++) {
                u64 state[2];
                state[0] = S.c_[i].x; state[1] = S.arity == 1 ? 0 : S.c_[i].y;
                if (!ComposeRun(&reg, names, 2, state) || state[0] != S.c_[i].out) {
                    ks("decision", "abstain"); ks("reason", "the tests do not match the composition"); return 0;
                }
            }
            {
                Buf b; char label[32];
                binit(&b, label, sizeof label);
                bs(&b, S.name); bs(&b, "_"); bs(&b, S.pair);
                if (b.over || !ident(label) || !cpy(S.name, label, sizeof S.name))
                    return refuse(GV3_FAIL, "the composition names are unusable");
            }
        }
        memset(&d, 0, sizeof d);
        for (i = 0; i < S.nc; i++) {
            u32 j, dup = 0;
            for (j = 0; j < d.ntrain; j++) if (same(&d.train[j], &S.c_[i])) { dup = 1; break; }
            for (j = 0; !dup && j < d.ntest; j++) if (same(&d.test[j], &S.c_[i])) { dup = 1; break; }
            if (dup) continue;
            seen++;
            if (d.ntrain < 8) d.train[d.ntrain++] = S.c_[i];
            else if (d.ntest < 8) d.test[d.ntest++] = S.c_[i];
        }
        if (d.ntrain >= 2 && !d.ntest) { d.test[d.ntest++] = d.train[--d.ntrain]; }
        if (seen < 3 || d.ntrain < 2 || d.ntest < 1 || !fit(&d, &p) || !fitsall(&p, S.c_, S.nc)) {
            ks("decision", "abstain");
            ks("reason", S.composed ? "Genesis could not synthesize the composition" : "Genesis could not learn a skill from the tests");
            return 0;
        }
        if (SkillRegister(&reg, S.name, &p, S.arity) != 1)
            return refuse(GV3_CAPACITY, "the skill registry is full");
        memset(&S.k, 0, sizeof S.k);
        S.k.magic = KNOW_MAGIC; S.k.arity = S.arity; S.k.prog = p; S.k.d = d;
        {
            GvSkill *got = findskill(S.name);
            S.base = got ? got->sig : 0; S.k.base = S.base;
        }
        S.start = p; S.c.prog = p; S.c.d = d; S.pending = 0; S.known = 0;
        cpy(S.knowsrc, S.composed ? "composed" : "fitted", sizeof S.knowsrc);
        ks("skill", S.name);
        kn("arity", S.arity);
        ks("knowledge", S.knowsrc);
        kprog("program", &S.start);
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
    if (!validprog(&S.start)) return refuse(GV3_FAIL, "no skill program is available");
    if (!emit(&S.start, S.src, &S.srclen)) return refuse(GV3_FAIL, "code generation failed");
    S.baseline = samecode(content, S.src);
    if (S.intent == REPAIR && !S.baseline) return abstain("the target does not hold code Genesis generated for this skill");
    if ((rc = plan(S.baseline ? HAVE | WRITTEN : 0, "plan")) != 0) return rc;
    ks("decision", "proceed");
    ks("baseline", S.baseline ? "generated" : "foreign");
    if (S.baseline) ksrc();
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
        if (!gs_eval(&S.c.prog, x.x, x.y, &want) || want != got) *consistent = 0;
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
        if (!repair(&how)) return giveup("Genesis could not synthesize a repair");
        S.c.repairs++;
    } else if (S.c.proposed || S.baseline) return giveup("the failing check gave Genesis no counterexample");
    S.resumed = 0;
    if (!emit(&S.c.prog, S.src, &S.srclen)) return giveup("code generation failed");
    S.c.attempts++; S.c.proposed = 1;
    ks("decision", "write");
    ks("method", how);
    kn("attempt", S.c.attempts);
    kprog("program", &S.c.prog);
    ksrc();
    bs(&out, "checkpoint "); bhex(&out, &S.c, sizeof S.c); bs(&out, "\n");
    return 0;
}

static int resume(const char *hex) {
    Ckpt k;
    if (!unhex(hex, &k, sizeof k) || k.magic != CKPT_MAGIC || !validprog(&k.prog) || !validdesc(&k.d) ||
        !k.attempts || k.attempts > S.maxattempts || k.repairs > k.attempts)
        return refuse(GV3_CORRUPT, "the saved session state is invalid");
    S.c = k;
    /* The interrupted attempt never finished, so it is run again. */
    S.c.attempts--;
    S.resumed = 1;
    kn("attempts_done", S.c.attempts);
    kprog("program", &S.c.prog);
    return 0;
}

/* Adopts decision state handed over by the host for a separate verification process. */
static int adopt(const char *hex) {
    Ckpt k;
    if (!unhex(hex, &k, sizeof k) || k.magic != CKPT_MAGIC || !validprog(&k.prog) || !validdesc(&k.d) ||
        k.attempts > S.maxattempts || k.repairs > k.attempts)
        return refuse(GV3_CORRUPT, "the saved session state is invalid");
    S.c = k; S.verified = 0;
    if (!emit(&S.c.prog, S.src, &S.srclen)) return refuse(GV3_FAIL, "code generation failed");
    ksrc();
    return 0;
}

/* ---- verification ---- */
static const u64 probes[8][2] = { { 0, 0 }, { 1, 0 }, { 0, 1 }, { 255, 256 }, { 65535, 3 }, { 123456789, 987654321 },
                                  { 0xFFFFFFFFull, 7 }, { 0x100000000ull, 0xFFFFFFFFull } };

/* Inputs the host must run through a fresh build before anything is kept. */
static int probe(void) {
    u32 i; GvEx x;
    for (i = 0; i < 8; i++) {
        x.x = probes[i][0]; x.y = S.arity == 1 ? 0 : probes[i][1];
        if (!gs_eval(&S.c.prog, x.x, x.y, &x.out)) return refuse(GV3_FAIL, "evaluation failed");
        bs(&out, "probe "); triple(&out, &x); bs(&out, "\n");
    }
    for (i = 0; i < S.c.d.ntrain; i++) { bs(&out, "probe "); triple(&out, &S.c.d.train[i]); bs(&out, "\n"); }
    for (i = 0; i < S.c.d.ntest; i++) { bs(&out, "probe "); triple(&out, &S.c.d.test[i]); bs(&out, "\n"); }
    return 0;
}

static int reject(const char *why) { S.verified = 0; ks("decision", "reject"); ks("reason", why); return 0; }

/* Evidence: one "x y expected actual" line per test case, then per probe. */
static int verify(char *c) {
    char *line, *t[6]; u32 i = 0, want = S.nc + 8 + S.c.d.ntrain + S.c.d.ntest; u64 got, v;
    S.verified = 0;
    if (!S.nc) return reject("there are no tests to verify against");
    if (!fitsall(&S.c.prog, S.c.d.train, S.c.d.ntrain) || !fitsall(&S.c.prog, S.c.d.test, S.c.d.ntest))
        return reject("the program no longer fits what it learned");
    while ((line = gv_line(&c)) != 0) {
        GvEx x, e;
        if (!*line) continue;
        if (i == want || gv_split(line, t, 6, "") != 4 || !parse3(t, &x) || !gv_u64(t[3], &got)) return reject("the verification evidence is malformed");
        if (i < S.nc) e = S.c_[i];
        else if (i < S.nc + 8) {
            e.x = probes[i - S.nc][0]; e.y = S.arity == 1 ? 0 : probes[i - S.nc][1];
            if (!gs_eval(&S.c.prog, e.x, e.y, &e.out)) return reject("evaluation failed");
        } else if (i < S.nc + 8 + S.c.d.ntrain) e = S.c.d.train[i - S.nc - 8];
        else e = S.c.d.test[i - S.nc - 8 - S.c.d.ntrain];
        if (x.x != e.x || x.y != e.y || x.out != e.out) return reject("the verification evidence covers other inputs");
        if (!gs_eval(&S.c.prog, x.x, x.y, &v) || v != got) return reject("the built code disagrees with the Genesis evaluator");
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

static void shut(void) { if (db) RAMF_Close(db); db = 0; memset(&S, 0, sizeof S); memset(&reg, 0, sizeof reg); }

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
        }
        p = e;
    }
    return 0;
}

/* open <run|plan> / <knowledge store> / <skill snapshot or -> */
static int openup(const char *mode, char *c) {
    char *store = gv_line(&c), *snap = gv_line(&c); wchar_t *w; int rc = 0, there;
    shut();
    if (!store || !snap || (!gv_eq(mode, "run") && !gv_eq(mode, "plan"))) return refuse(GV3_ARGS, "malformed open request");
    S.readonly = gv_eq(mode, "plan");
    if (!gv_eq(snap, "-")) {
        w = gv_wide(snap);
        rc = w ? SkillRamfLoad(&reg, w) : 0;
        gv_free(w);
        if (rc != 1 || reg.count > 256) { shut(); return refuse(rc == 2 ? GV3_CORRUPT : GV3_IO, "cannot load the skill snapshot"); }
    }
    w = gv_wide(store);
    if (!w) { shut(); return refuse(GV3_ARGS, "invalid knowledge store path"); }
    there = GetFileAttributesW(w) != INVALID_FILE_ATTRIBUTES;
    if (there || !S.readonly) {
        db = RAMF_Open(w, 16, KNOW_BYTES, &rc);
        if (!db) { gv_free(w); shut(); return refuse(rc ? rc : GV3_IO, "cannot open the knowledge store"); }
        RAMF_SetActor(db, "genesis-autonomy", "gv3_decide");
    }
    gv_free(w);
    restore();
    S.open = 1;
    kn("skills", reg.count);
    kn("knowledge_bytes", KNOW_BYTES);
    return 0;
}

int gv3_decide(const char *request, char *reply, u32 cap) {
    char *c = req, *head, *t[4], *line; int k, rc;
    if (!request || !reply || cap < 256) return GV3_ARGS;
    binit(&out, reply, cap);
    if (!cpy(req, request, sizeof req)) return refuse(GV3_CAPACITY, "request too large");
    head = gv_line(&c);
    if (!head || (k = gv_split(head, t, 4, "")) < 1) return refuse(GV3_ARGS, "malformed request");
    if (gv_eq(t[0], "open") && k == 2) rc = openup(t[1], c);
    else if (gv_eq(t[0], "close")) { shut(); rc = 0; }
    else if (!S.open) rc = refuse(GV3_ARGS, "no open session");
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
