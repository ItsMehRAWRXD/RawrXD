/* Genesis V3 command-line operations, executed in command-line order. */
#include "gv3.h"
#include "gv3_intel.h"

int gx_init(void *st, u64 n);
int gx_learn_batch(void *st, const void *arr, u32 n, void *work);
int gx_observe(void *st, const void *obs, void *work);
int gx_run(void *req);
int gw_reset(void);
int gw_observe(u32 s, u32 a, u32 t);
int gn_init(u32 seed, u32 n);
int gn_train(const char *t, u32 n, float lr, float *m);

#define GX_STATE 4280576
#define GX_WORK 7000448

static GvReg reg;
static char src[8192];

static const char *const opname[11] = { "x", "y", "const", "add", "sub", "mul", "xor", "and", "or", "min", "max" };

static void showprog(const GvProg *p) {
    u32 i;
    gv_puts("PROGRAM=");
    for (i = 0; i < p->count; i++) {
        if (i) gv_puts(" ");
        if (p->ins[i].op == 2) gv_putu(p->ins[i].imm); else gv_puts(opname[p->ins[i].op]);
    }
    gv_puts("\r\n");
}

static int solve(u32 op, const void *in, u32 ni, void *out, u32 no) {
    GvSolve q; q.op = op; q.inbytes = ni; q.outbytes = no; q.reserved = 0; q.in = in; q.out = out;
    return genesis_solve(&q);
}
static int solverc(int r) {
    if (r == 1) return GV3_OK;
    if (r == -3) return gv_error(GV3_FAIL, "learned program failed held-out validation");
    if (r == -2) return gv_error(GV3_CAPACITY, "search limit reached");
    if (r == -1) return gv_error(GV3_ARGS, "invalid request");
    return gv_error(GV3_FAIL, "no solution found");
}

/* Splits on whitespace and the extra separators, in place. */
static int split(char *s, char **t, int max, const char *extra) {
    int n = 0;
    for (;;) {
        const char *e;
        while (*s) {
            if (!gv_isspace(*s)) { for (e = extra; *e && *e != *s; e++) {} if (!*e) break; }
            s++;
        }
        if (!*s) return n;
        if (n == max) return -1;
        t[n++] = s;
        while (*s) {
            if (gv_isspace(*s)) break;
            for (e = extra; *e && *e != *s; e++) {}
            if (*e) break;
            s++;
        }
        if (*s) *s++ = 0;
    }
}

static char *nextline(char **cur) {
    char *s = *cur, *e;
    if (!*s) return 0;
    for (e = s; *e && *e != '\n'; e++) {}
    if (*e) *e++ = 0;
    *cur = e;
    e = s + gv_len(s);
    while (e > s && gv_isspace(e[-1])) *--e = 0;
    while (gv_isspace(*s)) s++;
    return s;
}

static int triple(char **t, GvEx *x) { return gv_u64(t[0], &x->x) && gv_u64(t[1], &x->y) && gv_u64(t[2], &x->out); }

/* ---- training ---- */
static struct { char name[32]; u32 argc, ncheck; GvDesc d; GvEx check[8]; } cur;

static int finish(void) {
    GvProg p; u32 i, revised = 0; int r;
    if (!cur.name[0]) return GV3_OK;
    r = solverc(solve(0, &cur.d, sizeof cur.d, &p, sizeof p));
    if (r) return r;
    for (i = 0; i < cur.ncheck; i++) {
        r = gv3_revise(&cur.d, &p, &cur.check[i]);
        if (!r) return gv_error(GV3_FAIL, "cannot revise program for counterexample");
        revised += r == 2;
    }
    r = SkillRegister(&reg, cur.name, &p, cur.argc);
    if (r != 1) return r == 2 ? gv_error(GV3_CAPACITY, "skill registry full") : gv_error(GV3_ARGS, "invalid skill");
    gv_puts("SKILL="); gv_puts(cur.name); gv_puts("\r\n");
    showprog(&p);
    gv_kv("REVISIONS", revised);
    cur.name[0] = 0;
    return GV3_OK;
}

static int validname(const char *s) {
    u32 i;
    if (!gv_isid0(*s)) return 0;
    for (i = 0; s[i]; i++) if (i >= 31 || !gv_isid(s[i])) return 0;
    return 1;
}

static int train(const wchar_t *path) {
    char *text = gv_read(path, 1 << 20, 0), *c = text, *line, *t[6]; int rc = GV3_OK, any = 0;
    if (!text) return gv_error(GV3_IO, "cannot read training file");
    gv_zero(&cur, sizeof cur);
    while (!rc && (line = nextline(&c)) != 0) {
        int n; GvEx x; u64 a = 2;
        if (!*line || *line == '#') continue;
        n = split(line, t, 6, ",");
        if (n >= 2 && n <= 3 && gv_eq(t[0], "skill")) {
            rc = finish();
            if (rc) break;
            if (!validname(t[1]) || (n == 3 && (!gv_u64(t[2], &a) || a < 1 || a > 2))) { rc = gv_error(GV3_ARGS, "invalid skill line"); break; }
            gv_zero(&cur, sizeof cur);
            gv_copy(cur.name, t[1], gv_len(t[1]));
            cur.argc = (u32)a; any = 1;
        } else if (n == 4 && cur.name[0] && triple(t + 1, &x)) {
            if (gv_eq(t[0], "train") && cur.d.ntrain < 8) cur.d.train[cur.d.ntrain++] = x;
            else if (gv_eq(t[0], "test") && cur.d.ntest < 8) cur.d.test[cur.d.ntest++] = x;
            else if (gv_eq(t[0], "check") && cur.ncheck < 8) cur.check[cur.ncheck++] = x;
            else rc = gv_error(GV3_ARGS, "unknown or excess example line");
        } else rc = gv_error(GV3_ARGS, "malformed training line");
    }
    if (!rc) rc = any ? finish() : gv_error(GV3_ARGS, "training file has no skills");
    gv_free(text);
    return rc;
}

/* ---- chat ---- */
int gv3_chat(const wchar_t *corpus, const char *q) {
    struct { const char *t; u32 id, r; } doc;
    struct { const char *s, *src; u32 conf, r; } obs;
    struct { void *st, *wk; const char *in; char *out; u64 cap; u32 allow, mode, tok, r; u64 seed, written; } rq;
    static char out[4097], norm[128];
    char *text = gv_read(corpus, 1 << 20, 0), *c = text, *line; void *st, *wk; u32 facts = 0, docs = 0, skipped = 0; int r, rc = 0;
    if (!text) return gv_error(GV3_IO, "cannot read corpus");
    st = gv_alloc(GX_STATE); wk = gv_alloc(GX_WORK);
    if (!st || !wk || !gx_init(st, GX_STATE)) { gv_free(text); gv_free(st); gv_free(wk); return gv_error(GV3_OOM, "cannot start executive"); }
    obs.src = "corpus"; obs.conf = 900; obs.r = 0; doc.r = 0;
    while ((line = nextline(&c)) != 0) {
        u32 n = gv_len(line);
        if (!n || *line == '#') continue;
        obs.s = line;
        if (n < sizeof norm) {
            /* "A x is a y." -> "x is y" */
            char *t[6]; int k, i = 0, o = 0, j;
            gv_copy(norm, line, n + 1);
            if (norm[n - 1] == '.') norm[n - 1] = 0;
            k = split(norm, t, 6, "");
            if (k > 0 && (gv_ieq(t[0], "a") || gv_ieq(t[0], "an") || gv_ieq(t[0], "the"))) i = 1;
            if (k == i + 4 && gv_ieq(t[i + 1], "is") && (gv_ieq(t[i + 2], "a") || gv_ieq(t[i + 2], "an"))) {
                static char f[128];
                for (j = i; j < k; j++) if (j != i + 2) {
                    u32 m = gv_len(t[j]);
                    if (o) f[o++] = ' ';
                    gv_copy(f + o, t[j], m); o += m;
                }
                f[o] = 0; obs.s = f;
            }
        }
        if (gx_observe(st, &obs, wk) > 0) { facts++; continue; }
        doc.t = line; doc.id = docs + 1;
        if (gx_learn_batch(st, &doc, 1, wk) == 1) docs++; else skipped++;
    }
    gv_free(text);
    gv_kv("CHAT_FACTS", facts); gv_kv("CHAT_PASSAGES", docs); gv_kv("CHAT_SKIPPED", skipped);
    gv_zero(&rq, sizeof rq); gv_zero(out, sizeof out);
    rq.st = st; rq.wk = wk; rq.in = q; rq.out = out; rq.cap = 4096; rq.allow = 7; rq.seed = 1;
    if (gv_starts(q, "continue ")) { rq.in = q + 9; rq.mode = 3; rq.tok = 8; }
    r = gx_run(&rq);
    if (r < 0) rc = gv_error(GV3_ARGS, "question rejected");
    else {
        gv_kv("CHAT_STATUS", r);
        gv_puts("ANSWER="); gv_puts(out); gv_puts("\r\n");
    }
    gv_free(st); gv_free(wk);
    return rc;
}

/* ---- solve ---- */
static u8 gin[70000], gout[70000];

static int grid(const char *s, u8 *g) {
    int i;
    for (i = 0; i < 64; i++) { if (s[i] < '0' || s[i] > '9') return 0; g[i] = (u8)(s[i] - '0'); }
    return 1;
}
static int pair(const char *s, u8 *g) { return gv_len(s) == 129 && s[64] == '>' && grid(s, g) && grid(s + 65, g + 64); }

static int small(const char *s, u32 *o) { u64 v; if (!gv_u64(s, &v) || v > 0xFFFFFFFFu) return 0; *o = (u32)v; return 1; }

static wchar_t *wide(const char *s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, 0, 0); wchar_t *w = (wchar_t *)gv_alloc(n * 2 + 2);
    if (w) MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n);
    return w;
}

int gv3_solve(const char *request) {
    static char buf[16384]; static char *t[256];
    u32 n = gv_len(request), i; int k, r; u64 a[2], out;
    if (n >= sizeof buf) return gv_error(GV3_ARGS, "request too long");
    gv_copy(buf, request, n + 1);
    gv_zero(gin, sizeof gin); gv_zero(gout, sizeof gout);
    k = split(buf, t, 256, "");
    if (k < 2) return gv_error(GV3_ARGS, "malformed solve request");

    if (gv_eq(t[0], "fit")) {
        /* fit x,y,o x,y,o ... | x,y,o ... */
        GvDesc *d = (GvDesc *)gin; int test = 0;
        for (i = 1; i < (u32)k; i++) {
            char *f[3]; GvEx x;
            if (gv_eq(t[i], "|") && !test) { test = 1; continue; }
            if (split(t[i], f, 3, ",") != 3 || !triple(f, &x)) return gv_error(GV3_ARGS, "malformed example");
            if (!test && d->ntrain < 8) d->train[d->ntrain++] = x;
            else if (test && d->ntest < 8) d->test[d->ntest++] = x;
            else return gv_error(GV3_ARGS, "too many examples");
        }
        r = solverc(solve(0, gin, sizeof(GvDesc), gout, sizeof(GvProg)));
        if (!r) showprog((GvProg *)gout);
        return r;
    }
    if (gv_eq(t[0], "run")) {
        GvSkill *s = SkillLookup(&reg, t[1]);
        if (!s) return gv_error(GV3_FAIL, "unknown skill");
        a[0] = a[1] = 0;
        if (k - 2 != s->argc) return gv_error(GV3_ARGS, "wrong argument count");
        for (i = 2; i < (u32)k; i++) if (!gv_u64(t[i], &a[i - 2])) return gv_error(GV3_ARGS, "invalid argument");
        if (!SkillDispatch(&reg, t[1], a, s->argc, &out)) return gv_error(GV3_FAIL, "skill dispatch failed");
        gv_kv("RESULT", out);
        return 0;
    }
    if (gv_eq(t[0], "chain")) {
        if (k < 5 || !gv_u64(t[1], &a[0]) || !gv_u64(t[2], &a[1])) return gv_error(GV3_ARGS, "usage: chain x y skill skill ...");
        if (!ComposeRun(&reg, (const char *const *)t + 3, k - 3, a)) return gv_error(GV3_FAIL, "skill chain failed");
        gv_kv("RESULT", a[0]);
        return 0;
    }
    if (gv_eq(t[0], "grid")) {
        /* grid in>out in>out ... | in>out query */
        u32 *h = (u32 *)gin; int test = 0; static u8 run[648 + 64];
        if (gv_len(t[k - 1]) != 64 || !grid(t[k - 1], run + 648)) return gv_error(GV3_ARGS, "malformed query grid");
        for (i = 1; i + 1 < (u32)k; i++) {
            u32 *cnt = h + test;
            if (gv_eq(t[i], "|") && !test) { test = 1; continue; }
            if (*cnt == 8 || !pair(t[i], gin + (test ? 1032 : 8) + *cnt * 128)) return gv_error(GV3_ARGS, "malformed grid example");
            ++*cnt;
        }
        r = solverc(solve(2, gin, 2056, run, 648));
        if (r) return r;
        r = solverc(solve(3, run, sizeof run, gout, 64));
        if (r) return r;
        gv_puts("GRID=");
        for (i = 0; i < 64; i++) gv_putu(gout[i]);
        gv_puts("\r\n");
        return 0;
    }
    if (gv_eq(t[0], "plan")) {
        /* plan from goal horizon s,a,t[,count] ... */
        u32 *in = (u32 *)gin, from, goal;
        if (k < 5 || !small(t[1], &from) || !small(t[2], &goal) || !small(t[3], &in[1]) || from > 15 || goal > 15)
            return gv_error(GV3_ARGS, "usage: plan from goal horizon s,a,t[,count] ...");
        in[0] = 1u << goal; in[2] = 1;
        gw_reset();
        for (i = 4; i < (u32)k; i++) {
            char *f[4]; u32 v[4], m; int c = split(t[i], f, 4, ",");
            v[3] = 1;
            if (c < 3) return gv_error(GV3_ARGS, "malformed transition");
            for (m = 0; m < (u32)c; m++) if (!small(f[m], &v[m])) return gv_error(GV3_ARGS, "malformed transition");
            if (!v[3] || v[3] > 100000) return gv_error(GV3_ARGS, "invalid transition count");
            while (v[3]--) if (!gw_observe(v[0], v[1], v[2])) return gv_error(GV3_ARGS, "invalid transition");
        }
        r = solverc(solve(6, gin, 12, gout, 192));
        if (r) return r;
        i = ((u32 *)(gout + 128))[from];
        if (i == 0xFFFFFFFFu) return gv_error(GV3_FAIL, "no supported action");
        gv_kv("ACTION", i);
        gv_kv("REACH_PERMILLE", (u64)(((double *)gout)[from] * 1000.0 + 0.5));
        return 0;
    }
    if (gv_eq(t[0], "next")) {
        /* next <training text> <prefix>: trains a fresh sequence model. */
        float m[4]; u32 ln, lp;
        if (k != 3) return gv_error(GV3_ARGS, "usage: next text prefix");
        ln = gv_len(t[1]); lp = gv_len(t[2]);
        if (ln < 2 || ln > 65 || lp > 64) return gv_error(GV3_ARGS, "text length out of range");
        gn_init(12345, 212376);
        for (i = 0; i < 200; i++) if (gn_train(t[1], ln, 0.01f, m) != 1) return gv_error(GV3_FAIL, "training failed");
        r = solverc(solve(5, t[2], lp, gout, 1156));
        if (r) return r;
        gv_puts("NEXT="); gv_putn((char *)gout, 1); gv_puts("\r\n");
        return 0;
    }
    if (gv_eq(t[0], "raw")) {
        /* raw op infile outbytes outfile */
        u32 op, no, ni; wchar_t *wi, *wo; char *b;
        if (k != 5 || !small(t[1], &op) || !small(t[3], &no) || no > sizeof gout) return gv_error(GV3_ARGS, "usage: raw op infile outbytes outfile");
        wi = wide(t[2]); wo = wide(t[4]);
        b = wi ? gv_read(wi, sizeof gin, &ni) : 0;
        if (!b || !wo) r = gv_error(GV3_IO, "cannot read input");
        else {
            gv_copy(gin, b, ni);
            r = solverc(solve(op, gin, ni, gout, no));
            if (!r && !gv_write(wo, gout, no)) r = gv_error(GV3_IO, "cannot write output");
            if (!r) gv_kv("SOLVE_BYTES", no);
        }
        gv_free(b); gv_free(wi); gv_free(wo);
        return r;
    }
    return gv_error(GV3_ARGS, "unknown solve request");
}

/* ---- command table ---- */
static const struct { const char *name; int argc; } opts[] = {
    { "--eval", 1 }, { "--train", 1 }, { "--emit", 2 }, { "--snapshot", 1 }, { "--replay", 1 },
    { "--ingest", 2 }, { "--lookup", 2 }, { "--chat", 2 }, { "--solve", 1 },
    { "--ramf", 2 }, { "--engine", 1 }, { "--refresh", 2 }, { "--session", 2 }, { "--skills", 0 },
    { "--lang", 2 }, { "--mind", 2 }, { "--mind-script", 2 } };
#define NOPTS 17
static struct { int op; wchar_t **arg; } cmds[64];
static int ncmds;

static int find(const wchar_t *w) {
    int i, j;
    for (i = 0; i < NOPTS; i++) {
        for (j = 0; opts[i].name[j] && w[j] == (wchar_t)opts[i].name[j]; j++) {}
        if (!opts[i].name[j] && !w[j]) return i;
    }
    return -1;
}

/* Returns the number of arguments consumed, or 0 when not a V3 option. */
int Gv3_Parse(int argc, wchar_t **argv, int i) {
    int op = find(argv[i]);
    if (op < 0 || ncmds == 64 || i + opts[op].argc >= argc) return 0;
    cmds[ncmds].op = op; cmds[ncmds++].arg = argv + i + 1;
    return opts[op].argc + 1;
}

void Gv3_Usage(void) {
    gv_puts("       genesis.exe [--eval <expr>] [--train <file>] [--emit <skill> <asm>] [--snapshot <file>] [--replay <file>]\r\n"
            "                   [--ingest <dir> <index>] [--lookup <index> <symbol>] [--chat <corpus> <question>] [--solve <request>]\r\n"
            "                   [--ramf <store> <command>] [--engine <script>]\r\n"
            "                   [--refresh <dir> <index>] [--session <journal> <script>] [--skills]\r\n"
            "                   [--lang <store> <request>] [--mind <root> <request>] [--mind-script <root> <file>]\r\n");
    gv_flush();
}

int Genesis_Save(void *ctx, const wchar_t *path);
int Genesis_Load(void *ctx, const wchar_t *path);
int Genesis_CompactCsr(void *ctx);

static int runone(int op, wchar_t **w, void *ctx) {
    char *s; int r = 0; i64 v; GvSkill *k; u64 n; u32 i;
    if (op == 13) {
        for (i = 0; i < reg.count; i++) {
            gv_puts("SKILL="); gv_puts(reg.e[i].name); gv_puts("\r\n");
            gv_kv("ARITY", reg.e[i].argc);
            showprog(&reg.e[i].prog);
        }
        gv_kv("SKILLS", reg.count);
        return 0;
    }
    s = gv_utf8(w[op == 6 || op == 7 || op == 9 ? 1 : 0]);
    if (!s) return gv_error(GV3_ARGS, "invalid argument");
    switch (op) {
    case 0:
        r = gv3_eval(s, &reg, &v);
        if (r) r = gv_error(GV3_FAIL, gv3_eval_error(r));
        else { gv_puts("RESULT="); gv_puti(v); gv_puts("\r\n"); }
        break;
    case 1: r = train(w[0]); break;
    case 2:
        k = SkillLookup(&reg, s);
        if (!k) { r = gv_error(GV3_FAIL, "unknown skill"); break; }
        n = gd_emit_masm(&k->prog, 64, src, sizeof src);
        if (!n) r = gv_error(GV3_FAIL, "code generation failed");
        else if (!gv_write(w[1], src, (u32)n)) r = gv_error(GV3_IO, "cannot write source");
        else gv_kv("EMIT_BYTES", n);
        break;
    case 3:
        if (!reg.count) r = gv_error(GV3_FAIL, "no skills to save");
        else if (!SkillRamfSave(&reg, w[0])) r = gv_error(GV3_IO, "cannot write snapshot");
        else gv_kv("SNAPSHOT_SKILLS", reg.count);
        break;
    case 4:
        r = SkillRamfLoad(&reg, w[0]);
        if (r == 1) { gv_kv("REPLAY_SKILLS", reg.count); r = 0; }
        else r = r == 2 ? gv_error(GV3_CORRUPT, "corrupt snapshot") : gv_error(GV3_IO, "cannot read snapshot");
        break;
    case 5: r = gv3_ingest(w[0], w[1]); break;
    case 6: r = gv3_lookup(w[0], s, ctx); break;
    case 7: r = gv3_chat(w[0], s); break;
    case 8: r = gv3_solve(s); break;
    case 9: {
        GvGraph g; g.ctx = ctx; g.save = Genesis_Save; g.load = Genesis_Load; g.compact = Genesis_CompactCsr;
        r = gv3_ramf(w[0], s, &g, &reg); break;
    }
    case 10: r = gv3_engine(w[0], &reg); break;
    case 11: r = gv3_refresh(w[0], w[1]); break;
    case 12: r = gv3_session(w[0], w[1], &reg); break;
    case 14: {
        static char reply[1 << 16];
        char *q = gv_utf8(w[1]);
        if (!q) { r = gv_error(GV3_ARGS, "invalid language request"); break; }
        r = gv3_lang(w[0], q, reply, sizeof reply);
        gv_puts(reply);
        if (r) r = gv_error(r, "language request failed");
        gv_free(q);
        break;
    }
    case 15: {
        u32 cap = (u32)INTEL_BUDGET + 65536u;
        char *reply, *q = gv_utf8(w[1]);
        if (!q) { r = gv_error(GV3_ARGS, "invalid mind request"); break; }
        reply = (char *)gv_alloc(cap);
        if (!reply) { gv_free(q); r = gv_error(GV3_OOM, "mind reply allocation failed"); break; }
        r = gv3_mind(w[0], q, reply, cap);
        gv_puts(reply);
        if (r) r = gv_error(r, "mind request failed");
        gv_free(reply);
        gv_free(q);
        break;
    }
    case 16: {
        u32 cap = (u32)INTEL_BUDGET + 65536u, len = 0;
        char *reply, *text, *cur;
        reply = (char *)gv_alloc(cap);
        text = gv_read(w[1], 32u << 20, &len);
        if (!reply || !text) { if (reply) gv_free(reply); if (text) gv_free(text); r = gv_error(GV3_IO, "cannot read mind script"); break; }
        cur = text;
        while (cur && *cur && !r) {
            char *line = gv_line(&cur), *trim = line;
            u32 ll = 0;
            if (!line) break;
            while (*trim == ' ' || *trim == '\t' || *trim == '\r') trim++;
            if (!*trim || *trim == '#') continue;
            ll = (u32)gv_len(trim);
            {
                char *copy = (char *)gv_alloc((u64)ll + 2ull);
                if (!copy) { r = GV3_OOM; break; }
                gv_copy(copy, trim, ll); copy[ll] = 0;
                reply[0] = 0;
                r = gv3_mind(w[0], copy, reply, cap);
                gv_puts(reply);
                if (r) r = gv_error(r, "mind script line failed");
                gv_free(copy);
            }
        }
        gv_free(reply);
        gv_free(text);
        break;
    }
    }
    gv_free(s);
    return r;
}

static int done;

/* Leading --ramf commands up to the last loadgraph run before --save, --verify
   and --prove, so those steps see the restored graph. */
int Gv3_RunEarly(void *ctx) {
    int i, end = 0, r = 0;
    for (i = 0; i < ncmds && cmds[i].op == 9; i++) {
        char *s = gv_utf8(cmds[i].arg[1]), *c = s;
        if (!s) break;
        while (gv_isspace(*c)) c++;
        if (gv_starts(c, "loadgraph")) end = i + 1;
        gv_free(s);
    }
    while (done < end && !r) { r = runone(cmds[done].op, cmds[done].arg, ctx); done++; gv_flush(); }
    if (r) gv3_ramf_close();
    return r;
}

int Gv3_Run(void *ctx) {
    int i, r = 0;
    for (i = done; i < ncmds && !r; i++) { r = runone(cmds[i].op, cmds[i].arg, ctx); gv_flush(); }
    i = gv3_ramf_close();
    return r ? r : i;
}
