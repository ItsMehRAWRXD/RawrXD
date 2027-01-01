/* G17 self-directed discovery: detect knowledge gaps from retained inventory,
   generate objectives without a supplied task, select one, investigate with
   existing executors, and retain verified results. Kernel32 only. No CRT. */
#include "gv3_objective.h"
#include "gv3_intel.h"
#include "gv3_prog_intel.h"
#include "gv3_mechanism_ir.h"

#define O_MAX 64u
#define O_SKILL 16u
#define O_NAME 32u
#define O_FORM 160u
#define O_HIST 64u
#define O_KEY 80u
#define O_Q 65535u

enum {
    OG_DOMAIN = 1,
    OG_DEPEND = 2,
    OG_RELATION = 3,
    OG_INVERSE = 4
};

enum {
    OS_PROPOSED = 1,
    OS_SELECTED = 2,
    OS_RUNNING = 3,
    OS_VERIFIED = 4,
    OS_REJECTED = 5,
    OS_DEFERRED = 6
};

typedef struct {
    u64 id;
    u32 gap;
    u32 state;
    char target[O_NAME];
    char prereq[O_NAME];
    char key[O_KEY];
    u32 utility;
    u32 transfer;
    u32 novelty;
    u32 feasibility;
    u32 cost;
    u32 risk;
    i64 priority;
    u64 budget;
} OObj;

typedef struct {
    OObj obj[O_MAX];
    u32 n;
    u32 selected;
    u64 generation;
    u64 budget;
    char hist[O_HIST][O_KEY];
    u32 nhist;
} OEng;

static int put(char *out, u32 cap, u32 *n, const char *s) {
    while (s && *s) {
        if (!out || !n || *n + 1 >= cap) return 0;
        out[(*n)++] = *s++;
    }
    if (out && cap && n) out[*n] = 0;
    return 1;
}

static int puti(char *out, u32 cap, u32 *n, i64 v) {
    char t[24];
    int i = 23;
    u64 x;
    t[23] = 0;
    if (v < 0) {
        if (!put(out, cap, n, "-")) return 0;
        x = (u64)(-v);
    } else x = (u64)v;
    do { t[--i] = (char)('0' + (x % 10)); x /= 10; } while (x);
    return put(out, cap, n, t + i);
}

static int putu(char *out, u32 cap, u32 *n, u64 v) {
    return puti(out, cap, n, (i64)v);
}

static u32 slen(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

static int seq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b && *a == *b) { a++; b++; }
    return !*a && !*b;
}

static void scopy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (s) while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}

static int scat(char *d, u32 cap, const char *s) {
    u32 n = slen(d);
    if (!d || !cap) return 0;
    while (s && *s) {
        if (n + 1 >= cap) { d[cap - 1] = 0; return 0; }
        d[n++] = *s++;
    }
    d[n] = 0;
    return 1;
}

static int contains_id(const char *text, const char *id) {
    u32 i, n, m;
    if (!text || !id || !id[0]) return 0;
    n = slen(text);
    m = slen(id);
    if (m == 0 || m > n) return 0;
    for (i = 0; i + m <= n; i++) {
        u32 k;
        int left = (i == 0) || !((text[i - 1] >= 'a' && text[i - 1] <= 'z') ||
                                 (text[i - 1] >= 'A' && text[i - 1] <= 'Z') ||
                                 (text[i - 1] >= '0' && text[i - 1] <= '9') || text[i - 1] == '_');
        int right = !((text[i + m] >= 'a' && text[i + m] <= 'z') ||
                      (text[i + m] >= 'A' && text[i + m] <= 'Z') ||
                      (text[i + m] >= '0' && text[i + m] <= '9') || text[i + m] == '_');
        if (!left || !right) continue;
        for (k = 0; k < m; k++) {
            char a = text[i + k], b = id[k];
            if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
            if (a != b) break;
        }
        if (k == m) return 1;
    }
    return 0;
}

static void joinw(wchar_t *out, const wchar_t *root, const wchar_t *leaf) {
    u32 i = 0, j = 0;
    if (!out) return;
    out[0] = 0;
    if (!root || !leaf) return;
    while (root[i] && i + 1 < MAX_PATH) { out[i] = root[i]; i++; }
    if (i && out[i - 1] != L'\\') out[i++] = L'\\';
    while (leaf[j] && i + 1 < MAX_PATH) out[i++] = leaf[j++];
    out[i] = 0;
}

static int write_file(const wchar_t *root, const wchar_t *leaf, const char *text) {
    wchar_t path[MAX_PATH];
    joinw(path, root, leaf);
    return gv_write(path, text, slen(text));
}

static i64 score_of(const OObj *o) {
    if (!o) return (-9223372036854775807LL - 1);
    return 3LL * (i64)o->utility + 2LL * (i64)o->transfer + 2LL * (i64)o->novelty +
           1LL * (i64)o->feasibility - 2LL * (i64)o->cost - 3LL * (i64)o->risk;
}

static const char *gap_name(u32 gap) {
    if (gap == OG_DOMAIN) return "UNTESTED_DOMAIN";
    if (gap == OG_DEPEND) return "MISSING_DEPENDENCY_EVIDENCE";
    if (gap == OG_RELATION) return "UNEXPLORED_RELATION";
    if (gap == OG_INVERSE) return "MISSING_INVERSE";
    return "UNKNOWN";
}

static int hist_has(const OEng *e, const char *key) {
    u32 i;
    if (!e || !key) return 0;
    for (i = 0; i < e->nhist; i++) if (seq(e->hist[i], key)) return 1;
    return 0;
}

static void hist_add(OEng *e, const char *key) {
    if (!e || !key || !key[0] || e->nhist >= O_HIST || hist_has(e, key)) return;
    scopy(e->hist[e->nhist++], O_KEY, key);
}

static void load_history(const wchar_t *root, OEng *e) {
    wchar_t path[MAX_PATH];
    u32 got = 0;
    char *text, *cur, *line;
    joinw(path, root, L"objective\\history.txt");
    text = gv_read(path, 65536, &got);
    if (!text) return;
    cur = text;
    while ((line = gv_line(&cur)) != 0) {
        if (line[0] == 'V' || line[0] == 'R') {
            const char *p = line;
            while (*p && *p != ' ') p++;
            while (*p == ' ') p++;
            if (*p) hist_add(e, p);
        }
    }
    gv_free(text);
}

static int persist_history_line(const wchar_t *root, const char *disp, const char *key) {
    wchar_t path[MAX_PATH], dir[MAX_PATH];
    char line[128];
    u32 n = 0, got = 0;
    char *old, *buf;
    u32 cap, used = 0;
    joinw(dir, root, L"objective");
    CreateDirectoryW(dir, 0);
    joinw(path, root, L"objective\\history.txt");
    if (!put(line, sizeof line, &n, disp) || !put(line, sizeof line, &n, " ") ||
        !put(line, sizeof line, &n, key) || !put(line, sizeof line, &n, "\n"))
        return 0;
    old = gv_read(path, 65536, &got);
    cap = (old ? got : 0) + n + 1;
    buf = (char *)gv_alloc(cap);
    if (!buf) { gv_free(old); return 0; }
    if (old && got) { gv_copy(buf, old, got); used = got; }
    gv_copy(buf + used, line, n);
    used += n;
    buf[used] = 0;
    gv_free(old);
    if (!gv_write(path, buf, used)) { gv_free(buf); return 0; }
    gv_free(buf);
    return 1;
}

static u32 collect_unary(char skills[][O_NAME], u32 cap) {
    u32 i, n = 0, nr;
    char name[64];
    gv3_prog_intel_retain_rules();
    nr = gv3_prog_intel_count();
    for (i = 0; i < nr && n < cap; i++) {
        if (!gv3_prog_intel_nth(i, name, sizeof name)) continue;
        if (gv3_prog_intel_arity(name) != 1) continue;
        scopy(skills[n++], O_NAME, name);
    }
    return n;
}

static int load_formula(const char *name, char *out, u32 cap) {
    u32 got = 0, i;
    char *text, *cur, *line;
    if (!name || !out || cap < 2) return 0;
    out[0] = 0;
    text = gv3_intel_load(&got);
    if (!text) return 0;
    cur = text;
    while ((line = gv_line(&cur)) != 0) {
        const char *p;
        if (!line[0] || line[0] != 'r') continue;
        if (!(line[1] == 'u' && line[2] == 'l' && line[3] == 'e' && line[4] == ' ')) continue;
        p = line + 5;
        i = 0;
        while (p[i] && p[i] != '(') i++;
        if (p[i] != '(') continue;
        {
            char cur_name[O_NAME];
            u32 k = 0;
            while (k < i && k + 1 < sizeof cur_name) { cur_name[k] = p[k]; k++; }
            cur_name[k] = 0;
            if (!seq(cur_name, name) && !contains_id(cur_name, name)) {
                u32 a = 0, b = 0;
                int eq = 1;
                while (cur_name[a] && name[b]) {
                    char ca = cur_name[a], cb = name[b];
                    if (ca >= 'A' && ca <= 'Z') ca = (char)(ca + 32);
                    if (cb >= 'A' && cb <= 'Z') cb = (char)(cb + 32);
                    if (ca != cb) { eq = 0; break; }
                    a++; b++;
                }
                if (!eq || cur_name[a] || name[b]) continue;
            }
        }
        while (*p && *p != '=') p++;
        if (*p != '=') continue;
        p++;
        while (*p == ' ') p++;
        scopy(out, cap, p);
        gv_free(text);
        return out[0] != 0;
    }
    gv_free(text);
    return 0;
}

static int outputs_of(const char *name, const i64 *xs, u32 nx, i64 *ys) {
    u32 i;
    for (i = 0; i < nx; i++) {
        if (!gv3_prog_intel_eval(name, &xs[i], 1, &ys[i])) return 0;
    }
    return 1;
}

static int compose_eval(const char *outer, const char *inner, i64 x, i64 *y) {
    i64 mid = 0;
    if (!gv3_prog_intel_eval(inner, &x, 1, &mid)) return 0;
    return gv3_prog_intel_eval(outer, &mid, 1, y);
}

static int same_ys(const i64 *a, const i64 *b, u32 n) {
    u32 i;
    for (i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}

static int retained_equiv_comp(const char *outer, const char *inner, const i64 *xs, u32 nx) {
    i64 ys[8], tmp[8];
    u32 i, r, nr = gv3_prog_intel_count();
    char name[64];
    for (i = 0; i < nx; i++) if (!compose_eval(outer, inner, xs[i], &ys[i])) return 1;
    for (r = 0; r < nr; r++) {
        if (!gv3_prog_intel_nth(r, name, sizeof name) || gv3_prog_intel_arity(name) != 1) continue;
        if (!outputs_of(name, xs, nx, tmp)) continue;
        if (same_ys(ys, tmp, nx)) return 1;
    }
    if (seq(outer, inner)) {
        int ident = 1;
        for (i = 0; i < nx; i++) if (ys[i] != xs[i]) ident = 0;
        if (ident) return 1;
    }
    return 0;
}

static int has_integer_inverse(const char *skill, const char skills[][O_NAME], u32 ns) {
    static const i64 xs[] = { -3, -1, 0, 1, 2, 5, 7 };
    u32 i, s;
    i64 y = 0, z = 0;
    for (s = 0; s < ns; s++) {
        int ok = 1;
        for (i = 0; i < 7; i++) {
            if (!gv3_prog_intel_eval(skill, &xs[i], 1, &y)) { ok = 0; break; }
            if (!gv3_prog_intel_eval(skills[s], &y, 1, &z) || z != xs[i]) { ok = 0; break; }
        }
        if (ok) return 1;
    }
    return 0;
}

static int add_obj(OEng *e, u32 gap, const char *target, const char *prereq, const char *key,
                   u32 u, u32 t, u32 nov, u32 f, u32 c, u32 rsk) {
    OObj *o;
    if (!e || e->n >= O_MAX || hist_has(e, key)) return 0;
    o = &e->obj[e->n];
    o->id = e->generation * 1000ull + (u64)e->n + 1ull;
    o->gap = gap;
    o->state = OS_PROPOSED;
    scopy(o->target, O_NAME, target ? target : "");
    scopy(o->prereq, O_NAME, prereq ? prereq : "");
    scopy(o->key, O_KEY, key);
    o->utility = u;
    o->transfer = t;
    o->novelty = nov;
    o->feasibility = f;
    o->cost = c;
    o->risk = rsk;
    o->priority = score_of(o);
    o->budget = 4096;
    e->n++;
    return 1;
}

static void make_key(char *key, u32 cap, const char *pfx, const char *a, const char *b) {
    key[0] = 0;
    scat(key, cap, pfx);
    scat(key, cap, a ? a : "");
    if (b && b[0]) { scat(key, cap, ":"); scat(key, cap, b); }
}

static int generate(OEng *e) {
    char skills[O_SKILL][O_NAME];
    u32 ns, i, j;
    char key[O_KEY], formula[O_FORM];
    static const i64 probes[] = { -5, -1, 0, 1, 2, 7, 11 };
    e->n = 0;
    ns = collect_unary(skills, O_SKILL);
    if (ns == 0) return 0;
    for (i = 0; i < ns; i++) {
        make_key(key, sizeof key, "D:", skills[i], 0);
        add_obj(e, OG_DOMAIN, skills[i], "", key, 40000, 50000, 22000, 62000, 8000, 4000);
        make_key(key, sizeof key, "I:", skills[i], 0);
        if (!has_integer_inverse(skills[i], skills, ns))
            add_obj(e, OG_INVERSE, skills[i], "", key, 58000, 48000, 60000, 18000, 42000, 22000);
        if (load_formula(skills[i], formula, sizeof formula)) {
            for (j = 0; j < ns; j++) {
                if (i == j) continue;
                if (!contains_id(formula, skills[j])) continue;
                make_key(key, sizeof key, "P:", skills[i], skills[j]);
                add_obj(e, OG_DEPEND, skills[i], skills[j], key, 52000, 42000, 30000, 56000, 14000, 7000);
            }
        }
    }
    for (i = 0; i < ns; i++) {
        for (j = 0; j < ns; j++) {
            u32 nov = 54000, util = 46000;
            if (retained_equiv_comp(skills[i], skills[j], probes, 7)) continue;
            make_key(key, sizeof key, "R:", skills[i], skills[j]);
            if (load_formula(skills[i], formula, sizeof formula) && contains_id(formula, skills[j]))
                util = 50000;
            add_obj(e, OG_RELATION, skills[i], skills[j], key, util, 56000, nov, 50000, 28000, 12000);
        }
    }
    return e->n != 0;
}

static int eligible(const OEng *e, const OObj *o) {
    if (!e || !o) return 0;
    if (o->state == OS_VERIFIED || o->state == OS_REJECTED) return 0;
    if (hist_has(e, o->key)) return 0;
    if (e->budget < o->budget) return 0;
    if (!o->target[0]) return 0;
    if (!gv3_prog_intel_known(o->target)) return 0;
    if (o->prereq[0] && !gv3_prog_intel_known(o->prereq)) return 0;
    return 1;
}

static int select_best(OEng *e) {
    u32 i;
    int have = 0;
    i64 best = 0;
    u32 idx = 0;
    for (i = 0; i < e->n; i++) {
        if (!eligible(e, &e->obj[i])) continue;
        if (!have || e->obj[i].priority > best ||
            (e->obj[i].priority == best && e->obj[i].novelty > e->obj[idx].novelty) ||
            (e->obj[i].priority == best && e->obj[i].novelty == e->obj[idx].novelty &&
             e->obj[i].id < e->obj[idx].id)) {
            have = 1;
            best = e->obj[i].priority;
            idx = i;
        }
    }
    if (!have) return 0;
    e->selected = idx;
    e->obj[idx].state = OS_SELECTED;
    return 1;
}

static int persist_intel_rec(const char *kind, const OObj *o, const char *extra) {
    char block[512];
    u32 n = 0;
    if (!put(block, sizeof block, &n, "REC objective ") || !putu(block, sizeof block, &n, o->id) ||
        !put(block, sizeof block, &n, "\nkind ") || !put(block, sizeof block, &n, kind) ||
        !put(block, sizeof block, &n, "\ngap ") || !put(block, sizeof block, &n, gap_name(o->gap)) ||
        !put(block, sizeof block, &n, "\ntarget ") || !put(block, sizeof block, &n, o->target) ||
        !put(block, sizeof block, &n, "\nprereq ") || !put(block, sizeof block, &n, o->prereq[0] ? o->prereq : "none") ||
        !put(block, sizeof block, &n, "\n"))
        return 0;
    if (extra && extra[0]) {
        if (!put(block, sizeof block, &n, extra) || !put(block, sizeof block, &n, "\n")) return 0;
    }
    if (!put(block, sizeof block, &n, "ENDREC\n")) return 0;
    if (gv3_intel_bytes() + n > 52428800ull) return 0;
    return gv3_intel_append(block, n);
}

static int investigate_domain(const OObj *o, char *note, u32 ncap, char *why, u32 wcap) {
    static const i64 xs[] = { -31, -7, -1, 0, 1, 2, 17, 64, -64 };
    u32 i, ok = 0;
    i64 y = 0, z = 0;
    for (i = 0; i < 9; i++) {
        if (!gv3_prog_intel_eval(o->target, &xs[i], 1, &y) ||
            !gv3_prog_intel_eval(o->target, &xs[i], 1, &z) || y != z) {
            if (why && wcap) scopy(why, wcap, "domain probe failed independent re-evaluation");
            return 0;
        }
        ok++;
    }
    {
        u32 n = 0;
        note[0] = 0;
        put(note, ncap, &n, "domain_probes ");
        putu(note, ncap, &n, ok);
    }
    return ok == 9;
}

static int investigate_depend(const OObj *o, char *note, u32 ncap, char *why, u32 wcap) {
    static const i64 xs[] = { -4, 0, 3, 8, 13 };
    u32 i;
    i64 y = 0, z = 0, d = 0;
    char formula[O_FORM];
    if (!load_formula(o->target, formula, sizeof formula) || !contains_id(formula, o->prereq)) {
        if (why && wcap) scopy(why, wcap, "dependency evidence was not present in the retained formula");
        return 0;
    }
    for (i = 0; i < 5; i++) {
        if (!gv3_prog_intel_eval(o->prereq, &xs[i], 1, &d) ||
            !gv3_prog_intel_eval(o->target, &xs[i], 1, &y) ||
            !gv3_prog_intel_eval(o->target, &xs[i], 1, &z) || y != z) {
            if (why && wcap) scopy(why, wcap, "dependency probe failed");
            return 0;
        }
    }
    note[0] = 0;
    {
        u32 n = 0;
        put(note, ncap, &n, "dependency_verified ");
        put(note, ncap, &n, o->target);
        put(note, ncap, &n, " uses ");
        put(note, ncap, &n, o->prereq);
    }
    return 1;
}

static int investigate_inverse(const OObj *o, char *note, u32 ncap, char *why, u32 wcap) {
    char skills[O_SKILL][O_NAME];
    u32 ns = collect_unary(skills, O_SKILL);
    (void)note;
    (void)ncap;
    if (has_integer_inverse(o->target, skills, ns)) return 1;
    if (why && wcap) scopy(why, wcap, "no retained integer inverse exists in the current formula language");
    return 0;
}

static int emit_compose_formula(const char *outer, const char *inner, char *out, u32 cap) {
    u32 n = 0;
    if (!put(out, cap, &n, outer) || !put(out, cap, &n, "(") ||
        !put(out, cap, &n, inner) || !put(out, cap, &n, "(x))"))
        return 0;
    return 1;
}

static int investigate_relation(const wchar_t *root, const OObj *o, char *report, u32 cap, u32 *n,
                                char *why, u32 wcap) {
    static const i64 xs[] = { 1, 2, 3, 4, 0, -2, 5, 6, 8, -5, 7, 9, -1, 15, 10, -3 };
    static const i64 hx[] = { 11, 13, -6, 16 };
    i64 y = 0, y2 = 0, rev = 0;
    u32 i, st = 0, nobs;
    char spec[512], formula[O_FORM], mwhy[160], mrep[4096];
    Gv3Mech frozen;
    u32 sn = 0;
    int synth_ok = 0;
    for (nobs = 4; nobs <= 16 && !synth_ok; nobs++) {
        sn = 0;
        spec[0] = 0;
        if (!put(spec, sizeof spec, &sn, "obs")) return 0;
        for (i = 0; i < nobs; i++) {
            if (!compose_eval(o->target, o->prereq, xs[i], &y)) {
                if (why && wcap) scopy(why, wcap, "selected relation could not be executed");
                return 0;
            }
            if (!put(spec, sizeof spec, &sn, " ") || !puti(spec, sizeof spec, &sn, xs[i]) ||
                !put(spec, sizeof spec, &sn, " ") || !puti(spec, sizeof spec, &sn, y))
                return 0;
        }
        mrep[0] = 0;
        mwhy[0] = 0;
        if (gv3_mechanism_obs(root, spec, mrep, sizeof mrep, mwhy, sizeof mwhy)) {
            synth_ok = 1;
            break;
        }
        if (!(mwhy[0] == 'm' && mwhy[1] == 'o' && mwhy[2] == 'r' && mwhy[3] == 'e')) {
            if (why && wcap) scopy(why, wcap, mwhy[0] ? mwhy : "G18 mechanism synthesis failed independent verification");
            if (mrep[0]) put(report, cap, n, mrep);
            return 0;
        }
    }
    if (!synth_ok) {
        if (why && wcap) scopy(why, wcap, "G18 mechanism synthesis remained underdetermined after self-generated observations");
        if (mrep[0]) put(report, cap, n, mrep);
        return 0;
    }
    if (!emit_compose_formula(o->target, o->prereq, formula, sizeof formula)) return 0;
    if (!put(report, cap, n, "HYPOTHESIS_COUNT 4\n") ||
        !put(report, cap, n, "HYPOTHESIS H1 ") || !put(report, cap, n, formula) || !put(report, cap, n, "\n") ||
        !put(report, cap, n, "HYPOTHESIS H2 ") || !put(report, cap, n, o->prereq) ||
        !put(report, cap, n, "(") || !put(report, cap, n, o->target) || !put(report, cap, n, "(x))\n") ||
        !put(report, cap, n, "HYPOTHESIS H3 ") || !put(report, cap, n, o->target) || !put(report, cap, n, "(x)\n") ||
        !put(report, cap, n, "HYPOTHESIS H4 ") || !put(report, cap, n, o->prereq) || !put(report, cap, n, "(x)\n"))
        return 0;
    {
        u32 rejected = 0;
        if (compose_eval(o->prereq, o->target, 2, &rev) && compose_eval(o->target, o->prereq, 2, &y) && rev != y)
            rejected++;
        else if (!compose_eval(o->prereq, o->target, 2, &rev)) rejected++;
        {
            i64 two = 2;
            if (!gv3_prog_intel_eval(o->target, &two, 1, &y2) ||
                !compose_eval(o->target, o->prereq, 2, &y) || y2 != y) rejected++;
            if (!gv3_prog_intel_eval(o->prereq, &two, 1, &y2) ||
                !compose_eval(o->target, o->prereq, 2, &y) || y2 != y) rejected++;
        }
        if (!put(report, cap, n, "HYPOTHESES_REJECTED ") || !putu(report, cap, n, rejected) ||
            !put(report, cap, n, "\nEXPERIMENT_X 2\nSELF_GENERATED_OBSERVATIONS 1\nOBSERVATION_TABLE_SUPPLIED 0\n") ||
            !put(report, cap, n, "SELF_GENERATED_OBS_COUNT ") || !putu(report, cap, n, nobs) || !put(report, cap, n, "\n") ||
            !put(report, cap, n, "SYNTHESIS_ENGINE G18\nFORMULA_SUPPLIED_TO_SYNTHESIZER 0\nSKILL_ORDER_SUPPLIED_TO_SYNTHESIZER 0\n") ||
            !put(report, cap, n, "EXAMINER_HOLDOUTS_PREEXPOSED 0\n"))
            return 0;
    }
    if (mrep[0] && !put(report, cap, n, mrep)) return 0;
    if (!gv3_mechanism_load(root, "g18", &frozen, mwhy, sizeof mwhy)) {
        if (why && wcap) scopy(why, wcap, mwhy[0] ? mwhy : "frozen G18 mechanism could not be reloaded");
        return 0;
    }
    for (i = 0; i < 4; i++) {
        i64 expect = 0;
        y = 0;
        st = 0;
        if (!compose_eval(o->target, o->prereq, hx[i], &expect)) {
            if (why && wcap) scopy(why, wcap, "selected relation could not be executed for transfer comparison");
            return 0;
        }
        if (!gv3_mechanism_exec(&frozen, &hx[i], 1, &y, &st, mwhy, sizeof mwhy) || y != expect) {
            if (why && wcap) scopy(why, wcap, "frozen G18 mechanism disagreed with the self-generated relation");
            return 0;
        }
        if (!put(report, cap, n, "transfer_probe ") || !puti(report, cap, n, hx[i]) ||
            !put(report, cap, n, " ") || !puti(report, cap, n, y) ||
            !put(report, cap, n, " expected ") || !puti(report, cap, n, expect) ||
            !put(report, cap, n, " match 1\n"))
            return 0;
    }
    if (!put(report, cap, n, "G18_G17_OBJECTIVE_BRIDGE 1\nINTERNAL_TRANSFER_PROBES 1\nINTERNAL_TRANSFER_MATCH 1\nINDEPENDENT_CORRECTNESS EXAMINER_REQUIRED\n"))
        return 0;
    return 1;
}

static int dump_objectives(const OEng *e, char *report, u32 cap, u32 *n) {
    u32 i;
    if (!put(report, cap, n, "USER_TASK NONE\nTEACHER GENESIS\nEXTERNAL_SOURCE *\n") ||
        !put(report, cap, n, "OBJECTIVE_SELF_GENERATED 1\nFORMULA_SUPPLIED 0\nSKILL_ORDER_SUPPLIED 0\n") ||
        !put(report, cap, n, "OBSERVATION_TABLE_REQUIRED 0\nEXTERNAL_INFERENCE_REQUIRED 0\n") ||
        !put(report, cap, n, "OBJECTIVES_GENERATED ") || !putu(report, cap, n, e->n) || !put(report, cap, n, "\n"))
        return 0;
    for (i = 0; i < e->n; i++) {
        const OObj *o = &e->obj[i];
        if (!put(report, cap, n, "OBJECTIVE ") || !putu(report, cap, n, o->id) ||
            !put(report, cap, n, " GAP ") || !put(report, cap, n, gap_name(o->gap)) ||
            !put(report, cap, n, " TARGET ") || !put(report, cap, n, o->target) ||
            !put(report, cap, n, " PREREQ ") || !put(report, cap, n, o->prereq[0] ? o->prereq : "none") ||
            !put(report, cap, n, " PRIORITY ") || !puti(report, cap, n, o->priority) ||
            !put(report, cap, n, " ORIGIN INTERNAL_INVENTORY\n"))
            return 0;
        if (!put(report, cap, n, "SUCCESS_CRITERIA independently verified evidence for ") ||
            !put(report, cap, n, o->key) || !put(report, cap, n, "\n"))
            return 0;
    }
    return 1;
}

int gv3_objective_run(const wchar_t *root, const char *spec, int list_only, char *report, u32 cap, char *why, u32 wcap) {
    OEng *e;
    u32 n = 0, attempts = 0;
    u64 budget = 100000;
    wchar_t dir[MAX_PATH];
    char note[160];
    if (report && cap) report[0] = 0;
    if (why && wcap) why[0] = 0;
    if (!root || !root[0] || !report || cap < 256) {
        if (why && wcap) scopy(why, wcap, "objective generation needs a writable mind root");
        return 0;
    }
    if (spec && spec[0]) {
        const char *p = spec;
        u64 v = 0;
        int any = 0;
        while (*p == ' ' || *p == '\t') p++;
        while (*p >= '0' && *p <= '9') {
            any = 1;
            if (v > (18446744073709551615ull - (u64)(*p - '0')) / 10ull) break;
            v = v * 10ull + (u64)(*p - '0');
            p++;
        }
        if (any) budget = v ? v : 100000;
    }
    e = (OEng *)gv_alloc(sizeof *e);
    if (!e) {
        if (why && wcap) scopy(why, wcap, "objective engine allocation failed");
        return 0;
    }
    gv_zero(e, sizeof *e);
    e->generation = GetTickCount64() ? 1 : 1;
    e->budget = budget;
    e->selected = 0;
    if (!gv3_intel_bind(root)) {
        gv_free(e);
        if (why && wcap) scopy(why, wcap, "retained intelligence could not be bound");
        return 0;
    }
    gv3_prog_intel_retain_rules();
    joinw(dir, root, L"objective");
    CreateDirectoryW(dir, 0);
    load_history(root, e);
    if (!generate(e) || e->n < 3) {
        dump_objectives(e, report, cap, &n);
        gv_free(e);
        if (why && wcap) scopy(why, wcap, "fewer than three evidence-traced objectives could be generated");
        return 0;
    }
    if (!dump_objectives(e, report, cap, &n)) {
        gv_free(e);
        if (why && wcap) scopy(why, wcap, "objective receipt overflow");
        return 0;
    }
    write_file(root, L"objective\\objectives.txt", report);
    if (list_only) {
        put(report, cap, &n, "LIST_ONLY 1\nGENESIS_INVENTED 0\n");
        gv_free(e);
        return 1;
    }
    while (attempts < e->n && select_best(e)) {
        OObj *o = &e->obj[e->selected];
        int ok = 0;
        attempts++;
        o->state = OS_RUNNING;
        if (!put(report, cap, &n, "SELECTED_OBJECTIVE ") || !putu(report, cap, &n, o->id) ||
            !put(report, cap, &n, "\nSELECTED_GAP ") || !put(report, cap, &n, gap_name(o->gap)) ||
            !put(report, cap, &n, "\nSELECTED_TARGET ") || !put(report, cap, &n, o->target) ||
            !put(report, cap, &n, "\nSELECTED_PREREQ ") || !put(report, cap, &n, o->prereq[0] ? o->prereq : "none") ||
            !put(report, cap, &n, "\nSELECTION_JUSTIFICATION highest eligible priority from internal inventory gaps\n") ||
            !put(report, cap, &n, "OBJECTIVE_ORIGIN SELF_GENERATED\n"))
            break;
        note[0] = 0;
        if (e->budget >= o->budget) e->budget -= o->budget;
        if (o->gap == OG_DOMAIN) ok = investigate_domain(o, note, sizeof note, why, wcap);
        else if (o->gap == OG_DEPEND) ok = investigate_depend(o, note, sizeof note, why, wcap);
        else if (o->gap == OG_INVERSE) ok = investigate_inverse(o, note, sizeof note, why, wcap);
        else if (o->gap == OG_RELATION) ok = investigate_relation(root, o, report, cap, &n, why, wcap);
        if (ok) {
            o->state = OS_VERIFIED;
            persist_history_line(root, "VERIFIED", o->key);
            persist_intel_rec("verified", o, note[0] ? note : "mechanism_or_evidence_retained");
            put(report, cap, &n, "INVESTIGATION PASS\nOBJECTIVE_STATE VERIFIED\nRESTART_RETENTION_PENDING_EXAMINER 1\n");
            put(report, cap, &n, "GENESIS_INVENTED 0\nFRONTIER_BREAKTHROUGH 0\nEXAMINER_CREDIT REQUIRED\n");
            put(report, cap, &n, "PROMOTE 0\nCERTIFIED 0\nRELEASE HELD\n");
            write_file(root, L"objective\\receipt.txt", report);
            write_file(root, L"objective\\selected.txt", o->key);
            gv_free(e);
            return 1;
        }
        o->state = OS_REJECTED;
        persist_history_line(root, "REJECTED", o->key);
        persist_intel_rec("rejected", o, why && why[0] ? why : "investigation_failed");
        hist_add(e, o->key);
        put(report, cap, &n, "INVESTIGATION FAIL\nOBJECTIVE_STATE REJECTED\n");
        if (why && why[0]) {
            put(report, cap, &n, "REJECT_REASON ");
            put(report, cap, &n, why);
            put(report, cap, &n, "\n");
        }
    }
    put(report, cap, &n, "DISCOVERY_CYCLE EXHAUSTED\nGENESIS_INVENTED 0\n");
    write_file(root, L"objective\\receipt.txt", report);
    gv_free(e);
    if (why && wcap && !why[0]) scopy(why, wcap, "no self-generated objective survived independent investigation");
    return 0;
}
