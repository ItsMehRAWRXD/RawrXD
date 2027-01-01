/* Configurable inference controls. Freestanding C, no CRT, no OS imports. */
#include "gv3_ctrl.h"

#ifndef GV3_RT_HAS_MEM
#pragma function(memset, memcpy, memmove)

void *memset(void *d, int c, unsigned __int64 n)
{
    unsigned char *p = (unsigned char *)d;
    while (n--)
        *p++ = (unsigned char)c;
    return d;
}

void *memcpy(void *d, const void *s, unsigned __int64 n)
{
    unsigned char *dd = (unsigned char *)d;
    const unsigned char *ss = (const unsigned char *)s;
    while (n--)
        *dd++ = *ss++;
    return d;
}

void *memmove(void *d, const void *s, unsigned __int64 n)
{
    unsigned char *a = (unsigned char *)d;
    const unsigned char *b = (const unsigned char *)s;
    unsigned __int64 i;
    if (a == b || !n)
        return d;
    if (a < b) {
        for (i = 0; i < n; i++)
            a[i] = b[i];
    } else {
        for (i = n; i; i--)
            a[i - 1] = b[i - 1];
    }
    return d;
}
#endif

static gv3c_u32 slen(const char *s)
{
    gv3c_u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static int seq(const char *a, const char *b)
{
    gv3c_u32 i = 0;
    if (!a || !b)
        return 0;
    while (a[i] && b[i] && a[i] == b[i])
        i++;
    return a[i] == 0 && b[i] == 0;
}

static int starts_dashdash(const char *s)
{
    return s && s[0] == '-' && s[1] == '-';
}

static void zero_ctrl(Gv3Ctrl *c)
{
    unsigned char *p = (unsigned char *)c;
    unsigned int i;
    for (i = 0; i < (unsigned int)sizeof(*c); i++)
        p[i] = 0;
}

static int parse_u64(const char *s, gv3c_u64 *out)
{
    gv3c_u64 v = 0;
    gv3c_u32 i = 0;
    if (!s || !s[0])
        return 0;
    for (; s[i]; i++) {
        unsigned d;
        if (s[i] < '0' || s[i] > '9')
            return 0;
        d = (unsigned)(s[i] - '0');
        if (v > (~0ull - d) / 10ull)
            return 0;
        v = v * 10ull + d;
    }
    *out = v;
    return 1;
}

static int parse_u32_range(const char *s, gv3c_u32 lo, gv3c_u32 hi, gv3c_u32 *out)
{
    gv3c_u64 v;
    if (!parse_u64(s, &v) || v < lo || v > hi)
        return 0;
    *out = (gv3c_u32)v;
    return 1;
}

/* Parse decimal into milli-units. "1" -> 1000, "0.7" -> 700, "0.70" -> 700. */
static int parse_milli(const char *s, gv3c_u32 *out)
{
    gv3c_u64 whole = 0, frac = 0;
    gv3c_u32 i = 0, fdig = 0;
    int seen_dot = 0, seen = 0;
    if (!s || !s[0])
        return 0;
    if (s[0] == '+')
        i = 1;
    for (; s[i]; i++) {
        if (s[i] == '.') {
            if (seen_dot)
                return 0;
            seen_dot = 1;
            continue;
        }
        if (s[i] < '0' || s[i] > '9')
            return 0;
        seen = 1;
        if (!seen_dot) {
            if (whole > 100000ull)
                return 0;
            whole = whole * 10ull + (gv3c_u64)(s[i] - '0');
        } else if (fdig < 3) {
            frac = frac * 10ull + (gv3c_u64)(s[i] - '0');
            fdig++;
        }
    }
    if (!seen)
        return 0;
    while (fdig < 3) {
        frac *= 10ull;
        fdig++;
    }
    if (whole > 100ull)
        return 0;
    *out = (gv3c_u32)(whole * 1000ull + frac);
    return 1;
}

/* Existing source THINK_MODE ceilings, plus proposed named profiles.
   flash=1/8 low=2/16 standard/medium=3/24 deep/high=4/48 extreme=5/56
   frontier/ultra=6/64. Adaptive uses frontier as the ceiling. */
static void profile_caps(gv3c_u32 id, gv3c_u32 *hops, gv3c_u32 *steps, gv3c_u32 *alts, gv3c_u32 *ver)
{
    static const gv3c_u32 H[] = { 1, 3, 4, 6, 6 };
    static const gv3c_u32 S[] = { 8, 24, 48, 64, 64 };
    static const gv3c_u32 A[] = { 1, 3, 4, 8, 8 };
    static const gv3c_u32 V[] = { 0, 1, 2, 3, 3 };
    if (id > 4)
        id = 4;
    *hops = H[id];
    *steps = S[id];
    *alts = A[id];
    *ver = V[id];
}

void gv3_ctrl_defaults(Gv3Ctrl *c)
{
    if (!c)
        return;
    zero_ctrl(c);
    c->reasoning = GV3C_REASON_FLASH;
    c->adaptive = 0;
    profile_caps(GV3C_REASON_FLASH, &c->max_hops, &c->max_steps, &c->max_alts, &c->max_verify);
    c->max_context = 8192;
    c->max_output = 512;
    c->retrieval_k = 4;
    c->temperature_milli = 0;
    c->top_k = 0;
    c->top_p_milli = 1000;
    c->seed = 1;
    c->verify = 0;
}

const char *gv3_ctrl_reason_name(gv3c_u32 id)
{
    static const char *const n[] = { "flash", "standard", "deep", "frontier", "adaptive" };
    return n[id > 4 ? 4 : id];
}

int gv3_ctrl_apply_reason(Gv3Ctrl *c, const char *name, const char **err)
{
    gv3c_u32 id;
    gv3c_u32 hops, steps, alts, ver;
    if (!c || !name || !name[0]) {
        if (err) *err = "reasoning needs flash, standard, deep, frontier or adaptive";
        return GV3C_ARGS;
    }
    if (seq(name, "flash"))
        id = GV3C_REASON_FLASH;
    else if (seq(name, "standard") || seq(name, "medium"))
        id = GV3C_REASON_STANDARD;
    else if (seq(name, "deep") || seq(name, "high"))
        id = GV3C_REASON_DEEP;
    else if (seq(name, "frontier") || seq(name, "ultra") || seq(name, "max"))
        id = GV3C_REASON_FRONTIER;
    else if (seq(name, "adaptive"))
        id = GV3C_REASON_ADAPTIVE;
    else if (seq(name, "low")) {
        c->reasoning = GV3C_REASON_FLASH;
        c->adaptive = 0;
        c->reasoning_set = 1;
        if (!c->hops_set) c->max_hops = 2;
        if (!c->steps_set) c->max_steps = 16;
        c->max_alts = 2;
        c->max_verify = 1;
        return GV3C_OK;
    } else if (seq(name, "extreme")) {
        c->reasoning = GV3C_REASON_FRONTIER;
        c->adaptive = 0;
        c->reasoning_set = 1;
        if (!c->hops_set) c->max_hops = 5;
        if (!c->steps_set) c->max_steps = 56;
        c->max_alts = 6;
        c->max_verify = 3;
        return GV3C_OK;
    } else {
        if (err) *err = "unknown reasoning profile";
        return GV3C_ARGS;
    }
    profile_caps(id, &hops, &steps, &alts, &ver);
    c->reasoning = id;
    c->adaptive = (id == GV3C_REASON_ADAPTIVE) ? 1u : 0u;
    c->reasoning_set = 1;
    if (!c->hops_set)
        c->max_hops = hops;
    if (!c->steps_set)
        c->max_steps = steps;
    c->max_alts = alts;
    c->max_verify = ver;
    if (c->verify && c->max_verify == 0)
        c->max_verify = 1;
    return GV3C_OK;
}

static int need_value(int argc, char **argv, int i, const char **err, const char *flag)
{
    if (i + 1 >= argc || !argv[i + 1] || starts_dashdash(argv[i + 1])) {
        if (err) *err = flag;
        return 0;
    }
    return 1;
}

int gv3_ctrl_parse_argv(int argc, char **argv, Gv3Ctrl *c, const char **err)
{
    int i;
    if (err)
        *err = 0;
    if (!c || argc < 1 || !argv) {
        if (err) *err = "missing argv";
        return GV3C_ARGS;
    }
    gv3_ctrl_defaults(c);
    for (i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!a) {
            if (err) *err = "null argument";
            return GV3C_ARGS;
        }
        if (seq(a, "--help") || seq(a, "-h"))
            continue;
        if (seq(a, "--verify")) {
            c->verify = 1;
            c->verify_set = 1;
            if (c->max_verify == 0)
                c->max_verify = 1;
            continue;
        }
        if (seq(a, "--reasoning")) {
            if (!need_value(argc, argv, i, err, "--reasoning needs a profile"))
                return GV3C_ARGS;
            if (gv3_ctrl_apply_reason(c, argv[++i], err) != GV3C_OK)
                return GV3C_ARGS;
            continue;
        }
        if (seq(a, "--max-hops")) {
            gv3c_u32 v;
            if (!need_value(argc, argv, i, err, "--max-hops needs a value") ||
                !parse_u32_range(argv[i + 1], 1, GV3C_HOP_MAX, &v)) {
                if (err) *err = "--max-hops must be 1..16";
                return GV3C_ARGS;
            }
            c->max_hops = v;
            c->hops_set = 1;
            i++;
            continue;
        }
        if (seq(a, "--max-steps")) {
            gv3c_u32 v;
            if (!need_value(argc, argv, i, err, "--max-steps needs a value") ||
                !parse_u32_range(argv[i + 1], 1, GV3C_STEP_MAX, &v)) {
                if (err) *err = "--max-steps must be 1..256";
                return GV3C_ARGS;
            }
            c->max_steps = v;
            c->steps_set = 1;
            i++;
            continue;
        }
        if (seq(a, "--max-context")) {
            gv3c_u32 v;
            if (!need_value(argc, argv, i, err, "--max-context needs a value") ||
                !parse_u32_range(argv[i + 1], 1, GV3C_CTX_MAX, &v)) {
                if (err) *err = "--max-context must be 1..65536";
                return GV3C_ARGS;
            }
            c->max_context = v;
            c->context_set = 1;
            i++;
            continue;
        }
        if (seq(a, "--max-output")) {
            gv3c_u32 v;
            if (!need_value(argc, argv, i, err, "--max-output needs a value") ||
                !parse_u32_range(argv[i + 1], 1, GV3C_OUT_MAX, &v)) {
                if (err) *err = "--max-output must be 1..4096";
                return GV3C_ARGS;
            }
            c->max_output = v;
            c->output_set = 1;
            i++;
            continue;
        }
        if (seq(a, "--retrieval-k")) {
            gv3c_u32 v;
            if (!need_value(argc, argv, i, err, "--retrieval-k needs a value") ||
                !parse_u32_range(argv[i + 1], 1, GV3C_K_MAX, &v)) {
                if (err) *err = "--retrieval-k must be 1..64";
                return GV3C_ARGS;
            }
            c->retrieval_k = v;
            c->k_set = 1;
            i++;
            continue;
        }
        if (seq(a, "--temperature")) {
            gv3c_u32 v;
            if (!need_value(argc, argv, i, err, "--temperature needs a value") ||
                !parse_milli(argv[i + 1], &v) || v > 100000u) {
                if (err) *err = "--temperature must be 0..100";
                return GV3C_ARGS;
            }
            c->temperature_milli = v;
            c->temp_set = 1;
            i++;
            continue;
        }
        if (seq(a, "--top-k")) {
            gv3c_u32 v;
            if (!need_value(argc, argv, i, err, "--top-k needs a value") ||
                !parse_u32_range(argv[i + 1], 1, GV3C_CAND_MAX, &v)) {
                if (err) *err = "--top-k must be 1..64";
                return GV3C_ARGS;
            }
            c->top_k = v;
            c->topk_set = 1;
            i++;
            continue;
        }
        if (seq(a, "--top-p")) {
            gv3c_u32 v;
            if (!need_value(argc, argv, i, err, "--top-p needs a value") ||
                !parse_milli(argv[i + 1], &v) || v == 0 || v > 1000u) {
                if (err) *err = "--top-p must be in (0,1]";
                return GV3C_ARGS;
            }
            c->top_p_milli = v;
            c->topp_set = 1;
            i++;
            continue;
        }
        if (seq(a, "--seed")) {
            gv3c_u64 v;
            if (!need_value(argc, argv, i, err, "--seed needs a value") ||
                !parse_u64(argv[++i], &v)) {
                if (err) *err = "--seed must be an unsigned integer";
                return GV3C_ARGS;
            }
            c->seed = v;
            c->seed_set = 1;
            continue;
        }
        if (starts_dashdash(a)) {
            if (err) *err = "unknown control flag";
            return GV3C_ARGS;
        }
        /* Non-flag tokens are ignored by the control parser so a host may
           supply its own workload words after stripping them. A leftover
           unknown --flag is never ignored. */
    }
    if (c->max_hops < 1 || c->max_steps < 1 || c->max_context < 1 ||
        c->max_output < 1 || c->retrieval_k < 1) {
        if (err) *err = "budget resolved to zero";
        return GV3C_ARGS;
    }
    return GV3C_OK;
}

void gv3_ctrl_rng_seed(Gv3CtrlRng *r, gv3c_u64 seed)
{
    if (!r)
        return;
    r->state = seed ? seed : 0xA341316C9E3779B9ull;
}

gv3c_u64 gv3_ctrl_rng_next(Gv3CtrlRng *r)
{
    gv3c_u64 x;
    if (!r)
        return 0;
    x = r->state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    r->state = x;
    return x * 0x2545F4914F6CDD1Dull;
}

int gv3_ctrl_eval_mul(const Gv3Ctrl *c, gv3c_i64 a, gv3c_i64 b, gv3c_i64 *out)
{
    (void)c;
    if (!out)
        return GV3C_ARGS;
    *out = a * b;
    return GV3C_OK;
}

int gv3_ctrl_eval_add(const Gv3Ctrl *c, gv3c_i64 a, gv3c_i64 b, gv3c_i64 *out)
{
    (void)c;
    if (!out)
        return GV3C_ARGS;
    *out = a + b;
    return GV3C_OK;
}

/* Integer exp weights: weight ~= 2^(12 - delta/temp_scale), clamped. */
static gv3c_u32 score_weight(gv3c_i32 score, gv3c_i32 best, gv3c_u32 temp_milli)
{
    gv3c_u32 delta, scaled, shift;
    if (temp_milli == 0)
        return score == best ? 1u : 0u;
    if (score >= best)
        return 4096u;
    delta = (gv3c_u32)(best - score);
    scaled = (delta * 1000u) / (temp_milli ? temp_milli : 1u);
    shift = scaled / 64u;
    if (shift >= 12u)
        return 1u;
    return 4096u >> shift;
}

int gv3_ctrl_select(const Gv3Ctrl *c, const Gv3CtrlCand *cands, gv3c_u32 n, gv3c_u32 *picked)
{
    Gv3CtrlCand tmp[GV3C_CAND_MAX];
    gv3c_u32 w[GV3C_CAND_MAX];
    gv3c_u32 i, j, keep, nucleus, total, acc, draw;
    gv3c_i32 best;
    Gv3CtrlRng rng;
    if (!c || !cands || !picked || n == 0 || n > GV3C_CAND_MAX)
        return GV3C_ARGS;
    for (i = 0; i < n; i++)
        tmp[i] = cands[i];
    for (i = 1; i < n; i++) {
        Gv3CtrlCand key = tmp[i];
        j = i;
        while (j > 0 && (tmp[j - 1].score < key.score ||
               (tmp[j - 1].score == key.score && tmp[j - 1].id > key.id))) {
            tmp[j] = tmp[j - 1];
            j--;
        }
        tmp[j] = key;
    }
    best = tmp[0].score;
    keep = n;
    if (c->top_k && c->top_k < keep)
        keep = c->top_k;
    /* Greedy path: temperature 0. Seed and top-p do not change the winner. */
    if (c->temperature_milli == 0) {
        *picked = 0;
        /* Map sorted winner back to original index by id. */
        for (i = 0; i < n; i++) {
            if (cands[i].id == tmp[0].id && cands[i].score == tmp[0].score) {
                *picked = i;
                break;
            }
        }
        return GV3C_OK;
    }
    total = 0;
    for (i = 0; i < keep; i++) {
        w[i] = score_weight(tmp[i].score, best, c->temperature_milli);
        total += w[i];
    }
    if (!total)
        return GV3C_FAIL;
    nucleus = keep;
    if (c->top_p_milli < 1000u) {
        gv3c_u32 mass = 0;
        gv3c_u32 need = (total * c->top_p_milli + 999u) / 1000u;
        if (!need)
            need = 1;
        for (i = 0; i < keep; i++) {
            mass += w[i];
            if (mass >= need) {
                nucleus = i + 1;
                break;
            }
        }
    }
    total = 0;
    for (i = 0; i < nucleus; i++)
        total += w[i];
    if (!total)
        return GV3C_FAIL;
    gv3_ctrl_rng_seed(&rng, c->seed);
    draw = (gv3c_u32)(gv3_ctrl_rng_next(&rng) % total);
    acc = 0;
    j = 0;
    for (i = 0; i < nucleus; i++) {
        acc += w[i];
        if (draw < acc) {
            j = i;
            break;
        }
    }
    if (c->verify) {
        int ok = 0;
        for (i = 0; i < nucleus; i++) {
            if (tmp[i].id == tmp[j].id)
                ok = 1;
        }
        if (!ok)
            return GV3C_FAIL;
    }
    for (i = 0; i < n; i++) {
        if (cands[i].id == tmp[j].id && cands[i].score == tmp[j].score) {
            *picked = i;
            return GV3C_OK;
        }
    }
    return GV3C_FAIL;
}

void gv3_ctrl_adaptive_alloc(const Gv3Ctrl *c, gv3c_u32 fact_count, gv3c_u32 text_len,
    gv3c_u32 *alloc_hops, gv3c_u32 *alloc_steps)
{
    gv3c_u32 need = 1, steps;
    if (!c) {
        if (alloc_hops) *alloc_hops = 1;
        if (alloc_steps) *alloc_steps = 1;
        return;
    }
    if (fact_count > 8 || text_len > 40)
        need = 2;
    if (fact_count > 48 || text_len > 120)
        need = 3;
    if (fact_count > 96 || text_len > 240)
        need = 4;
    if (fact_count > 160 || text_len > 400)
        need = 5;
    if (need > 6)
        need = 6;
    if (!c->adaptive) {
        need = c->max_hops;
        steps = c->max_steps;
    } else {
        if (need > c->max_hops)
            need = c->max_hops;
        if (!need)
            need = 1;
        steps = need + (c->max_alts ? c->max_alts : 1) + c->max_verify;
        if (steps > c->max_steps)
            steps = c->max_steps;
        if (!steps)
            steps = 1;
    }
    if (alloc_hops)
        *alloc_hops = need;
    if (alloc_steps)
        *alloc_steps = steps;
}

int gv3_ctrl_walk(const Gv3Ctrl *c, gv3c_u32 n_nodes, const gv3c_u32 *off, const gv3c_u32 *edge,
    gv3c_u32 start, gv3c_u32 goal, Gv3CtrlWalk *out)
{
    gv3c_u32 qn[GV3C_NODE_MAX];
    gv3c_u32 qd[GV3C_NODE_MAX];
    unsigned char seen[GV3C_NODE_MAX];
    gv3c_u32 qh = 0, qt = 0, hops_cap, steps_cap, i;
    gv3c_u32 alloc_h = 1, alloc_s = 1;
    if (!c || !out || !off || !edge || n_nodes == 0 || n_nodes > GV3C_NODE_MAX)
        return GV3C_ARGS;
    if (start >= n_nodes || goal >= n_nodes)
        return GV3C_ARGS;
    out->found = 0;
    out->hops_used = 0;
    out->steps_used = 0;
    out->ceiling_hops = c->max_hops;
    out->ceiling_steps = c->max_steps;
    out->exhausted = 0;
    out->nodes_visited = 0;
    gv3_ctrl_adaptive_alloc(c, n_nodes, 0, &alloc_h, &alloc_s);
    hops_cap = alloc_h;
    steps_cap = alloc_s;
    out->alloc_hops = hops_cap;
    out->alloc_steps = steps_cap;

again:
    for (i = 0; i < n_nodes; i++)
        seen[i] = 0;
    qh = qt = 0;
    qn[qt] = start;
    qd[qt] = 0;
    qt++;
    seen[start] = 1;
    out->found = 0;
    out->steps_used = 0;
    out->hops_used = 0;
    out->nodes_visited = 0;
    out->exhausted = 0;
    if (start == goal) {
        out->found = 1;
        out->nodes_visited = 1;
        return GV3C_OK;
    }
    while (qh < qt) {
        gv3c_u32 node = qn[qh];
        gv3c_u32 depth = qd[qh];
        gv3c_u32 e0, e1, e;
        qh++;
        if (out->steps_used >= steps_cap) {
            out->exhausted = 1;
            break;
        }
        out->steps_used++;
        out->nodes_visited++;
        if (depth > out->hops_used)
            out->hops_used = depth;
        if (depth >= hops_cap)
            continue;
        e0 = off[node];
        e1 = off[node + 1];
        for (e = e0; e < e1; e++) {
            gv3c_u32 nxt = edge[e];
            if (nxt >= n_nodes || seen[nxt])
                continue;
            if (qt >= GV3C_NODE_MAX)
                break;
            seen[nxt] = 1;
            qn[qt] = nxt;
            qd[qt] = depth + 1;
            qt++;
            if (depth + 1 > out->hops_used)
                out->hops_used = depth + 1;
            if (nxt == goal) {
                out->found = 1;
                out->hops_used = depth + 1;
                return GV3C_OK;
            }
        }
    }
    if (c->adaptive && !out->found && hops_cap < c->max_hops) {
        hops_cap++;
        if (steps_cap < c->max_steps)
            steps_cap++;
        out->alloc_hops = hops_cap;
        out->alloc_steps = steps_cap;
        goto again;
    }
    if (!out->found)
        out->exhausted = 1;
    return GV3C_OK;
}

gv3c_u32 gv3_ctrl_clip_context(const Gv3Ctrl *c, gv3c_u32 nbytes)
{
    if (!c)
        return 0;
    return nbytes < c->max_context ? nbytes : c->max_context;
}

gv3c_u32 gv3_ctrl_clip_output(const Gv3Ctrl *c, gv3c_u32 ntok)
{
    if (!c)
        return 0;
    return ntok < c->max_output ? ntok : c->max_output;
}

gv3c_u32 gv3_ctrl_clip_k(const Gv3Ctrl *c, gv3c_u32 available)
{
    if (!c)
        return 0;
    return available < c->retrieval_k ? available : c->retrieval_k;
}

gv3c_u32 gv3_ctrl_retrieve(const Gv3Ctrl *c, const gv3c_i32 *scores, gv3c_u32 n,
    gv3c_u32 *hits, gv3c_u32 cap)
{
    gv3c_u32 idx[GV3C_K_MAX > 64 ? 64 : 64];
    gv3c_u32 i, j, take, m;
    if (!c || !scores || !hits || !n || !cap)
        return 0;
    m = n > 64 ? 64 : n;
    for (i = 0; i < m; i++)
        idx[i] = i;
    for (i = 1; i < m; i++) {
        gv3c_u32 key = idx[i];
        j = i;
        while (j > 0 && (scores[idx[j - 1]] < scores[key] ||
               (scores[idx[j - 1]] == scores[key] && idx[j - 1] > key))) {
            idx[j] = idx[j - 1];
            j--;
        }
        idx[j] = key;
    }
    take = gv3_ctrl_clip_k(c, m);
    if (take > cap)
        take = cap;
    for (i = 0; i < take; i++)
        hits[i] = idx[i];
    return take;
}

gv3c_u32 gv3_ctrl_generate(const Gv3Ctrl *c, const Gv3CtrlCand *vocab, gv3c_u32 vocab_n,
    gv3c_u32 *tokens, gv3c_u32 cap)
{
    gv3c_u32 i, n, picked, steps = 0;
    Gv3Ctrl local;
    if (!c || !vocab || !tokens || !vocab_n || !cap)
        return 0;
    local = *c;
    n = gv3_ctrl_clip_output(c, cap);
    for (i = 0; i < n; i++) {
        if (steps >= c->max_steps)
            break;
        steps++;
        if (gv3_ctrl_select(&local, vocab, vocab_n, &picked) != GV3C_OK)
            break;
        tokens[i] = (gv3c_u32)vocab[picked].id;
        /* Advance the seed so later tokens are not a stuck sample of token 0. */
        {
            Gv3CtrlRng step_rng;
            gv3_ctrl_rng_seed(&step_rng, local.seed);
            local.seed = gv3_ctrl_rng_next(&step_rng);
            if (!local.seed)
                local.seed = 1;
        }
    }
    return i;
}

gv3c_u32 gv3_ctrl_copy_clip(const Gv3Ctrl *c, const char *src, gv3c_u32 src_n,
    char *dst, gv3c_u32 dst_cap)
{
    gv3c_u32 n, i;
    if (!c || !src || !dst || !dst_cap)
        return 0;
    n = gv3_ctrl_clip_context(c, src_n);
    if (n >= dst_cap)
        n = dst_cap - 1;
    for (i = 0; i < n; i++)
        dst[i] = src[i];
    dst[n] = 0;
    return n;
}
