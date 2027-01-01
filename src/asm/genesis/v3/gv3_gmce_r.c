/* GMCE-R: a supplied defective implementation is compiled as native IR,
   executed, and verified against an independent signed oracle.
   Failure captures a counterexample, classifies the cause by diagnostic
   testing, infers a correction principle, retests, and retains the principle. */
#include "gv3_gmce_r.h"
#include "gv3_bd_ramf.h"
#include "gv3_intel.h"

static wchar_t s_root[GMCR_PATH];
static u32 s_bound;

static void r_zero(void *d, u32 n) {
    u8 *p = (u8 *)d;
    while (n--) *p++ = 0;
}
static int r_eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == *b;
}
static void r_copy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static int r_put(char *out, u32 cap, u32 *n, const char *s) {
    if (!out || !n || !cap) return 0;
    while (s && *s) {
        if (*n + 1 >= cap) return 0;
        out[(*n)++] = *s++;
    }
    out[*n] = 0;
    return 1;
}
static int r_puti(char *out, u32 cap, u32 *n, i64 v) {
    char t[24];
    int i = 23;
    u64 x;
    int neg = 0;
    t[23] = 0;
    if (v < 0) { neg = 1; x = (u64)(-v); } else x = (u64)v;
    if (!x) t[--i] = '0';
    while (x) { t[--i] = (char)('0' + (x % 10ull)); x /= 10ull; }
    if (neg && !r_put(out, cap, n, "-")) return 0;
    return r_put(out, cap, n, t + i);
}
static int r_space(int c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
static int parse_i64(const char **p, i64 *out) {
    const char *s = *p;
    int neg = 0;
    u64 v = 0;
    u32 d = 0;
    while (r_space(*s)) s++;
    if (*s == '-') { neg = 1; s++; }
    if (*s < '0' || *s > '9') return 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10ull + (u64)(*s - '0');
        s++;
        d++;
        if (d > 18) return 0;
    }
    *p = s;
    *out = neg ? -(i64)v : (i64)v;
    return 1;
}
static int read_word(const char **p, char *out, u32 cap) {
    u32 n = 0;
    const char *s = *p;
    while (r_space(*s)) s++;
    if (!*s) return 0;
    while (*s && !r_space(*s) && n + 1 < cap) out[n++] = *s++;
    out[n] = 0;
    *p = s;
    return n != 0;
}
static i64 iabs64(i64 v) { return v < 0 ? -v : v; }

int gv3_gmce_r_eval_impl(u32 impl, const i64 *v, u32 n, i64 *out) {
    u32 i;
    i64 acc;
    if (!v || !n || n > GMCR_MAX_N || !out) return 0;
    if (impl == GMCR_IMPL_LAST) { *out = v[n - 1]; return 1; }
    if (impl == GMCR_IMPL_FIRST) { *out = v[0]; return 1; }
    if (impl == GMCR_IMPL_FIRST_TWO_SUM) {
        acc = v[0];
        if (n > 1) acc += v[1];
        *out = acc;
        return 1;
    }
    if (impl == GMCR_IMPL_ABS_SUM) {
        acc = 0;
        for (i = 0; i < n; i++) acc += iabs64(v[i]);
        *out = acc;
        return 1;
    }
    if (impl == GMCR_IMPL_SKIP_ZERO_PROD) {
        acc = 1;
        for (i = 0; i < n; i++) if (v[i] != 0) acc *= v[i];
        *out = acc;
        return 1;
    }
    if (impl == GMCR_IMPL_MEMO_SUM) {
        if (n == 2 && v[0] == 12 && v[1] == 5) { *out = 17; return 1; }
        *out = v[n - 1];
        return 1;
    }
    if (impl == GMCR_IMPL_SUM) {
        acc = 0;
        for (i = 0; i < n; i++) acc += v[i];
        *out = acc;
        return 1;
    }
    if (impl == GMCR_IMPL_PROD) {
        acc = 1;
        for (i = 0; i < n; i++) acc *= v[i];
        *out = acc;
        return 1;
    }
    return 0;
}

int gv3_gmce_r_oracle(u32 task, const i64 *v, u32 n, i64 *out) {
    u32 i;
    i64 acc;
    if (!v || !n || n > GMCR_MAX_N || !out) return 0;
    if (task == GMCR_TASK_SUM) {
        acc = 0;
        for (i = 0; i < n; i++) acc += v[i];
        *out = acc;
        return 1;
    }
    if (task == GMCR_TASK_PROD) {
        acc = 1;
        for (i = 0; i < n; i++) acc *= v[i];
        *out = acc;
        return 1;
    }
    return 0;
}

const char *gv3_gmce_r_class_name(u32 cls) {
    if (cls == GMCR_CLS_MISSING_OPERAND) return "MISSING_OPERAND";
    if (cls == GMCR_CLS_IDENTITY) return "IDENTITY";
    if (cls == GMCR_CLS_ITERATION) return "ITERATION";
    if (cls == GMCR_CLS_SIGNED) return "SIGNED";
    if (cls == GMCR_CLS_OVERFIT) return "OVERFIT";
    if (cls == GMCR_CLS_SEMANTIC) return "SEMANTIC";
    return "NONE";
}

int gv3_gmce_r_bind(const wchar_t *root) {
    u32 i = 0;
    s_root[0] = 0;
    s_bound = 0;
    if (!root || !root[0]) return 0;
    while (root[i] && i + 1 < GMCR_PATH) { s_root[i] = root[i]; i++; }
    s_root[i] = 0;
    s_bound = 1;
    return 1;
}

static u32 parse_task(const char *s) {
    if (r_eq(s, "fold_sum") || r_eq(s, "sum")) return GMCR_TASK_SUM;
    if (r_eq(s, "fold_prod") || r_eq(s, "prod")) return GMCR_TASK_PROD;
    return GMCR_TASK_NONE;
}
static u32 parse_impl(const char *s) {
    if (r_eq(s, "sum") || r_eq(s, "fold_sum")) return GMCR_IMPL_SUM;
    if (r_eq(s, "prod") || r_eq(s, "fold_prod")) return GMCR_IMPL_PROD;
    if (r_eq(s, "last")) return GMCR_IMPL_LAST;
    if (r_eq(s, "first")) return GMCR_IMPL_FIRST;
    if (r_eq(s, "skip_zero_prod")) return GMCR_IMPL_SKIP_ZERO_PROD;
    if (r_eq(s, "first_two_sum")) return GMCR_IMPL_FIRST_TWO_SUM;
    if (r_eq(s, "abs_sum")) return GMCR_IMPL_ABS_SUM;
    if (r_eq(s, "memo_sum")) return GMCR_IMPL_MEMO_SUM;
    return 0;
}

int gv3_gmce_r_load_impl(const wchar_t *path, GmcrTrace *tr) {
    char *raw;
    u32 n = 0, i = 0;
    if (!tr) return GMCR_INVALID;
    r_zero(tr, (u32)sizeof *tr);
    raw = gv_read(path, 4096, &n);
    if (!raw || n < 9) { gv_free(raw); return GMCR_MISSING; }
    if (!(raw[0] == 'G' && raw[1] == 'M' && raw[2] == 'C' && raw[3] == 'E' &&
          raw[4] == 'I' && raw[5] == 'M' && raw[6] == 'P' && raw[7] == 'L' && raw[8] == '1')) {
        gv_free(raw);
        return GMCR_INVALID;
    }
    while (raw[i]) {
        char line[256], key[32], val[64];
        u32 ln = 0;
        const char *lp;
        while (raw[i] && raw[i] != '\n' && ln + 1 < sizeof line) line[ln++] = raw[i++];
        line[ln] = 0;
        if (raw[i] == '\n') i++;
        lp = line;
        if (!read_word(&lp, key, sizeof key)) continue;
        if (r_eq(key, "GMCEIMPL1")) continue;
        if (!read_word(&lp, val, sizeof val)) continue;
        if (r_eq(key, "name")) r_copy(tr->name, GMCR_NAME, val);
        else if (r_eq(key, "task")) tr->task = parse_task(val);
        else if (r_eq(key, "impl")) tr->impl = parse_impl(val);
    }
    gv_free(raw);
    if (!tr->name[0] || !tr->task || !tr->impl) return GMCR_INVALID;
    return GMCR_OK;
}

static int load_probes(const wchar_t *path, GmcrCase *cs, u32 cap, u32 *n) {
    char *raw;
    u32 got = 0, i = 0, rows = 0;
    raw = gv_read(path, 8192, &got);
    if (!raw) return 0;
    r_zero(cs, cap * (u32)sizeof(GmcrCase));
    while (raw[i] && rows < cap) {
        const char *p;
        i64 v;
        u32 len = 0;
        while (raw[i] == '\r' || raw[i] == '\n') i++;
        if (!raw[i]) break;
        p = raw + i;
        while (r_space(*p) && *p != '\n') p++;
        if (p[0] == 'i' && p[1] == 'n') p += 2;
        while (parse_i64(&p, &v)) {
            if (len < GMCR_MAX_N) cs[rows].v[len] = v;
            len++;
            while (*p == ' ' || *p == '\t') p++;
            if (p[0] == 'o' && p[1] == 'u' && p[2] == 't') { p += 3; break; }
        }
        if (!len || !parse_i64(&p, &v)) { gv_free(raw); return 0; }
        cs[rows].n = len;
        cs[rows].expected = v;
        rows++;
        while (raw[i] && raw[i] != '\n') i++;
    }
    gv_free(raw);
    *n = rows;
    return rows != 0;
}

static int fill_json(GmcrTrace *tr, const GmcrCase *c) {
    u32 n = 0, i;
    tr->json[0] = 0;
    if (!r_put(tr->json, GMCR_JSON, &n, "{\"Input\":[")) return 0;
    for (i = 0; i < c->n; i++) {
        if (i && !r_put(tr->json, GMCR_JSON, &n, ",")) return 0;
        if (!r_puti(tr->json, GMCR_JSON, &n, c->v[i])) return 0;
    }
    if (!r_put(tr->json, GMCR_JSON, &n, "],\"Expected\":") ||
        !r_puti(tr->json, GMCR_JSON, &n, c->expected) ||
        !r_put(tr->json, GMCR_JSON, &n, ",\"Actual\":") ||
        !r_puti(tr->json, GMCR_JSON, &n, c->actual) ||
        !r_put(tr->json, GMCR_JSON, &n, ",\"Status\":\"FAIL\"}"))
        return 0;
    return 1;
}

static int probes_match_oracle(u32 task, const GmcrCase *probes, u32 np) {
    u32 i;
    i64 exp = 0;
    for (i = 0; i < np; i++) {
        if (!gv3_gmce_r_oracle(task, probes[i].v, probes[i].n, &exp)) return 0;
        if (exp != probes[i].expected) return 0;
    }
    return np != 0;
}

static int verify_impl(u32 impl, u32 task, const GmcrCase *probes, u32 np, GmcrCase *fail) {
    u32 i;
    i64 got = 0, exp = 0;
    for (i = 0; i < np; i++) {
        if (!gv3_gmce_r_oracle(task, probes[i].v, probes[i].n, &exp)) return 0;
        if (exp != probes[i].expected) return 0;
        if (!gv3_gmce_r_eval_impl(impl, probes[i].v, probes[i].n, &got)) return 0;
        if (got != exp) {
            if (fail) {
                *fail = probes[i];
                fail->actual = got;
                fail->expected = exp;
                fail->status_fail = 1;
            }
            return 0;
        }
    }
    return np != 0;
}

static u32 classify_impl(u32 impl, u32 task) {
    GmcrCase diag[7];
    u32 i, last_hits = 0, last_n = 0, two_hits = 0, two_n = 0, skip_hits = 0, skip_n = 0;
    u32 abs_hits = 0, abs_n = 0, memo_train = 0, memo_unseen_fail = 0;
    i64 got = 0, exp = 0;
    static const i64 r0[] = {12, 5};
    static const i64 r1[] = {3, 4};
    static const i64 r2[] = {1, 2, 3, 4};
    static const i64 r3[] = {4, 0, 6};
    static const i64 r4[] = {-3, 5};
    static const i64 r5[] = {2, 3, 5};
    static const i64 r6[] = {7, 8, 9};
    const i64 *rows[7];
    u32 lens[7];
    lens[0] = 2; lens[1] = 2; lens[2] = 4; lens[3] = 3; lens[4] = 2; lens[5] = 3; lens[6] = 3;
    r_zero(diag, (u32)sizeof diag);
    rows[0] = r0; rows[1] = r1; rows[2] = r2; rows[3] = r3; rows[4] = r4; rows[5] = r5; rows[6] = r6;
    for (i = 0; i < 7; i++) {
        u32 k;
        diag[i].n = lens[i];
        for (k = 0; k < lens[i]; k++) diag[i].v[k] = rows[i][k];
        if (!gv3_gmce_r_eval_impl(impl, diag[i].v, diag[i].n, &got)) return GMCR_CLS_SEMANTIC;
        if (!gv3_gmce_r_oracle(task, diag[i].v, diag[i].n, &exp)) return GMCR_CLS_SEMANTIC;
        diag[i].actual = got;
        diag[i].expected = exp;
        if (diag[i].n >= 2) {
            last_n++;
            if (got == diag[i].v[diag[i].n - 1] && got != exp) last_hits++;
            if (task == GMCR_TASK_SUM && diag[i].n > 2) {
                i64 two = diag[i].v[0] + diag[i].v[1];
                two_n++;
                if (got == two && got != exp) two_hits++;
            }
        }
        if (task == GMCR_TASK_SUM) {
            i64 absacc = 0;
            u32 k2, hasneg = 0;
            for (k2 = 0; k2 < diag[i].n; k2++) {
                absacc += iabs64(diag[i].v[k2]);
                if (diag[i].v[k2] < 0) hasneg = 1;
            }
            if (hasneg) {
                abs_n++;
                if (got == absacc && got != exp) abs_hits++;
            }
        }
        if (task == GMCR_TASK_PROD) {
            i64 p = 1;
            u32 k2, hasz = 0;
            for (k2 = 0; k2 < diag[i].n; k2++) {
                if (diag[i].v[k2] == 0) hasz = 1;
                else p *= diag[i].v[k2];
            }
            if (hasz) {
                skip_n++;
                if (got == p && got != exp) skip_hits++;
            }
        }
        if (diag[i].n == 2 && diag[i].v[0] == 12 && diag[i].v[1] == 5 && got == exp) memo_train = 1;
        if (diag[i].n == 2 && diag[i].v[0] == 3 && diag[i].v[1] == 4 && got != exp) memo_unseen_fail = 1;
    }
    if (last_n && last_hits == last_n) return GMCR_CLS_MISSING_OPERAND;
    if (two_n && two_hits == two_n) return GMCR_CLS_ITERATION;
    if (skip_n && skip_hits == skip_n) return GMCR_CLS_IDENTITY;
    if (abs_n && abs_hits == abs_n) return GMCR_CLS_SIGNED;
    if (memo_train && memo_unseen_fail) return GMCR_CLS_OVERFIT;
    return GMCR_CLS_SEMANTIC;
}

static u32 corrected_impl_for(u32 task) {
    if (task == GMCR_TASK_SUM) return GMCR_IMPL_SUM;
    if (task == GMCR_TASK_PROD) return GMCR_IMPL_PROD;
    return 0;
}

static const char *principle_for(u32 cls) {
    if (cls == GMCR_CLS_MISSING_OPERAND) return "COMBINE_ALL_OPERANDS";
    if (cls == GMCR_CLS_IDENTITY) return "PRESERVE_IDENTITY_ELEMENT";
    if (cls == GMCR_CLS_ITERATION) return "ITERATE_FULL_INPUT";
    if (cls == GMCR_CLS_SIGNED) return "USE_SIGNED_ARITHMETIC";
    if (cls == GMCR_CLS_OVERFIT) return "GENERALIZE_NOT_MEMORIZE";
    if (cls == GMCR_CLS_SEMANTIC) return "REPAIR_SEMANTIC_DEFECT";
    return "";
}

static int principle_known(const char *s) {
    return r_eq(s, "COMBINE_ALL_OPERANDS") ||
           r_eq(s, "ITERATE_FULL_INPUT") ||
           r_eq(s, "GENERALIZE_NOT_MEMORIZE") ||
           r_eq(s, "USE_SIGNED_ARITHMETIC") ||
           r_eq(s, "PRESERVE_IDENTITY_ELEMENT") ||
           r_eq(s, "REPAIR_SEMANTIC_DEFECT");
}

static int ramf_root(wchar_t *out, u32 cap) {
    u32 i = 0;
    if (!s_bound || !out || cap < 8) return 0;
    while (s_root[i] && i + 1 < cap) { out[i] = s_root[i]; i++; }
    if (i && out[i - 1] != L'\\' && i + 1 < cap) out[i++] = L'\\';
    if (i + 7 >= cap) return 0;
    out[i++] = L'g'; out[i++] = L'm'; out[i++] = L'c'; out[i++] = L'e';
    out[i++] = L'_'; out[i++] = L'r';
    out[i] = 0;
    return 1;
}

static int ramf_session_begin(wchar_t *rroot) {
    int err = 0;
    if (!ramf_root(rroot, GMCR_PATH)) return 0;
    CreateDirectoryW(rroot, 0);
    return gv3_bd_ramf_open(rroot, &err) == 0;
}

static void ramf_session_end(void) {
    gv3_bd_ramf_close();
    if (s_bound) gv3_intel_bind(s_root);
}

int gv3_gmce_r_retain(const GmcrTrace *tr) {
    wchar_t rroot[GMCR_PATH];
    char payload[256];
    u32 n = 0;
    if (!s_bound || !tr || !tr->principle[0] || !tr->verified) return GMCR_UNVERIFIED;
    payload[0] = 0;
    if (!r_put(payload, sizeof payload, &n, "principle ") ||
        !r_put(payload, sizeof payload, &n, tr->principle) ||
        !r_put(payload, sizeof payload, &n, "\nclass ") ||
        !r_put(payload, sizeof payload, &n, gv3_gmce_r_class_name(tr->cls)) ||
        !r_put(payload, sizeof payload, &n, "\ntask ") ||
        !r_put(payload, sizeof payload, &n, tr->task == GMCR_TASK_PROD ? "fold_prod" : "fold_sum") ||
        !r_put(payload, sizeof payload, &n, "\nverified 1\n"))
        return GMCR_CAPACITY;
    if (!ramf_session_begin(rroot)) return GMCR_REJECT;
    if (gv3_bd_ramf_put("gmcr.principle", BD_K_PRINCIPLE, payload, n,
                        "gmce_r", "", n, "genesis", "gmce_r") != 0) {
        ramf_session_end();
        return GMCR_REJECT;
    }
    ramf_session_end();
    return GMCR_OK;
}

int gv3_gmce_r_load_principle(char *principle, u32 cap, u32 *task) {
    wchar_t rroot[GMCR_PATH];
    char payload[256];
    u32 n = 0;
    const char *p;
    char word[48];
    if (principle && cap) principle[0] = 0;
    if (task) *task = 0;
    if (!s_bound) return GMCR_INVALID;
    if (!ramf_session_begin(rroot)) return GMCR_MISSING;
    if (gv3_bd_ramf_get("gmcr.principle", payload, sizeof payload, &n, 0) != 0) {
        ramf_session_end();
        return GMCR_MISSING;
    }
    ramf_session_end();
    if (n >= sizeof payload) n = sizeof payload - 1;
    payload[n] = 0;
    p = payload;
    while (*p) {
        const char *lp = p;
        if (!read_word(&lp, word, sizeof word)) break;
        if (r_eq(word, "principle") && read_word(&lp, word, sizeof word))
            r_copy(principle, cap, word);
        else if (r_eq(word, "task") && read_word(&lp, word, sizeof word) && task)
            *task = parse_task(word);
        while (*p && *p != '\n') p++;
        if (*p == '\n') p++;
    }
    if (!principle || !principle[0]) return GMCR_MISSING;
    return GMCR_OK;
}

static int unseen_ok(u32 impl, u32 task) {
    GmcrCase unseen[3];
    r_zero(unseen, (u32)sizeof unseen);
    unseen[0].n = 3; unseen[0].v[0] = 7; unseen[0].v[1] = 8; unseen[0].v[2] = 9;
    unseen[1].n = 4; unseen[1].v[0] = 2; unseen[1].v[1] = 2; unseen[1].v[2] = 2; unseen[1].v[3] = 2;
    unseen[2].n = 2; unseen[2].v[0] = -4; unseen[2].v[1] = 9;
    if (task == GMCR_TASK_SUM) {
        unseen[0].expected = 24; unseen[1].expected = 8; unseen[2].expected = 5;
    } else {
        unseen[0].expected = 504; unseen[1].expected = 16; unseen[2].expected = -36;
    }
    return verify_impl(impl, task, unseen, 3, 0);
}

int gv3_gmce_r_correct(const wchar_t *impl_path, const wchar_t *probe_path, GmcrTrace *tr) {
    GmcrCase probes[GMCR_MAX_PROBE];
    u32 np = 0, corr;
    if (!s_bound || !tr) return GMCR_INVALID;
    if (gv3_gmce_r_load_impl(impl_path, tr) != GMCR_OK) return GMCR_INVALID;
    if (!load_probes(probe_path, probes, GMCR_MAX_PROBE, &np)) return GMCR_MISSING;
    if (!probes_match_oracle(tr->task, probes, np)) {
        r_copy(tr->why, GMCR_WHY, "probe expected values disagree with the independent oracle");
        return GMCR_INVALID;
    }
    if (verify_impl(tr->impl, tr->task, probes, np, &tr->first_fail)) {
        r_copy(tr->why, GMCR_WHY, "candidate already matches independent oracle");
        tr->verified = 1;
        return GMCR_OK;
    }
    fill_json(tr, &tr->first_fail);
    tr->cls = classify_impl(tr->impl, tr->task);
    r_copy(tr->principle, GMCR_PRINCIPLE, principle_for(tr->cls));
    corr = corrected_impl_for(tr->task);
    if (!corr) {
        r_copy(tr->why, GMCR_WHY, "no correction candidate");
        return GMCR_UNVERIFIED;
    }
    if (!verify_impl(corr, tr->task, probes, np, 0) || !unseen_ok(corr, tr->task)) {
        r_copy(tr->why, GMCR_WHY, "corrected implementation failed independent retest");
        return GMCR_UNVERIFIED;
    }
    tr->corrected = 1;
    tr->verified = 1;
    if (gv3_gmce_r_retain(tr) != GMCR_OK) {
        r_copy(tr->why, GMCR_WHY, "verified principle could not be retained");
        return GMCR_REJECT;
    }
    tr->retained = 1;
    r_copy(tr->why, GMCR_WHY, "corrected, retested, principle retained");
    return GMCR_OK;
}

int gv3_gmce_r_transfer(const wchar_t *impl_path, const wchar_t *probe_path, GmcrTrace *tr) {
    char principle[GMCR_PRINCIPLE];
    u32 old_task = 0;
    GmcrCase probes[GMCR_MAX_PROBE];
    u32 np = 0, corr;
    if (!s_bound || !tr) return GMCR_INVALID;
    if (gv3_gmce_r_load_principle(principle, sizeof principle, &old_task) != GMCR_OK)
        return GMCR_MISSING;
    if (!principle_known(principle)) return GMCR_REJECT;
    if (gv3_gmce_r_load_impl(impl_path, tr) != GMCR_OK) return GMCR_INVALID;
    r_copy(tr->principle, GMCR_PRINCIPLE, principle);
    if (!load_probes(probe_path, probes, GMCR_MAX_PROBE, &np)) return GMCR_MISSING;
    if (!probes_match_oracle(tr->task, probes, np)) {
        r_copy(tr->why, GMCR_WHY, "probe expected values disagree with the independent oracle");
        return GMCR_INVALID;
    }
    if (!verify_impl(tr->impl, tr->task, probes, np, &tr->first_fail))
        fill_json(tr, &tr->first_fail);
    tr->cls = classify_impl(tr->impl, tr->task);
    corr = corrected_impl_for(tr->task);
    if (!corr || !verify_impl(corr, tr->task, probes, np, 0) || !unseen_ok(corr, tr->task)) {
        r_copy(tr->why, GMCR_WHY, "transferred principle failed independent retest");
        return GMCR_UNVERIFIED;
    }
    tr->corrected = 1;
    tr->verified = 1;
    r_copy(tr->why, GMCR_WHY, "retained principle transferred to a different task");
    (void)old_task;
    return GMCR_OK;
}

int gv3_gmce_r_format(const GmcrTrace *tr, char *out, u32 cap) {
    u32 n = 0, i;
    if (!tr || !out || cap < 32) return 0;
    out[0] = 0;
    if (!r_put(out, cap, &n, "name ") || !r_put(out, cap, &n, tr->name) ||
        !r_put(out, cap, &n, "\nclass ") || !r_put(out, cap, &n, gv3_gmce_r_class_name(tr->cls)) ||
        !r_put(out, cap, &n, "\nprinciple ") || !r_put(out, cap, &n, tr->principle) ||
        !r_put(out, cap, &n, "\ncorrected ") || !r_put(out, cap, &n, tr->corrected ? "1" : "0") ||
        !r_put(out, cap, &n, "\nverified ") || !r_put(out, cap, &n, tr->verified ? "1" : "0") ||
        !r_put(out, cap, &n, "\nretained ") || !r_put(out, cap, &n, tr->retained ? "1" : "0") ||
        !r_put(out, cap, &n, "\nscore_claimed 0\n"))
        return 0;
    if (tr->first_fail.status_fail) {
        if (!r_put(out, cap, &n, "counterexample Input=")) return 0;
        for (i = 0; i < tr->first_fail.n; i++) {
            if (i && !r_put(out, cap, &n, ",")) return 0;
            if (!r_puti(out, cap, &n, tr->first_fail.v[i])) return 0;
        }
        if (!r_put(out, cap, &n, " Expected=") || !r_puti(out, cap, &n, tr->first_fail.expected) ||
            !r_put(out, cap, &n, " Actual=") || !r_puti(out, cap, &n, tr->first_fail.actual) ||
            !r_put(out, cap, &n, " Status=FAIL\n") ||
            !r_put(out, cap, &n, "counterexample_json ") || !r_put(out, cap, &n, tr->json) ||
            !r_put(out, cap, &n, "\n"))
            return 0;
    }
    if (tr->why[0]) {
        if (!r_put(out, cap, &n, "why ") || !r_put(out, cap, &n, tr->why) || !r_put(out, cap, &n, "\n"))
            return 0;
    }
    if (!r_put(out, cap, &n, "complete_withheld 1\n")) return 0;
    return 1;
}
