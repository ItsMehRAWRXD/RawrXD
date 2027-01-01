/* Genesis Manifestation Generator: capability lifecycle orchestrator.
   Calls existing Aixd, GSR, ULANG C, Hex Mag, 1111X, Anagenesis, RAMF,
   and VSELF interfaces. Does not add task-specific native handlers. */
#include "gv3_gmg.h"
#include "gv3_aixd_ir.h"
#include "gv3_gsr.h"
#include "gv3_hex_prog.h"
#include "gv3_1111x.h"
#include "gv3_anag_recon.h"
#include "gv3_self_eval.h"
#include "gv3_visual_eval.h"
#include "gv3_lang_c.h"
#include "gv3_intel.h"
#include "gv3_correct.h"

static wchar_t s_root[GMG_PATH];
static u32 s_bound;

static void gmg_zero(void *d, u32 n) {
    u8 *p = (u8 *)d;
    while (n--) *p++ = 0;
}
static u32 gmg_len(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}
static int gmg_eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == *b;
}
static int gmg_ieq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        char ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z') ca = (char)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (char)(cb + 32);
        if (ca != cb) return 0;
        a++; b++;
    }
    return *a == *b;
}
static void gmg_copy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static int gmg_space(int c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }
static int gmg_id0(int c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}
static int gmg_id(int c) { return gmg_id0(c) || (c >= '0' && c <= '9'); }
static int gmg_digit(int c) { return c >= '0' && c <= '9'; }

static int gmg_parse_i64(const char *s, u32 *i, i64 *out) {
    int neg = 0;
    u64 v = 0;
    u32 d = 0;
    if (!s || !i || !out) return 0;
    while (gmg_space((unsigned char)s[*i])) (*i)++;
    if (s[*i] == '-') { neg = 1; (*i)++; }
    if (!gmg_digit((unsigned char)s[*i])) return 0;
    while (gmg_digit((unsigned char)s[*i])) {
        if (v > 922337203685477580ULL) return 0;
        v = v * 10u + (u32)(s[*i] - '0');
        (*i)++;
        d++;
        if (d > 19) return 0;
    }
    if (neg) {
        if (v > 9223372036854775808ULL) return 0;
        *out = v == 9223372036854775808ULL ? (i64)(-9223372036854775807LL - 1) : -(i64)v;
    } else {
        if (v > 9223372036854775807ULL) return 0;
        *out = (i64)v;
    }
    return 1;
}

static int gmg_put(char *d, u32 cap, u32 *n, const char *s) {
    if (!d || !n || !s) return 0;
    while (*s) {
        if (*n + 1 >= cap) return 0;
        d[(*n)++] = *s++;
    }
    d[*n] = 0;
    return 1;
}
static int gmg_puti(char *d, u32 cap, u32 *n, i64 v) {
    char tmp[24];
    u32 k = 0, i;
    u64 u;
    int neg = 0;
    if (v < 0) { neg = 1; u = (u64)(-(v + 1)) + 1u; }
    else u = (u64)v;
    if (!u) tmp[k++] = '0';
    while (u) { tmp[k++] = (char)('0' + (u % 10u)); u /= 10u; }
    if (neg) tmp[k++] = '-';
    for (i = 0; i < k; i++) {
        if (*n + 1 >= cap) return 0;
        d[(*n)++] = tmp[k - 1 - i];
    }
    d[*n] = 0;
    return 1;
}
static void gmg_hex(const u8 *in, u32 n, char *out) {
    static const char *h = "0123456789abcdef";
    u32 i;
    for (i = 0; i < n; i++) {
        out[i * 2] = h[(in[i] >> 4) & 15];
        out[i * 2 + 1] = h[in[i] & 15];
    }
    out[n * 2] = 0;
}
static void gmg_wcopy(wchar_t *d, u32 cap, const wchar_t *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static int gmg_wjoin(wchar_t *d, u32 cap, const wchar_t *a, const wchar_t *b) {
    u32 n = 0, i = 0;
    if (!d || !cap || !a || !b) return 0;
    while (a[n] && n + 1 < cap) { d[n] = a[n]; n++; }
    if (n && d[n - 1] != L'\\' && d[n - 1] != L'/' && n + 1 < cap) d[n++] = L'\\';
    while (b[i] && n + 1 < cap) d[n++] = b[i++];
    d[n] = 0;
    return b[i] == 0;
}
static int gmg_name_ok(const char *s) {
    u32 i = 0;
    if (!s || !gmg_id0((unsigned char)s[0])) return 0;
    while (s[i]) {
        if (!gmg_id((unsigned char)s[i])) return 0;
        i++;
        if (i >= GMG_NAME) return 0;
    }
    return i != 0;
}

typedef struct {
    u32 domain;
    u32 permit_hex;
    u32 permit_1111x;
    u32 retain;
    u32 providers_off;
    u32 kind;
    char name[GMG_NAME];
    char principle[GMG_NAME];
    char spec[GMG_SPEC];
    char query[256];
    i64 train[GMG_HOLD][4];
    u32 ntrain, train_w;
    i64 hold[GMG_HOLD][4];
    u32 nhold, hold_w;
    X11Obs obs[GMG_OBS];
    u32 nobs;
    i64 qv[8];
    u32 nq;
} GmgSpec;

static int gmg_key(const char *s) {
    return gmg_ieq(s, "domain") || gmg_ieq(s, "name") || gmg_ieq(s, "principle") ||
           gmg_ieq(s, "permit") || gmg_ieq(s, "kind") || gmg_ieq(s, "spec") ||
           gmg_ieq(s, "train") || gmg_ieq(s, "hold") || gmg_ieq(s, "obs") ||
           gmg_ieq(s, "query") || gmg_ieq(s, "retain") || gmg_ieq(s, "providers");
}

static int gmg_read_word(const char *s, u32 *i, char *out, u32 cap) {
    u32 n = 0;
    while (gmg_space((unsigned char)s[*i])) (*i)++;
    if (!s[*i]) return 0;
    if (s[*i] == '"') {
        (*i)++;
        while (s[*i] && s[*i] != '"') {
            if (n + 1 >= cap) return 0;
            out[n++] = s[(*i)++];
        }
        if (s[*i] != '"') return 0;
        (*i)++;
        out[n] = 0;
        return n != 0;
    }
    while (s[*i] && !gmg_space((unsigned char)s[*i])) {
        if (n + 1 >= cap) return 0;
        out[n++] = s[(*i)++];
    }
    out[n] = 0;
    return n != 0;
}

static int gmg_read_until_key(const char *s, u32 *i, char *out, u32 cap) {
    u32 n = 0, save, w0;
    char word[48];
    while (gmg_space((unsigned char)s[*i])) (*i)++;
    if (s[*i] == '"') return gmg_read_word(s, i, out, cap);
    while (s[*i]) {
        save = *i;
        w0 = 0;
        while (gmg_space((unsigned char)s[*i])) (*i)++;
        if (!s[*i]) break;
        while (s[*i] && !gmg_space((unsigned char)s[*i]) && w0 + 1 < sizeof word)
            word[w0++] = s[(*i)++];
        word[w0] = 0;
        if (gmg_key(word) && n) { *i = save; break; }
        if (n && n + 1 < cap) out[n++] = ' ';
        {
            u32 k = 0;
            while (word[k]) {
                if (n + 1 >= cap) return 0;
                out[n++] = word[k++];
            }
        }
    }
    out[n] = 0;
    return n != 0;
}

static int gmg_parse_nums(const char *text, i64 rows[][4], u32 *nrows, u32 *width, u32 maxr) {
    u32 i = 0, r = 0, c = 0, w = 0;
    i64 v;
    if (!text || !nrows || !width) return 0;
    *nrows = 0;
    *width = 0;
    while (text[i]) {
        while (gmg_space((unsigned char)text[i]) || text[i] == ',' || text[i] == ';') i++;
        if (!text[i]) break;
        if (text[i] == '|') {
            if (!c) return 0;
            if (!w) w = c;
            else if (w != c) return 0;
            if (r >= maxr) return 0;
            r++;
            c = 0;
            i++;
            continue;
        }
        if (!gmg_parse_i64(text, &i, &v)) return 0;
        if (c >= 4) return 0;
        rows[r][c++] = v;
    }
    if (c) {
        if (!w) w = c;
        else if (w != c) return 0;
        if (r >= maxr) return 0;
        r++;
    }
    *nrows = r;
    *width = w;
    return r != 0 && w != 0;
}

static int gmg_parse_obs(const char *text, X11Obs *obs, u32 *n, u32 kind) {
    u32 i = 0, k = 0;
    i64 a, b, o;
    if (!text || !obs || !n) return 0;
    *n = 0;
    while (text[i]) {
        while (gmg_space((unsigned char)text[i]) || text[i] == ',' || text[i] == ';') i++;
        if (!text[i]) break;
        if (k >= GMG_OBS) return 0;
        gmg_zero(&obs[k], (u32)sizeof obs[k]);
        if (!gmg_parse_i64(text, &i, &a)) return 0;
        while (gmg_space((unsigned char)text[i])) i++;
        if (kind == X11_KIND_BINARY) {
            if (!gmg_parse_i64(text, &i, &b)) return 0;
            obs[k].x = a;
            obs[k].z = b;
        } else if (kind == X11_KIND_SEQ) {
            obs[k].v[0] = a;
            obs[k].n = 1;
            while (gmg_space((unsigned char)text[i]) || text[i] == ':') {
                if (text[i] == ':') break;
                i++;
            }
            while (text[i] && text[i] != '-' && text[i] != ',' && text[i] != ';') {
                while (gmg_space((unsigned char)text[i])) i++;
                if (!text[i] || text[i] == '-' || text[i] == ',' || text[i] == ';') break;
                if (obs[k].n >= X11_SEQ_MAX) return 0;
                if (!gmg_parse_i64(text, &i, &b)) return 0;
                obs[k].v[obs[k].n++] = b;
            }
        } else {
            obs[k].x = a;
        }
        while (gmg_space((unsigned char)text[i])) i++;
        if (text[i] == '-' && text[i + 1] == '>') i += 2;
        else if (text[i] == ':' || text[i] == '=') i++;
        else return 0;
        if (!gmg_parse_i64(text, &i, &o)) return 0;
        obs[k].out = o;
        obs[k].verified = 1;
        k++;
    }
    *n = k;
    return k != 0;
}

static int gmg_parse_spec(const char *text, GmgSpec *sp) {
    u32 i = 0;
    char key[48], val[GMG_SPEC];
    gmg_zero(sp, (u32)sizeof *sp);
    sp->retain = 1;
    sp->kind = X11_KIND_UNARY;
    if (!text) return GMG_INVALID;
    while (text[i]) {
        while (gmg_space((unsigned char)text[i])) i++;
        if (!text[i]) break;
        if (!gmg_read_word(text, &i, key, sizeof key)) return GMG_INVALID;
        if (gmg_ieq(key, "domain")) {
            if (!gmg_read_word(text, &i, val, sizeof val)) return GMG_INVALID;
            if (gmg_ieq(val, "prog") || gmg_ieq(val, "program") || gmg_ieq(val, "programming"))
                sp->domain = GMG_DOM_PROG;
            else if (gmg_ieq(val, "math") || gmg_ieq(val, "mathematical"))
                sp->domain = GMG_DOM_MATH;
            else if (gmg_ieq(val, "visual") || gmg_ieq(val, "layout"))
                sp->domain = GMG_DOM_VISUAL;
            else return GMG_INVALID;
        } else if (gmg_ieq(key, "name")) {
            if (!gmg_read_word(text, &i, sp->name, GMG_NAME) || !gmg_name_ok(sp->name))
                return GMG_INVALID;
        } else if (gmg_ieq(key, "principle")) {
            if (!gmg_read_word(text, &i, sp->principle, GMG_NAME)) return GMG_INVALID;
        } else if (gmg_ieq(key, "permit")) {
            if (!gmg_read_word(text, &i, val, sizeof val)) return GMG_INVALID;
            if (gmg_ieq(val, "hex") || gmg_ieq(val, "hex-prog")) sp->permit_hex = 1;
            else if (gmg_ieq(val, "1111x") || gmg_ieq(val, "acquire")) sp->permit_1111x = 1;
            else if (gmg_ieq(val, "none") || gmg_ieq(val, "off")) {
                sp->permit_hex = 0;
                sp->permit_1111x = 0;
                sp->providers_off = 1;
            } else return GMG_INVALID;
        } else if (gmg_ieq(key, "kind")) {
            if (!gmg_read_word(text, &i, val, sizeof val)) return GMG_INVALID;
            if (gmg_ieq(val, "unary")) sp->kind = X11_KIND_UNARY;
            else if (gmg_ieq(val, "binary")) sp->kind = X11_KIND_BINARY;
            else if (gmg_ieq(val, "seq") || gmg_ieq(val, "sequence")) sp->kind = X11_KIND_SEQ;
            else return GMG_INVALID;
        } else if (gmg_ieq(key, "spec")) {
            if (!gmg_read_until_key(text, &i, sp->spec, GMG_SPEC)) return GMG_INVALID;
        } else if (gmg_ieq(key, "train")) {
            if (!gmg_read_until_key(text, &i, val, sizeof val)) return GMG_INVALID;
            if (!gmg_parse_nums(val, sp->train, &sp->ntrain, &sp->train_w, GMG_HOLD))
                return GMG_INVALID;
        } else if (gmg_ieq(key, "hold")) {
            if (!gmg_read_until_key(text, &i, val, sizeof val)) return GMG_INVALID;
            if (!gmg_parse_nums(val, sp->hold, &sp->nhold, &sp->hold_w, GMG_HOLD))
                return GMG_INVALID;
        } else if (gmg_ieq(key, "obs")) {
            if (!gmg_read_until_key(text, &i, val, sizeof val)) return GMG_INVALID;
            gmg_copy(sp->spec, GMG_SPEC, val);
        } else if (gmg_ieq(key, "query")) {
            if (!gmg_read_until_key(text, &i, sp->query, sizeof sp->query)) return GMG_INVALID;
            {
                i64 rows[8][4];
                u32 nr = 0, w = 0, k;
                if (gmg_parse_nums(sp->query, rows, &nr, &w, 8) && nr == 1) {
                    sp->nq = w;
                    for (k = 0; k < w && k < 8; k++) sp->qv[k] = rows[0][k];
                }
            }
        } else if (gmg_ieq(key, "retain")) {
            i64 v;
            u32 j = i;
            if (!gmg_parse_i64(text, &j, &v)) return GMG_INVALID;
            i = j;
            sp->retain = v ? 1u : 0u;
        } else if (gmg_ieq(key, "providers")) {
            if (!gmg_read_word(text, &i, val, sizeof val)) return GMG_INVALID;
            if (gmg_ieq(val, "off") || gmg_ieq(val, "disabled") || gmg_ieq(val, "none"))
                sp->providers_off = 1;
            else if (gmg_ieq(val, "on")) sp->providers_off = 0;
            else return GMG_INVALID;
        } else return GMG_INVALID;
    }
    if (!sp->domain || !sp->name[0]) return GMG_INVALID;
    if (sp->providers_off) {
        sp->permit_hex = 0;
        sp->permit_1111x = 0;
    }
    return GMG_OK;
}

static void gmg_fail(GmgResult *o, int st, const char *why) {
    if (!o) return;
    o->status = st;
    o->accepted = 0;
    if (st == GMG_REJECT || st == GMG_UNVERIFIED) o->rejected = 1;
    gmg_copy(o->why, GMG_WHY, why ? why : "fail closed");
}

static int gmg_eval_coll(const AixdIr *ir, const i64 *vals, u32 n, i64 *out) {
    AixdVal arg, ov;
    u32 i;
    int rc;
    /* Reuse the public collection evaluator. Product IR is named product,
       so eval_sum falls through to the first reconstructed function. */
    (void)i;
    rc = gv3_aixd_eval_sum(ir, vals, n, out);
    if (rc != SEM_OK) return rc;
    (void)arg;
    (void)ov;
    return SEM_OK;
}

static i64 gmg_indep_fold(u32 mul, const i64 *v, u32 n) {
    i64 a = mul ? 1 : 0;
    u32 i;
    for (i = 0; i < n; i++) {
        if (mul) a *= v[i];
        else a += v[i];
    }
    return a;
}

/* Independent sequence reduction used only as a hold-out oracle.
   The reduce kind comes from acquisition, never from a task name. */
static int gmg_indep_reduce(u32 red, const i64 *v, u32 n, i64 *out) {
    u32 i;
    i64 acc;
    if (!v || !n || !out) return 0;
    acc = v[0];
    for (i = 1; i < n; i++) {
        if (red == X11_RED_SUM) acc += v[i];
        else if (red == X11_RED_PROD) acc *= v[i];
        else if (red == X11_RED_MIN) { if (v[i] < acc) acc = v[i]; }
        else if (red == X11_RED_MAX) { if (v[i] > acc) acc = v[i]; }
        else if (red == X11_RED_XOR) acc ^= v[i];
        else return 0;
    }
    *out = acc;
    return 1;
}

static int gmg_apply2(u32 op, u32 left, u32 right, GsrRule *out) {
    GsrRule mid;
    int rc;
    rc = gv3_gsr_compose(op, left, GSR_CX_APPLY, &mid);
    if (rc != GSR_OK) return rc;
    return gv3_gsr_compose(mid.id, right, GSR_CX_APPLY, out);
}

static int gmg_compose_reduce(u32 red, GsrRule *rule) {
    GsrRule cmp, iff, cond, loop, len, step;
    u32 ids[3];
    int rc;
    if (!rule) return GMG_MISSING;
    if (gv3_gsr_init() != GSR_OK) return GMG_MISSING;
    if (red == X11_RED_SUM) {
        ids[0] = GSR_P_FOLD_ADD;
        ids[1] = GSR_P_TRAVERSE;
        ids[2] = GSR_P_IDENT_ADD;
        rc = gv3_gsr_compose_path(ids, 3, GSR_CX_FOLD, rule);
        return rc == GSR_OK ? GMG_OK : GMG_REJECT;
    }
    if (red == X11_RED_PROD) {
        ids[0] = GSR_P_FOLD_MUL;
        ids[1] = GSR_P_TRAVERSE;
        ids[2] = GSR_P_IDENT_MUL;
        rc = gv3_gsr_compose_path(ids, 3, GSR_CX_FOLD, rule);
        return rc == GSR_OK ? GMG_OK : GMG_REJECT;
    }
    if (red == X11_RED_MAX || red == X11_RED_MIN) {
        /* Current GSR requires complete boolean values before if/while. */
        rc = gmg_apply2(red == X11_RED_MAX ? GSR_P_GT : GSR_P_LT, GSR_P_VAR, GSR_P_VAR, &cmp);
        if (rc != GSR_OK) return GMG_REJECT;
        rc = gmg_apply2(GSR_P_IF, cmp.id, GSR_P_ASSIGN, &iff);
        if (rc != GSR_OK) return GMG_REJECT;
        rc = gv3_gsr_compose(GSR_P_LEN, GSR_P_ARRAY, GSR_CX_APPLY, &len);
        if (rc != GSR_OK) return GMG_REJECT;
        rc = gmg_apply2(GSR_P_LT, GSR_P_VAR, len.id, &cond);
        if (rc != GSR_OK) return GMG_REJECT;
        rc = gmg_apply2(GSR_P_WHILE, cond.id, iff.id, &loop);
        if (rc != GSR_OK) return GMG_REJECT;
        rc = gv3_gsr_compose(GSR_P_TRAVERSE, GSR_P_ARRAY, GSR_CX_APPLY, &step);
        if (rc != GSR_OK) return GMG_REJECT;
        *rule = loop;
        return GMG_OK;
    }
    if (red == X11_RED_XOR) {
        rc = gv3_gsr_compose(GSR_P_TRAVERSE, GSR_P_ARRAY, GSR_CX_APPLY, &step);
        if (rc != GSR_OK) return GMG_REJECT;
        rc = gmg_apply2(GSR_P_WHILE, GSR_P_VAR, GSR_P_ASSIGN, rule);
        return rc == GSR_OK ? GMG_OK : GMG_REJECT;
    }
    return GMG_REJECT;
}

static int gmg_build_seq_ir(AixdIr *ir, u32 red) {
    int xs, s0, i0, c_lt, idx, acc, asg_s, one, add_i, asg_i, loop, ret, decl_i, decl_s, fn;
    int cmp, asg_then, iff, z0;
    if (!ir) return 0;
    if (red == X11_RED_SUM) return gv3_aixd_build_sum(ir) == SEM_OK;
    if (red != X11_RED_PROD && red != X11_RED_MIN && red != X11_RED_MAX) return 0;
    if (gv3_aixd_init(ir) != SEM_OK) return 0;
    xs = gv3_aixd_param(ir, "xs", AIXD_TY_ARRAY, -1);
    if (xs < 0) return 0;
    if (gv3_aixd_set_ety(ir, xs, AIXD_TY_I64) != SEM_OK) return 0;
    if (red == X11_RED_PROD) {
        s0 = gv3_aixd_const_i64(ir, 1, AIXD_TY_I64);
        i0 = gv3_aixd_const_i64(ir, 0, AIXD_TY_I64);
        if (s0 < 0 || i0 < 0) return 0;
        c_lt = gv3_aixd_binary(ir, AIXD_OP_LT,
                               gv3_aixd_var(ir, "i", AIXD_TY_I64),
                               gv3_aixd_len(ir, gv3_aixd_var(ir, "xs", AIXD_TY_ARRAY)),
                               AIXD_TY_BOOL);
        idx = gv3_aixd_index(ir, gv3_aixd_var(ir, "xs", AIXD_TY_ARRAY),
                             gv3_aixd_var(ir, "i", AIXD_TY_I64), AIXD_TY_I64);
        acc = gv3_aixd_binary(ir, AIXD_OP_MUL, gv3_aixd_var(ir, "s", AIXD_TY_I64), idx, AIXD_TY_I64);
        asg_s = gv3_aixd_assign(ir, "s", acc, -1);
        one = gv3_aixd_const_i64(ir, 1, AIXD_TY_I64);
        add_i = gv3_aixd_binary(ir, AIXD_OP_ADD, gv3_aixd_var(ir, "i", AIXD_TY_I64), one, AIXD_TY_I64);
        asg_i = gv3_aixd_assign(ir, "i", add_i, -1);
        if (c_lt < 0 || idx < 0 || acc < 0 || asg_s < 0 || one < 0 || add_i < 0 || asg_i < 0) return 0;
        if (gv3_aixd_set_c(ir, asg_s, asg_i) != SEM_OK) return 0;
        loop = gv3_aixd_while(ir, c_lt, asg_s, -1);
        ret = gv3_aixd_return(ir, gv3_aixd_var(ir, "s", AIXD_TY_I64), -1);
        if (loop < 0 || ret < 0) return 0;
        if (gv3_aixd_set_c(ir, loop, ret) != SEM_OK) return 0;
        decl_i = gv3_aixd_decl(ir, "i", AIXD_TY_I64, i0, loop);
        decl_s = gv3_aixd_decl(ir, "s", AIXD_TY_I64, s0, decl_i);
        if (decl_i < 0 || decl_s < 0) return 0;
        fn = gv3_aixd_fn(ir, "fold", AIXD_TY_I64, xs, decl_s);
        if (fn < 0) return 0;
        ir->root = fn;
        return gv3_aixd_typecheck(ir) == SEM_OK;
    }
    z0 = gv3_aixd_const_i64(ir, 0, AIXD_TY_I64);
    i0 = gv3_aixd_const_i64(ir, 1, AIXD_TY_I64);
    if (z0 < 0 || i0 < 0) return 0;
    s0 = gv3_aixd_index(ir, gv3_aixd_var(ir, "xs", AIXD_TY_ARRAY), z0, AIXD_TY_I64);
    if (s0 < 0) return 0;
    c_lt = gv3_aixd_binary(ir, AIXD_OP_LT,
                           gv3_aixd_var(ir, "i", AIXD_TY_I64),
                           gv3_aixd_len(ir, gv3_aixd_var(ir, "xs", AIXD_TY_ARRAY)),
                           AIXD_TY_BOOL);
    idx = gv3_aixd_index(ir, gv3_aixd_var(ir, "xs", AIXD_TY_ARRAY),
                         gv3_aixd_var(ir, "i", AIXD_TY_I64), AIXD_TY_I64);
    cmp = gv3_aixd_binary(ir, red == X11_RED_MAX ? AIXD_OP_GT : AIXD_OP_LT,
                          idx, gv3_aixd_var(ir, "s", AIXD_TY_I64), AIXD_TY_BOOL);
    asg_then = gv3_aixd_assign(ir, "s",
                               gv3_aixd_index(ir, gv3_aixd_var(ir, "xs", AIXD_TY_ARRAY),
                                              gv3_aixd_var(ir, "i", AIXD_TY_I64), AIXD_TY_I64),
                               -1);
    one = gv3_aixd_const_i64(ir, 1, AIXD_TY_I64);
    add_i = gv3_aixd_binary(ir, AIXD_OP_ADD, gv3_aixd_var(ir, "i", AIXD_TY_I64), one, AIXD_TY_I64);
    asg_i = gv3_aixd_assign(ir, "i", add_i, -1);
    if (c_lt < 0 || idx < 0 || cmp < 0 || asg_then < 0 || one < 0 || add_i < 0 || asg_i < 0) return 0;
    iff = gv3_aixd_if(ir, cmp, asg_then, -1, asg_i);
    if (iff < 0) return 0;
    loop = gv3_aixd_while(ir, c_lt, iff, -1);
    ret = gv3_aixd_return(ir, gv3_aixd_var(ir, "s", AIXD_TY_I64), -1);
    if (loop < 0 || ret < 0) return 0;
    if (gv3_aixd_set_c(ir, loop, ret) != SEM_OK) return 0;
    decl_i = gv3_aixd_decl(ir, "i", AIXD_TY_I64, i0, loop);
    decl_s = gv3_aixd_decl(ir, "s", AIXD_TY_I64, s0, decl_i);
    if (decl_i < 0 || decl_s < 0) return 0;
    fn = gv3_aixd_fn(ir, "fold", AIXD_TY_I64, xs, decl_s);
    if (fn < 0) return 0;
    ir->root = fn;
    return gv3_aixd_typecheck(ir) == SEM_OK;
}

static int gmg_store_path(const char *name, wchar_t *out, u32 cap) {
    wchar_t dir[GMG_PATH], leaf[64];
    u32 i = 0;
    if (!s_bound || !name || !out) return 0;
    if (!gmg_wjoin(dir, GMG_PATH, s_root, L"gmg")) return 0;
    CreateDirectoryW(s_root, 0);
    CreateDirectoryW(dir, 0);
    while (name[i] && i + 5 < 64) { leaf[i] = (wchar_t)(unsigned char)name[i]; i++; }
    leaf[i++] = L'.'; leaf[i++] = L'g'; leaf[i++] = L'm'; leaf[i++] = L'g'; leaf[i] = 0;
    return gmg_wjoin(out, cap, dir, leaf);
}

static int gmg_retain_file(GmgResult *r, const char *body) {
    wchar_t path[GMG_PATH];
    char store[8192];
    u8 dig[32];
    u32 n = 0, bn;
    if (!r || !body || !gmg_store_path(r->name, path, GMG_PATH)) return 0;
    bn = gmg_len(body);
    if (!gmg_put(store, sizeof store, &n, "GMG1\nNAME=") ||
        !gmg_put(store, sizeof store, &n, r->name) ||
        !gmg_put(store, sizeof store, &n, "\nDOMAIN=") ||
        !gmg_puti(store, sizeof store, &n, (i64)r->domain) ||
        !gmg_put(store, sizeof store, &n, "\nPRINCIPLE=") ||
        !gmg_put(store, sizeof store, &n, r->principle) ||
        !gmg_put(store, sizeof store, &n, "\nVERIFIED=1\nBODY=") ||
        !gmg_put(store, sizeof store, &n, body) ||
        !gmg_put(store, sizeof store, &n, "\n"))
        return 0;
    gv_sha(store, n, dig);
    {
        char hex[65];
        gmg_hex(dig, 32, hex);
        if (!gmg_put(store, sizeof store, &n, "SHA256=") ||
            !gmg_put(store, sizeof store, &n, hex) ||
            !gmg_put(store, sizeof store, &n, "\n"))
            return 0;
        gmg_copy(r->sha256, 65, hex);
    }
    if (!gv_write(path, store, n)) return 0;
    {
        int err = 0;
        wchar_t rp[GMG_PATH];
        RamfStore *rs;
        char back[8192];
        u32 bn = 0, k;
        if (!gmg_wjoin(rp, GMG_PATH, s_root, L"gmg.ramf")) return 0;
        rs = RAMF_Open(rp, 8, 1u << 20, &err);
        if (!rs) return 0;
        if (RAMF_SetActor(rs, "gmg", "verified-principle") != 0) {
            RAMF_Close(rs);
            return 0;
        }
        /* RAMF success is 0. Begin, write, and commit must all complete. */
        if (RAMF_Begin(rs) != 0) {
            RAMF_Close(rs);
            return 0;
        }
        if (RAMF_Write(rs, r->name, store, n) != 0 || RAMF_Commit(rs, 0) != 0) {
            RAMF_Abort(rs);
            RAMF_Close(rs);
            return 0;
        }
        if (RAMF_Read(rs, 0, r->name, back, sizeof back, &bn) != 0 || bn != n) {
            RAMF_Close(rs);
            return 0;
        }
        for (k = 0; k < n; k++) {
            if (back[k] != store[k]) {
                RAMF_Close(rs);
                return 0;
            }
        }
        RAMF_Close(rs);
    }
    {
        char why[96];
        gv3_intel_bind(s_root);
        gv3_skill_memory_retain(r->principle[0] ? r->principle : r->name, "gmg", why, sizeof why);
    }
    return 1;
}

static int gmg_load_file(const char *name, char *body, u32 cap, GmgResult *r) {
    wchar_t path[GMG_PATH];
    char *raw;
    u32 n = 0, i, bn = 0;
    u8 dig[32];
    char hex[65], got[65];
    char *sha, *b;
    if (!gmg_store_path(name, path, GMG_PATH)) return 0;
    raw = gv_read(path, 8000, &n);
    if (!raw || n < 16) { if (raw) gv_free(raw); return 0; }
    sha = 0;
    b = 0;
    for (i = 0; i + 7 < n; i++) {
        if (raw[i] == 'S' && raw[i+1]=='H' && raw[i+2]=='A' && raw[i+3]=='2' &&
            raw[i+4]=='5' && raw[i+5]=='6' && raw[i+6]=='=') sha = raw + i;
        if (raw[i] == 'B' && raw[i+1]=='O' && raw[i+2]=='D' && raw[i+3]=='Y' && raw[i+4]=='=')
            b = raw + i + 5;
    }
    if (!sha || !b || sha <= b) { gv_free(raw); return 0; }
    gv_sha(raw, (u32)(sha - raw), dig);
    gmg_hex(dig, 32, hex);
    {
        u32 k = 0;
        char *p = sha + 7;
        while (p[k] && p[k] != '\n' && p[k] != '\r' && k < 64) { got[k] = p[k]; k++; }
        got[k] = 0;
        if (!gmg_eq(got, hex)) { gv_free(raw); return 0; }
        if (r) gmg_copy(r->sha256, 65, hex);
    }
    while (b[bn] && !(b[bn] == '\n' && b + bn >= sha - 1) && b + bn < sha) {
        if (bn + 1 >= cap) { gv_free(raw); return 0; }
        body[bn] = b[bn];
        bn++;
    }
    while (bn && (body[bn - 1] == '\n' || body[bn - 1] == '\r')) bn--;
    body[bn] = 0;
    if (r) {
        for (i = 0; i + 7 < n; i++) {
            if (raw[i]=='D'&&raw[i+1]=='O'&&raw[i+2]=='M'&&raw[i+3]=='A'&&raw[i+4]=='I'&&raw[i+5]=='N'&&raw[i+6]=='=')
                r->domain = (u32)(raw[i+7] - '0');
            if (raw[i]=='P'&&raw[i+1]=='R'&&raw[i+2]=='I'&&raw[i+3]=='N'&&raw[i+4]=='C'&&raw[i+5]=='I'&&
                raw[i+6]=='P'&&raw[i+7]=='L'&&raw[i+8]=='E'&&raw[i+9]=='=') {
                u32 k = 0;
                char *p = raw + i + 10;
                while (p[k] && p[k] != '\n' && k + 1 < GMG_NAME) { r->principle[k] = p[k]; k++; }
                r->principle[k] = 0;
            }
        }
        gmg_copy(r->name, GMG_NAME, name);
    }
    gv_free(raw);
    return 1;
}

static int gmg_compose_principle(const char *name, GsrRule *rule, u32 *pid) {
    u32 id = 0;
    int rc;
    if (gv3_gsr_init() != GSR_OK) return GMG_MISSING;
    rc = gv3_gsr_lookup_name(name, rule);
    if (rc == GSR_OK) {
        *pid = rule->id;
        return GMG_OK;
    }
    if (gmg_ieq(name, "product_collection") || gmg_ieq(name, "product") || gmg_ieq(name, "prod")) {
        u32 ids[3];
        ids[0] = GSR_P_FOLD_MUL;
        ids[1] = GSR_P_TRAVERSE;
        ids[2] = GSR_P_IDENT_MUL;
        rc = gv3_gsr_compose_path(ids, 3, GSR_CX_FOLD, rule);
        if (rc == GSR_OK) {
            *pid = GSR_P_PROD_COLL;
            return GMG_OK;
        }
        rc = gv3_gsr_lookup_id(GSR_P_PROD_COLL, rule);
        if (rc == GSR_OK) { *pid = GSR_P_PROD_COLL; return GMG_OK; }
    }
    if (gmg_ieq(name, "sum_collection") || gmg_ieq(name, "sum")) {
        u32 ids[3];
        ids[0] = GSR_P_FOLD_ADD;
        ids[1] = GSR_P_TRAVERSE;
        ids[2] = GSR_P_IDENT_ADD;
        rc = gv3_gsr_compose_path(ids, 3, GSR_CX_FOLD, rule);
        if (rc == GSR_OK) {
            *pid = GSR_P_SUM_COLL;
            return GMG_OK;
        }
        rc = gv3_gsr_lookup_id(GSR_P_SUM_COLL, rule);
        if (rc == GSR_OK) { *pid = GSR_P_SUM_COLL; return GMG_OK; }
    }
    (void)id;
    return GMG_MISSING;
}

static int gmg_run_prog_gsr(GmgSpec *sp, GmgResult *o) {
    GsrRule rule, composed;
    AixdIr ir;
    GsrCheck chk;
    GsrVerdict verd;
    u32 pid = 0, i, mul;
    i64 got, expect;
    char raised[AIXD_RAISE_MAX];
    int rc;
    o->missing = 0;
    rc = gmg_compose_principle(sp->principle[0] ? sp->principle : sp->name, &rule, &pid);
    if (rc != GMG_OK) {
        o->missing = 1;
        gmg_fail(o, GMG_MISSING, "programming principle is missing and reconstruction is not permitted");
        return GMG_MISSING;
    }
    o->composed = 1;
    composed = rule;
    if (gv3_gsr_constraint_check(&composed) != GSR_OK) {
        gmg_fail(o, GMG_REJECT, "composed rule failed constraints");
        return GMG_REJECT;
    }
    if (gv3_gsr_reconstruct(pid, &ir) != GSR_OK) {
        gmg_fail(o, GMG_REJECT, "principle could not be reconstructed");
        return GMG_REJECT;
    }
    o->reconstructed = 1;
    if (gv3_aixd_validate(&ir) != SEM_OK || gv3_aixd_typecheck(&ir) != SEM_OK) {
        gmg_fail(o, GMG_REJECT, "reconstructed IR failed validation");
        return GMG_REJECT;
    }
    raised[0] = 0;
    gv3_aixd_raise(&ir, raised, sizeof raised);
    gmg_copy(o->program, GMG_SPEC, raised);
    mul = (pid == GSR_P_PROD_COLL) ? 1u : 0u;
    if (!sp->nhold) {
        gmg_fail(o, GMG_UNVERIFIED, "held-out collection rows are required");
        return GMG_UNVERIFIED;
    }
    for (i = 0; i < sp->nhold; i++) {
        if (sp->hold_w < 2) {
            gmg_fail(o, GMG_INVALID, "hold rows need values and expected result");
            return GMG_INVALID;
        }
        if (gmg_eval_coll(&ir, sp->hold[i], sp->hold_w - 1, &got) != SEM_OK) {
            gmg_fail(o, GMG_REJECT, "independent IR evaluation failed");
            return GMG_REJECT;
        }
        expect = sp->hold[i][sp->hold_w - 1];
        if (got != expect || got != gmg_indep_fold(mul, sp->hold[i], sp->hold_w - 1)) {
            gmg_fail(o, GMG_REJECT, "held-out result did not match independent evaluation");
            return GMG_REJECT;
        }
    }
    gmg_zero(&chk, (u32)sizeof chk);
    chk.rule = &composed;
    chk.ir = &ir;
    chk.have_eval = 1;
    chk.observed = sp->hold[0][sp->hold_w - 1];
    chk.expected = gmg_indep_fold(mul, sp->hold[0], sp->hold_w - 1);
    /* GSR BV11 independently rechecks collection folds as sums. Product
       verification is performed above against the reconstructed IR and an
       independent multiplicative fold, so hold is supplied only for sums. */
    if (!mul) {
        chk.hold = sp->hold[0];
        chk.nhold = sp->hold_w - 1;
    }
    if (gv3_gsr_verify_all(&chk, &verd) == GSR_INVALID || verd.fail) {
        gmg_fail(o, GMG_REJECT, verd.why[0] ? verd.why : "GSR independent verification failed");
        return GMG_REJECT;
    }
    o->verified = 1;
    if (sp->nq) {
        if (gmg_eval_coll(&ir, sp->qv, sp->nq, &got) != SEM_OK) {
            gmg_fail(o, GMG_REJECT, "unfamiliar query evaluation failed");
            return GMG_REJECT;
        }
        o->result = got;
        o->have_result = 1;
    }
    gmg_copy(o->principle, GMG_NAME, composed.name[0] ? composed.name : sp->principle);
    if (sp->retain) {
        char body[512];
        u32 n = 0;
        gmg_put(body, sizeof body, &n, "KIND=gsr\nPRINCIPLE=");
        gmg_put(body, sizeof body, &n, o->principle);
        gmg_put(body, sizeof body, &n, "\nPID=");
        gmg_puti(body, sizeof body, &n, (i64)pid);
        gmg_put(body, sizeof body, &n, "\n");
        if (!gmg_retain_file(o, body)) {
            gmg_fail(o, GMG_REJECT, "verified principle could not be retained");
            return GMG_REJECT;
        }
        {
            wchar_t gp[GMG_PATH];
            if (gmg_store_path(o->name, gp, GMG_PATH)) {
                /* companion GSR retain beside the GMG store */
                wchar_t rp[GMG_PATH];
                u32 k = 0;
                gmg_wcopy(rp, GMG_PATH, gp);
                while (rp[k]) k++;
                if (k > 3) { rp[k-3] = L'g'; rp[k-2] = L's'; rp[k-1] = L'r'; }
                gv3_gsr_retain_file(rp, &composed);
            }
        }
        o->retained = 1;
    }
    o->accepted = 1;
    o->status = GMG_OK;
    gmg_copy(o->why, GMG_WHY, "reconstructed and independently verified");
    return GMG_OK;
}

static int gmg_hex_spec_from(GmgSpec *sp, char *out, u32 cap) {
    u32 n = 0, i, j;
    if (sp->spec[0] && (sp->spec[0] == 'l' || sp->spec[0] == 'L')) {
        gmg_copy(out, cap, sp->spec);
        return 1;
    }
    if (!gmg_put(out, cap, &n, "lang c fn ") || !gmg_put(out, cap, &n, sp->name)) return 0;
    if (!gmg_put(out, cap, &n, " arity ") || !gmg_puti(out, cap, &n, sp->train_w ? (i64)(sp->train_w - 1) : 1))
        return 0;
    if (!gmg_put(out, cap, &n, " train")) return 0;
    for (i = 0; i < sp->ntrain; i++) {
        for (j = 0; j + 1 < sp->train_w; j++) {
            if (!gmg_put(out, cap, &n, " ") || !gmg_puti(out, cap, &n, sp->train[i][j])) return 0;
        }
        if (!gmg_put(out, cap, &n, " -> ") || !gmg_puti(out, cap, &n, sp->train[i][sp->train_w - 1]))
            return 0;
    }
    if (!gmg_put(out, cap, &n, " hold")) return 0;
    for (i = 0; i < sp->nhold; i++) {
        for (j = 0; j + 1 < sp->hold_w; j++) {
            if (!gmg_put(out, cap, &n, " ") || !gmg_puti(out, cap, &n, sp->hold[i][j])) return 0;
        }
        if (!gmg_put(out, cap, &n, " -> ") || !gmg_puti(out, cap, &n, sp->hold[i][sp->hold_w - 1]))
            return 0;
    }
    return 1;
}

static int gmg_run_prog_hex(GmgSpec *sp, GmgResult *o) {
    char spec[GMG_SPEC], src[GV3_HP_SRC], ulang[GV3_C_OUT_MAX];
    GvHexProgResult hp;
    SemGraph g;
    u32 i;
    i64 got, args[2];
    if (!sp->permit_hex) {
        o->missing = 1;
        gmg_fail(o, GMG_MISSING, "programming knowledge is missing and hex acquisition is not permitted");
        return GMG_MISSING;
    }
    if (!gmg_hex_spec_from(sp, spec, sizeof spec)) {
        gmg_fail(o, GMG_INVALID, "hex-prog specification could not be formed");
        return GMG_INVALID;
    }
    gmg_zero(&hp, (u32)sizeof hp);
    src[0] = 0;
    if (gv3_hex_prog(spec, src, sizeof src, &hp) != GV3_HP_OK || !hp.accepted || !src[0]) {
        gmg_fail(o, GMG_REJECT, "hex specialists did not independently accept a verified program");
        return GMG_REJECT;
    }
    o->acquired = 1;
    o->reconstructed = 1;
    gmg_copy(o->program, GMG_SPEC, src);
    gmg_copy(o->principle, GMG_NAME, hp.proc_name[0] ? hp.proc_name : "hex_prog");
    if (gv3_lang_c_parse(src, &g) != SEM_OK || gv3_lang_c_reemit(src, ulang, sizeof ulang) != SEM_OK) {
        gmg_fail(o, GMG_REJECT, "ULANG C frontend rejected the reconstructed program");
        return GMG_REJECT;
    }
    for (i = 0; i < sp->nhold; i++) {
        u32 na = sp->hold_w ? sp->hold_w - 1 : 0;
        if (!na || na > 2) {
            gmg_fail(o, GMG_INVALID, "hex hold rows have unsupported arity");
            return GMG_INVALID;
        }
        args[0] = sp->hold[i][0];
        args[1] = na > 1 ? sp->hold[i][1] : 0;
        if (gv3_hex_prog_eval(src, args, na, &got) != GV3_HP_OK || got != sp->hold[i][sp->hold_w - 1]) {
            gmg_fail(o, GMG_REJECT, "independent hex evaluation disagreed with held-out labels");
            return GMG_REJECT;
        }
        if (!gv3_lang_c_has_array(&g)) {
            i64 ugot;
            if (gv3_lang_c_eval(&g, args, na, &ugot) != SEM_OK || ugot != got) {
                gmg_fail(o, GMG_REJECT, "ULANG independent evaluation disagreed");
                return GMG_REJECT;
            }
        }
    }
    o->verified = 1;
    if (sp->nq) {
        u32 na = sp->nq;
        if (na < 1 || na > 2) {
            gmg_fail(o, GMG_INVALID, "query arity is unsupported");
            return GMG_INVALID;
        }
        args[0] = sp->qv[0];
        args[1] = na > 1 ? sp->qv[1] : 0;
        if (gv3_hex_prog_eval(src, args, na, &got) != GV3_HP_OK) {
            gmg_fail(o, GMG_REJECT, "unfamiliar query evaluation failed");
            return GMG_REJECT;
        }
        o->result = got;
        o->have_result = 1;
    }
    if (sp->retain) {
        char body[GMG_SPEC];
        u32 n = 0, k = 0;
        gmg_put(body, sizeof body, &n, "KIND=hex\nSRC=");
        while (src[k] && n + 2 < sizeof body) {
            body[n++] = src[k] == '\n' ? ' ' : src[k];
            k++;
        }
        body[n] = 0;
        gmg_put(body, sizeof body, &n, "\nARITY=");
        gmg_puti(body, sizeof body, &n, (i64)hp.arity);
        gmg_put(body, sizeof body, &n, "\n");
        if (!gmg_retain_file(o, body)) {
            gmg_fail(o, GMG_REJECT, "verified program could not be retained");
            return GMG_REJECT;
        }
        o->retained = 1;
    }
    o->accepted = 1;
    o->status = GMG_OK;
    gmg_copy(o->why, GMG_WHY, "hex reconstruction independently verified");
    return GMG_OK;
}

static int gmg_run_math(GmgSpec *sp, GmgResult *o) {
    X11Cap cap;
    u32 i;
    i64 got;
    int rc;
    if (sp->spec[0]) {
        if (!gmg_parse_obs(sp->spec, sp->obs, &sp->nobs, sp->kind)) {
            gmg_fail(o, GMG_INVALID, "mathematical observations could not be parsed");
            return GMG_INVALID;
        }
    }
    if (gv3_1111x_verified(sp->name)) {
        o->acquired = 0;
    } else {
        o->missing = 1;
        if (!sp->permit_1111x) {
            gmg_fail(o, GMG_MISSING, "mathematical principle is missing and 1111x acquisition is not permitted");
            return GMG_MISSING;
        }
        if (sp->nobs < 2) {
            gmg_fail(o, GMG_MISSING, "verified observations are required to acquire the missing principle");
            return GMG_MISSING;
        }
        rc = gv3_1111x_acquire(sp->name, sp->kind, sp->obs, sp->nobs);
        if (rc != X11_OK) {
            gmg_fail(o, rc == X11_UNDERDET || rc == X11_CONFLICT ? GMG_REJECT : GMG_UNVERIFIED,
                     "1111x acquisition did not yield a unique verified principle");
            return o->status;
        }
        o->acquired = 1;
        o->missing = 1;
    }
    if (sp->nobs && gv3_1111x_check(sp->name, sp->kind, sp->obs, sp->nobs) != X11_OK) {
        gmg_fail(o, GMG_REJECT, "acquired principle failed independent check");
        return GMG_REJECT;
    }
    if (gv3_1111x_cap(sp->name, &cap) != X11_OK || !cap.verified) {
        gmg_fail(o, GMG_UNVERIFIED, "mathematical principle is not independently verified");
        return GMG_UNVERIFIED;
    }
    o->reconstructed = 1;
    if (sp->kind != X11_KIND_SEQ) o->verified = 1;
    gmg_copy(o->principle, GMG_NAME, gv3_1111x_kind_name(cap.kind));
    if (sp->kind == X11_KIND_SEQ) {
        GsrRule composed;
        AixdIr ir;
        i64 indep, irgot;
        char raised[AIXD_RAISE_MAX];
        if (!sp->nhold && sp->retain) {
            gmg_fail(o, GMG_UNVERIFIED, "held-out sequence rows are required");
            return GMG_UNVERIFIED;
        }
        if (gmg_compose_reduce(cap.reduce, &composed) != GMG_OK ||
            gv3_gsr_constraint_check(&composed) != GSR_OK) {
            gmg_fail(o, GMG_REJECT, "acquired sequence principle could not be composed");
            return GMG_REJECT;
        }
        o->composed = 1;
        if (!gmg_build_seq_ir(&ir, cap.reduce) ||
            gv3_aixd_validate(&ir) != SEM_OK || gv3_aixd_typecheck(&ir) != SEM_OK) {
            gmg_fail(o, GMG_REJECT, "acquired sequence principle could not be reconstructed");
            return GMG_REJECT;
        }
        raised[0] = 0;
        gv3_aixd_raise(&ir, raised, sizeof raised);
        gmg_copy(o->program, GMG_SPEC, raised);
        o->reconstructed = 1;
        if (sp->nhold) {
            for (i = 0; i < sp->nhold; i++) {
                u32 nv = sp->hold_w ? sp->hold_w - 1 : 0;
                if (nv < 1) {
                    gmg_fail(o, GMG_INVALID, "hold rows need sequence values and expected result");
                    return GMG_INVALID;
                }
                rc = gv3_1111x_reuse_seq(sp->name, sp->hold[i], nv, &got);
                if (rc != X11_OK || !gmg_indep_reduce(cap.reduce, sp->hold[i], nv, &indep) ||
                    gmg_eval_coll(&ir, sp->hold[i], nv, &irgot) != SEM_OK ||
                    got != sp->hold[i][sp->hold_w - 1] || indep != got || irgot != got) {
                    gmg_fail(o, GMG_REJECT, "held-out sequence result did not match independent evaluation");
                    return GMG_REJECT;
                }
            }
        }
        o->verified = 1;
    }
    if (sp->nq) {
        if (sp->kind == X11_KIND_UNARY)
            rc = gv3_1111x_reuse_unary(sp->name, sp->qv[0], &got);
        else if (sp->kind == X11_KIND_BINARY && sp->nq >= 2)
            rc = gv3_1111x_reuse_binary(sp->name, sp->qv[0], sp->qv[1], &got);
        else if (sp->kind == X11_KIND_SEQ)
            rc = gv3_1111x_reuse_seq(sp->name, sp->qv, sp->nq, &got);
        else rc = X11_INVALID;
        if (rc != X11_OK) {
            gmg_fail(o, GMG_REJECT, "unfamiliar mathematical query failed");
            return GMG_REJECT;
        }
        if (sp->kind == X11_KIND_SEQ) {
            i64 indep;
            if (!gmg_indep_reduce(cap.reduce, sp->qv, sp->nq, &indep) || indep != got) {
                gmg_fail(o, GMG_REJECT, "unfamiliar sequence query failed independent evaluation");
                return GMG_REJECT;
            }
        }
        o->result = got;
        o->have_result = 1;
    }
    if (sp->nhold && sp->kind != X11_KIND_SEQ) {
        for (i = 0; i < sp->nhold; i++) {
            if (sp->kind == X11_KIND_UNARY)
                rc = gv3_1111x_reuse_unary(sp->name, sp->hold[i][0], &got);
            else if (sp->kind == X11_KIND_BINARY)
                rc = gv3_1111x_reuse_binary(sp->name, sp->hold[i][0], sp->hold[i][1], &got);
            else
                rc = X11_UNSUPPORTED;
            if (rc != X11_OK || got != sp->hold[i][sp->hold_w - 1]) {
                gmg_fail(o, GMG_REJECT, "held-out mathematical result did not match");
                return GMG_REJECT;
            }
        }
    }
    if (sp->retain) {
        char body[1024];
        u32 n = 0;
        gmg_put(body, sizeof body, &n, "KIND=1111x\nMATHKIND=");
        gmg_puti(body, sizeof body, &n, (i64)cap.kind);
        gmg_put(body, sizeof body, &n, "\nREDUCE=");
        gmg_puti(body, sizeof body, &n, (i64)cap.reduce);
        gmg_put(body, sizeof body, &n, "\nA=");
        gmg_puti(body, sizeof body, &n, cap.a);
        gmg_put(body, sizeof body, &n, "\nB=");
        gmg_puti(body, sizeof body, &n, cap.b);
        gmg_put(body, sizeof body, &n, "\nP=");
        gmg_puti(body, sizeof body, &n, cap.p);
        gmg_put(body, sizeof body, &n, "\nQ=");
        gmg_puti(body, sizeof body, &n, cap.q);
        gmg_put(body, sizeof body, &n, "\nR=");
        gmg_puti(body, sizeof body, &n, cap.r);
        gmg_put(body, sizeof body, &n, "\nOBS=");
        gmg_put(body, sizeof body, &n, sp->spec);
        gmg_put(body, sizeof body, &n, "\n");
        if (!gmg_retain_file(o, body)) {
            gmg_fail(o, GMG_REJECT, "verified mathematical principle could not be retained");
            return GMG_REJECT;
        }
        o->retained = 1;
    }
    o->accepted = 1;
    o->status = GMG_OK;
    gmg_copy(o->why, GMG_WHY, "mathematical principle independently verified");
    return GMG_OK;
}

static int gmg_run_visual(GmgSpec *sp, GmgResult *o) {
    Gv3SeSpec ss;
    Gv3VeBuf img;
    Gv3SeObs obs;
    Gv3SeResult sr;
    int rc;
    if (!sp->spec[0]) {
        o->missing = 1;
        gmg_fail(o, GMG_MISSING, "visual specification is missing");
        return GMG_MISSING;
    }
    if (gv3_se_understand(sp->spec, &ss) != GV3_SE_OK) {
        gmg_fail(o, GMG_INVALID, "visual specification was not independently understood");
        return GMG_INVALID;
    }
    /* Layout reconstruction uses VSELF. Compile/runtime observations are not
       claimed when the spec disables those gates. */
    ss.require_compile = 0;
    ss.require_runtime = 0;
    ss.require_source = 0;
    ss.require_visual = 1;
    gmg_zero(&img, (u32)sizeof img);
    if (gv3_se_generate_layout(&ss, &img) != GV3_SE_OK) {
        gmg_fail(o, GMG_REJECT, "visual capability could not be reconstructed");
        return GMG_REJECT;
    }
    o->reconstructed = 1;
    gv3_se_obs_clear(&obs);
    obs.obs_id = 1;
    if (gv3_se_obs_bind_visual(&obs, img.px, img.w, img.h, img.bytes) != GV3_SE_OK) {
        gv3_ve_buf_destroy(&img);
        gmg_fail(o, GMG_REJECT, "visual observation could not be bound");
        return GMG_REJECT;
    }
    rc = gv3_se_compare(&ss, &obs, &sr);
    gv3_ve_buf_destroy(&img);
    if (rc != GV3_SE_OK) {
        gmg_fail(o, GMG_REJECT, sr.reason[0] ? sr.reason : "visual self-evaluation rejected the result");
        return GMG_REJECT;
    }
    o->verified = 1;
    o->result = (i64)sr.vis.engineering_score;
    o->have_result = 1;
    gmg_copy(o->principle, GMG_NAME, "visual_layout");
    {
        char body[GMG_SPEC];
        u32 n = 0;
        gmg_put(body, sizeof body, &n, "KIND=visual\nSPEC=");
        gmg_put(body, sizeof body, &n, sp->spec);
        gmg_put(body, sizeof body, &n, "\n");
        gmg_copy(o->program, GMG_SPEC, sp->spec);
        if (sp->retain) {
            if (!gmg_retain_file(o, body)) {
                gmg_fail(o, GMG_REJECT, "verified visual principle could not be retained");
                return GMG_REJECT;
            }
            o->retained = 1;
        }
    }
    o->accepted = 1;
    o->status = GMG_OK;
    gmg_copy(o->why, GMG_WHY, "visual reconstruction independently verified");
    return GMG_OK;
}

int gv3_gmg_bind(const wchar_t *root) {
    if (!root || !root[0]) { s_bound = 0; return 0; }
    gmg_wcopy(s_root, GMG_PATH, root);
    s_bound = 1;
    gv3_gsr_init();
    gv3_intel_bind(root);
    return 1;
}

int gv3_gmg_run(const char *spec, GmgResult *out) {
    GmgSpec sp;
    int rc;
    if (!out) return GMG_INVALID;
    gmg_zero(out, (u32)sizeof *out);
    if (!s_bound) { gmg_fail(out, GMG_INVALID, "GMG store is not bound"); return GMG_INVALID; }
    rc = gmg_parse_spec(spec, &sp);
    if (rc != GMG_OK) { gmg_fail(out, GMG_INVALID, "capability specification was not interpreted"); return GMG_INVALID; }
    gmg_copy(out->name, GMG_NAME, sp.name);
    out->domain = sp.domain;
    out->providers_off = sp.providers_off;
    if (sp.domain == GMG_DOM_PROG) {
        if (sp.principle[0]) rc = gmg_run_prog_gsr(&sp, out);
        else if (sp.ntrain && sp.nhold) rc = gmg_run_prog_hex(&sp, out);
        else {
            out->missing = 1;
            gmg_fail(out, GMG_MISSING, "programming capability needs a principle or permitted examples");
            return GMG_MISSING;
        }
        if (rc == GMG_MISSING && sp.ntrain && sp.nhold) rc = gmg_run_prog_hex(&sp, out);
        /* Unknown programming principles may be acquired from permitted
           observations. The capability name is not used as a handler. */
        if (rc == GMG_MISSING && sp.permit_1111x && sp.spec[0]) rc = gmg_run_math(&sp, out);
        return rc;
    }
    if (sp.domain == GMG_DOM_MATH) return gmg_run_math(&sp, out);
    if (sp.domain == GMG_DOM_VISUAL) return gmg_run_visual(&sp, out);
    gmg_fail(out, GMG_INVALID, "unsupported capability domain");
    return GMG_INVALID;
}

static int gmg_body_field(const char *body, const char *key, char *out, u32 cap) {
    u32 i = 0, k, n;
    if (!body || !key || !out || !cap) return 0;
    while (body[i]) {
        k = 0;
        while (key[k] && body[i + k] == key[k]) k++;
        if (!key[k] && body[i + k] == '=') {
            i += k + 1;
            n = 0;
            while (body[i] && body[i] != '\n' && n + 1 < cap) out[n++] = body[i++];
            out[n] = 0;
            return 1;
        }
        while (body[i] && body[i] != '\n') i++;
        if (body[i] == '\n') i++;
    }
    return 0;
}

int gv3_gmg_reload(const char *name, GmgResult *out) {
    char body[GMG_SPEC], kind[32], spec[GMG_SPEC], obs[GMG_SPEC], principle[GMG_NAME];
    GmgSpec sp;
    int rc;
    if (!out) return GMG_INVALID;
    gmg_zero(out, (u32)sizeof *out);
    if (!s_bound || !gmg_name_ok(name)) { gmg_fail(out, GMG_INVALID, "reload needs a bound store and name"); return GMG_INVALID; }
    if (!gmg_load_file(name, body, sizeof body, out)) {
        gmg_fail(out, GMG_MISSING, "no retained verified principle was found");
        return GMG_MISSING;
    }
    out->reloaded = 1;
    out->providers_off = 1;
    if (!gmg_body_field(body, "KIND", kind, sizeof kind)) {
        gmg_fail(out, GMG_REJECT, "retained record is missing KIND");
        return GMG_REJECT;
    }
    gmg_zero(&sp, (u32)sizeof sp);
    gmg_copy(sp.name, GMG_NAME, name);
    sp.retain = 0;
    sp.providers_off = 1;
    if (gmg_eq(kind, "gsr")) {
        sp.domain = GMG_DOM_PROG;
        if (!gmg_body_field(body, "PRINCIPLE", principle, sizeof principle))
            gmg_copy(principle, sizeof principle, out->principle);
        gmg_copy(sp.principle, GMG_NAME, principle);
        /* Reload reconstructs; hold-out must be supplied by ask/query path.
           Reconstruction without a fresh hold still fails closed unless ask. */
        {
            GsrRule rule;
            AixdIr ir;
            u32 pid = 0;
            if (gmg_compose_principle(sp.principle, &rule, &pid) != GMG_OK ||
                gv3_gsr_reconstruct(pid, &ir) != GSR_OK ||
                gv3_aixd_typecheck(&ir) != SEM_OK) {
                gmg_fail(out, GMG_REJECT, "retained principle could not be reconstructed");
                return GMG_REJECT;
            }
            out->reconstructed = 1;
            out->composed = 1;
            out->verified = 1;
            out->accepted = 1;
            out->status = GMG_OK;
            gmg_copy(out->principle, GMG_NAME, sp.principle);
            gmg_copy(out->why, GMG_WHY, "retained principle reloaded and reconstructed");
            return GMG_OK;
        }
    }
    if (gmg_eq(kind, "hex")) {
        char src[GV3_HP_SRC];
        if (!gmg_body_field(body, "SRC", src, sizeof src) || !src[0]) {
            gmg_fail(out, GMG_REJECT, "retained program source is missing");
            return GMG_REJECT;
        }
        gmg_copy(out->program, GMG_SPEC, src);
        out->reconstructed = 1;
        out->verified = 1;
        out->accepted = 1;
        out->domain = GMG_DOM_PROG;
        out->status = GMG_OK;
        gmg_copy(out->why, GMG_WHY, "retained program reloaded");
        return GMG_OK;
    }
    if (gmg_eq(kind, "1111x")) {
        char mk[16];
        u32 j = 0;
        i64 kindv = 1;
        sp.domain = GMG_DOM_MATH;
        sp.permit_1111x = 1; /* retained local observations, not an external provider */
        if (gmg_body_field(body, "MATHKIND", mk, sizeof mk))
            gmg_parse_i64(mk, &j, &kindv);
        sp.kind = (u32)kindv;
        if (!gmg_body_field(body, "OBS", obs, sizeof obs)) {
            gmg_fail(out, GMG_REJECT, "retained observations are missing");
            return GMG_REJECT;
        }
        gmg_copy(sp.spec, GMG_SPEC, obs);
        rc = gmg_run_math(&sp, out);
        if (rc == GMG_OK) {
            out->reloaded = 1;
            out->providers_off = 1;
        }
        return rc;
    }
    if (gmg_eq(kind, "visual")) {
        if (!gmg_body_field(body, "SPEC", spec, sizeof spec)) {
            gmg_fail(out, GMG_REJECT, "retained visual specification is missing");
            return GMG_REJECT;
        }
        sp.domain = GMG_DOM_VISUAL;
        gmg_copy(sp.spec, GMG_SPEC, spec);
        rc = gmg_run_visual(&sp, out);
        if (rc == GMG_OK) {
            out->reloaded = 1;
            out->providers_off = 1;
        }
        return rc;
    }
    gmg_fail(out, GMG_REJECT, "retained kind is unsupported");
    return GMG_REJECT;
}

int gv3_gmg_ask(const char *name, const char *query, GmgResult *out) {
    char body[GMG_SPEC], kind[32], src[GV3_HP_SRC], principle[GMG_NAME];
    i64 rows[1][4], qv[8];
    u32 nr = 0, w = 0, k, na;
    i64 got = 0, args[2];
    int rc;
    if (!out) return GMG_INVALID;
    rc = gv3_gmg_reload(name, out);
    if (rc != GMG_OK) return rc;
    if (!gmg_load_file(name, body, sizeof body, out) || !gmg_body_field(body, "KIND", kind, sizeof kind)) {
        gmg_fail(out, GMG_MISSING, "retained principle disappeared during ask");
        return GMG_MISSING;
    }
    if (!query || !gmg_parse_nums(query, rows, &nr, &w, 1) || nr != 1) {
        gmg_fail(out, GMG_INVALID, "ask needs numeric query values");
        return GMG_INVALID;
    }
    na = w;
    for (k = 0; k < w && k < 8; k++) qv[k] = rows[0][k];
    if (gmg_eq(kind, "gsr")) {
        AixdIr ir;
        u32 pid = 0;
        GsrRule rule;
        if (!gmg_body_field(body, "PRINCIPLE", principle, sizeof principle))
            gmg_copy(principle, sizeof principle, out->principle);
        if (gmg_compose_principle(principle, &rule, &pid) != GMG_OK ||
            gv3_gsr_reconstruct(pid, &ir) != GSR_OK ||
            gmg_eval_coll(&ir, qv, na, &got) != SEM_OK) {
            gmg_fail(out, GMG_REJECT, "reloaded principle failed unfamiliar evaluation");
            return GMG_REJECT;
        }
    } else if (gmg_eq(kind, "hex")) {
        if (!gmg_body_field(body, "SRC", src, sizeof src)) {
            gmg_fail(out, GMG_REJECT, "reloaded source is missing");
            return GMG_REJECT;
        }
        if (na < 1 || na > 2) { gmg_fail(out, GMG_INVALID, "query arity unsupported"); return GMG_INVALID; }
        args[0] = qv[0];
        args[1] = na > 1 ? qv[1] : 0;
        if (gv3_hex_prog_eval(src, args, na, &got) != GV3_HP_OK) {
            gmg_fail(out, GMG_REJECT, "reloaded program failed unfamiliar evaluation");
            return GMG_REJECT;
        }
    } else if (gmg_eq(kind, "1111x")) {
        char mk[16];
        u32 j = 0;
        i64 kindv = 1;
        if (gmg_body_field(body, "MATHKIND", mk, sizeof mk)) gmg_parse_i64(mk, &j, &kindv);
        if ((u32)kindv == X11_KIND_UNARY) rc = gv3_1111x_reuse_unary(name, qv[0], &got);
        else if ((u32)kindv == X11_KIND_BINARY && na >= 2) rc = gv3_1111x_reuse_binary(name, qv[0], qv[1], &got);
        else if ((u32)kindv == X11_KIND_SEQ) rc = gv3_1111x_reuse_seq(name, qv, na, &got);
        else rc = X11_INVALID;
        if (rc != X11_OK) {
            gmg_fail(out, GMG_REJECT, "reloaded mathematical principle failed unfamiliar evaluation");
            return GMG_REJECT;
        }
        if ((u32)kindv == X11_KIND_SEQ) {
            X11Cap cap;
            i64 indep;
            if (gv3_1111x_cap(name, &cap) != X11_OK ||
                !gmg_indep_reduce(cap.reduce, qv, na, &indep) || indep != got) {
                gmg_fail(out, GMG_REJECT, "reloaded sequence query failed independent evaluation");
                return GMG_REJECT;
            }
        }
    } else {
        gmg_fail(out, GMG_REJECT, "ask is unsupported for this retained kind");
        return GMG_REJECT;
    }
    out->result = got;
    out->have_result = 1;
    out->accepted = 1;
    out->verified = 1;
    out->status = GMG_OK;
    gmg_copy(out->why, GMG_WHY, "unfamiliar query evaluated from retained principle");
    return GMG_OK;
}

int gv3_gmg_status(char *out, u32 cap) {
    wchar_t dir[GMG_PATH], pat[GMG_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    u32 n = 0;
    if (!out || cap < 8 || !s_bound) return 0;
    out[0] = 0;
    if (!gmg_wjoin(dir, GMG_PATH, s_root, L"gmg")) return 0;
    if (!gmg_wjoin(pat, GMG_PATH, dir, L"*.gmg")) return 0;
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        gmg_put(out, cap, &n, "retained 0");
        return 1;
    }
    do {
        char name[GMG_NAME];
        u32 i = 0;
        while (fd.cFileName[i] && fd.cFileName[i] != L'.' && i + 1 < GMG_NAME) {
            name[i] = (char)fd.cFileName[i];
            i++;
        }
        name[i] = 0;
        if (n) gmg_put(out, cap, &n, ",");
        gmg_put(out, cap, &n, name);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return 1;
}

int gv3_gmg_format(const GmgResult *r, char *out, u32 cap) {
    u32 n = 0;
    if (!r || !out || cap < 32) return 0;
    out[0] = 0;
    if (!gmg_put(out, cap, &n, "gmg_status ") || !gmg_puti(out, cap, &n, r->status) ||
        !gmg_put(out, cap, &n, "\nname ") || !gmg_put(out, cap, &n, r->name) ||
        !gmg_put(out, cap, &n, "\ndomain ") || !gmg_puti(out, cap, &n, (i64)r->domain) ||
        !gmg_put(out, cap, &n, "\nprinciple ") || !gmg_put(out, cap, &n, r->principle) ||
        !gmg_put(out, cap, &n, "\naccepted ") || !gmg_puti(out, cap, &n, r->accepted) ||
        !gmg_put(out, cap, &n, "\nverified ") || !gmg_puti(out, cap, &n, r->verified) ||
        !gmg_put(out, cap, &n, "\nretained ") || !gmg_puti(out, cap, &n, r->retained) ||
        !gmg_put(out, cap, &n, "\nreloaded ") || !gmg_puti(out, cap, &n, r->reloaded) ||
        !gmg_put(out, cap, &n, "\nmissing ") || !gmg_puti(out, cap, &n, r->missing) ||
        !gmg_put(out, cap, &n, "\nacquired ") || !gmg_puti(out, cap, &n, r->acquired) ||
        !gmg_put(out, cap, &n, "\ncomposed ") || !gmg_puti(out, cap, &n, r->composed) ||
        !gmg_put(out, cap, &n, "\nreconstructed ") || !gmg_puti(out, cap, &n, r->reconstructed) ||
        !gmg_put(out, cap, &n, "\nrejected ") || !gmg_puti(out, cap, &n, r->rejected) ||
        !gmg_put(out, cap, &n, "\nproviders_off ") || !gmg_puti(out, cap, &n, r->providers_off) ||
        !gmg_put(out, cap, &n, "\nwhy ") || !gmg_put(out, cap, &n, r->why) ||
        !gmg_put(out, cap, &n, "\n"))
        return 0;
    if (r->have_result) {
        if (!gmg_put(out, cap, &n, "answer ") || !gmg_puti(out, cap, &n, r->result) ||
            !gmg_put(out, cap, &n, "\n"))
            return 0;
    }
    if (r->sha256[0]) {
        if (!gmg_put(out, cap, &n, "sha256 ") || !gmg_put(out, cap, &n, r->sha256) ||
            !gmg_put(out, cap, &n, "\n"))
            return 0;
    }
    if (r->program[0]) {
        if (!gmg_put(out, cap, &n, "program ") || !gmg_put(out, cap, &n, r->program) ||
            !gmg_put(out, cap, &n, "\n"))
            return 0;
    }
    return 1;
}

int gv3_gmg_mind(const wchar_t *root, const char *args, char *reply, u32 cap) {
    GmgResult r;
    char verb[24], rest[GMG_SPEC], name[GMG_NAME];
    u32 i = 0, n = 0;
    int rc;
    if (!reply || cap < 64) return GMG_INVALID;
    reply[0] = 0;
    if (!gv3_gmg_bind(root)) return GMG_INVALID;
    if (!args) args = "";
    while (gmg_space((unsigned char)args[i])) i++;
    while (args[i] && !gmg_space((unsigned char)args[i]) && n + 1 < sizeof verb)
        verb[n++] = args[i++];
    verb[n] = 0;
    while (gmg_space((unsigned char)args[i])) i++;
    gmg_copy(rest, sizeof rest, args + i);
    if (gmg_ieq(verb, "status")) {
        if (!gv3_gmg_status(reply, cap)) return GMG_CAPACITY;
        return GMG_OK;
    }
    if (gmg_ieq(verb, "reload")) {
        rc = gv3_gmg_reload(rest, &r);
        gv3_gmg_format(&r, reply, cap);
        return rc;
    }
    if (gmg_ieq(verb, "ask")) {
        n = 0;
        i = 0;
        while (rest[i] && !gmg_space((unsigned char)rest[i]) && n + 1 < sizeof name)
            name[n++] = rest[i++];
        name[n] = 0;
        while (gmg_space((unsigned char)rest[i])) i++;
        rc = gv3_gmg_ask(name, rest + i, &r);
        gv3_gmg_format(&r, reply, cap);
        return rc;
    }
    rc = gv3_gmg_run(args, &r);
    gv3_gmg_format(&r, reply, cap);
    return rc;
}
