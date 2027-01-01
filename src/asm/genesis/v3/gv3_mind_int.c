/* BigDaddyGenesis Mind integration: BD, HexMag 300, CORE6, GMCE.
   Kernel32 only, no CRT. Teachers stay unused at inference.
   Dedup against original drive files is refused. */
#include "gv3_mind_int.h"
#include "gv3_intel.h"
#include "gv3_domain.h"
#include "gv3_sem.h"
#include "gv3_sem_understand.h"
#include "gv3_qscore.h"
#include "gv3_bd_mind.h"
#include "gv3_bd_docs.h"
#include "gv3_bd_abstract.h"
#include "gv3_hexmag300.h"
#include "gv3_bdg_core.h"
#include "gv3_gmce.h"
#include "gv3_gmce_r.h"

static int s_core_bound;
static GvGen s_fold;
static int s_fold_ready;
static wchar_t s_root[260];

static void icopy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}

static u32 ilen(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

static int iput(char *out, u32 cap, u32 *n, const char *s) {
    if (!out || !n || !cap) return 0;
    while (s && *s) {
        if (*n + 1 >= cap) return 0;
        out[(*n)++] = *s++;
    }
    out[*n] = 0;
    return 1;
}

static int iputu(char *out, u32 cap, u32 *n, u64 v) {
    char t[24];
    int i = 23;
    t[23] = 0;
    do { t[--i] = (char)('0' + (v % 10ull)); v /= 10ull; } while (v);
    return iput(out, cap, n, t + i);
}

static int ifail(char *why, u32 cap, const char *s) {
    icopy(why, cap, s);
    return 1;
}

static int first_tok(const char *s, char *out, u32 cap, const char **rest) {
    u32 n = 0;
    if (rest) *rest = s ? s : "";
    if (out && cap) out[0] = 0;
    if (!s) return 0;
    while (*s == ' ' || *s == '\t') s++;
    while (*s && *s != ' ' && *s != '\t' && n + 1 < cap) out[n++] = *s++;
    if (out && cap) out[n] = 0;
    while (*s == ' ' || *s == '\t') s++;
    if (rest) *rest = s;
    return n != 0;
}

static void wcopy_root(const wchar_t *root) {
    u32 i = 0;
    s_root[0] = 0;
    if (!root) return;
    while (root[i] && i + 1 < 260) { s_root[i] = root[i]; i++; }
    s_root[i] = 0;
}

static int join_root(wchar_t *out, u32 cap, const wchar_t *leaf) {
    u32 i = 0, j = 0;
    if (!out || cap < 4) return 0;
    while (s_root[i] && i + 1 < cap) { out[i] = s_root[i]; i++; }
    if (i && out[i - 1] != L'\\' && out[i - 1] != L'/' && i + 1 < cap) out[i++] = L'\\';
    while (leaf && leaf[j] && i + 1 < cap) { out[i++] = leaf[j++]; }
    out[i] = 0;
    return i != 0;
}

static int map_intent(u32 su) {
    if (su == GV3_SU_INT_ARITH) return BDG_INT_ARITH;
    if (su == GV3_SU_INT_PROG) return BDG_INT_PROG;
    if (su == GV3_SU_INT_VISUAL) return BDG_INT_VISUAL;
    if (su == GV3_SU_INT_CHATTER) return BDG_INT_CHATTER;
    if (su == GV3_SU_INT_NONE) return BDG_INT_NONE;
    return BDG_INT_OTHER;
}

static int core_understand(const char *req, BdgUnderstand *out) {
    Gv3SuParse su;
    int rc;
    if (!out) return BDG_INVALID;
    out->rc = BDG_ABSTAIN;
    out->intent = BDG_INT_NONE;
    out->conf = 0;
    out->canon[0] = 0;
    rc = gv3_sem_understand_parse(req, &su);
    out->rc = rc;
    if (rc == GV3_SU_OK) {
        out->intent = (u32)map_intent(su.intent);
        out->conf = su.conf;
        icopy(out->canon, BDG_CANON, su.canon);
        return BDG_OK;
    }
    /* Fact and retrieve questions may be outside the semantic subset. */
    if (req && req[0]) {
        out->intent = BDG_INT_FACT;
        out->conf = 40;
        icopy(out->canon, BDG_CANON, req);
        return BDG_OK;
    }
    return BDG_ABSTAIN;
}

static int core_obtain(const char *req, char *out, u32 cap) {
    char why[128];
    if (!out || cap < 2) return BDG_INVALID;
    out[0] = 0;
    if (gv3_run(req, out, cap, why, sizeof why) && out[0]) return BDG_OK;
    if (gv3_retrieve(req, out, cap) && out[0]) return BDG_OK;
    out[0] = 0;
    return BDG_ABSTAIN;
}

static int core_know(const char *req, char *out, u32 cap) {
    return core_obtain(req, out, cap);
}

static int core_create(const char *req, const BdgUnderstand *u, char *out, u32 cap) {
    i64 v = 0;
    char why[128];
    if (!req || !out || cap < 2) return BDG_INVALID;
    out[0] = 0;
    if (u && u->intent == BDG_INT_ARITH && gv3_compose_eval(req, &v) == SEM_OK) {
        char t[24];
        int i = 23;
        u64 x;
        int neg = 0;
        t[23] = 0;
        if (v < 0) { neg = 1; x = (u64)(-v); } else x = (u64)v;
        if (!x) t[--i] = '0';
        while (x) { t[--i] = (char)('0' + (x % 10ull)); x /= 10ull; }
        out[0] = 0;
        if (neg) { out[0] = '-'; icopy(out + 1, cap - 1, t + i); }
        else icopy(out, cap, t + i);
        return BDG_OK;
    }
    if (gv3_run(req, out, cap, why, sizeof why) && out[0]) return BDG_OK;
    return BDG_ABSTAIN;
}

static int core_verify(const char *req, const char *ans, u32 intent) {
    i64 expect = 0, got = 0;
    char recon[192], why[128];
    u32 i = 0;
    if (!req || !ans || !ans[0]) return BDG_INVALID;
    if (intent == BDG_INT_ARITH) {
        if (gv3_qs_question_arith(req, (gv3_qs_i64 *)&expect) == GV3_QS_OK) {
            if (ans[0] == '-') {
                i = 1;
                if (ans[i] < '0' || ans[i] > '9') return BDG_UNVERIFIED;
                while (ans[i] >= '0' && ans[i] <= '9') got = got * 10 - (ans[i++] - '0');
            } else {
                if (ans[0] < '0' || ans[0] > '9') return BDG_UNVERIFIED;
                while (ans[i] >= '0' && ans[i] <= '9') got = got * 10 + (ans[i++] - '0');
            }
            if (ans[i]) return BDG_UNVERIFIED;
            return got == expect ? BDG_OK : BDG_UNVERIFIED;
        }
    }
    recon[0] = 0;
    if (gv3_run(req, recon, sizeof recon, why, sizeof why) && gv_eq(recon, ans) &&
        gv3_anagenesis_verify(req, ans))
        return BDG_OK;
    return BDG_UNVERIFIED;
}

static int core_retain(const char *req, const char *ans, u32 intent) {
    char block[512];
    u32 n = 0;
    (void)intent;
    if (!ans || !ans[0]) return BDG_INVALID;
    if (!iput(block, sizeof block, &n, "REC discovery\nverified ") ||
        !iput(block, sizeof block, &n, req ? req : "") ||
        !iput(block, sizeof block, &n, " => ") ||
        !iput(block, sizeof block, &n, ans) ||
        !iput(block, sizeof block, &n, "\nENDREC\n"))
        return BDG_CAPACITY;
    return gv3_intel_append(block, n) ? BDG_OK : BDG_ABSTAIN;
}

static int core_relay(const char *req, const char *why) {
    (void)req;
    (void)why;
    return BDG_RELAY;
}

static void core_bind_live(void) {
    if (s_core_bound) return;
    gv3_bdg_core_init();
    gv3_bdg_core_teachers_disable();
    gv3_bdg_core_bind_understand(core_understand);
    gv3_bdg_core_bind_obtain(core_obtain);
    gv3_bdg_core_bind_know(core_know);
    gv3_bdg_core_bind_create(core_create);
    gv3_bdg_core_bind_verify(core_verify);
    gv3_bdg_core_bind_retain(core_retain);
    gv3_bdg_core_bind_relay(core_relay);
    s_core_bound = 1;
}

static int bd_retrieve_bind(const char *query, char *out, u32 cap) {
    if (!gv3_retrieve(query, out, cap)) return BD11_ABSTAIN;
    return BD11_OK;
}

static void bd_bind_live(void) {
    gv3_bd_mind_init();
    gv3_bd_mind_teachers_disable();
    gv3_bd_mind_bind_retrieve(bd_retrieve_bind);
}

int gv3_mind_int_known(const char *head) {
    if (!head) return 0;
    return gv_eq(head, "bd") || gv_eq(head, "hexmag300") ||
           gv_eq(head, "core6") || gv_eq(head, "gmce");
}

static int cmd_bd(const char *args, char *out, u32 cap, int *accepted, char *why, u32 why_cap) {
    char sub[32];
    const char *rest = args;
    u32 n = 0;
    bd_bind_live();
    if (!first_tok(args, sub, sizeof sub, &rest)) {
        u32 dep_n;
        char dep[512];
        dep_n = gv3_bd_mind_dep_report(dep, sizeof dep);
        if (!iput(out, cap, &n, "bd_wired 1\ncmake_wired 1\n") ||
            !iput(out, cap, &n, "dedup_originals_refused 1\n") ||
            !iput(out, cap, &n, "teacher_inference 0\n") ||
            !iput(out, cap, &n, dep_n ? dep : "dep_report empty\n"))
            return ifail(why, why_cap, "bd status overflow");
        *accepted = 1;
        return 1;
    }
    if (gv_eq(sub, "status")) return cmd_bd("", out, cap, accepted, why, why_cap);
    if (gv_eq(sub, "retrieve")) {
        if (!rest[0]) return ifail(why, why_cap, "bd retrieve needs a query");
        if (!gv3_retrieve(rest, out, cap) || !out[0])
            return ifail(why, why_cap, "no related retained intelligence was selected");
        *accepted = 1;
        return 1;
    }
    if (gv_eq(sub, "ask")) {
        char ans[192], why2[128];
        if (!rest[0]) return ifail(why, why_cap, "bd ask needs a question");
        if (!gv3_run(rest, ans, sizeof ans, why2, sizeof why2) || !ans[0])
            return ifail(why, why_cap, why2[0] ? why2 : "bd ask abstained");
        if (!iput(out, cap, &n, "final_answer ") || !iput(out, cap, &n, ans) ||
            !iput(out, cap, &n, "\n"))
            return ifail(why, why_cap, "bd ask overflow");
        *accepted = 1;
        return 1;
    }
    if (gv_eq(sub, "docs")) {
        Gv3BdDoc doc;
        wchar_t *w;
        if (!rest[0]) return ifail(why, why_cap, "bd docs needs a path");
        w = gv_wide(rest);
        if (!w || gv3_bd_docs_ingest(w, &doc) != BD_DOC_OK) {
            gv_free(w);
            return ifail(why, why_cap, "document ingest failed closed");
        }
        gv_free(w);
        if (!iput(out, cap, &n, "fmt ") || !iput(out, cap, &n, doc.format) ||
            !iput(out, cap, &n, "\nbytes ") || !iputu(out, cap, &n, doc.bytes_out) ||
            !iput(out, cap, &n, "\n"))
            return ifail(why, why_cap, "bd docs overflow");
        *accepted = 1;
        return 1;
    }
    if (gv_eq(sub, "abstract")) {
        i64 num = 0;
        char ans[192];
        if (!rest[0]) return ifail(why, why_cap, "bd abstract needs a query");
        if (!gv3_bd_abstract_compose(rest, ans, sizeof ans, &num))
            return ifail(why, why_cap, "abstract compose abstained");
        if (!iput(out, cap, &n, "final_answer ") || !iput(out, cap, &n, ans) ||
            !iput(out, cap, &n, "\n"))
            return ifail(why, why_cap, "bd abstract overflow");
        *accepted = 1;
        return 1;
    }
    if (gv_eq(sub, "dedup"))
        return ifail(why, why_cap, "dedup of original drive files is refused");
    return ifail(why, why_cap, "bd needs status, retrieve, ask, docs, or abstract");
}

static int cmd_hm3(const char *args, char *out, u32 cap, int *accepted, char *why, u32 why_cap) {
    if (!args || !args[0] || gv_eq(args, "status")) {
        if (!gv3_hexmag300_status(out, cap))
            return ifail(why, why_cap, "hexmag300 status failed closed");
        *accepted = 1;
        return 1;
    }
    if (!gv3_hexmag300_run(args, out, cap) || !out[0])
        return ifail(why, why_cap, "hexmag300 request abstained");
    *accepted = 1;
    return 1;
}

static int cmd_core6(const char *args, char *out, u32 cap, int *accepted, char *why, u32 why_cap) {
    char ans[BDG_ANS];
    u32 n = 0;
    core_bind_live();
    if (!args || !args[0] || gv_eq(args, "status")) {
        char rep[1024];
        gv3_bdg_core_bind_report(rep, sizeof rep);
        if (!iput(out, cap, &n, "core6_bound 1\nlanguage_intelligence_claimed 0\nteacher_calls ") ||
            !iputu(out, cap, &n, gv3_bdg_core_teacher_calls()) ||
            !iput(out, cap, &n, "\n") ||
            !iput(out, cap, &n, rep))
            return ifail(why, why_cap, "core6 status overflow");
        *accepted = 1;
        return 1;
    }
    if (gv3_bdg_core_ask(args, ans, sizeof ans) != BDG_OK || !ans[0])
        return ifail(why, why_cap, "core6 abstained");
    if (!iput(out, cap, &n, "final_answer ") || !iput(out, cap, &n, ans) || !iput(out, cap, &n, "\n"))
        return ifail(why, why_cap, "core6 overflow");
    *accepted = 1;
    return 1;
}

static int parse_u64(const char **p, u64 *out) {
    u64 v = 0;
    u32 d = 0;
    const char *s = *p;
    while (*s == ' ' || *s == '\t') s++;
    if (*s < '0' || *s > '9') return 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10ull + (u64)(*s - '0');
        s++;
        d++;
        if (d > 19) return 0;
    }
    *p = s;
    *out = v;
    return 1;
}

static int load_fold_examples(const wchar_t *path, u32 *lens, u64 *outs, u64 *vals, u32 *rows, u32 *width) {
    char *raw;
    u32 n = 0, i = 0, r = 0, w = 0;
    raw = gv_read(path, 8192, &n);
    if (!raw) return 0;
    while (raw[i] && r < 8) {
        const char *p;
        u64 v;
        u32 len = 0;
        while (raw[i] == '\r' || raw[i] == '\n') i++;
        if (!raw[i]) break;
        p = raw + i;
        while (*p == ' ' || *p == '\t') p++;
        if (p[0] == 'i' && p[1] == 'n') p += 2;
        while (parse_u64(&p, &v)) {
            if (len < 16) vals[r * 16 + len] = v;
            len++;
            while (*p == ' ' || *p == '\t') p++;
            if (p[0] == 'o' && p[1] == 'u' && p[2] == 't') { p += 3; break; }
        }
        if (!len || !parse_u64(&p, &v)) { gv_free(raw); return 0; }
        lens[r] = len;
        outs[r] = v;
        if (len > w) w = len;
        r++;
        while (raw[i] && raw[i] != '\n') i++;
    }
    gv_free(raw);
    if (w && w != 16) {
        u32 rr, cc;
        for (rr = 0; rr < r; rr++) {
            for (cc = 0; cc < lens[rr]; cc++)
                vals[rr * w + cc] = vals[rr * 16 + cc];
        }
    }
    *rows = r;
    *width = w ? w : 1;
    return r >= 3;
}

static int cmd_gmce(const wchar_t *root, const char *args, char *out, u32 cap, int *accepted, char *why, u32 why_cap) {
    char sub[32];
    const char *rest = args;
    u32 n = 0;
    (void)root;
    gv3_gmce_bind(s_root);
    if (!first_tok(args, sub, sizeof sub, &rest)) {
        if (!iput(out, cap, &n, "gmce_bound 1\ncomplete_count 0\nscore_claimed 0\n"))
            return ifail(why, why_cap, "gmce status overflow");
        *accepted = 1;
        return 1;
    }
    if (gv_eq(sub, "status")) {
        if (!gv3_gmce_format(out, cap))
            return ifail(why, why_cap, "gmce manifest is not loaded");
        *accepted = 1;
        return 1;
    }
    if (gv_eq(sub, "load")) {
        wchar_t *w;
        if (!rest[0]) return ifail(why, why_cap, "gmce load needs a manifest path");
        w = gv_wide(rest);
        if (!w || gv3_gmce_load_manifest(w) != GMCE_OK) {
            gv_free(w);
            return ifail(why, why_cap, "gmce manifest rejected");
        }
        gv_free(w);
        gv3_gmce_analyze_all();
        if (!gv3_gmce_format(out, cap))
            return ifail(why, why_cap, "gmce format failed");
        *accepted = 1;
        return 1;
    }
    if (gv_eq(sub, "complete")) {
        int rc;
        if (!rest[0]) return ifail(why, why_cap, "gmce complete needs a capability name");
        rc = gv3_gmce_try_complete(rest);
        if (!gv3_gmce_format(out, cap)) icopy(out, cap, "gmce complete rejected\n");
        *accepted = rc == GMCE_OK;
        if (rc != GMCE_OK) icopy(why, why_cap, "COMPLETE withheld without required evidence");
        return 1;
    }
    if (gv_eq(sub, "synthesize")) {
        char man[260], ex[260];
        wchar_t *wm, *we, foldpath[260];
        u32 lens[8], rows = 0, width = 0, r;
        u64 outs[8], vals[8 * 16];
        char text[256];
        if (!first_tok(rest, man, sizeof man, &rest) || !first_tok(rest, ex, sizeof ex, &rest))
            return ifail(why, why_cap, "gmce synthesize needs manifest and examples");
        wm = gv_wide(man);
        if (!wm || gv3_gmce_load_manifest(wm) != GMCE_OK) {
            gv_free(wm);
            return ifail(why, why_cap, "gmce manifest rejected");
        }
        gv_free(wm);
        gv3_gmce_analyze_all();
        we = gv_wide(ex);
        if (!we || !load_fold_examples(we, lens, outs, vals, &rows, &width)) {
            gv_free(we);
            return ifail(why, why_cap, "fold examples were not usable");
        }
        gv_free(we);
        gv_zero(&s_fold, sizeof s_fold);
        if (!gen_fit_fold(lens, outs, vals, rows, width, &s_fold) || !gen_valid(&s_fold))
            return ifail(why, why_cap, "native fold synthesis abstained");
        for (r = 0; r < rows; r++) {
            u64 got = 0;
            if (!gen_eval_vec(&s_fold, vals + r * 16, lens[r], &got) || got != outs[r])
                return ifail(why, why_cap, "synthesized fold failed training reconstruction");
        }
        s_fold_ready = 1;
        if (!join_root(foldpath, 260, L"fold.gvgen") ||
            !gv_write(foldpath, &s_fold, (u32)sizeof s_fold))
            return ifail(why, why_cap, "synthesized fold could not be retained");
        if (!gen_text(&s_fold, text, sizeof text)) text[0] = 0;
        if (!iput(out, cap, &n, "synthesized_fold 1\nfold ") ||
            !iputu(out, cap, &n, s_fold.fold) ||
            !iput(out, cap, &n, "\n") ||
            !iput(out, cap, &n, text) ||
            !iput(out, cap, &n, "\ncomplete_withheld 1\nscore_claimed 0\n"))
            return ifail(why, why_cap, "gmce synthesize overflow");
        *accepted = 1;
        return 1;
    }
    if (gv_eq(sub, "fold-eval")) {
        wchar_t foldpath[260];
        u32 gotn = 0, len = 0;
        u64 vals[16], v, ans = 0;
        const char *p = rest;
        char *raw;
        if (!s_fold_ready) {
            if (!join_root(foldpath, 260, L"fold.gvgen"))
                return ifail(why, why_cap, "fold path overflow");
            raw = gv_read(foldpath, (u32)sizeof s_fold, &gotn);
            if (!raw || gotn != sizeof s_fold) {
                gv_free(raw);
                return ifail(why, why_cap, "no retained synthesized fold");
            }
            gv_copy(&s_fold, raw, sizeof s_fold);
            gv_free(raw);
            s_fold_ready = gen_valid(&s_fold);
        }
        if (!s_fold_ready) return ifail(why, why_cap, "retained fold is invalid");
        while (parse_u64(&p, &v) && len < 16) vals[len++] = v;
        if (!len || !gen_eval_vec(&s_fold, vals, len, &ans))
            return ifail(why, why_cap, "fold evaluation abstained");
        if (!iput(out, cap, &n, "final_answer ") || !iputu(out, cap, &n, ans) || !iput(out, cap, &n, "\n"))
            return ifail(why, why_cap, "fold-eval overflow");
        *accepted = 1;
        return 1;
    }
    if (gv_eq(sub, "correct") || gv_eq(sub, "transfer") || gv_eq(sub, "principle")) {
        char impl[260], probe[260], fmt[1024], principle[GMCR_PRINCIPLE];
        wchar_t *wi, *wp;
        GmcrTrace tr;
        u32 ptask = 0;
        int rc;
        gv3_gmce_r_bind(s_root);
        if (gv_eq(sub, "principle")) {
            if (gv3_gmce_r_load_principle(principle, sizeof principle, &ptask) != GMCR_OK)
                return ifail(why, why_cap, "no retained correction principle");
            if (!iput(out, cap, &n, "principle ") || !iput(out, cap, &n, principle) ||
                !iput(out, cap, &n, "\nscore_claimed 0\ncomplete_withheld 1\n"))
                return ifail(why, why_cap, "principle overflow");
            *accepted = 1;
            return 1;
        }
        if (!first_tok(rest, impl, sizeof impl, &rest) || !first_tok(rest, probe, sizeof probe, &rest))
            return ifail(why, why_cap, "gmce correct/transfer needs impl and probe paths");
        wi = gv_wide(impl);
        wp = gv_wide(probe);
        if (!wi || !wp) {
            gv_free(wi);
            gv_free(wp);
            return ifail(why, why_cap, "path conversion failed");
        }
        gv_zero(&tr, sizeof tr);
        rc = gv_eq(sub, "correct") ? gv3_gmce_r_correct(wi, wp, &tr) : gv3_gmce_r_transfer(wi, wp, &tr);
        gv_free(wi);
        gv_free(wp);
        if (!gv3_gmce_r_format(&tr, fmt, sizeof fmt)) icopy(fmt, sizeof fmt, "gmce-r format failed\n");
        if (!iput(out, cap, &n, fmt)) return ifail(why, why_cap, "gmce-r overflow");
        *accepted = rc == GMCR_OK;
        if (rc != GMCR_OK) icopy(why, why_cap, tr.why[0] ? tr.why : "gmce-r correction rejected");
        return 1;
    }
    return ifail(why, why_cap, "gmce needs status, load, complete, synthesize, fold-eval, correct, transfer, or principle");
}

int gv3_mind_int(const wchar_t *root, const char *head, const char *args,
                 char *out, u32 cap, int *accepted, char *why, u32 why_cap) {
    if (!gv3_mind_int_known(head) || !out || cap < 32 || !accepted || !why)
        return 0;
    out[0] = 0;
    why[0] = 0;
    *accepted = 0;
    wcopy_root(root);
    if (root) gv3_intel_bind(root);
    if (gv_eq(head, "bd")) return cmd_bd(args, out, cap, accepted, why, why_cap);
    if (gv_eq(head, "hexmag300")) return cmd_hm3(args, out, cap, accepted, why, why_cap);
    if (gv_eq(head, "core6")) return cmd_core6(args, out, cap, accepted, why, why_cap);
    return cmd_gmce(root, args, out, cap, accepted, why, why_cap);
}
